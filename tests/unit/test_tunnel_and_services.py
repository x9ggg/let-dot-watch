"""Unit tests for v0.0.23 tunnel-client ZIP install and cross-platform user service managers."""

from __future__ import annotations

import codecs
import io
import os
import plistlib
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

import httpx
import pytest

from let_dot_watch.service import (
    SERVER_LABEL,
    SERVER_TASK,
    TUNNEL_LABEL,
    TUNNEL_TASK,
    CommandResult,
    LaunchdServiceManager,
    ServiceError,
    ServiceManager,
    ServiceSpec,
    SystemdUserServiceManager,
    WindowsTaskServiceManager,
    get_service_manager,
    render_server_plist,
    render_task_xml,
    render_tunnel_plist,
    render_windows_launcher_ps1,
)
from let_dot_watch.service.windows_task import TASK_XML_NAMESPACE
from let_dot_watch.setup import tunnel as tunnel_mod
from let_dot_watch.setup.systemd import (
    LET_DOT_WATCH_UNIT,
    TUNNEL_UNIT,
    UnitOptions,
    render_let_dot_watch_unit,
    render_tunnel_unit,
    render_user_let_dot_watch_unit,
    render_user_tunnel_unit,
)
from let_dot_watch.setup.tunnel import (
    NATIVE_CHECKSUMS_ASSET,
    NATIVE_RELEASE_BASE,
    PINNED_NATIVE_SHA256,
    TUNNEL_ENV_FILENAME,
    TUNNEL_PROFILE_FILENAME,
    TUNNEL_VERSION,
    TunnelInstallError,
    detect_host_arch,
    detect_host_os,
    dot_prompt_is_complete,
    find_tunnel_client,
    install_native_binary,
    linux_arch,
    native_asset_name,
    probe_tunnel_health,
    render_dot_prompt,
    render_tunnel_env,
    render_tunnel_profile,
    sha256_bytes,
    tunnel_binary_name,
    write_secret_file,
)


def _make_zip(
    entries: list[tuple[str | zipfile.ZipInfo, bytes]],
    *,
    compression: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        for entry, data in entries:
            if isinstance(entry, zipfile.ZipInfo):
                zf.writestr(entry, data)
            else:
                zf.writestr(entry, data)
    return buf.getvalue()


def _make_release_zip(binary_name: str, binary_payload: bytes) -> bytes:
    """Build a realistic `openai/tunnel-client` v0.0.23 release archive."""
    cloudflared_name = "cloudflared.exe" if binary_name.endswith(".exe") else "cloudflared"
    return _make_zip(
        [
            (binary_name, binary_payload),
            (cloudflared_name, b"ignored-cloudflared-binary"),
            ("cloudflared-manifest.json", b'{"version": "2025.1.0"}'),
            ("LICENSE", b"Apache-2.0"),
            ("NOTICE", b"OpenAI tunnel-client NOTICE"),
            ("third-party-licenses.txt", b"third party"),
            ("tunnel-client.spdx.json", b'{"spdxVersion": "SPDX-2.3"}'),
        ]
    )


# --------------------------------------------------------------------------------------
# 1. OpenAI tunnel-client v0.0.23 metadata, ZIP install, anti-zip-slip, discovery, profile
# --------------------------------------------------------------------------------------
def test_pinned_v0_0_23_constants_and_host_detection() -> None:
    assert TUNNEL_VERSION == "v0.0.23"
    assert NATIVE_CHECKSUMS_ASSET == "SHA256SUMS.txt"
    assert TUNNEL_PROFILE_FILENAME == "tunnel.yaml"
    assert len(PINNED_NATIVE_SHA256) == 6
    for os_name in ("darwin", "linux", "windows"):
        for arch in ("amd64", "arm64"):
            asset = native_asset_name(arch, os_name=os_name)
            assert asset == f"tunnel-client-v0.0.23-{os_name}-{arch}.zip"
            digest = PINNED_NATIVE_SHA256[asset]
            assert len(digest) == 64 and digest == digest.lower()

    assert detect_host_os("Darwin") == "darwin"
    assert detect_host_os("Linux") == "linux"
    assert detect_host_os("Windows") == "windows"
    assert detect_host_os("win32") == "windows"
    with pytest.raises(TunnelInstallError):
        detect_host_os("FreeBSD")

    assert detect_host_arch("x86_64") == "amd64"
    assert detect_host_arch("AMD64") == "amd64"
    assert detect_host_arch("aarch64") == "arm64"
    assert detect_host_arch("arm64") == "arm64"
    assert linux_arch("x86_64") == "amd64"
    with pytest.raises(TunnelInstallError):
        detect_host_arch("riscv64")

    assert tunnel_binary_name("windows") == "tunnel-client.exe"
    assert tunnel_binary_name("darwin") == "tunnel-client"
    assert tunnel_binary_name("linux") == "tunnel-client"
    assert dot_prompt_is_complete(render_dot_prompt())


@pytest.mark.parametrize(
    ("os_name", "arch", "expected_bin"),
    [
        ("darwin", "arm64", "tunnel-client"),
        ("linux", "amd64", "tunnel-client"),
        ("windows", "amd64", "tunnel-client.exe"),
    ],
)
def test_install_native_binary_real_zip_contract_all_platforms(
    tmp_path: Path,
    os_name: str,
    arch: str,
    expected_bin: str,
) -> None:
    payload = f"fake-{os_name}-{arch}-binary".encode()
    zip_bytes = _make_release_zip(expected_bin, payload)
    digest = sha256_bytes(zip_bytes)
    asset = native_asset_name(arch, os_name=os_name)
    checksums = f"{digest}  {asset}\n"
    seen_urls: list[str] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        seen_urls.append(str(req.url))
        if req.url.path.endswith(NATIVE_CHECKSUMS_ASSET):
            return httpx.Response(200, text=checksums)
        if req.url.path.endswith(asset):
            return httpx.Response(200, content=zip_bytes)
        return httpx.Response(404)

    dest_dir = tmp_path / "Application Support" / "我的 目录" / "bin"
    with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
        installed = install_native_binary(
            dest_dir,
            arch=arch,
            os_name=os_name,
            use_remote_checksums=True,
            client=client,
        )

    assert installed == dest_dir / TUNNEL_VERSION / expected_bin
    assert installed.is_file()
    assert installed.read_bytes() == payload
    assert (dest_dir / TUNNEL_VERSION / "LICENSE").read_bytes() == b"Apache-2.0"
    assert (dest_dir / TUNNEL_VERSION / "NOTICE").read_bytes() == b"OpenAI tunnel-client NOTICE"
    # Non-target ZIP members must NOT be extracted
    assert not (dest_dir / TUNNEL_VERSION / "cloudflared").exists()
    assert not (dest_dir / TUNNEL_VERSION / "cloudflared.exe").exists()
    assert not (dest_dir / TUNNEL_VERSION / "cloudflared-manifest.json").exists()
    assert any(url.endswith(NATIVE_CHECKSUMS_ASSET) for url in seen_urls)

    if os.name == "posix":
        assert stat.S_IMODE(installed.stat().st_mode) == 0o755
        if os_name != "windows":
            alias = dest_dir / "tunnel-client"
            assert alias.is_file()
            assert alias.read_bytes() == payload
            assert stat.S_IMODE(alias.stat().st_mode) == 0o755
        else:
            assert not (dest_dir / "tunnel-client").exists()


def test_install_native_binary_uses_pinned_sha256_without_remote_checksums(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"pinned-darwin-arm64-bin"
    zip_bytes = _make_release_zip("tunnel-client", payload)
    digest = sha256_bytes(zip_bytes)
    asset = native_asset_name("arm64", os_name="darwin")
    monkeypatch.setattr(tunnel_mod, "PINNED_NATIVE_SHA256", {**PINNED_NATIVE_SHA256, asset: digest})

    requested: list[str] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        requested.append(req.url.path)
        if req.url.path.endswith(asset):
            return httpx.Response(200, content=zip_bytes)
        return httpx.Response(500, text="should not fetch SHA256SUMS.txt")

    with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
        installed = install_native_binary(
            tmp_path / "bin",
            arch="arm64",
            os_name="darwin",
            release_base=NATIVE_RELEASE_BASE,
            client=client,
        )

    assert installed.read_bytes() == payload
    assert all(not p.endswith(NATIVE_CHECKSUMS_ASSET) for p in requested)


def test_install_native_binary_rejects_tampered_checksum_before_opening_zip(
    tmp_path: Path,
) -> None:
    # Not even a valid ZIP — must fail at SHA-256 verification before ZIP parsing.
    tampered = b"definitely-not-a-zip-tampered"
    expected = "a" * 64
    dest_dir = tmp_path / "bin"

    def _handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=tampered)

    with (
        httpx.Client(transport=httpx.MockTransport(_handler)) as client,
        pytest.raises(TunnelInstallError, match="sha256"),
    ):
        install_native_binary(
            dest_dir,
            arch="amd64",
            os_name="linux",
            expected_sha256=expected,
            client=client,
        )
    assert not dest_dir.exists()


def test_install_native_binary_rejects_non_https_url(tmp_path: Path) -> None:
    with pytest.raises(TunnelInstallError, match="HTTPS"):
        install_native_binary(
            tmp_path / "bin",
            arch="amd64",
            os_name="linux",
            expected_sha256="a" * 64,
            release_base="http://insecure.example.com/releases",
        )


def test_install_native_binary_rejects_zip_slip_symlink_duplicate_and_oversized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _run_bad_zip(zip_bytes: bytes, dest: Path) -> None:
        digest = sha256_bytes(zip_bytes)
        with httpx.Client(
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=zip_bytes))
        ) as client:
            install_native_binary(
                dest,
                arch="amd64",
                os_name="linux",
                expected_sha256=digest,
                client=client,
            )

    # 1. Parent traversal `..`
    traversal_zip = _make_zip([("tunnel-client", b"ok"), ("../escape.txt", b"evil")])
    with pytest.raises(TunnelInstallError, match="目录穿越"):
        _run_bad_zip(traversal_zip, tmp_path / "d1")
    assert not (tmp_path / "d1").exists()

    # 2. Absolute POSIX path
    abs_zip = _make_zip([("tunnel-client", b"ok"), ("/etc/passwd", b"evil")])
    with pytest.raises(TunnelInstallError, match="绝对路径"):
        _run_bad_zip(abs_zip, tmp_path / "d2")

    # 3. Backslash path (bypass ZipInfo.__init__ os.sep normalization on Windows)
    bs_info = zipfile.ZipInfo("placeholder")
    bs_info.filename = r"sub\evil.txt"
    backslash_zip = _make_zip([("tunnel-client", b"ok"), (bs_info, b"evil")])
    with pytest.raises(TunnelInstallError, match="反斜杠"):
        _run_bad_zip(backslash_zip, tmp_path / "d3")

    # 4. Symlink entry via UNIX external_attr
    sym_info = zipfile.ZipInfo("tunnel-client")
    sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
    symlink_zip = _make_zip([(sym_info, b"/bin/sh")])
    with pytest.raises(TunnelInstallError, match="符号链接"):
        _run_bad_zip(symlink_zip, tmp_path / "d4")

    # 5. Duplicate target member
    dup_zip = _make_zip([("tunnel-client", b"first"), ("./tunnel-client", b"second")])
    with pytest.raises(TunnelInstallError, match="重复"):
        _run_bad_zip(dup_zip, tmp_path / "d5")

    # 6. Oversized extracted payload (> NATIVE_MAX_EXTRACTED_BYTES)
    monkeypatch.setattr(tunnel_mod, "NATIVE_MAX_EXTRACTED_BYTES", 64)
    big_zip = _make_zip([("tunnel-client", b"A" * 128)])
    with pytest.raises(TunnelInstallError, match="超出上限"):
        _run_bad_zip(big_zip, tmp_path / "d6")


def test_find_tunnel_client_precedence_and_excludes_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_name = "tunnel-client.exe" if os.name == "nt" else "tunnel-client"

    def _mk_exec(path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"#!/bin/sh\n")
        if os.name == "posix":
            path.chmod(0o755)
        return path

    data_dir = tmp_path / "data"
    explicit_bin = _mk_exec(tmp_path / "custom" / bin_name)
    versioned_bin = _mk_exec(data_dir / "bin" / TUNNEL_VERSION / bin_name)
    flat_bin = _mk_exec(data_dir / "bin" / bin_name)

    assert find_tunnel_client(data_dir, explicit=explicit_bin) == explicit_bin
    assert find_tunnel_client(data_dir) == versioned_bin

    versioned_bin.unlink()
    assert find_tunnel_client(data_dir) == flat_bin

    # Remove managed copies and ensure CWD hijack via shutil.which is rejected
    flat_bin.unlink()
    cwd_dir = tmp_path / "workdir"
    cwd_dir.mkdir()
    cwd_hijack = _mk_exec(cwd_dir / bin_name)
    monkeypatch.chdir(cwd_dir)
    monkeypatch.setattr(tunnel_mod, "_TRUSTED_POSIX_PATHS", ())
    monkeypatch.setattr(tunnel_mod.shutil, "which", lambda _name: str(cwd_hijack))
    assert find_tunnel_client(data_dir) is None

    # A trusted system binary outside CWD is accepted
    trusted_bin = _mk_exec(tmp_path / "trusted_sys" / bin_name)
    monkeypatch.setattr(tunnel_mod.shutil, "which", lambda _name: str(trusted_bin))
    assert find_tunnel_client(data_dir) == trusted_bin


def test_render_tunnel_profile_spaces_cjk_and_windows_paths() -> None:
    mac_yaml = render_tunnel_profile(
        tunnel_id="tunnel_01abc",
        mcp_url="http://127.0.0.1:8000/mcp/",
        openai_key_path=PurePosixPath(
            "/Users/张三/Library/Application Support/let-dot-watch/secrets/openai.key"
        ),
        mcp_key_path=PurePosixPath(
            "/Users/张三/Library/Application Support/let-dot-watch/secrets/mcp.key"
        ),
        health_addr="127.0.0.1:8080",
    )
    assert 'tunnel-id: "tunnel_01abc"' in mac_yaml
    assert (
        'api-key: "file:/Users/张三/Library/Application Support/let-dot-watch/secrets/openai.key"'
        in mac_yaml
    )
    assert (
        'X-API-Key: "file:/Users/张三/Library/Application Support/let-dot-watch/secrets/mcp.key"'
        in mac_yaml
    )
    assert 'oauth-discovery: "disabled"' in mac_yaml
    assert 'listen-addr: "127.0.0.1:8080"' in mac_yaml

    win_yaml = render_tunnel_profile(
        tunnel_id="tunnel_win99",
        mcp_url="http://127.0.0.1:8000/mcp/",
        openai_key_path=PureWindowsPath(
            r"C:\Users\张三\AppData\Local\let-dot-watch\secrets\openai.key"
        ),
        mcp_key_path=PureWindowsPath(
            r"C:\Users\张三\AppData\Local\let-dot-watch\secrets\mcp.key"
        ),
        health_addr="127.0.0.1:8080",
    )
    # Backslashes must be JSON-escaped inside YAML double-quoted scalars
    assert r"file:C:\\Users\\张三\\AppData\\Local\\let-dot-watch\\secrets\\openai.key" in win_yaml
    assert r"file:C:\\Users\\张三\\AppData\\Local\\let-dot-watch\\secrets\\mcp.key" in win_yaml

    with pytest.raises(ValueError):
        render_tunnel_profile(
            tunnel_id="bad\nid",
            mcp_url="http://127.0.0.1:8000/mcp/",
            openai_key_path=Path("/tmp/a"),
            mcp_key_path=Path("/tmp/b"),
            health_addr="127.0.0.1:8080",
        )


async def test_probe_tunnel_health_disables_trust_env_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_kwargs: dict[str, Any] = {}
    orig_async_client = httpx.AsyncClient

    def _spy_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        captured_kwargs.update(kwargs)
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _spy_client)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")

    res = await probe_tunnel_health(
        "http://127.0.0.1:8080",
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, text="ok")),
    )
    assert res.ok and res.status == "ready"
    assert captured_kwargs["trust_env"] is False


def test_write_secret_file_windows_safe_without_fchmod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delattr(os, "fchmod", raising=False)
    target = tmp_path / "secrets" / "tunnel.env"
    write_secret_file(target, "CONTROL_PLANE_TUNNEL_ID=tunnel_test\n")
    assert target.read_text(encoding="utf-8") == "CONTROL_PLANE_TUNNEL_ID=tunnel_test\n"
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600


# --------------------------------------------------------------------------------------
# 2. macOS LaunchAgent service manager
# --------------------------------------------------------------------------------------
def test_launchd_plist_rendering_spaces_cjk_and_zero_secrets(tmp_path: Path) -> None:
    data_dir = tmp_path / "Library" / "Application Support" / "张三 let-dot-watch"
    secrets_dir = data_dir / "secrets"
    secrets_dir.mkdir(parents=True)
    openai_secret = "sk-live-super-secret-openai-value-999"
    mcp_secret = "let_dot_watch_mcp_super_secret_888"
    (secrets_dir / "openai.key").write_text(openai_secret, encoding="utf-8")
    (secrets_dir / "mcp.key").write_text(mcp_secret, encoding="utf-8")
    write_secret_file(
        secrets_dir / TUNNEL_ENV_FILENAME,
        render_tunnel_env(tunnel_id="tunnel_mac_001", mcp_url="http://127.0.0.1:8123/mcp/"),
    )

    spec = ServiceSpec(
        data_dir=data_dir,
        let_dot_watch_bin=tmp_path / "My Tools" / "let-dot-watch",
        host="127.0.0.1",
        port=8123,
        with_tunnel=True,
        tunnel_bin=data_dir / "bin" / TUNNEL_VERSION / "tunnel-client",
        tunnel_health_port=8081,
    )

    server_raw = render_server_plist(spec)
    server_plist = plistlib.loads(server_raw)
    assert server_plist["Label"] == SERVER_LABEL
    assert server_plist["ProgramArguments"] == [
        str(spec.let_dot_watch_bin),
        "serve",
        "--host",
        "127.0.0.1",
        "--port",
        "8123",
    ]
    assert server_plist["RunAtLoad"] is True
    assert server_plist["KeepAlive"] == {"SuccessfulExit": False}
    assert server_plist["ThrottleInterval"] == 10
    assert server_plist["EnvironmentVariables"]["LET_DOT_WATCH_DATA_DIR"] == str(data_dir)
    assert server_plist["EnvironmentVariables"]["PYTHONUNBUFFERED"] == "1"
    assert "/opt/homebrew/bin" in server_plist["EnvironmentVariables"]["PATH"]
    assert server_plist["StandardOutPath"] == str(data_dir / "logs" / "server.out.log")
    assert server_plist["StandardErrorPath"] == str(data_dir / "logs" / "server.err.log")

    tunnel_raw = render_tunnel_plist(spec)
    tunnel_text = tunnel_raw.decode("utf-8")
    assert openai_secret not in tunnel_text
    assert mcp_secret not in tunnel_text

    tunnel_plist = plistlib.loads(tunnel_raw)
    assert tunnel_plist["Label"] == TUNNEL_LABEL
    assert tunnel_plist["ProgramArguments"] == [
        str(spec.tunnel_bin),
        "run",
        f"--control-plane.api-key=file:{secrets_dir / 'openai.key'}",
    ]
    env = tunnel_plist["EnvironmentVariables"]
    assert env["CONTROL_PLANE_TUNNEL_ID"] == "tunnel_mac_001"
    assert env["MCP_SERVER_URL"] == "http://127.0.0.1:8123/mcp/"
    assert env["MCP_OAUTH_DISCOVERY"] == "disabled"
    assert env["MCP_EXTRA_HEADERS"] == f"X-API-Key: file:{secrets_dir / 'mcp.key'}"
    assert env["HEALTH_LISTEN_ADDR"] == "127.0.0.1:8081"


def test_launchd_service_manager_lifecycle_mocked_launchctl(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def _runner(cmd: Any) -> CommandResult:
        argv = list(cmd)
        calls.append(argv)
        if argv[:2] == ["launchctl", "print"]:
            return CommandResult(0, stdout="state = running\n\tpid = 4242\n")
        return CommandResult(0)

    agents_dir = tmp_path / "LaunchAgents"
    mgr = LaunchdServiceManager(agents_dir=agents_dir, runner=_runner, uid=501)
    assert isinstance(mgr, ServiceManager)

    spec = ServiceSpec(
        data_dir=tmp_path / "data",
        let_dot_watch_bin=Path("/usr/local/bin/let-dot-watch"),
        with_tunnel=True,
    )

    written = mgr.install(spec)
    assert [p.name for p in written] == [f"{SERVER_LABEL}.plist", f"{TUNNEL_LABEL}.plist"]
    assert all(p.is_file() for p in written)

    mgr.start(spec)
    assert ["launchctl", "bootstrap", "gui/501", str(agents_dir / f"{SERVER_LABEL}.plist")] in calls
    assert ["launchctl", "bootstrap", "gui/501", str(agents_dir / f"{TUNNEL_LABEL}.plist")] in calls

    st = mgr.status(spec)
    assert st.backend == "launchd"
    assert st.installed and st.running
    assert st.tunnel_installed and st.tunnel_running
    assert st.to_dict()["server_label"] == SERVER_LABEL

    mgr.restart(spec)
    assert ["launchctl", "kickstart", "-k", f"gui/501/{SERVER_LABEL}"] in calls
    assert ["launchctl", "kickstart", "-k", f"gui/501/{TUNNEL_LABEL}"] in calls

    mgr.stop(spec)
    assert ["launchctl", "bootout", f"gui/501/{TUNNEL_LABEL}"] in calls
    assert ["launchctl", "bootout", f"gui/501/{SERVER_LABEL}"] in calls

    # Already-bootstrapped start falls back to kickstart -k
    kick_calls: list[list[str]] = []

    def _already_loaded_runner(cmd: Any) -> CommandResult:
        argv = list(cmd)
        kick_calls.append(argv)
        if argv[:2] == ["launchctl", "bootstrap"]:
            return CommandResult(5, stderr="Bootstrap failed: 5: Input/output error")
        return CommandResult(0, stdout="state = running\n")

    mgr_kick = LaunchdServiceManager(agents_dir=agents_dir, runner=_already_loaded_runner, uid=501)
    mgr_kick.start(spec)
    assert ["launchctl", "kickstart", "-k", f"gui/501/{SERVER_LABEL}"] in kick_calls

    removed = mgr.uninstall(spec)
    assert len(removed) == 2
    assert not (agents_dir / f"{SERVER_LABEL}.plist").exists()
    assert not (agents_dir / f"{TUNNEL_LABEL}.plist").exists()


# --------------------------------------------------------------------------------------
# 3. Windows Task Scheduler service manager
# --------------------------------------------------------------------------------------
def test_windows_task_xml_and_launcher_ps1_spaces_cjk_and_zero_secrets(tmp_path: Path) -> None:
    data_dir = tmp_path / "Users" / "张三's Folder" / "AppData" / "Local" / "let-dot-watch"
    secrets_dir = data_dir / "secrets"
    secrets_dir.mkdir(parents=True)
    openai_secret = "sk-win-secret-never-embed"
    mcp_secret = "mcp-win-secret-never-embed"
    (secrets_dir / "openai.key").write_text(openai_secret, encoding="utf-8")
    (secrets_dir / "mcp.key").write_text(mcp_secret, encoding="utf-8")

    spec = ServiceSpec(
        data_dir=data_dir,
        let_dot_watch_bin=data_dir / "bin" / "let-dot-watch.exe",
        host="127.0.0.1",
        port=8000,
        with_tunnel=True,
        tunnel_bin=data_dir / "bin" / TUNNEL_VERSION / "tunnel-client.exe",
    )

    server_ps1 = render_windows_launcher_ps1(spec, role="server")
    assert "$env:LET_DOT_WATCH_DATA_DIR =" in server_ps1
    assert "张三''s Folder" in server_ps1  # PowerShell single-quote escaping
    assert "'serve' '--host' '127.0.0.1' '--port' '8000'" in server_ps1

    tunnel_ps1 = render_windows_launcher_ps1(spec, role="tunnel")
    assert openai_secret not in tunnel_ps1
    assert mcp_secret not in tunnel_ps1
    assert "CONTROL_PLANE_TUNNEL_ID" in tunnel_ps1
    assert "--control-plane.api-key=file:" in tunnel_ps1
    assert "X-API-Key: file:" in tunnel_ps1

    launcher_script = data_dir / "bin" / "run-server.ps1"
    xml_text = render_task_xml(
        spec,
        role="server",
        launcher_script=launcher_script,
        user_id=r"DESKTOP\张三",
    )
    root = ET.fromstring(xml_text)
    ns = {"t": TASK_XML_NAMESPACE}
    assert root.tag == f"{{{TASK_XML_NAMESPACE}}}Task"
    assert root.attrib["version"] == "1.2"
    assert root.findtext("t:RegistrationInfo/t:URI", namespaces=ns) == SERVER_TASK
    assert root.findtext("t:Triggers/t:LogonTrigger/t:Enabled", namespaces=ns) == "true"
    assert root.findtext("t:Principals/t:Principal/t:LogonType", namespaces=ns) == "InteractiveToken"
    assert root.findtext("t:Principals/t:Principal/t:RunLevel", namespaces=ns) == "LeastPrivilege"
    assert root.findtext("t:Settings/t:ExecutionTimeLimit", namespaces=ns) == "PT0S"
    assert root.findtext("t:Settings/t:DisallowStartIfOnBatteries", namespaces=ns) == "false"
    assert root.findtext("t:Settings/t:StopIfGoingOnBatteries", namespaces=ns) == "false"
    assert root.findtext("t:Settings/t:MultipleInstancesPolicy", namespaces=ns) == "IgnoreNew"
    assert root.findtext("t:Settings/t:StartWhenAvailable", namespaces=ns) == "true"
    assert root.findtext("t:Settings/t:Hidden", namespaces=ns) == "true"
    assert root.findtext("t:Settings/t:RestartOnFailure/t:Interval", namespaces=ns) == "PT1M"
    assert root.findtext("t:Settings/t:RestartOnFailure/t:Count", namespaces=ns) == "999"
    assert root.findtext("t:Actions/t:Exec/t:Command", namespaces=ns) == "powershell.exe"
    args_text = root.findtext("t:Actions/t:Exec/t:Arguments", namespaces=ns) or ""
    assert "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File" in args_text
    assert f'"{launcher_script}"' in args_text


@pytest.mark.skipif(sys.platform != "win32", reason="Uses Windows PowerShell 5.1")
@pytest.mark.parametrize("exit_code", [0, 23])
def test_windows_launcher_preserves_native_exit_after_stderr(tmp_path: Path, exit_code: int) -> None:
    # Python receives 'serve' as its script argument. Exercise the generated
    # launcher without registering a task or starting a listener.
    spec = ServiceSpec(data_dir=tmp_path / "中文 目录", let_dot_watch_bin=Path(sys.executable))
    (tmp_path / "serve").write_text(
        "import sys, pathlib\n"
        "print('server starting', file=sys.stderr, flush=True)\n"
        "pathlib.Path('reached').touch()\n"
        f"sys.exit({exit_code})\n",
        encoding="utf-8",
    )
    launcher = tmp_path / "server.ps1"
    launcher.write_text(render_windows_launcher_ps1(spec, role="server"), encoding="utf-8-sig")
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(launcher)],
        cwd=tmp_path,
        timeout=30,
        capture_output=True,
    )
    assert result.returncode == exit_code
    assert (tmp_path / "reached").is_file()
    assert (spec.effective_log_dir / "server.log").stat().st_size > 0


def test_windows_task_service_manager_lifecycle_mocked_schtasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []
    sid = "S-1-5-21-123-456-789-1001"
    monkeypatch.setattr("let_dot_watch.service.windows_task.windows_current_user_sid", lambda: sid)

    def _runner(cmd: Any) -> CommandResult:
        argv = list(cmd)
        calls.append(argv)
        if "/Query" in argv:
            if SERVER_TASK in argv:
                return CommandResult(0, stdout="TaskName: \\let-dot-watch\\Server\nStatus: Running\n")
            if TUNNEL_TASK in argv:
                return CommandResult(0, stdout="任务名: \\let-dot-watch\\Tunnel\n状态: 正在运行\n")
        return CommandResult(0)

    mgr = WindowsTaskServiceManager(runner=_runner)
    assert isinstance(mgr, ServiceManager)

    spec = ServiceSpec(
        data_dir=tmp_path / "Local Data" / "测试",
        let_dot_watch_bin=tmp_path / "let-dot-watch.exe",
        with_tunnel=True,
    )

    written = mgr.install(spec)
    assert len(written) == 4
    assert any(c[:4] == ["schtasks.exe", "/Create", "/TN", SERVER_TASK] for c in calls)
    assert any(c[:4] == ["schtasks.exe", "/Create", "/TN", TUNNEL_TASK] for c in calls)
    ns = {"t": TASK_XML_NAMESPACE}
    for task in ("server", "tunnel"):
        task_bytes = (spec.data_dir / "bin" / f"{task}-task.xml").read_bytes()
        assert task_bytes.startswith(codecs.BOM_UTF16_LE)
        assert 'encoding="UTF-16"' in task_bytes.decode("utf-16").splitlines()[0]
        xml = ET.fromstring(task_bytes)
        launcher = (spec.data_dir / "bin" / f"run-{task}.ps1").read_bytes()
        assert launcher.startswith(codecs.BOM_UTF8)
        assert str(spec.data_dir) in launcher.decode("utf-8-sig")
        assert xml.findtext("t:Principals/t:Principal/t:UserId", namespaces=ns) == sid
        assert xml.findtext("t:Triggers/t:LogonTrigger/t:UserId", namespaces=ns) == sid

    mgr.start(spec)
    assert ["schtasks.exe", "/Run", "/TN", SERVER_TASK] in calls
    assert ["schtasks.exe", "/Run", "/TN", TUNNEL_TASK] in calls

    st = mgr.status(spec)
    assert st.backend == "windows_task"
    assert st.installed and st.running
    assert st.tunnel_installed and st.tunnel_running
    assert st.server_label == SERVER_TASK
    assert st.tunnel_label == TUNNEL_TASK

    mgr.restart(spec)
    assert ["schtasks.exe", "/End", "/TN", SERVER_TASK] in calls
    assert ["schtasks.exe", "/End", "/TN", TUNNEL_TASK] in calls

    removed = mgr.uninstall(spec)
    assert len(removed) == 4
    assert ["schtasks.exe", "/Delete", "/TN", SERVER_TASK, "/F"] in calls
    assert ["schtasks.exe", "/Delete", "/TN", TUNNEL_TASK, "/F"] in calls


# --------------------------------------------------------------------------------------
# 4. Linux systemd --user service manager & systemd.py compatibility
# --------------------------------------------------------------------------------------
def test_systemd_system_and_user_unit_rendering() -> None:
    # Existing system units remain backward compatible
    sys_opts = UnitOptions(
        let_dot_watch_bin=Path("/usr/local/bin/let-dot-watch"),
        data_dir=Path("/data"),
        host="127.0.0.1",
        port=8000,
    )
    sys_server = render_let_dot_watch_unit(sys_opts)
    sys_tunnel = render_tunnel_unit(sys_opts)
    assert "User=let-dot-watch" in sys_server
    assert "WantedBy=multi-user.target" in sys_server
    assert "ProtectHome=yes" in sys_tunnel

    # User units quote arguments, but single-path settings must start with a slash.
    user_opts = UnitOptions(
        let_dot_watch_bin=Path("/home/user/My Tools/let-dot-watch"),
        data_dir=Path("/home/user/.local/share/我的 let-dot-watch"),
        host="127.0.0.1",
        port=8000,
        tunnel_bin=Path("/home/user/.local/share/我的 let-dot-watch/bin/tunnel-client"),
    )
    user_server = render_user_let_dot_watch_unit(user_opts)
    user_tunnel = render_user_tunnel_unit(user_opts)

    for text in (user_server, user_tunnel):
        assert "User=" not in text
        assert "Group=" not in text
        assert "ProtectHome=" not in text
        assert "WantedBy=default.target" in text
        assert "CONTROL_PLANE_API_KEY=" not in text
        assert "WorkingDirectory=/home/user/.local/share/我的 let-dot-watch" in text.splitlines()

    assert '"/home/user/My Tools/let-dot-watch"' in user_server
    assert 'Environment="LET_DOT_WATCH_DATA_DIR=/home/user/.local/share/我的 let-dot-watch"' in user_server
    assert (
        "EnvironmentFile=/home/user/.local/share/我的 let-dot-watch/secrets/tunnel.env"
        in user_tunnel.splitlines()
    )
    assert (
        '"--control-plane.api-key=file:/home/user/.local/share/我的 let-dot-watch/secrets/openai.key"'
        in user_tunnel
    )


def test_systemd_user_service_manager_lifecycle_mocked_systemctl(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def _runner(cmd: Any) -> CommandResult:
        argv = list(cmd)
        calls.append(argv)
        if argv[:3] == ["systemctl", "--user", "is-active"]:
            if argv[3] == LET_DOT_WATCH_UNIT:
                return CommandResult(0, stdout="active\n")
            return CommandResult(3, stdout="inactive\n")
        return CommandResult(0)

    units_dir = tmp_path / "systemd-user"
    mgr = SystemdUserServiceManager(units_dir=units_dir, runner=_runner)
    assert isinstance(mgr, ServiceManager)

    spec = ServiceSpec(
        data_dir=tmp_path / "user data",
        let_dot_watch_bin=Path("/home/u/.local/bin/let-dot-watch"),
        with_tunnel=True,
    )

    written = mgr.install(spec)
    assert [p.name for p in written] == [LET_DOT_WATCH_UNIT, TUNNEL_UNIT]
    assert ["systemctl", "--user", "daemon-reload"] in calls
    assert ["systemctl", "--user", "enable", LET_DOT_WATCH_UNIT, TUNNEL_UNIT] in calls
    assert "User=" not in (units_dir / LET_DOT_WATCH_UNIT).read_text(encoding="utf-8")
    assert "WantedBy=default.target" in (units_dir / TUNNEL_UNIT).read_text(encoding="utf-8")

    mgr.start(spec)
    assert ["systemctl", "--user", "start", LET_DOT_WATCH_UNIT, TUNNEL_UNIT] in calls

    st = mgr.status(spec)
    assert st.backend == "systemd_user"
    assert st.installed and st.running
    assert st.tunnel_installed and not st.tunnel_running

    mgr.restart(spec)
    assert ["systemctl", "--user", "restart", LET_DOT_WATCH_UNIT, TUNNEL_UNIT] in calls

    mgr.stop(spec)
    assert ["systemctl", "--user", "stop", TUNNEL_UNIT, LET_DOT_WATCH_UNIT] in calls

    removed = mgr.uninstall(spec)
    assert len(removed) == 2
    assert ["systemctl", "--user", "disable", "--now", TUNNEL_UNIT, LET_DOT_WATCH_UNIT] in calls
    assert not (units_dir / LET_DOT_WATCH_UNIT).exists()
    assert not (units_dir / TUNNEL_UNIT).exists()


# --------------------------------------------------------------------------------------
# 5. Platform dispatcher
# --------------------------------------------------------------------------------------
def test_get_service_manager_dispatch() -> None:
    assert isinstance(get_service_manager("darwin"), LaunchdServiceManager)
    assert isinstance(get_service_manager("win32"), WindowsTaskServiceManager)
    assert isinstance(get_service_manager("linux"), SystemdUserServiceManager)
    with pytest.raises(ServiceError):
        get_service_manager("solaris")
