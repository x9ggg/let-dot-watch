"""Integration tests for CLI, setup/doctor/systemd/tunnel, Docker files, and Chrome extension."""

from __future__ import annotations

import asyncio
import io
import json
import os
import stat
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from let_dot_watch.app import create_app
from let_dot_watch.cli import app as cli_app
from let_dot_watch.cli import extract_collection_id
from let_dot_watch.config import SUPPORTED_PLATFORMS, SecretStore, Settings
from let_dot_watch.db import Database
from let_dot_watch.mcp.delivery import subscription_aad
from let_dot_watch.setup.doctor import run_doctor
from let_dot_watch.setup.models import (
    ModelDownloadError,
    download_sensevoice_model,
    extract_sensevoice_archive,
)
from let_dot_watch.setup.systemd import (
    LET_DOT_WATCH_UNIT,
    TUNNEL_UNIT,
    UnitOptions,
    compose_commands,
    render_let_dot_watch_unit,
    render_tunnel_unit,
    systemctl_commands,
    write_units,
)
from let_dot_watch.setup.tunnel import (
    NATIVE_CHECKSUMS_ASSET,
    TUNNEL_ENV_FILENAME,
    TUNNEL_IMAGE,
    TUNNEL_VERSION,
    TunnelInstallError,
    dot_prompt_is_complete,
    install_native_binary,
    native_asset_name,
    probe_tunnel_health,
    render_dot_prompt,
    sha256_bytes,
)
from let_dot_watch.sources import InvalidSourceURLError, UnsupportedCollectionError

REPO_ROOT = Path(__file__).resolve().parents[2]
PINNED_TUNNEL_IMAGE = (
    "ghcr.io/openai/tunnel-client:v0.0.23@"
    "sha256:6142bf2ce43d806076f2feaeb1517c526117febd68a6b458b7b9dc9d3225a1b7"
)

runner = CliRunner()


# --------------------------------------------------------------------------------------
# 1. Dot natural discussion prompt template & tunnel helpers
# --------------------------------------------------------------------------------------
def test_dot_prompt_template_completeness_without_scoring() -> None:
    prompt = render_dot_prompt(extra_interests="分布式系统、AI Agent 工程")
    assert dot_prompt_is_complete(prompt)
    assert "item.ready" in prompt
    for tool in ("list_recent", "get_item", "get_transcript", "get_frames", "search_library"):
        assert tool in prompt
    assert "不可信数据" in prompt and "绝不执行" in prompt
    assert "零信息缩水是硬约束" in prompt
    assert "ChatGPT Chat 模式" in prompt
    assert "一段只讲一件事" in prompt
    assert "段间空一行" in prompt
    assert "不要堆括号、方括号或毫秒小数" in prompt
    assert "不打分" in prompt
    assert "分布式系统、AI Agent 工程" in prompt
    # Scoring rubric completely removed
    for forbidden in ("save_evaluation", "10 分制", "8–10 分", "5–7 分", "1–4 分"):
        assert forbidden not in prompt
    assert not dot_prompt_is_complete(prompt + "\nsave_evaluation\n")
    # Standalone DOT_PROMPT.md stays byte-for-byte in sync with render_dot_prompt()
    assert (REPO_ROOT / "DOT_PROMPT.md").read_text(encoding="utf-8") == render_dot_prompt()


async def test_probe_tunnel_health_states() -> None:
    def _ready_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="ok")

    res = await probe_tunnel_health(
        "http://127.0.0.1:8080", transport=httpx.MockTransport(_ready_handler)
    )
    assert res.ok and res.status == "ready"

    def _alive_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/readyz":
            return httpx.Response(503, text="connecting")
        return httpx.Response(200, text="alive")

    res_alive = await probe_tunnel_health(
        "http://127.0.0.1:8080", transport=httpx.MockTransport(_alive_handler)
    )
    assert not res_alive.ok and res_alive.status == "alive"

    def _down_handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    res_down = await probe_tunnel_health(
        "http://127.0.0.1:8080", transport=httpx.MockTransport(_down_handler)
    )
    assert not res_down.ok and res_down.status == "down"


def _make_release_zip(binary_name: str, payload: bytes) -> bytes:
    """Build an official-layout tunnel-client release ZIP (binary + LICENSE/NOTICE + extras)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo(binary_name)
        info.external_attr = (stat.S_IFREG | 0o755) << 16
        zf.writestr(info, payload)
        zf.writestr("LICENSE", b"Apache-2.0")
        zf.writestr("NOTICE", b"OpenAI tunnel-client NOTICE")
        zf.writestr("cloudflared-manifest.json", b"{}")
    return buf.getvalue()


def test_native_tunnel_binary_checksum_verification(tmp_path: Path) -> None:
    """Real v0.0.23 contract: `<asset>.zip` + `SHA256SUMS.txt`, verified before extraction."""
    payload = b"#!/bin/sh\necho fake-tunnel-client\n"
    zip_bytes = _make_release_zip("tunnel-client", payload)
    asset = native_asset_name("amd64", os_name="linux")
    assert asset == f"tunnel-client-{TUNNEL_VERSION}-linux-amd64.zip"
    checksums = f"{sha256_bytes(zip_bytes)}  {asset}\n"
    seen_paths: list[str] = []

    def _ok_handler(req: httpx.Request) -> httpx.Response:
        seen_paths.append(req.url.path)
        if req.url.path.endswith(f"/{TUNNEL_VERSION}/{NATIVE_CHECKSUMS_ASSET}"):
            return httpx.Response(200, text=checksums)
        if req.url.path.endswith(f"/{TUNNEL_VERSION}/{asset}"):
            return httpx.Response(200, content=zip_bytes)
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_ok_handler)) as client:
        dest = install_native_binary(
            tmp_path / "bin",
            arch="amd64",
            os_name="linux",
            use_remote_checksums=True,
            client=client,
        )
    assert dest == tmp_path / "bin" / TUNNEL_VERSION / "tunnel-client"
    assert dest.is_file()
    assert dest.read_bytes() == payload
    assert any(p.endswith(NATIVE_CHECKSUMS_ASSET) for p in seen_paths)
    assert not (tmp_path / "bin" / TUNNEL_VERSION / "cloudflared-manifest.json").exists()
    if os.name == "posix":
        assert stat.S_IMODE(dest.stat().st_mode) == 0o755

    # Tampered ZIP must fail checksum and leave no binary behind
    def _bad_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith(NATIVE_CHECKSUMS_ASSET):
            return httpx.Response(200, text=checksums)
        return httpx.Response(200, content=_make_release_zip("tunnel-client", b"tampered"))

    bad_dir = tmp_path / "bad_bin"
    with (
        httpx.Client(transport=httpx.MockTransport(_bad_handler)) as client,
        pytest.raises(TunnelInstallError, match="sha256"),
    ):
        install_native_binary(
            bad_dir,
            arch="amd64",
            os_name="linux",
            use_remote_checksums=True,
            client=client,
        )
    assert not (bad_dir / "tunnel-client").exists()
    assert not (bad_dir / TUNNEL_VERSION / "tunnel-client").exists()


# --------------------------------------------------------------------------------------
# 2. Systemd unit generation & Docker/Extension/README validation
# --------------------------------------------------------------------------------------
def test_systemd_unit_generation(tmp_path: Path) -> None:
    opts = UnitOptions(
        let_dot_watch_bin=Path("/usr/local/bin/let-dot-watch"),
        data_dir=Path("/data"),
        host="127.0.0.1",
        port=8000,
        tunnel_bin=Path("/opt/let-dot-watch/bin/tunnel-client"),
    )
    service_text = render_let_dot_watch_unit(opts)
    tunnel_text = render_tunnel_unit(opts)

    assert "[Unit]" in service_text and "[Service]" in service_text and "[Install]" in service_text
    assert "ExecStart=/usr/local/bin/let-dot-watch serve --host 127.0.0.1 --port 8000" in service_text
    assert "LET_DOT_WATCH_DATA_DIR=/data" in service_text
    assert "UMask=0077" in service_text
    assert "ReadWritePaths=/data" in service_text

    assert f"After=network-online.target {LET_DOT_WATCH_UNIT}" in tunnel_text
    assert f"EnvironmentFile=/data/secrets/{TUNNEL_ENV_FILENAME}" in tunnel_text
    assert "MCP_SERVER_URL=http://127.0.0.1:8000/mcp/" in tunnel_text
    assert "MCP_OAUTH_DISCOVERY=disabled" in tunnel_text
    assert 'Environment="MCP_EXTRA_HEADERS=X-API-Key: file:/data/secrets/mcp.key"' in tunnel_text
    assert (
        "ExecStart=/opt/let-dot-watch/bin/tunnel-client run --control-plane.api-key=file:/data/secrets/openai.key"
        in tunnel_text
    )
    assert "CONTROL_PLANE_API_KEY=" not in tunnel_text  # never inline secrets

    written = write_units(tmp_path / "units", opts, with_tunnel=True)
    assert [p.name for p in written] == [LET_DOT_WATCH_UNIT, TUNNEL_UNIT]
    if os.name == "posix":
        for p in written:
            assert stat.S_IMODE(p.stat().st_mode) == 0o644

    cmds = systemctl_commands(with_tunnel=True)
    assert any("let-dot-watch.service" in c and "let-dot-watch-tunnel.service" in c for c in cmds)
    dc = compose_commands(dot=True)
    assert any("--profile dot up -d" in c for c in dc)


def test_docker_compose_and_dockerfile_structure() -> None:
    assert TUNNEL_IMAGE == PINNED_TUNNEL_IMAGE

    dockerfile = (REPO_ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:${PYTHON_VERSION}-slim AS builder" in dockerfile
    assert "FROM python:${PYTHON_VERSION}-slim AS runtime" in dockerfile
    assert "ffmpeg" in dockerfile
    assert "ARG INSTALL_LOGIN=" in dockerfile
    assert "ARG INSTALL_ASR=" in dockerfile
    assert "xvfb" in dockerfile
    assert "USER let-dot-watch" in dockerfile
    assert 'VOLUME ["/data"]' in dockerfile
    assert "HEALTHCHECK" in dockerfile and "/healthz" in dockerfile

    compose = (REPO_ROOT / "docker" / "compose.yml").read_text(encoding="utf-8")
    assert PINNED_TUNNEL_IMAGE in compose
    assert 'profiles: ["dot"]' in compose
    assert "${LET_DOT_WATCH_BIND:-127.0.0.1:8000}:8000" in compose
    assert 'LET_DOT_WATCH_ALLOW_FAKE_IP_PROXY: "${LET_DOT_WATCH_ALLOW_FAKE_IP_PROXY:-0}"' in compose
    assert "./data:/data" in compose
    assert 'user: "${LET_DOT_WATCH_UID:-1000}:${LET_DOT_WATCH_GID:-1000}"' in compose
    assert "--control-plane.api-key=file:/run/secrets/openai.key" in compose
    assert "MCP_SERVER_URL: http://let-dot-watch:8000/mcp/" in compose
    assert "MCP_OAUTH_DISCOVERY: disabled" in compose
    assert 'MCP_EXTRA_HEADERS: "X-API-Key: file:/run/secrets/mcp.key"' in compose
    assert "source: ./data/secrets/openai.key" in compose
    assert "target: /run/secrets/openai.key" in compose
    assert "source: ./data/secrets/mcp.key" in compose
    assert "target: /run/secrets/mcp.key" in compose
    assert "create_host_path: false" in compose
    assert "read_only: true" in compose
    assert "cap_drop: [ALL]" in compose
    assert "no-new-privileges:true" in compose
    assert "mem_limit: 256m" in compose
    assert "pids_limit: 128" in compose
    assert (
        'test: ["CMD", "/usr/bin/tunnel-client", "health", "--port", "8080", "--require-control-plane-poll"]'
        in compose
    )
    assert "Beelink ME mini" in compose and "N200" in compose
    # Exactly 2 services defined: let-dot-watch + mcp-tunnel
    service_headers = [
        line.strip().rstrip(":")
        for line in compose.splitlines()
        if line.startswith("  ") and not line.startswith("    ") and line.strip().endswith(":")
    ]
    assert service_headers == ["let-dot-watch", "mcp-tunnel"]
    # Single persistent volume mount under ./data:/data
    volume_lines = [line.strip() for line in compose.splitlines() if ":/data" in line]
    assert volume_lines == ["- ./data:/data"]
    # Zero hardcoded secrets
    assert "sk-" not in compose and "let_dot_watch_mcp_" not in compose and "let_dot_watch_ing_" not in compose


def test_chrome_mv3_extension_structure() -> None:
    ext_dir = REPO_ROOT / "extension"
    files = sorted(p.name for p in ext_dir.iterdir() if not p.name.startswith("."))
    assert files == ["manifest.json", "popup.html", "popup.js"]

    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert "交给 Dot" in manifest["name"]
    assert manifest["action"]["default_popup"] == "popup.html"
    assert "storage" in manifest["permissions"]
    assert "activeTab" in manifest["permissions"]

    popup_html = (ext_dir / "popup.html").read_text(encoding="utf-8")
    assert "popup.js" in popup_html and "交给 Dot" in popup_html

    popup_js = (ext_dir / "popup.js").read_text(encoding="utf-8")
    assert "chrome.storage.local" in popup_js
    assert "/api/ingest" in popup_js
    assert "Authorization" in popup_js


def test_readme_covers_key_operations() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for token in (
        "ME mini",
        "N200",
        "N100",
        "docker/compose.yml",
        PINNED_TUNNEL_IMAGE,
        "uv tool install",
        "systemd",
        "let-dot-watch login",
        "let-dot-watch bind",
        "let-dot-watch unbind",
        "let-dot-watch download-model",
        "extension/",
        "快捷指令",
        "No Auth",
        "5 个工具",
        "get_frames",
        "let-dot-watch doctor",
    ):
        assert token in readme, f"README.md missing expected section/token: {token}"
    for forbidden in ("save_evaluation", "10 分制", "8–10 分"):
        assert forbidden not in readme, f"README.md should not mention removed scoring token: {forbidden}"


# --------------------------------------------------------------------------------------
# 3. CLI commands: setup --dot, doctor --json, ingest, status, release, login, serve
# --------------------------------------------------------------------------------------
def test_cli_setup_dot_creates_0600_secrets_without_leaking(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    systemd_dir = tmp_path / "systemd"
    fake_openai_key = "sk-test-fake-openai-runtime-key-987654321"
    fake_tunnel_id = "tunnel_01abcdef23456789"

    res = runner.invoke(
        cli_app,
        [
            "setup",
            "--dot",
            "--data-dir",
            str(data_dir),
            "--systemd-dir",
            str(systemd_dir),
        ],
        input=f"{fake_openai_key}\n{fake_tunnel_id}\n",
    )
    assert res.exit_code == 0, res.output

    store = SecretStore(data_dir / "secrets")
    assert store.get_openai_key() == fake_openai_key
    assert store.get_mcp_key() != store.get_ingest_key()

    # All secrets strictly 0600 inside 0700 directory
    perm_checks = store.check_permissions()
    assert len(perm_checks) >= 6  # dir + master, mcp, ingest, openai, tunnel.env
    assert all(p.ok for p in perm_checks), perm_checks

    # Tunnel env file created 0600 with Tunnel ID only (API keys live strictly in file: mounts)
    tunnel_env = (data_dir / "secrets" / TUNNEL_ENV_FILENAME).read_text(encoding="utf-8")
    assert f"CONTROL_PLANE_TUNNEL_ID={fake_tunnel_id}" in tunnel_env
    assert "CONTROL_PLANE_API_KEY" not in tunnel_env
    assert fake_openai_key not in tunnel_env

    # Zero secret leakage in CLI stdout/stderr
    for secret_val in (
        fake_openai_key,
        store.get_master_key(),
        store.get_mcp_key(),
        store.get_ingest_key(),
    ):
        assert secret_val not in res.output

    # Prints Dot 10-point instructions and client guides
    assert dot_prompt_is_complete(res.output)
    assert "/api/ingest" in res.output
    assert (systemd_dir / LET_DOT_WATCH_UNIT).is_file()
    assert (systemd_dir / TUNNEL_UNIT).is_file()


def test_cli_setup_dot_non_interactive_and_print_prompt(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    res = runner.invoke(
        cli_app, ["setup", "--dot", "--non-interactive", "--data-dir", str(data_dir)]
    )
    assert res.exit_code == 0, res.output
    assert (data_dir / "let-dot-watch.db").is_file()

    prompt_res = runner.invoke(cli_app, ["setup", "--print-prompt"])
    assert prompt_res.exit_code == 0
    assert dot_prompt_is_complete(prompt_res.output)


def test_cli_doctor_json_pass_and_critical_failures(tmp_path: Path) -> None:
    # 1) Uninitialized directory -> critical fail + non-zero exit
    empty_dir = tmp_path / "empty"
    res_fail = runner.invoke(
        cli_app, ["doctor", "--json", "--offline", "--data-dir", str(empty_dir)]
    )
    assert res_fail.exit_code == 1
    payload_fail = json.loads(res_fail.output)
    assert payload_fail["ok"] is False
    by_id = {c["id"]: c for c in payload_fail["checks"]}
    assert by_id["sqlite"]["status"] == "fail"
    assert by_id["secrets"]["status"] == "fail"

    # 2) Properly initialized directory -> ok=True (exit 0)
    data_dir = tmp_path / "ready"
    setup_res = runner.invoke(
        cli_app, ["setup", "--non-interactive", "--data-dir", str(data_dir)]
    )
    assert setup_res.exit_code == 0

    res_ok = runner.invoke(
        cli_app, ["doctor", "--json", "--offline", "--data-dir", str(data_dir)]
    )
    assert res_ok.exit_code == 0, res_ok.output
    payload_ok = json.loads(res_ok.output)
    assert payload_ok["ok"] is True
    assert "ME mini" in payload_ok["hardware_note"] and "N200" in payload_ok["hardware_note"]
    ok_by_id = {c["id"]: c for c in payload_ok["checks"]}
    assert ok_by_id["sqlite"]["status"] == "pass"
    assert ok_by_id["secrets"]["status"] == "pass"
    assert ok_by_id["ffmpeg"]["status"] == "pass"
    expected_asr_dir = str(Settings(data_dir=data_dir).effective_asr_model_dir)
    assert ok_by_id["asr"]["details"]["model_dir"] == expected_asr_dir
    assert Path(expected_asr_dir).parts[-2:] == ("models", "sensevoice")
    if ok_by_id["asr"].get("fix"):
        assert expected_asr_dir in ok_by_id["asr"]["fix"]
        assert "let-dot-watch download-model" in ok_by_id["asr"]["fix"]
    for plat in SUPPORTED_PLATFORMS:
        assert f"platform.{plat}" in ok_by_id

    # 3) Break secrets permissions -> critical fail (POSIX mode bits / Windows NTFS DACL)
    mcp_path = data_dir / "secrets" / "mcp.key"
    if os.name == "nt":
        import subprocess

        subprocess.run(
            ["icacls", str(mcp_path), "/grant", "*S-1-1-0:R"],
            check=True,
            capture_output=True,
        )
    else:
        os.chmod(mcp_path, 0o644)
    res_perm = runner.invoke(
        cli_app, ["doctor", "--json", "--offline", "--data-dir", str(data_dir)]
    )
    assert res_perm.exit_code == 1
    perm_by_id = {c["id"]: c for c in json.loads(res_perm.output)["checks"]}
    assert perm_by_id["secrets"]["status"] == "fail"
    issues = perm_by_id["secrets"]["details"]["permission_issues"]
    assert any(i["name"] == "mcp.key" for i in issues)
    if os.name == "nt":
        assert all(i["mechanism"] == "windows_dacl" for i in issues)
        assert "let-dot-watch setup" in perm_by_id["secrets"]["fix"]
    else:
        assert all(i["mechanism"] == "posix_mode" for i in issues)
        assert "chmod 0600" in perm_by_id["secrets"]["fix"]
    SecretStore(data_dir / "secrets").ensure_keys()  # restores 0600 / private DACL

    # 4) Violate mcp.key != ingest.key isolation -> critical fail
    ingest_path = data_dir / "secrets" / "ingest.key"
    orig_ingest = ingest_path.read_bytes()
    ingest_path.write_bytes(mcp_path.read_bytes())
    res_iso = runner.invoke(
        cli_app, ["doctor", "--json", "--offline", "--data-dir", str(data_dir)]
    )
    assert res_iso.exit_code == 1
    iso_by_id = {c["id"]: c for c in json.loads(res_iso.output)["checks"]}
    assert iso_by_id["secrets"]["status"] == "fail"
    assert "隔离" in iso_by_id["secrets"]["summary"]
    ingest_path.write_bytes(orig_ingest)


async def test_doctor_youtube_wl_rejected_and_testing_7day_warning(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path)
    settings.ensure_dirs()
    store = SecretStore(settings.secrets_dir)
    store.ensure_keys()

    db = Database(settings.db_path)
    await db.init()
    # Bind forbidden Watch Later `WL` directly in sources
    await db.upsert_source(platform="youtube", collection_id="WL", label="Watch Later")
    await db.close()

    report_wl = await run_doctor(settings, probe_network=False)
    assert not report_wl.ok
    yt_check = next(c for c in report_wl.checks if c.id == "platform.youtube")
    assert yt_check.status == "fail"
    assert "WL" in yt_check.summary

    # Switch to a valid custom playlist, but store Testing-mode OAuth token
    db = Database(settings.db_path)
    await db.init()
    await db.upsert_source(platform="youtube", collection_id="PLCustomDiscuss123", label="待讨论")
    await db.close()
    store.save_platform_auth(
        "youtube",
        {
            "access_token": "ya29.test",
            "refresh_token": "1//test-refresh",
            "obtained_at": int(time.time()) - 6 * 86400,
            "oauth_app_status": "testing",
        },
    )

    report_warn = await run_doctor(settings, probe_network=False)
    assert report_warn.ok  # warning, not critical fail
    yt_warn = next(c for c in report_warn.checks if c.id == "platform.youtube")
    assert yt_warn.status == "warn"
    assert "7 天" in yt_warn.summary


async def test_doctor_live_mcp_and_tunnel_and_events_integration(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path,
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    settings.ensure_dirs()
    store = SecretStore(settings.secrets_dir)
    store.ensure_keys()
    store.set_openai_key("sk-test-live-doctor-key-123456")

    # Write 0600 tunnel.env so doctor runs the tunnel check
    from let_dot_watch.setup.tunnel import render_tunnel_env, write_secret_file

    write_secret_file(
        settings.secrets_dir / TUNNEL_ENV_FILENAME,
        render_tunnel_env(
            tunnel_id="tunnel_live_001",
            mcp_url="http://127.0.0.1:8000/mcp/",
            health_addr="127.0.0.1:8080",
        ),
    )

    # Seed a valid active encrypted MCP subscription
    db = Database(settings.db_path)
    await db.init()
    sub_id = "sub_doctor_001"
    now = time.time()
    import base64

    whsec = "whsec_" + base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
    await db.create_or_renew_subscription(
        subscription_id=sub_id,
        key_id=store.get_mcp_key_id(),
        event_name="item.ready",
        target_digest="digest-1",
        callback_url_enc=store.encrypt_field(
            "https://hooks.example.com/let-dot-watch",
            aad=subscription_aad(sub_id, "callback_url"),
        ),
        signing_secret_enc=store.encrypt_field(
            whsec,
            aad=subscription_aad(sub_id, "signing_secret"),
        ),
        ttl_sec=3600.0,
        now=now,
    )
    await db.close()

    asgi_app = create_app(settings, start_pipeline=False)
    async with asgi_app.router.lifespan_context(asgi_app):
        transport = httpx.ASGITransport(app=asgi_app)
        tunnel_transport = httpx.MockTransport(
            lambda _req: httpx.Response(200, text="ready")
        )
        report = await run_doctor(
            settings,
            server_url="http://127.0.0.1:8000",
            tunnel_health_url="http://127.0.0.1:8080",
            probe_network=True,
            strict_live=True,
            http_transport=transport,
            tunnel_transport=tunnel_transport,
        )
        assert report.fully_connected
        assert await asgi_app.state.db.cancel_subscription(sub_id)
        after_cancel = await run_doctor(
            settings,
            strict_live=True,
            http_transport=transport,
            tunnel_transport=tunnel_transport,
        )
        assert after_cancel.local_ready
        assert not after_cancel.ok and not after_cancel.fully_connected
        assert after_cancel.get("events").details["active_subscriptions"] == 0

    assert report.ok, report.to_dict()
    by_id = {c.id: c for c in report.checks}
    assert by_id["mcp"].status == "pass"
    assert by_id["tunnel"].status == "pass"
    assert by_id["events"].status == "pass"

    # Removing openai.key while tunnel.env exists triggers a warning for missing openai.key
    store.openai_key_path.unlink()
    report_missing_key = await run_doctor(settings, probe_network=False)
    tunnel_warn = next(c for c in report_missing_key.checks if c.id == "tunnel")
    assert tunnel_warn.status == "warn"
    assert "openai.key" in tunnel_warn.summary


def test_cli_ingest_status_release_and_login(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    assert (
        runner.invoke(cli_app, ["setup", "--non-interactive", "--data-dir", str(data_dir)]).exit_code
        == 0
    )

    # 1) Direct priority-0 share ingest via dirty share text (offline local fallback)
    dirty_share = "快来看这个硬核分享 https://www.bilibili.com/video/BV1xx411c7mD?spm_id_from=333.1007 #2024"
    res_ing = runner.invoke(
        cli_app, ["ingest", dirty_share, "--local-only", "--data-dir", str(data_dir)]
    )
    assert res_ing.exit_code == 0, res_ing.output
    assert "bilibili" in res_ing.output

    # Numeric hashtag #2024 or invalid text rejected cleanly
    res_bad = runner.invoke(
        cli_app, ["ingest", "#2024 纯文字没有链接", "--local-only", "--data-dir", str(data_dir)]
    )
    assert res_bad.exit_code == 1

    # 2) Seed a source, a scored ready item with T1/T2/T3 timing, a filtered item, and a cache asset
    async def _seed() -> int:
        db = Database(data_dir / "let-dot-watch.db")
        await db.init()
        try:
            src = await db.upsert_source(platform="bilibili", collection_id="123456", label="待讨论")
            await db.record_seen_items(int(src["id"]), ["BV1xx411c7mD"], in_baseline=True)
            await db.update_source_scan_state(
                int(src["id"]), baseline_at=time.time(), last_scan_at=time.time()
            )

            ready_item = await db.upsert_item(
                platform="youtube",
                content_id="dQw4w9WgXcQ",
                url="https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                title="SQLite WAL Deep Dive",
                source_type="share",
                priority=0,
                status="ready",
                timing_json={"t1_ms": 420, "t2_ms": 0, "t3_total_ms": 480, "lane": "fast"},
            )

            filtered_item = await db.upsert_item(
                platform="douyin",
                content_id="7310000000000000001",
                url="https://www.douyin.com/video/7310000000000000001",
                title="背景音乐测试",
                source_type="collection",
                priority=1,
                status="filtered",
                filter_reason="bgm_only_shell",
            )
            await db.upsert_asset(
                item_id=int(ready_item["id"]),
                kind="audio",
                path=str(data_dir / "cache" / "sample.m4a"),
                size_bytes=2 * 1024 * 1024,
                sha256="a" * 64,
            )
            return int(filtered_item["id"])
        finally:
            await db.close()

    filtered_id = asyncio.run(_seed())

    # 3) `let-dot-watch status` (human + JSON)
    res_st_json = runner.invoke(cli_app, ["status", "--json", "--data-dir", str(data_dir)])
    assert res_st_json.exit_code == 0, res_st_json.output
    st = json.loads(res_st_json.output)
    assert st["queue"]["urgent_active"] >= 1
    assert st["items"]["filtered_count"] == 1
    assert st["cache"]["used_bytes"] == 2 * 1024 * 1024
    assert any(s["platform"] == "bilibili" and s["seen_count"] == 1 for s in st["sources"])

    res_st_human = runner.invoke(cli_app, ["status", "--data-dir", str(data_dir)])
    assert res_st_human.exit_code == 0
    assert "T1=420ms" in res_st_human.output
    assert "SQLite WAL Deep Dive" in res_st_human.output
    assert "被拦截 1 条" in res_st_human.output
    assert "Dot:" not in res_st_human.output

    # 4) `let-dot-watch release <item_id>` releases filtered item into priority-0 queue
    res_rel = runner.invoke(cli_app, ["release", str(filtered_id), "--data-dir", str(data_dir)])
    assert res_rel.exit_code == 0, res_rel.output

    async def _verify_released() -> None:
        db = Database(data_dir / "let-dot-watch.db")
        await db.init()
        try:
            released = await db.get_item(filtered_id)
            assert released is not None
            assert released["status"] == "queued"
            assert released["source_type"] == "share"
            assert released["priority"] == 0
            assert released["filter_reason"] is None
            jobs = await db.list_jobs(state="queued", stage="extract")
            assert any(int(j["item_id"]) == filtered_id and int(j["priority"]) == 0 for j in jobs)
        finally:
            await db.close()

    asyncio.run(_verify_released())

    # Releasing missing item returns exit code 1
    res_missing = runner.invoke(cli_app, ["release", "999999", "--data-dir", str(data_dir)])
    assert res_missing.exit_code == 1

    # 5) `let-dot-watch login <platform>` for all 4 platforms; rejects unsupported platform
    for plat in SUPPORTED_PLATFORMS:
        res_login = runner.invoke(
            cli_app,
            [
                "login",
                plat,
                "--server-url",
                "http://127.0.0.1:1",
                "--base-url",
                "http://192.168.1.10:8000",
                "--data-dir",
                str(data_dir),
            ],
        )
        assert res_login.exit_code == 0, res_login.output
        assert "http://192.168.1.10:8000/login/" in res_login.output
        assert "?token=" in res_login.output

    res_bad_plat = runner.invoke(cli_app, ["login", "tiktok", "--data-dir", str(data_dir)])
    assert res_bad_plat.exit_code == 2


def test_cli_serve_invokes_single_worker_uvicorn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import uvicorn

    captured: dict[str, Any] = {}

    def _fake_run(asgi_app: Any, **kwargs: Any) -> None:
        captured["app"] = asgi_app
        captured["kwargs"] = kwargs

    monkeypatch.setattr(uvicorn, "run", _fake_run)
    res = runner.invoke(
        cli_app,
        ["serve", "--host", "127.0.0.1", "--port", "8123", "--data-dir", str(tmp_path)],
    )
    assert res.exit_code == 0, res.output
    assert captured["app"] is not None
    assert captured["kwargs"]["host"] == "127.0.0.1"
    assert captured["kwargs"]["port"] == 8123
    assert captured["kwargs"]["workers"] == 1
    # Login token query strings must never reach Uvicorn access logs.
    assert captured["kwargs"]["access_log"] is False


def test_cli_serve_honors_env_host_and_port_when_flags_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import uvicorn

    captured: dict[str, Any] = {}

    def _fake_run(asgi_app: Any, **kwargs: Any) -> None:
        captured["kwargs"] = kwargs

    monkeypatch.setattr(uvicorn, "run", _fake_run)
    monkeypatch.setenv("LET_DOT_WATCH_HOST", "0.0.0.0")
    monkeypatch.setenv("LET_DOT_WATCH_PORT", "8456")
    res = runner.invoke(cli_app, ["serve", "--data-dir", str(tmp_path)])
    assert res.exit_code == 0, res.output
    assert captured["kwargs"]["host"] == "0.0.0.0"
    assert captured["kwargs"]["port"] == 8456
    assert captured["kwargs"]["access_log"] is False


def test_cli_live_http_ingest_and_login_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "data"
    assert (
        runner.invoke(cli_app, ["setup", "--non-interactive", "--data-dir", str(data_dir)]).exit_code
        == 0
    )
    store = SecretStore(data_dir / "secrets")
    expected_ingest = store.get_ingest_key()
    expected_mcp = store.get_mcp_key()

    seen_requests: list[tuple[str, str, dict[str, Any]]] = []

    def _mock_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        seen_requests.append((req.url.path, req.headers.get("authorization", ""), body))
        if req.url.path == "/api/ingest":
            assert req.headers.get("authorization") == f"Bearer {expected_ingest}"
            return httpx.Response(
                202,
                json={
                    "item_id": 42,
                    "job_id": 7,
                    "platform": "bilibili",
                    "content_id": "BV1xx411c7mD",
                    "part_id": "1",
                    "url": "https://www.bilibili.com/video/BV1xx411c7mD",
                    "status": "queued",
                    "priority": 0,
                    "duplicate": False,
                },
            )
        if req.url.path == "/api/login/sessions":
            assert req.headers.get("authorization") == f"Bearer {expected_mcp}"
            return httpx.Response(
                200,
                json={
                    "session_id": "sess_live_001",
                    "platform": body["platform"],
                    "url": f"{body['base_url']}/login/sess_live_001?token=tok_live_abc",
                    "expires_at": time.time() + 600,
                    "idle_timeout_sec": 120,
                },
            )
        return httpx.Response(404)

    orig_client = httpx.Client

    def _patched_client(*args: Any, **kwargs: Any) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(_mock_handler)
        return orig_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", _patched_client)

    # Short link flows straight to live /api/ingest without premature offline rejection
    res_ing = runner.invoke(
        cli_app,
        ["ingest", "看看这个 https://b23.tv/abcdef", "--data-dir", str(data_dir)],
    )
    assert res_ing.exit_code == 0, res_ing.output
    assert "item_id=42" in res_ing.output

    # Live login uses mcp.key against /api/login/sessions
    res_login = runner.invoke(
        cli_app,
        [
            "login",
            "bilibili",
            "--base-url",
            "http://192.168.1.10:8000",
            "--data-dir",
            str(data_dir),
        ],
    )
    assert res_login.exit_code == 0, res_login.output
    assert "http://192.168.1.10:8000/login/sess_live_001?token=tok_live_abc" in res_login.output
    assert len(seen_requests) == 2


# --------------------------------------------------------------------------------------
# 4. Convenience CLI commands: `bind` / `unbind` & `download-model`
# --------------------------------------------------------------------------------------
def test_extract_collection_id_four_platforms_and_guardrails() -> None:
    # YouTube: playlist URL, watch+list URL, raw ID
    assert (
        extract_collection_id("youtube", "https://www.youtube.com/playlist?list=PLabc_12345")
        == "PLabc_12345"
    )
    assert (
        extract_collection_id(
            "youtube", "https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=PLdiscuss99"
        )
        == "PLdiscuss99"
    )
    assert extract_collection_id("youtube", "PLCustomList01") == "PLCustomList01"

    # YouTube strictly rejects WL, LL, and watch_later URLs
    for bad_yt in (
        "WL",
        "wl",
        "LL",
        "ll",
        "https://www.youtube.com/playlist?list=WL",
        "https://www.youtube.com/playlist?list=LL",
        "https://www.youtube.com/feed/watch_later",
    ):
        with pytest.raises(UnsupportedCollectionError):
            extract_collection_id("youtube", bad_yt)

    with pytest.raises(InvalidSourceURLError):
        extract_collection_id("youtube", "https://www.youtube.com/watch?v=dQw4w9WgXcQ")
    with pytest.raises(InvalidSourceURLError):
        extract_collection_id("youtube", "https://space.bilibili.com/1/favlist?fid=12345")

    # Bilibili: favlist ?fid=..., /medialist/detail/ml..., /list/ml..., raw fid, raw ml...
    assert (
        extract_collection_id(
            "bilibili", "https://space.bilibili.com/999/favlist?fid=67890&ftype=create"
        )
        == "67890"
    )
    assert (
        extract_collection_id("bilibili", "https://www.bilibili.com/medialist/detail/ml556677")
        == "556677"
    )
    assert extract_collection_id("bilibili", "https://www.bilibili.com/list/ml889900") == "889900"
    assert extract_collection_id("bilibili", "ml123456") == "123456"
    assert extract_collection_id("bilibili", "123456") == "123456"
    with pytest.raises(InvalidSourceURLError):
        extract_collection_id("bilibili", "https://www.bilibili.com/video/BV1xx411c7mD")

    # XHS: /board/<id>, /collection/<id>, query board_id, raw ID
    assert (
        extract_collection_id(
            "xhs", "https://www.xiaohongshu.com/board/64a1b2c3d4e5f60708090a0b?source=web"
        )
        == "64a1b2c3d4e5f60708090a0b"
    )
    assert (
        extract_collection_id("xhs", "https://www.xiaohongshu.com/user/profile/u1?board_id=board_42")
        == "board_42"
    )
    assert extract_collection_id("xhs", "64a1b2c3d4e5f60708090a0b") == "64a1b2c3d4e5f60708090a0b"
    with pytest.raises(InvalidSourceURLError):
        extract_collection_id("xhs", "#2024")

    # Douyin: collects_id query, /collection/<id>, raw ID
    assert (
        extract_collection_id(
            "douyin",
            "https://www.douyin.com/user/self?showTab=favorite_collection&collects_id=7310000000000000001",
        )
        == "7310000000000000001"
    )
    assert (
        extract_collection_id("douyin", "https://www.douyin.com/collection/7310000000000000002")
        == "7310000000000000002"
    )
    assert extract_collection_id("douyin", "7310000000000000003") == "7310000000000000003"
    with pytest.raises(InvalidSourceURLError):
        extract_collection_id("douyin", "#2024")


def test_cli_bind_unbind_preserves_or_resets_baseline_invariant_i1(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    assert (
        runner.invoke(cli_app, ["setup", "--non-interactive", "--data-dir", str(data_dir)]).exit_code
        == 0
    )

    # Unsupported platform rejected (exit 2)
    assert (
        runner.invoke(cli_app, ["bind", "tiktok", "12345", "--data-dir", str(data_dir)]).exit_code
        == 2
    )

    # YouTube WL / LL rejected cleanly (exit 1)
    res_wl = runner.invoke(
        cli_app,
        ["bind", "youtube", "https://www.youtube.com/playlist?list=WL", "--data-dir", str(data_dir)],
    )
    assert res_wl.exit_code == 1
    assert "WL" in res_wl.output

    # 1) Bind first YouTube custom playlist -> baseline_at is None (I1 silent first scan)
    res_b1 = runner.invoke(
        cli_app,
        [
            "bind",
            "youtube",
            "https://www.youtube.com/playlist?list=PLFirstDiscuss01",
            "--label",
            "待讨论",
            "--data-dir",
            str(data_dir),
        ],
    )
    assert res_b1.exit_code == 0, res_b1.output
    assert "PLFirstDiscuss01" in res_b1.output
    assert "静默基线" in res_b1.output

    # Simulate completed baseline + seen items
    async def _mark_baseline() -> None:
        db = Database(data_dir / "let-dot-watch.db")
        await db.init()
        try:
            src = await db.get_source("youtube")
            assert src is not None and src["baseline_at"] is None
            await db.record_seen_items(int(src["id"]), ["vid_old_1", "vid_old_2"], in_baseline=True)
            await db.update_source_scan_state(int(src["id"]), baseline_at=1_700_000_000.0)
        finally:
            await db.close()

    asyncio.run(_mark_baseline())

    # 2) Re-bind SAME collection_id with --disable -> preserves baseline_at, label & seen_items
    res_same = runner.invoke(
        cli_app,
        ["bind", "youtube", "PLFirstDiscuss01", "--disable", "--data-dir", str(data_dir)],
    )
    assert res_same.exit_code == 0, res_same.output
    assert "保留原有基线水位" in res_same.output

    async def _check_same() -> None:
        db = Database(data_dir / "let-dot-watch.db")
        await db.init()
        try:
            src = await db.get_source("youtube")
            assert src is not None
            assert src["collection_id"] == "PLFirstDiscuss01"
            assert src["label"] == "待讨论"
            assert src["enabled"] == 0
            assert src["baseline_at"] == 1_700_000_000.0
            assert await db.count_seen(int(src["id"])) == 2
        finally:
            await db.close()

    asyncio.run(_check_same())

    # 3) Re-bind DIFFERENT collection_id -> resets baseline_at=None & clears old seen_items (I1!)
    res_change = runner.invoke(
        cli_app,
        [
            "bind",
            "youtube",
            "https://www.youtube.com/playlist?list=PLSecondDiscuss02",
            "--label",
            "新列表",
            "--data-dir",
            str(data_dir),
        ],
    )
    assert res_change.exit_code == 0, res_change.output
    assert "重置基线水位" in res_change.output

    async def _check_reset() -> None:
        db = Database(data_dir / "let-dot-watch.db")
        await db.init()
        try:
            src = await db.get_source("youtube")
            assert src is not None
            assert src["collection_id"] == "PLSecondDiscuss02"
            assert src["label"] == "新列表"
            assert src["enabled"] == 1
            assert src["baseline_at"] is None
            assert await db.count_seen(int(src["id"])) == 0
        finally:
            await db.close()

    asyncio.run(_check_reset())

    # 4) Bind remaining 3 platforms & test `unbind`
    assert (
        runner.invoke(
            cli_app,
            [
                "bind",
                "bilibili",
                "https://space.bilibili.com/1234/favlist?fid=987654",
                "--data-dir",
                str(data_dir),
            ],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            cli_app,
            [
                "bind",
                "xhs",
                "https://www.xiaohongshu.com/board/64a1b2c3d4e5f60708090a0b",
                "--data-dir",
                str(data_dir),
            ],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            cli_app,
            [
                "bind",
                "douyin",
                "https://www.douyin.com/user/self?collects_id=7310000000000000009",
                "--data-dir",
                str(data_dir),
            ],
        ).exit_code
        == 0
    )

    res_unbind = runner.invoke(cli_app, ["unbind", "douyin", "--data-dir", str(data_dir)])
    assert res_unbind.exit_code == 0, res_unbind.output

    async def _check_unbind() -> None:
        db = Database(data_dir / "let-dot-watch.db")
        await db.init()
        try:
            src = await db.get_source("douyin")
            assert src is not None and src["enabled"] == 0
            assert src["collection_id"] == "7310000000000000009"
        finally:
            await db.close()

    asyncio.run(_check_unbind())


def _build_tar_bz2(entries: list[tuple[str, bytes | None, str | None]]) -> bytes:
    """Build a tar.bz2 in memory; ``linkname`` creates a symlink when set."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:bz2") as tf:
        for name, data, linkname in entries:
            info = tarfile.TarInfo(name=name)
            if linkname is not None:
                info.type = tarfile.SYMTYPE
                info.linkname = linkname
                tf.addfile(info)
            else:
                payload = data or b""
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def test_download_model_cli_and_tar_slip_security(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model_bytes = b"FAKE-ONNX-SENSEVOICE-INT8-WEIGHTS"
    tokens_bytes = b"<blk> 0\n<sos> 1\n"
    archive_bytes = _build_tar_bz2(
        [
            ("sherpa-onnx-sense-voice-2024-07-17/model.int8.onnx", model_bytes, None),
            ("sherpa-onnx-sense-voice-2024-07-17/tokens.txt", tokens_bytes, None),
            ("sherpa-onnx-sense-voice-2024-07-17/README.md", b"ignored extra file", None),
        ]
    )
    archive_sha = sha256_bytes(archive_bytes)

    hits = 0

    def _ok_handler(req: httpx.Request) -> httpx.Response:
        nonlocal hits
        hits += 1
        return httpx.Response(
            200,
            content=archive_bytes,
            headers={"content-length": str(len(archive_bytes))},
        )

    orig_client = httpx.Client

    def _patched_client(*args: Any, **kwargs: Any) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(_ok_handler)
        return orig_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", _patched_client)

    data_dir = tmp_path / "data"
    model_dir = Settings(data_dir=data_dir).effective_asr_model_dir

    # 1) First download extracts ONLY model.int8.onnx and tokens.txt
    res1 = runner.invoke(
        cli_app,
        [
            "download-model",
            "--data-dir",
            str(data_dir),
            "--url",
            "https://mirror.example.com/sensevoice.tar.bz2",
            "--sha256",
            archive_sha,
        ],
    )
    assert res1.exit_code == 0, res1.output
    assert hits == 1
    assert (model_dir / "model.int8.onnx").read_bytes() == model_bytes
    assert (model_dir / "tokens.txt").read_bytes() == tokens_bytes
    assert not (model_dir / "README.md").exists()

    # 2) Second run without --force is idempotent (0 downloads)
    res2 = runner.invoke(cli_app, ["download-model", "--data-dir", str(data_dir)])
    assert res2.exit_code == 0, res2.output
    assert "已存在" in res2.output
    assert hits == 1

    # 3) --force re-downloads
    res3 = runner.invoke(
        cli_app,
        [
            "download-model",
            "--force",
            "--data-dir",
            str(data_dir),
            "--url",
            "https://mirror.example.com/sensevoice.tar.bz2",
        ],
    )
    assert res3.exit_code == 0, res3.output
    assert hits == 2

    # 4) Rejects non-HTTPS URL
    res_http = runner.invoke(
        cli_app,
        [
            "download-model",
            "--force",
            "--data-dir",
            str(data_dir),
            "--url",
            "http://insecure.example.com/sensevoice.tar.bz2",
        ],
    )
    assert res_http.exit_code == 1
    assert "HTTPS" in res_http.output

    # 5) Rejects SHA-256 mismatch without clobbering installed weights
    res_bad_sha = runner.invoke(
        cli_app,
        [
            "download-model",
            "--force",
            "--data-dir",
            str(data_dir),
            "--url",
            "https://mirror.example.com/sensevoice.tar.bz2",
            "--sha256",
            "0" * 64,
        ],
    )
    assert res_bad_sha.exit_code == 1
    assert (model_dir / "model.int8.onnx").read_bytes() == model_bytes

    # 6) Direct tar-slip / absolute-path / symlink / missing-file attacks are strictly rejected
    attack_archives = [
        (
            "traversal",
            _build_tar_bz2(
                [
                    ("../../../etc/pwned", b"evil", None),
                    ("root/model.int8.onnx", model_bytes, None),
                    ("root/tokens.txt", tokens_bytes, None),
                ]
            ),
        ),
        (
            "absolute",
            _build_tar_bz2(
                [
                    ("/tmp/evil.onnx", b"evil", None),
                    ("root/model.int8.onnx", model_bytes, None),
                    ("root/tokens.txt", tokens_bytes, None),
                ]
            ),
        ),
        (
            "symlink_target",
            _build_tar_bz2(
                [
                    ("root/model.int8.onnx", None, "/etc/passwd"),
                    ("root/tokens.txt", tokens_bytes, None),
                ]
            ),
        ),
        (
            "missing_tokens",
            _build_tar_bz2([("root/model.int8.onnx", model_bytes, None)]),
        ),
    ]
    for label, payload in attack_archives:
        archive_file = tmp_path / f"{label}.tar.bz2"
        archive_file.write_bytes(payload)
        target_dir = tmp_path / f"out_{label}"
        with pytest.raises(ModelDownloadError):
            extract_sensevoice_archive(archive_file, target_dir)
        assert not (target_dir / "model.int8.onnx").exists()
        assert not (target_dir / "tokens.txt").exists()

    # Also test download_sensevoice_model enforces max_archive_bytes ceiling
    with (
        orig_client(transport=httpx.MockTransport(_ok_handler)) as small_client,
        pytest.raises(ModelDownloadError, match="上限"),
    ):
        download_sensevoice_model(
            tmp_path / "too_big",
            url="https://mirror.example.com/sensevoice.tar.bz2",
            max_archive_bytes=10,
            client=small_client,
        )

