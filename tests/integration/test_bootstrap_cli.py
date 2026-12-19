"""Integration tests for `let-dot-watch bootstrap`, `up`, `down`, `service`, and port-hijack guards."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

import let_dot_watch.bootstrap.runner as runner_mod
import let_dot_watch.cli as cli_mod
import let_dot_watch.setup.doctor as doctor_mod
from let_dot_watch.bootstrap import (
    EXIT_NEEDS_CHOICE,
    EXIT_NEEDS_USER_ACTION,
    EXIT_OK,
    EXIT_SECURITY_FAIL,
    BootstrapOptions,
    run_bootstrap,
)
from let_dot_watch.cli import app as cli_app
from let_dot_watch.config import SecretStore, Settings
from let_dot_watch.mcp.tools import TOOL_NAMES
from let_dot_watch.platforms.paths import compute_instance_id
from let_dot_watch.service.base import ServiceSpec, ServiceStatus
from let_dot_watch.setup.doctor import run_doctor

runner = CliRunner()

_FAKE_FFMPEG: dict[str, Any] = {
    "available": True,
    "path": "/usr/bin/ffmpeg",
    "version": "9.0-test",
    "supports_fd_protocol": True,
    "error": None,
}

_TOP_LEVEL_KEYS = {
    "schema_version",
    "status",
    "local_ready",
    "fully_connected",
    "platform",
    "arch",
    "data_dir",
    "server_url",
    "steps",
    "doctor",
    "next_actions",
    "exit_code",
}

_QUICK_FLAGS = [
    "--non-interactive",
    "--json",
    "--no-install-model",
    "--no-install-browser",
    "--no-install-service",
    "--no-start",
]


@pytest.fixture(autouse=True)
def _deterministic_ffmpeg(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make FFmpeg availability deterministic so tests pass on hosts without FFmpeg."""
    monkeypatch.setattr(runner_mod, "probe_ffmpeg_capabilities", lambda *_a, **_k: dict(_FAKE_FFMPEG))
    monkeypatch.setattr(doctor_mod, "probe_ffmpeg_capabilities", lambda *_a, **_k: dict(_FAKE_FFMPEG))


def _secret_values(data_dir: Path) -> list[str]:
    store = SecretStore(data_dir / "secrets")
    return [store.get_master_key(), store.get_mcp_key(), store.get_ingest_key()]


def _key_bytes(data_dir: Path) -> dict[str, bytes]:
    secrets_dir = data_dir / "secrets"
    return {name: (secrets_dir / name).read_bytes() for name in ("master.key", "mcp.key", "ingest.key")}


# --------------------------------------------------------------------------------------
# Fake HTTP servers (foreign process vs. our own instance) on an ephemeral loopback port
# --------------------------------------------------------------------------------------
@dataclass
class _FakeServer:
    port: int
    requests: list[tuple[str, str, dict[str, str]]] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def all_header_values(self) -> str:
        return "\n".join(v for _m, _p, headers in self.requests for v in headers.values())


Responder = Callable[[str, str, dict[str, str]], tuple[int, dict[str, Any]]]


@pytest.fixture
def fake_http_server() -> Iterator[Callable[[Responder], _FakeServer]]:
    servers: list[ThreadingHTTPServer] = []

    def _start(responder: Responder) -> _FakeServer:
        state = _FakeServer(port=0)

        class _Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("content-length", "0") or 0)
                headers = {k.lower(): v for k, v in self.headers.items()}
                if length:
                    headers["mcp-method"] = json.loads(self.rfile.read(length))["method"]
                state.requests.append((self.command, self.path, headers))
                status, body = responder(self.command, self.path, headers)
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = _handle  # noqa: N815
            do_POST = _handle  # noqa: N815

            def log_message(self, *_args: Any) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        state.port = int(server.server_address[1])
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return state

    yield _start
    for server in servers:
        server.shutdown()
        server.server_close()


def _foreign_responder(_method: str, _path: str, _headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
    return 200, {"ok": True}


def _our_instance_responder(data_dir: Path) -> Responder:
    store = SecretStore(data_dir / "secrets")
    instance_id = compute_instance_id(data_dir)

    def _respond(method: str, path: str, headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
        if path == "/healthz":
            return 200, {"status": "ok", "service": "let-dot-watch", "instance_id": instance_id}
        if path.startswith("/mcp"):
            auth = headers.get("authorization", "")
            if auth == f"Bearer {store.get_mcp_key()}":
                if headers.get("mcp-method") == "tools/list":
                    return 200, {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {
                            "tools": [{"name": name} for name in TOOL_NAMES],
                        },
                    }
                return 200, {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "serverInfo": {"name": "test"},
                    },
                }
            return 401, {"error": "unauthorized"}
        return 404, {}

    return _respond


# --------------------------------------------------------------------------------------
# Mock service manager
# --------------------------------------------------------------------------------------
class _FakeServiceManager:
    backend_name = "fake"

    def __init__(self) -> None:
        self.calls: list[tuple[str, ServiceSpec]] = []
        self.installed = False
        self.running = False

    def install(self, spec: ServiceSpec) -> list[Path]:
        self.calls.append(("install", spec))
        self.installed = True
        return [spec.data_dir / "fake-service.conf"]

    def start(self, spec: ServiceSpec) -> None:
        self.calls.append(("start", spec))
        self.running = True

    def stop(self, spec: ServiceSpec) -> None:
        self.calls.append(("stop", spec))
        self.running = False

    def restart(self, spec: ServiceSpec) -> None:
        self.calls.append(("restart", spec))
        self.running = True

    def status(self, spec: ServiceSpec) -> ServiceStatus:
        self.calls.append(("status", spec))
        return ServiceStatus(
            backend=self.backend_name,
            installed=self.installed,
            running=self.running,
            server_label="fake.server",
        )

    def uninstall(self, spec: ServiceSpec) -> list[Path]:
        self.calls.append(("uninstall", spec))
        self.installed = False
        self.running = False
        return [spec.data_dir / "fake-service.conf"]

    def actions(self) -> list[str]:
        return [name for name, _spec in self.calls]


@pytest.fixture
def fake_manager(monkeypatch: pytest.MonkeyPatch) -> _FakeServiceManager:
    manager = _FakeServiceManager()
    monkeypatch.setattr(cli_mod, "get_service_manager", lambda *_a, **_k: manager)
    monkeypatch.setattr(runner_mod, "get_service_manager", lambda *_a, **_k: manager)
    monkeypatch.setattr(runner_mod, "is_in_container", lambda: False)
    monkeypatch.setattr(cli_mod, "in_container", lambda: False)
    return manager


# --------------------------------------------------------------------------------------
# 1. bootstrap --json on a path with spaces + CJK: pure JSON, zero leakage, idempotent
# --------------------------------------------------------------------------------------
def test_bootstrap_json_spaces_cjk_idempotent_optional_login(tmp_path: Path) -> None:
    data_dir = tmp_path / "测试 用户" / "Application Support" / "let-dot-watch"

    res1 = runner.invoke(cli_app, ["bootstrap", *_QUICK_FLAGS, "--data-dir", str(data_dir)])
    assert res1.exit_code == EXIT_OK, res1.output
    payload1 = json.loads(res1.stdout)  # stdout is exactly ONE JSON document
    assert set(payload1) == _TOP_LEVEL_KEYS
    assert payload1["schema_version"] == 1
    assert payload1["status"] == "ready"
    assert payload1["local_ready"] is True
    assert payload1["fully_connected"] is False
    assert payload1["exit_code"] == EXIT_OK
    assert payload1["data_dir"] == str(data_dir)
    assert payload1["server_url"] == "http://127.0.0.1:8000"
    assert payload1["platform"] in {"darwin", "linux", "windows"}
    step_names = [s["name"] for s in payload1["steps"]]
    assert step_names == [
        "storage_and_keys",
        "ffmpeg",
        "asr_model",
        "browser",
        "tunnel_client",
        "service",
        "doctor",
    ]
    by_step = {s["name"]: s for s in payload1["steps"]}
    assert by_step["storage_and_keys"]["status"] == "ok"
    assert by_step["asr_model"]["status"] == "skipped"
    assert by_step["browser"]["status"] == "skipped"
    assert by_step["service"]["status"] == "skipped"
    assert all(isinstance(s["duration_ms"], int) for s in payload1["steps"])
    assert set(by_step["storage_and_keys"]["data"]["keys"].values()) == {"created"}
    codes = [a["code"] for a in payload1["next_actions"]]
    assert codes == ["PLATFORM_LOGIN_OPTIONAL"]
    assert not payload1["next_actions"][0]["required"]
    assert all(a["actor"] == "user" for a in payload1["next_actions"])
    assert payload1["doctor"]["local_ready"] is True
    assert payload1["doctor"]["data_dir"] == str(data_dir)

    # Progress logs go to stderr only.
    assert "storage_and_keys" in res1.stderr

    # Zero secret leakage anywhere (stdout, stderr, instance.json).
    instance_json = (data_dir / "instance.json").read_text(encoding="utf-8")
    instance = json.loads(instance_json)
    assert instance["instance_id"] == compute_instance_id(data_dir)
    assert instance["data_dir"] == str(data_dir)
    for secret in _secret_values(data_dir):
        assert secret not in res1.stdout
        assert secret not in res1.stderr
        assert secret not in instance_json

    keys_before = _key_bytes(data_dir)

    # 2) Second run is idempotent: identical keys, every key reported as kept.
    res2 = runner.invoke(cli_app, ["bootstrap", *_QUICK_FLAGS, "--data-dir", str(data_dir)])
    assert res2.exit_code == EXIT_OK, res2.output
    payload2 = json.loads(res2.stdout)
    storage2 = next(s for s in payload2["steps"] if s["name"] == "storage_and_keys")
    assert set(storage2["data"]["keys"].values()) == {"kept"}
    assert _key_bytes(data_dir) == keys_before

    # 3) Once a platform is configured and Dot is not requested -> exit 0 / ready.
    bind_res = runner.invoke(cli_app, ["bind", "bilibili", "123456", "--data-dir", str(data_dir)])
    assert bind_res.exit_code == 0, bind_res.output
    res3 = runner.invoke(cli_app, ["bootstrap", *_QUICK_FLAGS, "--data-dir", str(data_dir)])
    assert res3.exit_code == EXIT_OK, res3.output
    payload3 = json.loads(res3.stdout)
    assert payload3["status"] == "ready"
    assert payload3["next_actions"] == []
    assert payload3["local_ready"] is True
    assert _key_bytes(data_dir) == keys_before


def test_bootstrap_dot_without_credentials_requires_user_action(tmp_path: Path) -> None:
    data_dir = tmp_path / "dot data"
    res = runner.invoke(
        cli_app,
        ["bootstrap", *_QUICK_FLAGS, "--dot", "--no-install-tunnel", "--data-dir", str(data_dir)],
    )
    assert res.exit_code == EXIT_NEEDS_USER_ACTION, res.output
    payload = json.loads(res.stdout)
    codes = [a["code"] for a in payload["next_actions"]]
    assert "DOT_CREDENTIALS_REQUIRED" in codes
    assert payload["status"] == "needs_user_action"
    assert "DOT_SUBSCRIPTION_REQUIRED" in codes
    assert "TUNNEL_NOT_READY" in codes
    assert next(a for a in payload["next_actions"] if a["code"] == "TUNNEL_NOT_READY")["actor"] == "agent"
    dot_action = next(a for a in payload["next_actions"] if a["code"] == "DOT_CREDENTIALS_REQUIRED")
    assert "let-dot-watch setup --dot" in dot_action["command_or_hint"]
    assert payload["local_ready"] is True
    assert payload["fully_connected"] is False


# --------------------------------------------------------------------------------------
# 2. Security: missing master.key with encrypted auth -> exit 40, never regenerated
# --------------------------------------------------------------------------------------
def test_bootstrap_exit_40_when_master_key_missing_with_auth_enc(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    first = runner.invoke(cli_app, ["bootstrap", *_QUICK_FLAGS, "--data-dir", str(data_dir)])
    assert first.exit_code == EXIT_OK, first.output

    store = SecretStore(data_dir / "secrets")
    store.save_platform_auth("bilibili", {"SESSDATA": "fake-session", "bili_jct": "fake"})
    store.master_key_path.unlink()

    res = runner.invoke(cli_app, ["bootstrap", *_QUICK_FLAGS, "--data-dir", str(data_dir)])
    assert res.exit_code == EXIT_SECURITY_FAIL, res.output
    payload = json.loads(res.stdout)
    assert payload["status"] == "failed"
    assert payload["exit_code"] == EXIT_SECURITY_FAIL
    assert payload["local_ready"] is False
    storage = next(s for s in payload["steps"] if s["name"] == "storage_and_keys")
    assert storage["status"] == "fail"
    assert "MASTER_KEY_MISSING" in [a["code"] for a in payload["next_actions"]]
    assert not store.master_key_path.exists()  # never silently regenerated
    assert "fake-session" not in res.stdout and "fake-session" not in res.stderr


def test_bootstrap_exit_30_on_multiple_installations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local" / "share"))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "AppData" / "Local"))
    monkeypatch.delenv("LET_DOT_WATCH_DATA_DIR", raising=False)
    monkeypatch.setattr(runner_mod, "is_in_container", lambda: False)

    default_dir = Settings.from_env().data_dir
    assert str(default_dir).startswith(str(home))
    (default_dir / "secrets").mkdir(parents=True)
    (default_dir / "let-dot-watch.db").write_bytes(b"")
    legacy = tmp_path / "legacy-data"
    (legacy / "secrets").mkdir(parents=True)
    (legacy / "let-dot-watch.db").write_bytes(b"")

    report = run_bootstrap(
        BootstrapOptions(
            install_model=False,
            install_browser=False,
            install_service=False,
            start=False,
            non_interactive=True,
            legacy_root=legacy,
            platform_override="linux",
        )
    )
    assert report.exit_code == EXIT_NEEDS_CHOICE
    assert report.status == "failed"
    action = report.next_actions[0]
    assert action["code"] == "MULTIPLE_INSTALLATIONS"
    assert str(legacy) in action["command_or_hint"]
    # Nothing was created/modified in either directory.
    assert not (default_dir / "secrets" / "master.key").exists()
    assert not (legacy / "secrets" / "master.key").exists()


# --------------------------------------------------------------------------------------
# 3. Port-hijack protection: never send mcp.key / ingest.key to a foreign process
# --------------------------------------------------------------------------------------
async def test_doctor_rejects_foreign_port_8000_without_sending_keys(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path / "data")
    settings.ensure_dirs()
    store = SecretStore(settings.secrets_dir)
    store.ensure_keys()
    seen: list[httpx.Request] = []

    def _foreign(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={"ok": True})

    report = await run_doctor(
        settings,
        server_url="http://127.0.0.1:8000",
        probe_network=True,
        strict_live=True,
        http_transport=httpx.MockTransport(_foreign),
        tunnel_transport=httpx.MockTransport(lambda _r: httpx.Response(503)),
    )
    mcp = report.get("mcp")
    assert mcp is not None and mcp.status == "fail"
    assert mcp.details["port_conflict"] is True
    assert not report.ok
    assert report.local_ready is False
    assert [r.url.path for r in seen] == ["/healthz"]
    for req in seen:
        header_blob = "\n".join(req.headers.values())
        assert store.get_mcp_key() not in header_blob
        assert store.get_ingest_key() not in header_blob

    # Same service name but a different data dir (instance_id mismatch) is also rejected.
    seen.clear()

    def _other_instance(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(
            200,
            json={"status": "ok", "service": "let-dot-watch", "instance_id": "0" * 16},
        )

    report2 = await run_doctor(
        settings,
        server_url="http://127.0.0.1:8000",
        probe_network=True,
        strict_live=True,
        http_transport=httpx.MockTransport(_other_instance),
    )
    mcp2 = report2.get("mcp")
    assert mcp2 is not None and mcp2.status == "fail"
    assert "instance_id" in mcp2.summary
    assert [r.url.path for r in seen] == ["/healthz"]


def test_cli_doctor_real_foreign_server_never_receives_keys(
    tmp_path: Path,
    fake_http_server: Callable[[Responder], _FakeServer],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data_dir = tmp_path / "data"
    assert runner.invoke(cli_app, ["setup", "--non-interactive", "--data-dir", str(data_dir)]).exit_code == 0
    # A hostile proxy env must not reroute loopback probes.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    server = fake_http_server(_foreign_responder)

    res = runner.invoke(
        cli_app,
        ["doctor", "--json", "--strict", "--server-url", server.url, "--data-dir", str(data_dir)],
    )
    assert res.exit_code == 1, res.output
    payload = json.loads(res.stdout)
    mcp = next(c for c in payload["checks"] if c["id"] == "mcp")
    assert mcp["status"] == "fail"
    assert mcp["details"]["port_conflict"] is True
    assert payload["local_ready"] is False
    assert [p for _m, p, _h in server.requests] == ["/healthz"]
    blob = server.all_header_values()
    for secret in _secret_values(data_dir):
        assert secret not in blob


def test_bootstrap_port_conflict_exit_40_and_never_starts_service(
    tmp_path: Path,
    fake_http_server: Callable[[Responder], _FakeServer],
    fake_manager: _FakeServiceManager,
) -> None:
    data_dir = tmp_path / "data"
    server = fake_http_server(_foreign_responder)
    res = runner.invoke(
        cli_app,
        [
            "bootstrap",
            "--non-interactive",
            "--json",
            "--no-install-model",
            "--no-install-browser",
            "--port",
            str(server.port),
            "--data-dir",
            str(data_dir),
        ],
    )
    assert res.exit_code == EXIT_SECURITY_FAIL, res.output
    payload = json.loads(res.stdout)
    assert payload["status"] == "failed"
    service = next(s for s in payload["steps"] if s["name"] == "service")
    assert service["status"] == "fail"
    assert "PORT_CONFLICT" in service["detail"]
    assert "PORT_CONFLICT" in [a["code"] for a in payload["next_actions"]]
    assert "install" not in fake_manager.actions()
    assert "start" not in fake_manager.actions()
    assert "restart" not in fake_manager.actions()
    blob = server.all_header_values()
    for secret in _secret_values(data_dir):
        assert secret not in blob


def test_bootstrap_full_start_with_mocked_service_and_live_doctor(
    tmp_path: Path,
    fake_http_server: Callable[[Responder], _FakeServer],
    fake_manager: _FakeServiceManager,
) -> None:
    data_dir = tmp_path / "data dir 中文"
    # Pre-create keys so the fake "own instance" server can enforce mcp.key auth.
    settings = Settings(data_dir=data_dir)
    settings.ensure_dirs()
    SecretStore(settings.secrets_dir).ensure_keys()
    server = fake_http_server(_our_instance_responder(data_dir))

    res = runner.invoke(
        cli_app,
        [
            "bootstrap",
            "--non-interactive",
            "--json",
            "--no-install-model",
            "--no-install-browser",
            "--port",
            str(server.port),
            "--data-dir",
            str(data_dir),
        ],
    )
    assert res.exit_code == EXIT_OK, res.output
    payload = json.loads(res.stdout)
    service = next(s for s in payload["steps"] if s["name"] == "service")
    assert service["status"] == "ok", service
    assert payload["local_ready"] is True
    mcp = next(c for c in payload["doctor"]["checks"] if c["id"] == "mcp")
    assert mcp["status"] == "pass"
    # Server already answered as our instance -> restart (pick up new config), never a 2nd copy.
    assert fake_manager.actions()[:2] == ["install", "restart"]


# --------------------------------------------------------------------------------------
# 4. service / up / down with a mocked service manager
# --------------------------------------------------------------------------------------
def test_service_subcommands_json_with_mocked_manager(
    tmp_path: Path, fake_manager: _FakeServiceManager
) -> None:
    data_dir = tmp_path / "svc data"
    for action in ("install", "status", "start", "stop", "uninstall"):
        res = runner.invoke(
            cli_app, ["service", action, "--json", "--data-dir", str(data_dir), "--port", "8765"]
        )
        assert res.exit_code == 0, res.output
        payload = json.loads(res.stdout)
        assert payload["action"] == action
        assert payload["ok"] is True
        assert payload["status"]["backend"] == "fake"
        assert payload["server_url"] == "http://127.0.0.1:8765"
        assert payload["with_tunnel"] is False
        if action == "install":
            assert payload["status"]["installed"] is True
            assert payload["paths"]
        if action == "start":
            assert payload["status"]["running"] is True
        if action == "stop":
            assert payload["status"]["running"] is False
        if action == "uninstall":
            assert payload["status"]["installed"] is False

    acted = [a for a in fake_manager.actions() if a != "status"]
    assert acted == ["install", "start", "stop", "uninstall"]
    spec = fake_manager.calls[0][1]
    assert spec.data_dir == data_dir
    assert spec.port == 8765


def test_service_install_dot_without_credentials_keeps_tunnel_disabled(
    tmp_path: Path, fake_manager: _FakeServiceManager
) -> None:
    data_dir = tmp_path / "data"
    res = runner.invoke(
        cli_app, ["service", "install", "--dot", "--json", "--data-dir", str(data_dir)]
    )
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["with_tunnel"] is False


def test_up_and_down_with_mocked_manager(
    tmp_path: Path,
    fake_http_server: Callable[[Responder], _FakeServer],
    fake_manager: _FakeServiceManager,
) -> None:
    data_dir = tmp_path / "up data"
    settings = Settings(data_dir=data_dir)
    settings.ensure_dirs()
    SecretStore(settings.secrets_dir).ensure_keys()
    server = fake_http_server(_our_instance_responder(data_dir))

    res_up = runner.invoke(
        cli_app, ["up", "--data-dir", str(data_dir), "--port", str(server.port)]
    )
    assert res_up.exit_code == 0, res_up.output
    assert "fake" in res_up.stdout
    assert fake_manager.actions()[:2] == ["install", "restart"]

    res_down = runner.invoke(cli_app, ["down", "--data-dir", str(data_dir)])
    assert res_down.exit_code == 0, res_down.output
    assert fake_manager.actions()[-1] == "stop"


def test_up_refuses_foreign_port_with_exit_40(
    tmp_path: Path,
    fake_http_server: Callable[[Responder], _FakeServer],
    fake_manager: _FakeServiceManager,
) -> None:
    server = fake_http_server(_foreign_responder)
    res = runner.invoke(
        cli_app, ["up", "--data-dir", str(tmp_path / "d"), "--port", str(server.port)]
    )
    assert res.exit_code == EXIT_SECURITY_FAIL, res.output
    assert "PORT_CONFLICT" in res.stderr
    assert fake_manager.actions() == []


def test_up_foreground_runs_uvicorn_without_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_manager: _FakeServiceManager
) -> None:
    import uvicorn

    captured: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda _app, **kw: captured.update(kw))
    res = runner.invoke(
        cli_app, ["up", "--foreground", "--data-dir", str(tmp_path / "fg"), "--port", "8124"]
    )
    assert res.exit_code == 0, res.output
    assert captured["port"] == 8124
    assert captured["access_log"] is False
    assert fake_manager.actions() == []
