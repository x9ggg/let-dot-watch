"""Check the decisions an installer or an agent can actually make from the reports."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock, Mock
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import FastAPI
from typer.testing import CliRunner

from let_dot_watch.auth.manager import AuthManager, create_auth_router
from let_dot_watch.bootstrap import runner
from let_dot_watch.cli import app
from let_dot_watch.config import SecretKeyMissing, SecretStore, Settings
from let_dot_watch.platforms.paths import compute_instance_id
from let_dot_watch.setup import doctor
from let_dot_watch.setup.models import ModelInstallResult

ROOT = Path(__file__).resolve().parents[2]


def _report(
    *, active: int = 1, event_status: str = "pass", platform_failed: bool = False
) -> doctor.DoctorReport:
    checks = [
        doctor.CheckResult(key, key, "pass", "ok")
        for key in ("sqlite", "secrets", "ffmpeg", "asr", "browser", "mcp")
    ]
    checks.extend(
        [
            doctor.CheckResult("tunnel", "mcp", "pass", "ok", details={"dot_enabled": True}),
            doctor.CheckResult(
                "events", "events", event_status, "events", details={"active_subscriptions": active}
            ),
            doctor.CheckResult(
                "platform.youtube",
                "platforms",
                "fail" if platform_failed else "warn",
                "expired" if platform_failed else "optional",
                details={"has_auth": platform_failed},
            ),
        ]
    )
    return doctor.DoctorReport(tuple(checks), strict_live=True)


@pytest.mark.parametrize(
    ("report", "expected_exit", "dot_ready"),
    [
        (_report(), 0, True),
        (_report(active=0, event_status="warn"), 10, False),
        (_report(event_status="fail"), 50, False),
        (_report(platform_failed=True), 50, True),
    ],
)
async def test_bootstrap_dot_acceptance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    report: doctor.DoctorReport,
    expected_exit: int,
    dot_ready: bool,
) -> None:
    install = runner._Runner(runner.BootstrapOptions(data_dir=tmp_path, dot=True))
    install.service_started = True
    monkeypatch.setattr(install, "has_dot_creds", lambda: True)
    monkeypatch.setattr(runner, "run_doctor", AsyncMock(return_value=report))
    await install.stage_doctor()
    result = install.finalize()
    assert result.exit_code == expected_exit
    assert result.fully_connected is dot_ready
    assert result.local_ready
    assert report.ok is (expected_exit == 0)
    if expected_exit == 10:
        assert [a["code"] for a in result.next_actions if a["required"]] == [
            "DOT_SUBSCRIPTION_REQUIRED"
        ]
    if expected_exit == 0:
        assert all(not a["required"] for a in result.next_actions)


@pytest.mark.parametrize("failure", ["browser", "asr"])
def test_failed_requested_dependency_cannot_report_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    install = runner._Runner(runner.BootstrapOptions(data_dir=tmp_path))
    install.doctor_report = _report()
    if failure == "browser":
        monkeypatch.setattr(runner.importlib.util, "find_spec", lambda _: object())
        monkeypatch.setattr(
            runner.subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess([], 1, b"", b"private diagnostic"),
        )
        install.stage_browser()
    else:
        monkeypatch.setattr(
            runner,
            "download_sensevoice_model",
            lambda *a, **kw: ModelInstallResult(
                tmp_path, {}, None, 0, True, False, "missing runtime"
            ),
        )
        install.stage_asr_model()
    report = install.finalize()
    assert report.status == "failed" and report.exit_code == 20
    assert report.next_actions[0]["actor"] == "agent" and report.next_actions[0]["required"]
    assert "private diagnostic" not in report.to_json()


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (400, {}),
        (404, {}),
        (200, {"error": "invalid"}),
        (200, {"jsonrpc": "2.0", "id": 1, "result": {}}),
        (
            200,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "serverInfo": {},
                },
            },
        ),
    ],
)
async def test_doctor_rejects_invalid_init_or_missing_tools(
    tmp_path: Path, status: int, body: dict[str, object]
) -> None:
    responses = iter(
        [
            httpx.Response(
                200, json={"service": "let-dot-watch", "instance_id": compute_instance_id(tmp_path)}
            ),
            httpx.Response(401),
            httpx.Response(403),
            httpx.Response(status, json=body),
            httpx.Response(200, json={"jsonrpc": "2.0", "id": 2, "result": {"tools": []}}),
        ]
    )
    store = Mock()
    store.get_mcp_key.return_value = "test-mcp"
    store.get_ingest_key.return_value = "test-ingest"
    result = await doctor._check_mcp(
        Settings(data_dir=tmp_path),
        store,
        server_url="http://127.0.0.1:8000",
        probe_network=True,
        strict_live=True,
        transport=httpx.MockTransport(lambda _: next(responses)),
    )
    assert result.status == "fail"


def test_follow_up_keeps_instance_and_dot_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("let_dot_watch.cli.in_container", lambda: False)
    data_dir = tmp_path / "测试 Alex's files"
    install = runner._Runner(
        runner.BootstrapOptions(
            data_dir=data_dir,
            dot=True,
            port=18001,
            install_model=False,
            platform_override="darwin",
        )
    )
    args = shlex.split(install.retry_command())
    assert "--dot" in args and "--json" in args and "--no-install-model" in args
    assert args[args.index("--data-dir") + 1] == str(data_dir)
    assert args[args.index("--port") + 1] == "18001"
    assert "Alex''s files" in runner.instance_command(install.settings, "doctor", windows=True)
    result = CliRunner().invoke(
        app,
        [
            "setup",
            "--dot",
            "--non-interactive",
            "--data-dir",
            str(data_dir),
            "--port",
            "18001",
        ],
    )
    assert result.exit_code == 0
    assert "--port 18001" in result.output
    assert "http://127.0.0.1:18001" in result.output


async def test_youtube_callback_is_stable_and_state_is_single_use(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path)
    store = SecretStore(settings.secrets_dir)
    store.ensure_keys()
    store.save_youtube_client("example.apps.googleusercontent.com", "test-client-secret")
    assert all(check.ok for check in store.check_permissions())
    exchanges = 0
    started = asyncio.Event()
    allow_completion = asyncio.Event()

    async def exchange(request: httpx.Request) -> httpx.Response:
        nonlocal exchanges
        exchanges += 1
        form = parse_qs(request.content.decode())
        assert form["redirect_uri"] == ["http://localhost/login/oauth/callback"]
        assert form["client_secret"] == ["test-client-secret"]
        started.set()
        await allow_completion.wait()
        return httpx.Response(200, json={"access_token": "sample", "refresh_token": "test"})

    now = 100.0
    async with httpx.AsyncClient(transport=httpx.MockTransport(exchange)) as client:
        manager = AuthManager(
            settings=settings, secret_store=store, http_client=client, clock=lambda: now
        )
        application = FastAPI()
        application.include_router(create_auth_router(manager))
        callback = "/login/oauth/callback"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=application), base_url="http://localhost"
        ) as browser:
            states = []
            for _ in range(3):
                link = manager.create_session("youtube", base_url="http://localhost")
                response = await browser.get(link.url)
                assert response.status_code == 200 and "test-client-secret" not in response.text
                session = await manager.get_verified_session(link.session_id, link.token)
                assert session.youtube_oauth is not None
                assert session.youtube_oauth.redirect_uri == "http://localhost" + callback
                states.append(session.youtube_oauth.state)
            assert len(set(states)) == 3
            invalid = await browser.get(callback, params={"error": "denied", "state": "wrong"})
            assert invalid.status_code == 400 and manager.active_session_count == 3
            params = {"code": "test-code", "state": states[1]}
            pending = asyncio.create_task(browser.get(callback, params=params))
            await asyncio.wait_for(started.wait(), timeout=3)
            replay = await browser.get(callback, params=params)
            assert replay.status_code == 400
            allow_completion.set()
            assert (await pending).status_code == 200
            params["state"] = states[0]
            assert (await browser.get(callback, params=params)).status_code == 200
            now += settings.login_session_ttl_sec + 1
            params["state"] = states[2]
            assert (await browser.get(callback, params=params)).status_code == 410
            assert manager.active_session_count == 0 and exchanges == 2


def test_youtube_setup_requires_local_prompt_and_preserves_master_key_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = ["setup", "--youtube", "--data-dir", str(tmp_path)]
    assert CliRunner().invoke(app, [*command, "--non-interactive"]).exit_code == 30
    from let_dot_watch import cli

    # Simulate the human prompt boundary only, without reading any live credentials.
    values = iter(["client.test", "test-client-secret"])
    monkeypatch.setattr(cli, "_prompt_optional", lambda *a, **kw: next(values))
    monkeypatch.setattr(cli, "sys", Mock(stdin=Mock(isatty=lambda: True)))
    result = CliRunner().invoke(app, command)
    assert result.exit_code == 0 and "test-client-secret" not in result.output
    store = SecretStore(tmp_path / "secrets")
    assert store.youtube_client() == ("client.test", "test-client-secret")
    store.master_key_path.unlink()
    with pytest.raises(SecretKeyMissing):
        store.ensure_keys()


@pytest.mark.skipif(os.name == "nt", reason="Bash launcher")
def test_bash_launcher_keeps_old_source_and_reports_early_failure(tmp_path: Path) -> None:
    old = tmp_path / ".local/share/let-dot-watch-src"
    old.mkdir(parents=True)
    sentinel = old / "uncommitted"
    sentinel.write_text("keep")
    tools = tmp_path / "bin"
    tools.mkdir()
    for name, content in {
        "uv": 'printf "%s\\n" "$@" > "$HOME/uv-args"; exit 1',
        "ffmpeg": "exit 0",
        "tunnel-client": "exit 0",
    }.items():
        path = tools / name
        path.write_text("#!/bin/sh\n" + content + "\n")
        path.chmod(0o755)
    result = subprocess.run(
        ["bash", "-s", "--", "--json"],
        cwd=tmp_path,
        input=(ROOT / "scripts/install.sh").read_text(),
        env={"HOME": str(tmp_path), "PATH": f"{tools}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 20
    assert json.loads(result.stdout)["stage"] == "launcher"
    assert "let-dot-watch[asr,login] @ https://" in (tmp_path / "uv-args").read_text()
    assert sentinel.read_text() == "keep"
