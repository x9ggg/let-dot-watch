"""Idempotent one-shot ``let-dot-watch bootstrap`` orchestrator.

Contract (see ``INSTALL.md`` §2):

- Exit codes: ``0`` ready, ``10`` local ready but human-only actions pending, ``20`` network /
  external dependency missing, ``30`` needs user choice / permission, ``40`` security check
  failed, ``50`` service start / live self-check failed.
- The report never contains secret values (only key *names* and non-secret metadata).
- All stages are idempotent and serialized via a cross-process ``.bootstrap.lock``.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import json
import os
import platform as _platform
import shlex
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal, TypedDict

import httpx

from let_dot_watch import __version__
from let_dot_watch.config import (
    SUPPORTED_PLATFORMS,
    SecretError,
    SecretKeyMissing,
    SecretStore,
    Settings,
)
from let_dot_watch.db import Database
from let_dot_watch.media.audio import probe_ffmpeg_capabilities
from let_dot_watch.platforms.paths import (
    compute_instance_id,
    detect_legacy_linux_data_dir,
    instance_config_path,
    is_in_container,
)
from let_dot_watch.platforms.security import atomic_write_private, file_lock
from let_dot_watch.service.base import ServiceError, ServiceManager, ServiceSpec
from let_dot_watch.service.manager import get_service_manager
from let_dot_watch.setup.doctor import (
    DoctorReport,
    check_healthz_payload,
    host_os_name,
    run_doctor,
)
from let_dot_watch.setup.models import ModelDownloadError, download_sensevoice_model
from let_dot_watch.setup.tunnel import (
    TUNNEL_ENV_FILENAME,
    TunnelInstallError,
    detect_host_arch,
    find_tunnel_client,
    install_native_binary,
    read_env_file,
)

EXIT_OK: Final = 0
EXIT_NEEDS_USER_ACTION: Final = 10
EXIT_DEP_UNAVAILABLE: Final = 20
EXIT_NEEDS_CHOICE: Final = 30
EXIT_SECURITY_FAIL: Final = 40
EXIT_SERVICE_FAIL: Final = 50

SCHEMA_VERSION: Final = 1

#: Priority used when several stages fail: security > choice > dependency > service.
_FAILURE_PRIORITY: Final[tuple[int, ...]] = (
    EXIT_SECURITY_FAIL,
    EXIT_NEEDS_CHOICE,
    EXIT_DEP_UNAVAILABLE,
    EXIT_SERVICE_FAIL,
)

StepStatus = Literal["ok", "skipped", "warn", "fail"]
ReportStatus = Literal["ready", "needs_user_action", "failed"]
HealthState = Literal["down", "ours", "foreign", "unhealthy"]

_SECURITY_TOKENS: Final[tuple[str, ...]] = (
    "sha256",
    "SHA-256",
    "已拦截",
    "已拒绝",
    "拒绝",
    "非 HTTPS",
    "tar-slip",
    "穿越",
    "符号链接",
    "反斜杠",
    "绝对路径",
    "特殊设备",
    "重复",
    "损坏",
)


@dataclass(slots=True)
class BootstrapOptions:
    """Inputs for :func:`run_bootstrap` (mirrors the ``bootstrap`` CLI flags)."""

    data_dir: Path | None = None
    host: str | None = None
    port: int | None = None
    dot: bool = False
    install_model: bool = True
    install_browser: bool = True
    #: ``None`` = automatic (install the tunnel client only when ``dot`` is requested).
    install_tunnel: bool | None = None
    install_service: bool = True
    start: bool = True
    non_interactive: bool = False
    #: Seconds to wait for ``/healthz`` after starting the service.
    health_timeout_sec: float = 15.0
    #: Human progress sink (the CLI routes it to stderr so ``--json`` stdout stays pure).
    progress: Callable[[str], None] | None = None
    #: Test seams.
    service_manager: ServiceManager | None = None
    http_transport: httpx.AsyncBaseTransport | None = None
    legacy_root: Path = Path("/data")
    platform_override: str | None = None


@dataclass(slots=True)
class BootstrapStep:
    """One recorded bootstrap stage (never contains secret values)."""

    name: str
    status: StepStatus
    detail: str = ""
    duration_ms: int = 0
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "duration_ms": self.duration_ms,
        }
        if self.data:
            payload["data"] = self.data
        return payload


class NextAction(TypedDict):
    code: str
    actor: Literal["user", "agent"]
    required: bool
    title: str
    command_or_hint: str


@dataclass(slots=True)
class BootstrapReport:
    """Structured machine-readable result (``bootstrap --json`` stdout document)."""

    status: ReportStatus
    local_ready: bool
    fully_connected: bool
    platform: str
    arch: str
    data_dir: str
    server_url: str
    steps: list[BootstrapStep]
    doctor: dict[str, Any] | None
    next_actions: list[NextAction]
    exit_code: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "status": self.status,
            "local_ready": self.local_ready,
            "fully_connected": self.fully_connected,
            "platform": self.platform,
            "arch": self.arch,
            "data_dir": self.data_dir,
            "server_url": self.server_url,
            "steps": [s.to_dict() for s in self.steps],
            "doctor": self.doctor,
            "next_actions": list(self.next_actions),
            "exit_code": self.exit_code,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)


def _action(
    code: str,
    title: str,
    command_or_hint: str,
    *,
    actor: Literal["user", "agent"] = "user",
    required: bool = True,
) -> NextAction:
    return {
        "code": code,
        "actor": actor,
        "required": required,
        "title": title,
        "command_or_hint": command_or_hint,
    }


def instance_command(
    settings: Settings,
    *args: str,
    windows: bool = False,
    data_dir: Path | None = None,
) -> str:
    """Render a copyable follow-up for the same instance in Bash or PowerShell."""
    command = ["let-dot-watch", *args, "--data-dir", str(data_dir or settings.data_dir)]
    if args[0] in {"bootstrap", "setup", "up"}:
        command.extend(["--host", settings.host, "--port", str(settings.port)])
    elif args[0] in {"doctor", "login"}:
        command.extend(["--server-url", server_url_for(settings)])
    if windows:
        return " ".join(
            "'" + arg.replace("'", "''") + "'" if not arg.replace("-", "").isalnum() else arg
            for arg in command
        )
    return shlex.join(command)


def _connect_host(host: str) -> str:
    return "127.0.0.1" if host in {"0.0.0.0", "::", ""} else host


def server_url_for(settings: Settings) -> str:
    host = _connect_host(settings.host)
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"http://{host}:{settings.port}"


def _host_arch() -> str:
    try:
        return detect_host_arch()
    except TunnelInstallError:
        return _platform.machine().strip().lower() or "unknown"


def _ffmpeg_hint(host: str) -> str:
    if host == "darwin":
        return "brew install ffmpeg"
    if host == "windows":
        return "winget install -e --id Gyan.FFmpeg"
    return "sudo apt-get update && sudo apt-get install -y ffmpeg xvfb"


def _classify_install_error(exc: BaseException) -> int:
    """Map a model / tunnel install error to a security (40) or dependency (20) exit code."""
    if isinstance(exc, httpx.HTTPError) or isinstance(exc.__cause__, httpx.HTTPError):
        return EXIT_DEP_UNAVAILABLE
    message = str(exc)
    if "下载失败" in message or "下载模型失败" in message or "不支持的" in message:
        return EXIT_DEP_UNAVAILABLE
    if any(token in message for token in _SECURITY_TOKENS):
        return EXIT_SECURITY_FAIL
    return EXIT_DEP_UNAVAILABLE


def _resolve_let_dot_watch_bin() -> Path:
    found = shutil.which("let-dot-watch")
    if found:
        return Path(found)
    return Path(sys.argv[0]).resolve()


def _is_initialized(data_dir: Path) -> bool:
    try:
        return (data_dir / "let-dot-watch.db").exists() or (
            data_dir / "secrets" / "master.key"
        ).exists()
    except OSError:
        return False


def _same_dir(a: Path, b: Path) -> bool:
    try:
        return a.resolve() == b.resolve()
    except OSError:
        return a == b


def detect_multiple_installations(opts: BootstrapOptions, settings: Settings) -> Path | None:
    """Return the legacy ``/data`` dir when it conflicts with the default data dir."""
    if opts.data_dir is not None:
        return None
    if os.environ.get("LET_DOT_WATCH_DATA_DIR", "").strip():
        return None
    if opts.platform_override is None and is_in_container():
        return None
    legacy = detect_legacy_linux_data_dir(
        platform_name=opts.platform_override,
        legacy_root=opts.legacy_root,
    )
    if legacy is None or _same_dir(legacy, settings.data_dir):
        return None
    if not _is_initialized(settings.data_dir):
        return None
    return legacy


def _write_instance_json(settings: Settings) -> Path:
    path = instance_config_path(settings.data_dir)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "host": settings.host,
        "port": settings.port,
        "data_dir": str(settings.data_dir),
        "instance_id": compute_instance_id(settings.data_dir),
        "version": __version__,
        "server_url": server_url_for(settings),
    }
    data = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    try:
        if path.is_file() and path.read_bytes() == data:
            return path
    except OSError:
        pass
    atomic_write_private(path, data, mode=0o600)
    return path


async def probe_local_instance(
    server_url: str,
    data_dir: Path,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout: float = 2.0,
) -> tuple[HealthState, str]:
    """Probe ``/healthz`` (never through proxies) and classify who answers on the port."""
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            resp = await client.get(f"{server_url.rstrip('/')}/healthz")
    except httpx.HTTPError as exc:
        return "down", type(exc).__name__
    if resp.status_code != 200:
        return "unhealthy", f"/healthz -> HTTP {resp.status_code}"
    try:
        payload: Any = resp.json()
    except ValueError:
        payload = None
    problem = check_healthz_payload(payload, data_dir)
    if problem is not None:
        return "foreign", problem
    return "ours", "/healthz -> 200 (service=let-dot-watch, instance_id matched)"


class _Runner:
    def __init__(self, opts: BootstrapOptions) -> None:
        self.opts = opts
        base = Settings.from_env(data_dir=opts.data_dir)
        updates: dict[str, Any] = {}
        if opts.host is not None:
            updates["host"] = opts.host
        if opts.port is not None:
            updates["port"] = opts.port
        updates["data_dir"] = base.data_dir.expanduser().absolute()
        self.settings = base.model_copy(update=updates)
        self.store = SecretStore(self.settings.secrets_dir)
        self.host_os = opts.platform_override or host_os_name()
        self.arch = _host_arch()
        self.server_url = server_url_for(self.settings)
        self.steps: list[BootstrapStep] = []
        self.failures: list[int] = []
        self.actions: list[NextAction] = []
        self.tunnel_bin: Path | None = None
        self.service_started = False
        self.doctor_report: DoctorReport | None = None
        self.local_core_ok = True

    # ------------------------------------------------------------------ helpers
    def log(self, message: str) -> None:
        if self.opts.progress is not None:
            self.opts.progress(message)

    def record(
        self,
        name: str,
        status: StepStatus,
        detail: str,
        started: float,
        *,
        failure: int | None = None,
        data: dict[str, Any] | None = None,
    ) -> None:
        duration_ms = int((time.monotonic() - started) * 1000)
        self.steps.append(
            BootstrapStep(name=name, status=status, detail=detail, duration_ms=duration_ms, data=data or {})
        )
        if failure is not None:
            self.failures.append(failure)
        badge = {"ok": "✓", "skipped": "-", "warn": "!", "fail": "✗"}[status]
        self.log(f"{badge} [{name}] {detail}")

    def skip(self, name: str, detail: str) -> None:
        self.record(name, "skipped", detail, time.monotonic())

    def add_action(self, action: NextAction) -> None:
        if all(a["code"] != action["code"] for a in self.actions):
            self.actions.append(action)

    def command(self, *args: str, data_dir: Path | None = None) -> str:
        return instance_command(
            self.settings, *args, windows=self.host_os == "windows", data_dir=data_dir
        )

    def retry_command(self, *, data_dir: Path | None = None) -> str:
        args = [
            "bootstrap",
            "--non-interactive",
            "--json",
            "--dot" if self.opts.dot else "--no-dot",
        ]
        for name in ("install_model", "install_browser", "install_service", "start"):
            if not getattr(self.opts, name):
                args.append("--no-" + name.replace("_", "-"))
        if self.opts.install_tunnel is not None:
            args.append("--install-tunnel" if self.opts.install_tunnel else "--no-install-tunnel")
        return self.command(*args, data_dir=data_dir)

    def has_dot_creds(self) -> bool:
        try:
            has_key = self.store.has_openai_key()
        except (OSError, SecretError):
            has_key = False
        env = read_env_file(self.settings.secrets_dir / TUNNEL_ENV_FILENAME)
        return has_key and bool(env.get("CONTROL_PLANE_TUNNEL_ID", "").strip())

    # ------------------------------------------------------------------ stages
    def _ensure_dirs(self) -> bool:
        started = time.monotonic()
        try:
            self.settings.ensure_dirs()
        except PermissionError as exc:
            self.record(
                "storage_and_keys",
                "fail",
                f"无法创建数据目录（权限不足）：{self.settings.data_dir}（{exc.strerror or exc}）",
                started,
                failure=EXIT_NEEDS_CHOICE,
            )
            self.add_action(
                _action(
                    "DATA_DIR_UNWRITABLE",
                    "数据目录不可写",
                    "使用 `--data-dir <可写路径>` 指定当前用户可写的数据目录后重试。",
                )
            )
            return False
        except OSError as exc:
            self.record(
                "storage_and_keys",
                "fail",
                f"初始化数据目录失败：{type(exc).__name__}: {exc}",
                started,
                failure=EXIT_NEEDS_CHOICE,
            )
            return False
        return True

    async def stage_storage_async(self) -> bool:
        started = time.monotonic()
        if not self._ensure_dirs():
            self.local_core_ok = False
            return False
        try:
            db_info = await _init_db(self.settings)
            created = self.store.ensure_keys()
            instance_path = _write_instance_json(self.settings)
        except SecretKeyMissing as exc:
            self.record(
                "storage_and_keys",
                "fail",
                f"安全拦截：{exc}",
                started,
                failure=EXIT_SECURITY_FAIL,
            )
            self.add_action(
                _action(
                    "MASTER_KEY_MISSING",
                    "master.key 丢失但仍存在加密凭据",
                    f"从备份恢复 `{self.store.master_key_path}`；若确认放弃旧凭据，"
                    f"请手动移走 `{self.store.secrets_dir}` 下的 auth_*.enc 后重跑 bootstrap。",
                )
            )
            self.local_core_ok = False
            return False
        except SecretError as exc:
            self.record(
                "storage_and_keys",
                "fail",
                f"安全拦截：{exc}",
                started,
                failure=EXIT_SECURITY_FAIL,
            )
            self.local_core_ok = False
            return False
        except OSError as exc:
            self.record(
                "storage_and_keys",
                "fail",
                f"初始化数据库或密钥失败：{type(exc).__name__}: {exc}",
                started,
                failure=EXIT_NEEDS_CHOICE,
            )
            self.local_core_ok = False
            return False

        key_summary = ", ".join(
            f"{name}({'created' if is_new else 'kept'})" for name, is_new in created.items()
        )
        self.record(
            "storage_and_keys",
            "ok",
            f"数据目录与 SQLite {db_info.get('sqlite_version', '?')} "
            f"({db_info.get('journal_mode', '?')}) 就绪；密钥：{key_summary}",
            started,
            data={
                "data_dir": str(self.settings.data_dir),
                "db_path": str(self.settings.db_path),
                "instance_json": str(instance_path),
                "instance_id": compute_instance_id(self.settings.data_dir),
                "keys": {name: ("created" if is_new else "kept") for name, is_new in created.items()},
            },
        )
        return True

    def stage_ffmpeg(self) -> None:
        started = time.monotonic()
        caps = probe_ffmpeg_capabilities()
        data = {
            "path": caps.get("path"),
            "version": caps.get("version"),
            "supports_fd_protocol": bool(caps.get("supports_fd_protocol")),
        }
        if not caps.get("available"):
            hint = _ffmpeg_hint(self.host_os)
            self.record(
                "ffmpeg",
                "fail",
                f"未找到可用的 FFmpeg（安装命令：{hint}）",
                started,
                failure=EXIT_DEP_UNAVAILABLE,
                data=data,
            )
            self.add_action(
                _action(
                    "FFMPEG_MISSING",
                    "安装 FFmpeg",
                    hint,
                    actor="user" if self.host_os == "linux" else "agent",
                )
            )
            return
        if not data["supports_fd_protocol"]:
            self.record(
                "ffmpeg",
                "warn",
                f"FFmpeg {data['version']} 可用但不支持 fd: 协议，将回退为 stdin 管道",
                started,
                data=data,
            )
            return
        self.record("ffmpeg", "ok", f"FFmpeg {data['version']}：{data['path']}", started, data=data)

    def stage_asr_model(self) -> None:
        if not self.opts.install_model:
            self.skip("asr_model", "已跳过离线语音模型（--no-install-model）")
            return
        started = time.monotonic()
        model_dir = self.settings.effective_asr_model_dir
        self.log(f"… [asr_model] 准备 SenseVoiceSmall INT8 权重：{model_dir}")
        try:
            result = download_sensevoice_model(
                model_dir, num_threads=self.settings.asr_num_threads
            )
        except (ModelDownloadError, httpx.HTTPError, OSError) as exc:
            code = (
                EXIT_DEP_UNAVAILABLE
                if isinstance(exc, OSError)
                else _classify_install_error(exc)
            )
            self.record(
                "asr_model",
                "fail",
                f"模型下载/校验失败：{exc}",
                started,
                failure=code,
            )
            if code == EXIT_DEP_UNAVAILABLE:
                self.add_action(
                    _action(
                        "MODEL_DOWNLOAD_FAILED",
                        "离线语音模型下载失败",
                        f"检查代理和模型下载地址，再运行 `{self.command('download-model')}`。",
                        actor="agent",
                    )
                )
            return
        state = "已存在" if result.already_present else "已下载并通过安全解压"
        data = {"model_dir": str(result.model_dir), "asr_ready": result.asr_ready}
        if result.asr_ready:
            self.record("asr_model", "ok", f"SenseVoiceSmall 权重{state}，运行依赖可用", started, data=data)
        else:
            self.record(
                "asr_model",
                "fail",
                f"SenseVoiceSmall 权重{state}，运行时未就绪：{result.asr_detail}",
                started,
                failure=EXIT_DEP_UNAVAILABLE,
                data=data,
            )
            self.add_action(
                _action(
                    "ASR_NOT_READY",
                    "修复离线转写",
                    "检查 asr 扩展与模型文件，修复依赖后重新自检。",
                    actor="agent",
                )
            )

    def stage_browser(self) -> None:
        if not self.opts.install_browser:
            self.skip("browser", "已跳过 Playwright Chromium（--no-install-browser）")
            return
        started = time.monotonic()
        if importlib.util.find_spec("playwright") is None:
            detail = "缺少 playwright，请安装 login 扩展"
        else:
            self.log("… [browser] 安装/校验 Playwright Chromium")
            try:
                proc = subprocess.run(
                    [sys.executable, "-m", "playwright", "install", "chromium"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=300,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                detail = f"Playwright Chromium 安装失败（{type(exc).__name__}）"
            else:
                if proc.returncode == 0:
                    self.record("browser", "ok", "Playwright Chromium 安装命令成功", started)
                    return
                detail = f"Playwright Chromium 安装失败（exit {proc.returncode}）"
        self.record("browser", "fail", detail, started, failure=EXIT_DEP_UNAVAILABLE)
        self.add_action(
            _action(
                "BROWSER_INSTALL_FAILED",
                "修复浏览器安装",
                "检查 login 扩展、网络与 PLAYWRIGHT_DOWNLOAD_HOST，修复后按原参数重试。",
                actor="agent",
            )
        )

    def stage_tunnel_client(self) -> None:
        wants = self.opts.dot or self.opts.install_tunnel is True
        if not wants:
            self.skip("tunnel_client", "未启用 Dot（--dot）且未请求安装 tunnel-client")
            return
        started = time.monotonic()
        found = find_tunnel_client(self.settings.data_dir)
        if found is not None:
            self.tunnel_bin = found
            self.record("tunnel_client", "ok", f"已找到 tunnel-client：{found}", started)
            return
        if self.opts.install_tunnel is False:
            self.record(
                "tunnel_client",
                "warn",
                "未找到 tunnel-client 且已指定 --no-install-tunnel",
                started,
            )
            self.add_action(
                _action(
                    "TUNNEL_CLIENT_MISSING",
                    "安装官方 tunnel-client",
                    f"按安装手册准备隧道客户端，或运行 `{self.command('setup', '--dot', '--install-tunnel', '--non-interactive')}`。",
                    actor="agent",
                )
            )
            return
        self.log("… [tunnel_client] 下载官方 tunnel-client 并校验 SHA-256")
        try:
            installed = install_native_binary(self.settings.bin_dir)
        except (TunnelInstallError, httpx.HTTPError, OSError) as exc:
            code = (
                EXIT_DEP_UNAVAILABLE
                if isinstance(exc, OSError)
                else _classify_install_error(exc)
            )
            hint = (
                "macOS 推荐：`brew install openai/tools/tunnel-client`（官方签名）"
                if self.host_os == "darwin"
                else "检查网络/HTTPS_PROXY 后重试 `let-dot-watch bootstrap --dot`"
            )
            self.record(
                "tunnel_client",
                "fail",
                f"tunnel-client 安装失败：{exc}；{hint}",
                started,
                failure=code,
            )
            return
        self.tunnel_bin = installed
        detail = f"已校验 SHA-256 并安装 tunnel-client：{installed}"
        if self.host_os == "darwin":
            detail += "（也可改用 `brew install openai/tools/tunnel-client`）"
        self.record("tunnel_client", "ok", detail, started)

    async def stage_service(self) -> None:
        if not self.opts.install_service:
            self.skip("service", "已跳过后台服务注册（--no-install-service）")
            return
        if is_in_container():
            self.skip("service", "容器内运行：由 Docker Compose 托管服务")
            return
        started = time.monotonic()
        with_tunnel = bool(self.opts.dot and self.has_dot_creds() and self.tunnel_bin is not None)
        spec = ServiceSpec(
            data_dir=self.settings.data_dir,
            let_dot_watch_bin=_resolve_let_dot_watch_bin(),
            host=self.settings.host,
            port=self.settings.port,
            with_tunnel=with_tunnel,
            tunnel_bin=self.tunnel_bin,
        )
        state: HealthState = "down"
        detail = ""
        if self.opts.start:
            state, detail = await probe_local_instance(
                self.server_url, self.settings.data_dir, transport=self.opts.http_transport
            )
            if state in {"foreign", "unhealthy"}:
                self._port_conflict(started, detail, {})
                return
        try:
            manager = self.opts.service_manager or get_service_manager()
            installed_paths = manager.install(spec)
        except ServiceError as exc:
            self.record("service", "fail", f"注册后台服务失败：{exc}", started, failure=EXIT_SERVICE_FAIL)
            return
        backend = getattr(manager, "backend_name", type(manager).__name__)
        data: dict[str, Any] = {
            "backend": backend,
            "with_tunnel": with_tunnel,
            "config_paths": [str(p) for p in installed_paths],
        }
        if not self.opts.start:
            self.record("service", "ok", f"已注册 {backend} 后台服务（--no-start，未启动）", started, data=data)
            return

        try:
            if state == "ours":
                manager.restart(spec)
            else:
                manager.start(spec)
        except ServiceError as exc:
            self.record("service", "fail", f"启动后台服务失败：{exc}", started, failure=EXIT_SERVICE_FAIL, data=data)
            self._service_logs_action()
            return

        deadline = time.monotonic() + max(0.0, self.opts.health_timeout_sec)
        last_detail = detail
        while True:
            state, last_detail = await probe_local_instance(
                self.server_url, self.settings.data_dir, transport=self.opts.http_transport
            )
            if state == "ours":
                self.service_started = True
                self.record(
                    "service",
                    "ok",
                    f"{backend} 后台服务已启动并通过 /healthz 身份校验（{self.server_url}）",
                    started,
                    data=data,
                )
                return
            if state == "foreign":
                self._port_conflict(started, last_detail, data)
                return
            if time.monotonic() >= deadline:
                break
            await asyncio.sleep(0.5)
        self.record(
            "service",
            "fail",
            f"服务已启动但 {self.server_url}/healthz 未在 {self.opts.health_timeout_sec:.0f}s 内就绪"
            f"（{last_detail}）",
            started,
            failure=EXIT_SERVICE_FAIL,
            data=data,
        )
        self._service_logs_action()

    def _port_conflict(self, started: float, detail: str, data: dict[str, Any]) -> None:
        self.record(
            "service",
            "fail",
            f"PORT_CONFLICT：端口 {self.settings.port} 已被非本实例进程占用（{detail}）",
            started,
            failure=EXIT_SECURITY_FAIL,
            data={**data, "port_conflict": True},
        )
        self.add_action(
            _action(
                "PORT_CONFLICT",
                f"端口 {self.settings.port} 被其他进程占用",
                f"请核对数据目录。更换端口时，仅替换以下命令的 --port 值：`{self.retry_command()}`。",
            )
        )

    def _service_logs_action(self) -> None:
        self.add_action(
            _action(
                "SERVICE_START_FAILED",
                "后台服务启动失败",
                f"查看 `{self.settings.logs_dir}` 中的非敏感日志，或前台运行 "
                f"`{self.command('up', '--foreground')}` 排查。",
                actor="agent",
            )
        )

    async def stage_doctor(self) -> None:
        started = time.monotonic()
        live = self.service_started
        try:
            report = await run_doctor(
                self.settings,
                probe_network=live,
                strict_live=live,
                http_transport=self.opts.http_transport,
            )
        except Exception as exc:  # pragma: no cover - defensive
            self.record("doctor", "fail", f"体检异常：{type(exc).__name__}", started, failure=EXIT_SERVICE_FAIL)
            return
        self.doctor_report = report
        counts = report.counts
        summary = f"{counts['pass']} 通过 / {counts['warn']} 警告 / {counts['fail']} 失败"

        failure: int | None = None
        secrets = report.get("secrets")
        sqlite = report.get("sqlite")
        mcp = report.get("mcp")
        if secrets is not None and secrets.status == "fail":
            failure = EXIT_SECURITY_FAIL
            summary += f"；secrets：{secrets.summary}"
        elif mcp is not None and mcp.status == "fail" and mcp.details.get("port_conflict"):
            failure = EXIT_SECURITY_FAIL
            summary += f"；mcp：{mcp.summary}"
        elif sqlite is not None and sqlite.status == "fail":
            failure = EXIT_SERVICE_FAIL
            summary += f"；sqlite：{sqlite.summary}"
        elif live and mcp is not None and mcp.status == "fail":
            failure = EXIT_SERVICE_FAIL
            summary += f"；mcp：{mcp.summary}"
        elif any(c.status == "fail" and c.id != "tunnel" for c in report.checks):
            failure = EXIT_SERVICE_FAIL
            for check in report.checks:
                if check.status == "fail" and check.id.startswith("platform."):
                    platform = check.id.removeprefix("platform.")
                    self.add_action(
                        _action(
                            f"PLATFORM_{platform.upper()}_FAILED",
                            f"检查 {platform} 的绑定与授权",
                            check.fix or check.summary,
                        )
                    )
        elif (
            self.opts.dot
            and (events := report.get("events"))
            and events.details.get("outbox_counts", {}).get("failed")
        ):
            failure = EXIT_SERVICE_FAIL
            self.add_action(
                _action(
                    "DELIVERY_FAILED",
                    "检查事件投递失败",
                    "检查网络与订阅状态，保留投递记录。",
                    actor="agent",
                )
            )
        if failure is None:
            for check_id, stage, requested in (
                ("browser", "browser", self.opts.install_browser),
                ("asr", "asr_model", self.opts.install_model),
            ):
                dependency = report.get(check_id)
                if requested and (dependency is None or dependency.status != "pass"):
                    failure = EXIT_DEP_UNAVAILABLE
                    if not any(s.name == stage and s.status == "fail" for s in self.steps):
                        self.add_action(
                            _action(
                                f"{check_id.upper()}_NOT_READY",
                                f"检查 {check_id} 运行依赖",
                                f"核对安装环境和数据目录。修复后运行 `{self.retry_command()}`。",
                                actor="agent",
                            )
                        )

        if failure is not None:
            self.record("doctor", "fail", summary, started, failure=failure)
        elif counts["fail"] or counts["warn"]:
            self.record("doctor", "warn", summary, started)
        else:
            self.record("doctor", "ok", summary, started)

    # ------------------------------------------------------------------ finalize
    def _platforms_configured(self) -> bool:
        report = self.doctor_report
        if report is None:
            return any(self.store.has_platform_auth(p) for p in SUPPORTED_PLATFORMS)
        for plat in SUPPORTED_PLATFORMS:
            check = report.get(f"platform.{plat}")
            if check is None:
                continue
            if check.details.get("has_auth") or check.details.get("collection_id"):
                return True
        return False

    def build_next_actions(self) -> None:
        report = self.doctor_report
        if self.opts.dot:
            tunnel = report.get("tunnel") if report is not None else None
            if not self.has_dot_creds():
                self.add_action(
                    _action(
                        "DOT_CREDENTIALS_REQUIRED",
                        "在本机配置 Dot 隧道凭据",
                        f"在自己的终端运行 `{self.command('setup', '--dot')}`，输入 Runtime Key 和 Tunnel ID。不要把凭据发到聊天里。",
                    )
                )
            if tunnel is None or tunnel.status != "pass" or not tunnel.details.get("dot_enabled"):
                self.add_action(
                    _action(
                        "TUNNEL_NOT_READY",
                        "凭据配置后启动并检查隧道",
                        f"运行 `{self.command('up', '--dot')}`，再运行 `{self.command('doctor', '--json', '--strict')}`。",
                        actor="agent",
                    )
                )
            events = report.get("events") if report else None
            if (
                not events
                or events.status != "pass"
                or not events.details.get("active_subscriptions")
            ):
                self.add_action(
                    _action(
                        "DOT_SUBSCRIPTION_REQUIRED",
                        "确认 ChatGPT 连接器和 item.ready 订阅",
                        "隧道就绪后，在 ChatGPT 选择同一条隧道和 No Auth，添加对话指令并启用 item.ready，已有订阅则检查其状态。",
                    )
                )
        if not self._platforms_configured():
            self.add_action(
                _action(
                    "PLATFORM_LOGIN_OPTIONAL",
                    "按需登录平台并绑定收藏夹",
                    f"仅在需要时亲自在本机登录。以 B 站为例：`{self.command('login', 'bilibili')}`，再确认要绑定的收藏夹。",
                    required=False,
                )
            )

    def finalize(self) -> BootstrapReport:
        report = self.doctor_report
        local_ready = bool(self.local_core_ok and report is not None and report.local_ready)
        if (
            not self.service_started
            and self.opts.install_service
            and self.opts.start
            and any(s.name == "service" and s.status == "fail" for s in self.steps)
        ):
            # Service was requested but never came up healthy: not locally ready.
            local_ready = False
        fully_connected = bool(local_ready and report is not None and report.fully_connected)

        if self.failures:
            exit_code = next(c for c in _FAILURE_PRIORITY if c in self.failures)
            status: ReportStatus = "failed"
        else:
            self.build_next_actions()
            if not local_ready:
                exit_code = EXIT_SERVICE_FAIL
                status = "failed"
            elif any(action["required"] for action in self.actions):
                exit_code = EXIT_NEEDS_USER_ACTION
                status = "needs_user_action"
            else:
                exit_code = EXIT_OK
                status = "ready"

        return BootstrapReport(
            status=status,
            local_ready=local_ready,
            fully_connected=fully_connected,
            platform=self.host_os,
            arch=self.arch,
            data_dir=str(self.settings.data_dir),
            server_url=self.server_url,
            steps=self.steps,
            doctor=report.to_dict() if report is not None else None,
            next_actions=self.actions,
            exit_code=exit_code,
        )

    def multiple_installations_report(self, legacy: Path) -> BootstrapReport:
        started = time.monotonic()
        self.record(
            "storage_and_keys",
            "fail",
            f"MULTIPLE_INSTALLATIONS：检测到旧数据目录 {legacy} 与默认目录 "
            f"{self.settings.data_dir} 均已初始化，拒绝自动选择以免数据分裂",
            started,
            failure=EXIT_NEEDS_CHOICE,
        )
        self.add_action(
            _action(
                "MULTIPLE_INSTALLATIONS",
                "选择要使用的数据目录",
                f"继续使用旧目录：`{self.retry_command(data_dir=legacy)}`；"
                f"或使用新目录：`{self.retry_command()}`"
                "（也可设置 LET_DOT_WATCH_DATA_DIR）。",
            )
        )
        return BootstrapReport(
            status="failed",
            local_ready=False,
            fully_connected=False,
            platform=self.host_os,
            arch=self.arch,
            data_dir=str(self.settings.data_dir),
            server_url=self.server_url,
            steps=self.steps,
            doctor=None,
            next_actions=self.actions,
            exit_code=EXIT_NEEDS_CHOICE,
        )


async def _init_db(settings: Settings) -> dict[str, Any]:
    db = Database(settings.db_path)
    try:
        info = await db.init()
    finally:
        await db.close()
    return dict(info)


async def arun_bootstrap(opts: BootstrapOptions) -> BootstrapReport:
    """Async implementation of :func:`run_bootstrap`."""
    runner = _Runner(opts)
    legacy = detect_multiple_installations(opts, runner.settings)
    if legacy is not None:
        return runner.multiple_installations_report(legacy)

    # On failure, let the storage stage record a precise error below.
    with contextlib.suppress(OSError):
        runner.settings.data_dir.mkdir(parents=True, exist_ok=True)

    lock_path = runner.settings.data_dir / ".bootstrap.lock"
    stack = contextlib.ExitStack()
    try:
        stack.enter_context(file_lock(lock_path))
    except OSError as exc:
        started = time.monotonic()
        runner.record(
            "storage_and_keys",
            "fail",
            f"无法获取 bootstrap 锁 {lock_path}：{type(exc).__name__}",
            started,
            failure=EXIT_NEEDS_CHOICE,
        )
        runner.local_core_ok = False
        return runner.finalize()

    try:
        runner.log(f"let-dot-watch bootstrap → {runner.settings.data_dir}")
        if await runner.stage_storage_async():
            runner.stage_ffmpeg()
            runner.stage_asr_model()
            runner.stage_browser()
            runner.stage_tunnel_client()
            security_failed = EXIT_SECURITY_FAIL in runner.failures
            if security_failed:
                runner.skip("service", "因安全检查失败已跳过服务注册")
            else:
                await runner.stage_service()
        else:
            for name in ("ffmpeg", "asr_model", "browser", "tunnel_client", "service"):
                runner.skip(name, "因数据目录/密钥初始化失败已跳过")
        await runner.stage_doctor()
        return runner.finalize()
    finally:
        stack.close()


def run_bootstrap(opts: BootstrapOptions) -> BootstrapReport:
    """Run the full idempotent bootstrap pipeline and return a :class:`BootstrapReport`."""
    return asyncio.run(arun_bootstrap(opts))


__all__ = [
    "EXIT_DEP_UNAVAILABLE",
    "EXIT_NEEDS_CHOICE",
    "EXIT_NEEDS_USER_ACTION",
    "EXIT_OK",
    "EXIT_SECURITY_FAIL",
    "EXIT_SERVICE_FAIL",
    "SCHEMA_VERSION",
    "BootstrapOptions",
    "BootstrapReport",
    "BootstrapStep",
    "arun_bootstrap",
    "detect_multiple_installations",
    "probe_local_instance",
    "run_bootstrap",
    "server_url_for",
]
