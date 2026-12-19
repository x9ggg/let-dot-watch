"""macOS user-level LaunchAgent service manager (zero sudo required)."""

from __future__ import annotations

import os
import plistlib
import re
from pathlib import Path
from typing import Final

from let_dot_watch.service.base import (
    CommandResult,
    CommandRunner,
    ServiceError,
    ServiceSpec,
    ServiceStatus,
    atomic_write_bytes,
    read_tunnel_id,
    run_command,
    validate_service_spec,
)

SERVER_LABEL: Final = "io.github.x9ggg.let-dot-watch"
TUNNEL_LABEL: Final = "io.github.x9ggg.let-dot-watch.tunnel"
DEFAULT_LAUNCHD_PATH: Final = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"

_PID_RE: Final = re.compile(r"\bpid\s*=\s*[1-9]\d*\b")


def render_server_plist(spec: ServiceSpec) -> bytes:
    """Render the macOS LaunchAgent XML plist for the `let-dot-watch` server."""
    validate_service_spec(spec)
    log_dir = spec.effective_log_dir
    payload: dict[str, object] = {
        "Label": SERVER_LABEL,
        "ProgramArguments": [
            str(spec.let_dot_watch_bin),
            "serve",
            "--host",
            spec.host,
            "--port",
            str(spec.port),
        ],
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 10,
        "StandardOutPath": str(log_dir / "server.out.log"),
        "StandardErrorPath": str(log_dir / "server.err.log"),
        "WorkingDirectory": str(spec.data_dir),
        "EnvironmentVariables": {
            "LET_DOT_WATCH_DATA_DIR": str(spec.data_dir),
            "PYTHONUNBUFFERED": "1",
            "PATH": DEFAULT_LAUNCHD_PATH,
        },
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)


def render_tunnel_plist(spec: ServiceSpec) -> bytes:
    """Render the macOS LaunchAgent XML plist for `tunnel-client` (zero inline secrets)."""
    validate_service_spec(spec)
    log_dir = spec.effective_log_dir
    tunnel_bin = spec.tunnel_bin or (spec.data_dir / "bin" / "tunnel-client")
    openai_key_path = spec.secrets_dir / "openai.key"
    mcp_key_path = spec.secrets_dir / "mcp.key"

    env_vars: dict[str, str] = {
        "MCP_SERVER_URL": spec.mcp_url,
        "MCP_OAUTH_DISCOVERY": "disabled",
        "MCP_EXTRA_HEADERS": f"X-API-Key: file:{mcp_key_path}",
        "HEALTH_LISTEN_ADDR": f"127.0.0.1:{spec.tunnel_health_port}",
        "PATH": DEFAULT_LAUNCHD_PATH,
    }
    tunnel_id = read_tunnel_id(spec)
    if tunnel_id:
        env_vars["CONTROL_PLANE_TUNNEL_ID"] = tunnel_id

    payload: dict[str, object] = {
        "Label": TUNNEL_LABEL,
        "ProgramArguments": [
            str(tunnel_bin),
            "run",
            f"--control-plane.api-key=file:{openai_key_path}",
        ],
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 10,
        "StandardOutPath": str(log_dir / "tunnel.out.log"),
        "StandardErrorPath": str(log_dir / "tunnel.err.log"),
        "WorkingDirectory": str(spec.data_dir),
        "EnvironmentVariables": env_vars,
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)


def _launchctl_is_running(res: CommandResult) -> bool:
    if res.returncode != 0:
        return False
    lower = res.stdout.lower()
    if "state = running" in lower:
        return True
    if "state =" in lower:
        return False
    if _PID_RE.search(lower):
        return True
    return not lower.strip()


def _is_not_loaded_error(res: CommandResult) -> bool:
    combined = f"{res.stdout}\n{res.stderr}".lower()
    return (
        res.returncode in {3, 113}
        or "could not find service" in combined
        or "no such process" in combined
        or "not loaded" in combined
    )


class LaunchdServiceManager:
    """Manage macOS LaunchAgent plists under `~/Library/LaunchAgents` via `launchctl`."""

    backend_name: str = "launchd"

    def __init__(
        self,
        *,
        agents_dir: Path | None = None,
        runner: CommandRunner | None = None,
        uid: int | None = None,
    ) -> None:
        self._agents_dir = agents_dir or (Path.home() / "Library" / "LaunchAgents")
        self._runner: CommandRunner = runner or run_command
        self._uid = uid

    @property
    def agents_dir(self) -> Path:
        return self._agents_dir

    def _resolved_uid(self) -> int:
        if self._uid is not None:
            return self._uid
        getuid_fn = getattr(os, "getuid", None)
        return int(getuid_fn()) if callable(getuid_fn) else 0

    def _domain(self) -> str:
        return f"gui/{self._resolved_uid()}"

    def _target(self, label: str) -> str:
        return f"{self._domain()}/{label}"

    def server_plist_path(self) -> Path:
        return self._agents_dir / f"{SERVER_LABEL}.plist"

    def tunnel_plist_path(self) -> Path:
        return self._agents_dir / f"{TUNNEL_LABEL}.plist"

    def install(self, spec: ServiceSpec) -> list[Path]:
        validate_service_spec(spec)
        spec.effective_log_dir.mkdir(parents=True, exist_ok=True)
        self._agents_dir.mkdir(parents=True, exist_ok=True)

        written: list[Path] = []
        server_path = self.server_plist_path()
        atomic_write_bytes(server_path, render_server_plist(spec), mode=0o644)
        written.append(server_path)

        if spec.with_tunnel:
            tunnel_path = self.tunnel_plist_path()
            atomic_write_bytes(tunnel_path, render_tunnel_plist(spec), mode=0o644)
            written.append(tunnel_path)
        return written

    def _start_one(self, label: str, plist_path: Path) -> None:
        if not plist_path.is_file():
            raise ServiceError(f"LaunchAgent 配置不存在，请先执行 install: {plist_path}")
        res = self._runner(["launchctl", "bootstrap", self._domain(), str(plist_path)])
        if res.returncode == 0:
            return
        # If already bootstrapped in this GUI session, kickstart it cleanly.
        probe = self._runner(["launchctl", "print", self._target(label)])
        if probe.returncode == 0:
            kick = self._runner(["launchctl", "kickstart", "-k", self._target(label)])
            if kick.returncode == 0:
                return
            raise ServiceError(
                f"launchctl kickstart {label} 失败 (rc={kick.returncode}): {kick.stderr.strip()}"
            )
        raise ServiceError(
            f"launchctl bootstrap {label} 失败 (rc={res.returncode}): {res.stderr.strip()}"
        )

    def _stop_one(self, label: str) -> None:
        res = self._runner(["launchctl", "bootout", self._target(label)])
        if res.returncode == 0 or _is_not_loaded_error(res):
            return
        raise ServiceError(
            f"launchctl bootout {label} 失败 (rc={res.returncode}): {res.stderr.strip()}"
        )

    def _restart_one(self, label: str, plist_path: Path) -> None:
        if not plist_path.is_file():
            raise ServiceError(f"LaunchAgent 配置不存在，请先执行 install: {plist_path}")
        res = self._runner(["launchctl", "kickstart", "-k", self._target(label)])
        if res.returncode == 0:
            return
        boot = self._runner(["launchctl", "bootstrap", self._domain(), str(plist_path)])
        if boot.returncode != 0:
            raise ServiceError(
                f"launchctl 重启 {label} 失败 (rc={boot.returncode}): {boot.stderr.strip()}"
            )

    def start(self, spec: ServiceSpec) -> None:
        validate_service_spec(spec)
        self._start_one(SERVER_LABEL, self.server_plist_path())
        if spec.with_tunnel:
            self._start_one(TUNNEL_LABEL, self.tunnel_plist_path())

    def stop(self, spec: ServiceSpec) -> None:
        validate_service_spec(spec)
        if spec.with_tunnel or self.tunnel_plist_path().is_file():
            self._stop_one(TUNNEL_LABEL)
        self._stop_one(SERVER_LABEL)

    def restart(self, spec: ServiceSpec) -> None:
        validate_service_spec(spec)
        self._restart_one(SERVER_LABEL, self.server_plist_path())
        if spec.with_tunnel:
            self._restart_one(TUNNEL_LABEL, self.tunnel_plist_path())

    def status(self, spec: ServiceSpec) -> ServiceStatus:
        validate_service_spec(spec)
        server_path = self.server_plist_path()
        tunnel_path = self.tunnel_plist_path()
        installed = server_path.is_file()
        tunnel_installed = tunnel_path.is_file()

        running = False
        details: list[str] = []
        if installed:
            res = self._runner(["launchctl", "print", self._target(SERVER_LABEL)])
            running = _launchctl_is_running(res)
            details.append(f"server={'running' if running else 'stopped'}")
        else:
            details.append("server=not_installed")

        tunnel_running = False
        if tunnel_installed:
            t_res = self._runner(["launchctl", "print", self._target(TUNNEL_LABEL)])
            tunnel_running = _launchctl_is_running(t_res)
            details.append(f"tunnel={'running' if tunnel_running else 'stopped'}")
        elif spec.with_tunnel:
            details.append("tunnel=not_installed")

        config_paths = tuple(p for p in (server_path, tunnel_path) if p.is_file())
        return ServiceStatus(
            backend=self.backend_name,
            installed=installed,
            running=running,
            tunnel_installed=tunnel_installed,
            tunnel_running=tunnel_running,
            server_label=SERVER_LABEL,
            tunnel_label=TUNNEL_LABEL,
            detail=", ".join(details),
            config_paths=config_paths,
        )

    def uninstall(self, spec: ServiceSpec) -> list[Path]:
        validate_service_spec(spec)
        removed: list[Path] = []
        tunnel_path = self.tunnel_plist_path()
        if tunnel_path.is_file():
            self._stop_one(TUNNEL_LABEL)
            tunnel_path.unlink(missing_ok=True)
            removed.append(tunnel_path)

        server_path = self.server_plist_path()
        if server_path.is_file():
            self._stop_one(SERVER_LABEL)
            server_path.unlink(missing_ok=True)
            removed.append(server_path)
        return removed
