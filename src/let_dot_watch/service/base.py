"""Shared service-manager data contracts, protocol, and stdlib command runner."""

from __future__ import annotations

import os
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from let_dot_watch.setup.tunnel import TUNNEL_ENV_FILENAME, TUNNEL_HEALTH_PORT, read_env_file


class ServiceError(RuntimeError):
    """Raised when a native OS user-level service operation fails."""


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Captured output of a service-manager CLI invocation."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


CommandRunner = Callable[[Sequence[str]], CommandResult]


def run_command(cmd: Sequence[str], *, timeout: float = 30.0) -> CommandResult:
    """Run an OS service-manager command safely with captured UTF-8 output."""
    argv = list(cmd)
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
        raise ServiceError(f"执行服务命令失败 ({argv[0] if argv else ''}): {exc}") from exc
    return CommandResult(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


@dataclass(frozen=True, slots=True)
class ServiceSpec:
    """Declarative specification for installing/running let-dot-watch user services."""

    data_dir: Path
    let_dot_watch_bin: Path
    host: str = "127.0.0.1"
    port: int = 8000
    with_tunnel: bool = False
    tunnel_bin: Path | None = None
    tunnel_health_port: int = TUNNEL_HEALTH_PORT
    log_dir: Path | None = None

    @property
    def effective_log_dir(self) -> Path:
        return self.log_dir if self.log_dir is not None else self.data_dir / "logs"

    @property
    def secrets_dir(self) -> Path:
        return self.data_dir / "secrets"

    @property
    def mcp_url(self) -> str:
        connect_host = "127.0.0.1" if self.host in {"0.0.0.0", "::"} else self.host
        return f"http://{connect_host}:{self.port}/mcp/"


@dataclass(frozen=True, slots=True)
class ServiceStatus:
    """Normalized user-service status across macOS, Windows, and Linux."""

    backend: str
    installed: bool
    running: bool
    tunnel_installed: bool = False
    tunnel_running: bool = False
    server_label: str = ""
    tunnel_label: str = ""
    detail: str = ""
    config_paths: tuple[Path, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "installed": self.installed,
            "running": self.running,
            "tunnel_installed": self.tunnel_installed,
            "tunnel_running": self.tunnel_running,
            "server_label": self.server_label,
            "tunnel_label": self.tunnel_label,
            "detail": self.detail,
            "config_paths": [str(p) for p in self.config_paths],
        }


@runtime_checkable
class ServiceManager(Protocol):
    """Protocol implemented by each OS native user-level service backend."""

    backend_name: str

    def install(self, spec: ServiceSpec) -> list[Path]: ...

    def start(self, spec: ServiceSpec) -> None: ...

    def stop(self, spec: ServiceSpec) -> None: ...

    def restart(self, spec: ServiceSpec) -> None: ...

    def status(self, spec: ServiceSpec) -> ServiceStatus: ...

    def uninstall(self, spec: ServiceSpec) -> list[Path]: ...


def validate_single_line(name: str, value: str) -> str:
    if not value or any(c in value for c in "\r\n\0"):
        raise ServiceError(f"{name} 为空或包含非法换行字符")
    return value


def validate_service_spec(spec: ServiceSpec) -> None:
    """Validate ServiceSpec fields before rendering configs or running OS commands."""
    validate_single_line("data_dir", str(spec.data_dir))
    validate_single_line("let_dot_watch_bin", str(spec.let_dot_watch_bin))
    validate_single_line("host", spec.host)
    if not 1 <= spec.port <= 65535:
        raise ServiceError(f"port 超出有效范围: {spec.port}")
    if not 1 <= spec.tunnel_health_port <= 65535:
        raise ServiceError(f"tunnel_health_port 超出有效范围: {spec.tunnel_health_port}")
    if spec.tunnel_bin is not None:
        validate_single_line("tunnel_bin", str(spec.tunnel_bin))
    if spec.log_dir is not None:
        validate_single_line("log_dir", str(spec.log_dir))


def read_tunnel_id(spec: ServiceSpec) -> str | None:
    """Read only the non-secret `CONTROL_PLANE_TUNNEL_ID` from `secrets/tunnel.env`."""
    env_path = spec.secrets_dir / TUNNEL_ENV_FILENAME
    env = read_env_file(env_path)
    tunnel_id = env.get("CONTROL_PLANE_TUNNEL_ID", "").strip()
    if not tunnel_id:
        return None
    return validate_single_line("CONTROL_PLANE_TUNNEL_ID", tunnel_id)


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o644) -> None:
    """Atomically write bytes to `path` (Windows-safe: closes fd before replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    fd_open = True
    try:
        fchmod = getattr(os, "fchmod", None)
        if callable(fchmod):
            fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fd_open = False
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name == "posix":
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if fd_open:
            os.close(fd)
        Path(tmp).unlink(missing_ok=True)
        raise
    if os.name == "posix":
        os.chmod(path, mode)
