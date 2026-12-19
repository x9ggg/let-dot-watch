"""Linux user-level `systemd --user` service manager (zero sudo required)."""

from __future__ import annotations

from pathlib import Path

from let_dot_watch.service.base import (
    CommandRunner,
    ServiceError,
    ServiceSpec,
    ServiceStatus,
    atomic_write_bytes,
    run_command,
    validate_service_spec,
)
from let_dot_watch.setup.systemd import (
    LET_DOT_WATCH_UNIT,
    TUNNEL_UNIT,
    UnitOptions,
    render_user_let_dot_watch_unit,
    render_user_tunnel_unit,
)


class SystemdUserServiceManager:
    """Manage user-level systemd units under `~/.config/systemd/user` via `systemctl --user`."""

    backend_name: str = "systemd_user"

    def __init__(
        self,
        *,
        units_dir: Path | None = None,
        runner: CommandRunner | None = None,
    ) -> None:
        self._units_dir = units_dir or (Path.home() / ".config" / "systemd" / "user")
        self._runner: CommandRunner = runner or run_command

    @property
    def units_dir(self) -> Path:
        return self._units_dir

    def server_unit_path(self) -> Path:
        return self._units_dir / LET_DOT_WATCH_UNIT

    def tunnel_unit_path(self) -> Path:
        return self._units_dir / TUNNEL_UNIT

    def _to_unit_options(self, spec: ServiceSpec) -> UnitOptions:
        return UnitOptions(
            let_dot_watch_bin=spec.let_dot_watch_bin,
            data_dir=spec.data_dir,
            host=spec.host,
            port=spec.port,
            tunnel_bin=spec.tunnel_bin or (spec.data_dir / "bin" / "tunnel-client"),
            tunnel_health_port=spec.tunnel_health_port,
        )

    def _systemctl(self, *args: str, check: bool = True) -> tuple[int, str, str]:
        res = self._runner(["systemctl", "--user", *args])
        if check and res.returncode != 0:
            raise ServiceError(
                f"systemctl --user {' '.join(args)} 失败 (rc={res.returncode}): {res.stderr.strip()}"
            )
        return res.returncode, res.stdout, res.stderr

    def _active_units(self, spec: ServiceSpec) -> list[str]:
        return [LET_DOT_WATCH_UNIT, TUNNEL_UNIT] if spec.with_tunnel else [LET_DOT_WATCH_UNIT]

    def install(self, spec: ServiceSpec) -> list[Path]:
        validate_service_spec(spec)
        self._units_dir.mkdir(parents=True, exist_ok=True)
        opts = self._to_unit_options(spec)

        written: list[Path] = []
        server_path = self.server_unit_path()
        atomic_write_bytes(
            server_path,
            render_user_let_dot_watch_unit(opts).encode("utf-8"),
            mode=0o644,
        )
        written.append(server_path)

        units = [LET_DOT_WATCH_UNIT]
        if spec.with_tunnel:
            tunnel_path = self.tunnel_unit_path()
            atomic_write_bytes(
                tunnel_path,
                render_user_tunnel_unit(opts).encode("utf-8"),
                mode=0o644,
            )
            written.append(tunnel_path)
            units.append(TUNNEL_UNIT)

        self._systemctl("daemon-reload")
        self._systemctl("enable", *units)
        return written

    def start(self, spec: ServiceSpec) -> None:
        validate_service_spec(spec)
        self._systemctl("start", *self._active_units(spec))

    def stop(self, spec: ServiceSpec) -> None:
        validate_service_spec(spec)
        units = [LET_DOT_WATCH_UNIT]
        if spec.with_tunnel or self.tunnel_unit_path().is_file():
            units.insert(0, TUNNEL_UNIT)
        self._systemctl("stop", *units)

    def restart(self, spec: ServiceSpec) -> None:
        validate_service_spec(spec)
        self._systemctl("restart", *self._active_units(spec))

    def _is_active(self, unit_name: str) -> bool:
        rc, stdout, _ = self._systemctl("is-active", unit_name, check=False)
        if rc != 0:
            return False
        state = stdout.strip().lower()
        return state in {"active", ""}

    def status(self, spec: ServiceSpec) -> ServiceStatus:
        validate_service_spec(spec)
        server_path = self.server_unit_path()
        tunnel_path = self.tunnel_unit_path()
        installed = server_path.is_file()
        tunnel_installed = tunnel_path.is_file()

        running = self._is_active(LET_DOT_WATCH_UNIT) if installed else False
        tunnel_running = self._is_active(TUNNEL_UNIT) if tunnel_installed else False

        details = [
            f"server={'running' if running else ('stopped' if installed else 'not_installed')}"
        ]
        if tunnel_installed or spec.with_tunnel:
            t_state = (
                "running"
                if tunnel_running
                else ("stopped" if tunnel_installed else "not_installed")
            )
            details.append(f"tunnel={t_state}")

        config_paths = tuple(p for p in (server_path, tunnel_path) if p.is_file())
        return ServiceStatus(
            backend=self.backend_name,
            installed=installed,
            running=running,
            tunnel_installed=tunnel_installed,
            tunnel_running=tunnel_running,
            server_label=LET_DOT_WATCH_UNIT,
            tunnel_label=TUNNEL_UNIT,
            detail=", ".join(details),
            config_paths=config_paths,
        )

    def uninstall(self, spec: ServiceSpec) -> list[Path]:
        validate_service_spec(spec)
        removed: list[Path] = []
        existing_units: list[str] = []
        tunnel_path = self.tunnel_unit_path()
        server_path = self.server_unit_path()
        if tunnel_path.is_file():
            existing_units.append(TUNNEL_UNIT)
        if server_path.is_file():
            existing_units.append(LET_DOT_WATCH_UNIT)

        if existing_units:
            self._systemctl("disable", "--now", *existing_units, check=False)

        for path in (tunnel_path, server_path):
            if path.is_file():
                path.unlink(missing_ok=True)
                removed.append(path)

        if removed:
            self._systemctl("daemon-reload", check=False)
        return removed
