"""Native Linux systemd unit generator (system + user) and NAS Docker Compose helper (SPEC §2.2)."""

from __future__ import annotations

import os
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from let_dot_watch.setup.tunnel import (
    TUNNEL_ENV_FILENAME,
    TUNNEL_HEALTH_PORT,
    TUNNEL_IMAGE,
)

LET_DOT_WATCH_UNIT: Final = "let-dot-watch.service"
TUNNEL_UNIT: Final = "let-dot-watch-tunnel.service"
DEFAULT_COMPOSE_FILE: Final = "docker/compose.yml"


def _check(name: str, value: str) -> str:
    if not value or any(c in value for c in "\r\n\0"):
        raise ValueError(f"{name} 为空或包含换行字符")
    return value


def _systemd_escape(value: str) -> str:
    """Escape a value for systemd double-quoted directives and specifier expansion."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")


def _systemd_quote(value: str) -> str:
    """Quote a systemd value in double quotes when needed (or always safe for paths/env)."""
    return f'"{_systemd_escape(value)}"'


def _systemd_path(value: str) -> str:
    # WorkingDirectory and EnvironmentFile parse one path, including any spaces.
    # Unlike ExecStart arguments, surrounding quotes become part of that path.
    return value.replace("%", "%%")


def _systemd_exec_join(args: Sequence[str]) -> str:
    """Format an ExecStart command line safely for systemd (handles spaces, quotes, %, CJK)."""
    parts: list[str] = []
    for arg in args:
        if any(ch.isspace() for ch in arg) or any(ch in arg for ch in ('"', "'", "\\", "%", ";")):
            parts.append(_systemd_quote(arg))
        else:
            parts.append(arg)
    return " ".join(parts)


@dataclass(frozen=True, slots=True)
class UnitOptions:
    let_dot_watch_bin: Path
    data_dir: Path = Path("/data")
    user: str = "let-dot-watch"
    group: str = "let-dot-watch"
    host: str = "127.0.0.1"
    port: int = 8000
    tunnel_bin: Path = Path("/opt/let-dot-watch/bin/tunnel-client")
    tunnel_health_port: int = TUNNEL_HEALTH_PORT


def render_let_dot_watch_unit(opts: UnitOptions) -> str:
    if not 1 <= opts.port <= 65535:
        raise ValueError("port 超出范围")
    exec_start = shlex.join(
        [
            _check("let_dot_watch_bin", opts.let_dot_watch_bin.as_posix()),
            "serve",
            "--host",
            _check("host", opts.host),
            "--port",
            str(opts.port),
        ]
    )
    data = _check("data_dir", opts.data_dir.as_posix())
    return f"""[Unit]
Description=let-dot-watch personal content station (FastAPI + MCP + in-process pipeline)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={_check("user", opts.user)}
Group={_check("group", opts.group)}
Environment=LET_DOT_WATCH_DATA_DIR={data}
Environment=PYTHONUNBUFFERED=1
ExecStart={exec_start}
Restart=on-failure
RestartSec=5
TimeoutStopSec=60
# N100: keep one core for the NAS itself; slow-lane ASR uses 3 threads.
Nice=5
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={data}
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
"""


def _mcp_url(opts: UnitOptions) -> str:
    host = _check("host", opts.host)
    connect_host = "127.0.0.1" if host in {"0.0.0.0", "::"} else host
    if ":" in connect_host and not connect_host.startswith("["):
        connect_host = f"[{connect_host}]"
    return f"http://{connect_host}:{opts.port}/mcp/"


def render_tunnel_unit(opts: UnitOptions) -> str:
    data = _check("data_dir", opts.data_dir.as_posix())
    tunnel_bin = shlex.quote(_check("tunnel_bin", opts.tunnel_bin.as_posix()))
    return f"""[Unit]
Description=OpenAI tunnel-client for let-dot-watch MCP ({TUNNEL_IMAGE.split("@")[0]})
After=network-online.target {LET_DOT_WATCH_UNIT}
Wants=network-online.target {LET_DOT_WATCH_UNIT}

[Service]
Type=simple
User={_check("user", opts.user)}
Group={_check("group", opts.group)}
# Tunnel ID lives in 0600 tunnel.env; both API keys are read directly from 0600 files via file:.
EnvironmentFile={data}/secrets/{TUNNEL_ENV_FILENAME}
Environment=MCP_SERVER_URL={_mcp_url(opts)}
Environment=MCP_OAUTH_DISCOVERY=disabled
Environment="MCP_EXTRA_HEADERS=X-API-Key: file:{data}/secrets/mcp.key"
Environment=HEALTH_LISTEN_ADDR=127.0.0.1:{opts.tunnel_health_port}
ExecStart={tunnel_bin} run --control-plane.api-key=file:{data}/secrets/openai.key
Restart=always
RestartSec=10
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
RestrictSUIDSGID=yes

[Install]
WantedBy=multi-user.target
"""


def render_user_let_dot_watch_unit(opts: UnitOptions) -> str:
    """Render a Linux `systemd --user` unit (no User=/Group=, no ProtectHome=, default.target)."""
    if not 1 <= opts.port <= 65535:
        raise ValueError("port 超出范围")
    exec_start = _systemd_exec_join(
        [
            _check("let_dot_watch_bin", opts.let_dot_watch_bin.as_posix()),
            "serve",
            "--host",
            _check("host", opts.host),
            "--port",
            str(opts.port),
        ]
    )
    data = _check("data_dir", opts.data_dir.as_posix())
    return f"""[Unit]
Description=let-dot-watch personal content station (user service)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment={_systemd_quote(f"LET_DOT_WATCH_DATA_DIR={data}")}
Environment=PYTHONUNBUFFERED=1
WorkingDirectory={_systemd_path(data)}
ExecStart={exec_start}
Restart=on-failure
RestartSec=5
TimeoutStopSec=60
UMask=0077
NoNewPrivileges=yes

[Install]
WantedBy=default.target
"""


def render_user_tunnel_unit(opts: UnitOptions) -> str:
    """Render a Linux `systemd --user` unit for OpenAI tunnel-client (zero inline secrets)."""
    if not 1 <= opts.port <= 65535:
        raise ValueError("port 超出范围")
    if not 1 <= opts.tunnel_health_port <= 65535:
        raise ValueError("tunnel_health_port 超出范围")
    data = _check("data_dir", opts.data_dir.as_posix())
    mcp_url = _mcp_url(opts)
    env_file = f"{data}/secrets/{TUNNEL_ENV_FILENAME}"
    mcp_key = f"{data}/secrets/mcp.key"
    openai_key = f"{data}/secrets/openai.key"
    exec_start = _systemd_exec_join(
        [
            _check("tunnel_bin", opts.tunnel_bin.as_posix()),
            "run",
            f"--control-plane.api-key=file:{openai_key}",
        ]
    )
    return f"""[Unit]
Description=OpenAI tunnel-client for let-dot-watch MCP ({TUNNEL_IMAGE.split("@")[0]}, user service)
After=network-online.target {LET_DOT_WATCH_UNIT}
Wants=network-online.target {LET_DOT_WATCH_UNIT}

[Service]
Type=simple
# Tunnel ID lives in 0600 tunnel.env; both API keys are read directly from 0600 files via file:.
EnvironmentFile={_systemd_path(env_file)}
Environment={_systemd_quote(f"MCP_SERVER_URL={mcp_url}")}
Environment=MCP_OAUTH_DISCOVERY=disabled
Environment={_systemd_quote(f"MCP_EXTRA_HEADERS=X-API-Key: file:{mcp_key}")}
Environment=HEALTH_LISTEN_ADDR=127.0.0.1:{opts.tunnel_health_port}
WorkingDirectory={_systemd_path(data)}
ExecStart={exec_start}
Restart=always
RestartSec=10
UMask=0077
NoNewPrivileges=yes

[Install]
WantedBy=default.target
"""


def write_units(dest_dir: Path, opts: UnitOptions, *, with_tunnel: bool) -> list[Path]:
    """Write system unit files to `dest_dir` (e.g. /etc/systemd/system) and return paths."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    written = [dest_dir / LET_DOT_WATCH_UNIT]
    written[0].write_text(render_let_dot_watch_unit(opts), encoding="utf-8")
    if with_tunnel:
        tunnel = dest_dir / TUNNEL_UNIT
        tunnel.write_text(render_tunnel_unit(opts), encoding="utf-8")
        written.append(tunnel)
    if os.name == "posix":
        for path in written:
            path.chmod(0o644)
    return written


def systemctl_commands(*, with_tunnel: bool) -> list[str]:
    units = [LET_DOT_WATCH_UNIT, TUNNEL_UNIT] if with_tunnel else [LET_DOT_WATCH_UNIT]
    return ["sudo systemctl daemon-reload", f"sudo systemctl enable --now {' '.join(units)}"]


def compose_commands(*, compose_file: str = DEFAULT_COMPOSE_FILE, dot: bool) -> list[str]:
    """The exact NAS Docker commands, in order."""
    base = f"docker compose -f {shlex.quote(compose_file)}"
    setup = f"{base} run --rm -it let-dot-watch let-dot-watch setup" + (" --dot" if dot else "")
    up = f"{base} --profile dot up -d" if dot else f"{base} up -d"
    model = f"{base} run --rm -T let-dot-watch let-dot-watch download-model"
    return [setup, model, up, f"{base} exec -T let-dot-watch let-dot-watch doctor --json --strict"]


def in_container() -> bool:
    """Best-effort detection used to print Docker vs native next steps."""
    return Path("/.dockerenv").exists()
