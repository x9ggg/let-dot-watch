"""Native Linux systemd unit generator and NAS Docker Compose helper (SPEC §2.2)."""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from let_dot_watch.setup.tunnel import (
    NATIVE_MCP_URL,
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


@dataclass(frozen=True, slots=True)
class UnitOptions:
    let_dot_watch_bin: Path
    data_dir: Path = Path("/data")
    user: str = "let-dot-watch"
    group: str = "let-dot-watch"
    host: str = "127.0.0.1"
    port: int = 8000
    tunnel_bin: Path = Path("/opt/let-dot-watch/bin/tunnel-client")


def render_let_dot_watch_unit(opts: UnitOptions) -> str:
    if not 1 <= opts.port <= 65535:
        raise ValueError("port 超出范围")
    exec_start = shlex.join(
        [
            _check("let_dot_watch_bin", str(opts.let_dot_watch_bin)),
            "serve",
            "--host",
            _check("host", opts.host),
            "--port",
            str(opts.port),
        ]
    )
    data = _check("data_dir", str(opts.data_dir))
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


def render_tunnel_unit(opts: UnitOptions) -> str:
    data = _check("data_dir", str(opts.data_dir))
    tunnel_bin = shlex.quote(_check("tunnel_bin", str(opts.tunnel_bin)))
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
Environment=MCP_SERVER_URL={NATIVE_MCP_URL}
Environment=MCP_OAUTH_DISCOVERY=disabled
Environment="MCP_EXTRA_HEADERS=X-API-Key: file:{data}/secrets/mcp.key"
Environment=HEALTH_LISTEN_ADDR=127.0.0.1:{TUNNEL_HEALTH_PORT}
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


def write_units(dest_dir: Path, opts: UnitOptions, *, with_tunnel: bool) -> list[Path]:
    """Write unit files to `dest_dir` (e.g. /etc/systemd/system) and return paths."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    written = [dest_dir / LET_DOT_WATCH_UNIT]
    written[0].write_text(render_let_dot_watch_unit(opts), encoding="utf-8")
    if with_tunnel:
        tunnel = dest_dir / TUNNEL_UNIT
        tunnel.write_text(render_tunnel_unit(opts), encoding="utf-8")
        written.append(tunnel)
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
    return [setup, up, f"{base} exec let-dot-watch let-dot-watch doctor"]


def in_container() -> bool:
    """Best-effort detection used to print Docker vs native next steps."""
    return Path("/.dockerenv").exists()
