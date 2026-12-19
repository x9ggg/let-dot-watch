"""Cross-platform path resolution, SQLite read-only URI, and console UTF-8 helpers."""

from __future__ import annotations

import contextlib
import hashlib
import os
import sys
from collections.abc import Mapping
from pathlib import Path, PurePath


def is_in_container() -> bool:
    """Return True when running inside a Docker/OCI container."""
    if os.environ.get("LET_DOT_WATCH_IN_CONTAINER") == "1":
        return True
    try:
        return Path("/.dockerenv").exists()
    except OSError:
        return False


def default_data_dir(
    *,
    env: Mapping[str, str] | None = None,
    platform_name: str | None = None,
    in_container_override: bool | None = None,
) -> Path:
    """Resolve the default ``let-dot-watch`` data directory across platforms.

    Priority:
    1. Explicit non-empty ``LET_DOT_WATCH_DATA_DIR`` environment variable.
    2. ``/data`` when running inside a container.
    3. OS-standard per-user data directory:
       - macOS (``darwin``): ``~/Library/Application Support/let-dot-watch``
       - Windows (``win32``): ``%LOCALAPPDATA%\\let-dot-watch``
         (fallback ``~\\AppData\\Local\\let-dot-watch``)
       - Linux (native): ``$XDG_DATA_HOME/let-dot-watch``
         (fallback ``~/.local/share/let-dot-watch``)
    """
    resolved_env = os.environ if env is None else env
    explicit = resolved_env.get("LET_DOT_WATCH_DATA_DIR", "").strip()
    if explicit:
        return Path(explicit).expanduser()

    plat = (sys.platform if platform_name is None else platform_name).lower()

    if in_container_override is not None:
        in_container = in_container_override
    elif resolved_env.get("LET_DOT_WATCH_IN_CONTAINER") == "1":
        in_container = True
    elif platform_name is not None and not plat.startswith("linux"):
        in_container = False
    elif env is not None:
        try:
            in_container = Path("/.dockerenv").exists()
        except OSError:
            in_container = False
    else:
        in_container = is_in_container()

    if in_container:
        return Path("/data")

    if plat == "darwin":
        return Path.home() / "Library" / "Application Support" / "let-dot-watch"

    if plat == "win32" or plat.startswith("win"):
        local_app_data = resolved_env.get("LOCALAPPDATA", "").strip()
        base = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
        return base / "let-dot-watch"

    xdg_data_home = resolved_env.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg_data_home).expanduser() if xdg_data_home else Path.home() / ".local" / "share"
    return base / "let-dot-watch"


def detect_legacy_linux_data_dir(
    *,
    platform_name: str | None = None,
    legacy_root: Path = Path("/data"),
) -> Path | None:
    """Detect a pre-existing native Linux ``/data`` directory containing DB or master key."""
    plat = (sys.platform if platform_name is None else platform_name).lower()
    if not plat.startswith("linux"):
        return None
    if platform_name is None and is_in_container():
        return None
    try:
        if (legacy_root / "let-dot-watch.db").exists() or (
            legacy_root / "secrets" / "master.key"
        ).exists():
            return legacy_root
    except OSError:
        return None
    return None


def sqlite_readonly_uri(db_path: PurePath) -> str:
    """Return a SQLite ``?mode=ro`` URI safe for Windows drives, spaces, CJK, and ``#/?/%``."""
    resolved: PurePath = db_path.resolve() if isinstance(db_path, Path) else db_path
    return f"{resolved.as_uri()}?mode=ro"


def default_bin_dir(data_dir: Path) -> Path:
    """Return the per-instance binary directory (``<data_dir>/bin``)."""
    return data_dir / "bin"


def default_logs_dir(data_dir: Path) -> Path:
    """Return the per-instance logs directory (``<data_dir>/logs``)."""
    return data_dir / "logs"


def instance_config_path(data_dir: Path) -> Path:
    """Return the non-secret instance metadata file path (``<data_dir>/instance.json``)."""
    return data_dir / "instance.json"


def compute_instance_id(data_dir: Path) -> str:
    """Return a deterministic non-secret 16-hex-char identifier for ``data_dir``."""
    payload = f"let-dot-watch:{data_dir.resolve()}".encode()
    return hashlib.sha256(payload).hexdigest()[:16]


def configure_console_utf8() -> None:
    """Safely reconfigure stdout/stderr to UTF-8 (prevents Windows GBK encoding errors)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError, ValueError, AttributeError):
                reconfigure(encoding="utf-8", errors="replace")


__all__ = [
    "compute_instance_id",
    "configure_console_utf8",
    "default_bin_dir",
    "default_data_dir",
    "default_logs_dir",
    "detect_legacy_linux_data_dir",
    "instance_config_path",
    "is_in_container",
    "sqlite_readonly_uri",
]
