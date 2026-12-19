"""Platform dispatcher for native user-level service managers."""

from __future__ import annotations

import sys

from let_dot_watch.service.base import ServiceError, ServiceManager
from let_dot_watch.service.launchd import LaunchdServiceManager
from let_dot_watch.service.systemd_user import SystemdUserServiceManager
from let_dot_watch.service.windows_task import WindowsTaskServiceManager


def get_service_manager(platform_name: str | None = None) -> ServiceManager:
    """Return the native user-level `ServiceManager` for `platform_name` (defaults to `sys.platform`)."""
    plat = (platform_name if platform_name is not None else sys.platform).strip().lower()
    if plat == "darwin":
        return LaunchdServiceManager()
    if plat in {"win32", "cygwin", "msys", "windows"} or plat.startswith("win"):
        return WindowsTaskServiceManager()
    if plat.startswith("linux"):
        return SystemdUserServiceManager()
    raise ServiceError(f"不支持的系统服务平台: {plat or '<unknown>'}")
