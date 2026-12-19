"""Native user-level background service managers (LaunchAgent, Task Scheduler, systemd --user)."""

from __future__ import annotations

from let_dot_watch.service.base import (
    CommandResult,
    CommandRunner,
    ServiceError,
    ServiceManager,
    ServiceSpec,
    ServiceStatus,
)
from let_dot_watch.service.launchd import (
    SERVER_LABEL,
    TUNNEL_LABEL,
    LaunchdServiceManager,
    render_server_plist,
    render_tunnel_plist,
)
from let_dot_watch.service.manager import get_service_manager
from let_dot_watch.service.systemd_user import SystemdUserServiceManager
from let_dot_watch.service.windows_task import (
    SERVER_TASK,
    TUNNEL_TASK,
    WindowsTaskServiceManager,
    render_task_xml,
    render_windows_launcher_ps1,
)

__all__ = [
    "SERVER_LABEL",
    "SERVER_TASK",
    "TUNNEL_LABEL",
    "TUNNEL_TASK",
    "CommandResult",
    "CommandRunner",
    "LaunchdServiceManager",
    "ServiceError",
    "ServiceManager",
    "ServiceSpec",
    "ServiceStatus",
    "SystemdUserServiceManager",
    "WindowsTaskServiceManager",
    "get_service_manager",
    "render_server_plist",
    "render_task_xml",
    "render_tunnel_plist",
    "render_windows_launcher_ps1",
]
