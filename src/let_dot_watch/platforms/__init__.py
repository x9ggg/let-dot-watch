"""Cross-platform path resolution and file security primitives for ``let-dot-watch``."""

from __future__ import annotations

from let_dot_watch.platforms.paths import (
    compute_instance_id,
    configure_console_utf8,
    default_bin_dir,
    default_data_dir,
    default_logs_dir,
    detect_legacy_linux_data_dir,
    instance_config_path,
    is_in_container,
    sqlite_readonly_uri,
)
from let_dot_watch.platforms.security import (
    OPEN_BINARY_FLAG,
    WINDOWS_SYSTEM_SID,
    PermissionAudit,
    atomic_write_private,
    create_secret_exclusive,
    ensure_private_dir,
    evaluate_windows_dacl_aces,
    file_lock,
    inspect_private_permissions,
    open_nofollow_readonly,
    replace_atomic,
    safe_chmod,
    safe_fchmod,
)

__all__ = [
    "OPEN_BINARY_FLAG",
    "WINDOWS_SYSTEM_SID",
    "PermissionAudit",
    "atomic_write_private",
    "compute_instance_id",
    "configure_console_utf8",
    "create_secret_exclusive",
    "default_bin_dir",
    "default_data_dir",
    "default_logs_dir",
    "detect_legacy_linux_data_dir",
    "ensure_private_dir",
    "evaluate_windows_dacl_aces",
    "file_lock",
    "inspect_private_permissions",
    "instance_config_path",
    "is_in_container",
    "open_nofollow_readonly",
    "replace_atomic",
    "safe_chmod",
    "safe_fchmod",
    "sqlite_readonly_uri",
]
