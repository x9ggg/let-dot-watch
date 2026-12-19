"""Cross-platform file security primitives: private ACLs/modes, anti-TOCTOU open, atomic I/O, locks."""

from __future__ import annotations

import ctypes
import errno
import os
import re
import secrets
import stat
import sys
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final

OPEN_BINARY_FLAG: Final[int] = int(getattr(os, "O_BINARY", 0))
WINDOWS_SYSTEM_SID: Final[str] = "S-1-5-18"

_SID_RE: Final[re.Pattern[str]] = re.compile(r"^S-1-\d+(?:-\d+)*$")
_ALLOW_ACE_TYPES: Final[frozenset[str]] = frozenset(
    {
        "allow",
        "allowed",
        "access_allowed",
        "access_allowed_ace",
        "access_allowed_ace_type",
    }
)
_DENY_ACE_TYPES: Final[frozenset[str]] = frozenset(
    {
        "deny",
        "denied",
        "access_denied",
        "access_denied_ace",
        "access_denied_ace_type",
    }
)

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[Path, threading.Lock] = {}


@dataclass(frozen=True, slots=True)
class PermissionAudit:
    """Result of auditing private permissions on a file or directory."""

    path: Path
    mode: int
    ok: bool
    mechanism: str  # "posix_mode" or "windows_dacl"
    reason: str = ""


def _is_windows() -> bool:
    return os.name == "nt" or sys.platform == "win32"


def _get_thread_lock(lock_path: Path) -> threading.Lock:
    key = lock_path.resolve()
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


def evaluate_windows_dacl_aces(
    owner_sid: str,
    current_user_sid: str,
    aces: Sequence[tuple[str, str, int]],
    *,
    dacl_protected: bool,
    is_dir: bool,
) -> tuple[bool, str]:
    """Deterministically evaluate Windows NTFS DACL ACEs for strict owner+SYSTEM privacy.

    Each ACE entry is ``(ace_type, sid_str, access_mask)``. Only ``current_user_sid``
    and ``S-1-5-18`` (SYSTEM) may hold Allow ACEs, the owner must be ``current_user_sid``,
    and the DACL must be protected against parent inheritance.
    """
    _ = is_dir  # Retained in signature for callers auditing dirs vs files distinctly.
    norm_user = current_user_sid.strip().upper()
    norm_owner = owner_sid.strip().upper()

    if not norm_user or norm_owner != norm_user:
        return (False, "UNEXPECTED_OWNER")
    if not dacl_protected:
        return (False, "UNPROTECTED_DACL")
    if not aces:
        return (False, "EMPTY_DACL")

    allowed_sids = {norm_user, WINDOWS_SYSTEM_SID}
    has_owner_allow = False

    for ace_type, sid_str, access_mask in aces:
        norm_type = ace_type.strip().lower()
        norm_sid = sid_str.strip().upper()

        if norm_type in _DENY_ACE_TYPES:
            continue

        # Any allow ACE (or unrecognized ACE type, fail-closed) must only target allowed SIDs.
        if norm_type not in _ALLOW_ACE_TYPES or norm_sid not in allowed_sids:
            return (False, "UNEXPECTED_ALLOW_ACE")

        if access_mask > 0 and norm_sid == norm_user:
            has_owner_allow = True

    if not has_owner_allow:
        return (False, "EMPTY_DACL")
    return (True, "")


if sys.platform == "win32":
    import msvcrt

    _TOKEN_QUERY: Final[int] = 0x0008
    _TOKEN_USER_CLASS: Final[int] = 1
    _SDDL_REVISION_1: Final[int] = 1
    _SE_FILE_OBJECT: Final[int] = 1
    _OWNER_SECURITY_INFORMATION: Final[int] = 0x00000001
    _DACL_SECURITY_INFORMATION: Final[int] = 0x00000004
    _PROTECTED_DACL_SECURITY_INFORMATION: Final[int] = 0x80000000
    _SE_DACL_PRESENT: Final[int] = 0x0004
    _SE_DACL_PROTECTED: Final[int] = 0x1000
    _ACL_SIZE_INFORMATION_CLASS: Final[int] = 2
    _ACCESS_ALLOWED_ACE_TYPE: Final[int] = 0
    _ACCESS_DENIED_ACE_TYPE: Final[int] = 1
    _ERROR_ACCESS_DENIED: Final[int] = 5
    _ERROR_INSUFFICIENT_BUFFER: Final[int] = 122
    _ERROR_PRIVILEGE_NOT_HELD: Final[int] = 1314

    _GENERIC_READ: Final[int] = 0x80000000
    _FILE_SHARE_READ: Final[int] = 0x00000001
    _FILE_SHARE_WRITE: Final[int] = 0x00000002
    _FILE_SHARE_DELETE: Final[int] = 0x00000004
    _OPEN_EXISTING: Final[int] = 3
    _FILE_FLAG_OPEN_REPARSE_POINT: Final[int] = 0x00200000
    _FILE_FLAG_BACKUP_SEMANTICS: Final[int] = 0x02000000
    _FILE_ATTRIBUTE_DIRECTORY: Final[int] = 0x0010
    _FILE_ATTRIBUTE_DEVICE: Final[int] = 0x0040
    _FILE_ATTRIBUTE_REPARSE_POINT: Final[int] = 0x0400
    _FILE_TYPE_DISK: Final[int] = 1
    _INVALID_HANDLE_VALUE: Final[int | None] = ctypes.c_void_p(-1).value

    class _SidAndAttributes(ctypes.Structure):
        _fields_ = [
            ("Sid", ctypes.c_void_p),
            ("Attributes", ctypes.c_uint32),
        ]

    class _TokenUser(ctypes.Structure):
        _fields_ = [
            ("User", _SidAndAttributes),
        ]

    class _AclSizeInformation(ctypes.Structure):
        _fields_ = [
            ("AceCount", ctypes.c_uint32),
            ("AclBytesInUse", ctypes.c_uint32),
            ("AclBytesFree", ctypes.c_uint32),
        ]

    class _AceHeader(ctypes.Structure):
        _fields_ = [
            ("AceType", ctypes.c_ubyte),
            ("AceFlags", ctypes.c_ubyte),
            ("AceSize", ctypes.c_uint16),
        ]

    class _FileTime(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", ctypes.c_uint32),
            ("dwHighDateTime", ctypes.c_uint32),
        ]

    class _ByHandleFileInformation(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", ctypes.c_uint32),
            ("ftCreationTime", _FileTime),
            ("ftLastAccessTime", _FileTime),
            ("ftLastWriteTime", _FileTime),
            ("dwVolumeSerialNumber", ctypes.c_uint32),
            ("nFileSizeHigh", ctypes.c_uint32),
            ("nFileSizeLow", ctypes.c_uint32),
            ("nNumberOfLinks", ctypes.c_uint32),
            ("nFileIndexHigh", ctypes.c_uint32),
            ("nFileIndexLow", ctypes.c_uint32),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    _kernel32.CloseHandle.restype = ctypes.c_int
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    _kernel32.CreateFileW.restype = ctypes.c_void_p
    _kernel32.GetFileInformationByHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _kernel32.GetFileInformationByHandle.restype = ctypes.c_int
    _kernel32.GetFileType.argtypes = [ctypes.c_void_p]
    _kernel32.GetFileType.restype = ctypes.c_uint32
    _kernel32.GetFinalPathNameByHandleW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    _kernel32.GetFinalPathNameByHandleW.restype = ctypes.c_uint32

    _advapi32.OpenProcessToken.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.OpenProcessToken.restype = ctypes.c_int
    _advapi32.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    _advapi32.GetTokenInformation.restype = ctypes.c_int
    _advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.ConvertSidToStringSidW.restype = ctypes.c_int
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int
    _advapi32.GetSecurityDescriptorOwner.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_int),
    ]
    _advapi32.GetSecurityDescriptorOwner.restype = ctypes.c_int
    _advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_int),
    ]
    _advapi32.GetSecurityDescriptorDacl.restype = ctypes.c_int
    _advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint16),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    _advapi32.GetSecurityDescriptorControl.restype = ctypes.c_int
    _advapi32.SetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _advapi32.SetNamedSecurityInfoW.restype = ctypes.c_uint32
    _advapi32.SetSecurityInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _advapi32.SetSecurityInfo.restype = ctypes.c_uint32
    _advapi32.GetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetNamedSecurityInfoW.restype = ctypes.c_uint32
    _advapi32.GetAclInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    _advapi32.GetAclInformation.restype = ctypes.c_int
    _advapi32.GetAce.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetAce.restype = ctypes.c_int

    def _sid_ptr_to_string(sid_ptr: int) -> str:
        str_ptr = ctypes.c_void_p()
        if not _advapi32.ConvertSidToStringSidW(ctypes.c_void_p(sid_ptr), ctypes.byref(str_ptr)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not str_ptr.value:
                raise OSError("ConvertSidToStringSidW returned NULL pointer")
            return ctypes.wstring_at(str_ptr.value)
        finally:
            if str_ptr.value:
                _kernel32.LocalFree(str_ptr)

    def windows_current_user_sid() -> str:
        token_handle = ctypes.c_void_p()
        proc_handle = _kernel32.GetCurrentProcess()
        if not _advapi32.OpenProcessToken(
            proc_handle, _TOKEN_QUERY, ctypes.byref(token_handle)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            needed = ctypes.c_uint32(0)
            ok = _advapi32.GetTokenInformation(
                token_handle, _TOKEN_USER_CLASS, None, 0, ctypes.byref(needed)
            )
            err = ctypes.get_last_error()
            if not ok and err != _ERROR_INSUFFICIENT_BUFFER:
                raise ctypes.WinError(err)
            if needed.value == 0:
                raise OSError("GetTokenInformation returned empty TokenUser length")
            buf = ctypes.create_string_buffer(needed.value)
            if not _advapi32.GetTokenInformation(
                token_handle, _TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            token_user = _TokenUser.from_buffer(buf)
            if not token_user.User.Sid:
                raise OSError("TokenUser SID pointer is NULL")
            sid_str = _sid_ptr_to_string(token_user.User.Sid)
            if not _SID_RE.fullmatch(sid_str):
                raise OSError(f"Unexpected SID syntax returned by Windows token: {sid_str!r}")
            return sid_str
        finally:
            _kernel32.CloseHandle(token_handle)

    def _build_windows_private_sd(
        *, is_dir: bool
    ) -> tuple[ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]:
        user_sid = windows_current_user_sid()
        ace_flags = "OICI" if is_dir else ""
        if user_sid == WINDOWS_SYSTEM_SID:
            sddl = f"O:{user_sid}D:P(A;{ace_flags};FA;;;{user_sid})"
        else:
            sddl = (
                f"O:{user_sid}D:P"
                f"(A;{ace_flags};FA;;;{user_sid})"
                f"(A;{ace_flags};FA;;;{WINDOWS_SYSTEM_SID})"
            )
        sd_ptr = ctypes.c_void_p()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, _SDDL_REVISION_1, ctypes.byref(sd_ptr), None
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        owner_ptr = ctypes.c_void_p()
        owner_defaulted = ctypes.c_int(0)
        dacl_present = ctypes.c_int(0)
        dacl_ptr = ctypes.c_void_p()
        dacl_defaulted = ctypes.c_int(0)
        if not _advapi32.GetSecurityDescriptorOwner(
            sd_ptr, ctypes.byref(owner_ptr), ctypes.byref(owner_defaulted)
        ) or not _advapi32.GetSecurityDescriptorDacl(
            sd_ptr,
            ctypes.byref(dacl_present),
            ctypes.byref(dacl_ptr),
            ctypes.byref(dacl_defaulted),
        ):
            err = ctypes.get_last_error()
            _kernel32.LocalFree(sd_ptr)
            raise ctypes.WinError(err)
        if not dacl_present.value or not dacl_ptr.value or not owner_ptr.value:
            _kernel32.LocalFree(sd_ptr)
            raise OSError("Constructed Windows private security descriptor lacked owner or DACL")
        return sd_ptr, owner_ptr, dacl_ptr

    def _apply_windows_private_dacl_path(path_str: str, *, is_dir: bool) -> None:
        sd_ptr, owner_ptr, dacl_ptr = _build_windows_private_sd(is_dir=is_dir)
        try:
            rc = int(
                _advapi32.SetNamedSecurityInfoW(
                    path_str,
                    _SE_FILE_OBJECT,
                    _OWNER_SECURITY_INFORMATION
                    | _DACL_SECURITY_INFORMATION
                    | _PROTECTED_DACL_SECURITY_INFORMATION,
                    owner_ptr,
                    None,
                    dacl_ptr,
                    None,
                )
            )
            if rc in (_ERROR_ACCESS_DENIED, _ERROR_PRIVILEGE_NOT_HELD):
                rc = int(
                    _advapi32.SetNamedSecurityInfoW(
                        path_str,
                        _SE_FILE_OBJECT,
                        _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
                        None,
                        None,
                        dacl_ptr,
                        None,
                    )
                )
            if rc != 0:
                raise ctypes.WinError(rc)
        finally:
            _kernel32.LocalFree(sd_ptr)

    def _get_final_path_for_handle(handle: int) -> str:
        cch = int(_kernel32.GetFinalPathNameByHandleW(ctypes.c_void_p(handle), None, 0, 0))
        if cch == 0:
            raise ctypes.WinError(ctypes.get_last_error())
        buf = ctypes.create_unicode_buffer(cch)
        written = int(_kernel32.GetFinalPathNameByHandleW(ctypes.c_void_p(handle), buf, cch, 0))
        if written == 0:
            raise ctypes.WinError(ctypes.get_last_error())
        return buf.value

    def _apply_windows_private_dacl_fd(fd: int) -> None:
        handle = msvcrt.get_osfhandle(fd)
        sd_ptr, owner_ptr, dacl_ptr = _build_windows_private_sd(is_dir=False)
        try:
            rc = int(
                _advapi32.SetSecurityInfo(
                    ctypes.c_void_p(handle),
                    _SE_FILE_OBJECT,
                    _OWNER_SECURITY_INFORMATION
                    | _DACL_SECURITY_INFORMATION
                    | _PROTECTED_DACL_SECURITY_INFORMATION,
                    owner_ptr,
                    None,
                    dacl_ptr,
                    None,
                )
            )
            if rc in (_ERROR_ACCESS_DENIED, _ERROR_PRIVILEGE_NOT_HELD):
                final_path = _get_final_path_for_handle(handle)
                _apply_windows_private_dacl_path(final_path, is_dir=False)
                return
            if rc != 0:
                raise ctypes.WinError(rc)
        finally:
            _kernel32.LocalFree(sd_ptr)

    def _inspect_windows_permissions(path: Path, *, is_dir: bool) -> PermissionAudit:
        try:
            st = os.lstat(path)
        except OSError as exc:
            return PermissionAudit(
                path=path,
                mode=0,
                ok=False,
                mechanism="windows_dacl",
                reason=f"STAT_ERROR:{exc.errno}",
            )

        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode) or int(getattr(st, "st_reparse_tag", 0)) != 0:
            return PermissionAudit(
                path=path,
                mode=mode,
                ok=False,
                mechanism="windows_dacl",
                reason="REPARSE_POINT",
            )
        if is_dir and not stat.S_ISDIR(st.st_mode):
            return PermissionAudit(
                path=path,
                mode=mode,
                ok=False,
                mechanism="windows_dacl",
                reason="NOT_A_DIRECTORY",
            )
        if not is_dir and not stat.S_ISREG(st.st_mode):
            return PermissionAudit(
                path=path,
                mode=mode,
                ok=False,
                mechanism="windows_dacl",
                reason="NOT_A_REGULAR_FILE",
            )

        owner_sid_ptr = ctypes.c_void_p()
        dacl_ptr = ctypes.c_void_p()
        sd_ptr = ctypes.c_void_p()
        try:
            rc = int(
                _advapi32.GetNamedSecurityInfoW(
                    str(path),
                    _SE_FILE_OBJECT,
                    _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
                    ctypes.byref(owner_sid_ptr),
                    None,
                    ctypes.byref(dacl_ptr),
                    None,
                    ctypes.byref(sd_ptr),
                )
            )
            if rc != 0:
                return PermissionAudit(
                    path=path,
                    mode=mode,
                    ok=False,
                    mechanism="windows_dacl",
                    reason=f"GET_SECURITY_INFO_ERROR_{rc}",
                )

            control = ctypes.c_uint16(0)
            revision = ctypes.c_uint32(0)
            if not _advapi32.GetSecurityDescriptorControl(
                sd_ptr, ctypes.byref(control), ctypes.byref(revision)
            ):
                return PermissionAudit(
                    path=path,
                    mode=mode,
                    ok=False,
                    mechanism="windows_dacl",
                    reason="SD_CONTROL_ERROR",
                )

            if (control.value & _SE_DACL_PRESENT) == 0 or not dacl_ptr.value:
                return PermissionAudit(
                    path=path,
                    mode=mode,
                    ok=False,
                    mechanism="windows_dacl",
                    reason="NULL_OR_MISSING_DACL",
                )
            if not owner_sid_ptr.value:
                return PermissionAudit(
                    path=path,
                    mode=mode,
                    ok=False,
                    mechanism="windows_dacl",
                    reason="MISSING_OWNER_SID",
                )

            dacl_protected = bool(control.value & _SE_DACL_PROTECTED)
            owner_sid = _sid_ptr_to_string(owner_sid_ptr.value)
            current_user_sid = windows_current_user_sid()

            acl_info = _AclSizeInformation()
            if not _advapi32.GetAclInformation(
                dacl_ptr,
                ctypes.byref(acl_info),
                ctypes.sizeof(acl_info),
                _ACL_SIZE_INFORMATION_CLASS,
            ):
                return PermissionAudit(
                    path=path,
                    mode=mode,
                    ok=False,
                    mechanism="windows_dacl",
                    reason="ACL_INFO_ERROR",
                )

            aces: list[tuple[str, str, int]] = []
            for idx in range(acl_info.AceCount):
                ace_ptr = ctypes.c_void_p()
                if not _advapi32.GetAce(dacl_ptr, idx, ctypes.byref(ace_ptr)):
                    return PermissionAudit(
                        path=path,
                        mode=mode,
                        ok=False,
                        mechanism="windows_dacl",
                        reason=f"GET_ACE_ERROR_{idx}",
                    )
                if not ace_ptr.value:
                    return PermissionAudit(
                        path=path,
                        mode=mode,
                        ok=False,
                        mechanism="windows_dacl",
                        reason=f"NULL_ACE_{idx}",
                    )
                header = _AceHeader.from_address(ace_ptr.value)
                if header.AceType in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
                    mask = int(ctypes.c_uint32.from_address(ace_ptr.value + 4).value)
                    sid_str = _sid_ptr_to_string(ace_ptr.value + 8)
                    ace_kind = "allow" if header.AceType == _ACCESS_ALLOWED_ACE_TYPE else "deny"
                    aces.append((ace_kind, sid_str, mask))
                else:
                    # Unknown/object/callback ACE -> fail closed.
                    aces.append(("unknown", f"ACE_TYPE_{header.AceType}", 0xFFFFFFFF))

            ok, reason = evaluate_windows_dacl_aces(
                owner_sid,
                current_user_sid,
                aces,
                dacl_protected=dacl_protected,
                is_dir=is_dir,
            )
            return PermissionAudit(
                path=path,
                mode=mode,
                ok=ok,
                mechanism="windows_dacl",
                reason=reason,
            )
        except OSError as exc:
            return PermissionAudit(
                path=path,
                mode=mode,
                ok=False,
                mechanism="windows_dacl",
                reason=f"WIN32_ACL_ERROR:{exc}",
            )
        finally:
            if sd_ptr.value:
                _kernel32.LocalFree(sd_ptr)

    def _open_nofollow_readonly_windows(path: Path) -> int:
        handle_raw = _kernel32.CreateFileW(
            str(path),
            _GENERIC_READ,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        if handle_raw is None or handle_raw == _INVALID_HANDLE_VALUE:
            raise ctypes.WinError(ctypes.get_last_error())

        handle = int(handle_raw)
        try:
            if int(_kernel32.GetFileType(ctypes.c_void_p(handle))) != _FILE_TYPE_DISK:
                raise OSError(errno.EINVAL, f"Not a regular disk file: {path}")

            info = _ByHandleFileInformation()
            if not _kernel32.GetFileInformationByHandle(
                ctypes.c_void_p(handle), ctypes.byref(info)
            ):
                raise ctypes.WinError(ctypes.get_last_error())

            if info.dwFileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT:
                raise OSError(errno.ELOOP, f"Refusing to open reparse point/symlink: {path}")
            if info.dwFileAttributes & (_FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_DEVICE):
                raise OSError(errno.EINVAL, f"Not a regular file: {path}")

            return int(msvcrt.open_osfhandle(handle, os.O_RDONLY | OPEN_BINARY_FLAG))
        except BaseException:
            _kernel32.CloseHandle(ctypes.c_void_p(handle))
            raise

else:
    import fcntl

    def windows_current_user_sid() -> str:
        raise OSError("Windows user identity unavailable on this platform")


def safe_chmod(path: Path, mode: int) -> None:
    """Apply POSIX mode or (on Windows) a protected owner+SYSTEM NTFS DACL."""
    if sys.platform == "win32":
        if (mode & 0o077) == 0:
            st = os.lstat(path)
            _apply_windows_private_dacl_path(str(path), is_dir=stat.S_ISDIR(st.st_mode))
        else:
            os.chmod(path, mode)
    else:
        os.chmod(path, mode)


def safe_fchmod(fd: int, mode: int) -> None:
    """Apply POSIX ``fchmod`` or (on Windows) a protected owner+SYSTEM NTFS DACL on ``fd``."""
    if sys.platform == "win32":
        if (mode & 0o077) == 0:
            _apply_windows_private_dacl_fd(fd)
    else:
        fchmod = getattr(os, "fchmod", None)
        if callable(fchmod):
            fchmod(fd, mode)


def ensure_private_dir(path: Path) -> None:
    """Create directory ``path`` (with parents) and lock down private owner-only permissions."""
    path.mkdir(parents=True, exist_ok=True)
    safe_chmod(path, 0o700)


def inspect_private_permissions(path: Path, *, is_dir: bool) -> PermissionAudit:
    """Inspect whether ``path`` enforces strict owner-only access on the current platform."""
    if sys.platform == "win32":
        return _inspect_windows_permissions(path, is_dir=is_dir)

    try:
        st = os.lstat(path)
    except OSError as exc:
        return PermissionAudit(
            path=path,
            mode=0,
            ok=False,
            mechanism="posix_mode",
            reason=f"STAT_ERROR:{exc.errno}",
        )

    mode = stat.S_IMODE(st.st_mode)
    if stat.S_ISLNK(st.st_mode):
        return PermissionAudit(
            path=path,
            mode=mode,
            ok=False,
            mechanism="posix_mode",
            reason="SYMLINK",
        )
    if is_dir:
        if not stat.S_ISDIR(st.st_mode):
            return PermissionAudit(
                path=path,
                mode=mode,
                ok=False,
                mechanism="posix_mode",
                reason="NOT_A_DIRECTORY",
            )
        ok = (mode & 0o077) == 0
        return PermissionAudit(
            path=path,
            mode=mode,
            ok=ok,
            mechanism="posix_mode",
            reason="" if ok else "GROUP_OR_OTHER_ACCESS",
        )

    if not stat.S_ISREG(st.st_mode):
        return PermissionAudit(
            path=path,
            mode=mode,
            ok=False,
            mechanism="posix_mode",
            reason="NOT_A_REGULAR_FILE",
        )
    ok = mode == 0o600
    return PermissionAudit(
        path=path,
        mode=mode,
        ok=ok,
        mechanism="posix_mode",
        reason="" if ok else "MODE_NOT_0600",
    )


def open_nofollow_readonly(path: Path) -> int:
    """Open ``path`` read-only in binary mode while atomically rejecting symlinks/reparse points."""
    if sys.platform == "win32":
        return _open_nofollow_readonly_windows(path)

    flags = (
        os.O_RDONLY
        | OPEN_BINARY_FLAG
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_CLOEXEC", 0))
    )
    return os.open(path, flags)


def _replace_atomic_with_retries(src: Path, dst: Path) -> None:
    delays = (0.01, 0.02, 0.05, 0.1, 0.2)
    for attempt, delay in enumerate((*delays, 0.0)):
        try:
            os.replace(src, dst)
            return
        except PermissionError as exc:
            winerror = getattr(exc, "winerror", None)
            if winerror not in (None, 5, 32) or attempt == len(delays):
                raise
            time.sleep(delay)


def replace_atomic(src: Path, dst: Path) -> None:
    """Atomically replace ``dst`` with ``src`` with bounded retry on Windows sharing violations."""
    if _is_windows():
        _replace_atomic_with_retries(src, dst)
    else:
        os.replace(src, dst)


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write while persisting private file")
        written += n


def atomic_write_private(path: Path, data: bytes, *, mode: int = 0o600) -> tuple[int, int, int]:
    """Atomically write ``data`` to ``path`` with private permissions and return ``(dev, ino, size)``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | OPEN_BINARY_FLAG
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_CLOEXEC", 0))
    )
    fd = os.open(tmp_path, flags, mode)
    try:
        _write_all_fd(fd, data)
        os.fsync(fd)
        safe_fchmod(fd, mode)
        st = os.fstat(fd)
    except BaseException:
        try:
            os.close(fd)
        finally:
            tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    try:
        replace_atomic(tmp_path, path)
        safe_chmod(path, mode)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return (st.st_dev, st.st_ino, st.st_size)


def create_secret_exclusive(path: Path, data: bytes, *, mode: int = 0o600) -> bool:
    """Atomically create a secret file ONLY if ``path`` does not already exist.

    Never overwrites an existing file. Returns ``True`` if created, ``False`` if it already existed.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | OPEN_BINARY_FLAG
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_CLOEXEC", 0))
    )

    fd = os.open(tmp_path, flags, mode)
    try:
        _write_all_fd(fd, data)
        os.fsync(fd)
        safe_fchmod(fd, mode)
    except BaseException:
        try:
            os.close(fd)
        finally:
            tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)

    try:
        safe_chmod(tmp_path, mode)
        try:
            os.link(tmp_path, path)
        except FileExistsError:
            return False
        except OSError:
            # Filesystem without hard-link support (e.g. FAT/FUSE): fall back to O_CREAT|O_EXCL.
            tmp_path.unlink(missing_ok=True)
            return _create_secret_direct_excl(path, data, mode=mode)
        return True
    finally:
        tmp_path.unlink(missing_ok=True)


def _create_secret_direct_excl(path: Path, data: bytes, *, mode: int = 0o600) -> bool:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | OPEN_BINARY_FLAG
        | int(getattr(os, "O_NOFOLLOW", 0))
        | int(getattr(os, "O_CLOEXEC", 0))
    )
    try:
        fd = os.open(path, flags, mode)
    except FileExistsError:
        return False

    try:
        _write_all_fd(fd, data)
        os.fsync(fd)
        safe_fchmod(fd, mode)
    except BaseException:
        try:
            os.close(fd)
        finally:
            path.unlink(missing_ok=True)
        raise
    os.close(fd)
    safe_chmod(path, mode)
    return True


@contextmanager
def file_lock(lock_path: Path) -> Iterator[None]:
    """Cross-process (and cross-thread) exclusive advisory file lock."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    thread_lock = _get_thread_lock(lock_path)
    with thread_lock:
        flags = (
            os.O_RDWR
            | os.O_CREAT
            | OPEN_BINARY_FLAG
            | int(getattr(os, "O_CLOEXEC", 0))
        )
        fd = os.open(lock_path, flags, 0o600)
        locked = False
        try:
            if sys.platform == "win32":
                os.lseek(fd, 0, os.SEEK_SET)
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\x00")
                    os.lseek(fd, 0, os.SEEK_SET)
                deadline = time.monotonic() + 30.0
                while True:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.01)
            else:
                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
            yield
        finally:
            if locked:
                try:
                    if sys.platform == "win32":
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(fd)


__all__ = [
    "OPEN_BINARY_FLAG",
    "WINDOWS_SYSTEM_SID",
    "PermissionAudit",
    "atomic_write_private",
    "create_secret_exclusive",
    "ensure_private_dir",
    "evaluate_windows_dacl_aces",
    "file_lock",
    "inspect_private_permissions",
    "open_nofollow_readonly",
    "replace_atomic",
    "safe_chmod",
    "safe_fchmod",
    "windows_current_user_sid",
]
