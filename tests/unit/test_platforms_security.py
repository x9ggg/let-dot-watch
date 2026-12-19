"""Unit tests for cross-platform paths, file security primitives, SecretStore, and Range cancel cleanup."""

from __future__ import annotations

import asyncio
import multiprocessing
import os
import sqlite3
import stat
import threading
from collections.abc import AsyncIterator
from pathlib import Path, PurePosixPath, PureWindowsPath

import httpx
import pytest

from let_dot_watch.config import PermissionCheck, SecretKeyMissing, SecretStore, Settings
from let_dot_watch.net_guard import SSRFBlockedError, download_with_range_resume
from let_dot_watch.platforms import security as sec_mod
from let_dot_watch.platforms.paths import (
    compute_instance_id,
    configure_console_utf8,
    default_bin_dir,
    default_data_dir,
    default_logs_dir,
    detect_legacy_linux_data_dir,
    instance_config_path,
    sqlite_readonly_uri,
)
from let_dot_watch.platforms.security import (
    OPEN_BINARY_FLAG,
    WINDOWS_SYSTEM_SID,
    atomic_write_private,
    create_secret_exclusive,
    ensure_private_dir,
    evaluate_windows_dacl_aces,
    inspect_private_permissions,
    open_nofollow_readonly,
    replace_atomic,
)


def _mp_ensure_keys_worker(secrets_dir_str: str) -> tuple[dict[str, bool], str, str, str]:
    """Top-level spawn-safe worker for cross-process ``SecretStore.ensure_keys()`` race test."""
    store = SecretStore(Path(secrets_dir_str))
    created = store.ensure_keys()
    return (
        created,
        store.get_master_key(),
        store.get_mcp_key(),
        store.get_ingest_key(),
    )


# --------------------------------------------------------------------------
# 1. Cross-platform default_data_dir, paths, and console UTF-8
# --------------------------------------------------------------------------


def test_default_data_dir_across_platforms() -> None:
    home = Path.home()

    # macOS native
    assert (
        default_data_dir(env={}, platform_name="darwin", in_container_override=False)
        == home / "Library" / "Application Support" / "let-dot-watch"
    )

    # Windows with explicit LOCALAPPDATA
    win_with_env = default_data_dir(
        env={"LOCALAPPDATA": r"C:\Users\Alice\AppData\Local"},
        platform_name="win32",
        in_container_override=False,
    )
    assert win_with_env == Path(r"C:\Users\Alice\AppData\Local") / "let-dot-watch"

    # Windows without LOCALAPPDATA (and whitespace-only LOCALAPPDATA)
    assert (
        default_data_dir(env={}, platform_name="win32", in_container_override=False)
        == home / "AppData" / "Local" / "let-dot-watch"
    )
    assert (
        default_data_dir(
            env={"LOCALAPPDATA": "   "}, platform_name="win32", in_container_override=False
        )
        == home / "AppData" / "Local" / "let-dot-watch"
    )

    # Linux native with and without XDG_DATA_HOME
    assert (
        default_data_dir(
            env={"XDG_DATA_HOME": "/srv/xdg-data"},
            platform_name="linux",
            in_container_override=False,
        )
        == Path("/srv/xdg-data") / "let-dot-watch"
    )
    assert (
        default_data_dir(env={}, platform_name="linux", in_container_override=False)
        == home / ".local" / "share" / "let-dot-watch"
    )

    # Container environment resolves to /data
    assert (
        default_data_dir(env={}, platform_name="linux", in_container_override=True)
        == Path("/data")
    )
    assert (
        default_data_dir(
            env={"LET_DOT_WATCH_IN_CONTAINER": "1"},
            platform_name="linux",
        )
        == Path("/data")
    )

    # Explicit LET_DOT_WATCH_DATA_DIR overrides container AND OS defaults
    assert (
        default_data_dir(
            env={
                "LET_DOT_WATCH_DATA_DIR": "/custom/my data/测试",
                "LET_DOT_WATCH_IN_CONTAINER": "1",
            },
            platform_name="linux",
            in_container_override=True,
        )
        == Path("/custom/my data/测试")
    )

    # Whitespace-only LET_DOT_WATCH_DATA_DIR falls through to standard default
    assert (
        default_data_dir(
            env={"LET_DOT_WATCH_DATA_DIR": "   "},
            platform_name="darwin",
            in_container_override=False,
        )
        == home / "Library" / "Application Support" / "let-dot-watch"
    )


def test_detect_legacy_linux_data_dir(tmp_path: Path) -> None:
    empty_legacy = tmp_path / "empty"
    empty_legacy.mkdir()
    assert detect_legacy_linux_data_dir(platform_name="linux", legacy_root=empty_legacy) is None

    db_legacy = tmp_path / "with_db"
    db_legacy.mkdir()
    (db_legacy / "let-dot-watch.db").write_bytes(b"")
    assert detect_legacy_linux_data_dir(platform_name="linux", legacy_root=db_legacy) == db_legacy
    assert detect_legacy_linux_data_dir(platform_name="darwin", legacy_root=db_legacy) is None
    assert detect_legacy_linux_data_dir(platform_name="win32", legacy_root=db_legacy) is None

    key_legacy = tmp_path / "with_key"
    (key_legacy / "secrets").mkdir(parents=True)
    (key_legacy / "secrets" / "master.key").write_text("k" * 48, encoding="utf-8")
    assert detect_legacy_linux_data_dir(platform_name="linux", legacy_root=key_legacy) == key_legacy


def test_path_helpers_instance_id_and_settings_integration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "my app 测试"
    assert default_bin_dir(data_dir) == data_dir / "bin"
    assert default_logs_dir(data_dir) == data_dir / "logs"
    assert instance_config_path(data_dir) == data_dir / "instance.json"

    id1 = compute_instance_id(data_dir)
    id2 = compute_instance_id(data_dir / "." / "subdir" / "..")
    assert len(id1) == 16
    assert all(ch in "0123456789abcdef" for ch in id1)
    assert id1 == id2
    assert id1 != compute_instance_id(tmp_path / "other")

    monkeypatch.setenv("LET_DOT_WATCH_DATA_DIR", str(data_dir))
    monkeypatch.setenv("LET_DOT_WATCH_BROWSER_MODE", "headed")
    cfg = Settings.from_env()
    assert cfg.data_dir == data_dir
    assert cfg.bin_dir == data_dir / "bin"
    assert cfg.logs_dir == data_dir / "logs"
    assert cfg.browser_mode == "headed"
    cfg.ensure_dirs()
    assert cfg.secrets_dir.is_dir()
    assert cfg.profiles_dir.is_dir()

    # configure_console_utf8 must never raise even on custom streams
    configure_console_utf8()


# --------------------------------------------------------------------------
# 2. sqlite_readonly_uri with spaces, CJK, #, ?, %, POSIX & Windows paths
# --------------------------------------------------------------------------


def test_sqlite_readonly_uri_encoding_and_real_sqlite_open(tmp_path: Path) -> None:
    posix_uri = sqlite_readonly_uri(
        PurePosixPath("/data/my videos/测试目录/a#b?c%d.db")
    )
    assert posix_uri == "file:///data/my%20videos/%E6%B5%8B%E8%AF%95%E7%9B%AE%E5%BD%95/a%23b%3Fc%25d.db?mode=ro"

    win_uri = sqlite_readonly_uri(
        PureWindowsPath(r"C:\Users\Alice 测 试\a#b?c%d.db")
    )
    assert win_uri == "file:///C:/Users/Alice%20%E6%B5%8B%20%E8%AF%95/a%23b%3Fc%25d.db?mode=ro"

    # Real SQLite open test (avoid '?' in filename on Windows where '?' is illegal in NTFS)
    special_name = "db #1 100% 测试.db" if os.name == "nt" else "db #1?v=100% 测试.db"
    db_dir = tmp_path / "dir with space 测试"
    db_dir.mkdir()
    db_path = db_dir / special_name

    rw_conn = sqlite3.connect(str(db_path))
    try:
        rw_conn.execute("CREATE TABLE notes (val TEXT)")
        rw_conn.execute("INSERT INTO notes VALUES ('ok-测试')")
        rw_conn.commit()
    finally:
        rw_conn.close()

    uri = sqlite_readonly_uri(db_path)
    assert uri.startswith("file:///")
    assert uri.endswith("?mode=ro")
    ro_conn = sqlite3.connect(uri, uri=True)
    try:
        row = ro_conn.execute("SELECT val FROM notes").fetchone()
        assert row == ("ok-测试",)
        with pytest.raises(sqlite3.OperationalError):
            ro_conn.execute("INSERT INTO notes VALUES ('blocked')")
    finally:
        ro_conn.close()


# --------------------------------------------------------------------------
# 3. evaluate_windows_dacl_aces pure ACL policy tests
# --------------------------------------------------------------------------


def test_evaluate_windows_dacl_aces_rules() -> None:
    user_sid = "S-1-5-21-3623811015-3361044348-30300820-1013"
    full_access = 0x001F01FF

    # Valid owner + SYSTEM (protected)
    assert evaluate_windows_dacl_aces(
        owner_sid=user_sid,
        current_user_sid=user_sid,
        aces=[
            ("allow", user_sid, full_access),
            ("allow", WINDOWS_SYSTEM_SID, full_access),
        ],
        dacl_protected=True,
        is_dir=False,
    ) == (True, "")

    # Valid owner only on directory
    assert evaluate_windows_dacl_aces(
        owner_sid=user_sid.lower(),
        current_user_sid=user_sid,
        aces=[("ACCESS_ALLOWED_ACE_TYPE", user_sid, full_access)],
        dacl_protected=True,
        is_dir=True,
    ) == (True, "")

    # Foreign Users / Everyone / Administrators Allow ACE -> UNEXPECTED_ALLOW_ACE
    for foreign_sid in ("S-1-5-32-545", "S-1-1-0", "S-1-5-32-544", "S-1-5-21-1-2-3-1005"):
        assert evaluate_windows_dacl_aces(
            owner_sid=user_sid,
            current_user_sid=user_sid,
            aces=[
                ("allow", user_sid, full_access),
                ("allow", WINDOWS_SYSTEM_SID, full_access),
                ("allow", foreign_sid, 0x00120089),
            ],
            dacl_protected=True,
            is_dir=False,
        ) == (False, "UNEXPECTED_ALLOW_ACE")

    # Unprotected inheritance -> UNPROTECTED_DACL
    assert evaluate_windows_dacl_aces(
        owner_sid=user_sid,
        current_user_sid=user_sid,
        aces=[
            ("allow", user_sid, full_access),
            ("allow", WINDOWS_SYSTEM_SID, full_access),
        ],
        dacl_protected=False,
        is_dir=True,
    ) == (False, "UNPROTECTED_DACL")

    # Wrong owner -> UNEXPECTED_OWNER
    assert evaluate_windows_dacl_aces(
        owner_sid="S-1-5-32-544",
        current_user_sid=user_sid,
        aces=[("allow", user_sid, full_access)],
        dacl_protected=True,
        is_dir=False,
    ) == (False, "UNEXPECTED_OWNER")

    # Empty DACL or deny-only DACL -> EMPTY_DACL
    assert evaluate_windows_dacl_aces(
        owner_sid=user_sid,
        current_user_sid=user_sid,
        aces=[],
        dacl_protected=True,
        is_dir=False,
    ) == (False, "EMPTY_DACL")
    assert evaluate_windows_dacl_aces(
        owner_sid=user_sid,
        current_user_sid=user_sid,
        aces=[("deny", "S-1-1-0", full_access)],
        dacl_protected=True,
        is_dir=False,
    ) == (False, "EMPTY_DACL")


# --------------------------------------------------------------------------
# 4. File security primitives: exclusive create, atomic write, retry, perms
# --------------------------------------------------------------------------


def test_create_secret_exclusive_never_overwrites_and_atomic_write(tmp_path: Path) -> None:
    target = tmp_path / "secrets" / "mcp.key"
    ensure_private_dir(target.parent)

    assert create_secret_exclusive(target, b"first-secret\n", mode=0o600) is True
    assert create_secret_exclusive(target, b"second-secret\n", mode=0o600) is False
    assert target.read_bytes() == b"first-secret\n"

    audit_dir = inspect_private_permissions(target.parent, is_dir=True)
    audit_file = inspect_private_permissions(target, is_dir=False)
    assert audit_dir.ok
    assert audit_file.ok
    if os.name == "posix":
        assert audit_file.mechanism == "posix_mode"
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
    else:
        assert audit_file.mechanism == "windows_dacl"

    dev, ino, size = atomic_write_private(target, b"updated-secret\n", mode=0o600)
    assert size == len(b"updated-secret\n")
    assert dev >= 0 and ino >= 0

    fd = open_nofollow_readonly(target)
    try:
        assert os.read(fd, 64) == b"updated-secret\n"
    finally:
        os.close(fd)
    assert isinstance(OPEN_BINARY_FLAG, int)


def test_replace_atomic_retries_windows_sharing_violation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src.tmp"
    dst = tmp_path / "dst.bin"
    src.write_bytes(b"payload")

    real_replace = os.replace
    calls = {"n": 0}

    class _WinSharingError(PermissionError):
        winerror = 32

    def flaky_replace(s: Path, d: Path) -> None:
        calls["n"] += 1
        if calls["n"] < 3:
            raise _WinSharingError(13, "sharing violation")
        real_replace(s, d)

    monkeypatch.setattr(sec_mod, "_is_windows", lambda: True)
    monkeypatch.setattr(sec_mod.os, "replace", flaky_replace)
    monkeypatch.setattr(sec_mod.time, "sleep", lambda _s: None)

    replace_atomic(src, dst)
    assert calls["n"] == 3
    assert dst.read_bytes() == b"payload"
    assert not src.exists()


# --------------------------------------------------------------------------
# 5. Concurrent SecretStore.ensure_keys() race & fail-closed MASTER_KEY_MISSING
# --------------------------------------------------------------------------


def test_concurrent_ensure_keys_threads_never_overwrite(tmp_path: Path) -> None:
    secrets_dir = tmp_path / "secrets"
    n_threads = 10
    barrier = threading.Barrier(n_threads)
    results: list[tuple[dict[str, bool], str, str, str]] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker() -> None:
        try:
            store = SecretStore(secrets_dir)
            barrier.wait(timeout=10.0)
            created = store.ensure_keys()
            triple = (
                created,
                store.get_master_key(),
                store.get_mcp_key(),
                store.get_ingest_key(),
            )
            with lock:
                results.append(triple)
        except BaseException as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    assert errors == []
    assert len(results) == n_threads
    assert len({r[1] for r in results}) == 1
    assert len({r[2] for r in results}) == 1
    assert len({r[3] for r in results}) == 1
    for key_name in ("master.key", "mcp.key", "ingest.key"):
        assert sum(1 for r in results if r[0][key_name]) == 1

    # .keys.lock must be ignored by check_permissions() and all keys pass audit
    checks = SecretStore(secrets_dir).check_permissions()
    assert all(not c.path.name.startswith(".") for c in checks)
    assert all(c.ok for c in checks)
    assert isinstance(checks[0], PermissionCheck)


def test_concurrent_ensure_keys_multiprocess_never_overwrite(tmp_path: Path) -> None:
    secrets_dir = tmp_path / "mp_secrets"
    ctx = multiprocessing.get_context("spawn")
    with ctx.Pool(processes=4) as pool:
        results = pool.map(_mp_ensure_keys_worker, [str(secrets_dir)] * 6)

    assert len({r[1] for r in results}) == 1
    assert len({r[2] for r in results}) == 1
    assert len({r[3] for r in results}) == 1
    for key_name in ("master.key", "mcp.key", "ingest.key"):
        assert sum(1 for r in results if r[0][key_name]) == 1


def test_ensure_keys_fail_closed_when_master_key_missing_with_encrypted_auth(
    tmp_path: Path,
) -> None:
    store = SecretStore(tmp_path / "secrets")
    store.ensure_keys()
    auth_path = store.save_platform_auth("bilibili", {"cookies": {"SESSDATA": "live"}})
    assert auth_path.exists()

    # Delete master.key while auth_bilibili.enc still exists -> MUST fail closed!
    store.master_key_path.unlink()
    assert not store.master_key_path.exists()

    with pytest.raises(SecretKeyMissing, match=r"master\.key missing"):
        store.ensure_keys()

    # Refused to silently regenerate master.key!
    assert not store.master_key_path.exists()


# --------------------------------------------------------------------------
# 6. download_with_range_resume cancellation cleanup (fd closed + tmp unlinked)
# --------------------------------------------------------------------------


class _HangingStream(httpx.AsyncByteStream):
    def __init__(self, started: asyncio.Event) -> None:
        self._started = started

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"partial-chunk-123456"
        self._started.set()
        await asyncio.sleep(60.0)

    async def aclose(self) -> None:
        return None


class _HangingTransport(httpx.AsyncBaseTransport):
    def __init__(self, started: asyncio.Event) -> None:
        self._started = started

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(
            200,
            headers={"Content-Length": "1048576"},
            stream=_HangingStream(self._started),
        )


async def test_download_with_range_resume_cancellation_closes_fd_and_unlinks_part(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started = asyncio.Event()
    opened_fds: list[int] = []
    closed_fds: list[int] = []

    real_open = os.open
    real_close = os.close

    def tracked_open(
        path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
    ) -> int:
        fd = real_open(path, flags, mode)
        if str(path).endswith(".part"):
            opened_fds.append(fd)
        return fd

    def tracked_close(fd: int) -> None:
        if fd in opened_fds:
            closed_fds.append(fd)
        real_close(fd)

    monkeypatch.setattr("let_dot_watch.net_guard.os.open", tracked_open)
    monkeypatch.setattr("let_dot_watch.net_guard.os.close", tracked_close)

    async def resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    dest = tmp_path / "video.m4s"
    task = asyncio.create_task(
        download_with_range_resume(
            "https://cdn.example.com/video.m4s",
            dest,
            max_bytes=2 * 1024 * 1024,
            resolver=resolver,
            transport=_HangingTransport(started),
        )
    )

    await asyncio.wait_for(started.wait(), timeout=5.0)
    # Give the consumer a tick to write the first chunk to the open temp fd
    await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert len(opened_fds) == 1
    assert closed_fds == opened_fds
    assert not dest.exists()
    assert list(tmp_path.glob("*.part")) == []


async def test_download_with_range_resume_ssrf_error_leaves_no_part_file(tmp_path: Path) -> None:
    dest = tmp_path / "blocked.m4s"
    with pytest.raises(SSRFBlockedError):
        await download_with_range_resume("http://127.0.0.1/secret", dest, max_bytes=1024)
    assert list(tmp_path.glob("*.part")) == []
