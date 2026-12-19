"""Unit tests for cross-platform FFmpeg/ASR, browser QR login, and app health identity."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import threading
import types
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from let_dot_watch.app import create_app
from let_dot_watch.auth import browser_qr
from let_dot_watch.auth.browser_qr import (
    DESKTOP_USER_AGENT,
    BrowserLoginError,
    EphemeralBrowserSession,
    desktop_user_agent,
)
from let_dot_watch.auth.manager import AuthManager, create_auth_router
from let_dot_watch.config import SecretStore, Settings
from let_dot_watch.media import audio
from let_dot_watch.media.asr import DEFAULT_MODEL_DIR, ASRUnavailableError, SenseVoiceASRBackend
from let_dot_watch.media.audio import (
    FFmpegError,
    FFmpegUnavailableError,
    TOCTOUError,
    _open_nofollow_readonly,
    _run_ffmpeg_on_verified_fd,
    _stream_fd_to_ffmpeg,
    decode_verified_audio_to_pcm_f32le,
    find_ffmpeg,
    probe_ffmpeg_capabilities,
    stat_local_file,
)


def _install_fake_playwright(
    monkeypatch: pytest.MonkeyPatch,
    *,
    fail_launch: bool = False,
) -> list[dict[str, Any]]:
    captured_launch_kwargs: list[dict[str, Any]] = []

    class _FakePage:
        async def goto(self, _url: str, **_kwargs: Any) -> None:
            return None

    class _FakeContext:
        def __init__(self) -> None:
            self.pages = [_FakePage()]
            self.closed = False

        async def add_init_script(self, _script: str) -> None:
            return None

        async def new_page(self) -> _FakePage:
            return _FakePage()

        async def close(self) -> None:
            self.closed = True

    class _FakeChromium:
        async def launch_persistent_context(self, **kwargs: Any) -> _FakeContext:
            captured_launch_kwargs.append(kwargs)
            if fail_launch:
                raise RuntimeError("simulated launch error")
            return _FakeContext()

    class _FakePlaywright:
        def __init__(self) -> None:
            self.chromium = _FakeChromium()

        async def stop(self) -> None:
            return None

    class _FakePlaywrightManager:
        async def start(self) -> _FakePlaywright:
            return _FakePlaywright()

    fake_pw_async = types.ModuleType("playwright.async_api")
    fake_pw_async.async_playwright = lambda: _FakePlaywrightManager()  # type: ignore[attr-defined]
    fake_pw_pkg = types.ModuleType("playwright")
    fake_pw_pkg.async_api = fake_pw_async  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "playwright", fake_pw_pkg)
    monkeypatch.setitem(sys.modules, "playwright.async_api", fake_pw_async)
    return captured_launch_kwargs


# ---------------------------------------------------------------------------
# 1. Cross-platform FFmpeg discovery, probing, anti-TOCTOU, and pipe/fd fixes
# ---------------------------------------------------------------------------


def test_find_ffmpeg_windows_winget_and_scoop_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LET_DOT_WATCH_FFMPEG_BIN", raising=False)
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setattr(sys, "platform", "win32")

    local_appdata = tmp_path / "AppDataLocal"
    winget_ffmpeg = local_appdata / "Microsoft" / "WinGet" / "Links" / "ffmpeg.exe"
    winget_ffmpeg.parent.mkdir(parents=True)
    winget_ffmpeg.write_bytes(b"MZ")
    monkeypatch.setenv("LOCALAPPDATA", str(local_appdata))

    assert find_ffmpeg() == os.fspath(winget_ffmpeg)

    # Remove WinGet link and verify Scoop fallback under Path.home().
    winget_ffmpeg.unlink()
    fake_home = tmp_path / "Home"
    scoop_ffmpeg = fake_home / "scoop" / "shims" / "ffmpeg.exe"
    scoop_ffmpeg.parent.mkdir(parents=True)
    scoop_ffmpeg.write_bytes(b"MZ")
    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: fake_home))

    assert find_ffmpeg() == os.fspath(scoop_ffmpeg)


def test_find_ffmpeg_macos_and_missing_error_hints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LET_DOT_WATCH_FFMPEG_BIN", raising=False)
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(os, "name", "posix")

    monkeypatch.setattr(
        os.path,
        "isfile",
        lambda p: p == "/opt/homebrew/bin/ffmpeg",
    )
    monkeypatch.setattr(
        os,
        "access",
        lambda p, _mode: p == "/opt/homebrew/bin/ffmpeg",
    )
    assert find_ffmpeg() == "/opt/homebrew/bin/ffmpeg"

    # When absent everywhere, error message includes macOS, Windows, and Linux hints.
    monkeypatch.setattr(os.path, "isfile", lambda _p: False)
    with pytest.raises(FFmpegUnavailableError) as exc_info:
        find_ffmpeg()
    msg = str(exc_info.value)
    assert "brew install ffmpeg" in msg
    assert "winget install -e --id Gyan.FFmpeg" in msg
    assert "sudo apt-get install -y ffmpeg" in msg


def test_probe_ffmpeg_capabilities_parses_version_and_fd_protocol(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_calls: list[tuple[list[str], dict[str, Any]]] = []

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_calls.append((cmd, kwargs))
        if "-version" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="ffmpeg version 7.1.1 Copyright (c) 2000-2025 the FFmpeg developers\n",
                stderr="",
            )
        if "-protocols" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="Supported file protocols:\nInput:\n  file\n  fd\n  pipe\nOutput:\n  file\n",
                stderr="",
            )
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(audio, "find_ffmpeg", lambda _explicit=None: "/usr/bin/ffmpeg")
    monkeypatch.setattr(subprocess, "run", _fake_run)

    caps = probe_ffmpeg_capabilities()
    assert caps == {
        "available": True,
        "path": "/usr/bin/ffmpeg",
        "version": "7.1.1",
        "supports_fd_protocol": True,
        "error": None,
    }
    assert len(seen_calls) == 2
    assert all(kwargs.get("stdin") == subprocess.DEVNULL for _, kwargs in seen_calls)
    assert all(kwargs.get("timeout") == 5.0 for _, kwargs in seen_calls)

    # Output-only `fd` must NOT report input fd protocol support.
    def _fake_run_no_input_fd(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "-version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="ffmpeg version 5.1.4\n", stderr="")
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="Supported file protocols:\nInput:\n  file\n  pipe\nOutput:\n  fd\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", _fake_run_no_input_fd)
    caps_old = probe_ffmpeg_capabilities()
    assert caps_old["available"] is True
    assert caps_old["version"] == "5.1.4"
    assert caps_old["supports_fd_protocol"] is False

    # Unavailable FFmpeg degrades cleanly to available=False with error string.
    monkeypatch.setattr(
        audio,
        "find_ffmpeg",
        lambda _explicit=None: (_ for _ in ()).throw(FFmpegUnavailableError("missing ffmpeg")),
    )
    caps_missing = probe_ffmpeg_capabilities()
    assert caps_missing["available"] is False
    assert caps_missing["path"] is None
    assert caps_missing["version"] is None
    assert caps_missing["supports_fd_protocol"] is False
    assert caps_missing["error"] == "missing ffmpeg"


def test_open_nofollow_readonly_rejects_windows_reparse_points_and_uses_o_binary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = tmp_path / "media.bin"
    payload = b"hello\r\n\x1amedia"
    sample.write_bytes(payload)

    # 0. On real Windows, verify native Win32 CreateFileW binary read & NTFS junction rejection.
    if sys.platform == "win32":
        fd_real = _open_nofollow_readonly(sample)
        try:
            assert os.read(fd_real, 64) == payload
        finally:
            os.close(fd_real)

        target_dir = tmp_path / "target_dir"
        target_dir.mkdir()
        junction_dir = tmp_path / "junction_dir"
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction_dir), str(target_dir)],
            check=True,
            capture_output=True,
        )
        with pytest.raises(TOCTOUError):
            _open_nofollow_readonly(junction_dir)

    # Emulated Windows fallback (os.name == "nt" without native win32 CreateFileW branch).
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "name", "nt")

    # 1. Reparse point rejected via lstat before os.open.
    reparse_stat = types.SimpleNamespace(
        st_mode=stat.S_IFREG | 0o644,
        st_reparse_tag=0xA000000C,
    )
    monkeypatch.setattr(os, "lstat", lambda _p: reparse_stat)
    with pytest.raises(TOCTOUError, match="reparse point"):
        _open_nofollow_readonly(sample)

    # 2. Symlink mode rejected via lstat.
    symlink_stat = types.SimpleNamespace(
        st_mode=stat.S_IFLNK | 0o777,
        st_reparse_tag=0,
    )
    monkeypatch.setattr(os, "lstat", lambda _p: symlink_stat)
    with pytest.raises(TOCTOUError, match="Symlink"):
        _open_nofollow_readonly(sample)

    # 3. Normal file includes O_BINARY flag when present.
    real_lstat = os.stat
    monkeypatch.setattr(os, "lstat", real_lstat)
    captured_flags: list[int] = []
    real_open = os.open
    orig_o_binary = getattr(os, "O_BINARY", 0)
    fake_o_binary = orig_o_binary or 0x8000
    monkeypatch.setattr(os, "O_BINARY", fake_o_binary, raising=False)

    def _spy_open(path: str, flags: int, *args: Any) -> int:
        captured_flags.append(flags)
        pass_flags = flags if orig_o_binary else (flags & ~fake_o_binary)
        return real_open(path, pass_flags, *args)

    monkeypatch.setattr(os, "open", _spy_open)
    fd = _open_nofollow_readonly(sample)
    try:
        assert captured_flags and (captured_flags[0] & fake_o_binary) == fake_o_binary
    finally:
        os.close(fd)


def test_run_ffmpeg_on_verified_fd_never_calls_pass_fds_on_windows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    media_file = tmp_path / "clip.mp4"
    payload = b"non-empty-mp4-bytes"
    media_file.write_bytes(payload)
    sha256 = hashlib.sha256(payload).hexdigest()

    fd = os.open(media_file, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        st = os.fstat(fd)
        calls: list[tuple[list[str], dict[str, Any]]] = []

        def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            calls.append((cmd, kwargs))
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout=b"",
                stderr=b"Unrecognized option 'fd'.\nProtocol not found\n",
            )

        monkeypatch.setattr(os, "name", "nt")
        monkeypatch.setattr(subprocess, "run", _fake_run)
        # Even if os.path.exists were tricked into True, os.name == "nt" MUST block /dev/fd fallback.
        monkeypatch.setattr(os.path, "exists", lambda _p: True)

        _stdout, _stderr, rc = _run_ffmpeg_on_verified_fd(
            fd,
            st,
            sha256,
            ffmpeg_bin="ffmpeg.exe",
            pre_input_args=(),
            post_input_args=("-f", "f32le", "pipe:1"),
            timeout_sec=5.0,
        )
        assert rc == 1
        assert len(calls) == 1
        cmd0, kwargs0 = calls[0]
        assert "pass_fds" not in kwargs0
        assert kwargs0.get("stdin") == fd
        assert str(media_file) not in cmd0
        assert "fd:" in cmd0
    finally:
        os.close(fd)


def test_stream_fd_to_ffmpeg_timeout_joins_threads_cleanly(tmp_path: Path) -> None:
    sample = tmp_path / "big.bin"
    sample.write_bytes(b"x" * (256 * 1024))
    fd = os.open(sample, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    threads_before = set(threading.enumerate())
    try:
        with pytest.raises(FFmpegError, match="timed out"):
            _stream_fd_to_ffmpeg(
                fd=fd,
                expected_size=256 * 1024,
                expected_sha256=None,
                cmd=[sys.executable, "-c", "import time; time.sleep(10)"],
                timeout_sec=0.15,
            )
    finally:
        # Caller must be able to close fd immediately without any worker thread still reading it.
        os.close(fd)
    new_alive = [t for t in threading.enumerate() if t not in threads_before and t.is_alive()]
    assert new_alive == []


def test_decode_verified_audio_empty_stdout_with_failed_fallback_raises_ffmpeg_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = tmp_path / "corrupt.mp4"
    sample.write_bytes(b"corrupt-non-empty-mp4-data")
    meta = stat_local_file(sample, compute_sha256=True)

    monkeypatch.setattr(audio, "find_ffmpeg", lambda _explicit=None: "/usr/bin/ffmpeg")
    # First pipe:0 run returns rc == 0 with empty stdout on non-empty input.
    monkeypatch.setattr(audio, "_stream_fd_to_ffmpeg", lambda **_kwargs: (b"", b"", 0))
    # Seekable fallback fails with non-zero exit code.
    monkeypatch.setattr(
        audio,
        "_run_ffmpeg_on_verified_fd",
        lambda *_args, **_kwargs: (b"", b"moov atom not found", 1),
    )

    with pytest.raises(FFmpegError, match="moov atom not found"):
        decode_verified_audio_to_pcm_f32le(sample, expected_meta=meta)

    # When seekable fallback succeeds with PCM bytes, decode returns those bytes.
    monkeypatch.setattr(
        audio,
        "_run_ffmpeg_on_verified_fd",
        lambda *_args, **_kwargs: (b"\x00\x00\x80\x3f\x00\x00\x00\x00", b"", 0),
    )
    decoded = decode_verified_audio_to_pcm_f32le(sample, expected_meta=meta)
    assert decoded == b"\x00\x00\x80\x3f\x00\x00\x00\x00"


# ---------------------------------------------------------------------------
# 2. SenseVoiceASRBackend model file verification & dynamic default dir
# ---------------------------------------------------------------------------


def test_sensevoice_verify_model_files_and_default_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert Settings().effective_asr_model_dir == DEFAULT_MODEL_DIR

    model_dir = tmp_path / "sv"
    model_dir.mkdir()
    backend = SenseVoiceASRBackend(model_dir=model_dir)

    ok, msg = backend.verify_model_files()
    assert not ok
    assert "missing" in msg

    # 0-byte files must fail verify_model_files() and warm_up().
    (model_dir / "model.int8.onnx").write_bytes(b"")
    (model_dir / "tokens.txt").write_bytes(b"")
    ok_empty, msg_empty = backend.verify_model_files()
    assert not ok_empty
    assert "empty" in msg_empty

    # Non-empty model + 0-byte tokens still fails.
    (model_dir / "model.int8.onnx").write_bytes(b"ONNX")
    ok_half, msg_half = backend.verify_model_files()
    assert not ok_half
    assert "tokens" in msg_half

    # Both non-empty readable files pass verify_model_files().
    (model_dir / "tokens.txt").write_text("<blk> 0\n", encoding="utf-8")
    ok_valid, msg_valid = backend.verify_model_files()
    assert ok_valid
    assert "model.int8.onnx" in msg_valid

    # Missing model still raises ASRUnavailableError on warm_up when sherpa_onnx is present or absent.
    missing_backend = SenseVoiceASRBackend(model_dir=tmp_path / "does-not-exist")
    with pytest.raises(ASRUnavailableError):
        missing_backend.warm_up()

    # Env override takes precedence when model_dir=None.
    custom_env_dir = tmp_path / "env-models"
    monkeypatch.setenv("LET_DOT_WATCH_ASR_MODEL_DIR", str(custom_env_dir))
    assert SenseVoiceASRBackend().model_dir == custom_env_dir


# ---------------------------------------------------------------------------
# 3. Cross-platform Browser QR login: UA, browser_mode, launch opts & lock
# ---------------------------------------------------------------------------


def test_desktop_user_agent_per_platform() -> None:
    ua_mac = desktop_user_agent("darwin")
    ua_win = desktop_user_agent("win32")
    ua_linux = desktop_user_agent("linux")

    assert "Macintosh; Intel Mac OS X" in ua_mac and "Chrome/131.0.0.0" in ua_mac
    assert "Windows NT 10.0; Win64; x64" in ua_win and "Chrome/131.0.0.0" in ua_win
    assert "X11; Linux x86_64" in ua_linux and "Chrome/131.0.0.0" in ua_linux
    for ua in (ua_mac, ua_win, ua_linux):
        assert "HeadlessChrome" not in ua
    assert desktop_user_agent() == DESKTOP_USER_AGENT


def test_resolve_headless_matrix_and_launch_options(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.delenv("LET_DOT_WATCH_BROWSER_MODE", raising=False)

    prof = tmp_path / "profiles" / "xhs"

    # macOS auto -> headed (False), no --disable-dev-shm-usage, macOS UA
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(os, "name", "posix")
    sess_mac = EphemeralBrowserSession(platform="xhs", profile_dir=prof)
    assert sess_mac._resolve_headless() is False
    mac_opts = sess_mac.build_launch_options(headless=False)
    assert "--disable-dev-shm-usage" not in mac_opts["args"]
    assert mac_opts["user_agent"] == desktop_user_agent("darwin")

    # Windows auto -> headed (False) even when os.name == "nt"!
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(os, "name", "nt")
    sess_win = EphemeralBrowserSession(platform="xhs", profile_dir=prof)
    assert sess_win._resolve_headless() is False
    win_opts = sess_win.build_launch_options(headless=False)
    assert "--disable-dev-shm-usage" not in win_opts["args"]
    assert win_opts["user_agent"] == desktop_user_agent("win32")

    # Explicit browser_mode="headless" overrides desktop auto mode
    assert EphemeralBrowserSession(
        platform="xhs", profile_dir=prof, browser_mode="headless"
    )._resolve_headless() is True

    # Linux auto matrix
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "name", "posix")
    sess_linux = EphemeralBrowserSession(platform="xhs", profile_dir=prof)
    monkeypatch.setattr(sess_linux, "_find_xvfb_binary", lambda: None)
    assert sess_linux._resolve_headless() is True  # no DISPLAY, no WAYLAND_DISPLAY, no Xvfb

    linux_opts = sess_linux.build_launch_options(headless=True)
    assert "--disable-dev-shm-usage" in linux_opts["args"]
    assert linux_opts["user_agent"] == desktop_user_agent("linux")

    # Linux with Xvfb available -> False (headed via Xvfb)
    monkeypatch.setattr(sess_linux, "_find_xvfb_binary", lambda: "/usr/bin/Xvfb")
    assert sess_linux._resolve_headless() is False

    # Linux with WAYLAND_DISPLAY -> False even without Xvfb
    monkeypatch.setattr(sess_linux, "_find_xvfb_binary", lambda: None)
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    assert sess_linux._resolve_headless() is False
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)

    # Linux with DISPLAY -> False even without Xvfb
    monkeypatch.setenv("DISPLAY", ":0")
    assert sess_linux._resolve_headless() is False
    monkeypatch.delenv("DISPLAY", raising=False)

    # Explicit headed mode overrides Linux without Xvfb/DISPLAY
    sess_headed = EphemeralBrowserSession(platform="xhs", profile_dir=prof, browser_mode="headed")
    monkeypatch.setattr(sess_headed, "_find_xvfb_binary", lambda: None)
    assert sess_headed._resolve_headless() is False

    # Env var LET_DOT_WATCH_BROWSER_MODE honored when browser_mode is omitted
    monkeypatch.setenv("LET_DOT_WATCH_BROWSER_MODE", "headed")
    assert sess_linux._resolve_headless() is False

    # Invalid browser_mode raises ValueError
    with pytest.raises(ValueError, match="Unsupported browser_mode"):
        EphemeralBrowserSession(platform="xhs", profile_dir=prof, browser_mode="bogus")


@pytest.mark.asyncio
async def test_concurrent_profile_dir_exclusivity_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_playwright(monkeypatch)
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(os, "name", "posix")

    xhs_profile = tmp_path / "profiles" / "xhs"
    douyin_profile = tmp_path / "profiles" / "douyin"

    s1 = EphemeralBrowserSession(platform="xhs", profile_dir=xhs_profile)
    # Non-normalized path pointing to the exact same resolved profile directory.
    s2 = EphemeralBrowserSession(platform="xhs", profile_dir=xhs_profile / ".")
    s_other = EphemeralBrowserSession(platform="douyin", profile_dir=douyin_profile)

    await s1.start()
    try:
        assert xhs_profile.resolve() in browser_qr._ACTIVE_PROFILES

        # Second session on the same profile dir MUST fail cleanly without disturbing s1.
        with pytest.raises(
            BrowserLoginError,
            match="Another login browser session is already using this profile directory",
        ):
            await s2.start()
        assert xhs_profile.resolve() in browser_qr._ACTIVE_PROFILES
        assert s1.is_running is True

        # Different profile directory can run concurrently.
        await s_other.start()
        assert s_other.is_running is True
        await s_other.close()
    finally:
        await s1.close()

    assert xhs_profile.resolve() not in browser_qr._ACTIVE_PROFILES

    # After s1 closes, s2 can now acquire the same profile dir cleanly.
    await s2.start()
    assert s2.is_running is True
    await s2.close()
    assert xhs_profile.resolve() not in browser_qr._ACTIVE_PROFILES

    # Failed launch must also release the profile lock.
    _install_fake_playwright(monkeypatch, fail_launch=True)
    s_fail = EphemeralBrowserSession(platform="xhs", profile_dir=xhs_profile)
    with pytest.raises(BrowserLoginError, match="simulated launch error"):
        await s_fail.start()
    assert xhs_profile.resolve() not in browser_qr._ACTIVE_PROFILES


@pytest.mark.asyncio
async def test_auth_manager_passes_browser_mode_and_escapes_youtube_oauth_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_playwright(monkeypatch)
    data_dir = tmp_path / "hub & 'test'"
    cfg = Settings(
        data_dir=data_dir,
        youtube_oauth_client_id="client-123.apps.googleusercontent.com",
    )
    cfg.ensure_dirs()
    store = SecretStore(cfg.secrets_dir)
    store.ensure_keys()

    # Check YouTube OAuth success page escapes secrets_dir and does NOT hardcode /data/secrets/.
    async def _mock_token_exchange(req: httpx.Request) -> httpx.Response:
        assert req.url.host == "oauth2.googleapis.com"
        return httpx.Response(
            200,
            json={
                "access_token": "ya29.test",
                "refresh_token": "1//refresh-test",
                "expires_in": 3600,
                "token_type": "Bearer",
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(_mock_token_exchange)) as client:
        manager = AuthManager(settings=cfg, secret_store=store, http_client=client)
        app = FastAPI()
        app.include_router(create_auth_router(manager))
        link = manager.create_session("youtube")
        sess = await manager.get_verified_session(link.session_id, link.token)
        oauth = manager.ensure_youtube_oauth(
            sess,
            callback_url=f"http://testserver/login/{link.session_id}/oauth/callback",
        )
        assert oauth is not None

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 50000)),
            base_url="http://testserver",
        ) as api_client:
            resp = await api_client.get(
                f"/login/{link.session_id}/oauth/callback",
                params={"code": "auth-code-123", "state": oauth.state},
            )
            assert resp.status_code == 200
            assert "/data/secrets/" not in resp.text
            assert "hub &amp; &#x27;test&#x27;" in resp.text
            assert "hub & 'test'" not in resp.text
            assert "ya29.test" not in resp.text
            assert "1//refresh-test" not in resp.text

        # Check browser_mode passthrough when constructing EphemeralBrowserSession.
        monkeypatch.setattr(cfg, "browser_mode", "headless", raising=False)
        xhs_link = manager.create_session("xhs")
        xhs_sess = await manager.get_verified_session(xhs_link.session_id, xhs_link.token)
        browser = await manager.ensure_browser_session(xhs_sess)
        try:
            assert browser._resolve_headless() is True
        finally:
            await manager.close_all()


# ---------------------------------------------------------------------------
# 4. FastAPI /healthz service identity
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_healthz_returns_service_and_deterministic_instance_id(tmp_path: Path) -> None:
    data_a = tmp_path / "instance-a"
    data_b = tmp_path / "instance-b"

    cfg_a = Settings(
        data_dir=data_a,
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    app_a = create_app(cfg_a, start_pipeline=False)
    expected_id_a = hashlib.sha256(
        f"let-dot-watch:{data_a.resolve()}".encode()
    ).hexdigest()[:16]

    async with (
        app_a.router.lifespan_context(app_a),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://testserver",
        ) as client,
    ):
        resp = await client.get("/healthz")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["service"] == "let-dot-watch"
        assert body["instance_id"] == expected_id_a
        assert len(body["instance_id"]) == 16

    # Same data_dir yields identical instance_id; different data_dir yields distinct instance_id.
    app_a2 = create_app(cfg_a, start_pipeline=False)
    cfg_b = Settings(
        data_dir=data_b,
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    app_b = create_app(cfg_b, start_pipeline=False)

    async with (
        app_a2.router.lifespan_context(app_a2),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a2),
            base_url="http://testserver",
        ) as client,
    ):
        id_a2 = (await client.get("/healthz")).json()["instance_id"]
        assert id_a2 == expected_id_a

    async with (
        app_b.router.lifespan_context(app_b),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client,
    ):
        id_b = (await client.get("/healthz")).json()["instance_id"]
        assert id_b != expected_id_a
        assert (
            id_b
            == hashlib.sha256(f"let-dot-watch:{data_b.resolve()}".encode()).hexdigest()[:16]
        )
