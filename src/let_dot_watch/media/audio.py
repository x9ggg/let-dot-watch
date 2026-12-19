"""Anti-TOCTOU local media verification, FFmpeg 16kHz PCM decoding, and VAD segmentation."""

from __future__ import annotations

import array
import asyncio
import contextlib
import errno
import hashlib
import hmac
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from let_dot_watch.platforms.security import (
    open_nofollow_readonly as _platform_open_nofollow_readonly,
)

_REMOTE_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_IO_CHUNK_BYTES = 65536
PCM_SAMPLE_RATE = 16000
PCM_BYTES_PER_SAMPLE = 4  # float32 little-endian (f32le)


class MediaSecurityError(RuntimeError):
    """Base error for unsafe local/remote media handling."""


class RemoteURLForbiddenError(MediaSecurityError):
    """Raised when a remote URL is passed directly to FFmpeg instead of a verified local file."""


class TOCTOUError(MediaSecurityError):
    """Raised when a local media file fails anti-TOCTOU symlink/stat/hash verification."""


class FFmpegError(RuntimeError):
    """Raised when FFmpeg invocation fails."""


class FFmpegUnavailableError(FFmpegError):
    """Raised when no FFmpeg binary can be located."""


class FileMetaLike(Protocol):
    """Structural protocol satisfied by both ``media.audio.VerifiedFileMeta`` and ``net_guard.VerifiedFileMeta``."""

    @property
    def dev(self) -> int: ...

    @property
    def ino(self) -> int: ...

    @property
    def size(self) -> int: ...

    @property
    def sha256(self) -> str | None: ...


@dataclass(frozen=True, slots=True)
class VerifiedFileMeta:
    """Expected local file identity used for anti-TOCTOU verification."""

    dev: int
    ino: int
    size: int
    sha256: str | None = None


@dataclass(frozen=True, slots=True)
class SpeechChunk:
    """A single VAD-delimited speech chunk aligned to global milliseconds."""

    index: int
    start_ms: int
    end_ms: int
    samples: bytes | Sequence[float]
    sample_rate: int = PCM_SAMPLE_RATE

    @property
    def duration_ms(self) -> int:
        return max(0, self.end_ms - self.start_ms)

    def as_pcm_bytes(self) -> bytes:
        """Return chunk waveform as little-endian float32 PCM bytes."""
        if isinstance(self.samples, (bytes, bytearray, memoryview)):
            return bytes(self.samples)
        return floats_to_pcm_f32le(self.samples)

    def as_float_list(self) -> list[float]:
        """Return chunk waveform as a list of float32 samples."""
        if isinstance(self.samples, (bytes, bytearray, memoryview)):
            return pcm_f32le_to_floats(bytes(self.samples))
        return [float(x) for x in self.samples]


def reject_remote_url(path: str | Path) -> None:
    """Reject remote URLs so FFmpeg never streams progressive MP4s directly (SPEC §4.2 / I10)."""
    raw = os.fspath(path)
    if _REMOTE_SCHEME_RE.match(raw):
        raise RemoteURLForbiddenError(
            f"Refusing to pass remote URL directly to FFmpeg: {raw!r}. "
            "Download via net_guard first."
        )


def _open_nofollow_readonly(path: str | Path) -> int:
    reject_remote_url(path)
    raw_path = os.fspath(path)
    if sys.platform == "win32" or os.name != "nt":
        # Native platforms: delegate to the shared primitive which uses atomic
        # ``O_NOFOLLOW`` on POSIX and ``CreateFileW`` + ``FILE_FLAG_OPEN_REPARSE_POINT``
        # handle validation on Windows (no lstat/open race window).
        try:
            return _platform_open_nofollow_readonly(Path(raw_path))
        except OSError as exc:
            toctou_errnos = {errno.ELOOP, errno.EMLINK}
            if sys.platform == "win32":
                toctou_errnos.add(errno.EINVAL)
            if exc.errno in toctou_errnos:
                raise TOCTOUError(
                    f"Symlink, reparse point, or non-regular file refused during "
                    f"anti-TOCTOU open: {path!r}"
                ) from exc
            raise
    # Defensive fallback for emulated ``os.name == "nt"`` environments without Win32 APIs.
    if os.name == "nt":
        lst = os.lstat(raw_path)
        if stat.S_ISLNK(lst.st_mode) or getattr(lst, "st_reparse_tag", 0) != 0:
            raise TOCTOUError(f"Symlink or reparse point refused during anti-TOCTOU open: {path!r}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(raw_path, flags)
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.EMLINK}:
            raise TOCTOUError(f"Symlink refused during anti-TOCTOU open: {path!r}") from exc
        raise
    if os.name == "nt":
        try:
            lst_after = os.lstat(raw_path)
            if stat.S_ISLNK(lst_after.st_mode) or getattr(lst_after, "st_reparse_tag", 0) != 0:
                raise TOCTOUError(
                    f"Symlink or reparse point detected during anti-TOCTOU open: {path!r}"
                )
            st_fd = os.fstat(fd)
            after_dev = getattr(lst_after, "st_dev", None)
            after_ino = getattr(lst_after, "st_ino", None)
            if (
                after_dev is not None
                and after_ino is not None
                and (st_fd.st_dev != after_dev or st_fd.st_ino != after_ino)
            ):
                raise TOCTOUError(f"Path swap detected during anti-TOCTOU open: {path!r}")
        except BaseException:
            os.close(fd)
            raise
    return fd


def _hash_fd_from_start(fd: int) -> tuple[str, int]:
    os.lseek(fd, 0, os.SEEK_SET)
    hasher = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, _IO_CHUNK_BYTES)
        if not chunk:
            break
        hasher.update(chunk)
        total += len(chunk)
    os.lseek(fd, 0, os.SEEK_SET)
    return hasher.hexdigest(), total


def stat_local_file(path: str | Path, *, compute_sha256: bool = True) -> VerifiedFileMeta:
    """Inspect a local regular file via ``O_NOFOLLOW`` + ``fstat`` and optional SHA-256."""
    fd = _open_nofollow_readonly(path)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TOCTOUError(f"Path is not a regular file: {path!r}")
        digest: str | None = None
        if compute_sha256:
            digest, hashed_size = _hash_fd_from_start(fd)
            st_after = os.fstat(fd)
            if (
                st_after.st_dev != st.st_dev
                or st_after.st_ino != st.st_ino
                or st_after.st_size != st.st_size
                or hashed_size != st.st_size
            ):
                raise TOCTOUError(f"File mutated while hashing: {path!r}")
        return VerifiedFileMeta(
            dev=st.st_dev,
            ino=st.st_ino,
            size=st.st_size,
            sha256=digest,
        )
    finally:
        os.close(fd)


def open_verified_local_file(
    path: str | Path,
    *,
    expected_dev: int | None = None,
    expected_ino: int | None = None,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    expected_meta: FileMetaLike | None = None,
) -> tuple[int, os.stat_result]:
    """Open a local media file with ``O_NOFOLLOW`` and verify ``fstat`` identity + SHA-256.

    Caller owns the returned file descriptor and must close it.
    """
    if expected_meta is not None:
        if expected_dev is None:
            expected_dev = expected_meta.dev
        if expected_ino is None:
            expected_ino = expected_meta.ino
        if expected_size is None:
            expected_size = expected_meta.size
        if expected_sha256 is None:
            expected_sha256 = expected_meta.sha256

    fd = _open_nofollow_readonly(path)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TOCTOUError(f"Not a regular file: {path!r}")
        if expected_dev is not None and st.st_dev != expected_dev:
            raise TOCTOUError(
                f"Device mismatch for {path!r}: expected {expected_dev}, got {st.st_dev}"
            )
        if expected_ino is not None and st.st_ino != expected_ino:
            raise TOCTOUError(
                f"Inode swap detected for {path!r}: expected {expected_ino}, got {st.st_ino}"
            )
        if expected_size is not None and st.st_size != expected_size:
            raise TOCTOUError(
                f"Size mismatch for {path!r}: expected {expected_size}, got {st.st_size}"
            )
        if expected_sha256 is not None:
            actual_sha256, hashed_bytes = _hash_fd_from_start(fd)
            st_after = os.fstat(fd)
            if (
                st_after.st_dev != st.st_dev
                or st_after.st_ino != st.st_ino
                or st_after.st_size != st.st_size
                or hashed_bytes != st.st_size
            ):
                raise TOCTOUError(f"File mutated during SHA-256 check: {path!r}")
            if not hmac.compare_digest(actual_sha256.lower(), expected_sha256.strip().lower()):
                raise TOCTOUError(
                    f"SHA-256 mismatch for {path!r}: expected {expected_sha256}, "
                    f"got {actual_sha256}"
                )
        return fd, st
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def verified_media_fd(
    path: str | Path,
    *,
    expected_dev: int | None = None,
    expected_ino: int | None = None,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    expected_meta: FileMetaLike | None = None,
) -> Iterator[tuple[int, os.stat_result]]:
    """Context manager yielding an anti-TOCTOU verified open file descriptor and ``fstat``."""
    fd, st = open_verified_local_file(
        path,
        expected_dev=expected_dev,
        expected_ino=expected_ino,
        expected_size=expected_size,
        expected_sha256=expected_sha256,
        expected_meta=expected_meta,
    )
    try:
        yield fd, st
    finally:
        os.close(fd)


def find_ffmpeg(explicit: str | Path | None = None) -> str:
    """Locate an executable ``ffmpeg`` binary across macOS, Windows, and Linux."""
    candidates: list[str] = []
    if explicit is not None:
        candidates.append(os.fspath(explicit))
    env_bin = os.environ.get("LET_DOT_WATCH_FFMPEG_BIN", "").strip()
    if env_bin:
        candidates.append(env_bin)
    which_bin = shutil.which("ffmpeg")
    if which_bin:
        candidates.append(which_bin)

    is_windows = os.name == "nt" or sys.platform == "win32"
    if is_windows:
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        winget_base = Path(local_app_data) if local_app_data else (Path.home() / "AppData" / "Local")
        candidates.extend(
            [
                os.fspath(winget_base / "Microsoft" / "WinGet" / "Links" / "ffmpeg.exe"),
                os.fspath(Path.home() / "scoop" / "shims" / "ffmpeg.exe"),
                os.fspath(Path("C:/ProgramData/chocolatey/bin/ffmpeg.exe")),
                os.fspath(Path("C:/ffmpeg/bin/ffmpeg.exe")),
            ]
        )
    else:
        candidates.extend(
            [
                "/opt/homebrew/bin/ffmpeg",
                "/usr/bin/ffmpeg",
                "/usr/local/bin/ffmpeg",
            ]
        )

    for candidate in candidates:
        if os.path.isfile(candidate) and (is_windows or os.access(candidate, os.X_OK)):
            return candidate
    raise FFmpegUnavailableError(
        "FFmpeg binary not found on PATH or standard locations. "
        "Install FFmpeg: macOS `brew install ffmpeg`, "
        "Windows `winget install -e --id Gyan.FFmpeg`, "
        "Linux `sudo apt-get install -y ffmpeg`."
    )


def _parse_fd_protocol_support(protocols_output: str) -> bool:
    section: str | None = None
    for raw_line in protocols_output.splitlines():
        stripped = raw_line.strip().lower()
        if not stripped:
            continue
        if stripped.endswith(":"):
            if stripped.startswith("input"):
                section = "input"
            elif stripped.startswith("output"):
                section = "output"
            continue
        if section == "input" and stripped == "fd":
            return True
    return False


def probe_ffmpeg_capabilities(ffmpeg_path: str | Path | None = None) -> dict[str, Any]:
    """Probe local FFmpeg availability, version string, and input ``fd:`` protocol support."""
    try:
        ffmpeg_bin = find_ffmpeg(ffmpeg_path)
    except FFmpegUnavailableError as exc:
        return {
            "available": False,
            "path": None,
            "version": None,
            "supports_fd_protocol": False,
            "error": str(exc),
        }

    try:
        ver_proc = subprocess.run(
            [ffmpeg_bin, "-hide_banner", "-version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "available": False,
            "path": ffmpeg_bin,
            "version": None,
            "supports_fd_protocol": False,
            "error": str(exc),
        }

    if ver_proc.returncode != 0:
        err = (
            ver_proc.stderr or ver_proc.stdout or f"ffmpeg -version exited with {ver_proc.returncode}"
        ).strip()
        return {
            "available": False,
            "path": ffmpeg_bin,
            "version": None,
            "supports_fd_protocol": False,
            "error": err,
        }

    first_line = next((ln.strip() for ln in ver_proc.stdout.splitlines() if ln.strip()), "")
    version: str | None = None
    if first_line:
        ver_match = re.match(r"^ffmpeg\s+version\s+(\S+)", first_line, re.IGNORECASE)
        version = ver_match.group(1) if ver_match else first_line

    supports_fd = False
    proto_error: str | None = None
    try:
        proto_proc = subprocess.run(
            [ffmpeg_bin, "-hide_banner", "-protocols"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
            check=False,
        )
        if proto_proc.returncode == 0:
            supports_fd = _parse_fd_protocol_support(proto_proc.stdout)
        else:
            proto_error = (
                proto_proc.stderr
                or proto_proc.stdout
                or f"ffmpeg -protocols exited with {proto_proc.returncode}"
            ).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        proto_error = str(exc)

    return {
        "available": True,
        "path": ffmpeg_bin,
        "version": version,
        "supports_fd_protocol": supports_fd,
        "error": proto_error,
    }


def _stream_fd_to_ffmpeg(
    fd: int,
    expected_size: int,
    expected_sha256: str | None,
    cmd: list[str],
    timeout_sec: float,
) -> tuple[bytes, bytes, int]:
    """Feed verified ``fd`` bytes into an FFmpeg stdin pipe while re-checking size/SHA-256."""
    os.lseek(fd, 0, os.SEEK_SET)
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    proc_stdin = proc.stdin
    proc_stdout = proc.stdout
    proc_stderr = proc.stderr
    assert proc_stdin is not None
    assert proc_stdout is not None
    assert proc_stderr is not None

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    feed_error: list[BaseException] = []
    stop_feed = threading.Event()
    hasher = hashlib.sha256()
    bytes_sent = 0

    def _read_pipe(stream: Any, bucket: list[bytes]) -> None:
        try:
            while True:
                data = stream.read(_IO_CHUNK_BYTES)
                if not data:
                    break
                bucket.append(data)
        except (OSError, ValueError):
            pass
        finally:
            with contextlib.suppress(OSError, ValueError):
                stream.close()

    def _feed_stdin() -> None:
        nonlocal bytes_sent
        pipe_open = True
        try:
            while not stop_feed.is_set():
                data = os.read(fd, _IO_CHUNK_BYTES)
                if not data:
                    break
                hasher.update(data)
                bytes_sent += len(data)
                if pipe_open:
                    try:
                        proc_stdin.write(data)
                    except (BrokenPipeError, OSError, ValueError):
                        # FFmpeg exited early (e.g. -frames:v 1 finished decoding); keep draining
                        # fd into hasher/bytes_sent unless aborted so integrity verification completes.
                        pipe_open = False
        except BaseException as exc:  # pragma: no cover - defensive pipe cleanup
            if not stop_feed.is_set():
                feed_error.append(exc)
        finally:
            with contextlib.suppress(BrokenPipeError, OSError, ValueError):
                proc_stdin.close()

    def _cleanup_pipes_and_join(*, abort_feed: bool) -> None:
        if abort_feed:
            stop_feed.set()
            t_in.join(timeout=1.0)
            if t_in.is_alive():
                with contextlib.suppress(OSError, ValueError):
                    proc_stdin.close()
                t_in.join()
            with contextlib.suppress(OSError, ValueError):
                proc_stdin.close()
            t_out.join(timeout=1.0)
            if t_out.is_alive():
                with contextlib.suppress(OSError, ValueError):
                    proc_stdout.close()
                t_out.join(timeout=2.0)
            t_err.join(timeout=1.0)
            if t_err.is_alive():
                with contextlib.suppress(OSError, ValueError):
                    proc_stderr.close()
                t_err.join(timeout=2.0)
        else:
            # Always wait for _feed_stdin to finish reading fd before returning so
            # the caller never closes/reuses fd while the worker thread still touches it.
            t_in.join()
            t_out.join(timeout=5.0)
            if t_out.is_alive():
                with contextlib.suppress(OSError, ValueError):
                    proc_stdout.close()
                t_out.join(timeout=2.0)
            t_err.join(timeout=5.0)
            if t_err.is_alive():
                with contextlib.suppress(OSError, ValueError):
                    proc_stderr.close()
                t_err.join(timeout=2.0)

        with contextlib.suppress(OSError, ValueError):
            proc_stdin.close()
        with contextlib.suppress(OSError, ValueError):
            proc_stdout.close()
        with contextlib.suppress(OSError, ValueError):
            proc_stderr.close()

    t_out = threading.Thread(target=_read_pipe, args=(proc_stdout, stdout_chunks), daemon=True)
    t_err = threading.Thread(target=_read_pipe, args=(proc_stderr, stderr_chunks), daemon=True)
    t_in = threading.Thread(target=_feed_stdin, daemon=True)
    t_out.start()
    t_err.start()
    t_in.start()

    try:
        returncode = proc.wait(timeout=timeout_sec)
    except subprocess.TimeoutExpired as exc:
        stop_feed.set()
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(OSError):
            proc.wait()
        _cleanup_pipes_and_join(abort_feed=True)
        raise FFmpegError(f"FFmpeg timed out after {timeout_sec}s") from exc
    except BaseException:
        stop_feed.set()
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(OSError):
            proc.wait()
        _cleanup_pipes_and_join(abort_feed=True)
        raise

    _cleanup_pipes_and_join(abort_feed=(returncode != 0))

    if feed_error:
        raise feed_error[0]

    # Guard against concurrent in-place file mutation while streaming into FFmpeg.
    if returncode == 0:
        if bytes_sent != expected_size:
            raise TOCTOUError(
                f"Streamed byte count diverged during FFmpeg decode: "
                f"expected {expected_size}, sent {bytes_sent}"
            )
        if expected_sha256 is not None and not hmac.compare_digest(
            hasher.hexdigest().lower(),
            expected_sha256.strip().lower(),
        ):
            raise TOCTOUError("File content changed while streaming to FFmpeg stdin pipe")

    return b"".join(stdout_chunks), b"".join(stderr_chunks), returncode


def _verify_fd_integrity_after_run(
    fd: int,
    initial_st: os.stat_result,
    expected_sha256: str,
) -> None:
    """Re-verify open fd stat and SHA-256 after seekable FFmpeg execution (anti-TOCTOU)."""
    st_after = os.fstat(fd)
    if (
        st_after.st_dev != initial_st.st_dev
        or st_after.st_ino != initial_st.st_ino
        or st_after.st_size != initial_st.st_size
    ):
        raise TOCTOUError("Local media file stat mutated during FFmpeg execution")
    actual_sha256, hashed_bytes = _hash_fd_from_start(fd)
    if hashed_bytes != initial_st.st_size:
        raise TOCTOUError(
            f"Local media byte length mutated during FFmpeg execution: "
            f"expected {initial_st.st_size}, got {hashed_bytes}"
        )
    if not hmac.compare_digest(actual_sha256.lower(), expected_sha256.strip().lower()):
        raise TOCTOUError("Local media content mutated in-place during FFmpeg execution")


def _run_ffmpeg_on_verified_fd(
    fd: int,
    initial_st: os.stat_result,
    expected_sha256: str,
    *,
    ffmpeg_bin: str,
    pre_input_args: Sequence[str],
    post_input_args: Sequence[str],
    timeout_sec: float,
    verify_after: bool = True,
) -> tuple[bytes, bytes, int]:
    """Run FFmpeg directly against an already-verified seekable ``fd`` without touching paths.

    Uses FFmpeg's ``-fd 0 -i fd:`` protocol (with ``/dev/fd/<fd>`` fallback on FFmpeg <6)
    and re-hashes the open ``fd`` after exit (unless ``verify_after=False`` for a batched
    caller that performs a single post-batch ``_verify_fd_integrity_after_run``) to catch
    concurrent in-place mutations.
    """
    os.lseek(fd, 0, os.SEEK_SET)
    cmd = [
        ffmpeg_bin,
        "-hide_banner",
        "-loglevel",
        "error",
        *pre_input_args,
        "-fd",
        "0",
        "-i",
        "fd:",
        *post_input_args,
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdin=fd,
            capture_output=True,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise FFmpegError(f"FFmpeg timed out after {timeout_sec}s") from exc

    stderr_lower = proc.stderr.decode("utf-8", errors="replace").lower()
    if (
        os.name == "posix"
        and proc.returncode != 0
        and ("unrecognized option 'fd'" in stderr_lower or "protocol not found" in stderr_lower)
        and os.path.exists(f"/dev/fd/{fd}")
    ):
        os.lseek(fd, 0, os.SEEK_SET)
        devfd_cmd = [
            ffmpeg_bin,
            "-hide_banner",
            "-loglevel",
            "error",
            *pre_input_args,
            "-i",
            f"/dev/fd/{fd}",
            *post_input_args,
        ]
        try:
            proc = subprocess.run(
                devfd_cmd,
                stdin=subprocess.DEVNULL,
                pass_fds=(fd,),
                capture_output=True,
                timeout=timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise FFmpegError(f"FFmpeg timed out after {timeout_sec}s") from exc

    if proc.returncode == 0 and verify_after:
        _verify_fd_integrity_after_run(fd, initial_st, expected_sha256)
    return proc.stdout, proc.stderr, proc.returncode


def decode_verified_audio_to_pcm_f32le(
    path: str | Path,
    *,
    expected_dev: int | None = None,
    expected_ino: int | None = None,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    expected_meta: FileMetaLike | None = None,
    sample_rate: int = PCM_SAMPLE_RATE,
    ffmpeg_path: str | Path | None = None,
    timeout_sec: float = 300.0,
) -> bytes:
    """Decode a verified local audio/video file via FFmpeg pipe/fd to 16kHz mono float32 PCM."""
    if sample_rate <= 0:
        raise ValueError(f"sample_rate must be positive, got {sample_rate}")
    ffmpeg_bin = find_ffmpeg(ffmpeg_path)
    effective_sha256 = (
        expected_sha256
        if expected_sha256 is not None
        else (expected_meta.sha256 if expected_meta is not None else None)
    )

    with verified_media_fd(
        path,
        expected_dev=expected_dev,
        expected_ino=expected_ino,
        expected_size=expected_size,
        expected_sha256=expected_sha256,
        expected_meta=expected_meta,
    ) as (fd, st):
        if effective_sha256 is not None:
            baseline_sha256 = effective_sha256
        else:
            baseline_sha256, hashed_len = _hash_fd_from_start(fd)
            if hashed_len != st.st_size:
                raise TOCTOUError(f"File mutated while hashing before FFmpeg decode: {path!r}")

        post_args = [
            "-vn",
            "-sn",
            "-dn",
            "-ac",
            "1",
            "-ar",
            str(sample_rate),
            "-f",
            "f32le",
            "pipe:1",
        ]
        cmd = [
            ffmpeg_bin,
            "-hide_banner",
            "-loglevel",
            "error",
            "-i",
            "pipe:0",
            *post_args,
        ]
        stdout, stderr, rc = _stream_fd_to_ffmpeg(
            fd=fd,
            expected_size=st.st_size,
            expected_sha256=baseline_sha256,
            cmd=cmd,
            timeout_sec=timeout_sec,
        )
        # Non-faststart MP4s (moov atom at EOF) may fail or emit 0 bytes on non-seekable pipe:0;
        # fall back to seekable verified fd input while preserving full anti-TOCTOU guarantees.
        if rc != 0 or (len(stdout) == 0 and st.st_size > 0):
            fb_stdout, fb_stderr, fb_rc = _run_ffmpeg_on_verified_fd(
                fd,
                st,
                baseline_sha256,
                ffmpeg_bin=ffmpeg_bin,
                pre_input_args=(),
                post_input_args=post_args,
                timeout_sec=timeout_sec,
            )
            if fb_rc == 0 and (len(fb_stdout) > 0 or rc != 0):
                stdout, stderr, rc = fb_stdout, fb_stderr, fb_rc
            elif fb_rc != 0 or rc != 0:
                stderr = fb_stderr or stderr
                rc = fb_rc if fb_rc != 0 else 1

        if rc != 0:
            err_msg = stderr.decode("utf-8", errors="replace").strip()
            raise FFmpegError(f"FFmpeg audio decode failed (exit={rc}): {err_msg}")
        usable_len = len(stdout) - (len(stdout) % PCM_BYTES_PER_SAMPLE)
        return stdout[:usable_len]


async def async_decode_verified_audio_to_pcm_f32le(
    path: str | Path,
    *,
    expected_dev: int | None = None,
    expected_ino: int | None = None,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    expected_meta: FileMetaLike | None = None,
    sample_rate: int = PCM_SAMPLE_RATE,
    ffmpeg_path: str | Path | None = None,
    timeout_sec: float = 300.0,
) -> bytes:
    """Async wrapper around ``decode_verified_audio_to_pcm_f32le``."""
    return await asyncio.to_thread(
        decode_verified_audio_to_pcm_f32le,
        path,
        expected_dev=expected_dev,
        expected_ino=expected_ino,
        expected_size=expected_size,
        expected_sha256=expected_sha256,
        expected_meta=expected_meta,
        sample_rate=sample_rate,
        ffmpeg_path=ffmpeg_path,
        timeout_sec=timeout_sec,
    )


def floats_to_pcm_f32le(samples: Sequence[float]) -> bytes:
    """Encode a float sequence into little-endian float32 PCM bytes."""
    buf = array.array("f", (float(s) for s in samples))
    if sys.byteorder != "little":
        buf.byteswap()
    return buf.tobytes()


def pcm_f32le_to_floats(pcm_bytes: bytes) -> list[float]:
    """Decode little-endian float32 PCM bytes into a Python float list."""
    usable = len(pcm_bytes) - (len(pcm_bytes) % PCM_BYTES_PER_SAMPLE)
    buf = array.array("f")
    buf.frombytes(pcm_bytes[:usable])
    if sys.byteorder != "little":
        buf.byteswap()
    return list(buf)


def pcm_f32le_duration_ms(pcm_bytes: bytes, sample_rate: int = PCM_SAMPLE_RATE) -> int:
    """Compute exact integer duration in milliseconds for float32 mono PCM bytes."""
    if sample_rate <= 0:
        raise ValueError(f"sample_rate must be positive, got {sample_rate}")
    total_samples = len(pcm_bytes) // PCM_BYTES_PER_SAMPLE
    return (total_samples * 1000) // sample_rate


def _normalize_pcm_input(samples: bytes | Sequence[float]) -> tuple[array.array[float], bytes]:
    if isinstance(samples, (bytes, bytearray, memoryview)):
        raw = bytes(samples)
        usable = len(raw) - (len(raw) % PCM_BYTES_PER_SAMPLE)
        raw = raw[:usable]
        arr = array.array("f")
        arr.frombytes(raw)
        if sys.byteorder != "little":
            arr.byteswap()
        return arr, raw

    arr = array.array("f", (float(s) for s in samples))
    raw_arr = array.array("f", arr)
    if sys.byteorder != "little":
        raw_arr.byteswap()
    return arr, raw_arr.tobytes()


def _detect_speech_intervals_sherpa(
    arr: array.array[float],
    sample_rate: int,
    vad_model_path: Path,
    min_speech_sec: float,
    max_speech_sec: float,
) -> list[tuple[int, int]] | None:
    """Optional sherpa-onnx Silero/FSMN VAD speech interval detector."""
    if not vad_model_path.is_file():
        return None
    try:
        import sherpa_onnx
    except ImportError:
        return None

    try:
        cfg = sherpa_onnx.VadModelConfig()
        cfg.silero_vad.model = os.fspath(vad_model_path)
        cfg.silero_vad.min_speech_duration = min_speech_sec
        cfg.silero_vad.max_speech_duration = max_speech_sec
        cfg.silero_vad.min_silence_duration = 0.5
        cfg.sample_rate = sample_rate
        vad = sherpa_onnx.VoiceActivityDetector(cfg, buffer_size_in_seconds=120.0)
        window = int(getattr(cfg.silero_vad, "window_size", 512))
        total = len(arr)
        pos = 0
        intervals: list[tuple[int, int]] = []
        while pos < total:
            end = min(total, pos + window)
            frame = list(arr[pos:end])
            if len(frame) < window:
                frame.extend([0.0] * (window - len(frame)))
            vad.accept_waveform(frame)
            while not vad.empty():
                seg = vad.front
                start_idx = max(0, min(total, int(seg.start)))
                end_idx = max(start_idx, min(total, start_idx + len(seg.samples)))
                if end_idx > start_idx:
                    intervals.append((start_idx, end_idx))
                vad.pop()
            pos = end
        vad.flush()
        while not vad.empty():
            seg = vad.front
            start_idx = max(0, min(total, int(seg.start)))
            end_idx = max(start_idx, min(total, start_idx + len(seg.samples)))
            if end_idx > start_idx:
                intervals.append((start_idx, end_idx))
            vad.pop()
        return intervals
    except Exception:
        return None


def _frame_rms(arr: array.array[float], start: int, end: int) -> float:
    count = end - start
    if count <= 0:
        return 0.0
    sq_sum = 0.0
    for i in range(start, end):
        val = arr[i]
        sq_sum += val * val
    return math.sqrt(sq_sum / count)


def _detect_speech_intervals_rms(
    arr: array.array[float],
    *,
    sample_rate: int,
    energy_threshold: float,
    frame_ms: int,
    min_speech_ms: int,
    pad_ms: int,
) -> list[tuple[int, int]]:
    """Deterministic pure-Python RMS energy VAD fallback."""
    total_samples = len(arr)
    if total_samples == 0:
        return []

    frame_samples = max(1, (sample_rate * frame_ms) // 1000)
    min_speech_samples = max(1, (sample_rate * min_speech_ms) // 1000)
    pad_samples = max(0, (sample_rate * pad_ms) // 1000)

    active_flags: list[bool] = []
    for start in range(0, total_samples, frame_samples):
        end = min(total_samples, start + frame_samples)
        active_flags.append(_frame_rms(arr, start, end) >= energy_threshold)

    raw_intervals: list[tuple[int, int]] = []
    in_speech = False
    seg_start = 0
    for idx, is_active in enumerate(active_flags):
        if is_active and not in_speech:
            seg_start = idx * frame_samples
            in_speech = True
        elif not is_active and in_speech:
            seg_end = min(total_samples, idx * frame_samples)
            if (seg_end - seg_start) >= min_speech_samples:
                raw_intervals.append((seg_start, seg_end))
            in_speech = False

    if in_speech:
        seg_end = total_samples
        if (seg_end - seg_start) >= min_speech_samples:
            raw_intervals.append((seg_start, seg_end))

    if not raw_intervals:
        return []

    # Expand with small safety padding and merge overlapping padded spans.
    padded: list[tuple[int, int]] = []
    for s, e in raw_intervals:
        ps = max(0, s - pad_samples)
        pe = min(total_samples, e + pad_samples)
        if padded and ps <= padded[-1][1]:
            padded[-1] = (padded[-1][0], max(padded[-1][1], pe))
        else:
            padded.append((ps, pe))
    return padded


def _choose_split_point(
    arr: array.array[float],
    start: int,
    end: int,
    min_samples: int,
    target_samples: int,
    max_samples: int,
    frame_samples: int,
) -> int:
    """Choose a low-energy boundary within ``[start + min_samples, start + max_samples]``."""
    hard_limit = min(end, start + max_samples)
    if end - start <= max_samples:
        return end

    search_lo = min(hard_limit, start + min_samples)
    search_hi = hard_limit
    if search_lo >= search_hi:
        return hard_limit

    preferred = min(search_hi, start + target_samples)
    best_pos = preferred
    best_score = float("inf")
    step = max(1, frame_samples)
    for pos in range(search_lo, search_hi + 1, step):
        win_start = max(start, pos - step // 2)
        win_end = min(end, pos + step // 2)
        rms = _frame_rms(arr, win_start, win_end)
        # Prefer quietest frame, lightly breaking ties toward target_samples.
        dist_penalty = abs(pos - preferred) / max(1, max_samples) * 0.002
        score = rms + dist_penalty
        if score < best_score:
            best_score = score
            best_pos = pos
    return max(start + 1, min(hard_limit, best_pos))


def _pack_intervals_into_chunks(
    arr: array.array[float],
    intervals: Sequence[tuple[int, int]],
    *,
    sample_rate: int,
    min_chunk_sec: float,
    target_chunk_sec: float,
    max_chunk_sec: float,
    max_merge_gap_ms: int,
    frame_ms: int,
) -> list[tuple[int, int]]:
    """Split oversized speech spans and coalesce nearby spans into 20-30s chunks."""
    if not intervals:
        return []

    total_samples = len(arr)
    min_samples = max(1, round(min_chunk_sec * sample_rate))
    target_samples = max(min_samples, round(target_chunk_sec * sample_rate))
    max_samples = max(target_samples, round(max_chunk_sec * sample_rate))
    max_gap_samples = max(0, (sample_rate * max_merge_gap_ms) // 1000)
    frame_samples = max(1, (sample_rate * frame_ms) // 1000)

    # First ensure intervals are sorted, clamped, and non-overlapping.
    ordered: list[tuple[int, int]] = []
    for raw_s, raw_e in sorted(intervals):
        s = max(0, min(total_samples, raw_s))
        e = max(s, min(total_samples, raw_e))
        if e <= s:
            continue
        if ordered and s < ordered[-1][1]:
            ordered[-1] = (ordered[-1][0], max(ordered[-1][1], e))
        else:
            ordered.append((s, e))

    # Split any continuous span longer than max_samples.
    bounded: list[tuple[int, int]] = []
    for s, e in ordered:
        cur = s
        while (e - cur) > max_samples:
            split = _choose_split_point(
                arr,
                cur,
                e,
                min_samples=min_samples,
                target_samples=target_samples,
                max_samples=max_samples,
                frame_samples=frame_samples,
            )
            bounded.append((cur, split))
            cur = split
        if cur < e:
            bounded.append((cur, e))

    # Coalesce adjacent spans separated by short pauses without exceeding max_samples.
    packed: list[tuple[int, int]] = []
    for s, e in bounded:
        if not packed:
            packed.append((s, e))
            continue
        prev_s, prev_e = packed[-1]
        gap = s - prev_e
        if gap <= max_gap_samples and (e - prev_s) <= max_samples:
            packed[-1] = (prev_s, e)
        else:
            packed.append((s, e))

    return packed


def segment_audio_vad(
    samples: bytes | Sequence[float],
    *,
    sample_rate: int = PCM_SAMPLE_RATE,
    min_chunk_sec: float = 20.0,
    target_chunk_sec: float = 25.0,
    max_chunk_sec: float = 30.0,
    energy_threshold: float = 0.015,
    frame_ms: int = 30,
    min_speech_ms: int = 250,
    pad_ms: int = 200,
    max_merge_gap_ms: int = 1500,
    vad_model_path: str | Path | None = None,
    prefer_sherpa: bool = True,
) -> list[SpeechChunk]:
    """Segment 16kHz mono float32 audio into 20-30s non-overlapping ``SpeechChunk``s.

    Uses ``sherpa_onnx`` Silero/FSMN VAD when installed and ``vad_model_path`` exists,
    otherwise falls back to a deterministic pure-Python RMS energy VAD.
    Skips long pure-silence/low-energy intervals while guaranteeing monotonic bounds:
    ``0 <= chunk.start_ms <= chunk.end_ms <= duration_ms`` and
    ``chunks[i].end_ms <= chunks[i + 1].start_ms``.
    """
    if sample_rate <= 0:
        raise ValueError(f"sample_rate must be positive, got {sample_rate}")
    if min_chunk_sec <= 0 or target_chunk_sec <= 0 or max_chunk_sec <= 0:
        raise ValueError("Chunk duration limits must be positive")
    if not (min_chunk_sec <= target_chunk_sec <= max_chunk_sec):
        raise ValueError("Expected min_chunk_sec <= target_chunk_sec <= max_chunk_sec")

    arr, raw_pcm = _normalize_pcm_input(samples)
    total_samples = len(arr)
    if total_samples == 0:
        return []

    duration_ms = (total_samples * 1000) // sample_rate
    intervals: list[tuple[int, int]] | None = None

    if prefer_sherpa and vad_model_path is not None:
        intervals = _detect_speech_intervals_sherpa(
            arr,
            sample_rate=sample_rate,
            vad_model_path=Path(vad_model_path),
            min_speech_sec=min_speech_ms / 1000.0,
            max_speech_sec=max_chunk_sec,
        )

    if intervals is None:
        intervals = _detect_speech_intervals_rms(
            arr,
            sample_rate=sample_rate,
            energy_threshold=energy_threshold,
            frame_ms=frame_ms,
            min_speech_ms=min_speech_ms,
            pad_ms=pad_ms,
        )

    packed = _pack_intervals_into_chunks(
        arr,
        intervals,
        sample_rate=sample_rate,
        min_chunk_sec=min_chunk_sec,
        target_chunk_sec=target_chunk_sec,
        max_chunk_sec=max_chunk_sec,
        max_merge_gap_ms=max_merge_gap_ms,
        frame_ms=frame_ms,
    )

    chunks: list[SpeechChunk] = []
    prev_end_ms = 0
    for idx, (s_idx, e_idx) in enumerate(packed):
        start_ms = max(prev_end_ms, min(duration_ms, (s_idx * 1000) // sample_rate))
        end_ms = max(start_ms, min(duration_ms, (e_idx * 1000) // sample_rate))
        byte_start = s_idx * PCM_BYTES_PER_SAMPLE
        byte_end = e_idx * PCM_BYTES_PER_SAMPLE
        chunks.append(
            SpeechChunk(
                index=idx,
                start_ms=start_ms,
                end_ms=end_ms,
                samples=raw_pcm[byte_start:byte_end],
                sample_rate=sample_rate,
            )
        )
        prev_end_ms = end_ms
    return chunks
