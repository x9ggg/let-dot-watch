"""Official SenseVoiceSmall INT8 offline ASR model downloader with strict tar-slip defense.

Downloads the free open-source sherpa-onnx SenseVoiceSmall INT8 archive and extracts ONLY
``model.int8.onnx`` and ``tokens.txt`` into ``settings.effective_asr_model_dir``
(``<data_dir>/models/sensevoice/``) using atomic temp-file writes and zero ``tar.extractall``.
"""

from __future__ import annotations

import hashlib
import os
import re
import tarfile
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

import httpx

from let_dot_watch.media.asr import SenseVoiceASRBackend

DEFAULT_SENSEVOICE_MODEL_URL: Final[str] = (
    "https://github.com/k2-fsa/sherpa-onnx/releases/download/asr-models/"
    "sherpa-onnx-sense-voice-zh-en-ja-ko-yue-int8-2024-07-17.tar.bz2"
)
MODEL_URL_ENV_VAR: Final[str] = "LET_DOT_WATCH_ASR_MODEL_URL"

REQUIRED_MODEL_FILES: Final[tuple[str, ...]] = ("model.int8.onnx", "tokens.txt")

MAX_ARCHIVE_BYTES: Final[int] = 1536 * 1024 * 1024
MAX_EXTRACTED_FILE_BYTES: Final[dict[str, int]] = {
    "model.int8.onnx": 512 * 1024 * 1024,
    "tokens.txt": 16 * 1024 * 1024,
}
_IO_CHUNK_BYTES: Final[int] = 256 * 1024
_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")

ProgressCallback = Callable[[int, int | None], None]


class ModelDownloadError(RuntimeError):
    """Raised when downloading, validating, or safely extracting ASR model weights fails."""


@dataclass(frozen=True, slots=True)
class ModelInstallResult:
    """Outcome returned by :func:`download_sensevoice_model`."""

    model_dir: Path
    files: dict[str, Path]
    archive_sha256: str | None
    archive_bytes: int
    already_present: bool
    asr_ready: bool
    asr_detail: str


def resolve_model_url(explicit_url: str | None = None) -> str:
    """Resolve model download URL from explicit CLI option, env var, or official default."""
    candidate = (
        explicit_url
        if explicit_url is not None and explicit_url.strip()
        else os.environ.get(MODEL_URL_ENV_VAR, "").strip()
    )
    return candidate or DEFAULT_SENSEVOICE_MODEL_URL


def _validate_archive_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned.startswith("https://"):
        raise ModelDownloadError(
            f"拒绝非 HTTPS 模型下载地址：{url!r}（请使用 https:// 官方或镜像链接）"
        )
    return cleaned


def _validate_tar_member(member: tarfile.TarInfo) -> tuple[str, ...]:
    """Validate a tar member path against path traversal, absolute paths, and unsafe links."""
    raw_name = member.name
    if not raw_name or "\x00" in raw_name:
        raise ModelDownloadError(f"压缩包包含非法空路径或 NUL 字节：{raw_name!r}")
    if raw_name.startswith(("/", "\\")) or "\\" in raw_name:
        raise ModelDownloadError(f"检测到非法绝对路径或反斜杠路径（已拦截）：{raw_name!r}")

    posix_path = PurePosixPath(raw_name)
    if posix_path.is_absolute():
        raise ModelDownloadError(f"检测到绝对路径 tar 条目（已拦截）：{raw_name!r}")

    parts = tuple(p for p in posix_path.parts if p != ".")
    if any(part == ".." for part in parts):
        raise ModelDownloadError(f"检测到路径穿越（tar-slip，已拦截）：{raw_name!r}")

    if member.issym() or member.islnk():
        linkname = member.linkname or ""
        if (
            linkname.startswith(("/", "\\"))
            or ".." in PurePosixPath(linkname).parts
            or "\\" in linkname
        ):
            raise ModelDownloadError(
                f"检测到危险符号链接/硬链接条目（已拦截）：{raw_name!r} -> {linkname!r}"
            )
        if parts and parts[-1] in REQUIRED_MODEL_FILES:
            raise ModelDownloadError(
                f"目标模型文件 {parts[-1]!r} 不允许是符号链接或硬链接（已拦截）"
            )

    return parts


def _stream_download_archive(
    url: str,
    dest_file: Path,
    *,
    max_bytes: int,
    client: httpx.Client | None,
    progress_cb: ProgressCallback | None,
) -> tuple[int, str]:
    own_client = client is None
    http = client or httpx.Client(timeout=httpx.Timeout(30.0, read=120.0), follow_redirects=True)
    hasher = hashlib.sha256()
    downloaded = 0
    try:
        with http.stream("GET", url) as resp:
            if resp.status_code != 200:
                raise ModelDownloadError(f"模型压缩包下载失败（HTTP {resp.status_code}）：{url}")
            final_url = str(resp.url)
            if not final_url.startswith("https://"):
                raise ModelDownloadError(f"重定向至非 HTTPS 地址（已拒绝）：{final_url}")

            raw_len = resp.headers.get("content-length", "").strip()
            total_bytes = int(raw_len) if raw_len.isascii() and raw_len.isdigit() else None
            if total_bytes is not None and total_bytes > max_bytes:
                raise ModelDownloadError(
                    f"模型压缩包大小 ({total_bytes} 字节) 超过上限 ({max_bytes} 字节)"
                )

            with dest_file.open("wb") as fh:
                for chunk in resp.iter_bytes(chunk_size=_IO_CHUNK_BYTES):
                    if not chunk:
                        continue
                    downloaded += len(chunk)
                    if downloaded > max_bytes:
                        raise ModelDownloadError(
                            f"模型压缩包下载超过安全上限 ({max_bytes} 字节)，已中止"
                        )
                    fh.write(chunk)
                    hasher.update(chunk)
                    if progress_cb is not None:
                        progress_cb(downloaded, total_bytes)
                fh.flush()
                os.fsync(fh.fileno())
    except httpx.HTTPError as exc:
        raise ModelDownloadError(f"下载模型失败（{type(exc).__name__}）：{exc}") from exc
    finally:
        if own_client:
            http.close()

    if downloaded == 0:
        raise ModelDownloadError("下载的模型压缩包为空（0 字节）")
    return downloaded, hasher.hexdigest()


def extract_sensevoice_archive(archive_path: Path, dest_dir: Path) -> dict[str, Path]:
    """Safely extract ONLY ``model.int8.onnx`` and ``tokens.txt`` from a tar archive.

    Strictly refuses tar-slip (``..`` / absolute paths), symlinks/hardlinks for target
    files, duplicate targets, and oversized decompressed payloads. Installs atomically.
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    staged: dict[str, Path] = {}
    try:
        try:
            with tarfile.open(archive_path, mode="r:*") as tar:
                selected: dict[str, tarfile.TarInfo] = {}
                for member in tar.getmembers():
                    parts = _validate_tar_member(member)
                    if not parts:
                        continue
                    basename = parts[-1]
                    if basename not in REQUIRED_MODEL_FILES:
                        continue
                    if len(parts) > 2:
                        raise ModelDownloadError(
                            f"模型文件嵌套层级异常（最多允许 1 层目录）：{member.name!r}"
                        )
                    if not member.isfile():
                        raise ModelDownloadError(
                            f"目标模型条目不是普通文件（已拒绝）：{member.name!r}"
                        )
                    if basename in selected:
                        raise ModelDownloadError(f"压缩包内存在重复的目标文件：{basename!r}")
                    max_file_bytes = MAX_EXTRACTED_FILE_BYTES[basename]
                    if member.size <= 0 or member.size > max_file_bytes:
                        raise ModelDownloadError(
                            f"目标文件 {basename!r} 大小异常（{member.size} 字节，上限 {max_file_bytes}）"
                        )
                    selected[basename] = member

                missing = [name for name in REQUIRED_MODEL_FILES if name not in selected]
                if missing:
                    raise ModelDownloadError(
                        f"压缩包缺少必要模型文件：{', '.join(missing)}"
                    )

                for name in REQUIRED_MODEL_FILES:
                    member = selected[name]
                    max_file_bytes = MAX_EXTRACTED_FILE_BYTES[name]
                    extracted = tar.extractfile(member)
                    if extracted is None:
                        raise ModelDownloadError(f"无法读取压缩包内的 {name!r}")

                    fd, tmp_name = tempfile.mkstemp(dir=dest_dir, prefix=f".{name}.")
                    tmp_path = Path(tmp_name)
                    staged[name] = tmp_path
                    written = 0
                    with extracted, os.fdopen(fd, "wb") as out_fh:
                        while True:
                            buf = extracted.read(_IO_CHUNK_BYTES)
                            if not buf:
                                break
                            written += len(buf)
                            if written > max_file_bytes:
                                raise ModelDownloadError(
                                    f"解压 {name!r} 超过字节上限 ({max_file_bytes})"
                                )
                            out_fh.write(buf)
                        out_fh.flush()
                        os.fsync(out_fh.fileno())
                    if written == 0:
                        raise ModelDownloadError(f"解压后的 {name!r} 为空文件")
                    os.chmod(tmp_path, 0o644)
        except (tarfile.TarError, OSError) as exc:
            raise ModelDownloadError(f"无法打开或解压模型压缩包：{exc}") from exc

        installed: dict[str, Path] = {}
        for name in REQUIRED_MODEL_FILES:
            target = dest_dir / name
            os.replace(staged[name], target)
            staged.pop(name, None)
            installed[name] = target
        return installed
    finally:
        for leftover in staged.values():
            leftover.unlink(missing_ok=True)


def download_sensevoice_model(
    model_dir: Path,
    *,
    url: str | None = None,
    force: bool = False,
    expected_sha256: str | None = None,
    num_threads: int = 3,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    client: httpx.Client | None = None,
    progress_cb: ProgressCallback | None = None,
) -> ModelInstallResult:
    """Download & safely extract official SenseVoiceSmall INT8 weights into ``model_dir``."""
    model_dir.mkdir(parents=True, exist_ok=True)
    existing = {name: model_dir / name for name in REQUIRED_MODEL_FILES}
    if not force and all(p.is_file() and p.stat().st_size > 0 for p in existing.values()):
        backend = SenseVoiceASRBackend(model_dir=model_dir, num_threads=num_threads)
        asr_ready, asr_detail = backend.check_availability()
        return ModelInstallResult(
            model_dir=model_dir,
            files=existing,
            archive_sha256=None,
            archive_bytes=0,
            already_present=True,
            asr_ready=asr_ready,
            asr_detail=asr_detail,
        )

    resolved_url = _validate_archive_url(resolve_model_url(url))
    want_sha: str | None = None
    if expected_sha256 is not None:
        want_sha = expected_sha256.strip().lower()
        if not _SHA256_RE.match(want_sha):
            raise ModelDownloadError("expected_sha256 必须是 64 位小写十六进制 SHA-256")

    fd, tmp_archive_str = tempfile.mkstemp(dir=model_dir, prefix=".sensevoice-archive.")
    os.close(fd)
    tmp_archive = Path(tmp_archive_str)
    try:
        archive_bytes, got_sha = _stream_download_archive(
            resolved_url,
            tmp_archive,
            max_bytes=max_archive_bytes,
            client=client,
            progress_cb=progress_cb,
        )
        if want_sha is not None and got_sha != want_sha:
            raise ModelDownloadError(
                f"模型压缩包 SHA-256 校验失败：期望 {want_sha}，实际 {got_sha}"
            )
        installed = extract_sensevoice_archive(tmp_archive, model_dir)
    finally:
        tmp_archive.unlink(missing_ok=True)

    backend = SenseVoiceASRBackend(model_dir=model_dir, num_threads=num_threads)
    asr_ready, asr_detail = backend.check_availability()
    return ModelInstallResult(
        model_dir=model_dir,
        files=installed,
        archive_sha256=got_sha,
        archive_bytes=archive_bytes,
        already_present=False,
        asr_ready=asr_ready,
        asr_detail=asr_detail,
    )


__all__ = [
    "DEFAULT_SENSEVOICE_MODEL_URL",
    "MAX_ARCHIVE_BYTES",
    "MAX_EXTRACTED_FILE_BYTES",
    "MODEL_URL_ENV_VAR",
    "REQUIRED_MODEL_FILES",
    "ModelDownloadError",
    "ModelInstallResult",
    "download_sensevoice_model",
    "extract_sensevoice_archive",
    "resolve_model_url",
]
