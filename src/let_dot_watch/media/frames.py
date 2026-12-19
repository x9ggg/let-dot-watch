"""Keyframe extraction: Bilibili videoshot cropping, XHS image normalization, and exact-PTS FFmpeg."""

from __future__ import annotations

import asyncio
import io
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

from PIL import Image, ImageOps

from let_dot_watch.media.audio import (
    FFmpegError,
    FileMetaLike,
    TOCTOUError,
    _hash_fd_from_start,
    _run_ffmpeg_on_verified_fd,
    _stream_fd_to_ffmpeg,
    find_ffmpeg,
    verified_media_fd,
)

MAX_FRAMES_PER_CALL = 6
MAX_IMAGE_EDGE = 1280
DEFAULT_JPEG_QUALITY = 85


@dataclass(frozen=True, slots=True)
class FrameImage:
    """Normalized JPEG frame image ready for MCP ``ImageContent``."""

    timestamp_ms: int
    mime_type: str
    data: bytes
    width: int
    height: int
    source: str


@dataclass(frozen=True, slots=True)
class VideoshotGrid:
    """Bilibili ``/x/player/videoshot`` sprite sheet layout metadata."""

    img_x_len: int
    img_y_len: int
    img_x_size: int
    img_y_size: int
    index_sec: tuple[int | float, ...] = ()

    def __post_init__(self) -> None:
        if (
            self.img_x_len <= 0
            or self.img_y_len <= 0
            or self.img_x_size <= 0
            or self.img_y_size <= 0
        ):
            raise ValueError("VideoshotGrid dimensions must all be positive integers")


@dataclass(frozen=True, slots=True)
class PTSPosition:
    """Exact rational PTS position derived with ``fractions.Fraction`` (zero float drift)."""

    timestamp_ms: int
    pts_seconds: Fraction
    pts_ticks: int
    time_base: Fraction
    ffmpeg_ss: str
    frame_index: int | None = None


def format_fraction_seconds(sec: Fraction, *, precision: int = 6) -> str:
    """Format a non-negative ``Fraction`` in seconds to fixed decimal places without float drift."""
    if sec < 0:
        raise ValueError(f"Expected non-negative Fraction seconds, got {sec}")
    if precision < 0:
        raise ValueError(f"precision must be >= 0, got {precision}")
    if precision == 0:
        rounded = (sec.numerator * 2 + sec.denominator) // (2 * sec.denominator)
        return str(rounded)
    scale = 10**precision
    # Exact round-half-up in rational arithmetic: floor(sec * scale + 1/2).
    scaled = (sec.numerator * scale * 2 + sec.denominator) // (2 * sec.denominator)
    whole, frac = divmod(scaled, scale)
    return f"{whole}.{frac:0{precision}d}"


def frame_index_to_pts_seconds(frame_index: int, fps: Fraction) -> Fraction:
    """Convert an exact integer frame index and rational FPS to exact PTS seconds."""
    if frame_index < 0:
        raise ValueError(f"frame_index must be >= 0, got {frame_index}")
    if fps <= 0:
        raise ValueError(f"fps must be > 0, got {fps}")
    return Fraction(frame_index, 1) / fps


def timestamp_ms_to_frame_index(timestamp_ms: int, fps: Fraction) -> int:
    """Convert integer milliseconds to nearest rational frame index using ``Fraction``."""
    if timestamp_ms < 0:
        raise ValueError(f"timestamp_ms must be >= 0, got {timestamp_ms}")
    if fps <= 0:
        raise ValueError(f"fps must be > 0, got {fps}")
    exact_frame = Fraction(timestamp_ms, 1000) * fps
    # Exact round-half-up: floor(exact_frame + 1/2).
    return (exact_frame.numerator * 2 + exact_frame.denominator) // (2 * exact_frame.denominator)


def compute_exact_pts(
    timestamp_ms: int,
    *,
    time_base: Fraction = Fraction(1, 1000),
    fps: Fraction | None = None,
) -> PTSPosition:
    """Compute exact rational PTS ticks and FFmpeg ``-ss`` timestamp without float drift."""
    if timestamp_ms < 0:
        raise ValueError(f"timestamp_ms must be >= 0, got {timestamp_ms}")
    if time_base <= 0:
        raise ValueError(f"time_base must be > 0, got {time_base}")

    pts_seconds = Fraction(timestamp_ms, 1000)
    frame_index: int | None = None
    if fps is not None:
        if fps <= 0:
            raise ValueError(f"fps must be > 0, got {fps}")
        frame_index = timestamp_ms_to_frame_index(timestamp_ms, fps)
        pts_seconds = frame_index_to_pts_seconds(frame_index, fps)

    exact_ticks = pts_seconds / time_base
    pts_ticks = (exact_ticks.numerator * 2 + exact_ticks.denominator) // (
        2 * exact_ticks.denominator
    )
    return PTSPosition(
        timestamp_ms=timestamp_ms,
        pts_seconds=pts_seconds,
        pts_ticks=pts_ticks,
        time_base=time_base,
        ffmpeg_ss=format_fraction_seconds(pts_seconds, precision=6),
        frame_index=frame_index,
    )


def select_even_timestamps_ms(duration_ms: int, count: int = 3) -> list[int]:
    """Select up to ``MAX_FRAMES_PER_CALL`` evenly spaced timestamps via rational math."""
    capped = max(0, min(count, MAX_FRAMES_PER_CALL))
    if capped == 0 or duration_ms < 0:
        return []
    if duration_ms == 0:
        return [0]
    if capped == 1:
        return [int(Fraction(duration_ms, 2))]

    # Pick interior anchors at (i + 1) / (capped + 1) to avoid black intros/outros.
    result: list[int] = []
    for i in range(capped):
        pos = Fraction(i + 1, capped + 1) * duration_ms
        ts = int(pos)
        ts = max(0, min(duration_ms, ts))
        if not result or ts != result[-1]:
            result.append(ts)
    return result


def _normalize_pil_to_jpeg(
    img: Image.Image,
    *,
    max_edge: int = MAX_IMAGE_EDGE,
    quality: int = DEFAULT_JPEG_QUALITY,
) -> tuple[bytes, int, int]:
    """Orient, RGB-convert, downscale longest side to ``<= max_edge``, and encode JPEG."""
    if max_edge <= 0:
        raise ValueError(f"max_edge must be positive, got {max_edge}")

    oriented = ImageOps.exif_transpose(img) or img
    if oriented.mode in {"RGBA", "LA"} or (
        oriented.mode == "P" and "transparency" in oriented.info
    ):
        rgba = oriented.convert("RGBA")
        bg = Image.new("RGB", rgba.size, (255, 255, 255))
        bg.paste(rgba, mask=rgba.split()[3])
        rgb = bg
    elif oriented.mode != "RGB":
        rgb = oriented.convert("RGB")
    else:
        rgb = oriented

    width, height = rgb.size
    longest = max(width, height)
    if longest > max_edge:
        scale = Fraction(max_edge, longest)
        new_w = max(1, min(max_edge, round(width * scale)))
        new_h = max(1, min(max_edge, round(height * scale)))
        rgb = rgb.resize((new_w, new_h), Image.Resampling.LANCZOS)
        width, height = rgb.size

    buf = io.BytesIO()
    rgb.save(buf, format="JPEG", quality=quality, optimize=True)
    return buf.getvalue(), width, height


def normalize_image_bytes(
    image_bytes: bytes,
    *,
    timestamp_ms: int = 0,
    source: str = "image",
    max_edge: int = MAX_IMAGE_EDGE,
    quality: int = DEFAULT_JPEG_QUALITY,
) -> FrameImage:
    """Decode arbitrary raster image bytes and normalize to JPEG ``<= max_edge``."""
    with Image.open(io.BytesIO(image_bytes)) as img:
        jpeg_bytes, width, height = _normalize_pil_to_jpeg(
            img,
            max_edge=max_edge,
            quality=quality,
        )
    return FrameImage(
        timestamp_ms=max(0, int(timestamp_ms)),
        mime_type="image/jpeg",
        data=jpeg_bytes,
        width=width,
        height=height,
        source=source,
    )


def parse_bilibili_pvdata(pvdata: bytes) -> list[int]:
    """Parse Bilibili videoshot binary ``pvdata`` (big-endian uint16 seconds)."""
    usable = len(pvdata) - (len(pvdata) % 2)
    if usable <= 0:
        return []
    count = usable // 2
    return list(struct.unpack(f">{count}H", pvdata[:usable]))


def compute_videoshot_tile(
    frame_index: int,
    grid: VideoshotGrid,
) -> tuple[int, tuple[int, int, int, int]]:
    """Compute exact ``(sheet_index, (left, top, right, bottom))`` pixel crop box."""
    if frame_index < 0:
        raise ValueError(f"frame_index must be >= 0, got {frame_index}")
    per_sheet = grid.img_x_len * grid.img_y_len
    sheet_idx, offset = divmod(frame_index, per_sheet)
    row, col = divmod(offset, grid.img_x_len)
    left = col * grid.img_x_size
    top = row * grid.img_y_size
    right = left + grid.img_x_size
    bottom = top + grid.img_y_size
    return sheet_idx, (left, top, right, bottom)


def crop_bilibili_videoshot_frames(
    sprite_sheets: Sequence[bytes],
    grid: VideoshotGrid,
    timestamps_ms: Sequence[int] | None = None,
    *,
    max_frames: int = MAX_FRAMES_PER_CALL,
    max_edge: int = MAX_IMAGE_EDGE,
    quality: int = DEFAULT_JPEG_QUALITY,
) -> list[FrameImage]:
    """Crop up to 6 JPEG frames from Bilibili videoshot sprite sheets (0 video download)."""
    cap = max(0, min(max_frames, MAX_FRAMES_PER_CALL))
    if cap == 0 or not sprite_sheets:
        return []

    per_sheet = grid.img_x_len * grid.img_y_len
    max_capacity = len(sprite_sheets) * per_sheet
    if grid.index_sec:
        index_ms = [max(0, round(float(sec) * 1000.0)) for sec in grid.index_sec]
        total_tiles = min(len(index_ms), max_capacity)
    else:
        index_ms = []
        total_tiles = max_capacity

    if total_tiles <= 0:
        return []

    selected_pairs: list[tuple[int, int]] = []  # (tile_index, timestamp_ms)
    if timestamps_ms is None:
        pick_count = min(cap, total_tiles)
        if pick_count == 1:
            tile_idx = total_tiles // 2
            ts = index_ms[tile_idx] if index_ms else 0
            selected_pairs.append((tile_idx, ts))
        else:
            seen_tiles: set[int] = set()
            for i in range(pick_count):
                tile_idx = int(Fraction(i * (total_tiles - 1), pick_count - 1))
                if tile_idx in seen_tiles:
                    continue
                seen_tiles.add(tile_idx)
                ts = index_ms[tile_idx] if index_ms else tile_idx * 1000
                selected_pairs.append((tile_idx, ts))
    else:
        for req_ts in list(timestamps_ms)[:cap]:
            target_ms = max(0, int(req_ts))
            if index_ms:
                best_idx = min(
                    range(total_tiles),
                    key=lambda idx: (abs(index_ms[idx] - target_ms), idx),
                )
                selected_pairs.append((best_idx, index_ms[best_idx]))
            else:
                # Without explicit index timestamps, clamp directly by tile index order.
                best_idx = min(total_tiles - 1, len(selected_pairs))
                selected_pairs.append((best_idx, target_ms))

    # Open each needed sprite sheet only once.
    opened_sheets: dict[int, Image.Image] = {}
    frames: list[FrameImage] = []
    try:
        for tile_idx, ts_ms in selected_pairs:
            sheet_idx, (left, top, right, bottom) = compute_videoshot_tile(tile_idx, grid)
            if sheet_idx >= len(sprite_sheets):
                continue
            sheet_img = opened_sheets.get(sheet_idx)
            if sheet_img is None:
                sheet_img = Image.open(io.BytesIO(sprite_sheets[sheet_idx]))
                sheet_img.load()
                opened_sheets[sheet_idx] = sheet_img

            sheet_w, sheet_h = sheet_img.size
            if left >= sheet_w or top >= sheet_h:
                continue
            clamped_box = (left, top, min(right, sheet_w), min(bottom, sheet_h))
            if clamped_box[2] <= clamped_box[0] or clamped_box[3] <= clamped_box[1]:
                continue
            cropped = sheet_img.crop(clamped_box)
            jpeg_bytes, width, height = _normalize_pil_to_jpeg(
                cropped,
                max_edge=max_edge,
                quality=quality,
            )
            frames.append(
                FrameImage(
                    timestamp_ms=ts_ms,
                    mime_type="image/jpeg",
                    data=jpeg_bytes,
                    width=width,
                    height=height,
                    source="bilibili_videoshot",
                )
            )
    finally:
        for img in opened_sheets.values():
            img.close()

    return frames


def normalize_xhs_images(
    images: Sequence[bytes],
    *,
    max_frames: int = MAX_FRAMES_PER_CALL,
    max_edge: int = MAX_IMAGE_EDGE,
    quality: int = DEFAULT_JPEG_QUALITY,
) -> list[FrameImage]:
    """Normalize Xiaohongshu original note images to JPEG with longest edge ``<= 1280px``."""
    cap = max(0, min(max_frames, MAX_FRAMES_PER_CALL))
    if cap == 0 or not images:
        return []
    result: list[FrameImage] = []
    for idx, raw_bytes in enumerate(list(images)[:cap]):
        result.append(
            normalize_image_bytes(
                raw_bytes,
                timestamp_ms=idx * 1000,
                source="xhs_image",
                max_edge=max_edge,
                quality=quality,
            )
        )
    return result


def extract_video_frames_ffmpeg(
    video_path: str | Path,
    timestamps_ms: Sequence[int],
    *,
    expected_dev: int | None = None,
    expected_ino: int | None = None,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    expected_meta: FileMetaLike | None = None,
    max_frames: int = MAX_FRAMES_PER_CALL,
    max_edge: int = MAX_IMAGE_EDGE,
    quality: int = DEFAULT_JPEG_QUALITY,
    time_base: Fraction = Fraction(1, 1000),
    fps: Fraction | None = None,
    ffmpeg_path: str | Path | None = None,
    timeout_sec: float = 60.0,
) -> list[FrameImage]:
    """Extract at most 6 exact-PTS JPEG frames from a verified local video via FFmpeg.

    Uses ``fractions.Fraction`` rational PTS conversion (zero float drift) and anti-TOCTOU
    ``O_NOFOLLOW`` + ``fstat`` + SHA-256 verification before and after FFmpeg execution.
    """
    cap = max(0, min(max_frames, MAX_FRAMES_PER_CALL))
    if cap == 0 or not timestamps_ms:
        return []

    ffmpeg_bin = find_ffmpeg(ffmpeg_path)
    selected_ts = [max(0, int(ts)) for ts in list(timestamps_ms)[:cap]]
    pts_positions = [
        compute_exact_pts(ts, time_base=time_base, fps=fps) for ts in selected_ts
    ]
    effective_sha256 = (
        expected_sha256
        if expected_sha256 is not None
        else (expected_meta.sha256 if expected_meta is not None else None)
    )

    frames: list[FrameImage] = []
    with verified_media_fd(
        video_path,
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
                raise TOCTOUError(f"File mutated while hashing before frame extraction: {video_path!r}")

        for pos in pts_positions:
            cmd = [
                ffmpeg_bin,
                "-hide_banner",
                "-loglevel",
                "error",
                "-i",
                "pipe:0",
                "-ss",
                pos.ffmpeg_ss,
                "-frames:v",
                "1",
                "-f",
                "image2pipe",
                "-vcodec",
                "png",
                "pipe:1",
            ]
            stdout, stderr, rc = _stream_fd_to_ffmpeg(
                fd=fd,
                expected_size=st.st_size,
                expected_sha256=baseline_sha256,
                cmd=cmd,
                timeout_sec=timeout_sec,
            )
            png_bytes = stdout
            if rc != 0 or not png_bytes:
                # Non-faststart MP4s (moov at EOF) or containers needing seekable input fail
                # on pipe:0 (e.g. "partial file", "moov atom not found"); fall back to seekable
                # verified fd input with post-run fstat + SHA-256 anti-TOCTOU re-verification.
                fb_stdout, fb_stderr, fb_rc = _run_ffmpeg_on_verified_fd(
                    fd,
                    st,
                    baseline_sha256,
                    ffmpeg_bin=ffmpeg_bin,
                    pre_input_args=["-ss", pos.ffmpeg_ss],
                    post_input_args=[
                        "-frames:v",
                        "1",
                        "-f",
                        "image2pipe",
                        "-vcodec",
                        "png",
                        "pipe:1",
                    ],
                    timeout_sec=timeout_sec,
                )
                if fb_rc != 0 or not fb_stdout:
                    err_text = (fb_stderr or stderr).decode("utf-8", errors="replace").strip()
                    raise FFmpegError(
                        f"FFmpeg frame extraction failed at {pos.ffmpeg_ss}s "
                        f"(exit={fb_rc if fb_rc != 0 else rc}): {err_text}"
                    )
                png_bytes = fb_stdout

            frames.append(
                normalize_image_bytes(
                    png_bytes,
                    timestamp_ms=pos.timestamp_ms,
                    source="ffmpeg_pts",
                    max_edge=max_edge,
                    quality=quality,
                )
            )
    return frames


async def async_extract_video_frames_ffmpeg(
    video_path: str | Path,
    timestamps_ms: Sequence[int],
    *,
    expected_dev: int | None = None,
    expected_ino: int | None = None,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    expected_meta: FileMetaLike | None = None,
    max_frames: int = MAX_FRAMES_PER_CALL,
    max_edge: int = MAX_IMAGE_EDGE,
    quality: int = DEFAULT_JPEG_QUALITY,
    time_base: Fraction = Fraction(1, 1000),
    fps: Fraction | None = None,
    ffmpeg_path: str | Path | None = None,
    timeout_sec: float = 60.0,
) -> list[FrameImage]:
    """Async wrapper around ``extract_video_frames_ffmpeg``."""
    return await asyncio.to_thread(
        extract_video_frames_ffmpeg,
        video_path,
        timestamps_ms,
        expected_dev=expected_dev,
        expected_ino=expected_ino,
        expected_size=expected_size,
        expected_sha256=expected_sha256,
        expected_meta=expected_meta,
        max_frames=max_frames,
        max_edge=max_edge,
        quality=quality,
        time_base=time_base,
        fps=fps,
        ffmpeg_path=ffmpeg_path,
        timeout_sec=timeout_sec,
    )
