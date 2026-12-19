"""Dual-lane async processing pipeline, priority-0 share preemption, thermal guard & 2GB LRU cache.

Implements SPEC §4.2, §4.3, §5, §6.3, and Invariants I7, I8, I10:
- Fast lane (``fast_lane_concurrency = 4``): metadata, subtitles (with quality gate),
  Xiaohongshu text/image notes, and Douyin long articles/galleries finish in 1-2s,
  never blocked by local ASR.
- Slow lane (``asr_concurrency = 1``, ``intra_op_num_threads = 3``): anti-TOCTOU
  verified local audio -> FFmpeg 16kHz PCM pipe -> VAD -> SenseVoiceSmall INT8.
- NO 90-second partial preview: ``items.status='ready'`` and ``mcp_outbox`` rows are
  committed ONLY after 100% complete transcript/text, in ONE ``BEGIN IMMEDIATE``
  transaction fenced by monotonic ``lease_token`` (I7, I8, I10).
- Priority-0 share preemption: when an urgent ``priority=0`` share enters the ASR queue
  while a background ``priority=1`` ASR job runs, the background job yields cleanly at
  the next 20-30s VAD chunk boundary, persists ``checkpoint_json`` and requeues, lets
  the urgent job complete 100%, then resumes seamlessly from its checkpoint.
- N100/N200 thermal guard: pauses ``priority=1`` background ASR for ``thermal_cooldown_sec``
  (30s) whenever ``/sys/class/thermal/thermal_zone*/temp > 85000`` (85°C).
- 2GB LRU media cache enforcement: deletes oldest cached media files on disk while
  permanently preserving SQLite transcripts and segments.
- T1/T2/T3 timing ledger saved in ``items.timing_json``.
- Startup stale-lease recovery + 30s safety sweep for jobs and outbox (I7).
"""

from __future__ import annotations

import asyncio
import glob
import json
import re
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
import structlog

from let_dot_watch.config import SecretStore, Settings
from let_dot_watch.db import Database, LeaseConflictError
from let_dot_watch.filter import compute_text_fingerprint, evaluate_prefilter
from let_dot_watch.mcp.delivery import OutboxDeliveryWorker, build_item_ready_payload
from let_dot_watch.mcp.tools import EncodedFrame, FrameBatch
from let_dot_watch.media.asr import (
    ASRBackend,
    ChunkedTranscriber,
    PreemptedError,
    SenseVoiceASRBackend,
    TranscriptionCheckpoint,
)
from let_dot_watch.media.audio import VerifiedFileMeta, stat_local_file
from let_dot_watch.media.frames import (
    IMAGE_FIRST_CONTENT_KINDS,
    MAX_FRAMES_PER_CALL,
    VideoshotGrid,
    async_extract_video_frames_ffmpeg,
    crop_bilibili_videoshot_frames,
    item_duration_ms,
    normalize_image_bytes,
    select_even_timestamps_ms,
)
from let_dot_watch.media.subtitles import (
    TranscriptSegment,
    evaluate_subtitle_quality,
    parse_subtitles,
    segments_to_full_text,
)
from let_dot_watch.net_guard import (
    DownloadResult,
    NetGuardError,
    PinnedAsyncClient,
    RangeResumeError,
    download_with_range_resume,
    expand_short_url,
    extract_first_url,
    open_verified_readonly,
)
from let_dot_watch.sources.base import (
    AudioTrack,
    CollectionEntry,
    InvalidSourceURLError,
    ParsedURL,
    RawContentItem,
    SourceAdapter,
    SourceAuthExpiredError,
    SourceNotFoundError,
    SourceRiskControlError,
)
from let_dot_watch.sources.bilibili import BilibiliAdapter
from let_dot_watch.sources.douyin import DouyinAdapter
from let_dot_watch.sources.xhs import XHSAdapter
from let_dot_watch.sources.youtube import YouTubeAdapter

log = structlog.get_logger(__name__)

DEFAULT_THERMAL_GLOB: Final[str] = "/sys/class/thermal/thermal_zone*/temp"
SHORT_LINK_HOSTS: Final[tuple[str, ...]] = (
    "b23.tv",
    "bili2233.cn",
    "xhslink.com",
    "v.douyin.com",
    "v.amemv.com",
)
MAX_SUBTITLE_BYTES: Final[int] = 4 * 1024 * 1024
MAX_IMAGE_BYTES: Final[int] = 15 * 1024 * 1024
MAX_SPRITE_SHEETS: Final[int] = 12
MAX_MEDIA_DOWNLOAD_BYTES: Final[int] = 512 * 1024 * 1024
MAX_JOB_ATTEMPTS: Final[int] = 3
JOB_RETRY_BASE_SEC: Final[float] = 15.0
_SPRITE_INDEX_RE: Final[re.Pattern[str]] = re.compile(r"_sprite_(\d+)\.[^./\\]+$")
_IMAGE_INDEX_RE: Final[re.Pattern[str]] = re.compile(r"_img_(\d+)\.[^./\\]+$")
_FRAME_TIMESTAMP_TOLERANCE_MS: Final[int] = 1500
_IMAGE_FIRST_CONTENT_KINDS: Final[frozenset[str]] = IMAGE_FIRST_CONTENT_KINDS
DEFAULT_FFMPEG_BATCH_TIMEOUT_SEC: Final[float] = 25.0
DEFAULT_CDN_USER_AGENT: Final[str] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

MediaDownloader = Callable[[str, Path, int, Mapping[str, str]], Awaitable[DownloadResult]]
SubtitleFetcher = Callable[[str, Mapping[str, str]], Awaitable[str]]
TranscribeJobFn = Callable[
    [
        dict[str, Any],
        dict[str, Any],
        TranscriptionCheckpoint | None,
        Callable[[], Awaitable[bool]],
        Callable[[TranscriptionCheckpoint], Awaitable[None]],
    ],
    Awaitable[list[TranscriptSegment]],
]


@dataclass(frozen=True, slots=True)
class IngestResult:
    """Structured result returned by direct share submission."""

    item_id: int
    job_id: int | None
    platform: str
    content_id: str
    part_id: str
    url: str
    status: str
    priority: int
    duplicate: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "job_id": self.job_id,
            "platform": self.platform,
            "content_id": self.content_id,
            "part_id": self.part_id,
            "url": self.url,
            "status": self.status,
            "priority": self.priority,
            "duplicate": self.duplicate,
        }


def default_adapters() -> dict[str, SourceAdapter]:
    """Instantiate the 4 supported platform adapters."""
    return {
        "youtube": YouTubeAdapter(),
        "bilibili": BilibiliAdapter(),
        "xhs": XHSAdapter(),
        "douyin": DouyinAdapter(),
    }


def read_cpu_temp_mc(thermal_glob: str = DEFAULT_THERMAL_GLOB) -> int | None:
    """Return max Linux thermal zone temperature in millidegrees Celsius, or None if unavailable."""
    max_temp: int | None = None
    for path_str in glob.glob(thermal_glob):
        try:
            raw = Path(path_str).read_text(encoding="ascii").strip()
            temp = int(raw)
        except (OSError, ValueError):
            continue
        if max_temp is None or temp > max_temp:
            max_temp = temp
    return max_temp


def _is_short_link_host(url: str) -> bool:
    """Return True iff the URL's authority hostname matches a known short-link domain."""
    try:
        host = (urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    if not host:
        return False
    return any(host == short or host.endswith(f".{short}") for short in SHORT_LINK_HOSTS)


def _load_json_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        if isinstance(parsed, dict):
            return parsed
    return {}


def _text_to_segments(text: str, duration_sec: float | None = None) -> list[TranscriptSegment]:
    """Convert non-timed note/article text into valid monotonic ``TranscriptSegment``s."""
    paragraphs = [line.strip() for line in text.splitlines() if line.strip()]
    if not paragraphs:
        return []
    total_ms = max(0, round((duration_sec or 0.0) * 1000))
    segments: list[TranscriptSegment] = []
    if total_ms <= 0:
        for idx, para in enumerate(paragraphs):
            segments.append(TranscriptSegment(idx=idx, start_ms=0, end_ms=0, text=para))
        return segments

    step = total_ms // max(1, len(paragraphs))
    cursor = 0
    for idx, para in enumerate(paragraphs):
        end = total_ms if idx == len(paragraphs) - 1 else min(total_ms, cursor + step)
        segments.append(TranscriptSegment(idx=idx, start_ms=cursor, end_ms=end, text=para))
        cursor = end
    return segments


def _with_default_user_agent(headers: Mapping[str, str]) -> dict[str, str]:
    """Ensure CDN requests always send a desktop User-Agent instead of python-httpx."""
    merged = dict(headers)
    has_ua = any(k.lower() == "user-agent" and str(v).strip() for k, v in merged.items())
    if not has_ua:
        merged["User-Agent"] = DEFAULT_CDN_USER_AGENT
    return merged


def _select_audio_candidates(
    raw: RawContentItem,
) -> list[tuple[str, str, dict[str, str], str]]:
    """Return ordered, URL-deduped media download candidates for ASR fallback.

    Order:
    1. Audio tracks ranked by ``(0 if is_audio_only else 1, bitrate_kbps or 999_999)``;
       for each track, its primary ``url`` followed by every entry in ``backup_urls``.
    2. ``raw.video_urls`` as last-resort fallback.
    """
    candidates: list[tuple[str, str, dict[str, str], str]] = []
    seen_urls: set[str] = set()

    if raw.audio_tracks:
        def _rank(track: AudioTrack) -> tuple[int, int]:
            audio_rank = 0 if track.is_audio_only else 1
            br = track.bitrate_kbps if track.bitrate_kbps is not None else 999_999
            return (audio_rank, br)

        for track in sorted(raw.audio_tracks, key=_rank):
            ext = (track.format or "m4a").lstrip(".").lower()[:8] or "m4a"
            merged_headers = _with_default_user_agent({**raw.headers, **track.headers})
            kind = "audio" if track.is_audio_only else "video"
            for candidate_url in (track.url, *track.backup_urls):
                cleaned = candidate_url.strip()
                if cleaned and cleaned not in seen_urls:
                    seen_urls.add(cleaned)
                    candidates.append((cleaned, ext, merged_headers, kind))

    fallback_headers = _with_default_user_agent(raw.headers)
    for video_url in raw.video_urls:
        cleaned = video_url.strip()
        if cleaned and cleaned not in seen_urls:
            seen_urls.add(cleaned)
            candidates.append((cleaned, "mp4", fallback_headers, "video"))

    return candidates


async def _default_subtitle_fetcher(url: str, headers: Mapping[str, str]) -> str:
    async with PinnedAsyncClient(timeout=15.0) as client:
        resp = await client.request(
            "GET",
            url,
            headers=_with_default_user_agent(headers),
            follow_redirects=True,
            max_bytes=MAX_SUBTITLE_BYTES,
        )
        if not (200 <= resp.status_code < 300):
            raise NetGuardError(f"Subtitle fetch failed with HTTP {resp.status_code}")
        return resp.content.decode("utf-8", errors="replace")


async def _default_media_downloader(
    url: str, dest_path: Path, max_bytes: int, headers: Mapping[str, str]
) -> DownloadResult:
    return await download_with_range_resume(
        url,
        dest_path,
        max_bytes=max_bytes,
        headers=_with_default_user_agent(headers),
    )


async def enforce_media_cache_lru(
    db: Database,
    max_bytes: int,
    *,
    protect_item_ids: set[int] | None = None,
) -> int:
    """Enforce the local media cache ceiling by LRU eviction without touching SQLite text/evals."""
    evicted = await db.evict_lru_assets(max_bytes, protect_item_ids=protect_item_ids)
    for row in evicted:
        try:
            Path(str(row["path"])).unlink(missing_ok=True)
        except OSError as exc:
            log.warning("pipeline.lru_unlink_failed", path=row["path"], error=repr(exc))
    if evicted:
        log.info(
            "pipeline.lru_evicted",
            count=len(evicted),
            freed_bytes=sum(int(r["size_bytes"]) for r in evicted),
        )
    return len(evicted)


def _sprite_sort_key(asset: Mapping[str, Any]) -> tuple[int, int]:
    """Deterministic multi-sheet ordering independent of ``last_accessed_at`` LRU touches."""
    meta = _load_json_dict(asset.get("meta_json"))
    sheet_index = meta.get("sheet_index")
    asset_id = int(asset["id"])
    if isinstance(sheet_index, int) and not isinstance(sheet_index, bool) and sheet_index >= 0:
        return (sheet_index, asset_id)
    match = _SPRITE_INDEX_RE.search(Path(str(asset["path"])).name)
    if match is not None:
        return (int(match.group(1)), asset_id)
    return (10**9, asset_id)


def _image_asset_sort_key(asset: Mapping[str, Any]) -> tuple[int, int, int]:
    """Deterministic gallery image ordering independent of ``last_accessed_at`` LRU touches."""
    meta = _load_json_dict(asset.get("meta_json"))
    asset_id = int(asset["id"])
    image_index = meta.get("image_index")
    if isinstance(image_index, int) and not isinstance(image_index, bool) and image_index >= 0:
        return (0, image_index, asset_id)
    match = _IMAGE_INDEX_RE.search(Path(str(asset["path"])).name)
    if match is not None:
        return (1, int(match.group(1)), asset_id)
    ts_ms = meta.get("timestamp_ms")
    if isinstance(ts_ms, int) and not isinstance(ts_ms, bool) and ts_ms >= 0:
        return (2, ts_ms, asset_id)
    return (3, 10**9, asset_id)


def _frame_asset_sort_key(asset: Mapping[str, Any]) -> tuple[int, int]:
    """Deterministic cached frame ordering by timestamp then asset id."""
    meta = _load_json_dict(asset.get("meta_json"))
    asset_id = int(asset["id"])
    ts_ms = meta.get("timestamp_ms")
    if isinstance(ts_ms, int) and not isinstance(ts_ms, bool) and ts_ms >= 0:
        return (ts_ms, asset_id)
    return (10**12, asset_id)


def _select_sprite_sheet_indices(total_sheets: int, max_sheets: int) -> list[int]:
    """Select up to ``max_sheets`` sheet indices covering the entire video timeline."""
    if total_sheets <= 0 or max_sheets <= 0:
        return []
    if total_sheets <= max_sheets:
        return list(range(total_sheets))
    if max_sheets == 1:
        return [0]
    indices: list[int] = []
    for i in range(max_sheets):
        idx = int(Fraction(i * (total_sheets - 1), max_sheets - 1))
        if not indices or idx != indices[-1]:
            indices.append(idx)
    return indices


def _is_cover_asset(asset: Mapping[str, Any]) -> bool:
    """Return True if asset metadata explicitly marks it as a cover/thumbnail."""
    meta = _load_json_dict(asset.get("meta_json"))
    return str(meta.get("role") or "").strip().lower() == "cover"


class PipelineFrameProvider:
    """Supplies up to ``MAX_FRAMES_PER_CALL`` normalized JPEG frames for MCP tools.

    Precedence is content-kind aware so a video's cached cover thumbnail never
    shadows real video frames (Bilibili videoshot / YouTube storyboard sprites or
    local FFmpeg frames):
    - ``note`` / ``gallery`` / ``article``: original images/frames -> sprite -> video -> cover.
    - ``video`` (and other timeline media): matching ``frame`` assets -> ``sprite``
      (multi-sheet storyboard/videoshot) -> ``video`` (FFmpeg exact PTS) -> ``image``/cover fallback.
    """

    def __init__(
        self,
        db: Database,
        *,
        clock: Callable[[], float] | None = None,
        ffmpeg_batch_timeout_sec: float = DEFAULT_FFMPEG_BATCH_TIMEOUT_SEC,
    ) -> None:
        self._db = db
        self._clock = clock or time.time
        self._ffmpeg_batch_timeout_sec = ffmpeg_batch_timeout_sec

    async def _read_verified_image_asset(
        self,
        asset: Mapping[str, Any],
        *,
        fallback_idx: int,
        now: float,
        default_source: str | None = None,
    ) -> EncodedFrame | None:
        path = Path(str(asset["path"]))
        if not path.is_file():
            return None
        meta = _load_json_dict(asset.get("meta_json"))
        try:
            fd, _ = open_verified_readonly(
                path,
                expected_sha256=str(asset["sha256"]),
                expected_size=int(asset["size_bytes"]),
                expected_dev=meta.get("dev"),
                expected_ino=meta.get("ino"),
            )
        except Exception:
            return None
        with open(fd, "rb", closefd=True) as fh:
            raw = fh.read()
        source = default_source or str(meta.get("role") or asset["kind"])
        norm = normalize_image_bytes(
            raw,
            timestamp_ms=int(meta.get("timestamp_ms", fallback_idx * 1000)),
            source=source,
        )
        raw_img_idx = meta.get("image_index")
        image_index: int | None = None
        if isinstance(raw_img_idx, int) and not isinstance(raw_img_idx, bool) and raw_img_idx >= 0:
            image_index = raw_img_idx
        elif asset.get("kind") == "image" and not _is_cover_asset(asset):
            match = _IMAGE_INDEX_RE.search(path.name)
            if match is not None:
                image_index = int(match.group(1))
        await self._db.touch_asset(int(asset["id"]), now=now)
        return EncodedFrame(
            timestamp_ms=norm.timestamp_ms,
            jpeg_bytes=norm.data,
            width=norm.width,
            height=norm.height,
            source=norm.source,
            image_index=image_index,
        )

    async def _load_image_assets(
        self,
        assets: Sequence[Mapping[str, Any]],
        *,
        limit: int,
        now: float,
        default_source: str | None = None,
    ) -> FrameBatch:
        reported_total = 0
        for asset in assets:
            meta = _load_json_dict(asset.get("meta_json"))
            raw_total = meta.get("total_images")
            if isinstance(raw_total, int) and not isinstance(raw_total, bool) and raw_total > reported_total:
                reported_total = raw_total

        out: list[EncodedFrame] = []
        for idx, asset in enumerate(assets):
            if len(out) >= limit:
                break
            frame = await self._read_verified_image_asset(
                asset,
                fallback_idx=idx,
                now=now,
                default_source=default_source,
            )
            if frame is not None:
                out.append(frame)

        total_available = max(len(assets), reported_total) if out else 0
        truncation_reason: str | None = None
        if out and total_available > MAX_FRAMES_PER_CALL and len(out) >= MAX_FRAMES_PER_CALL:
            truncation_reason = "global_frame_limit"
        return FrameBatch(
            out,
            truncation_reason=truncation_reason,
            total_available=total_available if total_available > 0 else None,
        )

    async def _load_matching_frame_assets(
        self,
        frame_assets: Sequence[Mapping[str, Any]],
        *,
        timestamps_ms: list[int] | None,
        limit: int,
        now: float,
    ) -> list[EncodedFrame]:
        if not frame_assets:
            return []
        if not timestamps_ms:
            return await self._load_image_assets(frame_assets, limit=limit, now=now)

        # Only satisfy explicit timestamp requests from cached `frame` assets when
        # every requested timestamp has a readable cached frame within tolerance;
        # otherwise fall through to sprite/video extraction for exact timestamps.
        indexed: list[tuple[int, Mapping[str, Any]]] = []
        for asset in frame_assets:
            if not Path(str(asset["path"])).is_file():
                continue
            meta = _load_json_dict(asset.get("meta_json"))
            raw_ts = meta.get("timestamp_ms")
            if isinstance(raw_ts, int) and not isinstance(raw_ts, bool):
                indexed.append((raw_ts, asset))
        if not indexed:
            return []

        selected: list[Mapping[str, Any]] = []
        for req_ts in timestamps_ms[:limit]:
            target_ms = max(0, int(req_ts))
            best_ts, best_asset = min(indexed, key=lambda pair: abs(pair[0] - target_ms))
            if abs(best_ts - target_ms) > _FRAME_TIMESTAMP_TOLERANCE_MS:
                return []
            selected.append(best_asset)

        out: list[EncodedFrame] = []
        for idx, asset in enumerate(selected):
            frame = await self._read_verified_image_asset(asset, fallback_idx=idx, now=now)
            if frame is None:
                return []
            out.append(frame)
        return out

    async def _load_sprite_frames(
        self,
        item: Mapping[str, Any],
        sprite_assets: Sequence[Mapping[str, Any]],
        *,
        timestamps_ms: list[int] | None,
        limit: int,
        now: float,
    ) -> list[EncodedFrame]:
        if not sprite_assets:
            return []

        item_id = int(item["id"])
        ordered_assets = sorted(sprite_assets, key=_sprite_sort_key)
        sprite_bytes_list: list[bytes] = []
        grid_meta: dict[str, Any] = {}
        for asset in ordered_assets:
            path = Path(str(asset["path"]))
            if not path.is_file():
                continue
            meta = _load_json_dict(asset.get("meta_json"))
            if meta:
                if not grid_meta and meta.get("img_x_len") and meta.get("img_y_len"):
                    grid_meta = dict(meta)
                elif grid_meta and not grid_meta.get("index_sec") and meta.get("index_sec"):
                    grid_meta["index_sec"] = meta["index_sec"]
            try:
                fd, _ = open_verified_readonly(
                    path,
                    expected_sha256=str(asset["sha256"]),
                    expected_size=int(asset["size_bytes"]),
                )
            except Exception as exc:
                log.warning(
                    "pipeline.sprite_asset_unreadable",
                    item_id=item_id,
                    asset_id=int(asset["id"]),
                    error=repr(exc),
                )
                continue
            with open(fd, "rb", closefd=True) as fh:
                sprite_bytes_list.append(fh.read())
            await self._db.touch_asset(int(asset["id"]), now=now)

        if not (sprite_bytes_list and grid_meta.get("img_x_len") and grid_meta.get("img_y_len")):
            return []

        img_x_len = int(grid_meta["img_x_len"])
        img_y_len = int(grid_meta["img_y_len"])
        raw_index = grid_meta.get("index_sec") or ()
        index_sec: tuple[int | float, ...] = tuple(
            float(x) if isinstance(x, float) else int(x) for x in raw_index
        )
        duration_sec = float(item.get("duration_sec") or 0.0)
        if not index_sec and duration_sec > 0:
            total_slots = len(sprite_bytes_list) * img_x_len * img_y_len
            if total_slots == 1:
                index_sec = (0.0,)
            elif total_slots > 1:
                index_sec = tuple(
                    duration_sec * i / (total_slots - 1) for i in range(total_slots)
                )

        grid = VideoshotGrid(
            img_x_len=img_x_len,
            img_y_len=img_y_len,
            img_x_size=int(grid_meta.get("img_x_size", 160)),
            img_y_size=int(grid_meta.get("img_y_size", 90)),
            index_sec=index_sec,
        )
        duration_ms = item_duration_ms(item)
        chosen_ts: list[int] | None
        if timestamps_ms is not None:
            chosen_ts = [max(0, int(ts)) for ts in timestamps_ms[:limit]]
        elif duration_ms is not None and duration_ms > 0:
            chosen_ts = select_even_timestamps_ms(duration_ms, count=limit)
        else:
            # Unknown duration: let cropper spread evenly across all available sprite tiles
            # rather than compressing timestamps into the first 1000ms.
            chosen_ts = None
        platform = str(item.get("platform") or "").strip().lower()
        sprite_source = "youtube_storyboard" if platform == "youtube" else "bilibili_videoshot"
        try:
            cropped = crop_bilibili_videoshot_frames(
                sprite_bytes_list,
                grid,
                timestamps_ms=chosen_ts,
                max_frames=limit,
                source=sprite_source,
            )
        except Exception as exc:
            log.warning("pipeline.sprite_crop_failed", item_id=item_id, error=repr(exc))
            return []
        if not cropped:
            return []
        return [
            EncodedFrame(
                timestamp_ms=f.timestamp_ms,
                jpeg_bytes=f.data,
                width=f.width,
                height=f.height,
                source=f.source,
            )
            for f in cropped
        ]

    async def _load_video_frames(
        self,
        item: Mapping[str, Any],
        video_assets: Sequence[Mapping[str, Any]],
        *,
        timestamps_ms: list[int] | None,
        limit: int,
        now: float,
    ) -> list[EncodedFrame]:
        item_id = int(item["id"])
        for asset in video_assets:
            path = Path(str(asset["path"]))
            if not path.is_file():
                continue
            meta = _load_json_dict(asset.get("meta_json"))
            expected_meta = VerifiedFileMeta(
                dev=int(meta["dev"]) if "dev" in meta else stat_local_file(path).dev,
                ino=int(meta["ino"]) if "ino" in meta else stat_local_file(path).ino,
                size=int(asset["size_bytes"]),
                sha256=str(asset["sha256"]),
            )
            duration_ms = item_duration_ms(item) or 0
            chosen_ts = (
                [max(0, int(ts)) for ts in timestamps_ms[:limit]]
                if timestamps_ms is not None
                else select_even_timestamps_ms(max(duration_ms, 1000), count=limit)
            )
            try:
                extracted = await async_extract_video_frames_ffmpeg(
                    path,
                    timestamps_ms=chosen_ts,
                    expected_meta=expected_meta,
                    max_frames=limit,
                    total_timeout_sec=self._ffmpeg_batch_timeout_sec,
                )
            except Exception as exc:
                log.warning("pipeline.frame_extract_failed", item_id=item_id, error=repr(exc))
                continue
            if not extracted:
                continue
            await self._db.touch_asset(int(asset["id"]), now=now)
            return FrameBatch(
                [
                    EncodedFrame(
                        timestamp_ms=f.timestamp_ms,
                        jpeg_bytes=f.data,
                        width=f.width,
                        height=f.height,
                        source=f.source,
                    )
                    for f in extracted
                ],
                truncation_reason="time_budget" if getattr(extracted, "timed_out", False) else None,
            )
        return []

    async def __call__(
        self,
        item: dict[str, Any],
        timestamps_ms: list[int] | None,
        max_frames: int,
    ) -> list[EncodedFrame]:
        item_id = int(item["id"])
        limit = max(0, min(max_frames, MAX_FRAMES_PER_CALL))
        if limit == 0:
            return []

        assets = await self._db.list_assets(item_id=item_id)
        now = self._clock()
        content_kind = str(item.get("content_kind") or "video").strip().lower()

        frame_assets = sorted(
            (a for a in assets if a["kind"] == "frame"), key=_frame_asset_sort_key
        )
        image_assets = sorted(
            (a for a in assets if a["kind"] == "image"), key=_image_asset_sort_key
        )
        sprite_assets = [a for a in assets if a["kind"] == "sprite"]
        video_assets = [a for a in assets if a["kind"] == "video"]

        if content_kind in _IMAGE_FIRST_CONTENT_KINDS:
            non_cover_images = [a for a in image_assets if not _is_cover_asset(a)]
            cover_images = [a for a in image_assets if _is_cover_asset(a)]
            primary = await self._load_image_assets(
                [*frame_assets, *non_cover_images], limit=limit, now=now
            )
            if primary:
                return primary
            sprites = await self._load_sprite_frames(
                item, sprite_assets, timestamps_ms=timestamps_ms, limit=limit, now=now
            )
            if sprites:
                return sprites
            video_frames = await self._load_video_frames(
                item, video_assets, timestamps_ms=timestamps_ms, limit=limit, now=now
            )
            if video_frames:
                return video_frames
            return await self._load_image_assets(
                cover_images, limit=limit, now=now, default_source="cover"
            )

        # Video content: never let a cached cover image shadow real video frames.
        cached_frames = await self._load_matching_frame_assets(
            frame_assets, timestamps_ms=timestamps_ms, limit=limit, now=now
        )
        if cached_frames:
            return cached_frames

        sprites = await self._load_sprite_frames(
            item, sprite_assets, timestamps_ms=timestamps_ms, limit=limit, now=now
        )
        if sprites:
            return sprites

        video_frames = await self._load_video_frames(
            item, video_assets, timestamps_ms=timestamps_ms, limit=limit, now=now
        )
        if video_frames:
            return video_frames

        # Last-resort fallback only when no frame/sprite/video source yielded frames.
        return await self._load_image_assets(
            image_assets, limit=limit, now=now, default_source="cover"
        )


class Pipeline:
    """Dual-lane async processing scheduler with priority-0 share preemption."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        secret_store: SecretStore,
        *,
        adapters: Mapping[str, SourceAdapter] | None = None,
        asr_backend: ASRBackend | None = None,
        delivery_worker: OutboxDeliveryWorker | None = None,
        clock: Callable[[], float] | None = None,
        thermal_reader: Callable[[], int | None] | None = None,
        media_downloader: MediaDownloader | None = None,
        subtitle_fetcher: SubtitleFetcher | None = None,
        transcribe_job_fn: TranscribeJobFn | None = None,
    ) -> None:
        self._settings = settings
        self._db = db
        self._secrets = secret_store
        self._adapters: dict[str, SourceAdapter] = (
            dict(adapters) if adapters is not None else default_adapters()
        )
        self._asr_backend: ASRBackend = asr_backend or SenseVoiceASRBackend(
            model_dir=settings.effective_asr_model_dir,
            num_threads=settings.asr_num_threads,
        )
        self._transcriber = ChunkedTranscriber(self._asr_backend)
        self._delivery_worker = delivery_worker
        self._clock = clock or time.time
        self._thermal_reader = thermal_reader or read_cpu_temp_mc
        self._media_downloader = media_downloader or _default_media_downloader
        self._subtitle_fetcher = subtitle_fetcher or _default_subtitle_fetcher
        self._transcribe_job_fn = transcribe_job_fn

        self._fast_wake = asyncio.Event()
        self._asr_wake = asyncio.Event()
        self._urgent_asr_event = asyncio.Event()
        self._active_item_ids: set[int] = set()
        self._stop_event = asyncio.Event()
        self._tasks: list[asyncio.Task[None]] = []

    @property
    def adapters(self) -> Mapping[str, SourceAdapter]:
        return self._adapters

    @property
    def asr_backend(self) -> ASRBackend:
        return self._asr_backend

    def set_delivery_worker(self, worker: OutboxDeliveryWorker) -> None:
        self._delivery_worker = worker

    def wake_fast_lane(self) -> None:
        self._fast_wake.set()

    def wake_asr_lane(self, *, urgent: bool = False) -> None:
        if urgent:
            self._urgent_asr_event.set()
        self._asr_wake.set()

    def notify_urgent(self) -> None:
        """Wake fast & ASR lanes immediately when a priority-0 share arrives."""
        self._fast_wake.set()
        self._asr_wake.set()

    # ------------------------------------------------------------------
    # URL Parsing & Ingestion Entrypoints
    # ------------------------------------------------------------------

    async def parse_share_input(self, raw_text: str) -> ParsedURL:
        """Extract first clean URL (stripping credentials) and match one of the 4 adapters."""
        extracted = extract_first_url(raw_text)
        candidate = extracted if extracted is not None else raw_text.strip()
        if not candidate:
            raise InvalidSourceURLError("No valid URL found in input")

        parsed = self._try_parse_with_adapters(candidate)
        if parsed is not None:
            return parsed

        # Expand known short-link redirectors (b23.tv, xhslink.com, v.douyin.com) via SSRF-safe guard.
        if _is_short_link_host(candidate):
            expanded = await expand_short_url(candidate)
            parsed = self._try_parse_with_adapters(expanded)
            if parsed is not None:
                return parsed

        raise InvalidSourceURLError(
            f"Unsupported or unrecognized URL (only youtube, bilibili, xhs, douyin are supported): {candidate}"
        )

    def _try_parse_with_adapters(self, url: str) -> ParsedURL | None:
        for adapter in self._adapters.values():
            try:
                return adapter.parse_url(url)
            except InvalidSourceURLError:
                continue
        return None

    async def submit_share(self, raw_input: str) -> IngestResult:
        """Direct priority-0 share submission bypassing collection poll & local pre-filter."""
        parsed = await self.parse_share_input(raw_input)
        t_now = self._clock()
        existing = await self._db.get_item_by_key(parsed.platform, parsed.content_id, parsed.part_id)
        if existing is not None and existing["status"] == "ready":
            return IngestResult(
                item_id=int(existing["id"]),
                job_id=None,
                platform=str(existing["platform"]),
                content_id=str(existing["content_id"]),
                part_id=str(existing["part_id"]),
                url=str(existing["url"]),
                status="ready",
                priority=0,
                duplicate=True,
            )

        timing = _load_json_dict(existing.get("timing_json") if existing else None)
        timing.setdefault("t0_ingested", t_now)
        item = await self._db.upsert_item(
            platform=parsed.platform,
            content_id=parsed.content_id,
            part_id=parsed.part_id,
            url=parsed.canonical_url,
            source_type="share",
            priority=0,
            status="queued",
            timing_json=timing,
            now=t_now,
        )
        item_id = int(item["id"])

        # If a transcribe job is already active (queued or running) for this item, promote
        # its priority to 0 instead of creating a duplicate extract job. Only signal ASR
        # preemption if the urgent transcribe job is actually queued waiting for the ASR slot
        # (never set _urgent_asr_event when it is already running at priority 0!).
        queued_transcribe = await self._db.list_jobs(state="queued", stage="transcribe")
        running_transcribe = await self._db.list_jobs(state="running", stage="transcribe")
        active_transcribe = [
            j for j in (*queued_transcribe, *running_transcribe) if j["item_id"] == item_id
        ]
        if active_transcribe:
            job = await self._db.enqueue_job(
                item_id=item_id, stage="transcribe", priority=0, now=t_now
            )
            if job["state"] == "queued":
                self.wake_asr_lane(urgent=True)
        else:
            job = await self._db.enqueue_job(
                item_id=item_id, stage="extract", priority=0, now=t_now
            )
            self.notify_urgent()

        return IngestResult(
            item_id=item_id,
            job_id=int(job["id"]),
            platform=str(item["platform"]),
            content_id=str(item["content_id"]),
            part_id=str(item["part_id"]),
            url=str(item["url"]),
            status=str(item["status"]),
            priority=0,
            duplicate=existing is not None,
        )

    async def submit_collection_entry(self, entry: CollectionEntry) -> dict[str, Any]:
        """Enqueue a post-baseline discovered collection entry at background ``priority=1``."""
        t_now = self._clock()
        existing = await self._db.get_item_by_key(entry.platform, entry.content_id, entry.part_id)
        if existing is not None and existing["status"] in ("ready", "filtered", "processing"):
            return existing

        item = await self._db.upsert_item(
            platform=entry.platform,
            content_id=entry.content_id,
            part_id=entry.part_id,
            content_kind=entry.content_kind,
            source_type="collection",
            priority=1,
            title=entry.title,
            author=entry.author,
            url=entry.url or f"https://{entry.platform}.invalid/{entry.content_id}",
            duration_sec=entry.duration_sec if entry.duration_sec > 0 else None,
            status="queued",
            timing_json={"t0_ingested": t_now},
            now=t_now,
        )
        await self._db.enqueue_job(
            item_id=int(item["id"]),
            stage="extract",
            priority=1,
            now=t_now,
        )
        self.wake_fast_lane()
        return item

    # ------------------------------------------------------------------
    # Recovery & Lifecycle
    # ------------------------------------------------------------------

    async def recover(self) -> dict[str, int]:
        """Recover stale leases on startup or 30s sweep and wake workers (Invariant I7)."""
        stats = await self._db.recover_stale_leases(now=self._clock())
        await enforce_media_cache_lru(
            self._db,
            self._settings.media_cache_max_bytes,
            protect_item_ids=set(self._active_item_ids),
        )
        self.wake_fast_lane()
        self.wake_asr_lane()
        if self._delivery_worker is not None:
            self._delivery_worker.wake()
        return stats

    def start(self) -> None:
        """Spawn fast-lane workers, ASR worker(s), and 30s recovery sweep task."""
        if self._tasks:
            return
        self._stop_event.clear()
        for idx in range(self._settings.fast_lane_concurrency):
            self._tasks.append(
                asyncio.create_task(self._fast_lane_loop(idx), name=f"let-dot-watch-fast-{idx}")
            )
        for idx in range(self._settings.asr_concurrency):
            self._tasks.append(
                asyncio.create_task(self._asr_lane_loop(idx), name=f"let-dot-watch-asr-{idx}")
            )
        self._tasks.append(
            asyncio.create_task(self._sweep_loop(), name="let-dot-watch-recovery-sweep")
        )
        log.info(
            "pipeline.started",
            fast_lane_concurrency=self._settings.fast_lane_concurrency,
            asr_concurrency=self._settings.asr_concurrency,
            asr_num_threads=self._settings.asr_num_threads,
        )

    async def stop(self) -> None:
        """Gracefully stop all background pipeline tasks."""
        self._stop_event.set()
        self._fast_wake.set()
        self._asr_wake.set()
        self._urgent_asr_event.set()
        if self._tasks:
            for task in self._tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks.clear()

    async def _fast_lane_loop(self, worker_idx: int) -> None:
        while not self._stop_event.is_set():
            try:
                worked = await self.process_one_extract()
                if worked:
                    continue
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.exception("pipeline.fast_lane_error", worker=worker_idx, error=repr(exc))

            await self._wait_event(self._fast_wake, timeout=5.0)

    async def _asr_lane_loop(self, worker_idx: int) -> None:
        while not self._stop_event.is_set():
            try:
                worked = await self.process_one_transcribe()
                if worked:
                    continue
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.exception("pipeline.asr_lane_error", worker=worker_idx, error=repr(exc))

            await self._wait_event(self._asr_wake, timeout=5.0)

    async def _sweep_loop(self) -> None:
        interval = float(self._settings.outbox_sweep_interval_sec)
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
                break
            except TimeoutError:
                pass
            try:
                stats = await self.recover()
                if stats["jobs_recovered"] or stats["outbox_recovered"]:
                    log.info("pipeline.sweep_recovered", **stats)
            except Exception as exc:
                log.exception("pipeline.sweep_failed", error=repr(exc))

    async def _wait_event(self, event: asyncio.Event, *, timeout: float) -> None:
        event.clear()
        ev_task = asyncio.create_task(event.wait())
        stop_task = asyncio.create_task(self._stop_event.wait())
        try:
            await asyncio.wait(
                {ev_task, stop_task},
                timeout=timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            for task in (ev_task, stop_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(ev_task, stop_task, return_exceptions=True)

    # ------------------------------------------------------------------
    # Stage 1: Fast Lane (Subtitles / XHS Notes / Douyin Articles / Audio Download)
    # ------------------------------------------------------------------

    async def process_one_extract(self) -> bool:
        """Claim and execute one ``extract`` job. Returns True if a job was claimed."""
        t_now = self._clock()
        job = await self._db.claim_next_job(
            stages=("extract",),
            lease_sec=float(self._settings.lease_duration_sec),
            now=t_now,
        )
        if job is None:
            return False

        job_id = int(job["id"])
        lease_token = int(job["lease_token"])
        item_id = int(job["item_id"])
        job_priority = int(job["priority"])
        attempts = int(job["attempts"])

        item = await self._db.get_item(item_id)
        if item is None:
            await self._db.fail_job(
                job_id, lease_token, error="item_missing", mark_item_failed=False, now=t_now
            )
            return True

        self._active_item_ids.add(item_id)
        timing = _load_json_dict(item.get("timing_json"))
        timing.setdefault("t0_ingested", float(item.get("created_at") or t_now))
        timing["t1_extract_started"] = t_now

        try:
            platform = str(item["platform"])
            adapter = self._adapters.get(platform)
            if adapter is None:
                raise InvalidSourceURLError(f"No adapter configured for platform {platform!r}")

            auth = self._secrets.load_platform_auth(platform)
            raw = await adapter.fetch_item_detail(
                str(item["content_id"]),
                part_id=str(item.get("part_id") or "1"),
                auth=auth,
            )
            if raw.is_deleted or raw.is_private:
                raise SourceNotFoundError(
                    f"Content is deleted or private ({platform}/{raw.content_id})",
                    platform=raw.platform,
                )

            # Refresh metadata in DB (never downgrading share -> collection or priority 0 -> 1).
            item = await self._db.upsert_item(
                platform=raw.platform,
                content_id=raw.content_id,
                part_id=raw.part_id,
                content_kind=raw.content_kind,
                source_type=str(item["source_type"]),
                priority=int(item["priority"]),
                title=raw.title or str(item.get("title") or ""),
                author=raw.author or str(item.get("author") or ""),
                url=raw.url or str(item["url"]),
                duration_sec=raw.duration_sec if raw.duration_sec > 0 else item.get("duration_sec"),
                platform_summary=raw.platform_summary,
                status=str(item["status"]),
                timing_json=timing,
                now=self._clock(),
            )

            # Best-effort cache of XHS/gallery original images or Bilibili sprite sheets (never blocks text).
            if raw.image_urls:
                image_role = (
                    None
                    if raw.content_kind.strip().lower() in _IMAGE_FIRST_CONTENT_KINDS
                    else "cover"
                )
                await self._cache_images_best_effort(
                    item_id, raw.image_urls, raw.headers, role=image_role
                )
            if raw.sprite is not None and raw.sprite.image_urls:
                await self._cache_sprite_best_effort(item_id, raw)

            # Fast Path 0a: Full text note / article / gallery (zero ASR!).
            if raw.content_kind in ("note", "article", "gallery") and raw.full_text and raw.full_text.strip():
                t_extract_done = self._clock()
                timing["t1_extract_done"] = t_extract_done
                timing["t1_ms"] = round((t_extract_done - timing["t1_extract_started"]) * 1000)
                timing["t2_ms"] = 0
                timing["lane"] = "fast"
                segments = _text_to_segments(raw.full_text, raw.duration_sec)
                await self._finalize_item(
                    job_id=job_id,
                    lease_token=lease_token,
                    item=item,
                    segments=segments,
                    full_text=raw.full_text.strip(),
                    transcript_source=f"platform_{raw.content_kind}",
                    platform_summary=raw.platform_summary,
                    duration_sec=raw.duration_sec if raw.duration_sec > 0 else None,
                    timing=timing,
                )
                return True

            # Fast Path 0b: Platform subtitles passing the strict quality gate (zero ASR!).
            subtitle_result = await self._try_extract_quality_subtitles(raw)
            if subtitle_result is not None:
                segments, sub_source = subtitle_result
                full_text = segments_to_full_text(segments)
                t_extract_done = self._clock()
                timing["t1_extract_done"] = t_extract_done
                timing["t1_ms"] = round((t_extract_done - timing["t1_extract_started"]) * 1000)
                timing["t2_ms"] = 0
                timing["lane"] = "fast"
                await self._finalize_item(
                    job_id=job_id,
                    lease_token=lease_token,
                    item=item,
                    segments=segments,
                    full_text=full_text,
                    transcript_source=sub_source,
                    platform_summary=raw.platform_summary,
                    duration_sec=raw.duration_sec if raw.duration_sec > 0 else None,
                    timing=timing,
                )
                return True

            # Fallback Path 1: Download minimal audio track safely via net_guard -> Slow Lane ASR.
            candidates = _select_audio_candidates(raw)
            if not candidates:
                if raw.full_text and raw.full_text.strip():
                    segments = _text_to_segments(raw.full_text, raw.duration_sec)
                    t_extract_done = self._clock()
                    timing["t1_extract_done"] = t_extract_done
                    timing["t1_ms"] = round((t_extract_done - timing["t1_extract_started"]) * 1000)
                    timing["t2_ms"] = 0
                    timing["lane"] = "fast"
                    await self._finalize_item(
                        job_id=job_id,
                        lease_token=lease_token,
                        item=item,
                        segments=segments,
                        full_text=raw.full_text.strip(),
                        transcript_source="platform_text_fallback",
                        platform_summary=raw.platform_summary,
                        duration_sec=raw.duration_sec if raw.duration_sec > 0 else None,
                        timing=timing,
                    )
                    return True
                raise SourceNotFoundError(
                    f"No subtitles, text, or downloadable audio/video stream for {raw.platform}/{raw.content_id}",
                    platform=raw.platform,
                )

            max_dl_bytes = min(MAX_MEDIA_DOWNLOAD_BYTES, self._settings.media_cache_max_bytes)
            dl_result: DownloadResult | None = None
            asset_kind = "audio"
            last_dl_err: Exception | None = None
            for idx, (media_url, ext, dl_headers, cand_kind) in enumerate(candidates):
                dest_path = self._settings.cache_dir / f"item_{item_id}_{raw.content_id}.{ext}"
                try:
                    dl_result = await self._media_downloader(
                        media_url, dest_path, max_dl_bytes, dl_headers
                    )
                    asset_kind = cand_kind
                    break
                except (NetGuardError, RangeResumeError, httpx.HTTPError, TimeoutError, OSError) as exc:
                    last_dl_err = exc
                    log.warning(
                        "pipeline.media_candidate_failed",
                        item_id=item_id,
                        platform=raw.platform,
                        candidate_index=idx,
                        total_candidates=len(candidates),
                        error=str(exc),
                    )
            if dl_result is None:
                assert last_dl_err is not None
                raise last_dl_err

            t_extract_done = self._clock()
            timing["t1_extract_done"] = t_extract_done
            timing["t1_ms"] = round((t_extract_done - timing["t1_extract_started"]) * 1000)
            timing["lane"] = "asr"
            await self._db.upsert_asset(
                item_id=item_id,
                kind=asset_kind,
                path=str(dl_result.path),
                size_bytes=dl_result.size_bytes,
                sha256=dl_result.sha256,
                meta_json={"dev": dl_result.dev, "ino": dl_result.ino, "url": dl_result.final_url},
                now=t_extract_done,
            )
            await self._db.update_item_status(
                item_id,
                status="processing",
                timing_json=timing,
                now=t_extract_done,
            )
            await enforce_media_cache_lru(
                self._db,
                self._settings.media_cache_max_bytes,
                protect_item_ids=set(self._active_item_ids),
            )
            await self._db.handoff_extract_to_transcribe(
                job_id,
                lease_token,
                item_id,
                priority=job_priority,
                checkpoint=None,
                now=t_extract_done,
            )
            # If this is an urgent priority-0 share, immediately trigger preemption on any
            # running priority-1 background ASR job!
            self.wake_asr_lane(urgent=(job_priority == 0))
            return True

        except LeaseConflictError:
            log.warning("pipeline.extract_lease_conflict", job_id=job_id, item_id=item_id)
            return True
        except (SourceNotFoundError, InvalidSourceURLError, SourceAuthExpiredError) as exc:
            await self._db.fail_job(
                job_id,
                lease_token,
                error=str(exc),
                retry_delay_sec=None,
                mark_item_failed=True,
                now=self._clock(),
            )
            return True
        except (SourceRiskControlError, NetGuardError, Exception) as exc:
            retry_delay = (
                JOB_RETRY_BASE_SEC * (2 ** max(0, attempts - 1))
                if attempts < MAX_JOB_ATTEMPTS
                else None
            )
            await self._db.fail_job(
                job_id,
                lease_token,
                error=str(exc),
                retry_delay_sec=retry_delay,
                mark_item_failed=(retry_delay is None),
                now=self._clock(),
            )
            return True
        finally:
            self._active_item_ids.discard(item_id)

    async def _try_extract_quality_subtitles(
        self, raw: RawContentItem
    ) -> tuple[list[TranscriptSegment], str] | None:
        for asset in raw.subtitles:
            content = asset.content
            if content is None and asset.url:
                try:
                    content = await self._subtitle_fetcher(asset.url, raw.headers)
                except Exception as exc:
                    log.warning("pipeline.subtitle_fetch_failed", error=repr(exc))
                    continue
            if not content or not content.strip():
                continue
            duration_ms = round(raw.duration_sec * 1000) if raw.duration_sec > 0 else None
            segments = parse_subtitles(content, fmt=asset.format, duration_ms=duration_ms)
            quality = evaluate_subtitle_quality(
                segments, duration_sec=raw.duration_sec if raw.duration_sec > 0 else None
            )
            if quality.ok:
                tag = "subtitle_auto" if asset.is_auto else "subtitle"
                return segments, f"{tag}:{asset.language}"
            log.info(
                "pipeline.subtitle_rejected_quality_gate",
                platform=raw.platform,
                content_id=raw.content_id,
                reason=quality.reason,
            )
        return None

    async def _cache_images_best_effort(
        self,
        item_id: int,
        image_urls: Sequence[str],
        headers: Mapping[str, str],
        *,
        role: str | None = None,
    ) -> None:
        total_images = len(image_urls)
        for idx, img_url in enumerate(image_urls[:MAX_FRAMES_PER_CALL]):
            dest = self._settings.cache_dir / f"item_{item_id}_img_{idx}.img"
            try:
                dl = await self._media_downloader(img_url, dest, MAX_IMAGE_BYTES, headers)
                meta_json: dict[str, Any] = {
                    "dev": dl.dev,
                    "ino": dl.ino,
                    "timestamp_ms": idx * 1000,
                    "image_index": idx,
                    "total_images": total_images,
                }
                if role is not None:
                    meta_json["role"] = role
                await self._db.upsert_asset(
                    item_id=item_id,
                    kind="image",
                    path=str(dl.path),
                    size_bytes=dl.size_bytes,
                    sha256=dl.sha256,
                    meta_json=meta_json,
                    now=self._clock(),
                )
            except Exception as exc:
                log.debug("pipeline.image_cache_skipped", item_id=item_id, error=repr(exc))

    async def _cache_sprite_best_effort(self, item_id: int, raw: RawContentItem) -> None:
        if raw.sprite is None:
            return
        headers = {**raw.headers, **raw.sprite.headers}
        all_urls = raw.sprite.image_urls
        selected_indices = _select_sprite_sheet_indices(len(all_urls), MAX_SPRITE_SHEETS)
        all_index_sec = [ms // 1000 for ms in raw.sprite.timestamps_ms]
        per_sheet = raw.sprite.cols * raw.sprite.rows
        if len(selected_indices) == len(all_urls) or not all_index_sec or per_sheet <= 0:
            remapped_index_sec = all_index_sec
        else:
            remapped_index_sec = []
            for pos, orig_idx in enumerate(selected_indices):
                start = orig_idx * per_sheet
                block = all_index_sec[start : start + per_sheet]
                if not block:
                    break
                if pos < len(selected_indices) - 1 and len(block) < per_sheet:
                    block = [*block, *([block[-1]] * (per_sheet - len(block)))]
                remapped_index_sec.extend(block)

        for new_idx, orig_idx in enumerate(selected_indices):
            sprite_url = all_urls[orig_idx]
            dest = self._settings.cache_dir / f"item_{item_id}_sprite_{new_idx}.jpg"
            try:
                dl = await self._media_downloader(sprite_url, dest, MAX_IMAGE_BYTES, headers)
                await self._db.upsert_asset(
                    item_id=item_id,
                    kind="sprite",
                    path=str(dl.path),
                    size_bytes=dl.size_bytes,
                    sha256=dl.sha256,
                    meta_json={
                        "dev": dl.dev,
                        "ino": dl.ino,
                        "sheet_index": new_idx,
                        "source_sheet_index": orig_idx,
                        "img_x_len": raw.sprite.cols,
                        "img_y_len": raw.sprite.rows,
                        "img_x_size": raw.sprite.frame_width,
                        "img_y_size": raw.sprite.frame_height,
                        "index_sec": remapped_index_sec,
                    },
                    now=self._clock(),
                )
            except Exception as exc:
                log.debug("pipeline.sprite_cache_skipped", item_id=item_id, error=repr(exc))

    # ------------------------------------------------------------------
    # Stage 2: Slow Lane (Local ASR with Priority-0 Preemption & Thermal Guard)
    # ------------------------------------------------------------------

    async def _thermal_guard_for_background(self, priority: int) -> None:
        """Pause background priority=1 ASR when N100/N200 CPU temp exceeds 85°C."""
        if priority != 1:
            return
        temp_mc = self._thermal_reader()
        if temp_mc is None or temp_mc <= self._settings.thermal_limit_mc:
            return
        log.warning(
            "pipeline.thermal_guard_pause",
            temp_mc=temp_mc,
            limit_mc=self._settings.thermal_limit_mc,
            cooldown_sec=self._settings.thermal_cooldown_sec,
        )
        # Clear any stale urgent signal so cooldown is only interrupted by a REAL queued urgent job.
        if not await self._db.has_pending_urgent_job(stage="transcribe", now=self._clock()):
            self._urgent_asr_event.clear()

        remaining = float(self._settings.thermal_cooldown_sec)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + remaining
        while remaining > 0 and not self._stop_event.is_set():
            if await self._db.has_pending_urgent_job(stage="transcribe", now=self._clock()):
                return
            self._urgent_asr_event.clear()
            stop_task = asyncio.create_task(self._stop_event.wait())
            urgent_task = asyncio.create_task(self._urgent_asr_event.wait())
            try:
                done, _ = await asyncio.wait(
                    {stop_task, urgent_task},
                    timeout=remaining,
                    return_when=asyncio.FIRST_COMPLETED,
                )
            finally:
                for task in (stop_task, urgent_task):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(stop_task, urgent_task, return_exceptions=True)

            if self._stop_event.is_set() or not done:
                return
            if await self._db.has_pending_urgent_job(stage="transcribe", now=self._clock()):
                return
            remaining = deadline - loop.time()

    async def process_one_transcribe(self) -> bool:
        """Claim and execute one ``transcribe`` job with preemption & 100%-complete gate."""
        t_now = self._clock()
        job = await self._db.claim_next_job(
            stages=("transcribe",),
            lease_sec=float(self._settings.lease_duration_sec),
            now=t_now,
        )
        if job is None:
            self._urgent_asr_event.clear()
            return False

        job_id = int(job["id"])
        lease_token = int(job["lease_token"])
        item_id = int(job["item_id"])
        job_priority = int(job["priority"])
        attempts = int(job["attempts"])

        # Clear urgent signal if we just claimed the last queued urgent transcribe job.
        if job_priority == 0 and not await self._db.has_pending_urgent_job(
            stage="transcribe", now=t_now
        ):
            self._urgent_asr_event.clear()

        item = await self._db.get_item(item_id)
        if item is None:
            await self._db.fail_job(
                job_id, lease_token, error="item_missing", mark_item_failed=False, now=t_now
            )
            return True

        self._active_item_ids.add(item_id)
        timing = _load_json_dict(item.get("timing_json"))
        timing.setdefault("t0_ingested", float(item.get("created_at") or t_now))
        timing.setdefault("t2_asr_started", t_now)
        timing["lane"] = "asr"

        checkpoint: TranscriptionCheckpoint | None = None
        if job.get("checkpoint_json"):
            try:
                checkpoint = TranscriptionCheckpoint.from_json(str(job["checkpoint_json"]))
            except (ValueError, KeyError, TypeError) as exc:
                log.warning("pipeline.invalid_checkpoint_reset", job_id=job_id, error=repr(exc))
                checkpoint = None

        async def _should_yield() -> bool:
            if job_priority == 0:
                return False
            has_urgent = await self._db.has_pending_urgent_job(
                stage="transcribe", now=self._clock()
            )
            if not has_urgent:
                self._urgent_asr_event.clear()
            return has_urgent

        async def _on_chunk_done(ckpt: TranscriptionCheckpoint) -> None:
            ok = await self._db.update_job_checkpoint(
                job_id,
                lease_token,
                ckpt.to_dict(),
                lease_sec=float(self._settings.lease_duration_sec),
                now=self._clock(),
            )
            if not ok:
                raise LeaseConflictError(
                    f"Transcribe job {job_id} lost lease_token {lease_token} during chunk checkpoint"
                )
            await self._thermal_guard_for_background(job_priority)

        try:
            await self._thermal_guard_for_background(job_priority)
            if job_priority == 1 and await _should_yield():
                raise PreemptedError(
                    checkpoint
                    or TranscriptionCheckpoint(
                        next_chunk_index=0,
                        total_chunks=0,
                        duration_ms=round(float(item.get("duration_sec") or 0.0) * 1000),
                        completed_segments=(),
                    )
                )

            if self._transcribe_job_fn is not None:
                segments = await self._transcribe_job_fn(
                    job, item, checkpoint, _should_yield, _on_chunk_done
                )
            else:
                segments = await self._run_local_asr_for_item(
                    item_id=item_id,
                    checkpoint=checkpoint,
                    should_yield=_should_yield,
                    on_chunk_done=_on_chunk_done,
                )

            # Invariant I10: reached ONLY when 100% of audio chunks have completed!
            t_asr_done = self._clock()
            timing["t2_asr_done"] = t_asr_done
            timing["t2_ms"] = round((t_asr_done - float(timing["t2_asr_started"])) * 1000)
            full_text = segments_to_full_text(segments)
            await self._finalize_item(
                job_id=job_id,
                lease_token=lease_token,
                item=item,
                segments=segments,
                full_text=full_text,
                transcript_source="asr:sensevoice",
                platform_summary=item.get("platform_summary"),
                duration_sec=item.get("duration_sec"),
                timing=timing,
            )
            return True

        except PreemptedError as exc:
            timing["preempted_count"] = int(timing.get("preempted_count", 0)) + 1
            t_preempt = self._clock()
            requeued = await self._db.requeue_job_for_preemption(
                job_id,
                lease_token,
                exc.checkpoint.to_dict(),
                next_run_at=t_preempt,
                now=t_preempt,
            )
            if requeued:
                await self._db.update_item_status(
                    item_id,
                    status="processing",
                    timing_json=timing,
                    now=t_preempt,
                )
                log.info(
                    "pipeline.asr_preempted",
                    job_id=job_id,
                    item_id=item_id,
                    next_chunk=exc.checkpoint.next_chunk_index,
                    total_chunks=exc.checkpoint.total_chunks,
                )
            self.wake_asr_lane()
            return True
        except LeaseConflictError:
            log.warning("pipeline.asr_lease_conflict", job_id=job_id, item_id=item_id)
            return True
        except Exception as exc:
            retry_delay = (
                JOB_RETRY_BASE_SEC * (2 ** max(0, attempts - 1))
                if attempts < MAX_JOB_ATTEMPTS
                else None
            )
            await self._db.fail_job(
                job_id,
                lease_token,
                error=str(exc),
                retry_delay_sec=retry_delay,
                mark_item_failed=(retry_delay is None),
                now=self._clock(),
            )
            return True
        finally:
            self._active_item_ids.discard(item_id)
            await enforce_media_cache_lru(
                self._db,
                self._settings.media_cache_max_bytes,
                protect_item_ids=set(self._active_item_ids),
            )

    async def _run_local_asr_for_item(
        self,
        *,
        item_id: int,
        checkpoint: TranscriptionCheckpoint | None,
        should_yield: Callable[[], Awaitable[bool]],
        on_chunk_done: Callable[[TranscriptionCheckpoint], Awaitable[None]],
    ) -> list[TranscriptSegment]:
        assets = await self._db.list_assets(item_id=item_id)
        media_asset = next((a for a in assets if a["kind"] == "audio"), None) or next(
            (a for a in assets if a["kind"] == "video"), None
        )
        if media_asset is None:
            raise FileNotFoundError(f"No cached audio/video asset found for item {item_id}")

        path = Path(str(media_asset["path"]))
        meta = _load_json_dict(media_asset.get("meta_json"))
        expected_meta = VerifiedFileMeta(
            dev=int(meta["dev"]) if "dev" in meta else stat_local_file(path).dev,
            ino=int(meta["ino"]) if "ino" in meta else stat_local_file(path).ino,
            size=int(media_asset["size_bytes"]),
            sha256=str(media_asset["sha256"]),
        )
        await self._db.touch_asset(int(media_asset["id"]), now=self._clock())
        return await self._transcriber.transcribe_audio_file(
            path,
            expected_meta=expected_meta,
            checkpoint=checkpoint,
            should_yield=should_yield,
            on_chunk_done=on_chunk_done,
        )

    # ------------------------------------------------------------------
    # Single-Transaction Finalization (Pre-filter + Outbox Atomicity I7/I8/I10)
    # ------------------------------------------------------------------

    async def _collect_existing_text_hashes(self, *, exclude_item_id: int) -> set[str]:
        ready_items = await self._db.list_items(status="ready", limit=500)
        hashes: set[str] = set()
        for row in ready_items:
            if int(row["id"]) == exclude_item_id:
                continue
            fp = compute_text_fingerprint(str(row.get("full_text") or ""))
            if fp is not None:
                hashes.add(fp)
        return hashes

    async def _finalize_item(
        self,
        *,
        job_id: int,
        lease_token: int,
        item: dict[str, Any],
        segments: Sequence[TranscriptSegment],
        full_text: str,
        transcript_source: str,
        platform_summary: str | None,
        duration_sec: float | None,
        timing: dict[str, Any],
    ) -> dict[str, Any]:
        item_id = int(item["id"])
        source_type = str(item["source_type"])
        t_ready = self._clock()
        timing["t3_ready_at"] = t_ready
        timing["t3_total_ms"] = round((t_ready - float(timing.get("t0_ingested", t_ready))) * 1000)

        seg_dicts = [seg.to_dict() for seg in segments]

        # Local zero-cost pre-filter applies ONLY to collection items; shares always bypass.
        existing_hashes = (
            await self._collect_existing_text_hashes(exclude_item_id=item_id)
            if source_type == "collection"
            else None
        )
        decision = evaluate_prefilter(
            source_type=source_type,
            full_text=full_text,
            title=str(item.get("title") or ""),
            duration_sec=duration_sec,
            content_kind=str(item.get("content_kind") or "video"),
            existing_text_hashes=existing_hashes,
        )
        if not decision.passed:
            result = await self._db.complete_job_filtered(
                job_id=job_id,
                lease_token=lease_token,
                item_id=item_id,
                segments=seg_dicts,
                full_text=full_text,
                transcript_source=transcript_source,
                filter_reason=decision.reason or "filtered",
                platform_summary=platform_summary,
                duration_sec=duration_sec,
                timing_json=timing,
                now=t_ready,
            )
            log.info(
                "pipeline.item_filtered",
                item_id=item_id,
                reason=decision.reason,
            )
            return result

        # Single atomic BEGIN IMMEDIATE commit: segments + items.status='ready' + mcp_outbox + job done.
        event_id = f"evt_{uuid4().hex}"
        item_snapshot = {
            **item,
            "full_text": full_text,
            "transcript_source": transcript_source,
            "platform_summary": platform_summary,
            "duration_sec": duration_sec,
            "timing": timing,
        }
        payload = build_item_ready_payload(event_id, item_snapshot, now=t_ready)
        commit_result = await self._db.complete_item_and_enqueue_outbox(
            job_id=job_id,
            lease_token=lease_token,
            item_id=item_id,
            segments=seg_dicts,
            full_text=full_text,
            transcript_source=transcript_source,
            event_id=event_id,
            payload_json=payload,
            platform_summary=platform_summary,
            duration_sec=duration_sec,
            timing_json=timing,
            now=t_ready,
        )
        if self._delivery_worker is not None:
            self._delivery_worker.wake()
        log.info(
            "pipeline.item_ready",
            item_id=item_id,
            lane=timing.get("lane"),
            t3_total_ms=timing["t3_total_ms"],
            outbox_count=commit_result["outbox_count"],
        )
        return commit_result


__all__ = [
    "DEFAULT_THERMAL_GLOB",
    "IngestResult",
    "MediaDownloader",
    "Pipeline",
    "PipelineFrameProvider",
    "SubtitleFetcher",
    "TranscribeJobFn",
    "default_adapters",
    "enforce_media_cache_lru",
    "read_cpu_temp_mc",
]
