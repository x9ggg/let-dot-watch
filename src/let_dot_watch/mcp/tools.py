"""The 5 lean MCP tools exposed by let-dot-watch.

1. ``list_recent(platform?, limit=20)``
2. ``get_item(item_id, include_transcript=True, preview_frames=3)``
3. ``get_transcript(item_id, start_ms?, end_ms?, offset=0, limit=100, format="json"|"markdown")``
4. ``get_frames(item_id, timestamps_ms[]?)`` (duration-scaled 3-16 frames / up to 16 note images, <= 1280px JPEG ``ImageContent``)
5. ``search_library(query, platform?, limit=20)``
"""

from __future__ import annotations

import base64
import io
import json
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from fractions import Fraction
from typing import Annotated, Any, Final, Literal

from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, ImageContent, TextContent
from PIL import Image
from pydantic import Field

from let_dot_watch.db import Database
from let_dot_watch.media.frames import (
    IMAGE_FIRST_CONTENT_KINDS,
    MAX_FRAME_RESPONSE_BYTES,
    MAX_FRAMES_PER_CALL,
    MAX_IMAGE_EDGE,
    auto_frame_count,
    item_duration_ms,
    manual_frame_limit,
)

VALID_PLATFORMS: Final[frozenset[str]] = frozenset({"youtube", "bilibili", "xhs", "douyin"})
MAX_PREVIEW_FRAMES: Final[int] = 3
MAX_FRAME_EDGE_PX: Final[int] = MAX_IMAGE_EDGE
GET_ITEM_INLINE_TRANSCRIPT_BYTES: Final[int] = 16 * 1024

TOOL_NAMES: Final[tuple[str, ...]] = (
    "list_recent",
    "get_item",
    "get_transcript",
    "get_frames",
    "search_library",
)


@dataclass(frozen=True, slots=True)
class EncodedFrame:
    """Single normalized JPEG frame ready for MCP ``ImageContent`` emission."""

    timestamp_ms: int
    jpeg_bytes: bytes
    width: int
    height: int
    source: str = "cache"
    image_index: int | None = None


class FrameBatch(list[EncodedFrame]):
    """``list[EncodedFrame]`` carrying optional truncation and gallery inventory telemetry."""

    def __init__(
        self,
        items: Sequence[EncodedFrame] = (),
        *,
        truncation_reason: str | None = None,
        total_available: int | None = None,
    ) -> None:
        super().__init__(items)
        self.truncation_reason = truncation_reason
        self.total_available = total_available


FrameProvider = Callable[
    [dict[str, Any], list[int] | None, int],
    Awaitable[list[EncodedFrame]],
]


@dataclass(slots=True)
class ToolContext:
    """Dependencies injected into :class:`LetDotWatchToolSet`."""

    db: Database
    frame_provider: FrameProvider | None = None
    max_frame_response_bytes: int = MAX_FRAME_RESPONSE_BYTES


def _coerce_item_id(item_id: int | str) -> int:
    if isinstance(item_id, bool):
        raise ToolError("item_id must be a positive integer")
    if isinstance(item_id, int):
        parsed = item_id
    elif isinstance(item_id, str) and item_id.strip().isdigit():
        parsed = int(item_id.strip())
    else:
        raise ToolError(f"invalid item_id: {item_id!r}")
    if parsed <= 0:
        raise ToolError("item_id must be positive")
    return parsed


def _parse_json_obj(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if isinstance(loaded, dict):
            return loaded
    return None


def _format_ms(ms: int) -> str:
    total_sec = max(0, ms) // 1000
    hours, rem = divmod(total_sec, 3600)
    minutes, seconds = divmod(rem, 60)
    if hours > 0:
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"
    return f"{minutes:02d}:{seconds:02d}"


def normalize_jpeg_frame(
    raw_bytes: bytes,
    *,
    max_edge: int = MAX_FRAME_EDGE_PX,
    quality: int = 85,
) -> tuple[bytes, int, int]:
    """Ensure image bytes are JPEG with longest side <= ``max_edge`` pixels."""
    with Image.open(io.BytesIO(raw_bytes)) as img:
        rgb = img.convert("RGB")
        width, height = rgb.size
        longest = max(width, height)
        if longest > max_edge:
            scale = max_edge / float(longest)
            new_size = (max(1, round(width * scale)), max(1, round(height * scale)))
            rgb = rgb.resize(new_size, Image.Resampling.LANCZOS)
            width, height = rgb.size
        buf = io.BytesIO()
        rgb.save(buf, format="JPEG", quality=quality, optimize=True)
        return buf.getvalue(), width, height


def _select_even_indices(total: int, keep: int) -> list[int]:
    """Select ``keep`` evenly spaced indices across ``0..total-1`` using exact rational math."""
    if keep <= 0 or total <= 0:
        return []
    if keep >= total:
        return list(range(total))
    if keep == 1:
        return [total // 2]
    indices: list[int] = []
    for i in range(keep):
        idx = int(Fraction(i * (total - 1), keep - 1))
        if not indices or idx != indices[-1]:
            indices.append(idx)
    return indices


def _encode_frames_within_budget(
    frames: Sequence[EncodedFrame],
    *,
    max_response_bytes: int,
    is_manual: bool,
) -> tuple[list[tuple[EncodedFrame, str, int, int]], bool]:
    """Encode frames to Base64 JPEG within ``max_response_bytes``, recompressing before thinning."""
    if not frames:
        return [], False

    def _encode_all(edge: int, quality: int) -> list[tuple[EncodedFrame, str, int, int]]:
        encoded: list[tuple[EncodedFrame, str, int, int]] = []
        for frame in frames:
            jpeg_bytes, width, height = normalize_jpeg_frame(
                frame.jpeg_bytes,
                max_edge=edge,
                quality=quality,
            )
            b64 = base64.b64encode(jpeg_bytes).decode("ascii")
            encoded.append((frame, b64, width, height))
        return encoded

    candidates = _encode_all(MAX_FRAME_EDGE_PX, 85)
    if max_response_bytes <= 0 or sum(len(item[1]) for item in candidates) <= max_response_bytes:
        return candidates, False

    for edge, quality in ((MAX_FRAME_EDGE_PX, 70), (min(960, MAX_FRAME_EDGE_PX), 65)):
        candidates = _encode_all(edge, quality)
        if sum(len(item[1]) for item in candidates) <= max_response_bytes:
            return candidates, False

    if len(candidates) <= 1:
        return candidates, False

    if is_manual:
        kept: list[tuple[EncodedFrame, str, int, int]] = []
        used = 0
        for item in candidates:
            item_len = len(item[1])
            if kept and used + item_len > max_response_bytes:
                break
            kept.append(item)
            used += item_len
        return kept, len(kept) < len(candidates)

    for keep in range(len(candidates) - 1, 0, -1):
        idxs = _select_even_indices(len(candidates), keep)
        subset = [candidates[idx] for idx in idxs]
        if sum(len(item[1]) for item in subset) <= max_response_bytes:
            return subset, True

    return [candidates[len(candidates) // 2]], True


def _item_summary(row: dict[str, Any]) -> dict[str, Any]:
    timing_obj = _parse_json_obj(row.get("timing_json"))
    out: dict[str, Any] = {
        "item_id": int(row["id"]),
        "platform": row["platform"],
        "content_id": row["content_id"],
        "part_id": row.get("part_id", "1"),
        "content_kind": row.get("content_kind", "video"),
        "source_type": row.get("source_type", "share"),
        "priority": int(row.get("priority", 0)),
        "title": row.get("title", ""),
        "author": row.get("author", ""),
        "url": row.get("url", ""),
        "duration_sec": row.get("duration_sec"),
        "transcript_source": row.get("transcript_source"),
        "status": row["status"],
        "filter_reason": row.get("filter_reason"),
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }
    if timing_obj is not None:
        out["timing"] = timing_obj
    if row.get("platform_summary"):
        out["platform_summary"] = row["platform_summary"]
    return out


class LetDotWatchToolSet:
    """Implementation of all 5 lean MCP tools."""

    def __init__(self, ctx: ToolContext) -> None:
        self._ctx = ctx

    async def list_recent(
        self,
        platform: Annotated[
            str | None,
            Field(description="Optional platform: youtube, bilibili, xhs, or douyin."),
        ] = None,
        limit: Annotated[
            int,
            Field(ge=1, le=100, description="Maximum items to return (default 20, max 100)."),
        ] = 20,
    ) -> dict[str, Any]:
        """List recently processed videos and notes with metadata and status."""
        if platform is not None and platform not in VALID_PLATFORMS:
            raise ToolError(f"unsupported platform {platform!r}; expected one of {sorted(VALID_PLATFORMS)}")
        bounded_limit = max(1, min(int(limit), 100))

        rows = await self._ctx.db.list_items(
            platform=platform,
            limit=bounded_limit,
        )
        items = [_item_summary(row) for row in rows]
        return {"count": len(items), "items": items}

    async def get_item(
        self,
        item_id: Annotated[int | str, Field(description="Numeric item ID.")],
        include_transcript: Annotated[
            bool,
            Field(description="Include complete transcript (with pagination hint if long)."),
        ] = True,
        preview_frames: Annotated[
            int,
            Field(ge=0, le=3, description="Number of preview JPEG frames to bundle (0-3)."),
        ] = 3,
    ) -> CallToolResult:
        """Single-roundtrip bundle returning metadata, transcript, and up to 3 preview frames."""
        iid = _coerce_item_id(item_id)
        row = await self._ctx.db.get_item(iid)
        if row is None:
            raise ToolError(f"item {iid} not found")

        bundle = _item_summary(row)

        if include_transcript:
            total_segments = await self._ctx.db.count_segments(iid)
            segments = await self._ctx.db.get_segments(iid, offset=0, limit=max(1, total_segments))
            full_text = str(row.get("full_text") or "")
            if not full_text and segments:
                full_text = "\n".join(str(seg["text"]) for seg in segments)

            encoded_len = len(full_text.encode("utf-8"))
            if encoded_len <= GET_ITEM_INLINE_TRANSCRIPT_BYTES:
                bundle["transcript"] = {
                    "text": full_text,
                    "segments": segments,
                    "truncated": False,
                    "total_segments": len(segments),
                    "total_chars": len(full_text),
                }
            else:
                kept_segments: list[dict[str, Any]] = []
                byte_budget = 0
                for seg in segments:
                    seg_bytes = len(str(seg["text"]).encode("utf-8")) + 1
                    if kept_segments and byte_budget + seg_bytes > GET_ITEM_INLINE_TRANSCRIPT_BYTES:
                        break
                    kept_segments.append(seg)
                    byte_budget += seg_bytes
                snippet = (
                    "\n".join(str(s["text"]) for s in kept_segments)
                    if kept_segments
                    else full_text.encode("utf-8")[:GET_ITEM_INLINE_TRANSCRIPT_BYTES].decode(
                        "utf-8", errors="ignore"
                    )
                )
                bundle["transcript"] = {
                    "text": snippet,
                    "segments": kept_segments,
                    "truncated": True,
                    "returned_segments": len(kept_segments),
                    "total_segments": len(segments),
                    "total_chars": len(full_text),
                    "next_offset": len(kept_segments),
                    "pagination_hint": (
                        f"Transcript truncated to <=16 KiB ({len(kept_segments)}/{len(segments)} segments). "
                        f"Call get_transcript(item_id={iid}, offset={len(kept_segments)}) to read more."
                    ),
                }

        frame_limit = max(0, min(int(preview_frames), MAX_PREVIEW_FRAMES))
        image_blocks: list[ImageContent] = []
        frame_meta: list[dict[str, Any]] = []
        if frame_limit > 0 and self._ctx.frame_provider is not None:
            try:
                frames = await self._ctx.frame_provider(row, None, frame_limit)
            except Exception:
                frames = []
            for frame in frames[:frame_limit]:
                jpeg_bytes, width, height = normalize_jpeg_frame(frame.jpeg_bytes)
                b64 = base64.b64encode(jpeg_bytes).decode("ascii")
                content_index = len(image_blocks) + 1
                image_blocks.append(
                    ImageContent(type="image", data=b64, mime_type="image/jpeg")
                )
                frame_meta.append(
                    {
                        "timestamp_ms": int(frame.timestamp_ms),
                        "width": width,
                        "height": height,
                        "source": frame.source,
                        "content_index": content_index,
                    }
                )
        bundle["preview_frames"] = frame_meta

        return CallToolResult(
            content=[
                TextContent(type="text", text=json.dumps(bundle, ensure_ascii=False)),
                *image_blocks,
            ],
            structured_content=bundle,
        )

    async def get_transcript(
        self,
        item_id: Annotated[int | str, Field(description="Numeric item ID.")],
        start_ms: Annotated[int | None, Field(ge=0, description="Optional window start in ms.")] = None,
        end_ms: Annotated[int | None, Field(ge=0, description="Optional window end in ms.")] = None,
        offset: Annotated[int, Field(ge=0, description="Pagination offset in segments.")] = 0,
        limit: Annotated[int, Field(ge=1, le=500, description="Max segments per page.")] = 100,
        format: Annotated[
            Literal["json", "markdown"],
            Field(description="Output format: 'json' or timestamped 'markdown'."),
        ] = "json",
    ) -> dict[str, Any]:
        """Read complete timestamped transcript segments by time window or pagination."""
        iid = _coerce_item_id(item_id)
        if start_ms is not None and end_ms is not None and start_ms > end_ms:
            raise ToolError("start_ms must be <= end_ms")
        if offset < 0:
            raise ToolError("offset must be >= 0")
        if format not in ("json", "markdown"):
            raise ToolError("format must be 'json' or 'markdown'")

        row = await self._ctx.db.get_item(iid)
        if row is None:
            raise ToolError(f"item {iid} not found")

        total_in_item = await self._ctx.db.count_segments(iid)
        all_filtered = await self._ctx.db.get_segments(
            iid,
            start_ms=start_ms,
            end_ms=end_ms,
            offset=0,
            limit=max(1, total_in_item),
        )
        bounded_limit = max(1, min(int(limit), 500))
        page_segments = all_filtered[offset : offset + bounded_limit]
        has_more = (offset + len(page_segments)) < len(all_filtered)

        result: dict[str, Any] = {
            "item_id": iid,
            "title": row.get("title", ""),
            "transcript_source": row.get("transcript_source"),
            "format": format,
            "page": {
                "offset": offset,
                "limit": bounded_limit,
                "returned": len(page_segments),
                "total": len(all_filtered),
                "has_more": has_more,
                "next_offset": offset + len(page_segments) if has_more else None,
            },
        }
        if format == "markdown":
            lines = [
                f"- `[{_format_ms(int(seg['start_ms']))}]` {seg['text']}"
                for seg in page_segments
            ]
            if not lines and offset == 0 and row.get("full_text"):
                lines = [str(row["full_text"])]
            result["markdown"] = "\n".join(lines)
        else:
            result["segments"] = page_segments
            if not page_segments and offset == 0 and row.get("full_text"):
                result["text"] = str(row["full_text"])
            else:
                result["text"] = "\n".join(str(seg["text"]) for seg in page_segments)
        return result

    async def get_frames(
        self,
        item_id: Annotated[int | str, Field(description="Numeric item ID.")],
        timestamps_ms: Annotated[
            list[int] | None,
            Field(
                max_length=MAX_FRAMES_PER_CALL,
                description=(
                    "Optional playback timestamps in milliseconds. Allowed count scales with video "
                    "duration (6-16 for videos; up to 16 for image notes). Omit for auto-selected "
                    "frames (3-16 for videos based on duration; up to 16 original images for notes)."
                ),
            ),
        ] = None,
    ) -> CallToolResult:
        """Return duration-scaled (3-16) normalized <=1280px JPEG frames as MCP ImageContent."""
        iid = _coerce_item_id(item_id)
        if timestamps_ms is not None:
            if len(timestamps_ms) > MAX_FRAMES_PER_CALL:
                raise ToolError(f"timestamps_ms accepts at most {MAX_FRAMES_PER_CALL} timestamps")
            if any(isinstance(ts, bool) or ts < 0 for ts in timestamps_ms):
                raise ToolError("timestamps_ms must contain non-negative integers")

        row = await self._ctx.db.get_item(iid)
        if row is None:
            raise ToolError(f"item {iid} not found")

        if self._ctx.frame_provider is None:
            raise ToolError("frame extraction provider is not configured")

        content_kind = str(row.get("content_kind") or "video").strip().lower()
        is_image_first = content_kind in IMAGE_FIRST_CONTENT_KINDS
        dur_ms = item_duration_ms(row)
        is_manual = timestamps_ms is not None

        if is_image_first:
            auto_target = MAX_FRAMES_PER_CALL
            max_timestamps = MAX_FRAMES_PER_CALL
        else:
            auto_target = auto_frame_count(dur_ms)
            max_timestamps = manual_frame_limit(dur_ms)

        if timestamps_ms is not None:
            if len(timestamps_ms) > max_timestamps:
                raise ToolError(
                    f"timestamps_ms accepts at most {max_timestamps} timestamps for this item "
                    f"(global max {MAX_FRAMES_PER_CALL})"
                )
            request_limit = len(timestamps_ms)
        else:
            request_limit = auto_target

        frames = await self._ctx.frame_provider(row, timestamps_ms, request_limit)
        provider_reason = getattr(frames, "truncation_reason", None)
        total_available = getattr(frames, "total_available", None)
        capped_frames = list(frames[:request_limit])

        encoded_items, size_truncated = _encode_frames_within_budget(
            capped_frames,
            max_response_bytes=self._ctx.max_frame_response_bytes,
            is_manual=is_manual,
        )

        image_blocks: list[ImageContent] = []
        frame_meta: list[dict[str, Any]] = []
        for frame, b64, width, height in encoded_items:
            content_index = len(image_blocks) + 1
            image_blocks.append(ImageContent(type="image", data=b64, mime_type="image/jpeg"))
            entry: dict[str, Any] = {
                "timestamp_ms": int(frame.timestamp_ms),
                "width": width,
                "height": height,
                "source": frame.source,
                "content_index": content_index,
            }
            if frame.image_index is not None:
                entry["image_index"] = int(frame.image_index)
            frame_meta.append(entry)

        if is_manual:
            target_count = len(timestamps_ms) if timestamps_ms is not None else 0
        elif is_image_first:
            target_count = (
                min(int(total_available), MAX_FRAMES_PER_CALL)
                if isinstance(total_available, int) and total_available >= 0
                else len(capped_frames)
            )
        else:
            target_count = auto_target

        truncation_reason: str | None = None
        if size_truncated:
            truncation_reason = "response_size_limit"
        elif isinstance(provider_reason, str) and provider_reason:
            truncation_reason = provider_reason
        elif len(frame_meta) < target_count:
            truncation_reason = "insufficient_assets"

        payload: dict[str, Any] = {
            "item_id": iid,
            "duration_ms": dur_ms,
            "selection_mode": "manual" if is_manual else "auto",
            "target_count": target_count,
            "max_timestamps": max_timestamps,
            "global_max_frames": MAX_FRAMES_PER_CALL,
            "count": len(frame_meta),
            "truncated": truncation_reason is not None,
            "truncation_reason": truncation_reason,
            "frames": frame_meta,
        }
        if is_image_first and isinstance(total_available, int) and total_available >= 0:
            payload["total_images"] = total_available

        return CallToolResult(
            content=[
                TextContent(type="text", text=json.dumps(payload, ensure_ascii=False)),
                *image_blocks,
            ],
            structured_content=payload,
        )

    async def search_library(
        self,
        query: Annotated[str, Field(min_length=1, max_length=200, description="Search query (CJK & Latin).")],
        platform: Annotated[
            str | None,
            Field(description="Optional platform filter: youtube, bilibili, xhs, or douyin."),
        ] = None,
        limit: Annotated[
            int,
            Field(ge=1, le=100, description="Maximum matching hits to return (default 20)."),
        ] = 20,
    ) -> dict[str, Any]:
        """Full-text search across stored transcripts (<3 char CJK LIKE + >=3 char FTS5 trigram)."""
        cleaned = query.strip()
        if not cleaned:
            raise ToolError("query must be non-empty")
        if platform is not None and platform not in VALID_PLATFORMS:
            raise ToolError(f"unsupported platform {platform!r}")
        bounded_limit = max(1, min(int(limit), 100))

        hits = await self._ctx.db.search_segments(
            cleaned,
            platform=platform,
            limit=bounded_limit,
        )
        return {
            "query": cleaned,
            "mode": "like" if len(cleaned) < 3 else "fts5_trigram",
            "count": len(hits),
            "results": hits,
        }


__all__ = [
    "GET_ITEM_INLINE_TRANSCRIPT_BYTES",
    "MAX_FRAMES_PER_CALL",
    "MAX_FRAME_EDGE_PX",
    "MAX_FRAME_RESPONSE_BYTES",
    "MAX_PREVIEW_FRAMES",
    "TOOL_NAMES",
    "VALID_PLATFORMS",
    "EncodedFrame",
    "FrameBatch",
    "FrameProvider",
    "LetDotWatchToolSet",
    "ToolContext",
    "normalize_jpeg_frame",
]
