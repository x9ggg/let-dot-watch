"""Unit & integration tests for duration-scaled get_frames, gallery ordering, and FFmpeg batching."""

from __future__ import annotations

import base64
import hashlib
import io
import os
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from mcp.server.mcpserver.exceptions import ToolError
from PIL import Image

import let_dot_watch.media.frames as frames_mod
from let_dot_watch.config import SecretStore, Settings
from let_dot_watch.db import Database
from let_dot_watch.mcp.tools import EncodedFrame, LetDotWatchToolSet, ToolContext
from let_dot_watch.media.audio import TOCTOUError, find_ffmpeg, stat_local_file
from let_dot_watch.media.frames import (
    DEFAULT_UNKNOWN_FRAMES,
    FRAME_THRESHOLDS_MS,
    MAX_FRAMES_PER_CALL,
    MIN_AUTO_FRAMES,
    MIN_MANUAL_FRAMES,
    auto_frame_count,
    extract_video_frames_ffmpeg,
    item_duration_ms,
    manual_frame_limit,
)
from let_dot_watch.net_guard import DownloadResult, write_bytes_atomic
from let_dot_watch.pipeline import (
    MAX_SPRITE_SHEETS,
    Pipeline,
    PipelineFrameProvider,
)
from let_dot_watch.sources.base import RawContentItem, SpriteSpec


def _solid_jpeg(rgb: tuple[int, int, int], *, size: tuple[int, int] = (160, 90)) -> bytes:
    img = Image.new("RGB", size, rgb)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=90)
    return buf.getvalue()


def _noisy_png(seed: int, *, size: tuple[int, int] = (640, 360)) -> bytes:
    """Create a deterministic high-entropy RGB PNG so JPEG compression noticeably shrinks size."""
    w, h = size
    # Deterministic pseudo-random pixel stream using repeated SHA-256 blocks.
    need = w * h * 3
    chunks: list[bytes] = []
    counter = 0
    total = 0
    while total < need:
        digest = hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        chunks.append(digest)
        total += len(digest)
        counter += 1
    raw = b"".join(chunks)[:need]
    img = Image.frombytes("RGB", size, raw)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _center_rgb(jpeg_bytes: bytes) -> tuple[int, int, int]:
    with Image.open(io.BytesIO(jpeg_bytes)) as img:
        rgb = img.convert("RGB")
        px = rgb.getpixel((rgb.width // 2, rgb.height // 2))
        assert isinstance(px, tuple)
        return (int(px[0]), int(px[1]), int(px[2]))


def _make_sprite_sheet(
    *,
    cols: int,
    rows: int,
    tile_w: int,
    tile_h: int,
    base_rgb: tuple[int, int, int],
) -> bytes:
    sheet = Image.new("RGB", (cols * tile_w, rows * tile_h))
    for idx in range(cols * rows):
        r, c = divmod(idx, cols)
        color = (
            (base_rgb[0] + idx * 7) % 256,
            (base_rgb[1] + idx * 13) % 256,
            (base_rgb[2] + idx * 19) % 256,
        )
        sheet.paste(Image.new("RGB", (tile_w, tile_h), color), (c * tile_w, r * tile_h))
    buf = io.BytesIO()
    sheet.save(buf, format="JPEG", quality=85)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 1. Duration -> Frame Count Curve & Property Invariants
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("duration_ms", "expected_auto", "expected_manual"),
    [
        (None, DEFAULT_UNKNOWN_FRAMES, MIN_MANUAL_FRAMES),
        (0, DEFAULT_UNKNOWN_FRAMES, MIN_MANUAL_FRAMES),
        (-5_000, DEFAULT_UNKNOWN_FRAMES, MIN_MANUAL_FRAMES),
        (30_000, 3, 6),       # 30s
        (59_999, 3, 6),       # 1m - 1ms
        (60_000, 4, 6),       # 1m
        (179_999, 4, 6),      # 3m - 1ms
        (180_000, 5, 6),      # 3m
        (299_999, 5, 6),      # 5m - 1ms
        (300_000, 6, 6),      # 5m
        (479_999, 6, 6),      # 8m - 1ms
        (480_000, 7, 7),      # 8m
        (599_999, 7, 7),      # 10m - 1ms
        (600_000, 8, 8),      # 10m
        (899_999, 8, 8),      # 15m - 1ms
        (900_000, 9, 9),      # 15m
        (1_199_999, 9, 9),    # 20m - 1ms
        (1_200_000, 10, 10),  # 20m
        (1_799_999, 10, 10),  # 30m - 1ms
        (1_800_000, 11, 11),  # 30m
        (2_699_999, 11, 11),  # 45m - 1ms
        (2_700_000, 12, 12),  # 45m
        (3_599_999, 12, 12),  # 60m - 1ms
        (3_600_000, 13, 13),  # 60m
        (5_399_999, 13, 13),  # 90m - 1ms
        (5_400_000, 14, 14),  # 90m
        (7_199_999, 14, 14),  # 120m - 1ms
        (7_200_000, 15, 15),  # 120m
        (10_799_999, 15, 15), # 180m - 1ms
        (10_800_000, 16, 16), # 180m
        (18_000_000, 16, 16), # 300m -> capped at 16
    ],
)
def test_duration_curve_breakpoints(
    duration_ms: int | None,
    expected_auto: int,
    expected_manual: int,
) -> None:
    assert auto_frame_count(duration_ms) == expected_auto
    assert manual_frame_limit(duration_ms) == expected_manual


def test_every_threshold_steps_by_one() -> None:
    for idx, threshold in enumerate(FRAME_THRESHOLDS_MS):
        assert auto_frame_count(threshold - 1) == MIN_AUTO_FRAMES + idx
        assert auto_frame_count(threshold) == min(MAX_FRAMES_PER_CALL, MIN_AUTO_FRAMES + idx + 1)


@settings(max_examples=100, deadline=None)
@given(
    d1=st.integers(min_value=1, max_value=36_000_000),
    d2=st.integers(min_value=1, max_value=36_000_000),
)
def test_prop_duration_frame_counts_monotonic_and_bounded(d1: int, d2: int) -> None:
    lo, hi = (d1, d2) if d1 <= d2 else (d2, d1)
    auto_lo = auto_frame_count(lo)
    auto_hi = auto_frame_count(hi)
    man_lo = manual_frame_limit(lo)
    man_hi = manual_frame_limit(hi)

    assert MIN_AUTO_FRAMES <= auto_lo <= auto_hi <= MAX_FRAMES_PER_CALL
    assert MIN_MANUAL_FRAMES <= man_lo <= man_hi <= MAX_FRAMES_PER_CALL
    assert auto_lo <= man_lo
    assert auto_hi <= man_hi


def test_item_duration_ms_handles_edge_values() -> None:
    assert item_duration_ms({"duration_sec": None}) is None
    assert item_duration_ms({"duration_sec": 0}) is None
    assert item_duration_ms({"duration_sec": -10}) is None
    assert item_duration_ms({"duration_sec": True}) is None
    assert item_duration_ms({"duration_sec": float("nan")}) is None
    assert item_duration_ms({"duration_sec": float("inf")}) is None
    assert item_duration_ms({"duration_sec": "bad"}) is None
    assert item_duration_ms({"duration_sec": 0.0001}) == 1
    assert item_duration_ms({"duration_sec": 600}) == 600_000


# ---------------------------------------------------------------------------
# 2. MCP get_frames Dynamic Scaling, Manual Floor, and Unknown-Duration Sprite
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_frames_scales_with_video_duration_and_manual_floor(tmp_path: Path) -> None:
    cfg = Settings(data_dir=tmp_path / "data")
    cfg.ensure_dirs()
    db = Database(cfg.db_path)
    await db.init()
    try:
        provider = PipelineFrameProvider(db)
        tools = LetDotWatchToolSet(ToolContext(db=db, frame_provider=provider))

        # Helper to create a video item with a 10x10 sprite sheet spanning its duration.
        async def _seed_video(cid: str, duration_sec: float | None, *, platform: str = "bilibili") -> int:
            item = await db.upsert_item(
                platform=platform,
                content_id=cid,
                title=f"Video {cid}",
                url=f"https://example.com/{cid}",
                content_kind="video",
                duration_sec=duration_sec,
                status="ready",
                full_text="Transcript body",
            )
            iid = int(item["id"])
            sheet_bytes = _make_sprite_sheet(
                cols=10, rows=10, tile_w=80, tile_h=45, base_rgb=(40, 80, 120)
            )
            sheet_path = cfg.cache_dir / f"item_{iid}_sprite_0.jpg"
            meta = write_bytes_atomic(sheet_path, sheet_bytes)
            span_sec = int(duration_sec) if duration_sec and duration_sec > 0 else 1000
            index_sec = [round(span_sec * i / 99) for i in range(100)]
            await db.upsert_asset(
                item_id=iid,
                kind="sprite",
                path=str(sheet_path),
                size_bytes=meta.size,
                sha256=meta.sha256,
                meta_json={
                    "dev": meta.dev,
                    "ino": meta.ino,
                    "sheet_index": 0,
                    "img_x_len": 10,
                    "img_y_len": 10,
                    "img_x_size": 80,
                    "img_y_size": 45,
                    "index_sec": index_sec,
                },
            )
            return iid

        short_id = await _seed_video("vid_30s", 30.0)
        mid_id = await _seed_video("vid_10m", 600.0)
        hour_id = await _seed_video("vid_60m", 3600.0)
        long_id = await _seed_video("vid_200m", 12000.0)
        unknown_id = await _seed_video("vid_unknown", None)

        # Auto scaling checks:
        for vid, exp_count, exp_max_ts in (
            (short_id, 3, 6),
            (mid_id, 8, 8),
            (hour_id, 13, 13),
            (long_id, 16, 16),
        ):
            res = await tools.get_frames(vid)
            sc = res.structured_content
            assert sc is not None
            assert sc["selection_mode"] == "auto"
            assert sc["count"] == exp_count
            assert sc["target_count"] == exp_count
            assert sc["max_timestamps"] == exp_max_ts
            assert sc["global_max_frames"] == MAX_FRAMES_PER_CALL
            assert sc["truncated"] is False
            assert sc["truncation_reason"] is None
            assert len([c for c in res.content if c.type == "image"]) == exp_count

        # Unknown duration falls back to 6 frames AND spreads across the full sprite (not 0..1000ms!).
        unk_res = await tools.get_frames(unknown_id)
        unk_sc = unk_res.structured_content
        assert unk_sc is not None
        assert unk_sc["duration_ms"] is None
        assert unk_sc["count"] == DEFAULT_UNKNOWN_FRAMES
        assert unk_sc["target_count"] == DEFAULT_UNKNOWN_FRAMES
        unk_ts = [f["timestamp_ms"] for f in unk_sc["frames"]]
        assert min(unk_ts) < 50_000
        assert max(unk_ts) > 500_000

        # Manual floor = 6 for 30s short video: 6 timestamps allowed, 7 rejected.
        ok_short = await tools.get_frames(
            short_id, timestamps_ms=[2_000, 6_000, 10_000, 15_000, 20_000, 25_000]
        )
        assert ok_short.structured_content is not None
        assert ok_short.structured_content["selection_mode"] == "manual"
        assert ok_short.structured_content["count"] == 6
        with pytest.raises(ToolError, match="at most 6"):
            await tools.get_frames(
                short_id, timestamps_ms=[1_000, 5_000, 9_000, 13_000, 17_000, 21_000, 25_000]
            )

        # Manual dynamic cap for 60m video: 13 allowed, 14 rejected.
        ok_hour = await tools.get_frames(
            hour_id, timestamps_ms=[i * 250_000 for i in range(13)]
        )
        assert ok_hour.structured_content is not None
        assert ok_hour.structured_content["count"] == 13
        with pytest.raises(ToolError, match="at most 13"):
            await tools.get_frames(hour_id, timestamps_ms=[i * 200_000 for i in range(14)])

        # Global cap = 16 for 200m video: 16 allowed, 17 rejected.
        ok_long = await tools.get_frames(
            long_id, timestamps_ms=[i * 700_000 for i in range(16)]
        )
        assert ok_long.structured_content is not None
        assert ok_long.structured_content["count"] == 16
        with pytest.raises(ToolError, match="at most 16"):
            await tools.get_frames(long_id, timestamps_ms=[i * 600_000 for i in range(17)])

        # get_item(preview_frames=3) remains lightweight at <= 3 frames even for a 60m video.
        item_res = await tools.get_item(hour_id, preview_frames=3)
        assert item_res.structured_content is not None
        assert len(item_res.structured_content["preview_frames"]) == 3
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# 3. Response Size Budget (Recompression -> Even Thinning / Prefix Trim)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_frames_response_size_budget_compresses_then_thins(tmp_path: Path) -> None:
    cfg = Settings(data_dir=tmp_path / "data")
    cfg.ensure_dirs()
    db = Database(cfg.db_path)
    await db.init()
    try:
        item = await db.upsert_item(
            platform="youtube",
            content_id="big_vid",
            title="High detail video",
            url="https://youtu.be/big_vid",
            content_kind="video",
            duration_sec=3600.0,  # auto target = 13
            status="ready",
            full_text="Transcript",
        )
        iid = int(item["id"])
        noisy_frames = [
            EncodedFrame(
                timestamp_ms=i * 250_000,
                jpeg_bytes=_noisy_png(i, size=(640, 360)),
                width=640,
                height=360,
                source="ffmpeg_pts",
            )
            for i in range(13)
        ]

        async def _provider(
            _row: dict[str, Any], ts: list[int] | None, limit: int
        ) -> list[EncodedFrame]:
            if ts is not None:
                return noisy_frames[: min(len(ts), limit)]
            return noisy_frames[:limit]

        # Measure full q85 size first.
        unbounded_tools = LetDotWatchToolSet(
            ToolContext(db=db, frame_provider=_provider, max_frame_response_bytes=50 * 1024 * 1024)
        )
        full_res = await unbounded_tools.get_frames(iid)
        full_b64 = sum(len(c.data) for c in full_res.content if c.type == "image")
        assert full_res.structured_content is not None
        assert full_res.structured_content["count"] == 13
        assert full_res.structured_content["truncated"] is False

        # Pass A: budget slightly tighter than q85 -> recompressing keeps all 13 frames!
        recompress_budget = int(full_b64 * 0.72)
        recompress_tools = LetDotWatchToolSet(
            ToolContext(db=db, frame_provider=_provider, max_frame_response_bytes=recompress_budget)
        )
        recomp_res = await recompress_tools.get_frames(iid)
        recomp_b64 = sum(len(c.data) for c in recomp_res.content if c.type == "image")
        assert recomp_res.structured_content is not None
        assert recomp_res.structured_content["count"] == 13
        assert recomp_res.structured_content["truncated"] is False
        assert recomp_b64 <= recompress_budget

        # Pass B (auto): tight budget forces even thinning, keeping first & last timestamps!
        thin_budget = int(full_b64 * 0.22)
        thin_tools = LetDotWatchToolSet(
            ToolContext(db=db, frame_provider=_provider, max_frame_response_bytes=thin_budget)
        )
        thin_res = await thin_tools.get_frames(iid)
        thin_sc = thin_res.structured_content
        assert thin_sc is not None
        assert 2 <= thin_sc["count"] < 13
        assert thin_sc["truncated"] is True
        assert thin_sc["truncation_reason"] == "response_size_limit"
        thin_b64 = sum(len(c.data) for c in thin_res.content if c.type == "image")
        assert thin_b64 <= thin_budget
        returned_ts = [f["timestamp_ms"] for f in thin_sc["frames"]]
        assert returned_ts[0] == 0
        assert returned_ts[-1] == 12 * 250_000

        # Pass B (manual): tight budget keeps prefix within budget & reports response_size_limit.
        man_res = await thin_tools.get_frames(iid, timestamps_ms=[i * 100_000 for i in range(10)])
        man_sc = man_res.structured_content
        assert man_sc is not None
        assert 1 <= man_sc["count"] < 10
        assert man_sc["truncated"] is True
        assert man_sc["truncation_reason"] == "response_size_limit"
        man_b64 = sum(len(c.data) for c in man_res.content if c.type == "image")
        assert man_b64 <= thin_budget
        # Prefix order preserved:
        assert [f["timestamp_ms"] for f in man_sc["frames"]] == [
            i * 250_000 for i in range(man_sc["count"])
        ]
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# 4. Multi-Image Notes (>6 images, LRU-proof Original Ordering, 16-image Cap)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_image_note_caches_up_to_16_and_preserves_order_after_preview_touches(
    tmp_path: Path,
) -> None:
    cfg = Settings(data_dir=tmp_path / "data")
    cfg.ensure_dirs()
    secrets = SecretStore(cfg.secrets_dir)
    secrets.ensure_keys()
    db = Database(cfg.db_path)
    await db.init()

    now = [1_700_000_000.0]

    def _clock() -> float:
        now[0] += 10.0
        return now[0]

    # Distinct solid colors per image index so we can assert exact visual order!
    colors = [(20 + i * 12, 240 - i * 10, (i * 37) % 256) for i in range(18)]
    url_payloads = {f"https://cdn.example.com/img_{i}.jpg": _solid_jpeg(colors[i]) for i in range(18)}

    async def _fake_downloader(
        url: str, dest: Path, _max_bytes: int, _headers: Mapping[str, str]
    ) -> DownloadResult:
        raw = url_payloads[url]
        meta = write_bytes_atomic(dest, raw)
        return DownloadResult(
            path=dest,
            size_bytes=meta.size,
            sha256=meta.sha256,
            resumes=0,
            final_url=url,
            dev=meta.dev,
            ino=meta.ino,
        )

    pipeline = Pipeline(
        cfg,
        db,
        secrets,
        clock=_clock,
        media_downloader=_fake_downloader,
    )
    provider = PipelineFrameProvider(db, clock=_clock)
    tools = LetDotWatchToolSet(ToolContext(db=db, frame_provider=provider))

    try:
        # Case A: 10-image XHS note (> old cap 6, <= new cap 16)
        note10 = await db.upsert_item(
            platform="xhs",
            content_id="note_10",
            title="10-slide XHS note",
            url="https://www.xiaohongshu.com/explore/note_10",
            content_kind="note",
            duration_sec=None,
            status="ready",
            full_text="Note text",
        )
        note10_id = int(note10["id"])
        await pipeline._cache_images_best_effort(
            note10_id,
            [f"https://cdn.example.com/img_{i}.jpg" for i in range(10)],
            {},
        )

        # Calling get_item(preview_frames=3) touches images 0, 1, 2 -> advances their last_accessed_at!
        preview_res = await tools.get_item(note10_id, preview_frames=3)
        assert preview_res.structured_content is not None
        assert len(preview_res.structured_content["preview_frames"]) == 3

        # Subsequent get_frames MUST still return all 10 images in original order [0..9]!
        res10 = await tools.get_frames(note10_id)
        sc10 = res10.structured_content
        assert sc10 is not None
        assert sc10["count"] == 10
        assert sc10["target_count"] == 10
        assert sc10["total_images"] == 10
        assert sc10["truncated"] is False
        assert sc10["truncation_reason"] is None
        assert [f["image_index"] for f in sc10["frames"]] == list(range(10))

        img_parts = [c for c in res10.content if c.type == "image"]
        assert len(img_parts) == 10
        for idx, part in enumerate(img_parts):
            got_rgb = _center_rgb(base64.b64decode(part.data))
            exp_rgb = colors[idx]
            for ch_got, ch_exp in zip(got_rgb, exp_rgb, strict=True):
                assert abs(ch_got - ch_exp) <= 15, f"slide {idx} out of order: got {got_rgb}, exp {exp_rgb}"

        # Case B: 18-image note -> cached/returned up to MAX_FRAMES_PER_CALL (16) with global_frame_limit
        note18 = await db.upsert_item(
            platform="douyin",
            content_id="note_18",
            title="18-slide Douyin gallery",
            url="https://www.douyin.com/note/note_18",
            content_kind="gallery",
            duration_sec=None,
            status="ready",
            full_text="Gallery text",
        )
        note18_id = int(note18["id"])
        await pipeline._cache_images_best_effort(
            note18_id,
            [f"https://cdn.example.com/img_{i}.jpg" for i in range(18)],
            {},
        )
        res18 = await tools.get_frames(note18_id)
        sc18 = res18.structured_content
        assert sc18 is not None
        assert sc18["count"] == MAX_FRAMES_PER_CALL
        assert sc18["target_count"] == MAX_FRAMES_PER_CALL
        assert sc18["total_images"] == 18
        assert sc18["truncated"] is True
        assert sc18["truncation_reason"] == "global_frame_limit"
        assert [f["image_index"] for f in sc18["frames"]] == list(range(MAX_FRAMES_PER_CALL))
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# 5. Long-Video Multi-Sheet Sampling (> MAX_SPRITE_SHEETS) & YouTube Source Label
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_long_youtube_storyboard_samples_full_timeline_and_labels_source(
    tmp_path: Path,
) -> None:
    cfg = Settings(data_dir=tmp_path / "data")
    cfg.ensure_dirs()
    secrets = SecretStore(cfg.secrets_dir)
    secrets.ensure_keys()
    db = Database(cfg.db_path)
    await db.init()

    total_sheets = 20  # > MAX_SPRITE_SHEETS (12)
    cols, rows = 5, 5  # 25 tiles/sheet -> 500 tiles total
    per_sheet = cols * rows
    # 20s per tile -> 500 * 20s = 10,000s (~166.7 min -> auto_frame_count = 15)
    timestamps_ms = tuple(i * 20_000 for i in range(total_sheets * per_sheet))
    sheet_urls = tuple(f"https://i.ytimg.com/sb/longvid/M{i}.jpg" for i in range(total_sheets))
    sheet_bytes_map = {
        url: _make_sprite_sheet(
            cols=cols, rows=rows, tile_w=80, tile_h=45, base_rgb=(10 + idx * 10, 100, 200)
        )
        for idx, url in enumerate(sheet_urls)
    }
    downloaded_urls: list[str] = []

    async def _fake_downloader(
        url: str, dest: Path, _max_bytes: int, _headers: Mapping[str, str]
    ) -> DownloadResult:
        downloaded_urls.append(url)
        meta = write_bytes_atomic(dest, sheet_bytes_map[url])
        return DownloadResult(
            path=dest,
            size_bytes=meta.size,
            sha256=meta.sha256,
            resumes=0,
            final_url=url,
            dev=meta.dev,
            ino=meta.ino,
        )

    pipeline = Pipeline(cfg, db, secrets, media_downloader=_fake_downloader)
    provider = PipelineFrameProvider(db)
    tools = LetDotWatchToolSet(ToolContext(db=db, frame_provider=provider))

    try:
        item = await db.upsert_item(
            platform="youtube",
            content_id="yt_long_sb",
            title="2.7h YouTube Talk",
            url="https://www.youtube.com/watch?v=yt_long_sb",
            content_kind="video",
            duration_sec=10_000.0,
            status="ready",
            full_text="Transcript",
        )
        iid = int(item["id"])
        raw = RawContentItem(
            platform="youtube",
            content_id="yt_long_sb",
            url="https://www.youtube.com/watch?v=yt_long_sb",
            title="2.7h YouTube Talk",
            duration_sec=10_000.0,
            sprite=SpriteSpec(
                image_urls=sheet_urls,
                rows=rows,
                cols=cols,
                frame_width=80,
                frame_height=45,
                timestamps_ms=timestamps_ms,
            ),
        )
        await pipeline._cache_sprite_best_effort(iid, raw)

        # Must download MAX_SPRITE_SHEETS spanning first sheet (M0) through last sheet (M19)!
        assert len(downloaded_urls) == MAX_SPRITE_SHEETS
        assert downloaded_urls[0] == sheet_urls[0]
        assert downloaded_urls[-1] == sheet_urls[-1]

        res = await tools.get_frames(iid)
        sc = res.structured_content
        assert sc is not None
        assert sc["count"] == 15  # 166.7 min -> 15 frames
        assert sc["truncated"] is False
        assert all(f["source"] == "youtube_storyboard" for f in sc["frames"])
        ts_returned = [f["timestamp_ms"] for f in sc["frames"]]
        assert ts_returned[0] < 1_000_000
        assert ts_returned[-1] > 8_500_000
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# 6. FFmpeg Batch Extraction: Post-Batch Anti-TOCTOU & Time Budget Partial Return
# ---------------------------------------------------------------------------


def test_ffmpeg_batch_extract_detects_in_place_toctou_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mp4 = tmp_path / "clip.mp4"
    mp4.write_bytes(b"original-video-bytes-0123456789")
    meta = stat_local_file(mp4, compute_sha256=True)

    tiny_png = io.BytesIO()
    Image.new("RGB", (64, 36), (10, 200, 30)).save(tiny_png, format="PNG")
    png_bytes = tiny_png.getvalue()

    call_count = [0]

    def _mutating_ffmpeg(
        fd: int,
        initial_st: os.stat_result,
        expected_sha256: str,
        **_kwargs: Any,
    ) -> tuple[bytes, bytes, int]:
        call_count[0] += 1
        if call_count[0] == 2:
            # Simulate concurrent in-place mutation of the exact same inode during frame 2!
            with open(mp4, "r+b") as fh:
                fh.seek(0)
                fh.write(b"TAMPERED")
        return png_bytes, b"", 0

    monkeypatch.setattr(frames_mod, "find_ffmpeg", lambda _p=None: "/usr/bin/ffmpeg")
    monkeypatch.setattr(frames_mod, "_run_ffmpeg_on_verified_fd", _mutating_ffmpeg)

    with pytest.raises(TOCTOUError, match="mutated"):
        extract_video_frames_ffmpeg(
            mp4,
            timestamps_ms=[100, 200, 300],
            expected_meta=meta,
        )


@pytest.mark.asyncio
async def test_ffmpeg_batch_time_budget_returns_partial_frames_with_reason(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = Settings(data_dir=tmp_path / "data")
    cfg.ensure_dirs()
    db = Database(cfg.db_path)
    await db.init()

    mp4 = cfg.cache_dir / "slow.mp4"
    mp4.write_bytes(b"fake-video-payload-for-budget-test")
    meta = stat_local_file(mp4, compute_sha256=True)

    tiny_png = io.BytesIO()
    Image.new("RGB", (64, 36), (120, 40, 220)).save(tiny_png, format="PNG")
    png_bytes = tiny_png.getvalue()

    fake_now = [100.0]

    def _fake_monotonic() -> float:
        return fake_now[0]

    def _slow_ffmpeg(*_args: Any, **_kwargs: Any) -> tuple[bytes, bytes, int]:
        # Each frame consumes 12s against a 25s batch budget -> 2 frames fit, 3rd stops cleanly!
        fake_now[0] += 12.0
        return png_bytes, b"", 0

    monkeypatch.setattr(frames_mod, "find_ffmpeg", lambda _p=None: "/usr/bin/ffmpeg")
    monkeypatch.setattr(frames_mod, "_run_ffmpeg_on_verified_fd", _slow_ffmpeg)
    monkeypatch.setattr(frames_mod.time, "monotonic", _fake_monotonic)

    try:
        item = await db.upsert_item(
            platform="douyin",
            content_id="slow_vid",
            title="Slow local video",
            url="https://www.douyin.com/video/slow_vid",
            content_kind="video",
            duration_sec=600.0,  # auto target = 8
            status="ready",
            full_text="Transcript",
        )
        iid = int(item["id"])
        await db.upsert_asset(
            item_id=iid,
            kind="video",
            path=str(mp4),
            size_bytes=meta.size,
            sha256=meta.sha256,
            meta_json={"dev": meta.dev, "ino": meta.ino},
        )

        provider = PipelineFrameProvider(db, ffmpeg_batch_timeout_sec=25.0)
        tools = LetDotWatchToolSet(ToolContext(db=db, frame_provider=provider))
        res = await tools.get_frames(iid)
        sc = res.structured_content
        assert sc is not None
        assert sc["target_count"] == 8
        assert sc["count"] == 3  # 100->112 (1), 112->124 (2), 124->136 (3), then remaining <= 0
        assert sc["truncated"] is True
        assert sc["truncation_reason"] == "time_budget"
    finally:
        await db.close()


def test_real_ffmpeg_seekable_batch_extracts_10_frames(tmp_path: Path) -> None:
    ffmpeg_bin = find_ffmpeg()
    mp4 = tmp_path / "ten_frames.mp4"
    subprocess.run(
        [
            ffmpeg_bin,
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc2=duration=5:size=320x180:rate=10",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            str(mp4),
        ],
        check=True,
    )
    meta = stat_local_file(mp4, compute_sha256=True)
    ts_list = [200 + i * 450 for i in range(10)]
    frames = extract_video_frames_ffmpeg(
        mp4,
        timestamps_ms=ts_list,
        expected_meta=meta,
        total_timeout_sec=25.0,
    )
    assert len(frames) == 10
    assert len({f.data for f in frames}) >= 8
    assert all(f.source == "ffmpeg_pts" and f.width == 320 and f.height == 180 for f in frames)
