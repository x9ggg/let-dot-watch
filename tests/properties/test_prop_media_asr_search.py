"""Hypothesis property tests for Range resume, anti-TOCTOU, subtitles, VAD+ASR, PTS, and CJK search."""

from __future__ import annotations

import asyncio
import hashlib
import io
import math
import os
import re
import subprocess
import tempfile
from collections.abc import AsyncIterator
from fractions import Fraction
from pathlib import Path

import httpx
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from PIL import Image

from let_dot_watch.config import Settings
from let_dot_watch.db import Database
from let_dot_watch.media.asr import (
    DEFAULT_MODEL_DIR,
    ASRUnavailableError,
    ChunkedTranscriber,
    PreemptedError,
    SenseVoiceASRBackend,
    TranscriptionCheckpoint,
)
from let_dot_watch.media.audio import (
    PCM_SAMPLE_RATE,
    RemoteURLForbiddenError,
    SpeechChunk,
    TOCTOUError,
    decode_verified_audio_to_pcm_f32le,
    find_ffmpeg,
    floats_to_pcm_f32le,
    open_verified_local_file,
    pcm_f32le_duration_ms,
    segment_audio_vad,
    stat_local_file,
)
from let_dot_watch.media.frames import (
    MAX_FRAMES_PER_CALL,
    MAX_IMAGE_EDGE,
    VideoshotGrid,
    compute_exact_pts,
    crop_bilibili_videoshot_frames,
    extract_video_frames_ffmpeg,
    format_fraction_seconds,
    normalize_xhs_images,
    parse_bilibili_pvdata,
    select_even_timestamps_ms,
)
from let_dot_watch.media.subtitles import (
    TranscriptSegment,
    count_effective_chars,
    evaluate_subtitle_quality,
    min_required_subtitle_chars,
    parse_bilibili_bcc,
    parse_subtitles,
    parse_vtt_or_srt,
    parse_youtube_json3,
    segments_to_full_text,
)
from let_dot_watch.net_guard import download_with_range_resume, write_bytes_atomic

# ---------------------------------------------------------------------------
# 1. Akamai 2MiB-style Range Resume (1-3 EOF Drops) SHA-256 Identity
# ---------------------------------------------------------------------------

_RANGE_HEADER_RE = re.compile(r"^bytes=(\d+)-(\d*)$")


class _TruncatedByteStream(httpx.AsyncByteStream):
    """Stream that yields up to ``limit`` bytes then either ends early or raises ReadError."""

    def __init__(self, chunk_data: bytes, *, raise_eof: bool) -> None:
        self._data = chunk_data
        self._raise_eof = raise_eof

    async def __aiter__(self) -> AsyncIterator[bytes]:
        step = 1024
        for offset in range(0, len(self._data), step):
            yield self._data[offset : offset + step]
        if self._raise_eof:
            raise httpx.ReadError("simulated mid-stream EOF drop")

    async def aclose(self) -> None:
        return None


class _FlakyRangeTransport(httpx.AsyncBaseTransport):
    """Simulated CDN transport injecting 1-3 EOF cuts and honoring HTTP Range resume."""

    def __init__(
        self,
        payload: bytes,
        drop_offsets: list[int],
        raise_on_drop: list[bool],
    ) -> None:
        self.payload = payload
        self.drop_offsets = sorted(drop_offsets)
        self.raise_on_drop = raise_on_drop
        self.request_count = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        total = len(self.payload)
        range_hdr = request.headers.get("range")
        start = 0
        if range_hdr:
            m = _RANGE_HEADER_RE.match(range_hdr.strip())
            if m:
                start = int(m.group(1))

        attempt = self.request_count
        self.request_count += 1

        if start >= total:
            return httpx.Response(
                416,
                headers={"Content-Range": f"bytes */{total}"},
                request=request,
            )

        # Pick the next drop cut strictly after ``start`` if any remain.
        cut_end = total
        raise_eof = False
        for idx, cut in enumerate(self.drop_offsets):
            if cut > start:
                cut_end = cut
                raise_eof = self.raise_on_drop[idx % len(self.raise_on_drop)]
                break

        piece = self.payload[start:cut_end]
        status = 206 if range_hdr else 200
        headers: dict[str, str] = {"Content-Length": str(total - start)}
        if status == 206:
            headers["Content-Range"] = f"bytes {start}-{total - 1}/{total}"

        # On clean early EOF (Akamai 2MiB cut) vs explicit ReadError drop:
        _ = attempt
        return httpx.Response(
            status,
            headers=headers,
            stream=_TruncatedByteStream(piece, raise_eof=raise_eof),
            request=request,
        )


async def _public_resolver(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


@settings(max_examples=35, deadline=None)
@given(
    payload=st.binary(min_size=32, max_size=24_576),
    num_drops=st.integers(min_value=1, max_value=3),
    cut_fractions=st.lists(
        st.floats(min_value=0.05, max_value=0.95, allow_nan=False, allow_infinity=False),
        min_size=3,
        max_size=3,
    ),
    raise_flags=st.lists(st.booleans(), min_size=3, max_size=3),
)
def test_prop_range_resume_eof_drops_sha256_identity(
    payload: bytes,
    num_drops: int,
    cut_fractions: list[float],
    raise_flags: list[bool],
) -> None:
    """Random 1-3 EOF drops resume via Range and yield bit-identical SHA-256."""
    n = len(payload)
    cuts = sorted(
        {
            max(1, min(n - 1, int(frac * n)))
            for frac in cut_fractions[:num_drops]
        }
    )
    if not cuts:
        cuts = [max(1, n // 2)]

    transport = _FlakyRangeTransport(payload, cuts, raise_flags)

    async def _run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "audio.m4s"
            result = await download_with_range_resume(
                "https://cdn.example.com/stream/audio.m4s",
                dest,
                max_bytes=n + 1024,
                max_resumes=8,
                resolver=_public_resolver,
                transport=transport,
            )
            expected_sha = hashlib.sha256(payload).hexdigest()
            assert result.sha256 == expected_sha
            assert result.size_bytes == n
            assert dest.read_bytes() == payload
            assert result.resumes >= len(cuts)

            # Verified file metadata from download passes anti-TOCTOU media open.
            fd, st_res = open_verified_local_file(
                result.path,
                expected_dev=result.dev,
                expected_ino=result.ino,
                expected_size=result.size_bytes,
                expected_sha256=result.sha256,
            )
            try:
                assert st_res.st_size == n
            finally:
                os.close(fd)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Anti-TOCTOU Inode Swap, Symlink, In-Place Mutation & Remote URL Rejection
# ---------------------------------------------------------------------------


@settings(max_examples=30, deadline=None)
@given(
    original=st.binary(min_size=1, max_size=4096),
    replacement=st.binary(min_size=1, max_size=4096),
)
def test_prop_anti_toctou_inode_swap_and_mutation(
    original: bytes,
    replacement: bytes,
) -> None:
    """Atomic inode replacement, symlink swap, and same-inode overwrite are always detected."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        target = root / "media.bin"
        write_bytes_atomic(target, original)
        meta = stat_local_file(target, compute_sha256=True)

        # Sanity: unmodified file passes verification.
        fd, _ = open_verified_local_file(target, expected_meta=meta)
        os.close(fd)

        # Swap file with a fresh inode (even if bytes happen to be identical!).
        write_bytes_atomic(target, replacement)
        with pytest.raises(TOCTOUError):
            open_verified_local_file(target, expected_meta=meta)

        # In-place overwrite keeping the same inode but changing content must fail SHA-256.
        fresh_meta = stat_local_file(target, compute_sha256=True)
        mutated = bytes([replacement[0] ^ 0xFF]) + replacement[1:]
        with open(target, "r+b") as fh:
            fh.seek(0)
            fh.write(mutated)
            fh.flush()
        with pytest.raises(TOCTOUError):
            open_verified_local_file(target, expected_meta=fresh_meta)

        # Symlink swap must be refused via O_NOFOLLOW (and Windows lstat reparse-point check).
        real_other = root / "other.bin"
        real_other.write_bytes(original)
        link_path = root / "symlink.bin"
        try:
            link_path.symlink_to(real_other)
        except OSError:
            if os.name != "nt":
                raise
        else:
            with pytest.raises(TOCTOUError):
                open_verified_local_file(link_path)


@pytest.mark.parametrize(
    "remote_url",
    [
        "https://example.com/video.mp4",
        "http://cdn.bilibili.com/stream.m4s",
        "rtmp://live.example.com/app/key",
        "file:///etc/passwd",
    ],
)
def test_remote_urls_forbidden_for_ffmpeg_helpers(remote_url: str) -> None:
    """FFmpeg audio decode and frame extraction must NEVER accept remote URLs (I10)."""
    with pytest.raises(RemoteURLForbiddenError):
        decode_verified_audio_to_pcm_f32le(remote_url)
    with pytest.raises(RemoteURLForbiddenError):
        extract_video_frames_ffmpeg(remote_url, [0])


# ---------------------------------------------------------------------------
# 3. Subtitle Parsers & Subtitle Quality Gate Properties (SPEC §4.2)
# ---------------------------------------------------------------------------

_DIVERSE_CJK_POOL = "人工智能系统架构形式化验证音频转写字幕检索高效并发安全可靠知识讨论学习评估时间索引"
_DIVERSE_ASCII_POOL = "abcdefghijklmnopqrstuvwxyz0123456789"


def _make_diverse_text(char_count: int, seed: int = 0) -> str:
    """Construct realistic non-repetitive CJK text with exactly ``char_count`` effective chars."""
    if char_count <= 0:
        return ""
    pool = _DIVERSE_CJK_POOL
    n = len(pool)
    return "".join(pool[(seed + i * 7 + (i // n) * 3) % n] for i in range(char_count))


@settings(max_examples=40, deadline=None)
@given(
    cues=st.lists(
        st.tuples(
            st.integers(min_value=-5000, max_value=120_000),
            st.integers(min_value=-2000, max_value=10_000),
            st.text(alphabet=_DIVERSE_CJK_POOL + " <c><i>&amp;\n ", min_size=1, max_size=24),
        ),
        min_size=0,
        max_size=20,
    ),
    duration_ms=st.integers(min_value=1000, max_value=150_000),
)
def test_prop_subtitle_parsers_monotonic_and_bounded(
    cues: list[tuple[int, int, str]],
    duration_ms: int,
) -> None:
    """json3, VTT/SRT, and Bilibili bcc parsers always produce monotonic bounded segments."""
    # 1. YouTube json3
    json3_payload = {
        "events": [
            {"tStartMs": start, "dDurationMs": dur, "segs": [{"utf8": txt}]}
            for start, dur, txt in cues
        ]
    }
    json3_segs = parse_youtube_json3(json3_payload, duration_ms=duration_ms)

    # 2. Bilibili bcc
    bcc_payload = {
        "body": [
            {"from": start / 1000.0, "to": (start + dur) / 1000.0, "content": txt}
            for start, dur, txt in cues
        ]
    }
    bcc_segs = parse_bilibili_bcc(bcc_payload, duration_ms=duration_ms)

    # 3. WebVTT (only non-negative cue timestamps representable in VTT syntax)
    vtt_lines = ["WEBVTT", "", "NOTE synthetic test", ""]
    for idx, (start, dur, txt) in enumerate(cues, start=1):
        s_ms = max(0, start)
        e_ms = max(s_ms, s_ms + max(0, dur))

        def _fmt(ms: int) -> str:
            sec, rem = divmod(ms, 1000)
            hrs, sec = divmod(sec, 3600)
            mins, sec = divmod(sec, 60)
            return f"{hrs:02d}:{mins:02d}:{sec:02d}.{rem:03d}"

        clean_line = txt.replace("\n", " ").replace("-->", " ")
        vtt_lines.extend([str(idx), f"{_fmt(s_ms)} --> {_fmt(e_ms)}", clean_line, ""])
    vtt_segs = parse_vtt_or_srt("\n".join(vtt_lines), duration_ms=duration_ms)

    for segs in (json3_segs, bcc_segs, vtt_segs):
        for i, seg in enumerate(segs):
            assert seg.idx == i
            assert 0 <= seg.start_ms <= seg.end_ms <= duration_ms
            assert seg.text.strip() != ""
            assert "<c>" not in seg.text and "<i>" not in seg.text
            if i > 0:
                assert segs[i - 1].start_ms <= seg.start_ms

    # Auto-detection matches explicit format dispatch.
    assert parse_subtitles(json3_payload, duration_ms=duration_ms) == json3_segs
    assert parse_subtitles(bcc_payload, duration_ms=duration_ms) == bcc_segs
    assert parse_subtitles("\n".join(vtt_lines), duration_ms=duration_ms) == vtt_segs


@settings(max_examples=50, deadline=None)
@given(
    duration_sec=st.floats(min_value=1.0, max_value=400.0, allow_nan=False, allow_infinity=False),
    coverage_frac=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
)
def test_prop_subtitle_quality_gate_thresholds(
    duration_sec: float,
    coverage_frac: float,
) -> None:
    """Subtitle quality gate enforces SPEC §4.2 char count, 0.6 coverage, and anti-spam rules."""
    # Empty always rejected.
    empty_res = evaluate_subtitle_quality([], duration_sec=duration_sec)
    assert not empty_res.ok
    assert empty_res.reason == "empty_subtitles"

    min_chars = min_required_subtitle_chars(duration_sec)
    expected_min = 10 if duration_sec < 20.0 else max(20, int(duration_sec * 0.5))
    assert min_chars == expected_min

    duration_ms = max(1, round(duration_sec * 1000.0))
    tail_ms = max(1, round(coverage_frac * duration_ms))

    # Case 1: Char count strictly below threshold is always rejected even at 100% coverage.
    if min_chars > 1:
        short_text = _make_diverse_text(min_chars - 1)
        short_seg = [TranscriptSegment(idx=0, start_ms=0, end_ms=duration_ms, text=short_text)]
        res_short = evaluate_subtitle_quality(short_seg, duration_sec=duration_sec)
        assert not res_short.ok
        assert res_short.reason == "insufficient_chars"
        assert res_short.char_count == min_chars - 1

    # Case 2: Sufficient diverse chars across distinct lines -> decision matches coverage >= 0.6.
    total_chars = max(min_chars + 12, 24)
    half = total_chars // 2
    segs = [
        TranscriptSegment(
            idx=0,
            start_ms=0,
            end_ms=tail_ms // 2,
            text=_make_diverse_text(half, seed=1),
        ),
        TranscriptSegment(
            idx=1,
            start_ms=tail_ms // 2,
            end_ms=tail_ms,
            text=_make_diverse_text(total_chars - half, seed=11),
        ),
    ]
    res = evaluate_subtitle_quality(segs, duration_sec=duration_sec)
    assert res.char_count == count_effective_chars(segs) == total_chars
    if tail_ms < 0.6 * duration_sec * 1000.0:
        assert not res.ok
        assert res.reason == "insufficient_coverage"
    else:
        assert res.ok
        assert res.reason == "ok"


@settings(max_examples=30, deadline=None)
@given(
    repeat_count=st.integers(min_value=4, max_value=15),
    noise_line=st.sampled_from(["[音乐]", "[Music]", "Subscribe now", "哈哈哈哈", "嗯嗯嗯"]),
)
def test_prop_subtitle_quality_gate_rejects_repetitive_noise(
    repeat_count: int,
    noise_line: str,
) -> None:
    """Hallucination/repetitive lines (>60% identical) and single-token spam are always rejected."""
    duration_sec = 30.0
    step_ms = int((duration_sec * 1000.0) / repeat_count)
    # Build > 75% identical lines with full coverage and plenty of characters.
    segs = [
        TranscriptSegment(
            idx=i,
            start_ms=i * step_ms,
            end_ms=(i + 1) * step_ms,
            text=f"{noise_line} {noise_line} {noise_line}",
        )
        for i in range(repeat_count)
    ]
    res = evaluate_subtitle_quality(segs, duration_sec=duration_sec)
    assert not res.ok
    assert res.reason in {"repetitive_noise", "single_token_spam"}

    # Single-token spam in a single long segment is also rejected.
    spam_seg = [TranscriptSegment(idx=0, start_ms=0, end_ms=30_000, text="哈" * 40)]
    res_spam = evaluate_subtitle_quality(spam_seg, duration_sec=duration_sec)
    assert not res_spam.ok
    assert res_spam.reason == "single_token_spam"


# ---------------------------------------------------------------------------
# 4. VAD + ASR Chunk Merge Monotonicity, Bounds & Preemption-Resume Equivalence
# ---------------------------------------------------------------------------


def _synthesize_tone_pcm(
    pattern: list[tuple[bool, int]],
    sample_rate: int = 1000,
) -> bytes:
    """Synthesize deterministic mono float32 PCM from (is_speech, duration_ms) segments."""
    samples: list[float] = []
    phase = 0
    for is_speech, dur_ms in pattern:
        count = (sample_rate * dur_ms) // 1000
        if is_speech:
            for _ in range(count):
                samples.append(0.35 * math.sin(2.0 * math.pi * 220.0 * phase / sample_rate))
                phase += 1
        else:
            samples.extend([0.0] * count)
            phase += count
    return floats_to_pcm_f32le(samples)


@settings(max_examples=35, deadline=None)
@given(
    pattern=st.lists(
        st.tuples(st.booleans(), st.integers(min_value=100, max_value=4500)),
        min_size=1,
        max_size=12,
    )
)
def test_prop_vad_chunk_bounds_monotonic_and_skips_silence(
    pattern: list[tuple[bool, int]],
) -> None:
    """VAD produces bounded, non-overlapping monotonic chunks and skips pure silence."""
    sample_rate = 1000
    pcm = _synthesize_tone_pcm(pattern, sample_rate=sample_rate)
    duration_ms = pcm_f32le_duration_ms(pcm, sample_rate=sample_rate)
    max_chunk_sec = 3.0

    chunks = segment_audio_vad(
        pcm,
        sample_rate=sample_rate,
        min_chunk_sec=2.0,
        target_chunk_sec=2.5,
        max_chunk_sec=max_chunk_sec,
        energy_threshold=0.05,
        frame_ms=50,
        min_speech_ms=200,
        pad_ms=50,
        max_merge_gap_ms=400,
        prefer_sherpa=False,
    )

    if not any(is_speech for is_speech, _ in pattern):
        assert chunks == []
        return

    for i, chunk in enumerate(chunks):
        assert chunk.index == i
        assert 0 <= chunk.start_ms <= chunk.end_ms <= duration_ms
        assert chunk.end_ms - chunk.start_ms <= round(max_chunk_sec * 1000)
        if i > 0:
            assert chunks[i - 1].end_ms <= chunk.start_ms


class _DeterministicFakeASR:
    """Deterministic test ASRBackend mapping chunk indices & bounds to reproducible text."""

    def __init__(self, *, emit_empty_on_mod: int | None = None) -> None:
        self.ready = False
        self.calls: list[int] = []
        self._emit_empty_on_mod = emit_empty_on_mod

    def is_ready(self) -> bool:
        return self.ready

    def warm_up(self) -> None:
        self.ready = True

    def transcribe_chunk(self, chunk: SpeechChunk) -> str:
        self.calls.append(chunk.index)
        if self._emit_empty_on_mod and chunk.index % self._emit_empty_on_mod == 0:
            return "   "
        return f"片段{chunk.index}时间{chunk.start_ms}到{chunk.end_ms}"


@settings(max_examples=40, deadline=None)
@given(
    raw_spans=st.lists(
        st.tuples(
            st.integers(min_value=0, max_value=5_000),  # gap before chunk
            st.integers(min_value=500, max_value=30_000),  # chunk duration (<=30s)
        ),
        min_size=1,
        max_size=10,
    ),
    preempt_after_indices=st.lists(st.integers(min_value=1, max_value=9), min_size=1, max_size=4),
    drop_empty_mod=st.sampled_from([None, 3]),
)
def test_prop_asr_chunk_merge_monotonic_and_preemption_resume_equivalence(
    raw_spans: list[tuple[int, int]],
    preempt_after_indices: list[int],
    drop_empty_mod: int | None,
) -> None:
    """Preempted & resumed chunked ASR equals uninterrupted ASR 100% and satisfies bounds."""
    chunks: list[SpeechChunk] = []
    cursor = 0
    for idx, (gap, length) in enumerate(raw_spans):
        start_ms = cursor + gap
        end_ms = start_ms + length
        chunks.append(
            SpeechChunk(
                index=idx,
                start_ms=start_ms,
                end_ms=end_ms,
                samples=b"\x00\x00\x00\x00" * 16,
                sample_rate=PCM_SAMPLE_RATE,
            )
        )
        cursor = end_ms
    duration_ms = cursor + 1000

    async def _run() -> None:
        # 1. Uninterrupted baseline run
        baseline_backend = _DeterministicFakeASR(emit_empty_on_mod=drop_empty_mod)
        baseline_transcriber = ChunkedTranscriber(baseline_backend)
        full_segments = await baseline_transcriber.transcribe_chunks(
            chunks,
            duration_ms=duration_ms,
        )

        # Verify strict invariants on merged output: 0 <= start_ms <= end_ms <= duration_ms.
        for i, seg in enumerate(full_segments):
            assert seg.idx == i
            assert 0 <= seg.start_ms <= seg.end_ms <= duration_ms
            if i > 0:
                assert full_segments[i - 1].end_ms <= seg.start_ms

        # 2. Preempted + resumed run (with JSON serialization round-trip of checkpoint)
        preempt_targets = {p for p in preempt_after_indices if 1 <= p < len(chunks)}
        triggered: set[int] = set()
        resumed_backend = _DeterministicFakeASR(emit_empty_on_mod=drop_empty_mod)
        resumed_transcriber = ChunkedTranscriber(resumed_backend)

        checkpoint: TranscriptionCheckpoint | None = None
        seen_preemptions = 0
        final_segments: list[TranscriptSegment] | None = None
        last_completed = [0]

        async def _on_chunk(ckpt: TranscriptionCheckpoint) -> None:
            last_completed[0] = ckpt.next_chunk_index

        async def _should_yield() -> bool:
            nxt = last_completed[0]
            if nxt in preempt_targets and nxt not in triggered:
                triggered.add(nxt)
                return True
            return False

        while final_segments is None:
            last_completed[0] = checkpoint.next_chunk_index if checkpoint else 0
            try:
                final_segments = await resumed_transcriber.transcribe_chunks(
                    chunks,
                    duration_ms=duration_ms,
                    checkpoint=checkpoint,
                    should_yield=_should_yield,
                    on_chunk_done=_on_chunk,
                )
            except PreemptedError as exc:
                seen_preemptions += 1
                assert exc.checkpoint.next_chunk_index < len(chunks)
                # Round-trip checkpoint through JSON exactly like SQLite jobs.checkpoint_json.
                checkpoint = TranscriptionCheckpoint.from_json(exc.checkpoint.to_json())

        assert seen_preemptions == len(preempt_targets)
        assert final_segments == full_segments
        assert segments_to_full_text(final_segments) == segments_to_full_text(full_segments)
        # Each chunk was transcribed exactly once across all preemptions/resumes.
        assert resumed_backend.calls == list(range(len(chunks)))

    asyncio.run(_run())


def test_sensevoice_graceful_degradation_without_models(tmp_path: Path) -> None:
    """SenseVoiceASRBackend aligns DEFAULT_MODEL_DIR with Settings and degrades gracefully."""
    assert Settings().effective_asr_model_dir == DEFAULT_MODEL_DIR
    assert Settings(data_dir=Path("/data")).effective_asr_model_dir == Path("/data/models/sensevoice")
    backend = SenseVoiceASRBackend(model_dir=tmp_path / "missing-model", num_threads=3)
    assert backend.num_threads == 3
    assert not backend.is_ready()
    available, reason = backend.check_availability()
    assert not available
    assert reason
    with pytest.raises(ASRUnavailableError):
        backend.warm_up()


def test_default_20_to_30s_vad_splits_long_speech_and_skips_silence() -> None:
    """Default 20-30s VAD splits 65s continuous speech + skips 10s silence gap."""
    # Use 1000 Hz sample rate with default 20-30s chunk bounds for fast exact verification.
    pcm = _synthesize_tone_pcm(
        [(False, 5_000), (True, 65_000), (False, 10_000), (True, 8_000)],
        sample_rate=1000,
    )
    dur_ms = pcm_f32le_duration_ms(pcm, sample_rate=1000)
    assert dur_ms == 88_000

    chunks = segment_audio_vad(pcm, sample_rate=1000, prefer_sherpa=False)
    assert len(chunks) >= 4
    for i, c in enumerate(chunks):
        assert 0 <= c.start_ms < c.end_ms <= dur_ms
        assert c.duration_ms <= 30_000
        if i > 0:
            assert chunks[i - 1].end_ms <= c.start_ms
    # The 10s pure-silence gap (70s..80s) must not be bridged by a single chunk.
    assert not any(c.start_ms < 71_000 and c.end_ms > 79_000 for c in chunks)


def test_srt_short_vtt_and_malformed_subtitle_inputs() -> None:
    """SRT commas, WebVTT MM:SS.mmm timestamps, and malformed JSON parse without errors."""
    srt_text = (
        "1\n00:00:01,250 --> 00:00:03,500\n第一行字幕\n第二行拼接\n\n"
        "2\n00:00:04,000 --> 00:00:06,50\n<i>带标签</i> &amp; 实体\n"
    )
    srt_segs = parse_vtt_or_srt(srt_text)
    assert len(srt_segs) == 2
    assert srt_segs[0] == TranscriptSegment(idx=0, start_ms=1250, end_ms=3500, text="第一行字幕 第二行拼接")
    assert srt_segs[1] == TranscriptSegment(idx=1, start_ms=4000, end_ms=6500, text="带标签 & 实体")

    vtt_short = "WEBVTT\n\n00:01.5 --> 00:04.25 align:start\n短时间格式字幕\n"
    vtt_segs = parse_vtt_or_srt(vtt_short)
    assert vtt_segs == [TranscriptSegment(idx=0, start_ms=1500, end_ms=4250, text="短时间格式字幕")]

    # Malformed / null inputs never raise bare KeyError or JSONDecodeError.
    assert parse_youtube_json3("{bad json") == []
    assert parse_youtube_json3({"events": [None, {"tStartMs": "nan", "segs": None}]}) == []
    assert parse_bilibili_bcc({"body": [None, {"from": float("nan"), "to": 1.0, "content": "x"}]}) == []


# ---------------------------------------------------------------------------
# 5. Exact Fraction PTS Math, Bilibili Videoshot, XHS Normalizer & FFmpeg
# ---------------------------------------------------------------------------


@settings(max_examples=60, deadline=None)
@given(
    ts1=st.integers(min_value=0, max_value=86_400_000),
    ts2=st.integers(min_value=0, max_value=86_400_000),
    time_base=st.sampled_from(
        [
            Fraction(1, 1000),
            Fraction(1, 90000),
            Fraction(1, 15360),
            Fraction(1001, 30000),
        ]
    ),
    fps=st.sampled_from(
        [
            None,
            Fraction(30000, 1001),
            Fraction(24000, 1001),
            Fraction(25, 1),
            Fraction(60, 1),
        ]
    ),
)
def test_prop_fraction_pts_exact_and_monotonic(
    ts1: int,
    ts2: int,
    time_base: Fraction,
    fps: Fraction | None,
) -> None:
    """Fraction-based PTS conversion has zero float drift and preserves monotonicity."""
    lo, hi = (ts1, ts2) if ts1 <= ts2 else (ts2, ts1)
    p1 = compute_exact_pts(lo, time_base=time_base, fps=fps)
    p2 = compute_exact_pts(hi, time_base=time_base, fps=fps)

    assert p1.pts_seconds <= p2.pts_seconds
    assert p1.pts_ticks <= p2.pts_ticks
    if fps is None:
        assert p1.pts_seconds == Fraction(lo, 1000)
        assert p2.pts_seconds == Fraction(hi, 1000)
    else:
        assert p1.frame_index is not None and p2.frame_index is not None
        assert p1.frame_index <= p2.frame_index
        assert p1.pts_seconds == Fraction(p1.frame_index, 1) / fps

    # Formatted FFmpeg -ss decimal matches exact Fraction within <= 0.5 microseconds.
    parsed_ss = Fraction(p1.ffmpeg_ss)
    assert abs(parsed_ss - p1.pts_seconds) <= Fraction(1, 2_000_000)
    assert format_fraction_seconds(Fraction(1, 3), precision=6) == "0.333333"
    assert format_fraction_seconds(Fraction(2, 3), precision=6) == "0.666667"


def test_bilibili_videoshot_cropper_and_xhs_normalizer() -> None:
    """Videoshot crops exact sprite cells and XHS resizes <= 1280px JPEG with global cap."""
    # Build a 2x2 sprite sheet of distinct RGB solid tiles (160x90 each -> 320x180).
    colors = [
        (255, 0, 0),    # tile 0: red
        (0, 255, 0),    # tile 1: green
        (0, 0, 255),    # tile 2: blue
        (255, 255, 0),  # tile 3: yellow
    ]
    sheet = Image.new("RGB", (320, 180))
    for idx, color in enumerate(colors):
        row, col = divmod(idx, 2)
        tile = Image.new("RGB", (160, 90), color)
        sheet.paste(tile, (col * 160, row * 90))
    buf = io.BytesIO()
    sheet.save(buf, format="PNG")
    sheet_bytes = buf.getvalue()

    pvdata = b"\x00\x00\x00\x0a\x00\x14\x00\x1e"  # [0, 10, 20, 30] seconds
    assert parse_bilibili_pvdata(pvdata) == [0, 10, 20, 30]

    grid = VideoshotGrid(
        img_x_len=2,
        img_y_len=2,
        img_x_size=160,
        img_y_size=90,
        index_sec=(0, 10, 20, 30),
    )
    # Request 20 timestamps (> MAX_FRAMES_PER_CALL) -> strictly capped at MAX_FRAMES_PER_CALL (16).
    frames = crop_bilibili_videoshot_frames(
        [sheet_bytes],
        grid,
        timestamps_ms=[0, 10_000, 20_000, 30_000] * 5,
    )
    assert len(frames) == MAX_FRAMES_PER_CALL
    for frame, expected_rgb in zip(frames[:4], colors, strict=True):
        assert frame.mime_type == "image/jpeg"
        assert frame.source == "bilibili_videoshot"
        assert frame.width == 160 and frame.height == 90
        with Image.open(io.BytesIO(frame.data)) as decoded:
            px = decoded.getpixel((80, 45))
            assert isinstance(px, tuple)
            # JPEG compression tolerance on solid color.
            for ch_got, ch_exp in zip(px[:3], expected_rgb, strict=True):
                assert abs(ch_got - ch_exp) <= 15

    # XHS oversized RGBA image normalizer -> RGB JPEG <= 1280px longest edge, capped at MAX_FRAMES_PER_CALL.
    big = Image.new("RGBA", (2560, 1440), (30, 120, 220, 200))
    big_buf = io.BytesIO()
    big.save(big_buf, format="PNG")
    big_bytes = big_buf.getvalue()

    xhs_frames = normalize_xhs_images([big_bytes] * (MAX_FRAMES_PER_CALL + 4))
    assert len(xhs_frames) == MAX_FRAMES_PER_CALL
    for xf in xhs_frames:
        assert xf.mime_type == "image/jpeg"
        assert xf.source == "xhs_image"
        assert max(xf.width, xf.height) == MAX_IMAGE_EDGE
        assert xf.width == 1280 and xf.height == 720


def test_real_ffmpeg_verified_audio_decode_and_exact_pts_frames(tmp_path: Path) -> None:
    """End-to-end FFmpeg pipe decode + VAD + exact-PTS frame extraction on a real MP4."""
    ffmpeg_bin = find_ffmpeg()
    mp4 = tmp_path / "sample.mp4"
    subprocess.run(
        [
            ffmpeg_bin,
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc=duration=2:size=320x180:rate=10",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:duration=2",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            str(mp4),
        ],
        check=True,
    )
    meta = stat_local_file(mp4, compute_sha256=True)
    pcm = decode_verified_audio_to_pcm_f32le(mp4, expected_meta=meta)
    dur_ms = pcm_f32le_duration_ms(pcm, sample_rate=PCM_SAMPLE_RATE)
    assert 1800 <= dur_ms <= 2200

    chunks = segment_audio_vad(pcm, sample_rate=PCM_SAMPLE_RATE, prefer_sherpa=False)
    assert len(chunks) >= 1
    assert 0 <= chunks[0].start_ms < chunks[0].end_ms <= dur_ms

    # Even when requesting 20 timestamps, FFmpeg frame extractor strictly caps at MAX_FRAMES_PER_CALL.
    ts_list = select_even_timestamps_ms(dur_ms, count=3)
    assert len(ts_list) == 3
    frames = extract_video_frames_ffmpeg(
        mp4,
        timestamps_ms=[100 + i * 90 for i in range(MAX_FRAMES_PER_CALL + 4)],
        expected_meta=meta,
    )
    assert len(frames) == MAX_FRAMES_PER_CALL
    for frame in frames:
        assert frame.mime_type == "image/jpeg"
        assert frame.source == "ffmpeg_pts"
        assert max(frame.width, frame.height) <= MAX_IMAGE_EDGE
        assert frame.width == 320 and frame.height == 180


@pytest.mark.parametrize("faststart", [True, False], ids=["faststart_mp4", "non_faststart_mp4"])
def test_real_ffmpeg_large_mp4_audio_and_frames_regression(
    tmp_path: Path,
    faststart: bool,
) -> None:
    """Regression: >512 KB faststart AND non-faststart MP4s decode full audio & extract frames."""
    ffmpeg_bin = find_ffmpeg()
    mp4 = tmp_path / ("faststart.mp4" if faststart else "non_faststart.mp4")
    cmd = [
        ffmpeg_bin,
        "-hide_banner",
        "-loglevel",
        "error",
        "-f",
        "lavfi",
        "-i",
        "testsrc2=duration=4:size=640x360:rate=25",
        "-f",
        "lavfi",
        "-i",
        "sine=frequency=440:duration=4",
        "-c:v",
        "mpeg4",
        "-q:v",
        "2",
        "-c:a",
        "aac",
        "-b:a",
        "96k",
    ]
    if faststart:
        cmd.extend(["-movflags", "+faststart"])
    cmd.append(str(mp4))
    subprocess.run(cmd, check=True)

    meta = stat_local_file(mp4, compute_sha256=True)
    # Ensure fixture genuinely exceeds FFmpeg pipe buffer size (>512 KiB).
    assert meta.size > 512 * 1024

    # 1. Audio decode must produce full ~4s PCM (never silently empty b""!).
    pcm = decode_verified_audio_to_pcm_f32le(mp4, expected_meta=meta)
    dur_ms = pcm_f32le_duration_ms(pcm, sample_rate=PCM_SAMPLE_RATE)
    assert 3700 <= dur_ms <= 4300, f"Expected ~4000ms PCM, got {dur_ms}ms (faststart={faststart})"

    # 2. Frame extraction must succeed cleanly (no false TOCTOU on BrokenPipeError, no exit=234).
    frames = extract_video_frames_ffmpeg(
        mp4,
        timestamps_ms=[100, 1500, 3200],
        expected_meta=meta,
    )
    assert len(frames) == 3
    assert len({frame.data for frame in frames}) == 3
    for frame in frames:
        assert frame.mime_type == "image/jpeg"
        assert frame.source == "ffmpeg_pts"
        assert frame.width == 640 and frame.height == 360
        assert len(frame.data) > 500


# ---------------------------------------------------------------------------
# 6. 1-10 Char Random Chinese Search vs Brute-Force Substring Oracle (FTS5 + LIKE)
# ---------------------------------------------------------------------------

_CJK_SEARCH_ALPHABET = "中文全文检索人工智能视频字幕转写系统架构测试算法模型框架"


@settings(
    max_examples=40,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(
    segment_texts=st.lists(
        st.text(alphabet=_CJK_SEARCH_ALPHABET, min_size=4, max_size=28),
        min_size=3,
        max_size=10,
    ),
    queries=st.lists(
        st.text(alphabet=_CJK_SEARCH_ALPHABET, min_size=1, max_size=10),
        min_size=4,
        max_size=8,
    ),
)
def test_prop_chinese_search_matches_bruteforce_oracle(
    segment_texts: list[str],
    queries: list[str],
) -> None:
    """1-10 char random Chinese search matches brute-force substring oracle 100% (LIKE + FTS5)."""

    async def _run() -> None:
        with tempfile.TemporaryDirectory() as tmp:
            database = Database(Path(tmp) / "search.db", read_pool_size=2)
            await database.init()
            try:
                item = await database.upsert_item(
                    platform="bilibili",
                    content_id="BV1xx411c7mD",
                    part_id="1",
                    title="中文测试视频",
                    url="https://www.bilibili.com/video/BV1xx411c7mD",
                )
                item_id = int(item["id"])
                async with database.write_tx() as conn:
                    for idx, text in enumerate(segment_texts):
                        await conn.execute(
                            """
                            INSERT INTO segments (item_id, idx, start_ms, end_ms, text)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (item_id, idx, idx * 1000, (idx + 1) * 1000, text),
                        )

                # Augment random queries with guaranteed 1-char, 2-char, and >=3-char substrings
                # extracted directly from the generated corpus so both hit and miss paths execute.
                test_queries: list[str] = list(queries)
                sample_text = segment_texts[0]
                for q_len in (1, 2, 3, min(5, len(sample_text))):
                    test_queries.append(sample_text[:q_len])

                for query in test_queries:
                    expected_indices = {
                        idx for idx, text in enumerate(segment_texts) if query in text
                    }
                    rows = await database.search_segments(query, limit=1000)
                    actual_indices = {int(row["idx"]) for row in rows}
                    assert actual_indices == expected_indices, (
                        f"Mismatch for query={query!r} (len={len(query)}): "
                        f"got={actual_indices}, expected={expected_indices}"
                    )
                    expected_mode = "fts5_trigram" if len(query) >= 3 else "like_fallback"
                    for row in rows:
                        assert row["match_mode"] == expected_mode
            finally:
                await database.close()

    asyncio.run(_run())


@pytest.mark.asyncio
async def test_search_segments_escapes_like_and_fts_special_chars(db: Database) -> None:
    """LIKE wildcards (%, _, \\) and FTS5 metacharacters (\") never cause false matches or errors."""
    item = await db.upsert_item(
        platform="youtube",
        content_id="dQw4w9WgXcQ",
        part_id="1",
        title="Special chars",
        url="https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    )
    item_id = int(item["id"])
    corpus = [
        '这里有 100% 真实字幕和 "引号" 测试',
        "普通中文内容不含百分号与下划线",
        "路径带_下划线_以及\\反斜杠",
    ]
    async with db.write_tx() as conn:
        for idx, text in enumerate(corpus):
            await conn.execute(
                "INSERT INTO segments (item_id, idx, start_ms, end_ms, text) VALUES (?, ?, ?, ?, ?)",
                (item_id, idx, idx * 1000, (idx + 1) * 1000, text),
            )

    for special_q in ("%", "_", "\\", "100%", '"引号"', "下划线"):
        expected = {idx for idx, text in enumerate(corpus) if special_q in text}
        rows = await db.search_segments(special_q, limit=50)
        assert {int(r["idx"]) for r in rows} == expected
