"""Local N100 ASR engine (resident SenseVoiceSmall INT8) and preemptible chunked transcriber."""

from __future__ import annotations

import asyncio
import importlib.util
import inspect
import json
import os
import threading
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from let_dot_watch.config import Settings
from let_dot_watch.media.audio import (
    PCM_SAMPLE_RATE,
    FileMetaLike,
    SpeechChunk,
    async_decode_verified_audio_to_pcm_f32le,
    pcm_f32le_duration_ms,
    segment_audio_vad,
)
from let_dot_watch.media.subtitles import TranscriptSegment, clean_subtitle_text

DEFAULT_N100_THREADS = 3
DEFAULT_MODEL_DIR = Settings().effective_asr_model_dir


class ASRError(RuntimeError):
    """Base error for local ASR execution."""


class ASRUnavailableError(ASRError):
    """Raised gracefully when ``sherpa_onnx`` or SenseVoice model files are unavailable."""


@dataclass(frozen=True, slots=True)
class TranscriptionCheckpoint:
    """Resumable chunk-boundary checkpoint for preemptible background ASR jobs."""

    next_chunk_index: int
    total_chunks: int
    duration_ms: int
    completed_segments: tuple[TranscriptSegment, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "next_chunk_index": self.next_chunk_index,
            "total_chunks": self.total_chunks,
            "duration_ms": self.duration_ms,
            "completed_segments": [seg.to_dict() for seg in self.completed_segments],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TranscriptionCheckpoint:
        raw_segs = data.get("completed_segments", ())
        segments = tuple(TranscriptSegment.from_dict(item) for item in raw_segs)
        return cls(
            next_chunk_index=int(data["next_chunk_index"]),
            total_chunks=int(data["total_chunks"]),
            duration_ms=int(data["duration_ms"]),
            completed_segments=segments,
        )

    @classmethod
    def from_json(cls, raw: str) -> TranscriptionCheckpoint:
        parsed = json.loads(raw)
        if not isinstance(parsed, Mapping):
            raise ValueError("TranscriptionCheckpoint JSON must decode to an object")
        return cls.from_dict(parsed)


class PreemptedError(Exception):
    """Raised cleanly between VAD chunks when a higher-priority share job preempts ASR."""

    def __init__(self, checkpoint: TranscriptionCheckpoint, message: str | None = None) -> None:
        self.checkpoint = checkpoint
        super().__init__(
            message
            or (
                f"ASR preempted at chunk {checkpoint.next_chunk_index}/{checkpoint.total_chunks}"
            )
        )


@runtime_checkable
class ASRBackend(Protocol):
    """Protocol implemented by local/test ASR backends."""

    def transcribe_chunk(self, chunk: SpeechChunk) -> str:
        """Transcribe a single 20-30s ``SpeechChunk`` into normalized text."""
        ...

    def is_ready(self) -> bool:
        """Return whether the backend model is loaded and warmed up in memory."""
        ...

    def warm_up(self) -> None:
        """Pre-load and warm up the resident model in memory."""
        ...


class SenseVoiceASRBackend:
    """Resident ``sherpa-onnx`` SenseVoiceSmall INT8 backend tuned for Intel N100.

    Importing this module NEVER fails when ``sherpa_onnx`` or model files are absent;
    missing runtime/models raise ``ASRUnavailableError`` explicitly on ``warm_up()``
    or ``transcribe_chunk()``.
    """

    def __init__(
        self,
        model_dir: str | Path | None = None,
        *,
        model_filename: str = "model.int8.onnx",
        tokens_filename: str = "tokens.txt",
        num_threads: int = DEFAULT_N100_THREADS,
        language: str = "auto",
        use_itn: bool = True,
        provider: str = "cpu",
    ) -> None:
        if num_threads <= 0:
            raise ValueError(f"num_threads must be positive, got {num_threads}")
        if model_dir is not None:
            resolved_dir = Path(model_dir)
        else:
            env_model_dir = os.environ.get("LET_DOT_WATCH_ASR_MODEL_DIR", "").strip()
            resolved_dir = (
                Path(env_model_dir) if env_model_dir else Settings().effective_asr_model_dir
            )
        self.model_dir = resolved_dir
        self.model_filename = model_filename
        self.tokens_filename = tokens_filename
        self.num_threads = num_threads
        self.language = language
        self.use_itn = use_itn
        self.provider = provider
        self._lock = threading.Lock()
        self._recognizer: Any | None = None

    def _resolve_model_files(self) -> tuple[Path, Path]:
        primary_model = self.model_dir / self.model_filename
        fallback_model = self.model_dir / "model.onnx"
        model_path = primary_model if primary_model.is_file() else fallback_model
        tokens_path = self.model_dir / self.tokens_filename
        return model_path, tokens_path

    def verify_model_files(self) -> tuple[bool, str]:
        """Verify SenseVoice model and tokens files exist, are non-zero, and are readable."""
        model_path, tokens_path = self._resolve_model_files()
        for label, path in (("model", model_path), ("tokens", tokens_path)):
            if not path.is_file():
                return (
                    False,
                    f"SenseVoice {label} file missing at {path} (dir: {self.model_dir}).",
                )
            try:
                st = path.stat()
            except OSError as exc:
                return (
                    False,
                    f"SenseVoice {label} file stat failed at {path}: {exc}",
                )
            if st.st_size <= 0:
                return (
                    False,
                    f"SenseVoice {label} file is empty (0 bytes) at {path}.",
                )
            try:
                with path.open("rb") as fh:
                    head = fh.read(1)
            except OSError as exc:
                return (
                    False,
                    f"SenseVoice {label} file is not readable at {path}: {exc}",
                )
            if not head:
                return (
                    False,
                    f"SenseVoice {label} file could not be read (0 bytes) at {path}.",
                )
        return True, f"verified ({model_path.name}, {tokens_path.name})"

    def check_availability(self) -> tuple[bool, str]:
        """Inspect whether ``sherpa_onnx`` and SenseVoice model files are present and readable."""
        if importlib.util.find_spec("sherpa_onnx") is None:
            return (
                False,
                "sherpa-onnx is not installed (install with `uv sync --extra asr`).",
            )

        files_ok, detail = self.verify_model_files()
        if not files_ok:
            return False, detail
        model_path, _ = self._resolve_model_files()
        return True, f"ready ({model_path.name}, threads={self.num_threads})"

    def is_ready(self) -> bool:
        return self._recognizer is not None

    def warm_up(self) -> None:
        """Load and pre-warm SenseVoiceSmall INT8 once so jobs never cold-start."""
        if self._recognizer is not None:
            return
        with self._lock:
            if self._recognizer is not None:
                return
            try:
                import sherpa_onnx
            except ImportError as exc:
                raise ASRUnavailableError(
                    "sherpa-onnx is not installed; install optional extra `let-dot-watch[asr]`."
                ) from exc

            files_ok, detail = self.verify_model_files()
            if not files_ok:
                raise ASRUnavailableError(detail)
            model_path, tokens_path = self._resolve_model_files()

            recognizer = sherpa_onnx.OfflineRecognizer.from_sense_voice(
                model=os.fspath(model_path),
                tokens=os.fspath(tokens_path),
                num_threads=self.num_threads,
                use_itn=self.use_itn,
                language=self.language,
                provider=self.provider,
            )
            # Pre-warm ONNX thread pool with 100ms silent frame.
            stream = recognizer.create_stream()
            stream.accept_waveform(PCM_SAMPLE_RATE, [0.0] * (PCM_SAMPLE_RATE // 10))
            recognizer.decode_stream(stream)
            self._recognizer = recognizer

    def transcribe_chunk(self, chunk: SpeechChunk) -> str:
        """Decode one speech chunk with the resident SenseVoice recognizer."""
        if self._recognizer is None:
            self.warm_up()
        assert self._recognizer is not None
        samples = chunk.as_float_list()
        if not samples:
            return ""
        with self._lock:
            stream = self._recognizer.create_stream()
            stream.accept_waveform(chunk.sample_rate, samples)
            self._recognizer.decode_stream(stream)
            text = str(getattr(stream.result, "text", ""))
        return clean_subtitle_text(text)


async def _evaluate_should_yield(
    should_yield: Callable[[], bool | Awaitable[bool]] | None,
) -> bool:
    if should_yield is None:
        return False
    res = should_yield()
    if inspect.isawaitable(res):
        return bool(await res)
    return bool(res)


async def _invoke_on_chunk_done(
    callback: Callable[[TranscriptionCheckpoint], Any] | None,
    checkpoint: TranscriptionCheckpoint,
) -> None:
    if callback is None:
        return
    res = callback(checkpoint)
    if inspect.isawaitable(res):
        await res


def _assert_segment_invariants(
    segments: Sequence[TranscriptSegment],
    duration_ms: int,
) -> None:
    """Verify strict monotonic bounds: ``0 <= start_ms <= end_ms <= duration_ms``."""
    prev_end_ms = 0
    for expected_idx, seg in enumerate(segments):
        if seg.idx != expected_idx:
            raise AssertionError(f"Non-contiguous segment idx: expected {expected_idx}, got {seg.idx}")
        if not (0 <= seg.start_ms <= seg.end_ms <= duration_ms):
            raise AssertionError(
                f"Segment {seg.idx} violates bounds 0 <= {seg.start_ms} <= {seg.end_ms} <= {duration_ms}"
            )
        if seg.start_ms < prev_end_ms:
            raise AssertionError(
                f"Non-monotonic segment {seg.idx}: start_ms={seg.start_ms} < prev_end_ms={prev_end_ms}"
            )
        prev_end_ms = seg.end_ms


class ChunkedTranscriber:
    """Sequential, preemptible, 100%-complete VAD-chunk transcriber (SPEC §4.3 & I10).

    Never returns a partial transcript (such as a 90s preview) as complete:
    all chunks must complete before returning the merged ``list[TranscriptSegment]``.
    Preemption via ``should_yield`` is checked strictly between chunks, raising
    ``PreemptedError(checkpoint=...)`` with all completed segments preserved.
    """

    def __init__(self, backend: ASRBackend) -> None:
        self.backend = backend

    async def transcribe_chunks(
        self,
        chunks: Sequence[SpeechChunk],
        *,
        duration_ms: int,
        checkpoint: TranscriptionCheckpoint | None = None,
        start_chunk_index: int = 0,
        completed_segments: Sequence[TranscriptSegment] = (),
        should_yield: Callable[[], bool | Awaitable[bool]] | None = None,
        on_chunk_done: Callable[[TranscriptionCheckpoint], Any] | None = None,
    ) -> list[TranscriptSegment]:
        """Transcribe 100% of ``chunks`` sequentially with resumable checkpoint support."""
        if duration_ms < 0:
            raise ValueError(f"duration_ms must be >= 0, got {duration_ms}")

        total_chunks = len(chunks)
        if checkpoint is not None:
            if checkpoint.total_chunks not in {0, total_chunks}:
                raise ValueError(
                    f"Checkpoint total_chunks={checkpoint.total_chunks} does not match "
                    f"chunks length={total_chunks}"
                )
            start_idx = checkpoint.next_chunk_index
            acc: list[TranscriptSegment] = list(checkpoint.completed_segments)
        else:
            start_idx = start_chunk_index
            acc = list(completed_segments)

        if start_idx < 0 or start_idx > total_chunks:
            raise ValueError(
                f"start_chunk_index={start_idx} out of bounds for {total_chunks} chunks"
            )

        # Normalize any pre-existing checkpoint segments to preserve monotonic invariants.
        normalized_acc: list[TranscriptSegment] = []
        prev_end_ms = 0
        for seg in acc:
            text = clean_subtitle_text(seg.text)
            if not text:
                continue
            s_ms = max(prev_end_ms, max(0, min(duration_ms, int(seg.start_ms))))
            e_ms = max(s_ms, min(duration_ms, int(seg.end_ms)))
            normalized_acc.append(
                TranscriptSegment(
                    idx=len(normalized_acc),
                    start_ms=s_ms,
                    end_ms=e_ms,
                    text=text,
                )
            )
            prev_end_ms = e_ms

        for chunk_pos in range(start_idx, total_chunks):
            chunk = chunks[chunk_pos]
            raw_text = await asyncio.to_thread(self.backend.transcribe_chunk, chunk)
            cleaned_text = clean_subtitle_text(raw_text)
            if cleaned_text:
                s_ms = max(prev_end_ms, max(0, min(duration_ms, int(chunk.start_ms))))
                e_ms = max(s_ms, min(duration_ms, int(chunk.end_ms)))
                normalized_acc.append(
                    TranscriptSegment(
                        idx=len(normalized_acc),
                        start_ms=s_ms,
                        end_ms=e_ms,
                        text=cleaned_text,
                    )
                )
                prev_end_ms = e_ms

            next_pos = chunk_pos + 1
            current_ckpt = TranscriptionCheckpoint(
                next_chunk_index=next_pos,
                total_chunks=total_chunks,
                duration_ms=duration_ms,
                completed_segments=tuple(normalized_acc),
            )
            await _invoke_on_chunk_done(on_chunk_done, current_ckpt)

            # Check preemption strictly BETWEEN chunks (never mid-chunk, never if 100% done).
            if next_pos < total_chunks and await _evaluate_should_yield(should_yield):
                raise PreemptedError(current_ckpt)

        _assert_segment_invariants(normalized_acc, duration_ms)
        return normalized_acc

    async def transcribe_audio_file(
        self,
        path: str | Path,
        *,
        expected_meta: FileMetaLike | None = None,
        expected_dev: int | None = None,
        expected_ino: int | None = None,
        expected_size: int | None = None,
        expected_sha256: str | None = None,
        vad_model_path: str | Path | None = None,
        checkpoint: TranscriptionCheckpoint | None = None,
        should_yield: Callable[[], bool | Awaitable[bool]] | None = None,
        on_chunk_done: Callable[[TranscriptionCheckpoint], Any] | None = None,
        ffmpeg_path: str | Path | None = None,
    ) -> list[TranscriptSegment]:
        """End-to-end verified local audio decode -> VAD -> 100%-complete chunked ASR."""
        pcm = await async_decode_verified_audio_to_pcm_f32le(
            path,
            expected_dev=expected_dev,
            expected_ino=expected_ino,
            expected_size=expected_size,
            expected_sha256=expected_sha256,
            expected_meta=expected_meta,
            ffmpeg_path=ffmpeg_path,
        )
        duration_ms = pcm_f32le_duration_ms(pcm, sample_rate=PCM_SAMPLE_RATE)
        chunks = segment_audio_vad(
            pcm,
            sample_rate=PCM_SAMPLE_RATE,
            vad_model_path=vad_model_path,
        )
        return await self.transcribe_chunks(
            chunks,
            duration_ms=duration_ms,
            checkpoint=checkpoint,
            should_yield=should_yield,
            on_chunk_done=on_chunk_done,
        )
