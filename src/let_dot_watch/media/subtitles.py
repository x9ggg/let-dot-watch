"""Subtitle parsing (YouTube json3, WebVTT/SRT, Bilibili bcc) and quality gate."""

from __future__ import annotations

import html
import json
import math
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

_TAG_RE = re.compile(r"<[^>]+>")
_ZERO_WIDTH_RE = re.compile(r"[\ufeff\u200b\u200c\u200d\u2060]")
_WHITESPACE_RE = re.compile(r"\s+")
_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)
_NON_SPEECH_LINE_RE = re.compile(
    r"^(?:[\s♪♫🎵🎶\-–—~*·•]+|[\[\(（【][^\]\)）】]{1,40}[\]\)）】])+$"
)

# Matches WebVTT/SRT timestamp lines:
#   00:00:01.200 --> 00:00:03.500 [optional cue settings]
#   00:01.200 --> 00:03.500
#   00:00:01,200 --> 00:00:03,500
_CUE_TIME_RE = re.compile(
    r"^\s*(?P<start>(?:\d{1,3}:)?\d{1,2}:\d{2}(?:[.,]\d{1,3})?)\s*-->\s*"
    r"(?P<end>(?:\d{1,3}:)?\d{1,2}:\d{2}(?:[.,]\d{1,3})?)(?:\s+.*)?$"
)


@dataclass(frozen=True, slots=True)
class TranscriptSegment:
    """Normalized, timestamp-bounded transcript segment."""

    idx: int
    start_ms: int
    end_ms: int
    text: str

    def to_dict(self) -> dict[str, int | str]:
        return {
            "idx": self.idx,
            "start_ms": self.start_ms,
            "end_ms": self.end_ms,
            "text": self.text,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TranscriptSegment:
        return cls(
            idx=int(data["idx"]),
            start_ms=int(data["start_ms"]),
            end_ms=int(data["end_ms"]),
            text=str(data["text"]),
        )


@dataclass(frozen=True, slots=True)
class SubtitleQualityResult:
    """Decision from the SPEC §4.2 subtitle quality gate."""

    ok: bool
    reason: str
    char_count: int
    coverage_ratio: float


def clean_subtitle_text(raw: str) -> str:
    """Strip inline cue markup, unescape HTML entities, and normalize spaces."""
    text = _ZERO_WIDTH_RE.sub("", raw)
    text = _TAG_RE.sub("", text)
    text = html.unescape(text)
    text = text.replace("\u00a0", " ")
    text = _WHITESPACE_RE.sub(" ", text).strip()
    return text


def normalize_segments(
    raw_segments: Sequence[tuple[int, int, str]],
    *,
    duration_ms: int | None = None,
) -> list[TranscriptSegment]:
    """Clean, clamp, sort monotonically, and re-index transcript segments.

    Guarantees for every output segment:
    - ``text`` is non-empty after cleanup.
    - ``0 <= start_ms <= end_ms`` (and ``<= duration_ms`` when provided).
    - ``segments[i].start_ms <= segments[i + 1].start_ms``.
    - ``segments[i].idx == i``.
    """
    max_ms = max(0, int(duration_ms)) if duration_ms is not None else None
    cleaned: list[tuple[int, int, str]] = []
    for raw_start, raw_end, raw_text in raw_segments:
        text = clean_subtitle_text(raw_text)
        if not text:
            continue
        start_ms = max(0, int(raw_start))
        end_ms = max(start_ms, int(raw_end))
        if max_ms is not None:
            start_ms = min(start_ms, max_ms)
            end_ms = min(max(start_ms, end_ms), max_ms)
        cleaned.append((start_ms, end_ms, text))

    cleaned.sort(key=lambda item: (item[0], item[1]))
    return [
        TranscriptSegment(idx=i, start_ms=start_ms, end_ms=end_ms, text=text)
        for i, (start_ms, end_ms, text) in enumerate(cleaned)
    ]


def _decode_text(content: str | bytes) -> str:
    if isinstance(content, bytes):
        return content.decode("utf-8", errors="replace")
    return content


def _parse_json_obj(payload: str | bytes | Mapping[str, Any] | Sequence[Any]) -> Any:
    if isinstance(payload, (str, bytes)):
        text = _decode_text(payload).strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return None
    return payload


def _to_finite_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    return num


def _to_int_ms(value: Any) -> int | None:
    num = _to_finite_float(value)
    if num is None:
        return None
    return round(num)


def parse_youtube_json3(
    payload: str | bytes | Mapping[str, Any],
    *,
    duration_ms: int | None = None,
) -> list[TranscriptSegment]:
    """Parse YouTube ``json3`` captions into normalized monotonic segments."""
    data = _parse_json_obj(payload)
    if not isinstance(data, Mapping):
        return []
    events = data.get("events")
    if not isinstance(events, list):
        return []

    parsed_events: list[tuple[int, int | None, str]] = []
    for ev in events:
        if not isinstance(ev, Mapping):
            continue
        start_ms = _to_int_ms(ev.get("tStartMs"))
        if start_ms is None:
            continue
        dur_ms = _to_int_ms(ev.get("dDurationMs"))
        segs = ev.get("segs")
        if not isinstance(segs, list):
            continue
        parts: list[str] = []
        for seg in segs:
            if isinstance(seg, Mapping):
                utf8 = seg.get("utf8")
                if isinstance(utf8, str):
                    parts.append(utf8)
        text = "".join(parts)
        if not clean_subtitle_text(text):
            continue
        parsed_events.append((start_ms, dur_ms, text))

    raw_segments: list[tuple[int, int, str]] = []
    for idx, (start_ms, dur_ms, text) in enumerate(parsed_events):
        if dur_ms is not None and dur_ms >= 0:
            end_ms = start_ms + dur_ms
        elif idx + 1 < len(parsed_events) and parsed_events[idx + 1][0] >= start_ms:
            end_ms = parsed_events[idx + 1][0]
        else:
            end_ms = start_ms
        raw_segments.append((start_ms, end_ms, text))

    return normalize_segments(raw_segments, duration_ms=duration_ms)


def _parse_timestamp_to_ms(token: str) -> int | None:
    """Parse ``HH:MM:SS.mmm`` / ``MM:SS.mmm`` / ``HH:MM:SS,mmm`` into integer ms."""
    token = token.strip()
    if "," in token:
        main, frac = token.split(",", 1)
    elif "." in token:
        main, frac = token.split(".", 1)
    else:
        main, frac = token, "0"

    parts = main.split(":")
    if len(parts) == 2:
        hours_s, minutes_s, seconds_s = "0", parts[0], parts[1]
    elif len(parts) == 3:
        hours_s, minutes_s, seconds_s = parts[0], parts[1], parts[2]
    else:
        return None

    try:
        hours = int(hours_s)
        minutes = int(minutes_s)
        seconds = int(seconds_s)
        frac_digits = frac.strip()
        millis = 0 if not frac_digits else int(frac_digits[:3].ljust(3, "0"))
    except ValueError:
        return None

    if hours < 0 or minutes < 0 or seconds < 0 or millis < 0:
        return None
    return ((hours * 3600) + (minutes * 60) + seconds) * 1000 + millis


def parse_vtt_or_srt(
    content: str | bytes,
    *,
    duration_ms: int | None = None,
) -> list[TranscriptSegment]:
    """Parse WebVTT or SRT subtitle text into normalized monotonic segments."""
    text = _decode_text(content).lstrip("\ufeff")
    if not text.strip():
        return []

    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    raw_segments: list[tuple[int, int, str]] = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i].strip()
        if not line:
            i += 1
            continue

        # Skip WebVTT header and metadata blocks (NOTE, STYLE, REGION).
        upper = line.upper()
        if upper.startswith("WEBVTT") or upper.startswith(("NOTE", "STYLE", "REGION")):
            i += 1
            while i < n and lines[i].strip():
                i += 1
            continue

        match = _CUE_TIME_RE.match(line)
        if not match:
            # Optional cue identifier or SRT numeric sequence index on the preceding line.
            if i + 1 < n:
                next_match = _CUE_TIME_RE.match(lines[i + 1].strip())
                if next_match:
                    i += 1
                    match = next_match
            if not match:
                i += 1
                continue

        start_ms = _parse_timestamp_to_ms(match.group("start"))
        end_ms = _parse_timestamp_to_ms(match.group("end"))
        i += 1

        cue_lines: list[str] = []
        while i < n and lines[i].strip():
            # Guard against malformed cues missing blank line separators.
            if _CUE_TIME_RE.match(lines[i].strip()):
                break
            cue_lines.append(lines[i].strip())
            i += 1

        if start_ms is not None and end_ms is not None and cue_lines:
            raw_segments.append((start_ms, end_ms, " ".join(cue_lines)))

    return normalize_segments(raw_segments, duration_ms=duration_ms)


parse_webvtt = parse_vtt_or_srt
parse_srt = parse_vtt_or_srt


def parse_bilibili_bcc(
    payload: str | bytes | Mapping[str, Any] | Sequence[Any],
    *,
    duration_ms: int | None = None,
) -> list[TranscriptSegment]:
    """Parse Bilibili ``bcc`` JSON captions into normalized monotonic segments."""
    data = _parse_json_obj(payload)
    body: Any
    if isinstance(data, Mapping):
        body = data.get("body")
    elif isinstance(data, list):
        body = data
    else:
        return []

    if not isinstance(body, list):
        return []

    raw_segments: list[tuple[int, int, str]] = []
    for entry in body:
        if not isinstance(entry, Mapping):
            continue
        start_s = _to_finite_float(entry.get("from"))
        end_s = _to_finite_float(entry.get("to"))
        content = entry.get("content")
        if start_s is None or end_s is None or not isinstance(content, str):
            continue
        start_ms = round(start_s * 1000.0)
        end_ms = round(end_s * 1000.0)
        raw_segments.append((start_ms, end_ms, content))

    return normalize_segments(raw_segments, duration_ms=duration_ms)


def parse_subtitles(
    content: str | bytes | Mapping[str, Any],
    fmt: str | None = None,
    *,
    duration_ms: int | None = None,
) -> list[TranscriptSegment]:
    """Parse subtitle payload in ``json3``, ``vtt``/``srt``, or ``bcc`` format."""
    if fmt is not None:
        normalized_fmt = fmt.strip().lower().lstrip(".")
        if normalized_fmt == "json3":
            return parse_youtube_json3(content, duration_ms=duration_ms)
        if normalized_fmt in {"vtt", "webvtt", "srt"}:
            if isinstance(content, Mapping):
                return []
            return parse_vtt_or_srt(content, duration_ms=duration_ms)
        if normalized_fmt == "bcc":
            return parse_bilibili_bcc(content, duration_ms=duration_ms)
        raise ValueError(f"Unsupported subtitle format: {fmt!r}")

    if isinstance(content, Mapping):
        if "events" in content:
            return parse_youtube_json3(content, duration_ms=duration_ms)
        if "body" in content:
            return parse_bilibili_bcc(content, duration_ms=duration_ms)
        return []

    text = _decode_text(content).lstrip("\ufeff").strip()
    if not text:
        return []
    if text.startswith(("{", "[")):
        parsed = _parse_json_obj(text)
        if isinstance(parsed, Mapping):
            if "events" in parsed:
                return parse_youtube_json3(parsed, duration_ms=duration_ms)
            if "body" in parsed:
                return parse_bilibili_bcc(parsed, duration_ms=duration_ms)
            return []
        if isinstance(parsed, list):
            return parse_bilibili_bcc(parsed, duration_ms=duration_ms)
        return []
    return parse_vtt_or_srt(text, duration_ms=duration_ms)


def count_effective_chars(segments: Sequence[TranscriptSegment]) -> int:
    """Count effective alphanumeric/CJK characters across transcript segments."""
    return sum(1 for seg in segments for ch in seg.text if ch.isalnum())


def min_required_subtitle_chars(duration_sec: float | None) -> int:
    """Compute SPEC §4.2 minimum effective character threshold."""
    if duration_sec is None:
        return 20
    if duration_sec < 20.0:
        return 10
    return max(20, int(duration_sec * 0.5))


def _is_repetitive_or_spam(segments: Sequence[TranscriptSegment]) -> tuple[bool, str]:
    """Detect repetitive noise, hallucination loops, or single-token spam."""
    if not segments:
        return True, "empty_subtitles"

    non_speech_count = sum(
        1 for seg in segments if _NON_SPEECH_LINE_RE.match(seg.text.strip()) is not None
    )
    if non_speech_count / len(segments) > 0.6:
        return True, "repetitive_noise"

    norm_lines: list[str] = []
    for seg in segments:
        words = _WORD_RE.findall(seg.text.casefold())
        if words:
            norm_lines.append(" ".join(words))

    if len(norm_lines) >= 2:
        _, top_line_count = Counter(norm_lines).most_common(1)[0]
        if top_line_count >= 2 and (top_line_count / len(norm_lines)) > 0.6:
            return True, "repetitive_noise"

    combined_text = " ".join(seg.text for seg in segments)
    tokens = _WORD_RE.findall(combined_text.casefold())
    if len(tokens) >= 6:
        _, top_tok_count = Counter(tokens).most_common(1)[0]
        if (top_tok_count / len(tokens)) > 0.6:
            return True, "single_token_spam"

    alnum_chars = [ch.casefold() for seg in segments for ch in seg.text if ch.isalnum()]
    if len(alnum_chars) >= 10:
        unique_chars = len(set(alnum_chars))
        _, top_char_count = Counter(alnum_chars).most_common(1)[0]
        if unique_chars <= 2 or (top_char_count / len(alnum_chars)) > 0.65:
            return True, "single_token_spam"

    return False, "ok"


def evaluate_subtitle_quality(
    segments: Sequence[TranscriptSegment],
    duration_sec: float | None = None,
) -> SubtitleQualityResult:
    """Validate subtitle completeness and quality per SPEC §4.2.

    Rejects subtitles when any of the following fail:
    1. Empty segments or zero effective characters.
    2. Character count ``< (10 if duration_sec < 20 else max(20, int(duration_sec * 0.5)))``.
    3. Tail timestamp ``< 0.6 * duration_sec`` (when ``duration_sec > 0``).
    4. Repetitive noise/hallucination lines (>60% identical lines or single-token spam).
    """
    if not segments:
        return SubtitleQualityResult(
            ok=False,
            reason="empty_subtitles",
            char_count=0,
            coverage_ratio=0.0,
        )

    char_count = count_effective_chars(segments)
    tail_ms = max(max(seg.start_ms, seg.end_ms) for seg in segments)

    if duration_sec is not None and duration_sec > 0.0:
        duration_ms = duration_sec * 1000.0
        coverage_ratio = min(1.0, max(0.0, tail_ms / duration_ms))
    else:
        coverage_ratio = 1.0

    if char_count == 0:
        return SubtitleQualityResult(
            ok=False,
            reason="empty_subtitles",
            char_count=0,
            coverage_ratio=coverage_ratio,
        )

    min_chars = min_required_subtitle_chars(duration_sec)
    if char_count < min_chars:
        return SubtitleQualityResult(
            ok=False,
            reason="insufficient_chars",
            char_count=char_count,
            coverage_ratio=coverage_ratio,
        )

    if duration_sec is not None and duration_sec > 0.0 and tail_ms < (0.6 * duration_sec * 1000.0):
        return SubtitleQualityResult(
            ok=False,
            reason="insufficient_coverage",
            char_count=char_count,
            coverage_ratio=coverage_ratio,
        )

    is_spam, spam_reason = _is_repetitive_or_spam(segments)
    if is_spam:
        return SubtitleQualityResult(
            ok=False,
            reason=spam_reason,
            char_count=char_count,
            coverage_ratio=coverage_ratio,
        )

    return SubtitleQualityResult(
        ok=True,
        reason="ok",
        char_count=char_count,
        coverage_ratio=coverage_ratio,
    )


def segments_to_full_text(
    segments: Sequence[TranscriptSegment],
    *,
    separator: str = "\n",
) -> str:
    """Join non-empty transcript segments into a complete text document."""
    return separator.join(seg.text for seg in segments if seg.text.strip())
