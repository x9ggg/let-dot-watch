"""Pure platform-agnostic contracts, safe JSON helpers, and API envelope guard.

This module intentionally performs zero network or disk I/O so every platform
adapter parser stays pure, deterministic, and directly property-testable.

Envelope classification patterns (multi-status-key non-zero precedence,
``filter_detail`` #795 handling, and non-false-positive captcha checks) are
informed by Douyin_TikTok_Download_API (Apache-2.0); see NOTICE.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal, Protocol, runtime_checkable

Platform = Literal["youtube", "bilibili", "xhs", "douyin"]
VALID_PLATFORMS: Final[tuple[Platform, ...]] = ("youtube", "bilibili", "xhs", "douyin")

ContentKind = Literal["video", "note", "article", "gallery"]
SubtitleFormat = Literal["json3", "vtt", "srt", "bcc", "plain"]
EnvelopeOutcome = Literal["ok", "business_error", "risk_control", "auth_expired"]

#: Status keys checked across all supported upstream APIs; non-zero always wins.
ENVELOPE_STATUS_KEYS: Final[tuple[str, ...]] = (
    "status_code",
    "statusCode",
    "error_code",
    "code",
    "ret",
    "errno",
    "err_no",
)

ENVELOPE_MESSAGE_KEYS: Final[tuple[str, ...]] = (
    "status_msg",
    "statusMsg",
    "message",
    "msg",
    "error_msg",
)

#: Envelope integer codes that explicitly indicate anti-bot / risk control.
RISK_ENVELOPE_CODES: Final[frozenset[int]] = frozenset(
    {
        -352,  # Bilibili risk check failed
        -412,  # Bilibili request intercepted
        -509,  # Bilibili rate limited
        -799,  # Bilibili too frequent
        10000,  # Douyin/ByteDance verification required
        300011,  # XHS risk / abnormal access
        300012,  # XHS captcha / frequency limit
        300015,  # XHS security verification
    }
)

#: Envelope integer codes that explicitly mean the user session expired / login required.
AUTH_ENVELOPE_CODES: Final[frozenset[int]] = frozenset(
    {
        -100,  # XHS login expired
        -101,  # Bilibili not logged in
        2483,  # Douyin login required
        300013,  # XHS session expired
    }
)

#: Envelope integer codes describing deleted/private/missing content (NOT risk control).
BUSINESS_ENVELOPE_CODES: Final[frozenset[int]] = frozenset(
    {
        -404,  # Bilibili not found
        2,  # Douyin invalid id
        2053,  # Douyin aweme unavailable
        10201,  # user not found
        10204,  # item not found or not viewable
        12002,  # Bilibili comments closed
        12006,  # Bilibili no such comment
        53013,  # Bilibili private space
        62002,  # Bilibili video invisible
        62004,  # Bilibili video under review
        62012,  # Bilibili uploader only
        100002,  # user not found
        310000,  # XHS note not found / deleted
    }
)

#: Single-object detail keys whose empty/null value on HTTP 200 without filter_detail
#: indicates a withheld empty shell. List keys (aweme_list, medias, notes, collects_list)
#: are deliberately excluded (#790).
SINGLE_OBJECT_DETAIL_KEYS: Final[tuple[str, ...]] = (
    "aweme_detail",
    "aweme_info",
    "itemInfo",
    "userInfo",
    "user_info",
)

#: HTTP status codes that signal platform risk control or rate limiting.
RISK_HTTP_STATUSES: Final[frozenset[int]] = frozenset({403, 405, 412, 429, 444})
AUTH_HTTP_STATUSES: Final[frozenset[int]] = frozenset({401})
BUSINESS_HTTP_STATUSES: Final[frozenset[int]] = frozenset({400, 404, 410, 451})

#: Lowercased markers scanned ONLY on non-JSON / non-zero-envelope error bodies.
CHALLENGE_BODY_MARKERS: Final[tuple[str, ...]] = (
    "verify_center",
    "verify_page",
    "verifycenter",
    "captcha",
    "secsdk",
    "byted_acrawler",
    "slide_verify",
    "punish",
)

AUTH_MESSAGE_MARKERS: Final[tuple[str, ...]] = (
    "login",
    "not logged",
    "unauthorized",
    "未登录",
    "请先登录",
    "登录已过期",
)

MARKER_SCAN_CHARS: Final[int] = 4096


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SourceError(Exception):
    """Base error for platform source adapters and parsers."""

    def __init__(self, message: str, *, platform: Platform | None = None) -> None:
        super().__init__(message)
        self.platform = platform


class InvalidSourceURLError(SourceError):
    """URL or content identifier does not belong to or is invalid for this platform."""


class UnsupportedCollectionError(SourceError):
    """Collection is explicitly unsupported (e.g. YouTube Watch Later `WL`)."""


class SourceNotFoundError(SourceError):
    """Content is deleted, private, filtered (`filter_detail`), or does not exist."""


class SourceRiskControlError(SourceError):
    """Upstream refused request due to captcha, 403/412/429, or withheld empty shell."""


class SourceAuthExpiredError(SourceError):
    """Platform credentials are missing, expired, or require re-login."""


class UpstreamSchemaError(SourceError):
    """Upstream payload cannot be interpreted as a valid response."""


# ---------------------------------------------------------------------------
# Normalized contracts
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ParsedURL:
    """Normalized URL / identifier parse result."""

    platform: Platform
    content_id: str
    canonical_url: str
    part_id: str = "1"
    collection_id: str | None = None
    is_collection: bool = False
    extra: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AudioTrack:
    """Minimal audio or fallback media stream candidate for ASR extraction."""

    url: str
    backup_urls: tuple[str, ...] = ()
    format: str = "m4a"
    bitrate_kbps: int | None = None
    size_bytes: int | None = None
    is_audio_only: bool = True
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class SubtitleAsset:
    """Caption/subtitle asset available on the zero-ASR fast lane."""

    language: str
    format: SubtitleFormat = "vtt"
    url: str | None = None
    content: str | None = None
    is_auto: bool = False


@dataclass(frozen=True, slots=True)
class SpriteSpec:
    """Storyboard / videoshot sprite sheet metadata for zero-video-download previews."""

    image_urls: tuple[str, ...]
    rows: int
    cols: int
    frame_width: int
    frame_height: int
    timestamps_ms: tuple[int, ...] = ()
    interval_ms: int | None = None
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class RawContentItem:
    """Unified platform-normalized content representation before pipeline processing."""

    platform: Platform
    content_id: str
    part_id: str = "1"
    content_kind: ContentKind = "video"
    title: str = ""
    author: str = ""
    url: str = ""
    duration_sec: float = 0.0
    description: str = ""
    full_text: str | None = None
    platform_summary: str | None = None
    tags: tuple[str, ...] = ()
    subtitles: tuple[SubtitleAsset, ...] = ()
    audio_tracks: tuple[AudioTrack, ...] = ()
    video_urls: tuple[str, ...] = ()
    image_urls: tuple[str, ...] = ()
    live_clips: tuple[str, ...] = ()
    sprite: SpriteSpec | None = None
    headers: dict[str, str] = field(default_factory=dict)
    is_deleted: bool = False
    is_private: bool = False
    media_withheld: bool = False
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class CollectionEntry:
    """One item listed on a dedicated collection/playlist page."""

    platform: Platform
    content_id: str
    part_id: str = "1"
    title: str = ""
    author: str = ""
    url: str = ""
    content_kind: ContentKind = "video"
    duration_sec: float = 0.0
    raw_item: RawContentItem | None = None


@dataclass(frozen=True, slots=True)
class CollectionPage:
    """One page from a dedicated collection/playlist scan."""

    items: list[CollectionEntry]
    has_more: bool
    next_cursor: str | None = None


@runtime_checkable
class SourceAdapter(Protocol):
    """Protocol implemented by all 4 platform adapters."""

    platform: Platform

    def parse_url(self, raw_url: str) -> ParsedURL: ...

    async def fetch_collection_page(
        self,
        collection_id: str,
        cursor: str | None = None,
        *,
        auth: Mapping[str, Any] | None = None,
    ) -> CollectionPage: ...

    async def fetch_item_detail(
        self,
        content_id: str,
        *,
        part_id: str = "1",
        auth: Mapping[str, Any] | None = None,
    ) -> RawContentItem: ...


# ---------------------------------------------------------------------------
# Safe pure JSON coercion helpers (zero bare KeyError / TypeError)
# ---------------------------------------------------------------------------


def safe_mapping(value: Any) -> Mapping[str, Any]:
    """Return ``value`` if it is a mapping, otherwise an empty dict."""
    return value if isinstance(value, Mapping) else {}


def safe_list(value: Any) -> list[Any]:
    """Return ``list(value)`` for non-string sequences, or ``[]`` for None/invalid (#790)."""
    if value is None or isinstance(value, (str, bytes, bytearray)):
        return []
    if isinstance(value, Sequence):
        return list(value)
    return []


def safe_mapping_list(value: Any) -> list[Mapping[str, Any]]:
    """Return all mapping items from ``safe_list(value)``, skipping nulls/junk."""
    return [item for item in safe_list(value) if isinstance(item, Mapping)]


def safe_str(value: Any, *, strip: bool = True) -> str:
    """Coerce string/number (excluding bool) to str, or empty string."""
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, str):
        return value.strip() if strip else value
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def safe_int(value: Any) -> int | None:
    """Parse an integer cleanly, rejecting booleans and malformed values."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, str):
        text = value.strip()
        if not text or not text.isascii():
            return None
        if text[0] in "+-" and text[1:].isdigit():
            return int(text)
        if text.isdigit():
            return int(text)
    return None


def safe_float(value: Any, default: float = 0.0) -> float:
    """Parse a finite float cleanly, returning ``default`` on invalid values."""
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        val = float(value)
        return val if val == val and val not in (float("inf"), float("-inf")) else default
    if isinstance(value, str):
        try:
            val = float(value.strip())
            return val if val == val and val not in (float("inf"), float("-inf")) else default
        except ValueError:
            return default
    return default


def safe_bool(value: Any, default: bool = False) -> bool:
    """Parse platform boolean representations (bool, 0/1, 'true'/'false', '0'/'1')."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"1", "true", "yes"}:
            return True
        if lowered in {"0", "false", "no", ""}:
            return False
    return default


def normalize_https_url(url: Any) -> str | None:
    """Normalize protocol-relative or http URLs to https; reject non-http(s) strings."""
    text = safe_str(url)
    if not text:
        return None
    if text.startswith("//"):
        return f"https:{text}"
    if text.startswith("http://"):
        return f"https://{text[7:]}"
    if text.startswith("https://"):
        return text
    return None


def clean_http_urls(urls: Sequence[Any]) -> list[str]:
    """Deduplicate and preserve order for valid http(s) URLs."""
    seen: set[str] = set()
    out: list[str] = []
    for raw in urls:
        text = safe_str(raw)
        if not text:
            continue
        if text.startswith("//"):
            text = f"https:{text}"
        if not text.startswith(("http://", "https://")):
            continue
        if text not in seen:
            seen.add(text)
            out.append(text)
    return out


# ---------------------------------------------------------------------------
# Safe API envelope checker
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class EnvelopeCheckResult:
    """Result of evaluating an upstream API response envelope."""

    outcome: EnvelopeOutcome
    status_code: int | None
    rule: str
    message: str | None = None

    @property
    def ok(self) -> bool:
        return self.outcome == "ok"


def _extract_envelope_statuses(payload: Mapping[str, Any]) -> tuple[list[int], bool]:
    """Return ``(non_zero_codes, zero_seen)`` across all recognized status keys."""
    non_zero: list[int] = []
    zero_seen = False
    for key in ENVELOPE_STATUS_KEYS:
        if key not in payload:
            continue
        parsed = safe_int(payload.get(key))
        if parsed is None:
            continue
        if parsed == 0:
            zero_seen = True
        else:
            non_zero.append(parsed)
    return non_zero, zero_seen


def _extract_envelope_message(payload: Mapping[str, Any]) -> str | None:
    for key in ENVELOPE_MESSAGE_KEYS:
        msg = safe_str(payload.get(key))
        if msg:
            return msg
    return None


def _has_valid_filter_detail(
    payload: Mapping[str, Any], *, requested_id: str | None = None
) -> tuple[bool, str | None]:
    """Check #795: ``filter_detail`` naming the post explains a deleted/filtered null detail."""
    detail = payload.get("filter_detail")
    if not isinstance(detail, Mapping):
        return False, None
    reason = safe_str(detail.get("filter_reason"))
    detail_msg = (
        safe_str(detail.get("detail_msg"))
        or safe_str(detail.get("notice"))
        or safe_str(detail.get("msg"))
    )
    aweme_id = safe_str(detail.get("aweme_id")) or safe_str(detail.get("note_id"))
    if requested_id is not None:
        if aweme_id and aweme_id == requested_id:
            return True, reason or detail_msg or "filtered"
        if reason:
            return True, reason
        return False, None
    if aweme_id or reason or detail_msg:
        return True, reason or detail_msg or "filtered"
    return False, None


def check_api_envelope(
    payload: Any,
    *,
    http_status: int = 200,
    raw_text: str | None = None,
    requested_id: str | None = None,
) -> EnvelopeCheckResult:
    """Classify an upstream API payload safely without false-triggering on user content.

    Key invariants:
    1. Multi-status-key non-zero wins (e.g. ``{"status_code": 0, "code": 10000}`` -> 10000).
    2. When the envelope is a well-formed JSON mapping with status ``0`` (success),
       user content text/title/description containing ``"captcha"`` or other challenge
       strings is NEVER scanned or misclassified as risk control.
    3. Deleted/private posts carrying ``filter_detail`` alongside null ``aweme_detail``
       (#795) classify as ``business_error``, never ``risk_control``.
    4. Null/empty list fields (e.g. ``aweme_list: null``, ``medias: null``, #790) are
       valid empty results, never ``risk_control``.
    """
    envelope = payload if isinstance(payload, Mapping) else None

    if envelope is not None:
        non_zero, zero_seen = _extract_envelope_statuses(envelope)
        msg = _extract_envelope_message(envelope)

        # 1. Any non-zero status code takes precedence over any sibling 0.
        if non_zero:
            for code in non_zero:
                if code in RISK_ENVELOPE_CODES:
                    return EnvelopeCheckResult("risk_control", code, "envelope.risk_code", msg)
            for code in non_zero:
                if code in AUTH_ENVELOPE_CODES:
                    return EnvelopeCheckResult("auth_expired", code, "envelope.auth_code", msg)
            for code in non_zero:
                if code in BUSINESS_ENVELOPE_CODES:
                    return EnvelopeCheckResult(
                        "business_error", code, "envelope.business_code", msg
                    )
            first_code = non_zero[0]
            if msg:
                lowered = msg.lower()
                if any(marker in lowered for marker in CHALLENGE_BODY_MARKERS):
                    return EnvelopeCheckResult(
                        "risk_control", first_code, "envelope.risk_message", msg
                    )
                if any(marker in lowered for marker in AUTH_MESSAGE_MARKERS):
                    return EnvelopeCheckResult(
                        "auth_expired", first_code, "envelope.auth_message", msg
                    )
            return EnvelopeCheckResult("business_error", first_code, "envelope.nonzero", msg)

        # 2. XHS/generic explicit `success: false` without numeric error code.
        if envelope.get("success") is False:
            lowered = (msg or "").lower()
            if any(marker in lowered for marker in CHALLENGE_BODY_MARKERS):
                return EnvelopeCheckResult("risk_control", None, "envelope.success_false_risk", msg)
            if any(marker in lowered for marker in AUTH_MESSAGE_MARKERS):
                return EnvelopeCheckResult("auth_expired", None, "envelope.success_false_auth", msg)
            return EnvelopeCheckResult("business_error", None, "envelope.success_false", msg)

        # 3. Structural platform risk flags inside a code=0 response (Bilibili).
        data_node = envelope.get("data")
        if isinstance(data_node, Mapping):
            if data_node.get("is_risk") is True:
                return EnvelopeCheckResult("risk_control", 0, "data.is_risk", msg)
            if safe_str(data_node.get("v_voucher")):
                return EnvelopeCheckResult("risk_control", 0, "data.v_voucher", msg)

        # 4. Single-object empty/null detail vs #795 filter_detail.
        for key in SINGLE_OBJECT_DETAIL_KEYS:
            if key in envelope:
                val = envelope.get(key)
                is_empty = val is None or (isinstance(val, Mapping) and len(val) == 0)
                if is_empty:
                    has_filter, filter_reason = _has_valid_filter_detail(
                        envelope, requested_id=requested_id
                    )
                    if has_filter:
                        return EnvelopeCheckResult(
                            "business_error", 0, "envelope.filter_detail", filter_reason
                        )
                    return EnvelopeCheckResult(
                        "risk_control", 0, f"payload.withheld_{key}", msg
                    )

        # 5. Completely empty JSON object on 200 is a hollow shell.
        if len(envelope) == 0 and http_status == 200:
            return EnvelopeCheckResult("risk_control", None, "payload.empty_object", None)

        # 6. Well-formed success envelope (status == 0) — NEVER scan content for "captcha"!
        if zero_seen and 200 <= http_status < 300:
            return EnvelopeCheckResult("ok", 0, "envelope.ok", msg)

        # Well-formed JSON object without explicit status key on HTTP 2xx (e.g. yt-dlp/Google API)
        if 200 <= http_status < 300:
            return EnvelopeCheckResult("ok", None, "json.ok", msg)

    # HTTP-level error classification when no JSON envelope explained it
    if http_status in AUTH_HTTP_STATUSES:
        return EnvelopeCheckResult("auth_expired", None, f"http.{http_status}", None)
    if http_status in RISK_HTTP_STATUSES:
        return EnvelopeCheckResult("risk_control", None, f"http.{http_status}", None)
    if http_status in BUSINESS_HTTP_STATUSES:
        return EnvelopeCheckResult("business_error", None, f"http.{http_status}", None)

    # Non-JSON / raw text body challenge check (only when valid status=0 JSON envelope is absent)
    if raw_text is not None:
        head = raw_text[:MARKER_SCAN_CHARS].lower()
        for marker in CHALLENGE_BODY_MARKERS:
            if marker in head:
                return EnvelopeCheckResult(
                    "risk_control", None, f"body.marker.{marker}", f"matched {marker}"
                )
        if not raw_text.strip() and http_status == 200:
            return EnvelopeCheckResult("risk_control", None, "body.empty", None)

    if envelope is None and http_status >= 500:
        return EnvelopeCheckResult("risk_control", None, f"http.{http_status}", None)

    if envelope is None:
        return EnvelopeCheckResult("business_error", None, "payload.non_mapping", None)

    return EnvelopeCheckResult("ok", None, "default.ok", None)


def raise_for_envelope(result: EnvelopeCheckResult, *, platform: Platform) -> None:
    """Convert a non-OK ``EnvelopeCheckResult`` into the appropriate typed ``SourceError``."""
    if result.ok:
        return
    detail = f"{result.rule}"
    if result.status_code is not None:
        detail += f" (code={result.status_code})"
    if result.message:
        detail += f": {result.message}"
    if result.outcome == "risk_control":
        raise SourceRiskControlError(f"{platform} risk control: {detail}", platform=platform)
    if result.outcome == "auth_expired":
        raise SourceAuthExpiredError(f"{platform} authentication required: {detail}", platform=platform)
    raise SourceNotFoundError(f"{platform} content unavailable: {detail}", platform=platform)


__all__ = [
    "AUTH_ENVELOPE_CODES",
    "BUSINESS_ENVELOPE_CODES",
    "CHALLENGE_BODY_MARKERS",
    "ENVELOPE_MESSAGE_KEYS",
    "ENVELOPE_STATUS_KEYS",
    "RISK_ENVELOPE_CODES",
    "SINGLE_OBJECT_DETAIL_KEYS",
    "VALID_PLATFORMS",
    "AudioTrack",
    "CollectionEntry",
    "CollectionPage",
    "ContentKind",
    "EnvelopeCheckResult",
    "EnvelopeOutcome",
    "InvalidSourceURLError",
    "ParsedURL",
    "Platform",
    "RawContentItem",
    "SourceAdapter",
    "SourceAuthExpiredError",
    "SourceError",
    "SourceNotFoundError",
    "SourceRiskControlError",
    "SpriteSpec",
    "SubtitleAsset",
    "SubtitleFormat",
    "UnsupportedCollectionError",
    "UpstreamSchemaError",
    "check_api_envelope",
    "clean_http_urls",
    "normalize_https_url",
    "raise_for_envelope",
    "safe_bool",
    "safe_float",
    "safe_int",
    "safe_list",
    "safe_mapping",
    "safe_mapping_list",
    "safe_str",
]
