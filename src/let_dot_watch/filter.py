"""Zero-cost local pre-filter for background collection items.

Rules (SPEC §6.3):
- Direct user shares (``source_type != "collection"``, e.g. ``"share"``) ALWAYS bypass.
- Only ``source_type == "collection"`` items are evaluated locally before notifying Dot.
- Filters:
  1. Pure duplicate text / content already present in the library.
  2. Obvious hard-ad / DM-bait templates (carefully scoped to avoid false positives on
     legitimate educational/technical discussions).
  3. BGM-only video shells: ``duration_sec > 15`` with fewer than 15 effective characters.
- Filtered items are never silently dropped: the pipeline stores ``status='filtered'``
  alongside the explicit ``filter_reason`` so the user can inspect or release them.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Collection
from dataclasses import dataclass

# Strip URLs, bracketed audio cues like [音乐]/[BGM]/(Music), hashtags, @mentions,
# and non-word punctuation/symbols when counting effective characters.
_URL_RE = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)
_AUDIO_TAG_RE = re.compile(
    r"[\[\(（【]\s*(?:音乐|背景音乐|纯音乐|bgm|music|applause|掌声|笑声|静音|silence)\s*[\]\)）】]",
    re.IGNORECASE,
)
_HASHTAG_RE = re.compile(r"#[^\s#]+")
_MENTION_RE = re.compile(r"@[^\s@]+")
_EFFECTIVE_CHAR_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf\u3040-\u30ff\uac00-\ud7afA-Za-z0-9]")

# High-confidence standalone DM-bait / hard-ad patterns.
_HARD_AD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "dm_bait_comment_trigger",
        re.compile(
            r"(?:评论区|下方|公屏)\s*(?:扣|回复|打|留)\s*[0-9一二三六689]{1,3}\s*(?:免费)?(?:领|发你|送|获取)",
            re.IGNORECASE,
        ),
    ),
    (
        "dm_bait_direct_message",
        re.compile(
            r"(?:私信|后台回复|滴我|戳我).{0,10}(?:免费领|领取资料|发你|拿资料|领教程|进群|加微|加[vV])",
            re.IGNORECASE,
        ),
    ),
    (
        "dm_bait_wechat_funnel",
        re.compile(
            r"(?:加(?:微|微信|[vV]|[wW][xX])|薇芯|威信|微信号|vx[:：]|v[:：]\s*[a-zA-Z0-9_-]{4,}).{0,16}(?:领|免费|咨询|报价|下单|进群|资料)",
            re.IGNORECASE,
        ),
    ),
    (
        "hard_ad_shopping_cart",
        re.compile(
            r"(?:点击|点开)?(?:左下角|下方)?(?:小黄车|购物车|商品橱窗|同款链接).{0,14}(?:下单|抢购|立减|到手价|限时|拍一发)",
            re.IGNORECASE,
        ),
    ),
    (
        "hard_ad_flash_sale",
        re.compile(
            r"(?:限时(?:特惠|秒杀|福利)|全网最低价|今天下单立减|拍一发[二三两23]|库存不多抓紧拍)",
            re.IGNORECASE,
        ),
    ),
    (
        "dm_bait_english",
        re.compile(
            r"(?:comment\s+['\"]?\w+['\"]?\s+(?:and\s+i(?:'ll| will)\s+)?(?:dm|send)\s+you|dm\s+me\s+['\"]?\w+['\"]?\s+(?:for|to\s+get)\s+(?:the\s+)?(?:free|link|guide))",
            re.IGNORECASE,
        ),
    ),
)

# Secondary promotional signals; require multiple distinct hits in a short promotional shell.
_SOFT_AD_MARKERS: tuple[re.Pattern[str], ...] = (
    re.compile(r"小黄车|购物车|商品橱窗", re.IGNORECASE),
    re.compile(r"评论区扣|公屏扣|扣\s*[1689]", re.IGNORECASE),
    re.compile(r"私信(?:我|领|发)", re.IGNORECASE),
    re.compile(r"加(?:微|微信|[vV][xX]?)", re.IGNORECASE),
    re.compile(r"免费领(?:取)?(?:资料|教程|模板|课程)?", re.IGNORECASE),
    re.compile(r"点击(?:下方|左下角)?链接(?:购买|下单|领取)", re.IGNORECASE),
    re.compile(r"限时(?:特惠|秒杀|折扣|优惠)", re.IGNORECASE),
    re.compile(r"link\s+in\s+bio|dm\s+me|check\s+my\s+shop", re.IGNORECASE),
)

BGM_MIN_DURATION_SEC: float = 15.0
BGM_MIN_EFFECTIVE_CHARS: int = 15


@dataclass(frozen=True, slots=True)
class FilterDecision:
    """Result of the zero-cost local pre-filter."""

    passed: bool
    reason: str | None = None
    effective_chars: int = 0
    text_hash: str | None = None


def extract_effective_text(text: str) -> str:
    """Strip URLs, hashtags, mentions, audio tags, and punctuation to measure real signal."""
    cleaned = _URL_RE.sub(" ", text)
    cleaned = _AUDIO_TAG_RE.sub(" ", cleaned)
    cleaned = _HASHTAG_RE.sub(" ", cleaned)
    cleaned = _MENTION_RE.sub(" ", cleaned)
    return "".join(_EFFECTIVE_CHAR_RE.findall(cleaned))


def count_effective_chars(text: str) -> int:
    """Return the count of meaningful CJK/alphanumeric characters."""
    return len(extract_effective_text(text))


def compute_text_fingerprint(text: str) -> str | None:
    """Return a deterministic SHA-256 hex digest of normalized effective text, or None if empty."""
    effective = extract_effective_text(text).lower()
    if not effective:
        return None
    return hashlib.sha256(effective.encode("utf-8")).hexdigest()


def _detect_ad_or_dm_bait(title: str, full_text: str, effective_chars: int) -> str | None:
    combined = f"{title}\n{full_text}".strip()
    if not combined:
        return None

    for tag, pattern in _HARD_AD_PATTERNS:
        if pattern.search(combined):
            return f"ad_template:{tag}"

    soft_hits = sum(1 for marker in _SOFT_AD_MARKERS if marker.search(combined))
    # Short promotional captions with >= 2 distinct funnel markers, or any text with >= 4 markers
    # while remaining relatively short (< 400 effective chars), are classified as ad/DM-bait.
    if (soft_hits >= 2 and effective_chars < 180) or (soft_hits >= 4 and effective_chars < 400):
        return f"ad_template:multi_signal({soft_hits})"

    return None


def evaluate_prefilter(
    *,
    source_type: str,
    full_text: str,
    title: str = "",
    duration_sec: float | None = None,
    content_kind: str = "video",
    is_duplicate: bool = False,
    existing_text_hashes: Collection[str] | None = None,
) -> FilterDecision:
    """Apply zero-cost local pre-filtering rules.

    Parameters
    ----------
    source_type:
        ``"share"`` (or anything other than ``"collection"``) ALWAYS passes unconditionally.
        Only ``"collection"`` items are subject to local filtering.
    full_text:
        Complete extracted transcript or note/article body.
    title:
        Item title (checked together with ``full_text`` for ad/DM-bait templates).
    duration_sec:
        Media duration in seconds (``None`` or ``0`` for text/image notes).
    content_kind:
        ``"video"``, ``"note"``, ``"article"``, or ``"gallery"``.
    is_duplicate:
        Explicit duplicate flag from storage lookup.
    existing_text_hashes:
        Optional set/collection of SHA-256 fingerprints of already-processed items.
    """
    eff_chars = count_effective_chars(full_text)
    text_hash = compute_text_fingerprint(full_text)

    # SPEC §6.3 hard rule: direct shares ALWAYS bypass local pre-filter.
    if source_type != "collection":
        return FilterDecision(
            passed=True,
            reason=None,
            effective_chars=eff_chars,
            text_hash=text_hash,
        )

    # 1. Pure duplicates (explicit flag or identical non-trivial text fingerprint).
    if is_duplicate:
        return FilterDecision(
            passed=False,
            reason="duplicate_content",
            effective_chars=eff_chars,
            text_hash=text_hash,
        )
    if (
        text_hash is not None
        and eff_chars >= BGM_MIN_EFFECTIVE_CHARS
        and existing_text_hashes is not None
        and text_hash in existing_text_hashes
    ):
        return FilterDecision(
            passed=False,
            reason="duplicate_transcript",
            effective_chars=eff_chars,
            text_hash=text_hash,
        )

    # 2. BGM-only video shell: duration_sec > 15 with < 15 effective chars.
    if (
        content_kind == "video"
        and duration_sec is not None
        and duration_sec > BGM_MIN_DURATION_SEC
        and eff_chars < BGM_MIN_EFFECTIVE_CHARS
    ):
        return FilterDecision(
            passed=False,
            reason=(
                f"bgm_only_shell:duration={duration_sec:.1f}s,"
                f"effective_chars={eff_chars}"
            ),
            effective_chars=eff_chars,
            text_hash=text_hash,
        )

    # 3. Obvious ad / DM-bait templates.
    ad_reason = _detect_ad_or_dm_bait(title, full_text, eff_chars)
    if ad_reason is not None:
        return FilterDecision(
            passed=False,
            reason=ad_reason,
            effective_chars=eff_chars,
            text_hash=text_hash,
        )

    return FilterDecision(
        passed=True,
        reason=None,
        effective_chars=eff_chars,
        text_hash=text_hash,
    )


__all__ = [
    "BGM_MIN_DURATION_SEC",
    "BGM_MIN_EFFECTIVE_CHARS",
    "FilterDecision",
    "compute_text_fingerprint",
    "count_effective_chars",
    "evaluate_prefilter",
    "extract_effective_text",
]
