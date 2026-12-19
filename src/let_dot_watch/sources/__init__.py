"""Four-platform source adapters (YouTube, Bilibili, Xiaohongshu, Douyin) and collection poller."""

from __future__ import annotations

from collections.abc import Mapping

import httpx

from let_dot_watch.sources.base import (
    VALID_PLATFORMS,
    AudioTrack,
    CollectionEntry,
    CollectionPage,
    ContentKind,
    EnvelopeCheckResult,
    EnvelopeOutcome,
    InvalidSourceURLError,
    ParsedURL,
    Platform,
    RawContentItem,
    SourceAdapter,
    SourceAuthExpiredError,
    SourceError,
    SourceNotFoundError,
    SourceRiskControlError,
    SpriteSpec,
    SubtitleAsset,
    UnsupportedCollectionError,
    UpstreamSchemaError,
    check_api_envelope,
    raise_for_envelope,
)
from let_dot_watch.sources.bilibili import BilibiliAdapter, parse_bilibili_url
from let_dot_watch.sources.douyin import DouyinAdapter, parse_douyin_url
from let_dot_watch.sources.poller import (
    CONSECUTIVE_SEEN_STOP,
    BackoffDecision,
    CollectionPoller,
    PollScanOutcome,
    PureScanResult,
    compute_normal_delay,
    compute_risk_backoff,
    walk_collection_pages,
)
from let_dot_watch.sources.xhs import XHSAdapter, parse_xhs_url
from let_dot_watch.sources.youtube import (
    YouTubeAdapter,
    parse_youtube_url,
    validate_youtube_playlist_id,
)


class AdapterRegistry:
    """Registry for the exact 4 supported platform adapters."""

    def __init__(self, adapters: Mapping[Platform, SourceAdapter] | None = None) -> None:
        if adapters is None:
            self._adapters: dict[Platform, SourceAdapter] = create_default_adapters()
        else:
            self._adapters = dict(adapters)

    def get(self, platform: Platform) -> SourceAdapter:
        adapter = self._adapters.get(platform)
        if adapter is None:
            raise KeyError(
                f"Unsupported platform {platform!r}; supported: {VALID_PLATFORMS}"
            )
        return adapter

    def all(self) -> dict[Platform, SourceAdapter]:
        return dict(self._adapters)

    def parse_url(self, raw_url: str) -> ParsedURL:
        """Auto-detect platform and parse a share URL or canonical content ID."""
        last_err: Exception | None = None
        for platform in VALID_PLATFORMS:
            adapter = self._adapters.get(platform)
            if adapter is None:
                continue
            try:
                return adapter.parse_url(raw_url)
            except UnsupportedCollectionError:
                raise
            except InvalidSourceURLError as exc:
                last_err = exc
        raise InvalidSourceURLError(
            f"URL does not match any supported platform ({', '.join(VALID_PLATFORMS)}): {raw_url!r}"
        ) from last_err


def create_default_adapters(
    *,
    http_client: httpx.AsyncClient | None = None,
) -> dict[Platform, SourceAdapter]:
    """Instantiate all 4 platform adapters sharing an optional ``httpx.AsyncClient``."""
    return {
        "youtube": YouTubeAdapter(http_client=http_client),
        "bilibili": BilibiliAdapter(http_client=http_client),
        "xhs": XHSAdapter(http_client=http_client),
        "douyin": DouyinAdapter(http_client=http_client),
    }


def parse_any_url(raw_url: str) -> ParsedURL:
    """Pure URL auto-detection across the 4 supported platforms without instantiating adapters."""
    for parser in (parse_youtube_url, parse_bilibili_url, parse_xhs_url, parse_douyin_url):
        try:
            return parser(raw_url)
        except UnsupportedCollectionError:
            raise
        except InvalidSourceURLError:
            continue
    raise InvalidSourceURLError(
        f"URL does not match any supported platform ({', '.join(VALID_PLATFORMS)}): {raw_url!r}"
    )


__all__ = [
    "CONSECUTIVE_SEEN_STOP",
    "VALID_PLATFORMS",
    "AdapterRegistry",
    "AudioTrack",
    "BackoffDecision",
    "BilibiliAdapter",
    "CollectionEntry",
    "CollectionPage",
    "CollectionPoller",
    "ContentKind",
    "DouyinAdapter",
    "EnvelopeCheckResult",
    "EnvelopeOutcome",
    "InvalidSourceURLError",
    "ParsedURL",
    "Platform",
    "PollScanOutcome",
    "PureScanResult",
    "RawContentItem",
    "SourceAdapter",
    "SourceAuthExpiredError",
    "SourceError",
    "SourceNotFoundError",
    "SourceRiskControlError",
    "SpriteSpec",
    "SubtitleAsset",
    "UnsupportedCollectionError",
    "UpstreamSchemaError",
    "XHSAdapter",
    "YouTubeAdapter",
    "check_api_envelope",
    "compute_normal_delay",
    "compute_risk_backoff",
    "create_default_adapters",
    "parse_any_url",
    "parse_bilibili_url",
    "parse_douyin_url",
    "parse_xhs_url",
    "parse_youtube_url",
    "raise_for_envelope",
    "validate_youtube_playlist_id",
    "walk_collection_pages",
]
