"""Douyin source adapter & pure resilient parsers.

Resilience guarantees (SPEC §4.2, §7):
- Handles ``#790`` null lists (``aweme_list: null``, ``collects_list: null``, ``images: null``).
- Handles ``#795`` deleted/private ``filter_detail`` as business not-found (NOT risk control).
- Handles ``#819`` withheld/empty streams gracefully (``media_withheld=True``, zero crash!).
- Handles ``#792/#847`` mixed live-photo / clip albums (``clip_type: 4`` empty ``url_list``
  falls back to ``video.cover`` / ``video.origin_cover``).
- Extracts Douyin long articles (``article_info.article_content`` Markdown -> 0 ASR!).
- Extracts image galleries (caption + tags + image URLs -> 0 ASR!).
- Picks lowest-bitrate non-watermarked video stream with ``Referer: https://www.douyin.com/``.
- Enforces strict I2 ``has_more`` termination (never loops on non-empty cursor when ``has_more`` is False).

Douyin field semantics (`article_info`, `filter_detail`, `clip_type`, `collects/video/list`)
and pure-Python ``x-secsdk-web-signature`` signing informed by Douyin_TikTok_Download_API
(Apache-2.0); see NOTICE.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Final
from urllib.parse import parse_qs, quote, urlsplit

import httpx

from let_dot_watch.net_guard import is_numeric_hashtag, validate_snowflake_id
from let_dot_watch.sources.base import (
    AudioTrack,
    CollectionEntry,
    CollectionPage,
    ContentKind,
    InvalidSourceURLError,
    ParsedURL,
    Platform,
    RawContentItem,
    SourceNotFoundError,
    check_api_envelope,
    clean_http_urls,
    normalize_https_url,
    raise_for_envelope,
    safe_bool,
    safe_float,
    safe_int,
    safe_list,
    safe_mapping,
    safe_mapping_list,
    safe_str,
)

DOUYIN_API_BASE: Final[str] = "https://www.douyin.com"
DOUYIN_REFERER: Final[str] = "https://www.douyin.com/"
DOUYIN_HEADERS: Final[dict[str, str]] = {
    "Referer": DOUYIN_REFERER,
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
}

#: Pure-Python ``x-secsdk-web-signature`` parameters (adapted from Apache-2.0 dtk websign).
DOUYIN_WEBSIGN_SALT: Final[str] = "A96D855A08C0A9707F8BEF0D9A527E4E"
UIFID_COOKIE_NAMES: Final[tuple[str, ...]] = (
    "uifid",
    "uifid_temp",
    "uifidtemp",
    "UIFID",
    "UIFID_TEMP",
    "UIFIDTEMP",
)
WEBSIGN_SIGNATURE_PARAM: Final[str] = "x-secsdk-web-signature"
WEBSIGN_UIFID_PARAM: Final[str] = "uifid"
WEBSIGN_TIMESTAMP_PARAM: Final[str] = "timestamp"
WEBSIGN_EXPIRE_HEADER: Final[str] = "x-secsdk-web-expire"

AWEME_ID_RE: Final[re.Pattern[str]] = re.compile(r"^\d{15,22}$")
DOUYIN_PATH_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"/(?:video|note|slides|article|share/video|share/note)/(\d{15,22})"
)


def pick_douyin_uifid(cookies: Mapping[str, str] | None) -> str | None:
    """Extract Douyin visitor ``uifid`` from cookies in exact SDK precedence order."""
    if not cookies:
        return None
    for name in UIFID_COOKIE_NAMES:
        val = cookies.get(name)
        if val:
            return str(val)
    return None


def encode_douyin_query_pairs(pairs: Iterable[tuple[str, str]]) -> str:
    """Serialize query pairs matching JS ``URLSearchParams.toString()`` for websign hashing."""
    return "&".join(f"{quote(k, safe='*-._')}={quote(v, safe='*-._')}" for k, v in pairs)


def sign_douyin_web_query(
    pairs: Sequence[tuple[str, str]],
    uifid: str,
    *,
    timestamp: int | None = None,
) -> tuple[str, str, dict[str, str]]:
    """Sign a Douyin web API query with pure-Python ``x-secsdk-web-signature``.

    Returns ``(encoded_query_with_signature, signature_hex, extra_headers)``.
    """
    stamp = str(int(time.time() if timestamp is None else timestamp))
    covered = list(pairs)
    if not any(name == WEBSIGN_UIFID_PARAM for name, _ in covered):
        covered.append((WEBSIGN_UIFID_PARAM, uifid))
    covered.append((WEBSIGN_TIMESTAMP_PARAM, stamp))
    query = encode_douyin_query_pairs(covered)
    signature = hashlib.md5(
        f"{uifid}_{stamp}_{DOUYIN_WEBSIGN_SALT}_{query}".encode()
    ).hexdigest()
    headers = {
        WEBSIGN_UIFID_PARAM: uifid,
        WEBSIGN_SIGNATURE_PARAM: signature,
        WEBSIGN_EXPIRE_HEADER: stamp,
    }
    return f"{query}&{WEBSIGN_SIGNATURE_PARAM}={signature}", signature, headers


def _require_douyin_snowflake_id(raw_id: str) -> str:
    """Validate Douyin ``aweme_id`` offline against Snowflake timestamp bounds & #2024 guard."""
    cleaned = raw_id.strip()
    if not cleaned or cleaned.startswith("#") or is_numeric_hashtag(cleaned):
        raise InvalidSourceURLError(
            f"Hashtag token is not a Douyin aweme_id (#2024 guard): {raw_id!r}",
            platform="douyin",
        )
    if validate_snowflake_id(cleaned) is None:
        raise InvalidSourceURLError(
            f"Invalid Douyin Snowflake aweme_id (out-of-window timestamp or malformed): {raw_id!r}",
            platform="douyin",
        )
    return cleaned


def parse_douyin_url(raw_url: str) -> ParsedURL:
    """Pure URL / aweme_id parser for Douyin with offline Snowflake timestamp validation."""
    text = raw_url.strip()
    if not text:
        raise InvalidSourceURLError("Empty Douyin URL", platform="douyin")

    if text.startswith("#") or is_numeric_hashtag(text):
        raise InvalidSourceURLError(
            f"Hashtag token is not a Douyin URL/ID (#2024 guard): {raw_url!r}",
            platform="douyin",
        )

    if AWEME_ID_RE.fullmatch(text):
        aweme_id = _require_douyin_snowflake_id(text)
        return ParsedURL(
            platform="douyin",
            content_id=aweme_id,
            canonical_url=f"https://www.douyin.com/video/{aweme_id}",
        )

    parts = urlsplit(text)
    host = (parts.hostname or "").lower()
    if not (
        host == "douyin.com"
        or host.endswith(".douyin.com")
        or host == "iesdouyin.com"
        or host.endswith(".iesdouyin.com")
    ):
        raise InvalidSourceURLError(f"Not a Douyin URL: {raw_url!r}", platform="douyin")

    query = parse_qs(parts.query)
    for qkey in ("modal_id", "aweme_id"):
        candidate = query.get(qkey, [""])[0].strip()
        if candidate and AWEME_ID_RE.fullmatch(candidate):
            aweme_id = _require_douyin_snowflake_id(candidate)
            return ParsedURL(
                platform="douyin",
                content_id=aweme_id,
                canonical_url=f"https://www.douyin.com/video/{aweme_id}",
            )

    match = DOUYIN_PATH_ID_RE.search(parts.path)
    if match:
        aweme_id = _require_douyin_snowflake_id(match.group(1))
        kind_prefix = "note" if "/note/" in parts.path else "video"
        return ParsedURL(
            platform="douyin",
            content_id=aweme_id,
            canonical_url=f"https://www.douyin.com/{kind_prefix}/{aweme_id}",
        )

    raise InvalidSourceURLError(
        f"Could not extract valid Douyin aweme_id from: {raw_url!r}",
        platform="douyin",
    )


def extract_douyin_article_markdown(aweme: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """Extract ``(article_title, markdown)`` from Douyin ``article_info.article_content``.

    Handles both JSON-encoded ``{"markdown": "..."}`` payloads (as sent by Douyin web
    collection endpoints) and raw Markdown strings. Returns ``(None, None)`` if no complete
    article is present or if ``article_info.has_more`` is explicitly ``True``.
    """
    info = safe_mapping(aweme.get("article_info"))
    if not info:
        return None, None
    if info.get("has_more") is True:
        return None, None

    raw_content = info.get("article_content")
    markdown: str | None = None
    if isinstance(raw_content, Mapping):
        md = safe_str(raw_content.get("markdown"), strip=False)
        markdown = md if md.strip() else None
    elif isinstance(raw_content, str) and raw_content.strip():
        stripped = raw_content.strip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, Mapping):
                    md = safe_str(parsed.get("markdown"), strip=False)
                    markdown = md if md.strip() else None
            except ValueError:
                markdown = raw_content
        else:
            markdown = raw_content

    if not markdown:
        return None, None
    article_title = safe_str(info.get("article_title")) or None
    return article_title, markdown


def _extract_douyin_album(aweme: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """Extract (image_urls, live_clips) handling #792/#847 mixed live-photo/clip slides."""
    image_urls: list[str] = []
    live_clips: list[str] = []

    for slide in safe_mapping_list(aweme.get("images")):
        img_candidates = clean_http_urls(
            [*safe_list(slide.get("url_list")), slide.get("url")]
        )
        video = safe_mapping(slide.get("video"))
        # #847: clip slide (clip_type=4) may send empty url_list and put cover under video
        if not img_candidates and video:
            for cover_key in ("cover", "origin_cover"):
                cover = safe_mapping(video.get(cover_key))
                img_candidates = clean_http_urls(
                    [*safe_list(cover.get("url_list")), cover.get("url")]
                )
                if img_candidates:
                    break
        if img_candidates:
            best = normalize_https_url(img_candidates[0]) or img_candidates[0]
            if best not in image_urls:
                image_urls.append(best)

        # #792 / #847: live photo / clip video
        if video:
            play_addr = safe_mapping(video.get("play_addr"))
            for clip_url in clean_http_urls(
                [*safe_list(play_addr.get("url_list")), play_addr.get("url")]
            ):
                if clip_url not in live_clips:
                    live_clips.append(clip_url)

    return image_urls, live_clips


def _extract_douyin_streams(aweme: Mapping[str, Any]) -> tuple[tuple[AudioTrack, ...], tuple[str, ...]]:
    """Extract lowest-bitrate video/audio streams with Douyin Referer, resilient to #819."""
    video = safe_mapping(aweme.get("video"))
    if not video:
        return (), ()

    # Prefer standalone audio track if Douyin provides one inside video/audio block
    audio_tracks: list[AudioTrack] = []
    audio_node = safe_mapping(video.get("audio"))
    audio_urls = clean_http_urls(
        [*safe_list(audio_node.get("url_list")), audio_node.get("url")]
    )
    if audio_urls:
        audio_tracks.append(
            AudioTrack(
                url=audio_urls[0],
                backup_urls=tuple(audio_urls[1:]),
                format="m4a",
                is_audio_only=True,
                headers=dict(DOUYIN_HEADERS),
            )
        )

    # Collect bitrate gears sorted ascending (lowest bitrate non-watermarked first)
    gears: list[tuple[int, str, list[str], int | None, int | None]] = []
    for gear in safe_mapping_list(video.get("bit_rate")):
        play_addr = safe_mapping(gear.get("play_addr"))
        urls = clean_http_urls(
            [*safe_list(play_addr.get("url_list")), play_addr.get("url")]
        )
        if not urls:
            continue
        bps = safe_int(gear.get("bit_rate")) or 0
        kbps = (bps // 1000) if bps > 1000 else (bps or None)
        size_bytes = safe_int(play_addr.get("data_size"))
        sort_key = bps if bps > 0 else 10**9
        gears.append((sort_key, urls[0], urls[1:], kbps, size_bytes))

    # Fallback: play_addr directly on video
    play_addr = safe_mapping(video.get("play_addr"))
    play_urls = clean_http_urls([*safe_list(play_addr.get("url_list")), play_addr.get("url")])
    if play_urls:
        gears.append((10**9 + 1, play_urls[0], play_urls[1:], None, safe_int(play_addr.get("data_size"))))

    # Last resort: download_addr
    dl_addr = safe_mapping(video.get("download_addr"))
    dl_urls = clean_http_urls([*safe_list(dl_addr.get("url_list")), dl_addr.get("url")])
    if dl_urls:
        gears.append((10**9 + 2, dl_urls[0], dl_urls[1:], None, safe_int(dl_addr.get("data_size"))))

    gears.sort(key=lambda g: g[0])
    video_urls = tuple(clean_http_urls([g[1] for g in gears]))

    if not audio_tracks and gears:
        _, best_url, backups, kbps, size_bytes = gears[0]
        audio_tracks.append(
            AudioTrack(
                url=best_url,
                backup_urls=tuple(backups),
                format="mp4",
                bitrate_kbps=kbps,
                size_bytes=size_bytes,
                is_audio_only=False,
                headers=dict(DOUYIN_HEADERS),
            )
        )

    return tuple(audio_tracks), video_urls


def parse_douyin_aweme(aweme: Mapping[str, Any]) -> RawContentItem:
    """Pure parser for a single Douyin ``aweme`` object (#790/#792/#819/#847 resilient)."""
    node = safe_mapping(aweme)
    aweme_id = safe_str(node.get("aweme_id")) or safe_str(node.get("id"))
    desc = safe_str(node.get("desc"), strip=False)
    author_node = safe_mapping(node.get("author"))
    author = safe_str(author_node.get("nickname"))

    tags_list: list[str] = []
    for extra in safe_mapping_list(node.get("text_extra")):
        tag = safe_str(extra.get("hashtag_name"))
        if tag and tag not in tags_list:
            tags_list.append(tag)
    tags = tuple(tags_list)

    status = safe_mapping(node.get("status"))
    is_deleted = safe_bool(status.get("is_delete"), default=False)
    private_status = safe_int(status.get("private_status"))
    is_private = private_status is not None and private_status != 0

    # Duration: Douyin reports milliseconds in `duration` or `video.duration`
    video_node = safe_mapping(node.get("video"))
    raw_duration = safe_float(node.get("duration") or video_node.get("duration"), default=0.0)
    duration_sec = raw_duration / 1000.0 if raw_duration > 1000 else max(0.0, raw_duration)

    # 1. Check Douyin long article (`article_info.article_content`) -> 0 ASR fast lane!
    article_title, article_md = extract_douyin_article_markdown(node)
    image_urls, live_clips = _extract_douyin_album(node)

    # Cover image fallback
    if not image_urls and video_node:
        for ckey in ("cover", "origin_cover"):
            cover = safe_mapping(video_node.get(ckey))
            urls = clean_http_urls([*safe_list(cover.get("url_list")), cover.get("url")])
            if urls:
                image_urls.append(urls[0])
                break

    if article_md is not None:
        title = article_title or (desc.splitlines()[0].strip() if desc.strip() else "")
        return RawContentItem(
            platform="douyin",
            content_id=aweme_id,
            part_id="1",
            content_kind="article",
            title=title,
            author=author,
            url=f"https://www.douyin.com/note/{aweme_id}" if aweme_id else "",
            duration_sec=0.0,
            description=desc,
            full_text=article_md,
            tags=tags,
            image_urls=tuple(image_urls),
            live_clips=tuple(live_clips),
            headers=dict(DOUYIN_HEADERS),
            is_deleted=is_deleted,
            is_private=is_private,
            raw=dict(node),
        )

    # 2. Check image gallery (`images` non-empty) -> 0 ASR fast lane!
    is_gallery = bool(safe_mapping_list(node.get("images")))
    if is_gallery:
        title = desc.splitlines()[0].strip()[:80] if desc.strip() else ""
        full_text = desc.strip()
        if tags:
            tag_line = " ".join(f"#{t.lstrip('#')}" for t in tags)
            if tag_line and tag_line not in full_text:
                full_text = f"{full_text}\n\n{tag_line}".strip()
        return RawContentItem(
            platform="douyin",
            content_id=aweme_id,
            part_id="1",
            content_kind="gallery",
            title=title,
            author=author,
            url=f"https://www.douyin.com/note/{aweme_id}" if aweme_id else "",
            duration_sec=0.0,
            description=desc,
            full_text=full_text,
            tags=tags,
            image_urls=tuple(image_urls),
            live_clips=tuple(live_clips),
            headers=dict(DOUYIN_HEADERS),
            is_deleted=is_deleted,
            is_private=is_private,
            raw=dict(node),
        )

    # 3. Video post (#819: empty/withheld streams produce media_withheld=True, NEVER crash!)
    audio_tracks, video_urls = _extract_douyin_streams(node)
    title = desc.splitlines()[0].strip()[:80] if desc.strip() else ""
    is_ec_video = bool(safe_int(node.get("isECVideo")))
    media_withheld = (not audio_tracks and not video_urls) or is_ec_video

    return RawContentItem(
        platform="douyin",
        content_id=aweme_id,
        part_id="1",
        content_kind="video",
        title=title,
        author=author,
        url=f"https://www.douyin.com/video/{aweme_id}" if aweme_id else "",
        duration_sec=duration_sec,
        description=desc,
        full_text=None,
        tags=tags,
        audio_tracks=audio_tracks,
        video_urls=video_urls,
        image_urls=tuple(image_urls),
        headers=dict(DOUYIN_HEADERS),
        is_deleted=is_deleted,
        is_private=is_private,
        media_withheld=media_withheld,
        raw=dict(node),
    )


def parse_douyin_detail(
    payload: Mapping[str, Any],
    *,
    requested_id: str | None = None,
) -> RawContentItem:
    """Pure parser for ``/aweme/v1/web/aweme/detail/`` (handles #795 ``filter_detail``)."""
    env = check_api_envelope(payload, requested_id=requested_id)
    raise_for_envelope(env, platform="douyin")

    detail = safe_mapping(payload.get("aweme_detail"))
    if not detail:
        # Fallback if a caller passes a bare aweme dict
        if safe_str(payload.get("aweme_id")):
            detail = payload
        else:
            raise SourceNotFoundError("Douyin aweme_detail missing", platform="douyin")
    return parse_douyin_aweme(detail)


def parse_douyin_collection_page(payload: Mapping[str, Any]) -> CollectionPage:
    """Pure parser for ``/aweme/v1/web/collects/video/list/``.

    Enforces:
    - #790: ``aweme_list: null`` -> empty list cleanly.
    - #819: items with withheld/empty streams never fail the page.
    - I2: ``has_more == False`` ALWAYS sets ``next_cursor = None`` even if payload carries
      a non-empty ``cursor`` or ``max_cursor``!
    """
    env = check_api_envelope(payload)
    raise_for_envelope(env, platform="douyin")

    entries: list[CollectionEntry] = []
    for raw_aweme in safe_mapping_list(payload.get("aweme_list")):
        parsed = parse_douyin_aweme(raw_aweme)
        if not parsed.content_id:
            continue
        kind: ContentKind = parsed.content_kind
        entries.append(
            CollectionEntry(
                platform="douyin",
                content_id=parsed.content_id,
                part_id="1",
                title=parsed.title,
                author=parsed.author,
                url=parsed.url,
                content_kind=kind,
                duration_sec=parsed.duration_sec,
                raw_item=parsed,
            )
        )

    has_more = safe_bool(payload.get("has_more"), default=False)
    raw_cursor = safe_str(payload.get("cursor")) or safe_str(payload.get("max_cursor")) or None
    if raw_cursor == "0":
        raw_cursor = None
    # I2: strict has_more termination
    next_cursor = raw_cursor if has_more and raw_cursor else None
    return CollectionPage(items=entries, has_more=has_more, next_cursor=next_cursor)


class DouyinAdapter:
    """Live Douyin adapter using persisted Playwright profile cookies & Referer."""

    platform: Platform = "douyin"

    def __init__(self, *, http_client: httpx.AsyncClient | None = None) -> None:
        self._http_client = http_client

    def parse_url(self, raw_url: str) -> ParsedURL:
        return parse_douyin_url(raw_url)

    def _cookies_from_auth(self, auth: Mapping[str, Any] | None) -> dict[str, str]:
        if not auth:
            return {}
        cookies = auth.get("cookies")
        if isinstance(cookies, Mapping):
            return {str(k): str(v) for k, v in cookies.items() if v is not None}
        if isinstance(cookies, list):
            out: dict[str, str] = {}
            for item in cookies:
                if isinstance(item, Mapping) and item.get("name"):
                    out[str(item["name"])] = str(item.get("value", ""))
            return out
        return {}

    async def _signed_get(
        self,
        client: httpx.AsyncClient,
        path: str,
        pairs: Sequence[tuple[str, str]],
        cookies: Mapping[str, str],
    ) -> httpx.Response:
        uifid = pick_douyin_uifid(cookies)
        if uifid:
            signed_query, _, sig_headers = sign_douyin_web_query(pairs, uifid)
            headers = {**DOUYIN_HEADERS, **sig_headers}
            return await client.get(
                f"{DOUYIN_API_BASE}{path}?{signed_query}",
                headers=headers,
                cookies=dict(cookies),
            )
        return await client.get(
            f"{DOUYIN_API_BASE}{path}",
            params=dict(pairs),
            headers=DOUYIN_HEADERS,
            cookies=dict(cookies),
        )

    async def fetch_collection_page(
        self,
        collection_id: str,
        cursor: str | None = None,
        *,
        auth: Mapping[str, Any] | None = None,
    ) -> CollectionPage:
        cookies = self._cookies_from_auth(auth)
        pairs: list[tuple[str, str]] = [
            ("collects_id", str(collection_id)),
            ("count", "20"),
            ("cursor", str(cursor or "0")),
            ("device_platform", "webapp"),
            ("aid", "6383"),
        ]
        own_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=20.0)
        try:
            resp = await self._signed_get(
                client,
                "/aweme/v1/web/collects/video/list/",
                pairs,
                cookies,
            )
        finally:
            if own_client:
                await client.aclose()
        try:
            payload: Any = resp.json()
        except ValueError:
            payload = None
        env = check_api_envelope(payload, http_status=resp.status_code, raw_text=resp.text)
        raise_for_envelope(env, platform="douyin")
        return parse_douyin_collection_page(safe_mapping(payload))

    async def fetch_item_detail(
        self,
        content_id: str,
        *,
        part_id: str = "1",
        auth: Mapping[str, Any] | None = None,
    ) -> RawContentItem:
        del part_id
        validated_id = _require_douyin_snowflake_id(content_id)
        cookies = self._cookies_from_auth(auth)
        pairs: list[tuple[str, str]] = [
            ("aweme_id", validated_id),
            ("device_platform", "webapp"),
            ("aid", "6383"),
        ]
        own_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=20.0)
        try:
            resp = await self._signed_get(
                client,
                "/aweme/v1/web/aweme/detail/",
                pairs,
                cookies,
            )
        finally:
            if own_client:
                await client.aclose()
        try:
            payload: Any = resp.json()
        except ValueError:
            payload = None
        env = check_api_envelope(
            payload,
            http_status=resp.status_code,
            raw_text=resp.text,
            requested_id=validated_id,
        )
        raise_for_envelope(env, platform="douyin")
        return parse_douyin_detail(safe_mapping(payload), requested_id=validated_id)


__all__ = [
    "DOUYIN_API_BASE",
    "DOUYIN_REFERER",
    "DOUYIN_WEBSIGN_SALT",
    "UIFID_COOKIE_NAMES",
    "DouyinAdapter",
    "encode_douyin_query_pairs",
    "extract_douyin_article_markdown",
    "parse_douyin_aweme",
    "parse_douyin_collection_page",
    "parse_douyin_detail",
    "parse_douyin_url",
    "pick_douyin_uifid",
    "sign_douyin_web_query",
]
