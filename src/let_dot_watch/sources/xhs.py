"""Xiaohongshu (XHS) source adapter & pure resilient parsers (0-browser-RAM SSR primary).

Resilience guarantees (SPEC §4.2, §7):
- Pure-Python SSR ``window.__INITIAL_STATE__`` parsing for dedicated board pages
  (``https://www.xiaohongshu.com/board/{board_id}``) and note detail pages
  (``https://www.xiaohongshu.com/explore/{note_id}``) with 0 browser RAM, plus JSON
  API fallback compatibility.
- Accepts BOTH snake_case API keys (``image_list``, ``url_default``, ``tag_list``, ``has_more``)
  and SSR camelCase keys (``imageList``, ``urlDefault``, ``urlPre``, ``infoList``, ``tagList``,
  ``noteId``, ``displayTitle``, ``hasMore``, ``xsecToken``).
- Handles ``#790`` null/absent lists (``notes: null``, ``image_list: null``, ``tag_list: null``).
- Handles ``#795`` deleted/private ``filter_detail`` as business not-found (not risk control).
- Handles ``#792/#847`` mixed live-photo / video-clip albums cleanly without raising bare
  ``KeyError`` even when a clip slide sends ``url_list: []`` and puts its cover under ``video``.
- Image/text notes extract complete title + body + tags + image URLs directly into
  ``full_text`` (0 ASR on the fast lane!).
- Video notes select a standalone audio track if present, otherwise the lowest-bitrate MP4.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any, Final
from urllib.parse import parse_qs, quote, urlencode, urlsplit

import httpx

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

XHS_WEB_BASE: Final[str] = "https://www.xiaohongshu.com"
XHS_API_BASE: Final[str] = "https://edith.xiaohongshu.com"
XHS_REFERER: Final[str] = "https://www.xiaohongshu.com/"
XHS_CDN_VIDEO_BASE: Final[str] = "https://sns-video-bd.xhscdn.com/"
XHS_MEDIA_HEADERS: Final[dict[str, str]] = {
    "Referer": XHS_REFERER,
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
}
XHS_HEADERS: Final[dict[str, str]] = {
    "Referer": XHS_REFERER,
    "Origin": XHS_WEB_BASE,
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
}
XHS_SSR_HEADERS: Final[dict[str, str]] = {
    "Referer": XHS_REFERER,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
}

XHS_NOTE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{24}$")
XHS_PATH_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"/(?:explore|discovery/item|user/profile/[^/]+)/([0-9a-fA-F]{24})"
)
_INITIAL_STATE_START_RE: Final[re.Pattern[str]] = re.compile(
    r"window\.__INITIAL_STATE__\s*=\s*"
)
_JS_STATE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r'"(?:\\.|[^"\\])*"'
    r"|new\s+(?:Map|Set)\(\s*(?:\[\s*\])?\s*\)"
    r"|(?<=[:,\[])\s*(?:-?Infinity\b|undefined\b|NaN\b)"
)


def parse_xhs_url(raw_url: str) -> ParsedURL:
    """Pure URL / note ID / board URL parser for Xiaohongshu."""
    text = raw_url.strip()
    if not text:
        raise InvalidSourceURLError("Empty Xiaohongshu URL", platform="xhs")

    if XHS_NOTE_ID_RE.fullmatch(text):
        return ParsedURL(
            platform="xhs",
            content_id=text,
            canonical_url=f"https://www.xiaohongshu.com/explore/{text}",
        )

    parts = urlsplit(text)
    host = (parts.hostname or "").lower()
    if not (
        host == "xiaohongshu.com"
        or host.endswith(".xiaohongshu.com")
        or host in {"xhslink.com", "www.xhslink.com"}
    ):
        raise InvalidSourceURLError(f"Not a Xiaohongshu URL: {raw_url!r}", platform="xhs")

    query = parse_qs(parts.query)
    extra: dict[str, str] = {}
    xsec_token = query.get("xsec_token", [""])[0].strip()
    if xsec_token:
        extra["xsec_token"] = xsec_token
    xsec_source = query.get("xsec_source", [""])[0].strip()
    if xsec_source:
        extra["xsec_source"] = xsec_source

    # Board / collection URL: /board/<board_id>
    path_parts = [seg for seg in parts.path.split("/") if seg]
    if len(path_parts) >= 2 and path_parts[0] in {"board", "collection"}:
        board_id = path_parts[1]
        return ParsedURL(
            platform="xhs",
            content_id=board_id,
            canonical_url=f"https://www.xiaohongshu.com/board/{board_id}",
            collection_id=board_id,
            is_collection=True,
            extra=extra,
        )

    match = XHS_PATH_ID_RE.search(parts.path)
    if match:
        note_id = match.group(1)
        return ParsedURL(
            platform="xhs",
            content_id=note_id,
            canonical_url=f"https://www.xiaohongshu.com/explore/{note_id}",
            extra=extra,
        )

    raise InvalidSourceURLError(
        f"Could not extract Xiaohongshu note or board ID from: {raw_url!r}",
        platform="xhs",
    )


def _sanitize_js_initial_state(raw_js: str) -> str:
    """Replace non-JSON JS literals (``undefined``, ``NaN``, ``new Map([])``) outside strings."""

    def _replace(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith('"'):
            return tok
        if tok.startswith("new"):
            return "[]" if "Set" in tok else "{}"
        return "null"

    return _JS_STATE_TOKEN_RE.sub(_replace, raw_js)


def extract_xhs_initial_state(html_text: str) -> dict[str, Any] | None:
    """Pure extractor for ``window.__INITIAL_STATE__`` embedded in XHS SSR HTML."""
    match = _INITIAL_STATE_START_RE.search(html_text)
    if match is None:
        return None
    end_idx = html_text.find("</script>", match.end())
    raw_js = html_text[match.end() : end_idx] if end_idx != -1 else html_text[match.end() :]
    cleaned = raw_js.strip().rstrip(";").strip()
    if not cleaned:
        return None
    sanitized = _sanitize_js_initial_state(cleaned)
    try:
        parsed = json.loads(sanitized)
    except ValueError:
        return None
    return dict(parsed) if isinstance(parsed, Mapping) else None


def _extract_slide_media(slide: Mapping[str, Any]) -> tuple[str | None, list[str]]:
    """Extract (image_url, clip_urls) from one XHS image/live-photo/clip slide (#792/#847)."""
    image_candidates: list[Any] = [
        slide.get("url_default"),
        slide.get("urlDefault"),
        slide.get("url_pre"),
        slide.get("urlPre"),
        slide.get("url"),
        *safe_list(slide.get("url_list")),
        *safe_list(slide.get("urlList")),
    ]
    for info in safe_mapping_list(slide.get("info_list")) or safe_mapping_list(
        slide.get("infoList")
    ):
        image_candidates.append(info.get("url"))

    # #847 fallback: a clip slide may have empty url_list and store its cover under video
    video = safe_mapping(slide.get("video"))
    if video:
        for cover_key in ("cover", "origin_cover", "originCover"):
            cover = safe_mapping(video.get(cover_key))
            image_candidates.extend(safe_list(cover.get("url_list")))
            image_candidates.extend(safe_list(cover.get("urlList")))
            image_candidates.append(cover.get("url"))

    cleaned_images = [u for u in (normalize_https_url(c) for c in image_candidates) if u]
    image_url = cleaned_images[0] if cleaned_images else None

    # Live-photo / clip URLs (#792 / #847)
    clip_candidates: list[Any] = []
    stream = safe_mapping(slide.get("stream"))
    for codec in ("h264", "h265", "av1"):
        for entry in safe_mapping_list(stream.get(codec)):
            clip_candidates.append(entry.get("master_url") or entry.get("masterUrl"))
            clip_candidates.extend(safe_list(entry.get("backup_urls")))
            clip_candidates.extend(safe_list(entry.get("backupUrls")))
    if video:
        play_addr = safe_mapping(video.get("play_addr")) or safe_mapping(video.get("playAddr"))
        clip_candidates.extend(safe_list(play_addr.get("url_list")))
        clip_candidates.extend(safe_list(play_addr.get("urlList")))
        clip_candidates.append(play_addr.get("url"))

    clips = clean_http_urls(clip_candidates)
    return image_url, clips


def _extract_xhs_audio_and_video(
    note: Mapping[str, Any],
) -> tuple[tuple[AudioTrack, ...], tuple[str, ...]]:
    """Extract standalone audio or lowest-bitrate MP4 stream from a video note."""
    video = safe_mapping(note.get("video"))
    media = safe_mapping(video.get("media"))
    stream = safe_mapping(media.get("stream"))

    # 1. Prefer standalone audio track if present
    audio_tracks: list[AudioTrack] = []
    for raw_audio in safe_mapping_list(stream.get("audio")):
        urls = clean_http_urls(
            [
                raw_audio.get("master_url") or raw_audio.get("masterUrl"),
                *safe_list(raw_audio.get("backup_urls")),
                *safe_list(raw_audio.get("backupUrls")),
            ]
        )
        if urls:
            bps = safe_int(
                raw_audio.get("audio_bitrate")
                or raw_audio.get("audioBitrate")
                or raw_audio.get("avg_bitrate")
                or raw_audio.get("avgBitrate")
            )
            audio_tracks.append(
                AudioTrack(
                    url=urls[0],
                    backup_urls=tuple(urls[1:]),
                    format="m4a",
                    bitrate_kbps=(bps // 1000) if bps and bps > 1000 else bps,
                    size_bytes=safe_int(raw_audio.get("size")),
                    is_audio_only=True,
                    headers=dict(XHS_MEDIA_HEADERS),
                )
            )
    direct_audio = normalize_https_url(video.get("audio_url") or video.get("audioUrl"))
    if direct_audio and not audio_tracks:
        audio_tracks.append(
            AudioTrack(
                url=direct_audio,
                format="m4a",
                is_audio_only=True,
                headers=dict(XHS_MEDIA_HEADERS),
            )
        )

    # 2. Collect MP4 video streams sorted by lowest bitrate first (minimal NAS bandwidth)
    video_candidates: list[tuple[int, str, list[str], int | None, int | None]] = []
    for codec in ("h264", "h265", "av1"):
        for item in safe_mapping_list(stream.get(codec)):
            urls = clean_http_urls(
                [
                    item.get("master_url") or item.get("masterUrl"),
                    *safe_list(item.get("backup_urls")),
                    *safe_list(item.get("backupUrls")),
                ]
            )
            if not urls:
                continue
            bps = (
                safe_int(
                    item.get("video_bitrate")
                    or item.get("videoBitrate")
                    or item.get("avg_bitrate")
                    or item.get("avgBitrate")
                )
                or 0
            )
            kbps = (bps // 1000) if bps > 1000 else (bps or None)
            size_bytes = safe_int(item.get("size"))
            sort_key = bps if bps > 0 else 10**9
            video_candidates.append((sort_key, urls[0], urls[1:], kbps, size_bytes))

    # Consumer origin_video_key / originVideoKey fallback
    consumer = safe_mapping(video.get("consumer"))
    origin_key = safe_str(consumer.get("origin_video_key") or consumer.get("originVideoKey"))
    if origin_key:
        origin_url = (
            origin_key
            if origin_key.startswith(("http://", "https://"))
            else f"{XHS_CDN_VIDEO_BASE}{origin_key.lstrip('/')}"
        )
        video_candidates.append((10**9 + 1, origin_url, [], None, None))

    video_candidates.sort(key=lambda entry: entry[0])
    video_urls = tuple(clean_http_urls([entry[1] for entry in video_candidates]))

    if not audio_tracks and video_candidates:
        _, best_url, backups, kbps, size_bytes = video_candidates[0]
        audio_tracks.append(
            AudioTrack(
                url=best_url,
                backup_urls=tuple(backups),
                format="mp4",
                bitrate_kbps=kbps,
                size_bytes=size_bytes,
                is_audio_only=False,
                headers=dict(XHS_MEDIA_HEADERS),
            )
        )

    return tuple(audio_tracks), video_urls


def _compose_note_full_text(title: str, desc: str, tags: tuple[str, ...]) -> str:
    """Compose complete readable text for an XHS image/text note (0 ASR fast lane)."""
    parts: list[str] = []
    if title.strip():
        parts.append(title.strip())
    if desc.strip():
        parts.append(desc.strip())
    if tags:
        tag_line = " ".join(f"#{t.lstrip('#')}" for t in tags)
        if tag_line and tag_line not in desc:
            parts.append(tag_line)
    return "\n\n".join(parts).strip()


def parse_xhs_note(
    payload: Mapping[str, Any],
    *,
    requested_id: str | None = None,
) -> RawContentItem:
    """Pure resilient parser for an XHS note detail payload (both JSON API & SSR camelCase).

    Accepts full API envelope (``{"code": 0, "data": {"items": [{"note_card": ...}]}}``),
    a ``{"note_card": ...}`` / ``{"noteCard": ...}`` wrapper, or a direct note mapping.
    """
    if not isinstance(payload, Mapping):
        raise SourceNotFoundError("Invalid XHS note payload", platform="xhs")

    # Envelope check when payload looks like an API response
    if any(
        k in payload for k in ("code", "status_code", "success", "filter_detail", "aweme_detail")
    ):
        env = check_api_envelope(payload, requested_id=requested_id)
        raise_for_envelope(env, platform="xhs")

    note: Mapping[str, Any] = payload
    data = safe_mapping(payload.get("data"))
    if data:
        items = safe_mapping_list(data.get("items"))
        if items:
            first = items[0]
            note = safe_mapping(first.get("note_card")) or safe_mapping(first.get("noteCard")) or first
        elif isinstance(data.get("note_card"), Mapping):
            note = safe_mapping(data.get("note_card"))
        elif isinstance(data.get("noteCard"), Mapping):
            note = safe_mapping(data.get("noteCard"))
        elif any(
            k in data
            for k in ("note_id", "noteId", "title", "displayTitle", "desc", "image_list", "imageList")
        ):
            note = data
        else:
            raise SourceNotFoundError("XHS note payload contained no note data", platform="xhs")
    elif isinstance(payload.get("note_card"), Mapping):
        note = safe_mapping(payload.get("note_card"))
    elif isinstance(payload.get("noteCard"), Mapping):
        note = safe_mapping(payload.get("noteCard"))

    note_id = (
        safe_str(note.get("note_id"))
        or safe_str(note.get("noteId"))
        or safe_str(note.get("id"))
        or (requested_id or "")
    )
    title = (
        safe_str(note.get("title"))
        or safe_str(note.get("display_title"))
        or safe_str(note.get("displayTitle"))
    )
    desc = safe_str(note.get("desc"), strip=False)
    user = safe_mapping(note.get("user"))
    author = (
        safe_str(user.get("nickname"))
        or safe_str(user.get("nickName"))
        or safe_str(user.get("nick_name"))
    )

    tags_list: list[str] = []
    raw_tags = safe_mapping_list(note.get("tag_list")) or safe_mapping_list(note.get("tagList"))
    for tag in raw_tags:
        name = safe_str(tag.get("name"))
        if name and name not in tags_list:
            tags_list.append(name)
    tags = tuple(tags_list)

    # Slides: supports `image_list` (API), `imageList` (SSR), and `images` (mixed album fixtures)
    image_urls_list: list[str] = []
    live_clips_list: list[str] = []
    slides = (
        safe_mapping_list(note.get("image_list"))
        or safe_mapping_list(note.get("imageList"))
        or safe_mapping_list(note.get("images"))
    )
    for slide in slides:
        img_url, clips = _extract_slide_media(slide)
        if img_url and img_url not in image_urls_list:
            image_urls_list.append(img_url)
        for clip in clips:
            if clip not in live_clips_list:
                live_clips_list.append(clip)

    cover = safe_mapping(note.get("cover"))
    cover_url = normalize_https_url(
        cover.get("url_default")
        or cover.get("urlDefault")
        or cover.get("url_pre")
        or cover.get("urlPre")
        or cover.get("url")
    )
    if cover_url and cover_url not in image_urls_list:
        image_urls_list.insert(0, cover_url)

    note_type = safe_str(note.get("type")).lower()
    audio_tracks, video_urls = _extract_xhs_audio_and_video(note)
    is_video = note_type == "video" or (bool(audio_tracks) and not slides and not desc.strip())

    video_meta = safe_mapping(note.get("video"))
    capa = safe_mapping(video_meta.get("capa"))
    media_meta = safe_mapping(video_meta.get("media"))
    duration_raw = safe_float(
        capa.get("duration")
        or media_meta.get("video_duration")
        or media_meta.get("videoDuration"),
        default=0.0,
    )
    # XHS occasionally reports milliseconds when > 10000
    duration_sec = duration_raw / 1000.0 if duration_raw > 10000 else max(0.0, duration_raw)

    full_text: str | None = None
    content_kind: ContentKind = "video" if is_video else "note"
    if not is_video:
        composed = _compose_note_full_text(title, desc, tags)
        full_text = composed if composed else ""

    return RawContentItem(
        platform="xhs",
        content_id=note_id,
        part_id="1",
        content_kind=content_kind,
        title=title,
        author=author,
        url=f"https://www.xiaohongshu.com/explore/{note_id}" if note_id else "",
        duration_sec=duration_sec if is_video else 0.0,
        description=desc,
        full_text=full_text,
        tags=tags,
        audio_tracks=audio_tracks if is_video else (),
        video_urls=video_urls if is_video else (),
        image_urls=tuple(image_urls_list),
        live_clips=tuple(live_clips_list),
        headers=dict(XHS_MEDIA_HEADERS),
        media_withheld=is_video and not audio_tracks and not video_urls,
        raw=dict(note),
    )


def parse_xhs_collection_page(payload: Mapping[str, Any]) -> CollectionPage:
    """Pure parser for an XHS dedicated collection/board page (#790 null lists, I2 strict).

    Supports both snake_case JSON API responses and camelCase SSR ``boardFeedsMap`` payloads.
    """
    env = check_api_envelope(payload)
    raise_for_envelope(env, platform="xhs")

    data = safe_mapping(payload.get("data"))
    raw_notes = (
        safe_mapping_list(data.get("notes"))
        or safe_mapping_list(data.get("items"))
        or safe_mapping_list(payload.get("notes"))
    )

    entries: list[CollectionEntry] = []
    for raw_note in raw_notes:
        card = (
            safe_mapping(raw_note.get("note_card"))
            or safe_mapping(raw_note.get("noteCard"))
            or raw_note
        )
        note_id = (
            safe_str(card.get("note_id"))
            or safe_str(card.get("noteId"))
            or safe_str(raw_note.get("note_id"))
            or safe_str(raw_note.get("noteId"))
            or safe_str(raw_note.get("id"))
        )
        if not note_id:
            continue
        title = (
            safe_str(card.get("display_title"))
            or safe_str(card.get("displayTitle"))
            or safe_str(card.get("title"))
        )
        user = safe_mapping(card.get("user"))
        author = (
            safe_str(user.get("nickname"))
            or safe_str(user.get("nickName"))
            or safe_str(user.get("nick_name"))
        )
        note_type = safe_str(card.get("type")).lower()
        kind: ContentKind = "video" if note_type == "video" else "note"
        xsec_token = (
            safe_str(card.get("xsec_token"))
            or safe_str(card.get("xsecToken"))
            or safe_str(raw_note.get("xsec_token"))
            or safe_str(raw_note.get("xsecToken"))
        )
        url = f"https://www.xiaohongshu.com/explore/{note_id}"
        if xsec_token:
            url = f"{url}?xsec_token={quote(xsec_token, safe='')}&xsec_source=pc_collect"
        entries.append(
            CollectionEntry(
                platform="xhs",
                content_id=note_id,
                part_id="1",
                title=title,
                author=author,
                url=url,
                content_kind=kind,
            )
        )

    raw_has_more = data.get("has_more") if "has_more" in data else data.get("hasMore")
    has_more = safe_bool(raw_has_more, default=False)
    raw_cursor = safe_str(data.get("cursor")) or safe_str(data.get("nextCursor")) or None
    # I2: when has_more is False, ALWAYS drop next_cursor so pagination terminates cleanly!
    next_cursor = raw_cursor if has_more and raw_cursor else None
    return CollectionPage(items=entries, has_more=has_more, next_cursor=next_cursor)


def parse_xhs_ssr_board_page(
    state: Mapping[str, Any],
    *,
    collection_id: str,
) -> CollectionPage:
    """Pure parser for ``window.__INITIAL_STATE__`` from ``https://www.xiaohongshu.com/board/{id}``."""
    board = safe_mapping(state.get("board"))
    feeds_map = safe_mapping(board.get("boardFeedsMap"))
    board_data: Mapping[str, Any] = safe_mapping(feeds_map.get(collection_id))
    if not board_data and len(feeds_map) == 1:
        sole_val = next(iter(feeds_map.values()))
        board_data = safe_mapping(sole_val)
    if not board_data and any(k in board for k in ("notes", "hasMore", "has_more")):
        board_data = board
    return parse_xhs_collection_page({"code": 0, "success": True, "data": dict(board_data)})


def parse_xhs_ssr_note(
    state: Mapping[str, Any],
    *,
    content_id: str,
) -> RawContentItem:
    """Pure parser for ``window.__INITIAL_STATE__`` from ``https://www.xiaohongshu.com/explore/{id}``."""
    note_section = safe_mapping(state.get("note"))
    detail_map = safe_mapping(note_section.get("noteDetailMap"))
    entry = safe_mapping(detail_map.get(content_id))
    if not entry and len(detail_map) == 1:
        entry = safe_mapping(next(iter(detail_map.values())))
    note_obj = safe_mapping(entry.get("note")) or entry
    if not note_obj:
        raise SourceNotFoundError(
            f"XHS SSR state missing noteDetailMap entry for {content_id!r}",
            platform="xhs",
        )
    return parse_xhs_note(note_obj, requested_id=content_id)


class XHSAdapter:
    """Live Xiaohongshu adapter using pure-Python SSR ``window.__INITIAL_STATE__`` (0 browser RAM)."""

    platform: Platform = "xhs"

    def __init__(self, *, http_client: httpx.AsyncClient | None = None) -> None:
        self._http_client = http_client
        self._xsec_tokens: dict[str, str] = {}

    def parse_url(self, raw_url: str) -> ParsedURL:
        return parse_xhs_url(raw_url)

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

    def _remember_board_tokens(self, page: CollectionPage) -> None:
        for entry in page.items:
            if "xsec_token=" in entry.url:
                qs = parse_qs(urlsplit(entry.url).query)
                tok = qs.get("xsec_token", [""])[0].strip()
                if tok:
                    if len(self._xsec_tokens) >= 512:
                        self._xsec_tokens.pop(next(iter(self._xsec_tokens)))
                    self._xsec_tokens[entry.content_id] = tok

    async def fetch_collection_page(
        self,
        collection_id: str,
        cursor: str | None = None,
        *,
        auth: Mapping[str, Any] | None = None,
    ) -> CollectionPage:
        cookies = self._cookies_from_auth(auth)
        own_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=20.0, follow_redirects=True)
        try:
            # Primary pure-Python SSR path for board first page (0 browser RAM, avoids edith 406)
            if not cursor:
                resp = await client.get(
                    f"{XHS_WEB_BASE}/board/{collection_id}",
                    headers=XHS_SSR_HEADERS,
                    cookies=cookies,
                )
                # Support JSON responses cleanly (e.g. unit-test mock transports)
                try:
                    json_payload: Any = resp.json()
                except ValueError:
                    json_payload = None
                if isinstance(json_payload, Mapping):
                    env = check_api_envelope(
                        json_payload, http_status=resp.status_code, raw_text=resp.text
                    )
                    raise_for_envelope(env, platform="xhs")
                    page = parse_xhs_collection_page(json_payload)
                    self._remember_board_tokens(page)
                    return page

                if 200 <= resp.status_code < 300:
                    state = extract_xhs_initial_state(resp.text)
                    if state is not None:
                        page = parse_xhs_ssr_board_page(state, collection_id=collection_id)
                        self._remember_board_tokens(page)
                        return page

                env = check_api_envelope(None, http_status=resp.status_code, raw_text=resp.text)
                raise_for_envelope(env, platform="xhs")
                raise SourceNotFoundError(
                    f"XHS board page missing __INITIAL_STATE__ for board {collection_id!r}",
                    platform="xhs",
                )

            # Paginated cursor fallback via board note API
            resp = await client.get(
                f"{XHS_API_BASE}/api/sns/web/v1/board/note",
                params={"board_id": collection_id, "num": 30, "cursor": cursor},
                headers=XHS_HEADERS,
                cookies=cookies,
            )
        finally:
            if own_client:
                await client.aclose()

        try:
            payload: Any = resp.json()
        except ValueError:
            payload = None
        env = check_api_envelope(payload, http_status=resp.status_code, raw_text=resp.text)
        raise_for_envelope(env, platform="xhs")
        page = parse_xhs_collection_page(safe_mapping(payload))
        self._remember_board_tokens(page)
        return page

    async def fetch_item_detail(
        self,
        content_id: str,
        *,
        part_id: str = "1",
        auth: Mapping[str, Any] | None = None,
    ) -> RawContentItem:
        del part_id
        note_id = content_id.strip()
        xsec_token = safe_str(safe_mapping(auth).get("xsec_token"))
        xsec_source = safe_str(safe_mapping(auth).get("xsec_source")) or "pc_collect"
        if note_id.startswith(("http://", "https://")):
            parsed = parse_xhs_url(note_id)
            note_id = parsed.content_id
            xsec_token = xsec_token or parsed.extra.get("xsec_token", "")
            xsec_source = parsed.extra.get("xsec_source", xsec_source)
        if not xsec_token:
            xsec_token = self._xsec_tokens.get(note_id, "")

        cookies = self._cookies_from_auth(auth)
        query_params: dict[str, str] = {}
        if xsec_token:
            query_params["xsec_token"] = xsec_token
            query_params["xsec_source"] = xsec_source
        explore_url = f"{XHS_WEB_BASE}/explore/{note_id}"
        if query_params:
            explore_url = f"{explore_url}?{urlencode(query_params)}"

        own_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=20.0, follow_redirects=True)
        try:
            resp = await client.get(
                explore_url,
                headers=XHS_SSR_HEADERS,
                cookies=cookies,
            )
        finally:
            if own_client:
                await client.aclose()

        # Support JSON responses cleanly (e.g. unit-test mock transports)
        try:
            json_payload: Any = resp.json()
        except ValueError:
            json_payload = None
        if isinstance(json_payload, Mapping):
            env = check_api_envelope(
                json_payload,
                http_status=resp.status_code,
                raw_text=resp.text,
                requested_id=note_id,
            )
            raise_for_envelope(env, platform="xhs")
            return parse_xhs_note(json_payload, requested_id=note_id)

        if 200 <= resp.status_code < 300:
            state = extract_xhs_initial_state(resp.text)
            if state is not None:
                return parse_xhs_ssr_note(state, content_id=note_id)

        env = check_api_envelope(
            None,
            http_status=resp.status_code,
            raw_text=resp.text,
            requested_id=note_id,
        )
        raise_for_envelope(env, platform="xhs")
        raise SourceNotFoundError(
            f"XHS explore page missing __INITIAL_STATE__ for note {note_id!r}",
            platform="xhs",
        )


__all__ = [
    "XHS_API_BASE",
    "XHS_REFERER",
    "XHS_WEB_BASE",
    "XHSAdapter",
    "extract_xhs_initial_state",
    "parse_xhs_collection_page",
    "parse_xhs_note",
    "parse_xhs_ssr_board_page",
    "parse_xhs_ssr_note",
    "parse_xhs_url",
]
