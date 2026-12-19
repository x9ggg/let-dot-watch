"""YouTube source adapter (1 dedicated custom playlist + direct share).

Key design rules (SPEC §1.2, §4.2):
- Explicitly REJECTS ``WL`` (Watch Later) with an actionable error instructing the
  user to bind a dedicated custom playlist (e.g. "待讨论").
- Uses ``yt-dlp`` directly as a Python library (zero shell interpolation / injection).
- Extracts official & auto captions in priority order:
  ``zh-Hans`` / ``zh-Hant`` / ``zh`` -> video original language -> auto captions.
- Selects minimal speech-grade audio (``bestaudio[abr<=128]/bestaudio``) and
  storyboard sprite specs.
- Public videos and public playlists work with zero login; private playlists use
  Google OAuth 2.0 Bearer token via YouTube Data API v3 when configured.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Mapping
from typing import Any, Final
from urllib.parse import parse_qs, urlsplit

import httpx

from let_dot_watch.sources.base import (
    AudioTrack,
    CollectionEntry,
    CollectionPage,
    InvalidSourceURLError,
    ParsedURL,
    Platform,
    RawContentItem,
    SourceAuthExpiredError,
    SourceNotFoundError,
    SourceRiskControlError,
    SpriteSpec,
    SubtitleAsset,
    SubtitleFormat,
    UnsupportedCollectionError,
    clean_http_urls,
    safe_float,
    safe_int,
    safe_list,
    safe_mapping,
    safe_str,
)

YOUTUBE_HOSTS: Final[frozenset[str]] = frozenset(
    {
        "youtube.com",
        "www.youtube.com",
        "m.youtube.com",
        "music.youtube.com",
        "youtu.be",
        "www.youtu.be",
    }
)

VIDEO_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]{11}$")
PLAYLIST_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]{2,128}$")

#: Blocked official Watch Later list IDs (case-insensitive).
BLOCKED_PLAYLIST_IDS: Final[frozenset[str]] = frozenset({"wl"})

#: Preferred subtitle languages (SPEC §4.2: zh-Hans/zh-Hant/zh -> original -> auto).
PREFERRED_ZH_LANGS: Final[tuple[str, ...]] = (
    "zh-Hans",
    "zh-Hant",
    "zh",
    "zh-CN",
    "zh-TW",
    "zh-SG",
    "zh-HK",
)

#: Audio format selector passed to yt-dlp (SPEC §4.2).
AUDIO_FORMAT_SELECTOR: Final[str] = "bestaudio[abr<=128]/bestaudio"

DATA_API_PLAYLIST_ITEMS_URL: Final[str] = (
    "https://www.googleapis.com/youtube/v3/playlistItems"
)


def validate_youtube_playlist_id(collection_id: str) -> str:
    """Validate a YouTube playlist ID and explicitly reject Watch Later (``WL``)."""
    raw = collection_id.strip()
    if raw.startswith(("http://", "https://")):
        parts = urlsplit(raw)
        query_list = parse_qs(parts.query).get("list", [])
        raw = query_list[0].strip() if query_list else ""

    if raw.lower() in BLOCKED_PLAYLIST_IDS:
        raise UnsupportedCollectionError(
            "YouTube 官方「稍后观看」(list=WL) 已被 API 限制，无法稳定轮询。"
            "请在 YouTube 中新建一个专用自定义播放列表（例如「待讨论」），并绑定该播放列表 ID。",
            platform="youtube",
        )
    if not raw or not PLAYLIST_ID_RE.fullmatch(raw):
        raise InvalidSourceURLError(
            f"Invalid YouTube playlist ID: {collection_id!r}",
            platform="youtube",
        )
    return raw


def parse_youtube_url(raw_url: str) -> ParsedURL:
    """Pure URL / video ID / playlist URL parser for YouTube."""
    text = raw_url.strip()
    if not text:
        raise InvalidSourceURLError("Empty YouTube URL", platform="youtube")

    # Bare 11-char video ID
    if VIDEO_ID_RE.fullmatch(text):
        return ParsedURL(
            platform="youtube",
            content_id=text,
            canonical_url=f"https://www.youtube.com/watch?v={text}",
        )

    if text.lower() in BLOCKED_PLAYLIST_IDS:
        validate_youtube_playlist_id(text)

    parts = urlsplit(text)
    host = (parts.hostname or "").lower()
    if host not in YOUTUBE_HOSTS:
        raise InvalidSourceURLError(f"Not a YouTube URL: {raw_url!r}", platform="youtube")

    query = parse_qs(parts.query)
    path_segments = [seg for seg in parts.path.split("/") if seg]
    list_id = query.get("list", [""])[0].strip() or None

    # Playlist-only URL: /playlist?list=...
    if path_segments == ["playlist"]:
        if not list_id:
            raise InvalidSourceURLError(
                f"Missing playlist `list` parameter in URL: {raw_url!r}",
                platform="youtube",
            )
        validated_list = validate_youtube_playlist_id(list_id)
        return ParsedURL(
            platform="youtube",
            content_id=validated_list,
            canonical_url=f"https://www.youtube.com/playlist?list={validated_list}",
            collection_id=validated_list,
            is_collection=True,
        )

    video_id: str | None = None
    if host in {"youtu.be", "www.youtu.be"}:
        if path_segments:
            video_id = path_segments[0]
    elif path_segments and path_segments[0] == "watch":
        video_id = query.get("v", [""])[0].strip() or None
    elif len(path_segments) >= 2 and path_segments[0] in {"shorts", "embed", "live", "v"}:
        video_id = path_segments[1]

    if not video_id or not VIDEO_ID_RE.fullmatch(video_id):
        if list_id:
            validated_list = validate_youtube_playlist_id(list_id)
            return ParsedURL(
                platform="youtube",
                content_id=validated_list,
                canonical_url=f"https://www.youtube.com/playlist?list={validated_list}",
                collection_id=validated_list,
                is_collection=True,
            )
        raise InvalidSourceURLError(
            f"Could not extract valid YouTube video ID from: {raw_url!r}",
            platform="youtube",
        )

    if list_id and list_id.lower() in BLOCKED_PLAYLIST_IDS:
        # Reject WL if caller passed a watch URL carrying list=WL as a playlist ref,
        # while still preserving clean canonical URL for direct watch links unless it's WL-only.
        list_id = None

    return ParsedURL(
        platform="youtube",
        content_id=video_id,
        canonical_url=f"https://www.youtube.com/watch?v={video_id}",
        collection_id=list_id,
        is_collection=False,
    )


def _pick_caption_entry(entries: Any) -> tuple[SubtitleFormat, str] | None:
    """Pick preferred caption format (json3 > vtt > srt) from yt-dlp caption list."""
    rank: dict[str, tuple[int, SubtitleFormat]] = {
        "json3": (0, "json3"),
        "vtt": (1, "vtt"),
        "srt": (2, "srt"),
    }
    best: tuple[int, SubtitleFormat, str] | None = None
    for item in safe_list(entries):
        mapping = safe_mapping(item)
        ext = safe_str(mapping.get("ext")).lower()
        url = safe_str(mapping.get("url"))
        if not url or ext not in rank:
            continue
        order, fmt = rank[ext]
        if best is None or order < best[0]:
            best = (order, fmt, url)
    if best is None:
        return None
    return best[1], best[2]


def _extract_subtitles(info: Mapping[str, Any]) -> tuple[SubtitleAsset, ...]:
    """Extract manual then automatic captions in priority order (zh -> original -> other)."""
    original_lang = safe_str(info.get("language"))
    priority_langs: list[str] = list(PREFERRED_ZH_LANGS)
    if original_lang and original_lang not in priority_langs:
        priority_langs.append(original_lang)

    assets: list[SubtitleAsset] = []
    seen_keys: set[tuple[str, bool]] = set()

    for is_auto, field_name in ((False, "subtitles"), (True, "automatic_captions")):
        tracks = safe_mapping(info.get(field_name))
        if not tracks:
            continue
        # Ordered keys: prioritized languages first, then remaining languages sorted
        ordered_langs: list[str] = []
        lower_to_actual = {str(k).lower(): str(k) for k in tracks}
        for wanted in priority_langs:
            actual = tracks.get(wanted)
            if actual is not None:
                ordered_langs.append(wanted)
            else:
                ci_key = lower_to_actual.get(wanted.lower())
                if ci_key is not None and ci_key not in ordered_langs:
                    ordered_langs.append(ci_key)
        for lang_key in sorted(str(k) for k in tracks):
            if lang_key not in ordered_langs:
                ordered_langs.append(lang_key)

        for lang in ordered_langs:
            key = (lang, is_auto)
            if key in seen_keys:
                continue
            picked = _pick_caption_entry(tracks.get(lang))
            if picked is None:
                continue
            fmt, url = picked
            seen_keys.add(key)
            assets.append(
                SubtitleAsset(
                    language=lang,
                    format=fmt,
                    url=url,
                    is_auto=is_auto,
                )
            )
    return tuple(assets)


def _extract_audio_tracks(info: Mapping[str, Any]) -> tuple[AudioTrack, ...]:
    """Select audio-only tracks preferring abr <= 128kbps (m4a/opus), fallback bestaudio."""
    candidates: list[tuple[int, float, AudioTrack]] = []
    for raw_fmt in safe_list(info.get("formats")):
        fmt = safe_mapping(raw_fmt)
        url = safe_str(fmt.get("url"))
        if not url or not url.startswith(("http://", "https://")):
            continue
        vcodec = safe_str(fmt.get("vcodec")).lower()
        acodec = safe_str(fmt.get("acodec")).lower()
        if vcodec not in {"", "none"}:
            continue
        if acodec in {"", "none"}:
            continue
        abr = safe_float(fmt.get("abr") or fmt.get("tbr"), default=0.0)
        ext = safe_str(fmt.get("ext")).lower() or "m4a"
        size_bytes = safe_int(fmt.get("filesize") or fmt.get("filesize_approx"))
        headers = {
            str(k): str(v)
            for k, v in safe_mapping(fmt.get("http_headers")).items()
            if isinstance(v, str)
        }
        # Tier 0: abr <= 128 (prefer higher clarity within <=128kbps, e.g. 96-128kbps)
        # Tier 1: abr > 128 or unknown (prefer lowest bitrate above 128 to save NAS bandwidth)
        if 0 < abr <= 128:
            tier = 0
            score = -abr
        elif abr > 128:
            tier = 1
            score = abr
        else:
            tier = 2
            score = 0.0
        candidates.append(
            (
                tier,
                score,
                AudioTrack(
                    url=url,
                    format=ext,
                    bitrate_kbps=round(abr) if abr > 0 else None,
                    size_bytes=size_bytes,
                    is_audio_only=True,
                    headers=headers,
                ),
            )
        )

    candidates.sort(key=lambda item: (item[0], item[1]))
    seen_urls: set[str] = set()
    tracks: list[AudioTrack] = []
    for _, _, track in candidates:
        if track.url not in seen_urls:
            seen_urls.add(track.url)
            tracks.append(track)

    # Fallback: single top-level URL from yt-dlp info when `formats` was filtered
    if not tracks:
        top_url = safe_str(info.get("url"))
        if top_url.startswith(("http://", "https://")):
            tracks.append(
                AudioTrack(
                    url=top_url,
                    format=safe_str(info.get("ext")).lower() or "m4a",
                    bitrate_kbps=safe_int(info.get("abr")),
                    size_bytes=safe_int(info.get("filesize") or info.get("filesize_approx")),
                    is_audio_only=safe_str(info.get("vcodec")).lower() in {"", "none"},
                )
            )
    return tuple(tracks)


def _extract_storyboard(info: Mapping[str, Any]) -> SpriteSpec | None:
    """Extract the highest-resolution YouTube storyboard sprite sheet from yt-dlp formats."""
    best: tuple[int, SpriteSpec] | None = None
    for raw_fmt in safe_list(info.get("formats")):
        fmt = safe_mapping(raw_fmt)
        format_note = safe_str(fmt.get("format_note")).lower()
        protocol = safe_str(fmt.get("protocol")).lower()
        if "storyboard" not in format_note and protocol != "mhtml":
            continue
        rows = safe_int(fmt.get("rows")) or 0
        cols = safe_int(fmt.get("columns")) or 0
        width = safe_int(fmt.get("width")) or 0
        height = safe_int(fmt.get("height")) or 0
        if rows <= 0 or cols <= 0 or width <= 0 or height <= 0:
            continue
        fragments = safe_list(fmt.get("fragments"))
        urls: list[str] = []
        timestamps: list[int] = []
        cursor_ms = 0
        fps = safe_float(fmt.get("fps"), default=0.0)
        interval_ms = round(1000.0 / fps) if fps > 0 else None
        for frag in fragments:
            fmap = safe_mapping(frag)
            furl = safe_str(fmap.get("url"))
            if furl.startswith(("http://", "https://")):
                urls.append(furl)
            frag_dur_ms = round(safe_float(fmap.get("duration"), default=0.0) * 1000)
            if frag_dur_ms > 0:
                per_frame = max(1, frag_dur_ms // (rows * cols))
                for idx in range(rows * cols):
                    timestamps.append(cursor_ms + idx * per_frame)
                cursor_ms += frag_dur_ms
        if not urls:
            single = safe_str(fmt.get("url"))
            if single.startswith(("http://", "https://")):
                urls.append(single)
        if not urls:
            continue
        spec = SpriteSpec(
            image_urls=tuple(clean_http_urls(urls)),
            rows=rows,
            cols=cols,
            frame_width=width,
            frame_height=height,
            timestamps_ms=tuple(timestamps),
            interval_ms=interval_ms,
        )
        area = width * height
        if best is None or area > best[0]:
            best = (area, spec)
    return best[1] if best is not None else None


def _extract_low_bitrate_video_urls(info: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract <=360p MP4 video URLs for on-demand FFmpeg keyframe extraction."""
    candidates: list[tuple[int, str]] = []
    for raw_fmt in safe_list(info.get("formats")):
        fmt = safe_mapping(raw_fmt)
        url = safe_str(fmt.get("url"))
        if not url.startswith(("http://", "https://")):
            continue
        vcodec = safe_str(fmt.get("vcodec")).lower()
        if vcodec in {"", "none"}:
            continue
        height = safe_int(fmt.get("height")) or 0
        if height <= 0 or height > 480:
            continue
        candidates.append((abs(height - 360), url))
    candidates.sort(key=lambda pair: pair[0])
    return tuple(clean_http_urls([url for _, url in candidates]))


def parse_yt_dlp_info(info: Mapping[str, Any]) -> RawContentItem:
    """Pure parser turning a ``yt-dlp`` video info dictionary into ``RawContentItem``."""
    data = safe_mapping(info)
    video_id = safe_str(data.get("id")) or safe_str(data.get("display_id"))
    title = safe_str(data.get("title"))
    author = (
        safe_str(data.get("uploader"))
        or safe_str(data.get("channel"))
        or safe_str(data.get("creator"))
    )
    url = safe_str(data.get("webpage_url")) or (
        f"https://www.youtube.com/watch?v={video_id}" if video_id else ""
    )
    duration_sec = max(0.0, safe_float(data.get("duration"), default=0.0))
    description = safe_str(data.get("description"), strip=False)
    tags = tuple(t for t in (safe_str(x) for x in safe_list(data.get("tags"))) if t)
    thumbs = clean_http_urls(
        [
            data.get("thumbnail"),
            *(safe_mapping(t).get("url") for t in safe_list(data.get("thumbnails"))),
        ]
    )
    subtitles = _extract_subtitles(data)
    audio_tracks = _extract_audio_tracks(data)
    video_urls = _extract_low_bitrate_video_urls(data)
    sprite = _extract_storyboard(data)
    availability = safe_str(data.get("availability")).lower()
    is_private = availability in {"private", "needs_auth", "subscriber_only"}

    return RawContentItem(
        platform="youtube",
        content_id=video_id,
        part_id="1",
        content_kind="video",
        title=title,
        author=author,
        url=url,
        duration_sec=duration_sec,
        description=description,
        full_text=None,
        platform_summary=None,
        tags=tags,
        subtitles=subtitles,
        audio_tracks=audio_tracks,
        video_urls=video_urls,
        image_urls=tuple(thumbs[:3]),
        sprite=sprite,
        is_private=is_private,
        media_withheld=not audio_tracks and not subtitles and not video_urls,
        raw=dict(data),
    )


def parse_yt_dlp_playlist(
    info: Mapping[str, Any],
    *,
    cursor: str | None = None,
    page_size: int = 50,
) -> CollectionPage:
    """Pure parser for ``yt-dlp`` flat playlist info with strict I2 termination."""
    data = safe_mapping(info)
    raw_entries = safe_list(data.get("entries"))
    start = safe_int(cursor) or 0
    if start < 0:
        start = 0

    all_entries: list[CollectionEntry] = []
    for raw_entry in raw_entries:
        entry = safe_mapping(raw_entry)
        vid = safe_str(entry.get("id"))
        if not vid:
            continue
        title = safe_str(entry.get("title"))
        if title in {"[Deleted video]", "[Private video]"}:
            continue
        author = safe_str(entry.get("uploader")) or safe_str(entry.get("channel"))
        duration = max(0.0, safe_float(entry.get("duration"), default=0.0))
        all_entries.append(
            CollectionEntry(
                platform="youtube",
                content_id=vid,
                part_id="1",
                title=title,
                author=author,
                url=f"https://www.youtube.com/watch?v={vid}",
                content_kind="video",
                duration_sec=duration,
            )
        )

    # If yt-dlp already sliced via playliststart/playlistend, don't double-slice.
    if start > 0 and len(all_entries) <= page_size and safe_bool_hint(data, "_ldw_presliced"):
        page_items = all_entries
        has_more = len(raw_entries) >= page_size
        next_cursor = str(start + len(raw_entries)) if has_more else None
        return CollectionPage(items=page_items, has_more=has_more, next_cursor=next_cursor)

    page_items = all_entries[start : start + page_size]
    has_more = (start + page_size) < len(all_entries)
    return CollectionPage(
        items=page_items,
        has_more=has_more,
        next_cursor=str(start + page_size) if has_more else None,
    )


def safe_bool_hint(data: Mapping[str, Any], key: str) -> bool:
    return bool(data.get(key) is True)


def parse_youtube_data_api_playlist_page(payload: Mapping[str, Any]) -> CollectionPage:
    """Pure parser for YouTube Data API v3 ``playlistItems.list`` JSON."""
    data = safe_mapping(payload)
    entries: list[CollectionEntry] = []
    for raw_item in safe_list(data.get("items")):
        item = safe_mapping(raw_item)
        snippet = safe_mapping(item.get("snippet"))
        resource = safe_mapping(snippet.get("resourceId"))
        vid = safe_str(resource.get("videoId")) or safe_str(
            safe_mapping(item.get("contentDetails")).get("videoId")
        )
        if not vid:
            continue
        title = safe_str(snippet.get("title"))
        if title in {"Deleted video", "Private video"}:
            continue
        author = safe_str(snippet.get("videoOwnerChannelTitle")) or safe_str(
            snippet.get("channelTitle")
        )
        entries.append(
            CollectionEntry(
                platform="youtube",
                content_id=vid,
                part_id="1",
                title=title,
                author=author,
                url=f"https://www.youtube.com/watch?v={vid}",
                content_kind="video",
            )
        )
    next_token = safe_str(data.get("nextPageToken")) or None
    has_more = next_token is not None
    return CollectionPage(items=entries, has_more=has_more, next_cursor=next_token)


class YouTubeAdapter:
    """YouTube source adapter supporting public zero-login access & OAuth private playlists."""

    platform: Platform = "youtube"

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        page_size: int = 50,
    ) -> None:
        self._http_client = http_client
        self._page_size = max(1, min(page_size, 50))

    def parse_url(self, raw_url: str) -> ParsedURL:
        return parse_youtube_url(raw_url)

    def _yt_dlp_extract(
        self,
        url: str,
        *,
        extra_opts: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run yt-dlp purely through its Python API (no shell commands)."""
        import yt_dlp

        opts: dict[str, Any] = {
            "quiet": True,
            "no_warnings": True,
            "skip_download": True,
            "extract_flat": False,
            "format": AUDIO_FORMAT_SELECTOR,
            "writesubtitles": False,
            "writeautomaticsub": False,
            "socket_timeout": 20,
            "retries": 2,
        }
        if extra_opts:
            opts.update(extra_opts)
        try:
            with yt_dlp.YoutubeDL(opts) as ydl:
                result = ydl.extract_info(url, download=False)
        except Exception as exc:
            msg = str(exc).lower()
            if "sign in" in msg or "private" in msg or "login" in msg:
                raise SourceAuthExpiredError(
                    f"YouTube requires authentication: {exc}",
                    platform="youtube",
                ) from exc
            if "429" in msg or "too many requests" in msg or "captcha" in msg:
                raise SourceRiskControlError(
                    f"YouTube rate limited / risk control: {exc}",
                    platform="youtube",
                ) from exc
            if "unavailable" in msg or "not available" in msg or "removed" in msg:
                raise SourceNotFoundError(
                    f"YouTube video unavailable: {exc}",
                    platform="youtube",
                ) from exc
            raise
        return dict(result) if isinstance(result, Mapping) else {}

    async def _fetch_playlist_via_oauth(
        self,
        playlist_id: str,
        access_token: str,
        cursor: str | None = None,
    ) -> CollectionPage:
        params: dict[str, str | int] = {
            "part": "snippet,contentDetails",
            "playlistId": playlist_id,
            "maxResults": self._page_size,
        }
        if cursor:
            params["pageToken"] = cursor
        headers = {"Authorization": f"Bearer {access_token}"}

        own_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=20.0)
        try:
            resp = await client.get(
                DATA_API_PLAYLIST_ITEMS_URL,
                params=params,
                headers=headers,
            )
        finally:
            if own_client:
                await client.aclose()

        if resp.status_code == 401:
            raise SourceAuthExpiredError(
                "YouTube OAuth access token expired or revoked; re-authorize via `let-dot-watch login youtube`.",
                platform="youtube",
            )
        if resp.status_code == 403:
            raise SourceRiskControlError(
                f"YouTube Data API refused access (403): {resp.text[:200]}",
                platform="youtube",
            )
        if resp.status_code == 404:
            raise SourceNotFoundError(
                f"YouTube playlist not found: {playlist_id}",
                platform="youtube",
            )
        resp.raise_for_status()
        return parse_youtube_data_api_playlist_page(resp.json())

    async def fetch_collection_page(
        self,
        collection_id: str,
        cursor: str | None = None,
        *,
        auth: Mapping[str, Any] | None = None,
    ) -> CollectionPage:
        playlist_id = validate_youtube_playlist_id(collection_id)

        access_token = safe_str(safe_mapping(auth).get("access_token"))
        if access_token:
            return await self._fetch_playlist_via_oauth(playlist_id, access_token, cursor=cursor)

        start_idx = (safe_int(cursor) or 0) + 1
        end_idx = start_idx + self._page_size - 1
        playlist_url = f"https://www.youtube.com/playlist?list={playlist_id}"
        info = await asyncio.to_thread(
            self._yt_dlp_extract,
            playlist_url,
            extra_opts={
                "extract_flat": "in_playlist",
                "playliststart": start_idx,
                "playlistend": end_idx,
            },
        )
        info["_ldw_presliced"] = True
        return parse_yt_dlp_playlist(info, cursor=cursor, page_size=self._page_size)

    async def fetch_item_detail(
        self,
        content_id: str,
        *,
        part_id: str = "1",
        auth: Mapping[str, Any] | None = None,
    ) -> RawContentItem:
        del part_id  # YouTube videos are single-part
        parsed = parse_youtube_url(content_id)
        extra_opts: dict[str, Any] = {}
        access_token = safe_str(safe_mapping(auth).get("access_token"))
        if access_token:
            extra_opts["http_headers"] = {"Authorization": f"Bearer {access_token}"}
        info = await asyncio.to_thread(
            self._yt_dlp_extract,
            parsed.canonical_url,
            extra_opts=extra_opts,
        )
        return parse_yt_dlp_info(info)


__all__ = [
    "AUDIO_FORMAT_SELECTOR",
    "BLOCKED_PLAYLIST_IDS",
    "PREFERRED_ZH_LANGS",
    "YouTubeAdapter",
    "parse_youtube_data_api_playlist_page",
    "parse_youtube_url",
    "parse_yt_dlp_info",
    "parse_yt_dlp_playlist",
    "validate_youtube_playlist_id",
]
