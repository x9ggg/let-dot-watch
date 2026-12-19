"""Bilibili source adapter: WBI signing, BV/AV codec, dedicated fav folder,
CC/AI subtitles, optional platform_summary, DASH audio-only (fnval=16), and videoshot sprites.

WBI mixin key ordering and BV/AV 51-bit codec constants follow the public Bilibili web
protocol (adapted from Douyin_TikTok_Download_API, Apache-2.0; see NOTICE).
"""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import parse_qs, quote, urlsplit, urlunsplit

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
    SourceRiskControlError,
    SpriteSpec,
    SubtitleAsset,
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

BILIBILI_API_BASE: Final[str] = "https://api.bilibili.com"
BILIBILI_REFERER: Final[str] = "https://www.bilibili.com/"
BILIBILI_HEADERS: Final[dict[str, str]] = {
    "Referer": BILIBILI_REFERER,
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
}

# ---------------------------------------------------------------------------
# WBI signing (pure, zero-IO)
# ---------------------------------------------------------------------------

_WBI_STRIPPED: Final[frozenset[str]] = frozenset("!'()*")

MIXIN_KEY_ORDER: Final[tuple[int, ...]] = (
    46, 47, 18, 2, 53, 8, 23, 32, 15, 50, 10, 31, 58, 3, 45, 35,
    27, 43, 5, 49, 33, 9, 42, 19, 29, 28, 14, 39, 12, 38, 41, 13,
    37, 48, 7, 16, 24, 55, 40, 61, 26, 17, 0, 1, 60, 51, 30, 4,
    22, 25, 54, 21, 56, 59, 6, 63, 57, 62, 11, 36, 20, 34, 44, 52,
)  # fmt: skip


@dataclass(frozen=True, slots=True)
class WbiKeys:
    """Published daily WBI key pair from ``/x/web-interface/nav``."""

    img_key: str
    sub_key: str

    @property
    def mixin_key(self) -> str:
        raw = self.img_key + self.sub_key
        if len(raw) < 64:
            raise ValueError(f"WBI keys must combine to >=64 chars, got {len(raw)}")
        return "".join(raw[i] for i in MIXIN_KEY_ORDER)[:32]


def _extract_wbi_stem(url: Any) -> str:
    text = safe_str(url)
    if not text:
        raise ValueError("Missing WBI key URL")
    filename = urlsplit(text).path.rsplit("/", 1)[-1]
    stem = filename.split(".", 1)[0]
    if len(stem) != 32:
        raise ValueError(f"Expected 32-char WBI key stem, got {len(stem)}")
    return stem


def keys_from_nav(payload: Mapping[str, Any]) -> WbiKeys:
    """Extract ``WbiKeys`` from ``/x/web-interface/nav`` (works even when code == -101)."""
    data = safe_mapping(payload.get("data"))
    wbi_img = safe_mapping(data.get("wbi_img"))
    return WbiKeys(
        img_key=_extract_wbi_stem(wbi_img.get("img_url")),
        sub_key=_extract_wbi_stem(wbi_img.get("sub_url")),
    )


def _wbi_encode_component(value: Any) -> str:
    cleaned = "".join(ch for ch in str(value) if ch not in _WBI_STRIPPED)
    return quote(cleaned, safe="")


def encode_wbi_params(params: Mapping[str, Any]) -> str:
    """Encode sorted query params using Bilibili's ``encodeURIComponent`` semantics."""
    return "&".join(
        f"{quote(str(k), safe='')}={_wbi_encode_component(v)}"
        for k, v in sorted(params.items())
    )


def sign_wbi_params(
    params: Mapping[str, Any],
    keys: WbiKeys,
    *,
    wts: int | None = None,
) -> tuple[str, str]:
    """Return ``(encoded_query_with_w_rid, w_rid)`` for WBI-protected endpoints."""
    timestamp = int(time.time()) if wts is None else int(wts)
    signed = {**params, "wts": str(timestamp)}
    query = encode_wbi_params(signed)
    w_rid = hashlib.md5((query + keys.mixin_key).encode("utf-8")).hexdigest()
    return f"{query}&w_rid={w_rid}", w_rid


# ---------------------------------------------------------------------------
# Lossless BV / AV codec & URL parsing
# ---------------------------------------------------------------------------

XOR_CODE: Final[int] = 23442827791579
MASK_CODE: Final[int] = 2251799813685247
MAX_AID: Final[int] = 1 << 51
BV_ALPHABET: Final[str] = "FcwAPNKTMug3GV5Lj7EJnHpWsx4tb8haYeviqBz6rkCy12mUSDQX9RdoZf"
BV_BASE: Final[int] = len(BV_ALPHABET)

BVID_RE: Final[re.Pattern[str]] = re.compile(rf"BV1[{BV_ALPHABET}]{{9}}")
AVID_RE: Final[re.Pattern[str]] = re.compile(r"\b[aA][vV](\d{1,16})\b")
FAV_ML_RE: Final[re.Pattern[str]] = re.compile(r"/medialist/detail/ml(\d+)")

#: Bilibili UPOS mirror hosts tried before Akamai edges (which truncate at ~2MiB).
UPOS_MIRROR_HOSTS: Final[tuple[str, ...]] = (
    "upos-sz-mirrorcos.bilivideo.com",
    "upos-sz-mirrorcosov.bilivideo.com",
)


def av_to_bv(aid: int) -> str:
    """Losslessly encode a positive numeric Bilibili ``aid`` into a ``BV1...`` ID."""
    if not (0 < aid < MAX_AID):
        raise ValueError(f"aid {aid} out of valid range (1..{MAX_AID - 1})")
    out = list("BV1000000000")
    idx = len(out) - 1
    val = (MAX_AID | aid) ^ XOR_CODE
    while val > 0:
        out[idx] = BV_ALPHABET[val % BV_BASE]
        val //= BV_BASE
        idx -= 1
    out[3], out[9] = out[9], out[3]
    out[4], out[7] = out[7], out[4]
    return "".join(out)


def bv_to_av(bvid: str) -> int:
    """Losslessly decode a ``BV1...`` ID back into its numeric ``aid``."""
    if not BVID_RE.fullmatch(bvid):
        raise ValueError(f"Not a valid bvid: {bvid!r}")
    chars = list(bvid)
    chars[3], chars[9] = chars[9], chars[3]
    chars[4], chars[7] = chars[7], chars[4]
    val = 0
    for ch in chars[3:]:
        val = val * BV_BASE + BV_ALPHABET.index(ch)
    return (val & MASK_CODE) ^ XOR_CODE


def normalize_bvid(identifier: str) -> str:
    """Normalize ``BV1...``, ``av12345``, or numeric aid into canonical ``BV1...``."""
    text = identifier.strip()
    if BVID_RE.fullmatch(text):
        return text
    av_match = AVID_RE.fullmatch(text)
    if av_match:
        return av_to_bv(int(av_match.group(1)))
    if text.isascii() and text.isdigit() and int(text) > 0:
        return av_to_bv(int(text))
    raise InvalidSourceURLError(
        f"Invalid Bilibili video identifier: {identifier!r}",
        platform="bilibili",
    )


def parse_bilibili_url(raw_url: str) -> ParsedURL:
    """Pure URL / BV / AV / fav-folder parser for Bilibili."""
    text = raw_url.strip()
    if not text:
        raise InvalidSourceURLError("Empty Bilibili URL", platform="bilibili")

    # Bare BV / av ID
    if BVID_RE.fullmatch(text):
        return ParsedURL(
            platform="bilibili",
            content_id=text,
            canonical_url=f"https://www.bilibili.com/video/{text}",
        )
    if AVID_RE.fullmatch(text):
        bvid = normalize_bvid(text)
        return ParsedURL(
            platform="bilibili",
            content_id=bvid,
            canonical_url=f"https://www.bilibili.com/video/{bvid}",
        )

    parts = urlsplit(text)
    host = (parts.hostname or "").lower()
    if not (
        host == "bilibili.com"
        or host.endswith(".bilibili.com")
        or host in {"b23.tv", "www.b23.tv"}
    ):
        raise InvalidSourceURLError(f"Not a Bilibili URL: {raw_url!r}", platform="bilibili")

    query = parse_qs(parts.query)
    part_raw = query.get("p", ["1"])[0].strip()
    part_id = part_raw if part_raw.isascii() and part_raw.isdigit() and int(part_raw) > 0 else "1"

    # Dedicated favorite folder URL: space.bilibili.com/<mid>/favlist?fid=<fid>
    if "fid" in query and query["fid"] and query["fid"][0].isascii() and query["fid"][0].isdigit():
        fid = query["fid"][0]
        return ParsedURL(
            platform="bilibili",
            content_id=fid,
            canonical_url=f"https://space.bilibili.com/favlist?fid={fid}",
            collection_id=fid,
            is_collection=True,
        )
    ml_match = FAV_ML_RE.search(parts.path)
    if ml_match:
        fid = ml_match.group(1)
        return ParsedURL(
            platform="bilibili",
            content_id=fid,
            canonical_url=f"https://www.bilibili.com/medialist/detail/ml{fid}",
            collection_id=fid,
            is_collection=True,
        )

    bv_match = BVID_RE.search(parts.path)
    if bv_match:
        bvid = bv_match.group(0)
        suffix = f"?p={part_id}" if part_id != "1" else ""
        return ParsedURL(
            platform="bilibili",
            content_id=bvid,
            part_id=part_id,
            canonical_url=f"https://www.bilibili.com/video/{bvid}{suffix}",
        )

    av_match = AVID_RE.search(parts.path)
    if av_match:
        bvid = av_to_bv(int(av_match.group(1)))
        suffix = f"?p={part_id}" if part_id != "1" else ""
        return ParsedURL(
            platform="bilibili",
            content_id=bvid,
            part_id=part_id,
            canonical_url=f"https://www.bilibili.com/video/{bvid}{suffix}",
        )

    raise InvalidSourceURLError(
        f"Could not extract Bilibili BV/AV or fav folder ID from: {raw_url!r}",
        platform="bilibili",
    )


# ---------------------------------------------------------------------------
# Pure resilient parsers
# ---------------------------------------------------------------------------


def _prioritize_upos_urls(urls: list[str]) -> list[str]:
    """Put Bilibili UPOS mirror hosts ahead of Akamai edges to avoid 2MiB truncation."""
    alternates: list[str] = []
    for url in urls:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if host.startswith("upos-") and host.endswith(".akamaized.net"):
            for mirror in UPOS_MIRROR_HOSTS:
                alternates.append(urlunsplit(parts._replace(netloc=mirror)))
    return clean_http_urls([*alternates, *urls])


def parse_fav_page(
    payload: Mapping[str, Any],
    *,
    cursor: str | None = None,
) -> CollectionPage:
    """Pure parser for ``/x/v3/fav/resource/list`` enforcing #790 null lists & I2."""
    env = check_api_envelope(payload)
    raise_for_envelope(env, platform="bilibili")

    data = safe_mapping(payload.get("data"))
    entries: list[CollectionEntry] = []
    for media in safe_mapping_list(data.get("medias")):
        bvid = safe_str(media.get("bvid")) or safe_str(media.get("bv_id"))
        if not bvid:
            aid = safe_int(media.get("id"))
            if aid and aid > 0:
                try:
                    bvid = av_to_bv(aid)
                except ValueError:
                    continue
            else:
                continue
        if not BVID_RE.fullmatch(bvid):
            continue
        title = safe_str(media.get("title"))
        if title == "已失效视频":
            continue
        upper = safe_mapping(media.get("upper"))
        author = safe_str(upper.get("name"))
        duration = max(0.0, safe_float(media.get("duration"), default=0.0))
        entries.append(
            CollectionEntry(
                platform="bilibili",
                content_id=bvid,
                part_id="1",
                title=title,
                author=author,
                url=f"https://www.bilibili.com/video/{bvid}",
                content_kind="video",
                duration_sec=duration,
            )
        )

    has_more = safe_bool(data.get("has_more"), default=False)
    current_page = safe_int(cursor)
    if current_page is None or current_page <= 0:
        current_page = 1
    next_cursor = str(current_page + 1) if has_more else None
    return CollectionPage(items=entries, has_more=has_more, next_cursor=next_cursor)


def parse_player_subtitles(player_payload: Mapping[str, Any] | None) -> tuple[SubtitleAsset, ...]:
    """Extract CC and AI subtitle URLs from ``/x/player/wbi/v2``."""
    if not isinstance(player_payload, Mapping):
        return ()
    data = safe_mapping(player_payload.get("data"))
    sub_block = safe_mapping(data.get("subtitle"))
    raw_subs = safe_mapping_list(sub_block.get("subtitles"))
    assets: list[SubtitleAsset] = []
    for item in raw_subs:
        url = normalize_https_url(item.get("subtitle_url"))
        if not url:
            continue
        lang = safe_str(item.get("lan")) or "zh-CN"
        ai_type = safe_int(item.get("ai_type")) or 0
        is_auto = lang.startswith("ai-") or ai_type > 0
        assets.append(
            SubtitleAsset(
                language=lang,
                format="bcc",
                url=url,
                is_auto=is_auto,
            )
        )
    # Prefer non-AI human subtitles before AI subtitles, zh before others
    assets.sort(key=lambda s: (s.is_auto, not s.language.lower().startswith(("zh", "ai-zh"))))
    return tuple(assets)


def parse_dash_audio_tracks(playurl_payload: Mapping[str, Any] | None) -> tuple[AudioTrack, ...]:
    """Extract DASH audio-only `.m4s` tracks from ``/x/player/wbi/playurl`` (``fnval=16``).

    Prefers 64–96 kbps `.m4s` speech-grade audio tracks first (minimal NAS bandwidth),
    then lowest valid bitrate audio track, avoiding Akamai truncation via UPOS mirrors.
    """
    if not isinstance(playurl_payload, Mapping):
        return ()
    data = safe_mapping(playurl_payload.get("data"))
    dash = safe_mapping(data.get("dash"))
    duration_sec = max(0.0, safe_float(dash.get("duration"), default=0.0))

    candidates: list[tuple[int, int, AudioTrack]] = []
    for item in safe_mapping_list(dash.get("audio")):
        urls = _prioritize_upos_urls(
            clean_http_urls(
                [
                    item.get("baseUrl"),
                    item.get("base_url"),
                    *safe_list(item.get("backupUrl")),
                    *safe_list(item.get("backup_url")),
                ]
            )
        )
        if not urls:
            continue
        bandwidth_bps = safe_int(item.get("bandwidth")) or 0
        bitrate_kbps = max(1, bandwidth_bps // 1000) if bandwidth_bps > 0 else None
        est_size = (
            int(bandwidth_bps * duration_sec / 8)
            if bandwidth_bps > 0 and duration_sec > 0
            else None
        )
        # Tier 0: sweet spot 64–96 kbps; Tier 1: <64 or 97–140 kbps; Tier 2: higher
        if bitrate_kbps is not None and 64 <= bitrate_kbps <= 96:
            tier = 0
            rank_val = abs(bitrate_kbps - 80)
        elif bitrate_kbps is not None and bitrate_kbps <= 140:
            tier = 1
            rank_val = bitrate_kbps
        else:
            tier = 2
            rank_val = bitrate_kbps if bitrate_kbps is not None else 999999

        candidates.append(
            (
                tier,
                rank_val,
                AudioTrack(
                    url=urls[0],
                    backup_urls=tuple(urls[1:]),
                    format="m4s",
                    bitrate_kbps=bitrate_kbps,
                    size_bytes=est_size,
                    is_audio_only=True,
                    headers=dict(BILIBILI_HEADERS),
                ),
            )
        )

    candidates.sort(key=lambda pair: (pair[0], pair[1]))
    tracks = [track for _, _, track in candidates]

    # Progressive single-part durl fallback if DASH audio is unavailable
    if not tracks:
        durls = safe_mapping_list(data.get("durl"))
        if len(durls) == 1:
            part = durls[0]
            urls = _prioritize_upos_urls(
                clean_http_urls([part.get("url"), *safe_list(part.get("backup_url"))])
            )
            if urls:
                tracks.append(
                    AudioTrack(
                        url=urls[0],
                        backup_urls=tuple(urls[1:]),
                        format="mp4",
                        size_bytes=safe_int(part.get("size")),
                        is_audio_only=False,
                        headers=dict(BILIBILI_HEADERS),
                    )
                )
    return tuple(tracks)


def parse_videoshot_sprite(videoshot_payload: Mapping[str, Any] | None) -> SpriteSpec | None:
    """Parse ``/x/player/videoshot`` sprite metadata for zero-video-download frame cropping."""
    if not isinstance(videoshot_payload, Mapping):
        return None
    data = safe_mapping(videoshot_payload.get("data"))
    raw_images = safe_list(data.get("image"))
    urls = [u for u in (normalize_https_url(img) for img in raw_images) if u]
    if not urls:
        return None
    cols = safe_int(data.get("img_x_len")) or 10
    rows = safe_int(data.get("img_y_len")) or 10
    frame_w = safe_int(data.get("img_x_size")) or 160
    frame_h = safe_int(data.get("img_y_size")) or 90
    timestamps_ms = tuple(
        int(sec * 1000)
        for sec in (safe_int(t) for t in safe_list(data.get("index")))
        if sec is not None and sec >= 0
    )
    return SpriteSpec(
        image_urls=tuple(urls),
        rows=max(1, rows),
        cols=max(1, cols),
        frame_width=max(1, frame_w),
        frame_height=max(1, frame_h),
        timestamps_ms=timestamps_ms,
        headers=dict(BILIBILI_HEADERS),
    )


def parse_platform_summary(conclusion_payload: Mapping[str, Any] | None) -> str | None:
    """Parse optional ``/x/web-interface/view/conclusion/get`` summary.

    Stored strictly in ``platform_summary`` — NEVER used as ``full_text``!
    """
    if not isinstance(conclusion_payload, Mapping):
        return None
    data = safe_mapping(conclusion_payload.get("data"))
    model_result = safe_mapping(data.get("model_result"))
    summary = safe_str(model_result.get("summary"))
    return summary or None


def resolve_part_cid(view_data: Mapping[str, Any], part_id: str = "1") -> int | None:
    """Resolve the Bilibili ``cid`` for the requested ``part_id`` (1-indexed page)."""
    target_page = safe_int(part_id) or 1
    for page in safe_mapping_list(view_data.get("pages")):
        if safe_int(page.get("page")) == target_page:
            cid = safe_int(page.get("cid"))
            if cid is not None:
                return cid
    return safe_int(view_data.get("cid"))


def parse_view_detail(
    view_payload: Mapping[str, Any],
    *,
    player_payload: Mapping[str, Any] | None = None,
    playurl_payload: Mapping[str, Any] | None = None,
    videoshot_payload: Mapping[str, Any] | None = None,
    conclusion_payload: Mapping[str, Any] | None = None,
    part_id: str = "1",
) -> RawContentItem:
    """Pure parser combining Bilibili view, player subtitles, DASH audio, videoshot, and summary."""
    env = check_api_envelope(view_payload)
    raise_for_envelope(env, platform="bilibili")

    data = safe_mapping(view_payload.get("data"))
    bvid = safe_str(data.get("bvid"))
    if not bvid:
        aid = safe_int(data.get("aid"))
        if aid and aid > 0:
            bvid = av_to_bv(aid)

    owner = safe_mapping(data.get("owner"))
    author = safe_str(owner.get("name"))
    title = safe_str(data.get("title"))
    desc = safe_str(data.get("desc"), strip=False)
    duration_sec = max(0.0, safe_float(data.get("duration"), default=0.0))

    # Multi-part duration override if specific part requested
    target_page = safe_int(part_id) or 1
    for page in safe_mapping_list(data.get("pages")):
        if safe_int(page.get("page")) == target_page:
            part_dur = safe_float(page.get("duration"), default=0.0)
            if part_dur > 0:
                duration_sec = part_dur
            break

    cover = normalize_https_url(data.get("pic"))
    subtitles = parse_player_subtitles(player_payload)
    audio_tracks = parse_dash_audio_tracks(playurl_payload)
    sprite = parse_videoshot_sprite(videoshot_payload)
    platform_summary = parse_platform_summary(conclusion_payload)

    state = safe_int(data.get("state"))
    is_private = state is not None and state < 0
    suffix = f"?p={target_page}" if target_page > 1 else ""

    return RawContentItem(
        platform="bilibili",
        content_id=bvid,
        part_id=str(target_page),
        content_kind="video",
        title=title,
        author=author,
        url=f"https://www.bilibili.com/video/{bvid}{suffix}" if bvid else "",
        duration_sec=duration_sec,
        description=desc,
        full_text=None,  # Strictly NEVER populated from platform_summary!
        platform_summary=platform_summary,
        subtitles=subtitles,
        audio_tracks=audio_tracks,
        image_urls=(cover,) if cover else (),
        sprite=sprite,
        headers=dict(BILIBILI_HEADERS),
        is_private=is_private,
        media_withheld=not audio_tracks and not subtitles,
        raw=dict(data),
    )


class BilibiliAdapter:
    """Live Bilibili adapter using WBI signing, DASH audio-only (fnval=16), and videoshot."""

    platform: Platform = "bilibili"

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        fetch_conclusion: bool = False,
    ) -> None:
        self._http_client = http_client
        self._fetch_conclusion = fetch_conclusion
        self._wbi_keys: WbiKeys | None = None
        self._wbi_fetched_at: float = 0.0

    def parse_url(self, raw_url: str) -> ParsedURL:
        return parse_bilibili_url(raw_url)

    def _build_cookies(self, auth: Mapping[str, Any] | None) -> dict[str, str]:
        if not auth:
            return {}
        cookies_raw = auth.get("cookies")
        if isinstance(cookies_raw, Mapping):
            return {str(k): str(v) for k, v in cookies_raw.items() if v is not None}
        return {
            str(k): str(v)
            for k, v in auth.items()
            if k in {"SESSDATA", "bili_jct", "DedeUserID", "DedeUserID__ckMd5", "buvid3"}
            and isinstance(v, str)
            and v
        }

    async def _get_wbi_keys(
        self,
        client: httpx.AsyncClient,
        cookies: Mapping[str, str],
    ) -> WbiKeys:
        now = time.monotonic()
        if self._wbi_keys is not None and (now - self._wbi_fetched_at) < 3600 * 12:
            return self._wbi_keys
        resp = await client.get(
            f"{BILIBILI_API_BASE}/x/web-interface/nav",
            headers=BILIBILI_HEADERS,
            cookies=dict(cookies),
        )
        resp.raise_for_status()
        keys = keys_from_nav(resp.json())
        self._wbi_keys = keys
        self._wbi_fetched_at = now
        return keys

    async def _get_json(
        self,
        client: httpx.AsyncClient,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        cookies: Mapping[str, str] | None = None,
        wbi: bool = False,
    ) -> dict[str, Any]:
        cookie_dict = dict(cookies or {})
        if wbi:
            keys = await self._get_wbi_keys(client, cookie_dict)
            signed_query, _ = sign_wbi_params(params or {}, keys)
            url = f"{BILIBILI_API_BASE}{path}?{signed_query}"
            resp = await client.get(url, headers=BILIBILI_HEADERS, cookies=cookie_dict)
        else:
            url = f"{BILIBILI_API_BASE}{path}"
            resp = await client.get(
                url,
                params=dict(params or {}),
                headers=BILIBILI_HEADERS,
                cookies=cookie_dict,
            )
        try:
            payload: Any = resp.json()
        except ValueError:
            payload = None
        env = check_api_envelope(payload, http_status=resp.status_code, raw_text=resp.text)
        raise_for_envelope(env, platform="bilibili")
        return dict(payload) if isinstance(payload, Mapping) else {}

    async def fetch_collection_page(
        self,
        collection_id: str,
        cursor: str | None = None,
        *,
        auth: Mapping[str, Any] | None = None,
    ) -> CollectionPage:
        fid = collection_id.strip()
        if not (fid.isascii() and fid.isdigit()):
            parsed = parse_bilibili_url(fid)
            if not parsed.is_collection or not parsed.collection_id:
                raise InvalidSourceURLError(
                    f"Invalid Bilibili favorite folder ID: {collection_id!r}",
                    platform="bilibili",
                )
            fid = parsed.collection_id

        page_num = safe_int(cursor)
        if page_num is None or page_num <= 0:
            page_num = 1
        cookies = self._build_cookies(auth)

        own_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=20.0)
        try:
            payload = await self._get_json(
                client,
                "/x/v3/fav/resource/list",
                params={
                    "media_id": fid,
                    "pn": page_num,
                    "ps": 20,
                    "platform": "web",
                },
                cookies=cookies,
                wbi=False,
            )
        finally:
            if own_client:
                await client.aclose()
        return parse_fav_page(payload, cursor=str(page_num))

    async def fetch_item_detail(
        self,
        content_id: str,
        *,
        part_id: str = "1",
        auth: Mapping[str, Any] | None = None,
    ) -> RawContentItem:
        bvid = normalize_bvid(content_id)
        cookies = self._build_cookies(auth)

        own_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=20.0)
        try:
            view_payload = await self._get_json(
                client,
                "/x/web-interface/wbi/view",
                params={"bvid": bvid},
                cookies=cookies,
                wbi=True,
            )
            view_data = safe_mapping(view_payload.get("data"))
            cid = resolve_part_cid(view_data, part_id=part_id)

            player_payload: dict[str, Any] | None = None
            playurl_payload: dict[str, Any] | None = None
            videoshot_payload: dict[str, Any] | None = None
            conclusion_payload: dict[str, Any] | None = None

            if cid is not None:
                # Subtitles (best-effort)
                try:
                    player_payload = await self._get_json(
                        client,
                        "/x/player/wbi/v2",
                        params={"bvid": bvid, "cid": cid},
                        cookies=cookies,
                        wbi=True,
                    )
                except Exception:
                    player_payload = None

                # DASH audio-only (fnval=16)
                try:
                    playurl_payload = await self._get_json(
                        client,
                        "/x/player/wbi/playurl",
                        params={
                            "bvid": bvid,
                            "cid": cid,
                            "qn": 64,
                            "fnval": 16,
                            "fnver": 0,
                            "fourk": 0,
                        },
                        cookies=cookies,
                        wbi=True,
                    )
                except (SourceRiskControlError, SourceAuthExpiredError):
                    raise
                except Exception:
                    playurl_payload = None

                # Videoshot sprites (best-effort)
                try:
                    videoshot_payload = await self._get_json(
                        client,
                        "/x/player/videoshot",
                        params={"bvid": bvid, "cid": cid, "index": 1},
                        cookies=cookies,
                        wbi=False,
                    )
                except Exception:
                    videoshot_payload = None

                # Optional AI summary (strictly stored in platform_summary, never full_text)
                if self._fetch_conclusion:
                    up_mid = safe_int(safe_mapping(view_data.get("owner")).get("mid"))
                    if up_mid:
                        try:
                            conclusion_payload = await self._get_json(
                                client,
                                "/x/web-interface/view/conclusion/get",
                                params={"bvid": bvid, "cid": cid, "up_mid": up_mid},
                                cookies=cookies,
                                wbi=True,
                            )
                        except Exception:
                            conclusion_payload = None
        finally:
            if own_client:
                await client.aclose()

        return parse_view_detail(
            view_payload,
            player_payload=player_payload,
            playurl_payload=playurl_payload,
            videoshot_payload=videoshot_payload,
            conclusion_payload=conclusion_payload,
            part_id=part_id,
        )


__all__ = [
    "BILIBILI_API_BASE",
    "BILIBILI_REFERER",
    "BVID_RE",
    "MIXIN_KEY_ORDER",
    "UPOS_MIRROR_HOSTS",
    "BilibiliAdapter",
    "WbiKeys",
    "av_to_bv",
    "bv_to_av",
    "encode_wbi_params",
    "keys_from_nav",
    "normalize_bvid",
    "parse_bilibili_url",
    "parse_dash_audio_tracks",
    "parse_fav_page",
    "parse_platform_summary",
    "parse_player_subtitles",
    "parse_videoshot_sprite",
    "parse_view_detail",
    "resolve_part_cid",
    "sign_wbi_params",
]
