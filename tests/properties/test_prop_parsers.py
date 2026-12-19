"""Hypothesis property-based tests & replay/lifecycle tests for sources and auth.

Covers SPEC §3, §4.1, §4.2, §7, §8:
- Multi-status-key non-zero wins (`status_code`, `statusCode`, `error_code`, `code`, `ret`, `errno`)
- `"captcha"` / challenge strings inside normal user content NEVER false-trigger risk control
- #790 null/absent lists across all 4 platforms
- #795 deleted/private `filter_detail` classified as business_error (never risk_control)
- #819 withheld/empty streams never crash collection pages or parsers
- #792/#847 mixed live-photo / clip albums with empty `url_list` cover fallback
- Pure parser idempotency & zero bare `KeyError` / `TypeError` / `AttributeError`
- I1 (baseline silence), I2 (`has_more=False` + arbitrary non-empty cursor),
  I4 (duplicate IDs across/within pages), I5 (`K=5` consecutive seen under `<5` pinned items
  + explicit naive `K=1` counterexample proof + error watermark safety + backoff schedule)
- 4-platform adapter specifics (YouTube WL rejection, Bilibili WBI + DASH fnval=16 + videoshot
  + platform_summary separation, XHS 0-ASR notes, Douyin Markdown articles + Referer)
- Zero-Token Auth (Bilibili pure-Python SVG QR + CorrespondPath, YouTube OAuth PKCE + Testing
  7-day warning, AuthManager IP guard + 120s idle/cancel/success auto-destroy + profile preservation)
"""

from __future__ import annotations

import copy
import json
import os
import stat
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from hypothesis import given
from hypothesis import settings as h_settings
from hypothesis import strategies as st

from let_dot_watch.auth.bilibili_qr import (
    compute_correspond_path,
    encode_qr_matrix,
    parse_qr_generate_response,
    parse_qr_poll_response,
    render_qr_svg,
)
from let_dot_watch.auth.browser_qr import (
    DEFAULT_LOCALE,
    DEFAULT_TIMEZONE,
    DESKTOP_USER_AGENT,
    INIT_SCRIPT_CLEAN_DESKTOP,
    BrowserInputEvent,
    BrowserLoginError,
    BrowserPlatform,
    EphemeralBrowserSession,
    cookies_indicate_logged_in,
    find_free_xvfb_display,
)
from let_dot_watch.auth.manager import AuthManager, create_auth_router, is_allowed_client_ip
from let_dot_watch.auth.youtube_oauth import (
    build_authorization_request,
    check_youtube_oauth_health,
    verify_oauth_state,
)
from let_dot_watch.config import SecretStore, Settings
from let_dot_watch.db import Database
from let_dot_watch.sources.base import (
    CHALLENGE_BODY_MARKERS,
    ENVELOPE_STATUS_KEYS,
    RISK_ENVELOPE_CODES,
    CollectionEntry,
    CollectionPage,
    InvalidSourceURLError,
    SourceError,
    SourceNotFoundError,
    SourceRiskControlError,
    UnsupportedCollectionError,
    check_api_envelope,
)
from let_dot_watch.sources.bilibili import (
    MAX_AID,
    av_to_bv,
    bv_to_av,
    encode_wbi_params,
    keys_from_nav,
    parse_bilibili_url,
    parse_fav_page,
    parse_view_detail,
    sign_wbi_params,
)
from let_dot_watch.sources.douyin import (
    DOUYIN_REFERER,
    DOUYIN_WEBSIGN_SALT,
    DouyinAdapter,
    encode_douyin_query_pairs,
    parse_douyin_aweme,
    parse_douyin_collection_page,
    parse_douyin_detail,
    parse_douyin_url,
    pick_douyin_uifid,
    sign_douyin_web_query,
)
from let_dot_watch.sources.poller import (
    CollectionPoller,
    compute_normal_delay,
    compute_risk_backoff,
    walk_collection_pages,
)
from let_dot_watch.sources.xhs import (
    XHSAdapter,
    extract_xhs_initial_state,
    parse_xhs_collection_page,
    parse_xhs_note,
    parse_xhs_ssr_board_page,
    parse_xhs_ssr_note,
    parse_xhs_url,
)
from let_dot_watch.sources.youtube import (
    parse_youtube_url,
    parse_yt_dlp_info,
    parse_yt_dlp_playlist,
    validate_youtube_playlist_id,
)

# ---------------------------------------------------------------------------
# Hypothesis strategies
# ---------------------------------------------------------------------------

json_primitives = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-10**9, max_value=10**9),
    st.floats(allow_nan=False, allow_infinity=False, width=32),
    st.text(max_size=40),
)

json_values: st.SearchStrategy[Any] = st.recursive(
    json_primitives,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(st.text(max_size=20), children, max_size=6),
    ),
    max_leaves=20,
)

nonzero_ints = st.integers(min_value=-100000, max_value=200000).filter(lambda x: x != 0)
non_empty_text = st.text(min_size=1, max_size=40).filter(lambda s: bool(s.strip()))


# ---------------------------------------------------------------------------
# 1. Envelope checks: multi-status-key non-zero wins + captcha false-positive immunity
# ---------------------------------------------------------------------------


@h_settings(max_examples=80, deadline=None)
@given(
    zero_keys=st.lists(st.sampled_from(ENVELOPE_STATUS_KEYS), min_size=1, max_size=4, unique=True),
    nonzero_key=st.sampled_from(ENVELOPE_STATUS_KEYS),
    nonzero_val=nonzero_ints,
)
def test_prop_multi_status_keys_nonzero_always_wins(
    zero_keys: list[str],
    nonzero_key: str,
    nonzero_val: int,
) -> None:
    payload: dict[str, Any] = dict.fromkeys(zero_keys, 0)
    payload[nonzero_key] = nonzero_val
    payload["data"] = {"items": []}

    res = check_api_envelope(payload)
    assert not res.ok
    assert res.status_code == nonzero_val
    if nonzero_val in RISK_ENVELOPE_CODES:
        assert res.outcome == "risk_control"


@h_settings(max_examples=80, deadline=None)
@given(
    marker=st.sampled_from(CHALLENGE_BODY_MARKERS),
    prefix=st.text(max_size=30),
    suffix=st.text(max_size=30),
    status_key=st.sampled_from(ENVELOPE_STATUS_KEYS),
)
def test_prop_captcha_in_user_content_never_triggers_risk_control(
    marker: str,
    prefix: str,
    suffix: str,
    status_key: str,
) -> None:
    toxic_text = f"{prefix} {marker} CAPTCHA slide_verify {suffix}"
    payload = {
        status_key: 0,
        "message": "ok",
        "data": {
            "bvid": "BV1xx411c7mD",
            "title": toxic_text,
            "desc": toxic_text,
            "owner": {"name": f"user_{marker}"},
            "duration": 120,
        },
    }
    env = check_api_envelope(payload, http_status=200, raw_text=json.dumps(payload))
    assert env.ok, f"False-triggered risk control on user content: {env}"
    assert env.outcome == "ok"

    item = parse_view_detail(payload)
    assert marker in item.title
    assert marker in item.description


def test_non_json_html_captcha_interstitial_triggers_risk_control() -> None:
    html_body = "<html><body><div id='verify_center'>Please solve captcha</div></body></html>"
    res = check_api_envelope(None, http_status=200, raw_text=html_body)
    assert res.outcome == "risk_control"


# ---------------------------------------------------------------------------
# 2. #795 filter_detail, #790 null lists, #819 withheld streams, #792/#847 mixed albums
# ---------------------------------------------------------------------------


@h_settings(max_examples=60, deadline=None)
@given(
    aweme_id=st.from_regex(r"[1-9][0-9]{15,18}", fullmatch=True),
    filter_reason=st.one_of(st.just(""), st.just("core_dep"), st.just("status_self_see"), st.text(max_size=24)),
    detail_msg=st.text(max_size=30),
)
def test_prop_795_deleted_filter_detail_is_business_not_risk(
    aweme_id: str,
    filter_reason: str,
    detail_msg: str,
) -> None:
    payload = {
        "status_code": 0,
        "aweme_detail": None,
        "filter_detail": {
            "aweme_id": aweme_id,
            "filter_reason": filter_reason,
            "detail_msg": detail_msg,
        },
    }
    env = check_api_envelope(payload, requested_id=aweme_id)
    assert env.outcome == "business_error"
    assert env.rule == "envelope.filter_detail"

    with pytest.raises(SourceNotFoundError):
        parse_douyin_detail(payload, requested_id=aweme_id)

    with pytest.raises(SourceNotFoundError):
        parse_xhs_note(payload, requested_id=aweme_id)


def test_withheld_null_detail_without_filter_detail_is_risk_control() -> None:
    payload = {"status_code": 0, "aweme_detail": None}
    env = check_api_envelope(payload, requested_id="7123456789012345678")
    assert env.outcome == "risk_control"
    with pytest.raises(SourceRiskControlError):
        parse_douyin_detail(payload, requested_id="7123456789012345678")


@h_settings(max_examples=50, deadline=None)
@given(
    null_or_junk=st.one_of(st.none(), st.just([]), st.lists(st.none(), max_size=4)),
)
def test_prop_790_null_lists_all_platforms_clean(null_or_junk: Any) -> None:
    # Bilibili fav list with null medias
    bili_page = parse_fav_page({"code": 0, "data": {"medias": null_or_junk, "has_more": False}})
    assert bili_page.items == []
    assert bili_page.has_more is False

    # XHS collection with null notes
    xhs_page = parse_xhs_collection_page(
        {"code": 0, "success": True, "data": {"notes": null_or_junk, "has_more": False}}
    )
    assert xhs_page.items == []
    assert xhs_page.has_more is False

    # XHS note with null image_list & tag_list
    xhs_note = parse_xhs_note(
        {
            "code": 0,
            "data": {
                "items": [
                    {
                        "note_card": {
                            "note_id": "65f1a2b3c4d5e6f708192a3b",
                            "title": "纯文字笔记",
                            "desc": "正文内容",
                            "image_list": null_or_junk,
                            "tag_list": null_or_junk,
                        }
                    }
                ]
            },
        }
    )
    assert xhs_note.content_kind == "note"
    assert xhs_note.full_text is not None and "纯文字笔记" in xhs_note.full_text

    # Douyin collection with null aweme_list
    dy_page = parse_douyin_collection_page(
        {"status_code": 0, "aweme_list": null_or_junk, "has_more": 0}
    )
    assert dy_page.items == []
    assert dy_page.has_more is False

    # YouTube playlist with null entries
    yt_page = parse_yt_dlp_playlist({"entries": null_or_junk})
    assert yt_page.items == []
    assert yt_page.has_more is False


@h_settings(max_examples=50, deadline=None)
@given(
    withheld_count=st.integers(min_value=1, max_value=5),
    normal_count=st.integers(min_value=1, max_value=5),
)
def test_prop_819_withheld_streams_never_drop_sibling_posts(
    withheld_count: int,
    normal_count: int,
) -> None:
    aweme_list: list[dict[str, Any]] = []
    for i in range(withheld_count):
        aweme_list.append(
            {
                "aweme_id": f"740000000000000{i:04d}",
                "desc": f"withheld ec video {i}",
                "isECVideo": 1,
                "video": {"play_addr": {"url_list": []}, "bit_rate": None},
            }
        )
    for j in range(normal_count):
        aweme_list.append(
            {
                "aweme_id": f"750000000000000{j:04d}",
                "desc": f"healthy video {j}",
                "video": {
                    "duration": 45000,
                    "bit_rate": [
                        {"bit_rate": 900_000, "play_addr": {"url_list": [f"https://cdn.example/hi_{j}.mp4"]}},
                        {"bit_rate": 320_000, "play_addr": {"url_list": [f"https://cdn.example/lo_{j}.mp4"]}},
                    ],
                },
            }
        )
    page = parse_douyin_collection_page(
        {"status_code": 0, "aweme_list": aweme_list, "has_more": 0}
    )
    assert len(page.items) == withheld_count + normal_count
    withheld_items = [e.raw_item for e in page.items[:withheld_count]]
    healthy_items = [e.raw_item for e in page.items[withheld_count:]]
    assert all(it is not None and it.media_withheld for it in withheld_items)
    assert all(
        it is not None
        and not it.media_withheld
        and it.audio_tracks
        and it.audio_tracks[0].url.endswith(f"lo_{idx}.mp4")
        and it.audio_tracks[0].headers.get("Referer") == DOUYIN_REFERER
        for idx, it in enumerate(healthy_items)
    )


@h_settings(max_examples=50, deadline=None)
@given(
    slide_types=st.lists(st.sampled_from(["still", "live", "clip_empty_url"]), min_size=1, max_size=8)
)
def test_prop_792_847_mixed_live_photo_and_clip_albums(slide_types: list[str]) -> None:
    dy_slides: list[dict[str, Any]] = []
    xhs_slides: list[dict[str, Any]] = []
    expected_clips = 0

    for idx, kind in enumerate(slide_types):
        if kind == "still":
            dy_slides.append({"url_list": [f"https://img.example/still_{idx}.jpg"], "video": None})
            xhs_slides.append({"url_default": f"https://img.example/xstill_{idx}.jpg"})
        elif kind == "live":
            expected_clips += 1
            dy_slides.append(
                {
                    "live_photo_type": 1,
                    "clip_type": 5,
                    "url_list": [f"https://img.example/live_{idx}.jpg"],
                    "video": {"play_addr": {"url_list": [f"https://vid.example/live_{idx}.mp4"]}},
                }
            )
            xhs_slides.append(
                {
                    "live_photo": True,
                    "url_default": f"https://img.example/xlive_{idx}.jpg",
                    "stream": {"h264": [{"master_url": f"https://vid.example/xlive_{idx}.mp4"}]},
                }
            )
        else:
            # #847: clip slide with empty url_list and cover tucked inside video.cover
            expected_clips += 1
            dy_slides.append(
                {
                    "clip_type": 4,
                    "uri": "",
                    "url_list": [],
                    "video": {
                        "cover": {"url_list": [f"https://img.example/clip_cov_{idx}.jpg"]},
                        "play_addr": {"url_list": [f"https://vid.example/clip_{idx}.mp4"]},
                    },
                }
            )
            xhs_slides.append(
                {
                    "url_list": [],
                    "video": {
                        "origin_cover": {"url_list": [f"https://img.example/xclip_cov_{idx}.jpg"]},
                        "play_addr": {"url_list": [f"https://vid.example/xclip_{idx}.mp4"]},
                    },
                }
            )

    dy_item = parse_douyin_aweme(
        {"aweme_id": "7600000000000000001", "desc": "混合实况图集", "images": dy_slides}
    )
    assert dy_item.content_kind == "gallery"
    assert len(dy_item.image_urls) == len(slide_types)
    assert len(dy_item.live_clips) == expected_clips

    xhs_item = parse_xhs_note(
        {
            "note_id": "65f1a2b3c4d5e6f708192a3c",
            "title": "实况图文",
            "desc": "混合图文与实况",
            "image_list": xhs_slides,
        }
    )
    assert xhs_item.content_kind == "note"
    assert xhs_item.full_text is not None and "实况图文" in xhs_item.full_text
    assert len(xhs_item.image_urls) == len(slide_types)
    assert len(xhs_item.live_clips) == expected_clips


# ---------------------------------------------------------------------------
# 3. Pure parser idempotency & zero bare KeyError / TypeError / AttributeError
# ---------------------------------------------------------------------------


@h_settings(max_examples=80, deadline=None)
@given(raw=st.dictionaries(st.text(max_size=20), json_values, max_size=8))
def test_prop_pure_parsers_never_raise_bare_keyerror_and_are_idempotent(
    raw: dict[str, Any],
) -> None:
    parsers = (
        parse_yt_dlp_info,
        parse_yt_dlp_playlist,
        parse_view_detail,
        parse_fav_page,
        parse_xhs_note,
        parse_xhs_collection_page,
        parse_douyin_aweme,
        parse_douyin_collection_page,
    )
    for fn in parsers:
        snapshot = copy.deepcopy(raw)
        try:
            r1 = fn(raw)
        except SourceError as exc1:
            assert raw == snapshot, f"{fn.__name__} mutated input on error"
            with pytest.raises(type(exc1)):
                fn(raw)
            continue
        except (KeyError, TypeError, AttributeError, IndexError) as bad:
            pytest.fail(f"{fn.__name__} raised bare {type(bad).__name__}: {bad} on {raw!r}")

        r2 = fn(raw)
        assert raw == snapshot, f"{fn.__name__} mutated input"
        assert r1 == r2, f"{fn.__name__} is not idempotent"


# ---------------------------------------------------------------------------
# 4. Invariant I2: has_more=False + arbitrary non-empty cursor ALWAYS terminates
# ---------------------------------------------------------------------------


@h_settings(max_examples=80, deadline=None)
@given(
    bogus_cursor=non_empty_text,
    ids=st.lists(st.from_regex(r"[1-9][0-9]{15,17}", fullmatch=True), max_size=6),
)
def test_prop_i2_parsers_drop_cursor_when_has_more_false(
    bogus_cursor: str,
    ids: list[str],
) -> None:
    dy_payload = {
        "status_code": 0,
        "has_more": 0,
        "cursor": bogus_cursor,
        "max_cursor": bogus_cursor,
        "aweme_list": [{"aweme_id": cid, "desc": f"v {cid}"} for cid in ids],
    }
    dy_page = parse_douyin_collection_page(dy_payload)
    assert dy_page.has_more is False
    assert dy_page.next_cursor is None

    xhs_payload = {
        "code": 0,
        "success": True,
        "data": {
            "has_more": False,
            "cursor": bogus_cursor,
            "notes": [{"note_id": cid, "display_title": "n"} for cid in ids],
        },
    }
    xhs_page = parse_xhs_collection_page(xhs_payload)
    assert xhs_page.has_more is False
    assert xhs_page.next_cursor is None

    bili_payload = {
        "code": 0,
        "data": {"has_more": False, "medias": []},
    }
    bili_page = parse_fav_page(bili_payload, cursor=bogus_cursor)
    assert bili_page.has_more is False
    assert bili_page.next_cursor is None


@pytest.mark.asyncio
@h_settings(max_examples=60, deadline=None)
@given(bogus_cursor=non_empty_text)
async def test_prop_i2_poller_walk_terminates_on_has_more_false_with_nonempty_cursor(
    bogus_cursor: str,
) -> None:
    calls = 0

    async def fetch_page(cursor: str | None) -> CollectionPage:
        nonlocal calls
        calls += 1
        assert cursor is None, f"I2 violated: poller requested second page with cursor={cursor!r}"
        return CollectionPage(
            items=[
                CollectionEntry(
                    platform="douyin",
                    content_id="7600000000000001111",
                    url="https://www.douyin.com/video/7600000000000001111",
                )
            ],
            has_more=False,
            next_cursor=bogus_cursor,
        )

    result = await walk_collection_pages(
        fetch_page,
        already_seen=set(),
        is_baseline=False,
    )
    assert calls == 1
    assert result.pages_fetched == 1
    assert result.stopped_reason == "has_more_false"
    assert [e.content_id for e in result.new_entries] == ["7600000000000001111"]


# ---------------------------------------------------------------------------
# 5. Invariant I4 (duplicate IDs) & I5 (K=5 consecutive seen + K=1 counterexample)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@h_settings(max_examples=60, deadline=None)
@given(
    pages_ids=st.lists(
        st.lists(st.sampled_from(["a", "b", "c", "d", "e", "f"]), min_size=1, max_size=8),
        min_size=1,
        max_size=4,
    )
)
async def test_prop_i4_poller_deduplicates_within_and_across_pages(
    pages_ids: list[list[str]],
) -> None:
    async def fetch_page(cursor: str | None) -> CollectionPage:
        idx = int(cursor) if cursor is not None else 0
        entries = [
            CollectionEntry(platform="bilibili", content_id=cid, url=f"https://b.test/{cid}")
            for cid in pages_ids[idx]
        ]
        has_more = (idx + 1) < len(pages_ids)
        return CollectionPage(
            items=entries,
            has_more=has_more,
            next_cursor=str(idx + 1) if has_more else None,
        )

    res = await walk_collection_pages(fetch_page, already_seen=set(), is_baseline=False)
    emitted_ids = [e.content_id for e in res.new_entries]
    expected_unique = list(dict.fromkeys(cid for p in pages_ids for cid in p))
    assert emitted_ids == expected_unique
    assert len(emitted_ids) == len(set(emitted_ids))


@pytest.mark.asyncio
@h_settings(max_examples=60, deadline=None)
@given(
    pinned_count=st.integers(min_value=0, max_value=4),
    new_count=st.integers(min_value=1, max_value=5),
    tail_old_count=st.integers(min_value=5, max_value=12),
    page_size=st.integers(min_value=2, max_value=6),
)
async def test_prop_i5_k5_discovers_new_items_behind_pinned_and_proves_k1_counterexample(
    pinned_count: int,
    new_count: int,
    tail_old_count: int,
    page_size: int,
) -> None:
    pinned_old = [f"old_pin_{i}" for i in range(pinned_count)]
    new_items = [f"new_{i}" for i in range(new_count)]
    tail_old = [f"old_tail_{i}" for i in range(tail_old_count)]
    baseline_seen = set(pinned_old) | set(tail_old)

    feed = [*pinned_old, *new_items, *tail_old]
    pages = [feed[i : i + page_size] for i in range(0, len(feed), page_size)]

    async def fetch_page(cursor: str | None) -> CollectionPage:
        idx = int(cursor) if cursor is not None else 0
        entries = [
            CollectionEntry(platform="youtube", content_id=cid, url=f"https://yt.test/{cid}")
            for cid in pages[idx]
        ]
        has_more = (idx + 1) < len(pages)
        return CollectionPage(
            items=entries,
            has_more=has_more,
            next_cursor=str(idx + 1) if has_more else None,
        )

    # K = 5 MUST discover 100% of newly added items when < 5 old items are pinned ahead of them
    res_k5 = await walk_collection_pages(
        fetch_page,
        already_seen=baseline_seen,
        is_baseline=False,
        k_consecutive_seen=5,
    )
    assert [e.content_id for e in res_k5.new_entries] == new_items
    assert res_k5.stopped_early_k is True

    # Counterexample verification: naive K = 1 misses ALL new items whenever >= 1 old item is pinned
    if pinned_count >= 1:
        res_k1 = await walk_collection_pages(
            fetch_page,
            already_seen=baseline_seen,
            is_baseline=False,
            k_consecutive_seen=1,
        )
        assert res_k1.new_entries == [], "Expected naive K=1 counterexample to miss pinned-behind items"


# ---------------------------------------------------------------------------
# 6. DB-backed CollectionPoller: I1 baseline silence, I5 error safety, backoff
# ---------------------------------------------------------------------------


class _FakeAdapter:
    def __init__(self, platform: str, pages: list[CollectionPage] | Exception) -> None:
        self.platform = platform
        self._pages = pages
        self.calls = 0

    def parse_url(self, raw_url: str) -> Any:
        raise NotImplementedError

    async def fetch_collection_page(
        self,
        collection_id: str,
        cursor: str | None = None,
        *,
        auth: Any = None,
    ) -> CollectionPage:
        self.calls += 1
        if isinstance(self._pages, Exception):
            raise self._pages
        idx = int(cursor) if cursor is not None else 0
        return self._pages[idx]

    async def fetch_item_detail(self, content_id: str, *, part_id: str = "1", auth: Any = None) -> Any:
        raise NotImplementedError


@pytest.mark.asyncio
async def test_poller_i1_baseline_silence_and_incremental_discovery(
    db: Database,
    tmp_settings: Settings,
    secret_store: SecretStore,
    manual_clock: Any,
) -> None:
    baseline_pages = [
        CollectionPage(
            items=[
                CollectionEntry(platform="bilibili", content_id="BV1xx411c7mD", url="https://www.bilibili.com/video/BV1xx411c7mD", title="old1"),
                CollectionEntry(platform="bilibili", content_id="BV1xx411c7mD", url="https://www.bilibili.com/video/BV1xx411c7mD", title="old1-dup"),
                CollectionEntry(platform="bilibili", content_id="BV17x411w7KC", url="https://www.bilibili.com/video/BV17x411w7KC", title="old2"),
            ],
            has_more=False,
            next_cursor="ignored_cursor",
        )
    ]
    adapter = _FakeAdapter("bilibili", baseline_pages)
    poller = CollectionPoller(
        db=db,
        settings=tmp_settings,
        secret_store=secret_store,
        adapters={"bilibili": adapter},  # type: ignore[dict-item]
        clock=manual_clock,
    )
    src = await poller.bind_source(platform="bilibili", collection_id="123456", label="待讨论")

    # I1: Baseline scan writes seen_items(in_baseline=1) + sets baseline_at, ZERO items, ZERO jobs!
    outcome1 = await poller.scan_source(src)
    assert outcome1.is_baseline is True
    assert outcome1.recorded_seen == 2
    assert outcome1.enqueued_item_ids == []
    assert await db.count_seen(int(src["id"])) == 2
    assert await db.list_items() == []
    assert await db.list_jobs() == []
    updated = await db.get_source("bilibili")
    assert updated is not None and updated["baseline_at"] is not None

    # Incremental scan with 1 pinned old item + 1 new item
    manual_clock.advance(700)
    adapter._pages = [
        CollectionPage(
            items=[
                CollectionEntry(platform="bilibili", content_id="BV1xx411c7mD", url="https://www.bilibili.com/video/BV1xx411c7mD", title="old1"),
                CollectionEntry(platform="bilibili", content_id="BV1GJ411x7h7", url="https://www.bilibili.com/video/BV1GJ411x7h7", title="brand-new"),
                CollectionEntry(platform="bilibili", content_id="BV17x411w7KC", url="https://www.bilibili.com/video/BV17x411w7KC", title="old2"),
            ],
            has_more=False,
            next_cursor=None,
        )
    ]
    outcome2 = await poller.scan_source(updated)
    assert outcome2.is_baseline is False
    assert len(outcome2.enqueued_item_ids) == 1
    items = await db.list_items()
    assert len(items) == 1
    assert items[0]["content_id"] == "BV1GJ411x7h7"
    assert items[0]["priority"] == 1
    assert items[0]["source_type"] == "collection"


@pytest.mark.asyncio
async def test_poller_error_never_advances_watermark_and_xhs_backoff_schedule(
    db: Database,
    tmp_settings: Settings,
    secret_store: SecretStore,
    manual_clock: Any,
) -> None:
    adapter = _FakeAdapter("xhs", SourceRiskControlError("403 captcha", platform="xhs"))
    poller = CollectionPoller(
        db=db,
        settings=tmp_settings,
        secret_store=secret_store,
        adapters={"xhs": adapter},  # type: ignore[dict-item]
        clock=manual_clock,
    )
    await poller.bind_source(platform="xhs", collection_id="board_1", label="小红书待讨论")

    # 45m -> 2h -> 6h -> pause & mark auth_expired
    expected_delays = [2700.0, 7200.0, 21600.0]
    for step, expected_delay in enumerate(expected_delays, start=1):
        cur_src = await db.get_source("xhs")
        assert cur_src is not None
        t0 = manual_clock()
        out = await poller.scan_source(cur_src)
        assert out.error is not None
        assert out.auth_state == "backoff"
        refreshed = await db.get_source("xhs")
        assert refreshed is not None
        assert refreshed["baseline_at"] is None  # Watermark NEVER advanced on error!
        assert refreshed["last_scan_at"] is None
        assert refreshed["consecutive_fails"] == step
        assert refreshed["enabled"] == 1
        assert refreshed["next_run_at"] == pytest.approx(t0 + expected_delay)
        manual_clock.advance(expected_delay + 1)

    # 4th consecutive failure -> paused & auth_expired
    cur_src = await db.get_source("xhs")
    assert cur_src is not None
    out4 = await poller.scan_source(cur_src)
    assert out4.auth_state == "auth_expired"
    refreshed4 = await db.get_source("xhs")
    assert refreshed4 is not None
    assert refreshed4["auth_state"] == "auth_expired"
    assert refreshed4["enabled"] == 0
    assert refreshed4["baseline_at"] is None


def test_backoff_and_jitter_bounds() -> None:
    assert compute_risk_backoff("douyin", 1).delay_sec == 2700.0
    assert compute_risk_backoff("douyin", 2).delay_sec == 7200.0
    assert compute_risk_backoff("douyin", 3).delay_sec == 21600.0
    d4 = compute_risk_backoff("douyin", 4)
    assert d4.pause_source is True and d4.auth_state == "auth_expired"

    delay_low = compute_normal_delay("youtube", interval_sec=600, jitter_sec=15, rng=lambda a, b: a)
    delay_hi = compute_normal_delay("youtube", interval_sec=600, jitter_sec=15, rng=lambda a, b: b)
    assert delay_low == 585.0 and delay_hi == 615.0


# ---------------------------------------------------------------------------
# 7. Platform-specific contracts (YouTube WL, Bilibili WBI/DASH/summary, Douyin Markdown)
# ---------------------------------------------------------------------------


def test_youtube_rejects_watch_later_wl_and_extracts_captions_audio_storyboard() -> None:
    for bad in ("WL", "wl", "https://www.youtube.com/playlist?list=WL"):
        with pytest.raises(UnsupportedCollectionError, match="专用自定义播放列表"):
            validate_youtube_playlist_id(bad)

    with pytest.raises(UnsupportedCollectionError):
        parse_youtube_url("https://www.youtube.com/playlist?list=WL")

    parsed = parse_youtube_url("https://youtu.be/dQw4w9WgXcQ")
    assert parsed.content_id == "dQw4w9WgXcQ"

    item = parse_yt_dlp_info(
        {
            "id": "dQw4w9WgXcQ",
            "title": "Sample Talk",
            "uploader": "Channel",
            "duration": 600,
            "language": "en",
            "subtitles": {
                "en": [{"ext": "vtt", "url": "https://yt.test/en.vtt"}],
                "zh-Hans": [
                    {"ext": "vtt", "url": "https://yt.test/zh.vtt"},
                    {"ext": "json3", "url": "https://yt.test/zh.json3"},
                ],
            },
            "automatic_captions": {
                "en": [{"ext": "json3", "url": "https://yt.test/en-auto.json3"}],
            },
            "formats": [
                {"vcodec": "none", "acodec": "opus", "abr": 160, "ext": "webm", "url": "https://yt.test/160.webm"},
                {"vcodec": "none", "acodec": "mp4a", "abr": 96, "ext": "m4a", "url": "https://yt.test/96.m4a"},
                {
                    "format_note": "storyboard",
                    "rows": 5,
                    "columns": 5,
                    "width": 160,
                    "height": 90,
                    "fps": 0.5,
                    "fragments": [{"url": "https://yt.test/sb0.jpg", "duration": 50}],
                },
            ],
        }
    )
    assert item.subtitles[0].language == "zh-Hans"
    assert item.subtitles[0].format == "json3"
    assert item.subtitles[0].is_auto is False
    assert item.subtitles[1].language == "en"
    assert item.subtitles[-1].is_auto is True
    assert item.audio_tracks[0].url == "https://yt.test/96.m4a"
    assert item.audio_tracks[0].bitrate_kbps == 96
    assert item.sprite is not None and item.sprite.rows == 5 and item.sprite.cols == 5


@h_settings(max_examples=80, deadline=None)
@given(aid=st.integers(min_value=1, max_value=MAX_AID - 1))
def test_prop_bilibili_bv_av_roundtrip_identity(aid: int) -> None:
    bvid = av_to_bv(aid)
    assert bv_to_av(bvid) == aid


def test_bilibili_wbi_dash_videoshot_and_platform_summary_separation() -> None:
    keys = keys_from_nav(
        {
            "code": -101,
            "data": {
                "wbi_img": {
                    "img_url": "https://i0.hdslb.com/bfs/wbi/7cd084941338484aae1ad9425b84077c.png",
                    "sub_url": "https://i0.hdslb.com/bfs/wbi/4932caff0ff746eab6f01bf08b70ac45.png",
                }
            },
        }
    )
    assert len(keys.mixin_key) == 32
    encoded = encode_wbi_params({"b": "hello world!", "a": "x/y(z)"})
    assert encoded == "a=x%2Fyz&b=hello%20world"
    query, w_rid = sign_wbi_params({"bvid": "BV1xx411c7mD"}, keys, wts=1700000000)
    assert len(w_rid) == 32 and query.endswith(f"&w_rid={w_rid}")

    parsed_url = parse_bilibili_url("https://www.bilibili.com/video/av170001?p=2")
    assert parsed_url.content_id == "BV17x411w7KC"
    assert parsed_url.part_id == "2"

    item = parse_view_detail(
        {
            "code": 0,
            "data": {
                "bvid": "BV17x411w7KC",
                "title": "B站测试",
                "desc": "简介",
                "duration": 300,
                "owner": {"name": "UP主"},
                "pages": [{"page": 1, "cid": 111, "duration": 300}],
            },
        },
        player_payload={
            "code": 0,
            "data": {
                "subtitle": {
                    "subtitles": [
                        {"lan": "ai-zh", "ai_type": 1, "subtitle_url": "//aisub.hdslb.com/ai.json"},
                        {"lan": "zh-CN", "ai_type": 0, "subtitle_url": "//sub.hdslb.com/human.json"},
                    ]
                }
            },
        },
        playurl_payload={
            "code": 0,
            "data": {
                "dash": {
                    "duration": 300,
                    "audio": [
                        {
                            "bandwidth": 192000,
                            "baseUrl": "https://upos-hz-mirrorakam.akamaized.net/192k.m4s",
                        },
                        {
                            "bandwidth": 80000,
                            "baseUrl": "https://upos-hz-mirrorakam.akamaized.net/80k.m4s",
                        },
                    ],
                }
            },
        },
        videoshot_payload={
            "code": 0,
            "data": {
                "image": ["//i0.hdslb.com/bfs/videoshot/1.jpg"],
                "img_x_len": 10,
                "img_y_len": 10,
                "img_x_size": 160,
                "img_y_size": 90,
                "index": [0, 5, 10],
            },
        },
        conclusion_payload={
            "code": 0,
            "data": {"model_result": {"summary": "AI 平台摘要（绝不能冒充完整文字稿）"}},
        },
    )
    assert item.full_text is None  # Strictly NEVER populated from platform_summary!
    assert item.platform_summary == "AI 平台摘要（绝不能冒充完整文字稿）"
    assert item.subtitles[0].language == "zh-CN" and item.subtitles[0].is_auto is False
    assert item.audio_tracks[0].bitrate_kbps == 80
    assert item.audio_tracks[0].format == "m4s"
    assert "bilivideo.com" in item.audio_tracks[0].url  # UPOS mirror prioritized ahead of Akamai
    assert item.sprite is not None and item.sprite.timestamps_ms == (0, 5000, 10000)


def test_douyin_article_markdown_and_url_parsers() -> None:
    assert parse_douyin_url("https://www.douyin.com/video/7400000000000000001").content_id == "7400000000000000001"
    assert parse_xhs_url("https://www.xiaohongshu.com/explore/65f1a2b3c4d5e6f708192a3b?xsec_token=tok").extra["xsec_token"] == "tok"

    article_item = parse_douyin_aweme(
        {
            "aweme_id": "7400000000000000099",
            "desc": "摘要",
            "author": {"nickname": "专栏作者"},
            "article_info": {
                "article_id": "99887766",
                "article_title": "深入剖析架构",
                "has_more": False,
                "article_content": json.dumps({"markdown": "# 深入剖析架构\n\n完整正文内容"}),
            },
        }
    )
    assert article_item.content_kind == "article"
    assert article_item.full_text == "# 深入剖析架构\n\n完整正文内容"
    assert article_item.title == "深入剖析架构"


# ---------------------------------------------------------------------------
# 8. Zero-Token Auth tests (Bilibili SVG QR, YouTube OAuth, AuthManager + Router)
# ---------------------------------------------------------------------------


def test_bilibili_pure_python_qr_svg_and_correspond_path() -> None:
    sample_url = "https://passport.bilibili.com/h5-app/passport/login/scan?navhide=1&qrcode_key=0123456789abcdef0123456789abcdef"
    matrix = encode_qr_matrix(sample_url)
    size = len(matrix)
    assert size >= 29
    # Verify top-left 7x7 finder pattern dark ring and 3x3 center
    assert all(matrix[0][c] for c in range(7))
    assert all(matrix[r][0] for r in range(7))
    assert matrix[3][3] is True

    svg = render_qr_svg(sample_url)
    assert svg.startswith("<svg ") and svg.endswith("</svg>")
    assert "<path d=" in svg

    challenge = parse_qr_generate_response(
        {"code": 0, "data": {"qrcode_key": "abc123", "url": sample_url}}
    )
    assert challenge.qrcode_key == "abc123" and "<svg " in challenge.svg

    assert parse_qr_poll_response({"code": 0, "data": {"code": 86101}}).status == "pending"
    assert parse_qr_poll_response({"code": 0, "data": {"code": 86090}}).status == "scanned"
    assert parse_qr_poll_response({"code": 0, "data": {"code": 86038}}).status == "expired"
    ok = parse_qr_poll_response(
        {"code": 0, "data": {"code": 0, "refresh_token": "rt_xyz"}},
        cookies={"SESSDATA": "sess", "bili_jct": "csrf"},
    )
    assert ok.status == "success" and ok.refresh_token == "rt_xyz"

    correspond_hex = compute_correspond_path(1700000000000)
    assert len(correspond_hex) == 256  # 1024-bit RSA output -> 128 bytes -> 256 hex chars


def test_youtube_oauth_pkce_state_and_7day_testing_trap_warning() -> None:
    req = build_authorization_request(
        client_id="12345.apps.googleusercontent.com",
        redirect_uri="http://127.0.0.1:8000/login/sid/oauth/callback",
    )
    assert "access_type=offline" in req.authorize_url
    assert "prompt=consent" in req.authorize_url
    assert "youtube.readonly" in req.authorize_url
    assert "code_challenge_method=S256" in req.authorize_url
    assert verify_oauth_state(req.state, req.state) is True
    assert verify_oauth_state(req.state, req.state + "x") is False

    health_testing = check_youtube_oauth_health(
        {"refresh_token": "1//abc", "obtained_at": 1000.0, "oauth_app_status": "testing"},
        now=1000.0 + 8 * 86400,
    )
    assert health_testing.is_testing_mode is True
    assert health_testing.expired_or_likely_expired is True
    assert health_testing.warning is not None and "7 天" in health_testing.warning

    health_prod = check_youtube_oauth_health(
        {"refresh_token": "1//abc", "obtained_at": 1000.0, "oauth_app_status": "production"},
        now=1000.0 + 30 * 86400,
    )
    assert health_prod.is_testing_mode is False
    assert health_prod.expired_or_likely_expired is False
    assert health_prod.warning is None


def test_private_ip_guard() -> None:
    for allowed in ("127.0.0.1", "::1", "10.0.0.5", "172.16.4.2", "192.168.1.50", "100.64.12.34", "::ffff:192.168.1.1"):
        assert is_allowed_client_ip(allowed) is True, f"Expected allowed: {allowed}"
    for blocked in (None, "", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "not-an-ip"):
        assert is_allowed_client_ip(blocked) is False, f"Expected blocked: {blocked}"


class _MockBrowserSession(EphemeralBrowserSession):
    def __init__(self, platform: BrowserPlatform, profile_dir: Path) -> None:
        super().__init__(platform=platform, profile_dir=profile_dir)
        self.started_calls = 0
        self.closed_calls = 0
        self.inputs: list[BrowserInputEvent] = []
        self.logged_in = False

    async def start(self) -> None:
        self.profile_dir.mkdir(parents=True, exist_ok=True)
        (self.profile_dir / "Preferences").write_text('{"device":"stable"}', encoding="utf-8")
        self._started = True
        self._closed = False
        self._context = object()
        self.started_calls += 1

    async def screenshot_jpeg(self, *, quality: int = 70) -> bytes:
        return b"\xff\xd8\xff\xe0MOCKJPEG\xff\xd9"

    async def send_input(self, event: BrowserInputEvent) -> None:
        self.inputs.append(event)

    async def check_logged_in(self) -> bool:
        return self.logged_in

    async def export_cookie_snapshot(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "cookies": {"web_session": "abcdef0123456789abcdef"},
            "profile_dir": str(self.profile_dir),
        }

    async def close(self) -> None:
        self._closed = True
        self._started = False
        self._context = None
        self.closed_calls += 1


@pytest.mark.asyncio
async def test_auth_manager_router_ip_guard_idle_reap_and_profile_preservation(
    tmp_settings: Settings,
    secret_store: SecretStore,
    db: Database,
    manual_clock: Any,
) -> None:
    created_browsers: list[_MockBrowserSession] = []

    def factory(plat: BrowserPlatform, prof_dir: Path) -> EphemeralBrowserSession:
        b = _MockBrowserSession(plat, prof_dir)
        created_browsers.append(b)
        return b

    manager = AuthManager(
        settings=tmp_settings,
        secret_store=secret_store,
        db=db,
        clock=manual_clock,
        browser_factory=factory,
    )
    app = FastAPI()
    app.include_router(create_auth_router(manager))

    link = manager.create_session("xhs")
    assert f"/login/{link.session_id}?token={link.token}" in link.url

    # 1. Public IP MUST be rejected with 403
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("8.8.8.8", 44321)),
        base_url="http://testserver",
    ) as pub_client:
        r_pub = await pub_client.get(f"/login/{link.session_id}", params={"token": link.token})
        assert r_pub.status_code == 403

    # 2. Private IP with wrong token -> 403; valid token -> 200 HTML, interactive input + login success
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("192.168.1.25", 50000)),
        base_url="http://testserver",
    ) as lan_client:
        r_bad = await lan_client.get(f"/login/{link.session_id}", params={"token": "wrong"})
        assert r_bad.status_code == 403

        r_ok = await lan_client.get(f"/login/{link.session_id}", params={"token": link.token})
        assert r_ok.status_code == 200 and "小红书" in r_ok.text
        assert len(created_browsers) == 1 and manager.active_browser_count == 1

        # Forward slider drag & frame fetch
        r_frame = await lan_client.get(f"/login/{link.session_id}/frame", params={"token": link.token})
        assert r_frame.status_code == 200 and r_frame.headers["content-type"] == "image/jpeg"

        r_in = await lan_client.post(
            f"/login/{link.session_id}/input",
            params={"token": link.token},
            json={"kind": "drag", "x": 100, "y": 200, "end_x": 320, "end_y": 200},
        )
        assert r_in.status_code == 200
        assert created_browsers[0].inputs[-1].kind == "drag"

        # Simulate login completion -> encrypts auth_xhs.enc (0600), kills browser, PRESERVES profile!
        created_browsers[0].logged_in = True
        r_done = await lan_client.get(f"/login/{link.session_id}/status", params={"token": link.token})
        assert r_done.status_code == 200
        assert r_done.json()["state"] == "success"

        # Session auto-destroyed, browser killed (0 idle RAM), profile preserved on disk!
        assert manager.active_session_count == 0
        assert manager.active_browser_count == 0
        assert created_browsers[0].closed_calls == 1
        assert (tmp_settings.profiles_dir / "xhs" / "Preferences").exists()

        auth_path = secret_store.platform_auth_path("xhs")
        assert auth_path.exists()
        if os.name == "posix":
            assert stat.S_IMODE(auth_path.stat().st_mode) == 0o600
        else:
            checks = {c.path: c for c in secret_store.check_permissions()}
            assert auth_path in checks and checks[auth_path].ok
        loaded = secret_store.load_platform_auth("xhs")
        assert loaded is not None and loaded["cookies"]["web_session"] == "abcdef0123456789abcdef"

    # 3. 120s idle timeout auto-reaps session & kills browser while preserving profile
    link2 = manager.create_session("douyin")
    sess2 = await manager.get_verified_session(link2.session_id, link2.token)
    await manager.ensure_browser_session(sess2)
    assert manager.active_browser_count == 1
    manual_clock.advance(121)
    reaped = await manager.reap_expired_sessions()
    assert reaped == 1
    assert manager.active_session_count == 0
    assert manager.active_browser_count == 0
    assert (tmp_settings.profiles_dir / "douyin" / "Preferences").exists()
    assert cookies_indicate_logged_in("douyin", [{"name": "sessionid", "value": "1234567890"}]) is True
    assert cookies_indicate_logged_in("xhs", [{"name": "web_session", "value": "0123456789abcdef"}]) is True


# ---------------------------------------------------------------------------
# 9. Regression tests for verifier #24 findings
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_passive_frame_and_status_polling_does_not_defeat_120s_idle_timeout(
    tmp_settings: Settings,
    secret_store: SecretStore,
    db: Database,
    manual_clock: Any,
) -> None:
    """Repeated passive /frame and /status polls over 121s must NOT keep Chromium alive."""
    browsers: list[_MockBrowserSession] = []

    def factory(plat: BrowserPlatform, prof_dir: Path) -> EphemeralBrowserSession:
        b = _MockBrowserSession(plat, prof_dir)
        browsers.append(b)
        return b

    manager = AuthManager(
        settings=tmp_settings,
        secret_store=secret_store,
        db=db,
        clock=manual_clock,
        browser_factory=factory,
    )
    app = FastAPI()
    app.include_router(create_auth_router(manager))
    link = manager.create_session("xhs")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 51234)),
        base_url="http://testserver",
    ) as client:
        r_page = await client.get(f"/login/{link.session_id}", params={"token": link.token})
        assert r_page.status_code == 200
        assert len(browsers) == 1 and manager.active_browser_count == 1

        # Simulate unattended tab polling /frame every 10s and /status every 10s up to 110s
        for _ in range(11):
            manual_clock.advance(10)
            r_frame = await client.get(f"/login/{link.session_id}/frame", params={"token": link.token})
            r_status = await client.get(f"/login/{link.session_id}/status", params={"token": link.token})
            assert r_frame.status_code == 200
            assert r_status.status_code == 200

        # At t=121s since last real interaction, session MUST expire & kill Chromium!
        manual_clock.advance(11)
        r_expired = await client.get(f"/login/{link.session_id}/status", params={"token": link.token})
        assert r_expired.status_code == 410
        assert manager.active_session_count == 0
        assert manager.active_browser_count == 0
        assert browsers[0].closed_calls == 1
        assert (tmp_settings.profiles_dir / "xhs" / "Preferences").exists()

        # Contrast: real interactive /input DOES extend the 120s idle window
        link2 = manager.create_session("douyin")
        assert (await client.get(f"/login/{link2.session_id}", params={"token": link2.token})).status_code == 200
        manual_clock.advance(100)
        r_in = await client.post(
            f"/login/{link2.session_id}/input",
            params={"token": link2.token},
            json={"kind": "click", "x": 10, "y": 20},
        )
        assert r_in.status_code == 200
        manual_clock.advance(50)  # 150s total, but only 50s since last real input
        r_still_ok = await client.get(f"/login/{link2.session_id}/status", params={"token": link2.token})
        assert r_still_ok.status_code == 200
        await manager.close_all()


@pytest.mark.asyncio
async def test_douyin_snowflake_validation_rejects_bogus_timestamps_and_hashtags_zero_packets() -> None:
    """Bogus Snowflake timestamps and #2024 hashtags fail offline with 0 upstream requests."""
    for bogus in (
        "1111111111111111111",  # ~1978
        "9999999999999999999",  # ~2043
        "https://www.douyin.com/video/1111111111111111111",
        "https://www.douyin.com/video/9999999999999999999",
        "https://www.douyin.com/discover?modal_id=1111111111111111111",
        "#2024",
    ):
        with pytest.raises(InvalidSourceURLError):
            parse_douyin_url(bogus)

    # Valid 2022–2026 Snowflakes still parse cleanly
    for valid_id in ("7123456789012345678", "7400000000000000001", "7600000000000000001"):
        parsed = parse_douyin_url(f"https://www.douyin.com/video/{valid_id}")
        assert parsed.content_id == valid_id

    # Verify DouyinAdapter.fetch_item_detail sends ZERO HTTP requests on invalid Snowflake
    requests_sent = 0

    def _fail_transport(_req: httpx.Request) -> httpx.Response:
        nonlocal requests_sent
        requests_sent += 1
        return httpx.Response(200, json={})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_fail_transport)) as client:
        adapter = DouyinAdapter(http_client=client)
        with pytest.raises(InvalidSourceURLError):
            await adapter.fetch_item_detail("1111111111111111111")
        with pytest.raises(InvalidSourceURLError):
            await adapter.fetch_item_detail("#2024")
    assert requests_sent == 0


@pytest.mark.asyncio
async def test_poller_does_not_enqueue_duplicate_extract_for_processing_item(
    db: Database,
    tmp_settings: Settings,
    secret_store: SecretStore,
    manual_clock: Any,
) -> None:
    """If an item is already processing (e.g. direct share in transcribe), poller must not re-enqueue extract."""
    item = await db.upsert_item(
        platform="bilibili",
        content_id="BV1GJ411x7h7",
        url="https://www.bilibili.com/video/BV1GJ411x7h7",
        source_type="share",
        priority=0,
        status="processing",
        now=manual_clock(),
    )
    transcribe_job = await db.enqueue_job(
        item_id=int(item["id"]),
        stage="transcribe",
        priority=0,
        now=manual_clock(),
    )

    adapter = _FakeAdapter(
        "bilibili",
        [
            CollectionPage(
                items=[
                    CollectionEntry(
                        platform="bilibili",
                        content_id="BV1GJ411x7h7",
                        url="https://www.bilibili.com/video/BV1GJ411x7h7",
                        title="already processing via direct share",
                    )
                ],
                has_more=False,
                next_cursor=None,
            )
        ],
    )
    poller = CollectionPoller(
        db=db,
        settings=tmp_settings,
        secret_store=secret_store,
        adapters={"bilibili": adapter},  # type: ignore[dict-item]
        clock=manual_clock,
    )
    src = await poller.bind_source(platform="bilibili", collection_id="998877", label="待讨论")
    # Mark baseline done so next scan is incremental
    await db.update_source_scan_state(
        int(src["id"]),
        baseline_at=manual_clock() - 600,
        last_scan_at=manual_clock() - 600,
        last_reconcile_at=manual_clock() - 600,
        now=manual_clock(),
    )
    updated_src = await db.get_source("bilibili")
    assert updated_src is not None

    outcome = await poller.scan_source(updated_src)
    assert outcome.enqueued_item_ids == []

    jobs = await db.list_jobs()
    assert len(jobs) == 1
    assert int(jobs[0]["id"]) == int(transcribe_job["id"])
    assert jobs[0]["stage"] == "transcribe"
    refreshed_item = await db.get_item(int(item["id"]))
    assert refreshed_item is not None and refreshed_item["status"] == "processing"


@pytest.mark.asyncio
async def test_unopened_login_session_survives_past_120s_until_600s_ttl_then_reaps_120s_after_open(
    tmp_settings: Settings,
    secret_store: SecretStore,
    db: Database,
    manual_clock: Any,
) -> None:
    """Regression (#50): unopened pending login links survive full 600s TTL with 0 browsers,
    and enforce the 120s idle timeout only after the user opens the link.
    """
    browsers: list[_MockBrowserSession] = []

    def factory(plat: BrowserPlatform, prof_dir: Path) -> EphemeralBrowserSession:
        b = _MockBrowserSession(plat, prof_dir)
        browsers.append(b)
        return b

    manager = AuthManager(
        settings=tmp_settings,
        secret_store=secret_store,
        db=db,
        clock=manual_clock,
        browser_factory=factory,
    )
    app = FastAPI()
    app.include_router(create_auth_router(manager))

    link_xhs = manager.create_session("xhs")
    link_douyin = manager.create_session("douyin")
    assert manager.active_session_count == 2
    assert manager.active_browser_count == 0

    # At t=300s (well past 120s idle, within 600s TTL), unopened sessions MUST NOT be reaped!
    manual_clock.advance(300)
    assert await manager.reap_expired_sessions() == 0
    assert manager.active_session_count == 2
    assert manager.active_browser_count == 0

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("192.168.1.10", 51234)),
        base_url="http://testserver",
    ) as client:
        # Open xhs at t=300s -> spawns Chromium and starts the 120s idle clock
        r_open = await client.get(f"/login/{link_xhs.session_id}", params={"token": link_xhs.token})
        assert r_open.status_code == 200
        assert len(browsers) == 1
        assert manager.active_browser_count == 1

        # Passive /frame & /status polls through t=410s keep working without touching idle timer
        for _ in range(11):
            manual_clock.advance(10)
            assert (
                await client.get(f"/login/{link_xhs.session_id}/frame", params={"token": link_xhs.token})
            ).status_code == 200
            assert (
                await client.get(f"/login/{link_xhs.session_id}/status", params={"token": link_xhs.token})
            ).status_code == 200

        # At t=420s (120s after opening xhs at t=300s), xhs MUST expire & close Chromium,
        # while unopened link_douyin is STILL alive (within 600s TTL, 0 browsers)!
        manual_clock.advance(10)
        assert await manager.reap_expired_sessions() == 1
        assert browsers[0].closed_calls == 1
        assert manager.active_browser_count == 0
        assert manager.active_session_count == 1
        assert (tmp_settings.profiles_dir / "xhs" / "Preferences").exists()

        # At t=600s (TTL reached), unopened link_douyin MUST expire cleanly
        manual_clock.advance(180)
        assert await manager.reap_expired_sessions() == 1
        assert manager.active_session_count == 0
        r_gone = await client.get(f"/login/{link_douyin.session_id}", params={"token": link_douyin.token})
        assert r_gone.status_code == 404


# ---------------------------------------------------------------------------
# 10. Regression tests for #54 (on-demand Xvfb + headed desktop Chromium config)
# ---------------------------------------------------------------------------


def test_find_free_xvfb_display_skips_used_sockets_and_locks(tmp_path: Path) -> None:
    sock_dir = tmp_path / "x11"
    lock_dir = tmp_path / "locks"
    sock_dir.mkdir()
    lock_dir.mkdir()
    (sock_dir / "X99").touch()
    (lock_dir / ".X100-lock").touch()

    assert (
        find_free_xvfb_display(
            min_display=99,
            max_display=102,
            x11_socket_dir=sock_dir,
            lock_dir=lock_dir,
        )
        == 101
    )

    (sock_dir / "X101").touch()
    (lock_dir / ".X102-lock").touch()
    with pytest.raises(BrowserLoginError, match="No free Xvfb display"):
        find_free_xvfb_display(
            min_display=99,
            max_display=102,
            x11_socket_dir=sock_dir,
            lock_dir=lock_dir,
        )


@pytest.mark.asyncio
async def test_ephemeral_browser_spawns_on_demand_xvfb_clean_headed_options_and_reaps_on_close_and_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify #54: Linux without DISPLAY launches on-demand Xvfb + headed desktop Chromium
    with clean locale/timezone/UA/init-script and ALWAYS reaps Xvfb on close or launch failure.
    """
    import asyncio
    import sys
    import types

    sock_dir = tmp_path / "x11"
    lock_dir = tmp_path / "locks"
    sock_dir.mkdir()
    lock_dir.mkdir()
    (sock_dir / "X99").touch()  # Force allocator to pick :100

    class _FakeXvfbProc:
        def __init__(self, display: str) -> None:
            self.display = display
            self.returncode: int | None = None
            self.terminated = False
            self.killed = False
            self.waited = False

        def terminate(self) -> None:
            self.terminated = True
            self.returncode = 0

        def kill(self) -> None:
            self.killed = True
            self.returncode = -9

        async def wait(self) -> int:
            self.waited = True
            return self.returncode if self.returncode is not None else 0

    spawned_procs: list[tuple[tuple[Any, ...], _FakeXvfbProc]] = []

    async def fake_create_subprocess_exec(*args: Any, **_kwargs: Any) -> Any:
        display = str(args[1])
        num = display.lstrip(":")
        (sock_dir / f"X{num}").touch()
        proc = _FakeXvfbProc(display)
        spawned_procs.append((args, proc))
        return proc

    captured_launch_kwargs: list[dict[str, Any]] = []
    captured_init_scripts: list[str] = []
    should_fail_launch = False

    class _FakePage:
        def __init__(self) -> None:
            self.goto_urls: list[str] = []

        async def goto(self, url: str, **_kwargs: Any) -> None:
            self.goto_urls.append(url)

    class _FakeContext:
        def __init__(self) -> None:
            self.pages = [_FakePage()]
            self.closed = False

        async def add_init_script(self, script: str) -> None:
            captured_init_scripts.append(script)

        async def close(self) -> None:
            self.closed = True

    class _FakeChromium:
        async def launch_persistent_context(self, **kwargs: Any) -> _FakeContext:
            captured_launch_kwargs.append(kwargs)
            if should_fail_launch:
                raise RuntimeError("simulated chromium launch failure")
            return _FakeContext()

    class _FakePlaywright:
        def __init__(self) -> None:
            self.chromium = _FakeChromium()
            self.stopped = False

        async def stop(self) -> None:
            self.stopped = True

    class _FakePlaywrightManager:
        async def start(self) -> _FakePlaywright:
            return _FakePlaywright()

    fake_pw_async = types.ModuleType("playwright.async_api")
    fake_pw_async.async_playwright = lambda: _FakePlaywrightManager()  # type: ignore[attr-defined]
    fake_pw_pkg = types.ModuleType("playwright")
    fake_pw_pkg.async_api = fake_pw_async  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "playwright", fake_pw_pkg)
    monkeypatch.setitem(sys.modules, "playwright.async_api", fake_pw_async)
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.delenv("LET_DOT_WATCH_BROWSER_MODE", raising=False)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    profile_dir = tmp_path / "profiles" / "xhs"
    sess = EphemeralBrowserSession(
        platform="xhs",
        profile_dir=profile_dir,
        x11_socket_dir=sock_dir,
        x11_lock_dir=lock_dir,
        xvfb_ready_timeout_sec=0.5,
    )
    monkeypatch.setattr(sess, "_is_linux", lambda: True)
    monkeypatch.setattr(sess, "_find_xvfb_binary", lambda: "/usr/bin/Xvfb")

    # 1. Happy path: spawns Xvfb :100, launches headed desktop Chromium, adds init script
    await sess.start()
    assert sess.is_running is True
    assert sess.xvfb_display == ":100"
    assert sess.has_xvfb_process is True
    assert len(spawned_procs) == 1
    assert spawned_procs[0][0][:4] == ("/usr/bin/Xvfb", ":100", "-screen", "0")

    opts = captured_launch_kwargs[-1]
    assert opts["headless"] is False
    assert opts["env"]["DISPLAY"] == ":100"
    assert opts["ignore_default_args"] == ["--enable-automation"]
    assert opts["locale"] == DEFAULT_LOCALE == "zh-CN"
    assert opts["timezone_id"] == DEFAULT_TIMEZONE == "Asia/Shanghai"
    assert opts["user_agent"] == DESKTOP_USER_AGENT
    assert "HeadlessChrome" not in opts["user_agent"]
    assert "--disable-blink-features=AutomationControlled" in opts["args"]
    assert "--disable-dev-shm-usage" in opts["args"]
    assert captured_init_scripts == [INIT_SCRIPT_CLEAN_DESKTOP]
    assert "navigator, 'webdriver'" in captured_init_scripts[0]

    # Closing kills & reaps Xvfb (0 idle processes) while preserving profile_dir
    await sess.close()
    assert sess.is_running is False
    assert sess.has_xvfb_process is False
    assert sess.xvfb_display is None
    assert spawned_procs[0][1].terminated is True
    assert spawned_procs[0][1].waited is True
    assert profile_dir.exists()

    # 2. Launch failure path: Xvfb MUST still be terminated & reaped (0 leaks!)
    should_fail_launch = True
    sess2 = EphemeralBrowserSession(
        platform="xhs",
        profile_dir=profile_dir,
        x11_socket_dir=sock_dir,
        x11_lock_dir=lock_dir,
        xvfb_ready_timeout_sec=0.5,
    )
    monkeypatch.setattr(sess2, "_is_linux", lambda: True)
    monkeypatch.setattr(sess2, "_find_xvfb_binary", lambda: "/usr/bin/Xvfb")

    with pytest.raises(BrowserLoginError, match="simulated chromium launch failure"):
        await sess2.start()

    assert len(spawned_procs) == 2
    assert spawned_procs[1][1].terminated is True
    assert spawned_procs[1][1].waited is True
    assert sess2.has_xvfb_process is False
    assert sess2.is_running is False


# ---------------------------------------------------------------------------
# 11. Regression tests for #58 (XHS guest 0300 web_session false-positive)
# ---------------------------------------------------------------------------


def test_xhs_guest_0300_web_session_rejected_while_0400_auth_accepted() -> None:
    """XHS guest `0300...` web_session must NEVER trigger logged-in; `0400...` passes heuristic."""
    assert (
        cookies_indicate_logged_in(
            "xhs",
            [{"name": "web_session", "value": "030037a1b2c3d4e5f60718293a4b5c6d7e8f90"}],
        )
        is False
    )
    assert (
        cookies_indicate_logged_in(
            "xhs",
            [{"name": "web_session", "value": "040069a1b2c3d4e5f60718293a4b5c6d7e8f90"}],
        )
        is True
    )
    # Empty or short cookies remain False
    assert cookies_indicate_logged_in("xhs", [{"name": "a1", "value": "19abcdef0123456789"}]) is False


@pytest.mark.asyncio
async def test_xhs_in_page_user_me_guest_true_overrides_cookie_heuristic(
    tmp_path: Path,
) -> None:
    """In-page `/api/sns/web/v2/user/me` returning `guest: true` keeps session open;
    only `guest: false` with non-empty `user_id` confirms real login.
    """
    eval_response: dict[str, Any] = {
        "ok": True,
        "payload": {"success": True, "data": {"guest": True, "user_id": ""}},
    }
    eval_calls = 0

    class _FakeXhsPage:
        async def evaluate(self, _script: str) -> Any:
            nonlocal eval_calls
            eval_calls += 1
            return eval_response

    class _FakeXhsContext:
        def __init__(self, cookie_val: str) -> None:
            self.cookie_val = cookie_val

        async def cookies(self) -> list[dict[str, Any]]:
            return [{"name": "web_session", "value": self.cookie_val}]

    sess = EphemeralBrowserSession(platform="xhs", profile_dir=tmp_path / "xhs")
    sess._started = True
    sess._closed = False
    sess._page = _FakeXhsPage()

    # 1. Guest `0300...` cookie -> rejected immediately with 0 in-page fetch calls!
    sess._context = _FakeXhsContext("030037a1b2c3d4e5f60718293a4b5c6d7e8f90")
    assert await sess.check_logged_in() is False
    assert eval_calls == 0

    # 2. Non-0300 cookie, but `/user/me` still says `guest: true` -> MUST return False!
    sess._context = _FakeXhsContext("040069a1b2c3d4e5f60718293a4b5c6d7e8f90")
    assert await sess.check_logged_in() is False
    assert eval_calls == 1

    # 3. `/user/me` says `success: true` with empty `user_id` -> MUST return False!
    eval_response = {"ok": True, "payload": {"success": True, "data": {"user_id": ""}}}
    assert await sess.check_logged_in() is False
    assert eval_calls == 2

    # 4. `/user/me` confirms `guest: false` + real `user_id` -> returns True!
    eval_response = {
        "ok": True,
        "payload": {"success": True, "data": {"guest": False, "user_id": "5f9a1b2c0000000001001234"}},
    }
    assert await sess.check_logged_in() is True
    assert eval_calls == 3


# ---------------------------------------------------------------------------
# 12. Regression tests for #64 (Douyin websign + XHS pure-Python SSR parsing)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_douyin_websign_signing_and_live_adapter_request() -> None:
    """Verify pure-Python Douyin x-secsdk-web-signature matches SDK formula & attaches to requests."""
    import hashlib

    assert pick_douyin_uifid({"UIFID_TEMP": "u_temp", "other": "x"}) == "u_temp"
    assert pick_douyin_uifid({"uifid": "u_first", "UIFID_TEMP": "u_second"}) == "u_first"
    assert pick_douyin_uifid({"sessionid": "abc"}) is None

    pairs = [("collects_id", "7400000000000009999"), ("count", "20"), ("cursor", "0")]
    signed_query, sig, hdrs = sign_douyin_web_query(pairs, "uif_abc", timestamp=1730000000)
    expected_base = encode_douyin_query_pairs([*pairs, ("uifid", "uif_abc"), ("timestamp", "1730000000")])
    expected_sig = hashlib.md5(
        f"uif_abc_1730000000_{DOUYIN_WEBSIGN_SALT}_{expected_base}".encode()
    ).hexdigest()
    assert sig == expected_sig
    assert signed_query == f"{expected_base}&x-secsdk-web-signature={expected_sig}"
    assert hdrs["uifid"] == "uif_abc"
    assert hdrs["x-secsdk-web-signature"] == expected_sig
    assert hdrs["x-secsdk-web-expire"] == "1730000000"

    seen_urls: list[str] = []
    seen_headers: list[dict[str, str]] = []

    def _mock_transport(req: httpx.Request) -> httpx.Response:
        seen_urls.append(str(req.url))
        seen_headers.append(dict(req.headers))
        if "/collects/video/list/" in req.url.path:
            return httpx.Response(
                200,
                json={
                    "status_code": 0,
                    "has_more": 0,
                    "cursor": "0",
                    "aweme_list": [{"aweme_id": "7400000000000001234", "desc": "live douyin item"}],
                },
            )
        return httpx.Response(
            200,
            json={
                "status_code": 0,
                "aweme_detail": {
                    "aweme_id": "7400000000000001234",
                    "desc": "live douyin detail",
                    "video": {"play_addr": {"url_list": ["https://cdn.example/v.mp4"]}},
                },
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(_mock_transport)) as client:
        adapter = DouyinAdapter(http_client=client)
        auth = {"cookies": {"UIFID_TEMP": "uif_live_999", "sessionid": "sess_12345678"}}
        page = await adapter.fetch_collection_page("7400000000000009999", auth=auth)
        assert len(page.items) == 1
        assert page.items[0].content_id == "7400000000000001234"
        assert page.has_more is False
        assert "uifid=uif_live_999" in seen_urls[0]
        assert "x-secsdk-web-signature=" in seen_urls[0]
        assert seen_headers[0].get("x-secsdk-web-signature")

        detail = await adapter.fetch_item_detail("7400000000000001234", auth=auth)
        assert detail.content_id == "7400000000000001234"
        assert "x-secsdk-web-signature=" in seen_urls[1]


@pytest.mark.asyncio
async def test_xhs_ssr_initial_state_board_and_note_camelcase_parsing() -> None:
    """Verify #64: pure-Python XHS SSR __INITIAL_STATE__ sanitization (preserving string literals),
    camelCase boardFeedsMap/noteDetailMap parsing, and 0-browser-RAM XHSAdapter fetches.
    """
    board_id = "660000000000000000000001"
    note_id = "65f1a2b3c4d5e6f708192a3b"
    board_html = (
        "<html><head></head><body><script>window.__INITIAL_STATE__ = {"
        '"board": {"boardFeedsMap": {'
        f'"{board_id}": {{'
        '"cursor": "", "hasMore": false, "extra": undefined, "nanVal": NaN, '
        '"cache": new Map([]), "seen": new Set([]), '
        '"notes": [{'
        f'"noteId": "{note_id}", "displayTitle": "SSR 收藏笔记 (含 undefined 字样)", '
        '"type": "normal", "xsecToken": "tok_abc123", '
        '"user": {"nickName": "测试作者"}'
        "}]}}}"
        "}</script></body></html>"
    )
    state = extract_xhs_initial_state(board_html)
    assert state is not None
    board_page = parse_xhs_ssr_board_page(state, collection_id=board_id)
    assert board_page.has_more is False
    assert board_page.next_cursor is None
    assert len(board_page.items) == 1
    assert board_page.items[0].content_id == note_id
    assert board_page.items[0].title == "SSR 收藏笔记 (含 undefined 字样)"
    assert board_page.items[0].author == "测试作者"
    assert "xsec_token=tok_abc123" in board_page.items[0].url

    note_html = (
        "<html><body><script>window.__INITIAL_STATE__ = {"
        '"note": {"noteDetailMap": {'
        f'"{note_id}": {{"note": {{'
        f'"noteId": "{note_id}", "title": "深入理解系统设计", '
        '"desc": "完整正文内容，支持 JS undefined 字面量文本。", '
        '"type": "normal", "user": {"nickname": "作者A"}, '
        '"tagList": [{"name": "架构"}, {"name": "AI"}], '
        '"imageList": ['
        '{"urlDefault": "http://sns-webpic.xhscdn.com/pic1.jpg", "livePhoto": false}, '
        '{"urlPre": "https://sns-webpic.xhscdn.com/pic2.jpg", "infoList": [{"url": "https://sns-webpic.xhscdn.com/pic2_hi.jpg"}]}'
        "], "
        '"placeholder": undefined'
        "}}}}}</script></body></html>"
    )
    note_state = extract_xhs_initial_state(note_html)
    assert note_state is not None
    parsed_note = parse_xhs_ssr_note(note_state, content_id=note_id)
    assert parsed_note.content_kind == "note"
    assert parsed_note.full_text is not None
    assert "深入理解系统设计" in parsed_note.full_text
    assert "undefined 字面量文本" in parsed_note.full_text
    assert parsed_note.tags == ("架构", "AI")
    assert parsed_note.image_urls == (
        "https://sns-webpic.xhscdn.com/pic1.jpg",
        "https://sns-webpic.xhscdn.com/pic2.jpg",
    )

    # End-to-end XHSAdapter SSR transport test (verifying board xsec_token flows to explore fetch)
    requested_urls: list[str] = []

    def _xhs_transport(req: httpx.Request) -> httpx.Response:
        requested_urls.append(str(req.url))
        if f"/board/{board_id}" in req.url.path:
            return httpx.Response(200, text=board_html, headers={"content-type": "text/html"})
        if f"/explore/{note_id}" in req.url.path:
            return httpx.Response(200, text=note_html, headers={"content-type": "text/html"})
        return httpx.Response(404, text="not found")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_xhs_transport)) as client:
        adapter = XHSAdapter(http_client=client)
        auth = {"cookies": {"web_session": "040069a1b2c3d4e5f60718293a4b5c6d7e8f90"}}
        live_page = await adapter.fetch_collection_page(board_id, auth=auth)
        assert len(live_page.items) == 1
        live_note = await adapter.fetch_item_detail(note_id, auth=auth)
        assert live_note.content_id == note_id
        assert live_note.full_text is not None and "深入理解系统设计" in live_note.full_text
        assert requested_urls[0] == f"https://www.xiaohongshu.com/board/{board_id}"
        assert "xsec_token=tok_abc123" in requested_urls[1]


# ---------------------------------------------------------------------------
# 13. Regression test for #89 (desktop Chrome User-Agent + Referer on CDN headers)
# ---------------------------------------------------------------------------


def test_bilibili_douyin_xhs_media_and_item_headers_include_desktop_ua_and_referer() -> None:
    """CDN downloads must send desktop Chrome User-Agent + Referer (never python-httpx)."""
    bili_item = parse_view_detail(
        {
            "code": 0,
            "data": {
                "bvid": "BV1xx411c7mD",
                "title": "CDN Header Check",
                "duration": 736,
                "owner": {"name": "UP"},
            },
        },
        playurl_payload={
            "code": 0,
            "data": {
                "dash": {
                    "duration": 736,
                    "audio": [
                        {
                            "bandwidth": 65000,
                            "baseUrl": "https://pcdn.example.com/audio.m4s",
                            "backupUrl": ["https://upos-sz-mirrorcos.bilivideo.com/audio.m4s"],
                        }
                    ],
                }
            },
        },
        videoshot_payload={
            "code": 0,
            "data": {
                "image": ["//i0.hdslb.com/bfs/videoshot/s.jpg"],
                "img_x_len": 10,
                "img_y_len": 10,
                "img_x_size": 160,
                "img_y_size": 90,
                "index": [0, 10],
            },
        },
    )
    for hdrs in (
        bili_item.headers,
        bili_item.audio_tracks[0].headers,
        bili_item.sprite.headers if bili_item.sprite is not None else {},
    ):
        assert hdrs.get("Referer") == "https://www.bilibili.com/"
        assert "Chrome/" in hdrs.get("User-Agent", "")
        assert "httpx" not in hdrs.get("User-Agent", "").lower()

    dy_item = parse_douyin_aweme(
        {
            "aweme_id": "7400000000000001234",
            "desc": "Douyin CDN Check",
            "video": {
                "duration": 84000,
                "bit_rate": [
                    {"bit_rate": 320_000, "play_addr": {"url_list": ["https://cdn.example/v.mp4"]}}
                ],
            },
        }
    )
    for hdrs in (dy_item.headers, dy_item.audio_tracks[0].headers):
        assert hdrs.get("Referer") == DOUYIN_REFERER
        assert "Chrome/" in hdrs.get("User-Agent", "")

    xhs_video = parse_xhs_note(
        {
            "note_id": "65f1a2b3c4d5e6f708192a3b",
            "title": "XHS CDN Check",
            "type": "video",
            "video": {
                "capa": {"duration": 30},
                "media": {
                    "stream": {
                        "h264": [
                            {"master_url": "https://sns-video-bd.xhscdn.com/test.mp4", "video_bitrate": 400_000}
                        ]
                    }
                },
            },
        }
    )
    for hdrs in (xhs_video.headers, xhs_video.audio_tracks[0].headers):
        assert hdrs.get("Referer") == "https://www.xiaohongshu.com/"
        assert "Chrome/" in hdrs.get("User-Agent", "")
