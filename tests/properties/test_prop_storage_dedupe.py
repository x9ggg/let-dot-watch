"""Hypothesis property tests for SQLite storage, deduplication, secrets, and invariants.

Covers historical bugs and invariants (SPEC §7 & §8):
- Invariant I3: Post-lock single-``now`` subscription positivity (``expires_at > now``)
- Invariant I4: ``record_seen_items`` deduplication closure & idempotency on duplicate batches
- Invariant I6: SQLite composite uniqueness with non-null ``part_id='1'``
- #822: JSON literal ``'null'`` normalized to SQL ``NULL`` (never stored as string ``'null'``)
- 2026-09-09: Concurrent ingest/download race never creates duplicate items or active jobs
- Invariants I7 & I8: Single-transaction ``complete_item_and_enqueue_outbox`` + ``lease_token`` zombie fencing
- SecretStore ``0600`` permissions, ``mcp.key != ingest.key`` isolation, AES-256-GCM AAD binding, and LRU eviction
"""

from __future__ import annotations

import asyncio
import os
import stat
import tempfile
from pathlib import Path

import aiosqlite
import pytest
from cryptography.exceptions import InvalidTag
from hypothesis import given, settings
from hypothesis import strategies as st

from let_dot_watch.config import (
    SUPPORTED_PLATFORMS,
    SecretStore,
    Settings,
    decrypt_field,
    encrypt_field,
    redact_secrets,
)
from let_dot_watch.db import (
    Database,
    LeaseConflictError,
    SubscriptionError,
    normalize_json_col,
    normalize_part_id,
)

# --------------------------------------------------------------------------
# Strategies
# --------------------------------------------------------------------------

CONTENT_IDS = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
    min_size=1,
    max_size=24,
)
EMPTY_OR_ONE_PART = st.one_of(
    st.none(),
    st.just(""),
    st.just("   "),
    st.just("\t"),
    st.just("1"),
    st.just(" 1 "),
    st.just(1),
)
JSON_NULL_VARIANTS = st.one_of(
    st.none(),
    st.just(""),
    st.just("   "),
    st.just("null"),
    st.just("NULL"),
    st.just("  Null  "),
)


# --------------------------------------------------------------------------
# 1. Invariant I6 & 2026-09-09: Concurrent ingest with missing/empty part_id
# --------------------------------------------------------------------------


@given(
    platform=st.sampled_from(SUPPORTED_PLATFORMS),
    content_id=CONTENT_IDS,
    parts=st.lists(EMPTY_OR_ONE_PART, min_size=2, max_size=10),
    priorities=st.lists(st.sampled_from([0, 1]), min_size=2, max_size=10),
)
@settings(max_examples=50, deadline=None)
def test_prop_i6_and_20260909_concurrent_upserts_and_jobs_converge(
    platform: str,
    content_id: str,
    parts: list[str | int | None],
    priorities: list[int],
) -> None:
    async def _run() -> None:
        with tempfile.TemporaryDirectory() as d:
            db = Database(Path(d) / "let-dot-watch.db", read_pool_size=2)
            await db.init()
            try:
                count = min(len(parts), len(priorities))
                results = await asyncio.gather(
                    *[
                        db.upsert_item(
                            platform=platform,
                            content_id=content_id,
                            url=f"https://example.com/{platform}/{content_id}",
                            part_id=parts[i],
                            priority=priorities[i],
                            source_type="share" if priorities[i] == 0 else "collection",
                            title=f"Title {i}",
                        )
                        for i in range(count)
                    ]
                )
                # All concurrent upserts converge to the exact same single item with part_id='1'
                ids = {r["id"] for r in results}
                assert len(ids) == 1
                item_id = next(iter(ids))
                stored = await db.get_item(item_id)
                assert stored is not None
                assert stored["part_id"] == "1"
                assert stored["priority"] == min(priorities[:count])

                all_items = await db.list_items(limit=100)
                assert len(all_items) == 1

                # 2026-09-09 regression: concurrent enqueue_job produces exactly ONE active job
                jobs = await asyncio.gather(
                    *[
                        db.enqueue_job(item_id=item_id, stage="extract", priority=priorities[i])
                        for i in range(count)
                    ]
                )
                assert len({j["id"] for j in jobs}) == 1
                active_jobs = await db.list_jobs(state="queued")
                assert len(active_jobs) == 1
                assert active_jobs[0]["priority"] == min(priorities[:count])
            finally:
                await db.close()

    asyncio.run(_run())


async def test_schema_blocks_null_or_blank_part_id_directly(db: Database) -> None:
    """Raw SQL cannot bypass I6 with NULL or whitespace part_id."""
    with pytest.raises(aiosqlite.IntegrityError):
        async with db.write_tx() as conn:
            await conn.execute(
                """
                INSERT INTO items (platform, content_id, part_id, url, created_at, updated_at)
                VALUES ('bilibili', 'BV1xx411c7mD', NULL, 'https://b23.tv/x', 1.0, 1.0)
                """
            )
    with pytest.raises(aiosqlite.IntegrityError):
        async with db.write_tx() as conn:
            await conn.execute(
                """
                INSERT INTO items (platform, content_id, part_id, url, created_at, updated_at)
                VALUES ('bilibili', 'BV1xx411c7mD', '   ', 'https://b23.tv/x', 1.0, 1.0)
                """
            )


# --------------------------------------------------------------------------
# 2. #822: JSON 'null' string always normalized to SQL NULL
# --------------------------------------------------------------------------


@given(
    timing_val=JSON_NULL_VARIANTS,
    summary_val=JSON_NULL_VARIANTS,
    filter_val=JSON_NULL_VARIANTS,
    ckpt_val=JSON_NULL_VARIANTS,
    meta_val=JSON_NULL_VARIANTS,
)
@settings(max_examples=40, deadline=None)
def test_prop_822_json_null_always_stored_as_sql_null(
    timing_val: str | None,
    summary_val: str | None,
    filter_val: str | None,
    ckpt_val: str | None,
    meta_val: str | None,
) -> None:
    assert normalize_json_col(timing_val) is None
    assert normalize_part_id(None) == "1"

    async def _run() -> None:
        with tempfile.TemporaryDirectory() as d:
            db = Database(Path(d) / "let-dot-watch.db", read_pool_size=1)
            await db.init()
            try:
                item = await db.upsert_item(
                    platform="douyin",
                    content_id="7255716763118226715",
                    url="https://www.douyin.com/video/7255716763118226715",
                    timing_json=timing_val,
                    platform_summary=summary_val,
                    filter_reason=filter_val,
                    transcript_source="null",
                )
                assert item["timing_json"] is None
                assert item["platform_summary"] is None
                assert item["filter_reason"] is None
                assert item["transcript_source"] is None

                job = await db.enqueue_job(
                    item_id=item["id"],
                    stage="extract",
                    checkpoint_json=ckpt_val,
                )
                assert job["checkpoint_json"] is None

                asset = await db.upsert_asset(
                    item_id=item["id"],
                    kind="audio",
                    path="/tmp/fake.m4s",
                    size_bytes=1024,
                    sha256="a" * 64,
                    meta_json=meta_val,
                )
                assert asset["meta_json"] is None

                # Confirm SQLite sees genuine SQL NULL (not string 'null')
                async with db.read_conn() as conn:
                    cur = await conn.execute(
                        "SELECT COUNT(*) FROM items WHERE timing_json IS NULL AND platform_summary IS NULL"
                    )
                    row = await cur.fetchone()
                    await cur.close()
                    assert row is not None and row[0] == 1
            finally:
                await db.close()

    asyncio.run(_run())


async def test_schema_blocks_literal_json_null_directly(db: Database) -> None:
    with pytest.raises(aiosqlite.IntegrityError):
        async with db.write_tx() as conn:
            await conn.execute(
                """
                INSERT INTO items (platform, content_id, part_id, url, timing_json, created_at, updated_at)
                VALUES ('youtube', 'dQw4w9WgXcQ', '1', 'https://youtu.be/dQw4w9WgXcQ', 'null', 1.0, 1.0)
                """
            )


# --------------------------------------------------------------------------
# 3. Invariant I4: record_seen_items deduplication closure & idempotency
# --------------------------------------------------------------------------


@given(
    batches=st.lists(
        st.lists(
            st.one_of(CONTENT_IDS, st.just(""), st.just("  ")),
            min_size=0,
            max_size=25,
        ),
        min_size=1,
        max_size=6,
    ),
    in_baseline=st.booleans(),
)
@settings(max_examples=50, deadline=None)
def test_prop_i4_record_seen_items_handles_duplicates_idempotently(
    batches: list[list[str]],
    in_baseline: bool,
) -> None:
    async def _run() -> None:
        with tempfile.TemporaryDirectory() as d:
            db = Database(Path(d) / "let-dot-watch.db", read_pool_size=1)
            await db.init()
            try:
                src = await db.upsert_source(platform="bilibili", collection_id="fav_123")
                expected_seen: set[str] = set()
                for batch in batches:
                    # Inject deliberate in-batch duplicates to stress I4
                    doubled = batch + list(reversed(batch))
                    newly_added = await db.record_seen_items(
                        src["id"], doubled, in_baseline=in_baseline
                    )
                    batch_valid = {x.strip() for x in doubled if x.strip()}
                    expected_new = batch_valid - expected_seen
                    assert set(newly_added) == expected_new
                    assert len(newly_added) == len(set(newly_added))
                    expected_seen |= batch_valid

                    # Immediate replay is 100% idempotent (0 newly added)
                    replay = await db.record_seen_items(
                        src["id"], doubled, in_baseline=in_baseline
                    )
                    assert replay == []

                assert await db.count_seen(src["id"]) == len(expected_seen)
                for cid in expected_seen:
                    assert await db.is_seen(src["id"], cid)
            finally:
                await db.close()

    asyncio.run(_run())


# --------------------------------------------------------------------------
# 4. Invariant I3: Post-lock single-now subscription positivity
# --------------------------------------------------------------------------


@given(
    now_ts=st.floats(min_value=1_700_000_000.0, max_value=1_900_000_000.0, allow_nan=False, allow_infinity=False),
    ttl=st.floats(min_value=-3600.0, max_value=200_000.0, allow_nan=False, allow_infinity=False),
    key_delta=st.one_of(
        st.none(),
        st.floats(min_value=-1000.0, max_value=200_000.0, allow_nan=False, allow_infinity=False),
    ),
)
@settings(max_examples=80, deadline=None)
def test_prop_i3_subscription_expires_strictly_after_now(
    now_ts: float,
    ttl: float,
    key_delta: float | None,
) -> None:
    key_exp = None if key_delta is None else now_ts + key_delta

    async def _run() -> None:
        with tempfile.TemporaryDirectory() as d:
            db = Database(Path(d) / "let-dot-watch.db", read_pool_size=1, clock=lambda: now_ts)
            await db.init()
            try:
                effective_ttl = min(ttl, 86400.0)
                should_fail = (
                    (ttl <= 0)
                    or (now_ts + effective_ttl <= now_ts)
                    or (key_exp is not None and key_exp <= now_ts)
                )
                if should_fail:
                    with pytest.raises(SubscriptionError):
                        await db.create_or_renew_subscription(
                            subscription_id="sub_1",
                            key_id="k1",
                            event_name="item.ready",
                            target_digest="d1",
                            callback_url_enc=b"enc_url",
                            signing_secret_enc=b"enc_sec",
                            ttl_sec=ttl,
                            key_expires_at=key_exp,
                            now=now_ts,
                        )
                    assert await db.list_subscriptions(active_only=False) == []
                else:
                    sub = await db.create_or_renew_subscription(
                        subscription_id="sub_1",
                        key_id="k1",
                        event_name="item.ready",
                        target_digest="d1",
                        callback_url_enc=b"enc_url",
                        signing_secret_enc=b"enc_sec",
                        ttl_sec=ttl,
                        key_expires_at=key_exp,
                        now=now_ts,
                    )
                    assert sub["expires_at"] > sub["renewed_at"]
                    assert sub["expires_at"] > now_ts
                    assert sub["expires_at"] <= now_ts + 86400.0 + 1e-6
                    if key_exp is not None:
                        assert sub["expires_at"] <= key_exp + 1e-6
            finally:
                await db.close()

    asyncio.run(_run())


# --------------------------------------------------------------------------
# 5. Invariants I7 & I8: Atomic outbox + monotonic lease_token zombie fencing
# --------------------------------------------------------------------------


@given(
    crash_rounds=st.integers(min_value=1, max_value=4),
    n_active_subs=st.integers(min_value=0, max_value=3),
    n_cancelled_subs=st.integers(min_value=0, max_value=2),
)
@settings(max_examples=30, deadline=None)
def test_prop_i7_i8_zombie_fencing_and_atomic_outbox(
    crash_rounds: int,
    n_active_subs: int,
    n_cancelled_subs: int,
) -> None:
    async def _run() -> None:
        t = 1_700_000_000.0
        with tempfile.TemporaryDirectory() as d:
            db = Database(Path(d) / "let-dot-watch.db", read_pool_size=2, clock=lambda: t)
            await db.init()
            try:
                for i in range(n_active_subs):
                    await db.create_or_renew_subscription(
                        subscription_id=f"active_{i}",
                        key_id="k1",
                        event_name="item.ready",
                        target_digest=f"dig_a_{i}",
                        callback_url_enc=b"url",
                        signing_secret_enc=b"sec",
                        ttl_sec=3600.0,
                        now=t,
                    )
                for i in range(n_cancelled_subs):
                    await db.create_or_renew_subscription(
                        subscription_id=f"dead_{i}",
                        key_id="k1",
                        event_name="item.ready",
                        target_digest=f"dig_d_{i}",
                        callback_url_enc=b"url",
                        signing_secret_enc=b"sec",
                        ttl_sec=3600.0,
                        now=t,
                    )
                    await db.cancel_subscription(f"dead_{i}", now=t)

                item = await db.upsert_item(
                    platform="youtube",
                    content_id="dQw4w9WgXcQ",
                    url="https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                    now=t,
                )
                await db.enqueue_job(item_id=item["id"], stage="transcribe", priority=0, now=t)

                stale_tokens: list[tuple[int, int]] = []
                current_job: dict[str, object] | None = None
                for _ in range(crash_rounds):
                    claimed = await db.claim_next_job(lease_sec=10.0, now=t)
                    assert claimed is not None
                    stale_tokens.append((int(claimed["id"]), int(claimed["lease_token"])))
                    t += 15.0  # lease expires -> crash recovery bumps lease_token
                    rec = await db.recover_stale_leases(now=t)
                    assert rec["jobs_recovered"] == 1

                # Fresh live worker claims job
                live = await db.claim_next_job(lease_sec=60.0, now=t)
                assert live is not None
                live_id = int(live["id"])
                live_token = int(live["lease_token"])
                current_job = live

                # Every zombie token is strictly smaller and rejected on ALL write paths!
                for z_id, z_tok in stale_tokens:
                    assert z_tok < live_token
                    assert not await db.update_job_checkpoint(z_id, z_tok, {"chunk": 1}, now=t)
                    assert not await db.requeue_job_for_preemption(z_id, z_tok, {"chunk": 1}, now=t)
                    with pytest.raises(LeaseConflictError):
                        await db.complete_item_and_enqueue_outbox(
                            job_id=z_id,
                            lease_token=z_tok,
                            item_id=item["id"],
                            segments=[{"idx": 0, "start_ms": 0, "end_ms": 1000, "text": "zombie"}],
                            full_text="zombie",
                            transcript_source="asr",
                            event_id="evt_zombie",
                            payload_json={"eventId": "evt_zombie"},
                            now=t,
                        )

                # Item is still processing & zero outbox rows leaked from zombies
                mid_item = await db.get_item(item["id"])
                assert mid_item is not None and mid_item["status"] == "processing"
                assert await db.get_outbox_rows() == []

                # Live worker completes atomically
                done = await db.complete_item_and_enqueue_outbox(
                    job_id=live_id,
                    lease_token=live_token,
                    item_id=item["id"],
                    segments=[{"idx": 0, "start_ms": 0, "end_ms": 5000, "text": "完整字幕内容"}],
                    full_text="完整字幕内容",
                    transcript_source="asr",
                    event_id="evt_real",
                    payload_json={"eventId": "evt_real"},
                    now=t,
                )
                assert done["outbox_count"] == n_active_subs
                final_item = await db.get_item(item["id"])
                assert final_item is not None and final_item["status"] == "ready"
                assert final_item["full_text"] == "完整字幕内容"
                outbox = await db.get_outbox_rows()
                assert len(outbox) == n_active_subs
                assert all(o["subscription_id"].startswith("active_") for o in outbox)
                assert current_job is not None
            finally:
                await db.close()

    asyncio.run(_run())


# --------------------------------------------------------------------------
# 6. SecretStore 0600 permissions, key isolation & AES-256-GCM AAD binding
# --------------------------------------------------------------------------


@given(
    plaintext=st.text(min_size=0, max_size=500),
    aad1=st.text(min_size=1, max_size=64),
    aad2=st.text(min_size=1, max_size=64),
)
@settings(max_examples=80, deadline=None)
def test_prop_aes256gcm_row_level_aad_prevents_cross_row_transplant(
    plaintext: str, aad1: str, aad2: str
) -> None:
    master = "m" * 48
    blob = encrypt_field(master, plaintext, aad=aad1)
    assert decrypt_field(master, blob, aad=aad1) == plaintext
    if aad1 != aad2:
        with pytest.raises(InvalidTag):
            decrypt_field(master, blob, aad=aad2)


def test_secret_store_0600_isolation_and_redaction(tmp_path: Path) -> None:
    cfg = Settings(data_dir=tmp_path / "data")
    cfg.ensure_dirs()
    store = SecretStore(cfg.secrets_dir)
    created = store.ensure_keys()
    assert created == {"master.key": True, "mcp.key": True, "ingest.key": True}

    # Key isolation: mcp.key != ingest.key
    mcp_key = store.get_mcp_key()
    ingest_key = store.get_ingest_key()
    assert mcp_key != ingest_key
    assert store.verify_mcp_key(mcp_key)
    assert not store.verify_mcp_key(ingest_key)
    assert store.verify_ingest_key(ingest_key)
    assert not store.verify_ingest_key(mcp_key)
    assert not store.verify_mcp_key(None)
    assert not store.verify_mcp_key("")

    # Platform auth encrypted blob with 0600 perms
    store.set_openai_key("sk-test-runtime-key-1234567890")
    assert store.has_openai_key()
    auth_path = store.save_platform_auth("bilibili", {"cookies": {"SESSDATA": "abc"}, "refresh_token": "rt"})
    assert b"SESSDATA" not in auth_path.read_bytes()
    assert store.load_platform_auth("bilibili") == {
        "cookies": {"SESSDATA": "abc"},
        "refresh_token": "rt",
    }
    with pytest.raises(ValueError):
        store.save_platform_auth("../etc", {"bad": True})

    # Verify strict private permissions (0700/0600 on POSIX, protected NTFS DACL on Windows)
    checks = store.check_permissions()
    assert len(checks) >= 6
    assert all(c.ok for c in checks)
    if os.name == "posix":
        assert stat.S_IMODE(auth_path.stat().st_mode) == 0o600
    else:
        auth_checks = [c for c in checks if c.path == auth_path]
        assert len(auth_checks) == 1 and auth_checks[0].ok

    # Log redaction scrubs keys
    redacted = redact_secrets(
        {"msg": f"auth {mcp_key} {ingest_key} sk-secret1234567890", "authorization": "Bearer x"}
    )
    assert mcp_key not in redacted["msg"]
    assert ingest_key not in redacted["msg"]
    assert "sk-secret" not in redacted["msg"]
    assert redacted["authorization"] == "[REDACTED]"


# --------------------------------------------------------------------------
# 7. LRU media cache eviction preserves transcripts & item metadata
# --------------------------------------------------------------------------


@given(
    sizes=st.lists(st.integers(min_value=100, max_value=5000), min_size=1, max_size=12),
    max_bytes=st.integers(min_value=0, max_value=20000),
)
@settings(max_examples=40, deadline=None)
def test_prop_lru_eviction_respects_budget_and_preserves_text(
    sizes: list[int], max_bytes: int
) -> None:
    async def _run() -> None:
        with tempfile.TemporaryDirectory() as d:
            db = Database(Path(d) / "let-dot-watch.db", read_pool_size=1)
            await db.init()
            try:
                item = await db.upsert_item(
                    platform="bilibili",
                    content_id="BV17x411w7KC",
                    url="https://www.bilibili.com/video/BV17x411w7KC",
                    title="高价值内容",
                    full_text="永久保留的完整文字稿",
                    status="ready",
                )
                for idx, sz in enumerate(sizes):
                    await db.upsert_asset(
                        item_id=item["id"],
                        kind="audio",
                        path=f"/cache/a_{idx}.m4s",
                        size_bytes=sz,
                        sha256=f"{idx:064x}",
                        now=1000.0 + idx * 10.0,
                    )

                evicted = await db.evict_lru_assets(max_bytes)
                remaining_bytes = await db.total_asset_bytes()
                assert remaining_bytes <= max_bytes

                # Evicted order is strictly non-decreasing last_accessed_at (oldest first)
                evicted_ts = [e["last_accessed_at"] for e in evicted]
                assert evicted_ts == sorted(evicted_ts)

                # Transcript & metadata remain permanently untouched!
                preserved = await db.get_item(item["id"])
                assert preserved is not None
                assert preserved["title"] == "高价值内容"
                assert preserved["full_text"] == "永久保留的完整文字稿"
            finally:
                await db.close()

    asyncio.run(_run())


async def test_upsert_item_preserves_processing_and_clears_stale_filter_reason(
    db: Database,
) -> None:
    # 1. Re-sharing an item currently in 'processing' must preserve 'processing' while escalating priority
    item1 = await db.upsert_item(
        platform="bilibili",
        content_id="BV1xx411c7mD",
        url="https://www.bilibili.com/video/BV1xx411c7mD",
        source_type="collection",
        priority=1,
        status="queued",
    )
    await db.enqueue_job(item_id=item1["id"], stage="extract", priority=1)
    claimed = await db.claim_next_job()
    assert claimed is not None
    mid = await db.get_item(item1["id"])
    assert mid is not None and mid["status"] == "processing"

    reshared = await db.upsert_item(
        platform="bilibili",
        content_id="BV1xx411c7mD",
        url="https://www.bilibili.com/video/BV1xx411c7mD",
        source_type="share",
        priority=0,
        status="queued",
    )
    assert reshared["status"] == "processing"
    assert reshared["priority"] == 0
    assert reshared["source_type"] == "share"
    assert reshared["filter_reason"] is None

    # 2. Re-sharing a previously 'filtered' collection item must clear stale filter_reason
    item2 = await db.upsert_item(
        platform="douyin",
        content_id="7255716763118226715",
        url="https://www.douyin.com/video/7255716763118226715",
        source_type="collection",
        priority=1,
        status="filtered",
        filter_reason="bgm_only_shell",
    )
    assert item2["status"] == "filtered"
    assert item2["filter_reason"] == "bgm_only_shell"

    promoted = await db.upsert_item(
        platform="douyin",
        content_id="7255716763118226715",
        url="https://www.douyin.com/video/7255716763118226715",
        source_type="share",
        priority=0,
        status="queued",
        filter_reason=None,
    )
    assert promoted["status"] == "queued"
    assert promoted["source_type"] == "share"
    assert promoted["filter_reason"] is None


async def test_job_completion_fences_item_id(db: Database) -> None:
    item_a = await db.upsert_item(
        platform="youtube",
        content_id="vid_a",
        url="https://youtu.be/vid_a",
    )
    item_b = await db.upsert_item(
        platform="youtube",
        content_id="vid_b",
        url="https://youtu.be/vid_b",
    )
    await db.enqueue_job(item_id=item_a["id"], stage="extract", priority=0)
    claimed = await db.claim_next_job()
    assert claimed is not None

    # Mismatched item_id MUST fail lease fence even with valid job_id & lease_token
    with pytest.raises(LeaseConflictError):
        await db.complete_item_and_enqueue_outbox(
            job_id=int(claimed["id"]),
            lease_token=int(claimed["lease_token"]),
            item_id=item_b["id"],
            segments=[{"idx": 0, "start_ms": 0, "end_ms": 1000, "text": "wrong item"}],
            full_text="wrong item",
            transcript_source="subtitle",
            event_id="evt_mismatch",
            payload_json={"eventId": "evt_mismatch"},
        )
    with pytest.raises(LeaseConflictError):
        await db.complete_job_filtered(
            job_id=int(claimed["id"]),
            lease_token=int(claimed["lease_token"]),
            item_id=item_b["id"],
            segments=[],
            full_text="",
            transcript_source="subtitle",
            filter_reason="ad",
        )
    with pytest.raises(LeaseConflictError):
        await db.handoff_extract_to_transcribe(
            int(claimed["id"]),
            int(claimed["lease_token"]),
            item_b["id"],
            priority=0,
        )

    # Job is still running and item_b untouched
    still_job = await db.get_job(int(claimed["id"]))
    assert still_job is not None and still_job["state"] == "running"
    still_b = await db.get_item(item_b["id"])
    assert still_b is not None and still_b["status"] == "queued"


async def test_legacy_db_with_eval_columns_opens_cleanly(tmp_path: Path) -> None:
    """Existing SQLite DBs created before scoring removal must open and operate cleanly."""
    db_path = tmp_path / "legacy.db"
    async with aiosqlite.connect(str(db_path)) as conn:
        await conn.executescript(
            """
            CREATE TABLE items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                platform TEXT NOT NULL,
                content_id TEXT NOT NULL,
                part_id TEXT NOT NULL DEFAULT '1',
                content_kind TEXT NOT NULL DEFAULT 'video',
                source_type TEXT NOT NULL DEFAULT 'share',
                priority INTEGER NOT NULL DEFAULT 0,
                title TEXT NOT NULL DEFAULT '',
                author TEXT NOT NULL DEFAULT '',
                url TEXT NOT NULL,
                duration_sec REAL,
                transcript_source TEXT,
                full_text TEXT,
                platform_summary TEXT,
                status TEXT NOT NULL DEFAULT 'queued',
                filter_reason TEXT,
                eval_score INTEGER,
                eval_decision TEXT,
                eval_json TEXT,
                timing_json TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                UNIQUE (platform, content_id, part_id)
            );
            INSERT INTO items (
                platform, content_id, part_id, url, title, full_text, status,
                eval_score, eval_decision, created_at, updated_at
            )
            VALUES (
                'bilibili', 'BV1xx411c7mD', '1', 'https://www.bilibili.com/video/BV1xx411c7mD',
                'Legacy Video', '旧库内容', 'ready', 8, 'discuss', 100.0, 100.0
            );
            """
        )
        await conn.commit()

    db = Database(db_path, read_pool_size=1)
    await db.init()
    try:
        items = await db.list_items(platform="bilibili")
        assert len(items) == 1
        assert items[0]["content_id"] == "BV1xx411c7mD"
        new_item = await db.upsert_item(
            platform="youtube",
            content_id="dQw4w9WgXcQ",
            url="https://youtu.be/dQw4w9WgXcQ",
            title="New Video",
        )
        assert new_item["content_id"] == "dQw4w9WgXcQ"
        assert not hasattr(db, "save_evaluation")
    finally:
        await db.close()
