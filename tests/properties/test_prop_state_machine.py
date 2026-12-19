"""Stateful Hypothesis RuleBasedStateMachine driving real SQLite WAL (Invariants I1-I9 & I10).

Covers historical ``dtk`` bugs and new ``let-dot-watch`` architecture risks (SPEC §7 & §8):
- Real SQLite WAL + ``BEGIN IMMEDIATE`` + single writer lock + read pool.
- Randomized ``ingest / scan / claim / chunk / preempt / crash / advance_time /
  complete / subscribe / cancel / deliver`` transitions.
- Checks Invariants I1, I3, I4, I6, I7, I8, I9, and I10 at EVERY step.
- Explicit regressions for:
  - ``dtk`` ``2026-09-08`` uncommitted-task race / crash recovery (I7)
  - ``dtk`` ``transcriptions.py:L277`` zombie double-write overwrite (I8)
  - ``dtk`` ``worker/main.py:L543`` webhook failure isolated from item completion
  - Local pre-filter invariant (direct ``share`` ALWAYS bypasses; ``collection`` filters
    duplicates, BGM-only shells ``duration > 15 & eff < 15``, and DM-bait ads)
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from hypothesis.stateful import Bundle, RuleBasedStateMachine, invariant, precondition, rule

from let_dot_watch.config import SecretStore
from let_dot_watch.db import Database, LeaseConflictError
from let_dot_watch.filter import evaluate_prefilter
from let_dot_watch.mcp.delivery import (
    OutboxDeliveryWorker,
    build_item_ready_payload,
    subscription_aad,
)
from let_dot_watch.sources.base import CollectionEntry, CollectionPage
from let_dot_watch.sources.poller import walk_collection_pages

PLATFORMS = ("youtube", "bilibili", "xhs", "douyin")
TEST_SECRET = "whsec_" + base64.b64encode(b"S" * 32).decode("ascii")


@dataclass
class WorkerHandle:
    """In-flight (or stale/zombie) worker lease handle."""

    job_id: int
    item_id: int
    priority: int
    lease_token: int
    chunks_done: int
    total_chunks: int
    crashed: bool = False


class _RecordingWebhookSender:
    """In-memory webhook receiver that records exact send-time DB snapshots (I9 oracle)."""

    def __init__(self, *, status_mode: int = 200) -> None:
        self.status_mode = status_mode
        self.deliveries: list[dict[str, Any]] = []

    async def send_signed(
        self,
        url: str,
        subscription_id: str,
        webhook_id: str,
        payload: dict[str, Any] | bytes,
        secret: str,
        *,
        read_challenge: bool = False,
        now_ts: int | None = None,
    ) -> tuple[int, bytes]:
        self.deliveries.append(
            {
                "url": url,
                "subscription_id": subscription_id,
                "webhook_id": webhook_id,
                "now_ts": now_ts,
                "status_returned": self.status_mode,
            }
        )
        return self.status_mode, b""


class LetDotWatchSQLiteStateMachine(RuleBasedStateMachine):
    """Drives real SQLite WAL across random pipeline + outbox + subscription interleavings."""

    items = Bundle("items")
    subscriptions = Bundle("subscriptions")

    def __init__(self) -> None:
        super().__init__()
        self._loop = asyncio.new_event_loop()
        self._tmpdir = Path(tempfile.mkdtemp(prefix="ldw_sm_"))
        self._now = 1_700_000_000.0
        self._secrets = SecretStore(self._tmpdir / "secrets")
        self._secrets.ensure_keys()
        self._db = Database(self._tmpdir / "let-dot-watch.db", read_pool_size=2, clock=self._clock)
        self._run(self._db.init())

        # Create 1 dedicated source for baseline / incremental scan rules (I1, I2, I4, I5).
        self._source = self._run(
            self._db.upsert_source(
                platform="bilibili",
                collection_id="fav_dedicated_1",
                label="Dedicated",
                now=self._now,
            )
        )
        self._source_id = int(self._source["id"])
        self._baseline_done = False
        self._baseline_only_cids: set[str] = set()
        self._shared_or_incremental_cids: set[str] = set()

        # Worker & zombie lease tracking (I8, I10)
        self._handles: list[WorkerHandle] = []
        self._item_chunks_total: dict[int, int] = {}
        self._item_completed_chunks: dict[int, int] = {}
        self._ready_expected_subs: dict[int, set[str]] = {}
        self._ready_event_ids: dict[int, str] = {}
        self._zombie_write_succeeded = False

        # Subscription & I9 send-time tracking
        self._sub_seq = 0
        self._cancelled_or_retired_at: dict[str, float] = {}
        self._sender = _RecordingWebhookSender(status_mode=200)
        self._delivery_worker = OutboxDeliveryWorker(
            self._db,
            decrypt_field=self._secrets.decrypt_field,
            sender=self._sender,
            clock=self._clock,
            lease_seconds=30.0,
        )
        self._i9_violation: str | None = None

    def _clock(self) -> float:
        return self._now

    def _run(self, coro: Any) -> Any:
        return self._loop.run_until_complete(coro)

    def teardown(self) -> None:
        try:
            self._run(self._db.close())
        finally:
            self._loop.close()
            shutil.rmtree(self._tmpdir, ignore_errors=True)

    # ------------------------------------------------------------------
    # Rules: scan (I1, I2, I4, I5), ingest (I6), claim, chunk, preempt,
    #        crash, advance_time, complete (I7, I8, I10), subscribe (I3),
    #        cancel (I9), deliver (I8, I9)
    # ------------------------------------------------------------------

    @rule(
        cids=st.lists(
            st.text(alphabet="0123456789abcdef", min_size=4, max_size=8),
            min_size=1,
            max_size=6,
        ),
        trailing_cursor=st.one_of(st.none(), st.just("stale_cursor_not_empty")),
    )
    def scan(self, cids: list[str], trailing_cursor: str | None) -> None:
        """Execute baseline scan (I1) or incremental scan with duplicates & trailing cursor (I2/I4/I5)."""
        prefixed = [f"col_{c}" for c in cids]
        # Deliberately duplicate first element to exercise I4 batch dedupe closure!
        batch_with_dups = [prefixed[0], *prefixed]

        if not self._baseline_done:
            # I1: Baseline scan records seen_items(in_baseline=1) and emits ZERO items/jobs/outbox.
            async def _fetch_baseline(_cursor: str | None) -> CollectionPage:
                return CollectionPage(
                    items=[
                        CollectionEntry(
                            platform="bilibili",
                            content_id=cid,
                            url=f"https://www.bilibili.com/video/{cid}",
                        )
                        for cid in batch_with_dups
                    ],
                    has_more=False,
                    next_cursor=trailing_cursor,  # I2: non-empty cursor with has_more=False
                )

            res = self._run(
                walk_collection_pages(
                    _fetch_baseline,
                    already_seen=set(),
                    is_baseline=True,
                )
            )
            assert res.new_entries == []
            assert res.pages_fetched == 1  # I2 termination
            self._run(
                self._db.record_seen_items(
                    self._source_id,
                    res.baseline_ids,
                    in_baseline=True,
                    now=self._now,
                )
            )
            self._run(
                self._db.update_source_scan_state(
                    self._source_id,
                    baseline_at=self._now,
                    last_scan_at=self._now,
                    now=self._now,
                )
            )
            self._baseline_done = True
            self._baseline_only_cids.update(res.baseline_ids)
        else:
            # Incremental scan: only unseen IDs become priority=1 collection items.
            newly = self._run(
                self._db.record_seen_items(
                    self._source_id,
                    batch_with_dups,
                    in_baseline=False,
                    now=self._now,
                )
            )
            for cid in newly:
                self._baseline_only_cids.discard(cid)
                self._shared_or_incremental_cids.add(cid)
                item = self._run(
                    self._db.upsert_item(
                        platform="bilibili",
                        content_id=cid,
                        part_id="1",
                        source_type="collection",
                        priority=1,
                        title=f"Col {cid}",
                        url=f"https://www.bilibili.com/video/{cid}",
                        status="queued",
                        now=self._now,
                    )
                )
                iid = int(item["id"])
                self._item_chunks_total.setdefault(iid, 3)
                self._item_completed_chunks.setdefault(iid, 0)
                if item["status"] != "ready":
                    self._run(
                        self._db.enqueue_job(
                            item_id=iid,
                            stage="transcribe",
                            priority=1,
                            now=self._now,
                        )
                    )

    @rule(
        target=items,
        platform=st.sampled_from(PLATFORMS),
        cid=st.sampled_from(["vid_a", "vid_b", "vid_c", "vid_d"]),
        part_id=st.sampled_from([None, "", "  ", "1"]),
        is_share=st.booleans(),
        total_chunks=st.integers(min_value=1, max_value=4),
    )
    def ingest(
        self,
        platform: str,
        cid: str,
        part_id: str | None,
        is_share: bool,
        total_chunks: int,
    ) -> int:
        """Ingest a direct share (priority=0) or collection item (priority=1) with messy part_id (I6)."""
        self._baseline_only_cids.discard(cid)
        self._shared_or_incremental_cids.add(cid)
        priority = 0 if is_share else 1
        source_type = "share" if is_share else "collection"
        item = self._run(
            self._db.upsert_item(
                platform=platform,
                content_id=cid,
                part_id=part_id,
                source_type=source_type,
                priority=priority,
                title=f"Item {platform}:{cid}",
                url=f"https://example.com/{platform}/{cid}",
                status="queued",
                now=self._now,
            )
        )
        iid = int(item["id"])
        self._item_chunks_total.setdefault(iid, total_chunks)
        self._item_completed_chunks.setdefault(iid, 0)
        if item["status"] != "ready":
            self._run(
                self._db.enqueue_job(
                    item_id=iid,
                    stage="transcribe",
                    priority=priority,
                    now=self._now,
                )
            )
        return iid

    @rule()
    def claim(self) -> None:
        """Claim next due transcribe job (priority 0 strictly before priority 1)."""
        has_urgent = self._run(
            self._db.has_pending_urgent_job(stage="transcribe", now=self._now)
        )
        job = self._run(
            self._db.claim_next_job(stages=("transcribe",), lease_sec=30.0, now=self._now)
        )
        if job is None:
            return
        # Priority 0 must ALWAYS be claimed before priority 1 when urgent work is queued!
        if has_urgent:
            assert int(job["priority"]) == 0

        iid = int(job["item_id"])
        total = self._item_chunks_total.get(iid, 2)
        done = 0
        if job.get("checkpoint_json"):
            import json

            ckpt = json.loads(str(job["checkpoint_json"]))
            done = int(ckpt.get("next_chunk_index", 0))
            total = int(ckpt.get("total_chunks", total))
        self._handles.append(
            WorkerHandle(
                job_id=int(job["id"]),
                item_id=iid,
                priority=int(job["priority"]),
                lease_token=int(job["lease_token"]),
                chunks_done=done,
                total_chunks=total,
            )
        )

    @rule(idx=st.integers(min_value=0, max_value=10))
    def chunk(self, idx: int) -> None:
        """Advance one chunk and persist checkpoint fenced by lease_token (I8)."""
        if not self._handles:
            return
        handle = self._handles[idx % len(self._handles)]
        if handle.chunks_done >= handle.total_chunks:
            return

        db_job_before = self._run(self._db.get_job(handle.job_id))
        is_live_owner = (
            db_job_before is not None
            and db_job_before["state"] == "running"
            and int(db_job_before["lease_token"]) == handle.lease_token
        )

        next_done = handle.chunks_done + 1
        ckpt = {
            "next_chunk_index": next_done,
            "total_chunks": handle.total_chunks,
            "completed_segments": [
                {
                    "idx": k,
                    "start_ms": k * 20_000,
                    "end_ms": (k + 1) * 20_000,
                    "text": f"Chunk {k} text for item {handle.item_id}",
                }
                for k in range(next_done)
            ],
        }
        ok = self._run(
            self._db.update_job_checkpoint(
                handle.job_id,
                handle.lease_token,
                ckpt,
                lease_sec=30.0,
                now=self._now,
            )
        )
        if not is_live_owner:
            # I8: Zombie worker MUST be rejected!
            if ok:
                self._zombie_write_succeeded = True
            assert not ok
        else:
            assert ok
            handle.chunks_done = next_done
            self._item_completed_chunks[handle.item_id] = max(
                self._item_completed_chunks.get(handle.item_id, 0), next_done
            )

    @rule(idx=st.integers(min_value=0, max_value=10))
    def preempt(self, idx: int) -> None:
        """Yield a running priority=1 job at chunk boundary when an urgent share is pending."""
        candidates = [h for h in self._handles if h.priority == 1 and not h.crashed]
        if not candidates:
            return
        handle = candidates[idx % len(candidates)]
        if handle.chunks_done >= handle.total_chunks:
            return
        ckpt = {
            "next_chunk_index": handle.chunks_done,
            "total_chunks": handle.total_chunks,
            "completed_segments": [
                {
                    "idx": k,
                    "start_ms": k * 20_000,
                    "end_ms": (k + 1) * 20_000,
                    "text": f"Chunk {k} text for item {handle.item_id}",
                }
                for k in range(handle.chunks_done)
            ],
        }
        ok = self._run(
            self._db.requeue_job_for_preemption(
                handle.job_id,
                handle.lease_token,
                ckpt,
                next_run_at=self._now,
                now=self._now,
            )
        )
        if ok:
            # Keep handle around marked crashed=True so later rules can attempt zombie writebacks!
            handle.crashed = True

    @rule(idx=st.integers(min_value=0, max_value=10))
    def crash(self, idx: int) -> None:
        """Simulate a worker or process crash and run WAL stale-lease recovery."""
        if self._handles:
            handle = self._handles[idx % len(self._handles)]
            handle.crashed = True
        self._run(self._db.recover_stale_leases(now=self._now))

    @rule(delta=st.floats(min_value=1.0, max_value=90.0))
    def advance_time(self, delta: float) -> None:
        """Advance controllable clock to trigger lease expirations, retries, and sub TTLs."""
        self._now += delta
        self._run(self._db.recover_stale_leases(now=self._now))

    @rule(idx=st.integers(min_value=0, max_value=10))
    def complete(self, idx: int) -> None:
        """Attempt atomic completion (I7, I8, I10: only when 100% chunks done; zombies rejected)."""
        if not self._handles:
            return
        handle = self._handles[idx % len(self._handles)]
        # I10: Never emit item.ready before 100% chunks are completed!
        if handle.chunks_done < handle.total_chunks:
            return

        db_job_before = self._run(self._db.get_job(handle.job_id))
        is_live_owner = (
            db_job_before is not None
            and db_job_before["state"] == "running"
            and int(db_job_before["lease_token"]) == handle.lease_token
        )
        active_subs_before = {
            str(s["id"])
            for s in self._run(self._db.list_subscriptions(active_only=True, now=self._now))
        }
        item = self._run(self._db.get_item(handle.item_id))
        assert item is not None

        segments = [
            {
                "idx": k,
                "start_ms": k * 20_000,
                "end_ms": (k + 1) * 20_000,
                "text": f"Complete chunk {k} transcript for item {handle.item_id}",
            }
            for k in range(handle.total_chunks)
        ]
        full_text = "\n".join(str(s["text"]) for s in segments)
        event_id = f"evt_{uuid4().hex}"
        payload = build_item_ready_payload(
            event_id,
            {**item, "full_text": full_text, "transcript_source": "asr:sensevoice"},
            now=self._now,
        )

        try:
            res = self._run(
                self._db.complete_item_and_enqueue_outbox(
                    job_id=handle.job_id,
                    lease_token=handle.lease_token,
                    item_id=handle.item_id,
                    segments=segments,
                    full_text=full_text,
                    transcript_source="asr:sensevoice",
                    event_id=event_id,
                    payload_json=payload,
                    now=self._now,
                )
            )
        except LeaseConflictError:
            # Must happen whenever a stale/zombie worker attempts writeback!
            assert not is_live_owner
            return

        if not is_live_owner:
            self._zombie_write_succeeded = True
            pytest.fail("Zombie worker succeeded in complete_item_and_enqueue_outbox (I8 violated)")

        assert res["outbox_count"] == len(active_subs_before)
        self._ready_expected_subs[handle.item_id] = active_subs_before
        self._ready_event_ids[handle.item_id] = event_id
        self._handles.remove(handle)

    @rule(
        target=subscriptions,
        ttl_sec=st.floats(min_value=10.0, max_value=120_000.0),
    )
    def subscribe(self, ttl_sec: float) -> str:
        """Create or renew an MCP Events subscription (I3 post-lock now & <=24h clamp)."""
        self._sub_seq += 1
        sub_id = f"sub_{self._sub_seq}"
        url = f"https://callbacks.example.com/hook/{self._sub_seq}"
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
        url_enc = self._secrets.encrypt_field(url, aad=subscription_aad(sub_id, "callback_url"))
        sec_enc = self._secrets.encrypt_field(
            TEST_SECRET, aad=subscription_aad(sub_id, "signing_secret")
        )
        sub = self._run(
            self._db.create_or_renew_subscription(
                subscription_id=sub_id,
                key_id="key-primary",
                event_name="item.ready",
                target_digest=digest,
                callback_url_enc=url_enc,
                signing_secret_enc=sec_enc,
                ttl_sec=ttl_sec,
                now=None,
            )
        )
        # I3: Committed subscription strictly expires in the future and <= 24h!
        assert float(sub["expires_at"]) > float(sub["renewed_at"])
        assert float(sub["expires_at"]) - float(sub["renewed_at"]) <= 86_400.0 + 1e-6
        return str(sub["id"])

    @precondition(lambda self: self._sub_seq > 0)
    @rule(sub_id=subscriptions)
    def cancel(self, sub_id: str) -> None:
        """Unsubscribe and verify all live outbox rows for it are cancelled (I9)."""
        cancelled = self._run(self._db.cancel_subscription(sub_id, now=self._now))
        if cancelled:
            self._cancelled_or_retired_at[sub_id] = self._now

    @rule(status_code=st.sampled_from([200, 204, 410, 413, 503]))
    def deliver(self, status_code: int) -> None:
        """Run one outbox delivery tick and verify I9 (never sends to inactive sub)."""
        before_count = len(self._sender.deliveries)
        self._sender.status_mode = status_code
        # Snapshot active subscriptions RIGHT before tick at self._now.
        active_at_send = {
            str(s["id"]): float(s["expires_at"])
            for s in self._run(self._db.list_subscriptions(active_only=True, now=self._now))
        }
        self._run(self._delivery_worker.tick(now=self._now))

        for delivery in self._sender.deliveries[before_count:]:
            sid = str(delivery["subscription_id"])
            if sid not in active_at_send or active_at_send[sid] <= self._now:
                self._i9_violation = f"Delivered to inactive subscription {sid} at {self._now}"
            if sid in self._cancelled_or_retired_at:
                self._i9_violation = f"Delivered to previously cancelled/retired sub {sid}"
            if status_code == 410:
                self._cancelled_or_retired_at[sid] = self._now

    # ------------------------------------------------------------------
    # Global Invariants Verified After EVERY Rule Step (I1, I3, I4, I6-I10)
    # ------------------------------------------------------------------

    @invariant()
    def check_invariants_i1_to_i10(self) -> None:
        # I8: Zero zombie writes ever succeeded.
        assert not self._zombie_write_succeeded
        # I9: Zero deliveries to cancelled/expired/retired subscriptions.
        assert self._i9_violation is None, self._i9_violation

        all_items = self._run(self._db.list_items(limit=500))
        seen_keys: set[tuple[str, str, str]] = set()
        for item in all_items:
            # I1: Baseline-only items must NEVER appear in items table!
            if item["platform"] == "bilibili":
                assert item["content_id"] not in self._baseline_only_cids

            # I6: Non-null, non-empty part_id and strict uniqueness!
            assert isinstance(item["part_id"], str) and len(item["part_id"].strip()) > 0
            key = (str(item["platform"]), str(item["content_id"]), str(item["part_id"]))
            assert key not in seen_keys
            seen_keys.add(key)

            iid = int(item["id"])
            if item["status"] == "ready":
                # I10: Never ready before 100% chunks completed!
                assert self._item_completed_chunks.get(iid, 0) >= self._item_chunks_total.get(iid, 1)
                seg_count = self._run(self._db.count_segments(iid))
                assert seg_count == self._item_chunks_total.get(iid, seg_count)
                assert item["full_text"]

                # I7: Every subscription active at completion has an outbox row for this event!
                expected_subs = self._ready_expected_subs.get(iid, set())
                event_id = self._ready_event_ids.get(iid)
                if event_id is not None:
                    outbox_rows = self._run(self._db.get_outbox_rows(event_id=event_id))
                    actual_subs = {str(r["subscription_id"]) for r in outbox_rows}
                    assert actual_subs == expected_subs

        # I3: Every subscription in DB obeys expires_at > renewed_at and <= 24h TTL.
        all_subs = self._run(self._db.list_subscriptions(active_only=False))
        for sub in all_subs:
            assert float(sub["expires_at"]) > float(sub["renewed_at"])
            assert float(sub["expires_at"]) - float(sub["renewed_at"]) <= 86_400.0 + 1e-6

        # I9: Any cancelled subscription has ZERO pending/retrying/sending outbox rows!
        cancelled_ids = {str(s["id"]) for s in all_subs if s["cancelled_at"] is not None}
        if cancelled_ids:
            all_outbox = self._run(self._db.get_outbox_rows())
            for row in all_outbox:
                if str(row["subscription_id"]) in cancelled_ids:
                    assert row["state"] not in ("pending", "retrying", "sending")


TestLetDotWatchSQLiteStateMachine = LetDotWatchSQLiteStateMachine.TestCase
TestLetDotWatchSQLiteStateMachine.settings = settings(
    max_examples=25,
    stateful_step_count=30,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)


# ------------------------------------------------------------------
# Targeted Historical Bug & Local Pre-Filter Property Regressions
# ------------------------------------------------------------------


@given(
    title=st.text(max_size=120),
    full_text=st.text(max_size=300),
    duration_sec=st.one_of(st.none(), st.floats(min_value=0.0, max_value=3600.0, allow_nan=False)),
    is_duplicate=st.booleans(),
)
@settings(max_examples=100, deadline=None)
def test_direct_share_always_bypasses_local_prefilter(
    title: str,
    full_text: str,
    duration_sec: float | None,
    is_duplicate: bool,
) -> None:
    """SPEC §6.3: Direct user shares NEVER get filtered regardless of text, length, or ads."""
    decision = evaluate_prefilter(
        source_type="share",
        title=f"点击下方小黄车下单 私信领资料 {title}",
        full_text=full_text,
        duration_sec=duration_sec,
        is_duplicate=is_duplicate,
    )
    assert decision.passed is True
    assert decision.reason is None


@given(
    duration_sec=st.floats(min_value=15.1, max_value=600.0, allow_nan=False),
    noise=st.sampled_from(["", "   ", "[音乐] [BGM] #vlog @friend", "哈哈哈", "🎵🎶..."]),
)
@settings(max_examples=50, deadline=None)
def test_collection_bgm_shell_filtered_with_explicit_reason(
    duration_sec: float,
    noise: str,
) -> None:
    """SPEC §6.3: Background collection video > 15s with < 15 effective chars is filtered."""
    decision = evaluate_prefilter(
        source_type="collection",
        title="Pure BGM aesthetic clip",
        full_text=noise,
        duration_sec=duration_sec,
        content_kind="video",
    )
    assert decision.passed is False
    assert decision.reason is not None and decision.reason.startswith("bgm_only_shell:")


@pytest.mark.parametrize(
    "ad_text",
    [
        "评论区扣1免费领完整资料包，手慢无！",
        "想要教程的朋友私信我免费领取资料，限时福利！",
        "点击左下角小黄车立即下单，拍一发二全网最低价！",
        "加微vx: abc12345 领免费资料并进群咨询报价",
        "Comment 'GUIDE' and I'll DM you the free link right now!",
    ],
)
def test_collection_ad_and_dm_bait_filtered_but_share_passes(ad_text: str) -> None:
    col_decision = evaluate_prefilter(
        source_type="collection",
        title="促销",
        full_text=ad_text,
        duration_sec=30.0,
    )
    assert col_decision.passed is False
    assert col_decision.reason is not None and col_decision.reason.startswith("ad_template:")

    share_decision = evaluate_prefilter(
        source_type="share",
        title="促销",
        full_text=ad_text,
        duration_sec=30.0,
    )
    assert share_decision.passed is True


async def test_webhook_failure_never_corrupts_ready_item(
    db: Database, secret_store: SecretStore, manual_clock: Any
) -> None:
    """Regression for dtk worker/main.py:L543: failing webhook never rolls back ready item."""
    sub_id = "sub-fail-isolated"
    url = "https://callbacks.example.com/down"
    await db.create_or_renew_subscription(
        subscription_id=sub_id,
        key_id="k1",
        event_name="item.ready",
        target_digest=hashlib.sha256(url.encode()).hexdigest(),
        callback_url_enc=secret_store.encrypt_field(url, aad=subscription_aad(sub_id, "callback_url")),
        signing_secret_enc=secret_store.encrypt_field(
            TEST_SECRET, aad=subscription_aad(sub_id, "signing_secret")
        ),
        ttl_sec=3600.0,
    )
    item = await db.upsert_item(
        platform="youtube",
        content_id="dQw4w9WgXcQ",
        url="https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        source_type="share",
        priority=0,
    )
    await db.enqueue_job(item_id=int(item["id"]), stage="transcribe", priority=0)
    claimed = await db.claim_next_job(stages=("transcribe",))
    assert claimed is not None

    event_id = "evt_isolated_1"
    payload = build_item_ready_payload(
        event_id,
        {**item, "full_text": "Complete transcript text that must remain ready."},
        now=manual_clock(),
    )
    await db.complete_item_and_enqueue_outbox(
        job_id=int(claimed["id"]),
        lease_token=int(claimed["lease_token"]),
        item_id=int(item["id"]),
        segments=[{"idx": 0, "start_ms": 0, "end_ms": 5000, "text": "Complete transcript text that must remain ready."}],
        full_text="Complete transcript text that must remain ready.",
        transcript_source="asr:sensevoice",
        event_id=event_id,
        payload_json=payload,
    )

    failing_sender = _RecordingWebhookSender(status_mode=503)
    worker = OutboxDeliveryWorker(
        db,
        decrypt_field=secret_store.decrypt_field,
        sender=failing_sender,
        clock=manual_clock,
    )
    await worker.tick()

    saved_item = await db.get_item(int(item["id"]))
    assert saved_item is not None
    assert saved_item["status"] == "ready"
    assert saved_item["full_text"] == "Complete transcript text that must remain ready."
    outbox_rows = await db.get_outbox_rows(event_id=event_id)
    assert len(outbox_rows) == 1
    assert outbox_rows[0]["state"] == "retrying"
    assert outbox_rows[0]["http_status"] == 503
