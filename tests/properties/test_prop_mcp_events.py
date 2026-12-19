"""Hypothesis property tests for MCP Events, Standard Webhooks HMAC, I3, I9, 410 & 413.

Covers SPEC §6.2, §7, §8:
- I3: Single post-lock ``now`` eliminates ``dtk`` ``mcp_events.py:L149`` dead-on-arrival
  subscription counterexample; TTL strictly clamped <= 24h; AES-256-GCM AAD secrecy.
- I9: Zero post-unsubscribe, post-expiry, or post-key-revocation outbound deliveries across
  arbitrary subscribe/renew/enqueue/cancel/advance_time/deliver interleavings.
- Standard Webhooks signing: identical ``eventId`` (header + JSON) across retries, fresh
  timestamp & signature over the EXACT sent wire bytes; 6 bounded retries (15s -> 6h).
- HTTP 410 permanent retire: cancels all remaining pending/retrying deliveries immediately.
- HTTP 413 non-retryable payload error: fails immediately with zero retries.
- Synchronous ``verification`` challenge (``msg_verification_<hex>``) & SSRF/redirect blocking.
- Dynamic ``capabilities.events`` advertisement restricted strictly to keys with ``events`` scope.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import shutil
import tempfile
from pathlib import Path
from typing import Any

import httpx
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from let_dot_watch.app import create_app
from let_dot_watch.config import SecretStore, Settings
from let_dot_watch.db import Database, SubscriptionError
from let_dot_watch.mcp.delivery import (
    INLINE_FULL_TEXT_BYTES,
    MAX_PAYLOAD_BYTES,
    RETRY_SECONDS,
    CallbackError,
    HttpWebhookSender,
    OutboxDeliveryWorker,
    build_item_ready_payload,
    serialize_payload,
    sign_webhook_payload,
    subscription_aad,
    verify_webhook_signature,
)
from let_dot_watch.mcp.events import (
    MAX_TTL_MS,
    EventsService,
    verify_webhook_endpoint,
)
from let_dot_watch.mcp.server import ApiKeyPrincipal

VALID_SECRET = "whsec_" + base64.b64encode(b"V" * 32).decode("ascii")


class _Clock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now


class _WireCapturingSender:
    """Signs using real Standard Webhooks logic and records exact wire bytes & headers."""

    def __init__(self, responder: Any) -> None:
        self._responder = responder
        self.requests: list[dict[str, Any]] = []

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
        raw_body = payload if isinstance(payload, bytes) else serialize_payload(payload)
        ts = 1_700_000_000 if now_ts is None else int(now_ts)
        sig = sign_webhook_payload(webhook_id, ts, raw_body, secret)
        record = {
            "url": url,
            "subscription_id": subscription_id,
            "webhook_id": webhook_id,
            "timestamp": str(ts),
            "signature": sig,
            "raw_body": raw_body,
            "secret": secret,
            "read_challenge": read_challenge,
        }
        self.requests.append(record)
        result: tuple[int, bytes] = await self._responder(record)
        return result


# ------------------------------------------------------------------
# 1. Standard Webhooks Signature & <= 256 KiB Payload Builder Properties
# ------------------------------------------------------------------


@given(
    title=st.text(min_size=0, max_size=500),
    full_text=st.text(min_size=0, max_size=25_000),
    platform=st.sampled_from(["youtube", "bilibili", "xhs", "douyin"]),
)
@settings(max_examples=40, deadline=None)
def test_prop_item_ready_payload_budget_and_inline_rule(
    title: str, full_text: str, platform: str
) -> None:
    """Every item.ready payload is <= 256 KiB and follows the 16 KiB full-vs-excerpt rule."""
    payload = build_item_ready_payload(
        "evt_prop_1",
        {
            "id": 42,
            "platform": platform,
            "content_id": "abc123",
            "part_id": "1",
            "content_kind": "video",
            "source_type": "share",
            "priority": 0,
            "title": title,
            "author": "Author",
            "url": f"https://example.com/{platform}/abc123",
            "duration_sec": 120.0,
            "transcript_source": "asr:sensevoice",
            "full_text": full_text,
        },
        now=1_700_000_000.0,
    )
    raw = serialize_payload(payload)
    assert len(raw) <= MAX_PAYLOAD_BYTES
    assert payload["name"] == "item.ready"
    assert payload["eventId"] == "evt_prop_1"
    assert payload["data"]["transcript_complete"] is True
    assert "guidance" in payload["data"]
    assert "untrusted" in payload["data"]["guidance"].lower()
    assert "save_evaluation" not in payload["data"]["guidance"]
    assert "evaluation_instructions" not in payload["data"]

    if len(full_text.encode("utf-8")) <= INLINE_FULL_TEXT_BYTES:
        assert payload["data"]["text_mode"] == "full"
        assert payload["data"]["text"] == full_text
        assert payload["data"]["truncated"] is False
    else:
        assert payload["data"]["text_mode"] == "excerpt"
        assert payload["data"]["truncated"] is True
        assert "excerpt_head" in payload["data"] and "excerpt_tail" in payload["data"]


@given(
    raw_key=st.binary(min_size=24, max_size=64),
    body_text=st.text(min_size=1, max_size=4000),
    ts=st.integers(min_value=1_600_000_000, max_value=2_000_000_000),
)
@settings(max_examples=60, deadline=None)
def test_prop_standard_webhooks_signature_exact_bytes(
    raw_key: bytes, body_text: str, ts: int
) -> None:
    """HMAC signature matches exact wire bytes and rejects any single-byte tamper."""
    secret = "whsec_" + base64.b64encode(raw_key).decode("ascii")
    raw_body = json.dumps({"msg": body_text}, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )
    wid = "evt_" + secrets.token_hex(8)
    sig = sign_webhook_payload(wid, ts, raw_body, secret)

    assert sig.startswith("v1,")
    assert verify_webhook_signature(wid, ts, raw_body, sig, secret) is True
    # Any tamper to bytes, id, or timestamp MUST fail verification.
    assert verify_webhook_signature(wid, ts + 1, raw_body, sig, secret) is False
    assert verify_webhook_signature(wid + "x", ts, raw_body, sig, secret) is False
    mutated = raw_body[:-1] + bytes([raw_body[-1] ^ 0x01])
    assert verify_webhook_signature(wid, ts, mutated, sig, secret) is False


# ------------------------------------------------------------------
# 2. Invariant I3: Post-Lock Single `now` & TTL Clamp <= 24h
# ------------------------------------------------------------------


@given(
    ttl_ms=st.integers(min_value=1, max_value=10 * MAX_TTL_MS),
    lock_wait_sec=st.floats(min_value=0.0, max_value=300.0),
    key_ttl_before_lock=st.floats(min_value=-10.0, max_value=600.0),
)
@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
def test_prop_i3_post_lock_now_eliminates_dtk_counterexample(
    ttl_ms: int,
    lock_wait_sec: float,
    key_ttl_before_lock: float,
) -> None:
    """Invariant I3: Even if key expires during lock wait (dtk L149), never commit expired sub."""

    async def _scenario() -> None:
        tmpdir = Path(tempfile.mkdtemp(prefix="ldw_i3_"))
        try:
            clock = _Clock(1_700_000_000.0)
            key_expires_at = clock.now + key_ttl_before_lock
            secrets_store = SecretStore(tmpdir / "secrets")
            secrets_store.ensure_keys()
            db = Database(tmpdir / "let-dot-watch.db", read_pool_size=1, clock=clock)
            await db.init()
            try:
                async def _ok_challenge(rec: dict[str, Any]) -> tuple[int, bytes]:
                    # Simulate lock/network wait advancing wall clock BEFORE DB write tx!
                    clock.advance(lock_wait_sec)
                    parsed = json.loads(rec["raw_body"].decode("utf-8"))
                    assert rec["webhook_id"].startswith("msg_verification_")
                    assert verify_webhook_signature(
                        rec["webhook_id"],
                        rec["timestamp"],
                        rec["raw_body"],
                        rec["signature"],
                        rec["secret"],
                    )
                    return 200, json.dumps({"challenge": parsed["challenge"]}).encode("utf-8")

                sender = _WireCapturingSender(_ok_challenge)
                svc = EventsService(
                    db,
                    encrypt_field=secrets_store.encrypt_field,
                    sender=sender,
                    clock=clock,
                )
                url = "https://callbacks.example.com/dot-hook"
                if key_expires_at <= clock.now + lock_wait_sec:
                    with pytest.raises(SubscriptionError):
                        await svc.subscribe(
                            key_id="k-expiring",
                            url=url,
                            secret=VALID_SECRET,
                            ttl_ms=ttl_ms,
                            key_expires_at=key_expires_at,
                        )
                    assert await db.list_subscriptions(active_only=False) == []
                else:
                    res = await svc.subscribe(
                        key_id="k-expiring",
                        url=url,
                        secret=VALID_SECRET,
                        ttl_ms=ttl_ms,
                        key_expires_at=key_expires_at,
                    )
                    sub = await db.get_active_subscription(res["id"], now=clock.now)
                    assert sub is not None
                    # I3: strictly positive remaining lifetime at post-lock commit time!
                    assert float(sub["expires_at"]) > float(sub["renewed_at"])
                    assert float(sub["expires_at"]) <= float(sub["renewed_at"]) + 86_400.0 + 1e-6
                    assert float(sub["expires_at"]) <= key_expires_at + 1e-6
                    # Secrets are encrypted at rest (no plaintext leak!).
                    assert b"dot-hook" not in bytes(sub["callback_url_enc"])
                    assert VALID_SECRET.encode("ascii") not in bytes(sub["signing_secret_enc"])
                    assert (
                        secrets_store.decrypt_field(
                            bytes(sub["callback_url_enc"]),
                            aad=subscription_aad(res["id"], "callback_url"),
                        )
                        == url
                    )
            finally:
                await db.close()
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    asyncio.run(_scenario())


# ------------------------------------------------------------------
# 3. Retries: Identical eventId + Fresh Timestamp/Signature + 6 Bounded Retries
# ------------------------------------------------------------------


@given(retry_status=st.sampled_from([408, 429, 500, 502, 503, 504]))
@settings(max_examples=12, deadline=None)
def test_prop_retries_preserve_event_id_refresh_signature_and_bound_to_6(
    retry_status: int,
) -> None:
    """408/429/5xx execute 6 bounded retries (15s->6h) with identical eventId & fresh HMAC."""

    async def _scenario() -> None:
        tmpdir = Path(tempfile.mkdtemp(prefix="ldw_retry_"))
        try:
            clock = _Clock(1_700_000_000.0)
            secrets_store = SecretStore(tmpdir / "secrets")
            secrets_store.ensure_keys()
            db = Database(tmpdir / "let-dot-watch.db", read_pool_size=1, clock=clock)
            await db.init()
            try:
                sub_id = "sub-retry-1"
                url = "https://callbacks.example.com/retry"
                await db.create_or_renew_subscription(
                    subscription_id=sub_id,
                    key_id="k1",
                    event_name="item.ready",
                    target_digest=hashlib.sha256(url.encode()).hexdigest(),
                    callback_url_enc=secrets_store.encrypt_field(
                        url, aad=subscription_aad(sub_id, "callback_url")
                    ),
                    signing_secret_enc=secrets_store.encrypt_field(
                        VALID_SECRET, aad=subscription_aad(sub_id, "signing_secret")
                    ),
                    ttl_sec=86_400.0,
                )
                item = await db.upsert_item(
                    platform="bilibili",
                    content_id="BV1xx411c7mD",
                    url="https://www.bilibili.com/video/BV1xx411c7mD",
                )
                await db.enqueue_job(item_id=int(item["id"]), stage="extract", priority=0)
                job = await db.claim_next_job(stages=("extract",))
                assert job is not None

                event_id = "evt_stable_retry_id"
                payload = build_item_ready_payload(
                    event_id,
                    {**item, "full_text": "完整转写内容测试重试签名"},
                    now=clock.now,
                )
                await db.complete_item_and_enqueue_outbox(
                    job_id=int(job["id"]),
                    lease_token=int(job["lease_token"]),
                    item_id=int(item["id"]),
                    segments=[{"idx": 0, "start_ms": 0, "end_ms": 1000, "text": "完整转写内容测试重试签名"}],
                    full_text="完整转写内容测试重试签名",
                    transcript_source="subtitle:zh",
                    event_id=event_id,
                    payload_json=payload,
                )

                async def _always_retryable(_rec: dict[str, Any]) -> tuple[int, bytes]:
                    return retry_status, b"transient"

                sender = _WireCapturingSender(_always_retryable)
                worker = OutboxDeliveryWorker(
                    db,
                    decrypt_field=secrets_store.decrypt_field,
                    sender=sender,
                    clock=clock,
                )

                # Initial attempt + 6 bounded retries = 7 total attempts.
                expected_delays = list(RETRY_SECONDS)
                for attempt_idx in range(len(RETRY_SECONDS) + 1):
                    claimed = await worker.tick()
                    assert claimed == 1
                    row = (await db.get_outbox_rows(event_id=event_id))[0]
                    if attempt_idx < len(RETRY_SECONDS):
                        assert row["state"] == "retrying"
                        delay = float(row["next_attempt_at"]) - clock.now
                        assert abs(delay - expected_delays[attempt_idx]) < 1e-6
                        clock.advance(expected_delays[attempt_idx] + 1.0)
                    else:
                        assert row["state"] == "failed"

                # Advancing another 10 hours MUST NOT trigger any 8th attempt!
                clock.advance(36_000.0)
                assert await worker.tick() == 0
                assert len(sender.requests) == len(RETRY_SECONDS) + 1

                # Every single attempt carried the IDENTICAL eventId + valid HMAC over exact bytes
                # with strictly increasing timestamps!
                assert all(r["webhook_id"] == event_id for r in sender.requests)
                timestamps = [int(r["timestamp"]) for r in sender.requests]
                assert timestamps == sorted(set(timestamps))
                for req in sender.requests:
                    body_json = json.loads(req["raw_body"].decode("utf-8"))
                    assert body_json["eventId"] == event_id
                    assert verify_webhook_signature(
                        req["webhook_id"],
                        req["timestamp"],
                        req["raw_body"],
                        req["signature"],
                        VALID_SECRET,
                    )
            finally:
                await db.close()
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    asyncio.run(_scenario())


# ------------------------------------------------------------------
# 4. HTTP 410 Permanent Retire & HTTP 413 Non-Retryable
# ------------------------------------------------------------------


@given(pending_count=st.integers(min_value=2, max_value=8))
@settings(max_examples=15, deadline=None)
def test_prop_410_retires_subscription_and_cancels_all_remaining_rows(
    pending_count: int,
) -> None:
    """HTTP 410 permanently retires subscription and cancels ALL remaining queued events."""

    async def _scenario() -> None:
        tmpdir = Path(tempfile.mkdtemp(prefix="ldw_410_"))
        try:
            clock = _Clock(1_700_000_000.0)
            secrets_store = SecretStore(tmpdir / "secrets")
            secrets_store.ensure_keys()
            db = Database(tmpdir / "let-dot-watch.db", read_pool_size=1, clock=clock)
            await db.init()
            try:
                sub_id = "sub-410"
                url = "https://callbacks.example.com/gone"
                await db.create_or_renew_subscription(
                    subscription_id=sub_id,
                    key_id="k1",
                    event_name="item.ready",
                    target_digest=hashlib.sha256(url.encode()).hexdigest(),
                    callback_url_enc=secrets_store.encrypt_field(
                        url, aad=subscription_aad(sub_id, "callback_url")
                    ),
                    signing_secret_enc=secrets_store.encrypt_field(
                        VALID_SECRET, aad=subscription_aad(sub_id, "signing_secret")
                    ),
                    ttl_sec=3600.0,
                )
                for idx in range(pending_count):
                    item = await db.upsert_item(
                        platform="xhs",
                        content_id=f"note_{idx}",
                        url=f"https://www.xiaohongshu.com/explore/note_{idx}",
                    )
                    await db.enqueue_job(item_id=int(item["id"]), stage="extract", priority=0)
                    job = await db.claim_next_job(stages=("extract",))
                    assert job is not None
                    eid = f"evt_410_{idx}"
                    await db.complete_item_and_enqueue_outbox(
                        job_id=int(job["id"]),
                        lease_token=int(job["lease_token"]),
                        item_id=int(item["id"]),
                        segments=[{"idx": 0, "start_ms": 0, "end_ms": 0, "text": f"Note {idx}"}],
                        full_text=f"Note {idx}",
                        transcript_source="platform_note",
                        event_id=eid,
                        payload_json=build_item_ready_payload(
                            eid, {**item, "full_text": f"Note {idx}"}, now=clock.now
                        ),
                    )

                async def _return_410(_rec: dict[str, Any]) -> tuple[int, bytes]:
                    return 410, b"Gone"

                sender = _WireCapturingSender(_return_410)
                # batch_size=1 ensures first 410 cancels all N-1 remaining pending rows immediately!
                worker = OutboxDeliveryWorker(
                    db,
                    decrypt_field=secrets_store.decrypt_field,
                    sender=sender,
                    clock=clock,
                    batch_size=1,
                    concurrency=1,
                )
                assert await worker.tick() == 1
                assert len(sender.requests) == 1
                assert await db.get_active_subscription(sub_id, now=clock.now) is None

                rows = await db.get_outbox_rows(subscription_id=sub_id)
                assert len(rows) == pending_count
                assert all(r["state"] == "cancelled" for r in rows)

                # Subsequent ticks send ZERO additional requests!
                clock.advance(60.0)
                assert await worker.tick() == 0
                assert len(sender.requests) == 1
            finally:
                await db.close()
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    asyncio.run(_scenario())


async def test_413_payload_too_large_is_non_retryable(
    db: Database, secret_store: SecretStore, manual_clock: Any
) -> None:
    """HTTP 413 marks delivery failed immediately with zero retries."""
    sub_id = "sub-413"
    url = "https://callbacks.example.com/small-limit"
    await db.create_or_renew_subscription(
        subscription_id=sub_id,
        key_id="k1",
        event_name="item.ready",
        target_digest=hashlib.sha256(url.encode()).hexdigest(),
        callback_url_enc=secret_store.encrypt_field(url, aad=subscription_aad(sub_id, "callback_url")),
        signing_secret_enc=secret_store.encrypt_field(
            VALID_SECRET, aad=subscription_aad(sub_id, "signing_secret")
        ),
        ttl_sec=3600.0,
    )
    item = await db.upsert_item(
        platform="douyin",
        content_id="7100000000000000001",
        url="https://www.douyin.com/video/7100000000000000001",
    )
    await db.enqueue_job(item_id=int(item["id"]), stage="extract", priority=0)
    job = await db.claim_next_job(stages=("extract",))
    assert job is not None
    eid = "evt_413_1"
    await db.complete_item_and_enqueue_outbox(
        job_id=int(job["id"]),
        lease_token=int(job["lease_token"]),
        item_id=int(item["id"]),
        segments=[{"idx": 0, "start_ms": 0, "end_ms": 1000, "text": "Payload"}],
        full_text="Payload",
        transcript_source="platform_article",
        event_id=eid,
        payload_json=build_item_ready_payload(eid, {**item, "full_text": "Payload"}),
    )

    async def _return_413(_rec: dict[str, Any]) -> tuple[int, bytes]:
        return 413, b"Payload Too Large"

    sender = _WireCapturingSender(_return_413)
    worker = OutboxDeliveryWorker(
        db,
        decrypt_field=secret_store.decrypt_field,
        sender=sender,
        clock=manual_clock,
    )
    assert await worker.tick() == 1
    row = (await db.get_outbox_rows(event_id=eid))[0]
    assert row["state"] == "failed"
    assert row["http_status"] == 413
    assert row["attempts"] == 1

    # Advancing 24 hours triggers ZERO retries!
    manual_clock.advance(86_400.0)
    assert await worker.tick() == 0
    assert len(sender.requests) == 1


# ------------------------------------------------------------------
# 5. Invariant I9: Send-Time Interleaving (Unsubscribe / Expiry / Key Revocation)
# ------------------------------------------------------------------


@pytest.mark.parametrize("reason", ["unsubscribe", "expire", "key_revoked"])
async def test_i9_zero_post_cancel_or_expiry_delivery_even_after_claim(
    db: Database,
    secret_store: SecretStore,
    manual_clock: Any,
    reason: str,
) -> None:
    """Even if a row was already claimed into 'sending', I9 blocks send if inactive at send time."""
    sub_id = f"sub-i9-{reason}"
    url = f"https://callbacks.example.com/{reason}"
    await db.create_or_renew_subscription(
        subscription_id=sub_id,
        key_id="k-live",
        event_name="item.ready",
        target_digest=hashlib.sha256(url.encode()).hexdigest(),
        callback_url_enc=secret_store.encrypt_field(url, aad=subscription_aad(sub_id, "callback_url")),
        signing_secret_enc=secret_store.encrypt_field(
            VALID_SECRET, aad=subscription_aad(sub_id, "signing_secret")
        ),
        ttl_sec=60.0,
    )
    item = await db.upsert_item(
        platform="youtube",
        content_id=f"vid_{reason}",
        url=f"https://www.youtube.com/watch?v=vid_{reason}",
    )
    await db.enqueue_job(item_id=int(item["id"]), stage="extract", priority=0)
    job = await db.claim_next_job(stages=("extract",))
    assert job is not None
    eid = f"evt_i9_{reason}"
    await db.complete_item_and_enqueue_outbox(
        job_id=int(job["id"]),
        lease_token=int(job["lease_token"]),
        item_id=int(item["id"]),
        segments=[{"idx": 0, "start_ms": 0, "end_ms": 1000, "text": "Content"}],
        full_text="Content",
        transcript_source="subtitle:en",
        event_id=eid,
        payload_json=build_item_ready_payload(eid, {**item, "full_text": "Content"}),
    )

    # Claim row BEFORE cancellation/expiry occurs!
    claimed_rows = await db.claim_outbox_batch(limit=10, lease_sec=120.0, now=manual_clock())
    assert len(claimed_rows) == 1

    revoked_keys: set[str] = set()
    if reason == "unsubscribe":
        await db.cancel_subscription(sub_id, now=manual_clock())
    elif reason == "expire":
        manual_clock.advance(61.0)  # Past 60s sub TTL, still within 120s lease!
    elif reason == "key_revoked":
        revoked_keys.add("k-live")

    async def _should_never_run(_rec: dict[str, Any]) -> tuple[int, bytes]:
        raise AssertionError("I9 VIOLATED: HTTP send occurred for inactive subscription!")

    sender = _WireCapturingSender(_should_never_run)
    worker = OutboxDeliveryWorker(
        db,
        decrypt_field=secret_store.decrypt_field,
        sender=sender,
        clock=manual_clock,
        is_key_active=lambda kid, _t: kid not in revoked_keys,
    )
    await worker._deliver_row(claimed_rows[0])

    assert sender.requests == []
    row = (await db.get_outbox_rows(event_id=eid))[0]
    assert row["state"] == "cancelled"


# ------------------------------------------------------------------
# 6. Verification Challenge & SSRF / Redirect Guard
# ------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://callbacks.example.com/hook",
        "https://127.0.0.1/hook",
        "https://127-0-0-1.sslip.io/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://[::ffff:127.0.0.1]/hook",
        "https://callbacks.example.com/hook#frag",
        "https://user:pass@callbacks.example.com/hook",
    ],
)
async def test_webhook_sender_blocks_ssrf_and_invalid_urls(bad_url: str) -> None:
    sender = HttpWebhookSender()
    with pytest.raises(CallbackError):
        await sender.send_signed(bad_url, "sub-1", "evt-1", {"ok": True}, VALID_SECRET)


async def test_webhook_sender_blocks_302_redirect_and_pins_dns_sni() -> None:
    seen_requests: list[httpx.Request] = []

    def _redirect_handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        return httpx.Response(302, headers={"Location": "https://127.0.0.1/internal"})

    async def _public_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    sender = HttpWebhookSender(
        resolver=_public_resolver,
        transport_factory=lambda: httpx.MockTransport(_redirect_handler),
    )
    with pytest.raises(CallbackError) as exc_info:
        await sender.send_signed(
            "https://hooks.example.com/events",
            "sub-1",
            "evt-1",
            {"hello": "world"},
            VALID_SECRET,
        )
    assert exc_info.value.reason == "redirect"
    assert exc_info.value.retryable is False
    assert len(seen_requests) == 1
    req = seen_requests[0]
    assert req.url.host == "93.184.216.34"
    assert req.headers["Host"] == "hooks.example.com"
    assert req.extensions.get("sni_hostname") == "hooks.example.com"


async def test_verification_challenge_requires_exact_echo() -> None:
    async def _wrong_echo(_rec: dict[str, Any]) -> tuple[int, bytes]:
        return 200, b'{"challenge":"wrong"}'

    sender = _WireCapturingSender(_wrong_echo)
    with pytest.raises(CallbackError) as exc_info:
        await verify_webhook_endpoint(
            sender, "https://hooks.example.com/cb", VALID_SECRET, "sub-test"
        )
    assert exc_info.value.reason == "challenge_failed"


# ------------------------------------------------------------------
# 7. Dynamic Capabilities Advertisement (Events Permission Isolation)
# ------------------------------------------------------------------


async def test_dynamic_events_capability_only_for_permitted_keys(tmp_path: Path) -> None:
    """Only keys with 'events' permission see capabilities.events and can call events/*."""
    cfg = Settings(
        data_dir=tmp_path / "data",
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    readonly_key = "let_dot_watch_mcp_readonly_no_events_key"
    app = create_app(
        cfg,
        extra_mcp_keys={
            readonly_key: ApiKeyPrincipal(
                key_id="readonly-key",
                permissions=frozenset({"read"}),
            )
        },
        start_pipeline=False,
    )
    primary_key = app.state.secret_store.get_mcp_key()

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            init_params = {
                "protocolVersion": "2025-06-18",
                "clientInfo": {"name": "dot-test", "version": "1.0"},
                "capabilities": {},
            }

            # Primary key WITH events permission gets capabilities.events == {}
            r_init_ok = await client.post(
                "/mcp/",
                headers={"Authorization": f"Bearer {primary_key}", "Accept": "application/json"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": init_params},
            )
            assert r_init_ok.status_code == 200, r_init_ok.text
            assert r_init_ok.json()["result"]["capabilities"].get("events") == {}

            r_list_ok = await client.post(
                "/mcp/",
                headers={"Authorization": f"Bearer {primary_key}", "Accept": "application/json"},
                json={"jsonrpc": "2.0", "id": 2, "method": "events/list", "params": {}},
            )
            assert r_list_ok.status_code == 200
            assert r_list_ok.json()["result"]["events"][0]["name"] == "item.ready"

            # Read-only key WITHOUT events permission MUST NOT see capabilities.events and gets -32003
            r_init_ro = await client.post(
                "/mcp/",
                headers={"Authorization": f"Bearer {readonly_key}", "Accept": "application/json"},
                json={"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": init_params},
            )
            assert r_init_ro.status_code == 200
            assert "events" not in r_init_ro.json()["result"]["capabilities"]

            r_list_ro = await client.post(
                "/mcp/",
                headers={"Authorization": f"Bearer {readonly_key}", "Accept": "application/json"},
                json={"jsonrpc": "2.0", "id": 4, "method": "events/list", "params": {}},
            )
            assert r_list_ro.status_code == 200
            assert r_list_ro.json()["error"]["code"] == -32003


async def test_renewal_expiry_during_verification_and_pre_tx_race_no_pk_collision(
    tmp_path: Path,
) -> None:
    """Regression (#28-2): expiring during verification or before BEGIN IMMEDIATE never collides on PK."""
    clock = _Clock(1_700_000_000.0)
    secrets_store = SecretStore(tmp_path / "secrets")
    secrets_store.ensure_keys()
    db = Database(tmp_path / "let-dot-watch.db", read_pool_size=1, clock=clock)
    await db.init()
    try:
        url = "https://callbacks.example.com/renew-race"
        advance_on_challenge = 0.0

        async def _challenge_responder(rec: dict[str, Any]) -> tuple[int, bytes]:
            if advance_on_challenge > 0:
                clock.advance(advance_on_challenge)
            parsed = json.loads(rec["raw_body"].decode("utf-8"))
            return 200, json.dumps({"challenge": parsed["challenge"]}).encode("utf-8")

        sender = _WireCapturingSender(_challenge_responder)
        svc = EventsService(
            db,
            encrypt_field=secrets_store.encrypt_field,
            sender=sender,
            clock=clock,
        )

        # (a) Initial subscribe with 30s TTL; renewal expires mid-verification (clock + 60s).
        first = await svc.subscribe(
            key_id="k1", url=url, secret=VALID_SECRET, ttl_ms=30_000
        )
        advance_on_challenge = 60.0
        second = await svc.subscribe(
            key_id="k1", url=url, secret=VALID_SECRET, ttl_ms=30_000
        )
        assert second["id"] != first["id"]
        sub2 = await db.get_active_subscription(second["id"], now=clock.now)
        assert sub2 is not None
        assert (
            secrets_store.decrypt_field(
                bytes(sub2["callback_url_enc"]),
                aad=subscription_aad(second["id"], "callback_url"),
            )
            == url
        )
        assert (
            secrets_store.decrypt_field(
                bytes(sub2["signing_secret_enc"]),
                aad=subscription_aad(second["id"], "signing_secret"),
            )
            == VALID_SECRET
        )

        # (b) Narrow race: subscription expires right between _find_active_subscription_id and BEGIN IMMEDIATE!
        advance_on_challenge = 0.0
        original_create = db.create_or_renew_subscription
        tripped = False

        async def _advance_before_tx(*args: Any, **kwargs: Any) -> dict[str, Any]:
            nonlocal tripped
            if not tripped:
                tripped = True
                clock.advance(60.0)  # Expire sub2 right before BEGIN IMMEDIATE!
            return await original_create(*args, **kwargs)

        db.create_or_renew_subscription = _advance_before_tx  # type: ignore[method-assign]
        third = await svc.subscribe(
            key_id="k1", url=url, secret=VALID_SECRET, ttl_ms=60_000
        )
        assert tripped is True
        assert third["id"] != second["id"]
        sub3 = await db.get_active_subscription(third["id"], now=clock.now)
        assert sub3 is not None
        assert (
            secrets_store.decrypt_field(
                bytes(sub3["callback_url_enc"]),
                aad=subscription_aad(third["id"], "callback_url"),
            )
            == url
        )
    finally:
        await db.close()


async def test_mcp_2026_07_28_events_subscribe_and_unsubscribe_with_meta_null_args_and_extra_fields(
    tmp_path: Path,
) -> None:
    """Regression (#81): MCP 2026-07-28 _meta, null arguments/ttlMs, and extra fields succeed."""
    async def _ok_challenge(rec: dict[str, Any]) -> tuple[int, bytes]:
        parsed = json.loads(rec["raw_body"].decode("utf-8"))
        return 200, json.dumps({"challenge": parsed["challenge"]}).encode("utf-8")

    sender = _WireCapturingSender(_ok_challenge)
    cfg = Settings(
        data_dir=tmp_path / "data",
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    app = create_app(cfg, webhook_sender=sender, start_pipeline=False)
    mcp_key = app.state.secret_store.get_mcp_key()
    version = "2026-07-28"
    meta_block = {
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": {},
        "progressToken": "prog-1",
    }

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            async def _modern_rpc(method: str, params: dict[str, Any], req_id: int = 1) -> httpx.Response:
                return await client.post(
                    "/mcp/",
                    headers={
                        "X-API-Key": mcp_key,
                        "Accept": "application/json",
                        "Mcp-Protocol-Version": version,
                        "Mcp-Method": method,
                    },
                    json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
                )

            # 1. server/discover advertises capabilities.events == {}
            disc = await _modern_rpc("server/discover", {"_meta": meta_block}, req_id=1)
            assert disc.status_code == 200, disc.text
            assert disc.json()["result"]["capabilities"]["events"] == {}

            # 2. events/subscribe with _meta, arguments=null, ttlMs=null, cursor="", extra delivery/top keys
            sub_resp = await _modern_rpc(
                "events/subscribe",
                {
                    "_meta": meta_block,
                    "name": "item.ready",
                    "arguments": None,
                    "delivery": {
                        "mode": "webhook",
                        "url": "https://api.openai.com/v1/mcp/webhooks/test",
                        "secret": VALID_SECRET,
                        "retryPolicy": "standard",
                    },
                    "ttlMs": None,
                    "cursor": "",
                    "forwardCompatField": {"nested": True},
                },
                req_id=2,
            )
            assert sub_resp.status_code == 200, sub_resp.text
            sub_body = sub_resp.json()
            assert "result" in sub_body, sub_body
            sub_id = sub_body["result"]["id"]
            assert len(sender.requests) == 1

            # 3. events/subscribe with extra fields inside arguments also succeeds
            renew_resp = await _modern_rpc(
                "events/subscribe",
                {
                    "_meta": meta_block,
                    "name": "item.ready",
                    "arguments": {"futureHint": "all"},
                    "delivery": {
                        "mode": "webhook",
                        "url": "https://api.openai.com/v1/mcp/webhooks/test",
                        "secret": VALID_SECRET,
                    },
                    "ttlMs": 3_600_000,
                    "cursor": None,
                },
                req_id=3,
            )
            assert renew_resp.status_code == 200, renew_resp.text
            assert renew_resp.json()["result"]["id"] == sub_id

            # 4. events/unsubscribe with _meta, arguments=null, cursor=""
            unsub_resp = await _modern_rpc(
                "events/unsubscribe",
                {
                    "_meta": meta_block,
                    "name": "item.ready",
                    "arguments": None,
                    "delivery": {
                        "mode": "webhook",
                        "url": "https://api.openai.com/v1/mcp/webhooks/test",
                    },
                    "cursor": "",
                },
                req_id=4,
            )
            assert unsub_resp.status_code == 200, unsub_resp.text
            assert "result" in unsub_resp.json()
            assert "error" not in unsub_resp.json()
            assert await app.state.db.get_active_subscription(sub_id) is None

            # 5. Strict validation STILL rejects bad name, missing secret, bool ttlMs, bad whsec_, SSRF URL
            bad_cases: list[tuple[dict[str, Any], int]] = [
                (
                    {
                        "_meta": meta_block,
                        "name": "wrong.event",
                        "delivery": {
                            "mode": "webhook",
                            "url": "https://api.openai.com/v1/hook",
                            "secret": VALID_SECRET,
                        },
                    },
                    -32602,
                ),
                (
                    {
                        "_meta": meta_block,
                        "name": "item.ready",
                        "delivery": {
                            "mode": "webhook",
                            "url": "https://api.openai.com/v1/hook",
                        },
                    },
                    -32602,
                ),
                (
                    {
                        "_meta": meta_block,
                        "name": "item.ready",
                        "delivery": {
                            "mode": "webhook",
                            "url": "https://api.openai.com/v1/hook",
                            "secret": VALID_SECRET,
                        },
                        "ttlMs": True,
                    },
                    -32602,
                ),
                (
                    {
                        "_meta": meta_block,
                        "name": "item.ready",
                        "delivery": {
                            "mode": "webhook",
                            "url": "https://api.openai.com/v1/hook",
                            "secret": "not_a_whsec_secret",
                        },
                    },
                    -32602,
                ),
                (
                    {
                        "_meta": meta_block,
                        "name": "item.ready",
                        "delivery": {
                            "mode": "webhook",
                            "url": "https://127.0.0.1/hook",
                            "secret": VALID_SECRET,
                        },
                    },
                    -32015,
                ),
            ]
            for idx, (bad_params, expected_code) in enumerate(bad_cases, start=10):
                resp = await _modern_rpc("events/subscribe", bad_params, req_id=idx)
                body = resp.json()
                assert body["error"]["code"] == expected_code, (bad_params, body)
                assert VALID_SECRET not in resp.text


async def test_webhook_sender_fake_ip_opt_in_and_default_block() -> None:
    """Regression (#80/#81): HttpWebhookSender blocks 198.18.x.x by default, allows HTTPS DNS when opted in."""
    seen: list[httpx.Request] = []

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    async def _fake_ip_resolver(_host: str, _port: int) -> list[str]:
        return ["198.18.0.6"]

    # Default allow_fake_ip=False MUST reject 198.18.0.6
    strict_sender = HttpWebhookSender(
        resolver=_fake_ip_resolver,
        transport_factory=lambda: httpx.MockTransport(_ok_handler),
    )
    with pytest.raises(CallbackError) as exc_strict:
        await strict_sender.send_signed(
            "https://api.openai.com/v1/mcp/webhooks",
            "sub-1",
            "evt-1",
            {"ok": True},
            VALID_SECRET,
        )
    assert exc_strict.value.reason == "non_public_address"
    assert seen == []

    # Opt-in allow_fake_ip=True allows genuine HTTPS DNS hostname with pinned Fake-IP + SNI
    proxy_sender = HttpWebhookSender(
        resolver=_fake_ip_resolver,
        transport_factory=lambda: httpx.MockTransport(_ok_handler),
        allow_fake_ip=True,
    )
    status, _ = await proxy_sender.send_signed(
        "https://api.openai.com/v1/mcp/webhooks",
        "sub-1",
        "evt-1",
        {"ok": True},
        VALID_SECRET,
    )
    assert status == 200
    assert len(seen) == 1
    assert seen[0].url.host == "198.18.0.6"
    assert seen[0].headers["Host"] == "api.openai.com"
    assert seen[0].extensions.get("sni_hostname") == "api.openai.com"

    # Even with allow_fake_ip=True, raw 198.18.x.x literal and wildcard DNS stay BLOCKED!
    for forbidden_url in (
        "https://198.18.0.6/hook",
        "https://198-18-0-6.sslip.io/hook",
        "https://127.0.0.1/hook",
    ):
        with pytest.raises(CallbackError):
            await proxy_sender.send_signed(
                forbidden_url, "sub-1", "evt-1", {"ok": True}, VALID_SECRET
            )
