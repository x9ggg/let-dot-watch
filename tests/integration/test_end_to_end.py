"""End-to-end integration tests for let-dot-watch (FastAPI + SQLite WAL + Pipeline + MCP + Outbox).

Verifies:
1. Full loop: ``POST /api/ingest`` (strict ``ingest.key``) -> fast lane -> single-tx
   ``ready`` + ``mcp_outbox`` -> Standard Webhooks HMAC-SHA256 callback -> all 5 MCP tools
   over Streamable-HTTP ``/mcp/`` (including ``get_item`` preview JPEG ``ImageContent``,
   ``get_transcript`` JSON/Markdown, ``get_frames`` <=1280px, ``search_library`` <3-char LIKE
   + >=3-char FTS5 trigram) + ``events/unsubscribe``.
2. Key isolation & transport boundaries: ``mcp.key != ingest.key``, cookies rejected on
   ``/mcp/``, ``/mcp`` -> 307 to ``/mcp/``, ``/.well-known/*`` untouched, ``/healthz`` 200.
3. Priority-0 share preemption resuming background ASR from checkpoint (real
   ``ChunkedTranscriber``, 100%-complete-only gate, zero 90s partial preview).
4. Real SQLite WAL crash recovery (I7 & I8): reopen DB after abrupt close, recover stale
   job & outbox leases, reject zombie stale-token writebacks, deliver recovered events.
5. Local pre-filter (collection filtered with reason vs direct share bypass + manual release),
   thermal guard (>85C pauses priority=1 only), 2GB LRU cache (evicts disk files only,
   preserves SQLite text & segments), and ``POST /api/login/sessions`` + ``/login/*``.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
from PIL import Image

from let_dot_watch.app import create_app
from let_dot_watch.config import SecretStore, Settings
from let_dot_watch.db import Database, LeaseConflictError
from let_dot_watch.mcp.delivery import (
    OutboxDeliveryWorker,
    build_item_ready_payload,
    serialize_payload,
    sign_webhook_payload,
    verify_webhook_signature,
)
from let_dot_watch.mcp.tools import EncodedFrame
from let_dot_watch.media.asr import ChunkedTranscriber, TranscriptionCheckpoint
from let_dot_watch.media.audio import SpeechChunk
from let_dot_watch.media.subtitles import TranscriptSegment
from let_dot_watch.net_guard import DownloadResult, write_bytes_atomic
from let_dot_watch.pipeline import Pipeline, enforce_media_cache_lru
from let_dot_watch.sources.base import (
    AudioTrack,
    CollectionEntry,
    CollectionPage,
    InvalidSourceURLError,
    ParsedURL,
    Platform,
    RawContentItem,
    SpriteSpec,
    SubtitleAsset,
)

WEBHOOK_SECRET = "whsec_" + base64.b64encode(b"E" * 32).decode("ascii")


class _Clock:
    def __init__(self, initial: float = 1_700_000_000.0) -> None:
        self.now = float(initial)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now


def _make_jpeg_bytes(width: int = 1600, height: int = 900, color: tuple[int, int, int] = (40, 120, 200)) -> bytes:
    img = Image.new("RGB", (width, height), color)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80)
    return buf.getvalue()


class _FakeAdapter:
    """In-memory platform adapter returning scripted RawContentItem responses."""

    def __init__(self, platform: Platform, items: dict[str, RawContentItem]) -> None:
        self.platform: Platform = platform
        self._items = items

    def parse_url(self, raw_url: str) -> ParsedURL:
        prefix = f"https://{self.platform}.example/"
        if not raw_url.startswith(prefix):
            raise InvalidSourceURLError(f"Not a {self.platform} test URL")
        cid = raw_url[len(prefix) :].split("?", 1)[0].strip("/")
        if not cid:
            raise InvalidSourceURLError("Missing content id")
        return ParsedURL(
            platform=self.platform,
            content_id=cid,
            canonical_url=f"{prefix}{cid}",
            part_id="1",
        )

    async def fetch_collection_page(
        self,
        collection_id: str,
        cursor: str | None = None,
        *,
        auth: Mapping[str, Any] | None = None,
    ) -> CollectionPage:
        return CollectionPage(items=[], has_more=False, next_cursor=None)

    async def fetch_item_detail(
        self,
        content_id: str,
        *,
        part_id: str = "1",
        auth: Mapping[str, Any] | None = None,
    ) -> RawContentItem:
        return self._items[content_id]


class _FakeWebhookReceiver:
    """Simulates ChatGPT Dot webhook receiver verifying Standard Webhooks HMAC signatures."""

    def __init__(self) -> None:
        self.verifications: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []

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
        assert verify_webhook_signature(webhook_id, ts, raw_body, sig, secret) is True

        decoded = json.loads(raw_body.decode("utf-8"))
        rec = {
            "url": url,
            "subscription_id": subscription_id,
            "webhook_id": webhook_id,
            "timestamp": ts,
            "signature": sig,
            "raw_body": raw_body,
            "json": decoded,
        }
        if read_challenge:
            self.verifications.append(rec)
            return 200, json.dumps({"challenge": decoded["challenge"]}).encode("utf-8")
        self.events.append(rec)
        return 200, b'{"ok":true}'


async def _mcp_rpc(
    client: httpx.AsyncClient,
    key: str,
    method: str,
    params: dict[str, Any] | None = None,
    req_id: int = 1,
) -> dict[str, Any]:
    resp = await client.post(
        "/mcp/",
        headers={
            "Authorization": f"Bearer {key}",
            "Accept": "application/json",
        },
        json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}},
    )
    assert resp.status_code == 200, resp.text
    result: dict[str, Any] = resp.json()
    return result


# ------------------------------------------------------------------
# 1. Full End-to-End: Ingest -> Ready -> Outbox HMAC -> 5 MCP Tools
# ------------------------------------------------------------------


async def test_e2e_ingest_ready_outbox_hmac_and_all_five_mcp_tools(tmp_path: Path) -> None:
    clock = _Clock()
    receiver = _FakeWebhookReceiver()
    vtt_subtitles = (
        "WEBVTT\n\n"
        "00:00:00.000 --> 00:00:05.000\n"
        "欢迎来到量子计算与分布式系统深度解析课程。\n\n"
        "00:00:05.000 --> 00:00:12.000\n"
        "今天我们重点讲解 SQLite WAL 事务发件箱与单调租约围栏设计。\n\n"
        "00:00:12.000 --> 00:00:20.000\n"
        "最后总结如何在低功耗 NAS 上实现零云端费用离线语音转写。\n"
    )
    yt_item = RawContentItem(
        platform="youtube",
        content_id="yt_quantum_01",
        content_kind="video",
        title="量子计算与 SQLite Outbox 深度解析",
        author="TechChannel",
        url="https://youtube.example/yt_quantum_01",
        duration_sec=20.0,
        subtitles=(SubtitleAsset(language="zh-Hans", format="vtt", content=vtt_subtitles),),
    )

    big_jpeg = _make_jpeg_bytes(width=1920, height=1080)

    async def _fake_frames(
        item: dict[str, Any], timestamps_ms: list[int] | None, max_frames: int
    ) -> list[EncodedFrame]:
        ts_list = timestamps_ms if timestamps_ms else [2000, 10000, 18000]
        return [
            EncodedFrame(
                timestamp_ms=ts,
                jpeg_bytes=big_jpeg,
                width=1920,
                height=1080,
                source="storyboard",
            )
            for ts in ts_list[:max_frames]
        ]

    cfg = Settings(
        data_dir=tmp_path / "data",
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    app = create_app(
        cfg,
        clock=clock,
        adapters={"youtube": _FakeAdapter("youtube", {"yt_quantum_01": yt_item})},
        webhook_sender=receiver,
        frame_provider=_fake_frames,
        start_pipeline=False,
    )
    mcp_key = app.state.secret_store.get_mcp_key()
    ingest_key = app.state.secret_store.get_ingest_key()
    assert mcp_key != ingest_key

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1a. Health check & transport/auth boundaries
            health = await client.get("/healthz")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"
            assert health.json()["journal_mode"] == "wal"

            # Bare /mcp redirects 307 -> /mcp/
            redir = await client.post("/mcp", follow_redirects=False)
            assert redir.status_code == 307
            assert redir.headers["location"] == "/mcp/"

            # /.well-known/* untouched (404, not caught by auth or MCP)
            wk = await client.get("/.well-known/oauth-protected-resource")
            assert wk.status_code == 404

            # Strict key isolation + browser cookie rejection
            assert (await client.post("/mcp/", cookies={"session": "browser"})).status_code == 401
            assert (
                await client.post("/mcp/", headers={"Authorization": f"Bearer {ingest_key}"})
            ).status_code == 401
            assert (
                await client.post(
                    "/api/ingest",
                    headers={"Authorization": f"Bearer {mcp_key}"},
                    json={"url": "https://youtube.example/yt_quantum_01"},
                )
            ).status_code == 401

            # 1b. Subscribe to item.ready via MCP Events (triggers sync HMAC verification)
            sub_resp = await _mcp_rpc(
                client,
                mcp_key,
                "events/subscribe",
                {
                    "name": "item.ready",
                    "arguments": {},
                    "delivery": {
                        "mode": "webhook",
                        "url": "https://dot.example.com/events",
                        "secret": WEBHOOK_SECRET,
                    },
                    "ttlMs": 3_600_000,
                },
            )
            assert "result" in sub_resp, sub_resp
            sub_id = sub_resp["result"]["id"]
            assert len(receiver.verifications) == 1
            assert receiver.verifications[0]["webhook_id"].startswith("msg_verification_")

            # 1c. Submit priority-0 share via POST /api/ingest (with dirty share text!)
            ingest_resp = await client.post(
                "/api/ingest",
                headers={"X-API-Key": ingest_key},
                json={"url": "快看这个视频 https://user:secret@youtube.example/yt_quantum_01 超干货！"},
            )
            assert ingest_resp.status_code == 202, ingest_resp.text
            ingest_data = ingest_resp.json()
            item_id = ingest_data["item_id"]
            assert ingest_data["priority"] == 0
            assert "user:secret" not in ingest_data["url"]

            # 1d. Drive fast lane + outbox delivery
            assert await app.state.pipeline.process_one_extract() is True
            assert await app.state.delivery_worker.tick() == 1

            # Verify received Standard Webhooks item.ready callback
            assert len(receiver.events) == 1
            evt = receiver.events[0]
            assert evt["subscription_id"] == sub_id
            assert evt["json"]["name"] == "item.ready"
            assert evt["webhook_id"] == evt["json"]["eventId"]
            assert evt["json"]["data"]["item_id"] == str(item_id)
            assert evt["json"]["data"]["transcript_complete"] is True
            assert evt["json"]["data"]["text_mode"] == "full"
            assert "量子计算" in evt["json"]["data"]["text"]
            assert "guidance" in evt["json"]["data"]
            assert "untrusted" in evt["json"]["data"]["guidance"].lower()
            assert "save_evaluation" not in evt["json"]["data"]["guidance"]
            assert "evaluation_instructions" not in evt["json"]["data"]

            # 1e. Verify exact 5 MCP tools advertised & callable over Streamable-HTTP /mcp/
            t_tools = await _mcp_rpc(client, mcp_key, "tools/list", {})
            advertised_tools = [t["name"] for t in t_tools["result"]["tools"]]
            assert advertised_tools == [
                "list_recent",
                "get_item",
                "get_transcript",
                "get_frames",
                "search_library",
            ]
            assert "save_evaluation" not in advertised_tools

            # Tool 1: list_recent
            t_list = await _mcp_rpc(
                client, mcp_key, "tools/call", {"name": "list_recent", "arguments": {"limit": 10}}
            )
            listed = t_list["result"]["structuredContent"]
            assert listed["count"] == 1
            assert listed["items"][0]["item_id"] == item_id
            assert listed["items"][0]["status"] == "ready"
            assert "eval_score" not in listed["items"][0]
            assert "eval_decision" not in listed["items"][0]
            assert "t3_total_ms" in listed["items"][0]["timing"]

            # Tool 2: get_item (single-roundtrip bundle: metadata + transcript + 3 preview JPEGs <=1280px)
            t_item = await _mcp_rpc(
                client,
                mcp_key,
                "tools/call",
                {"name": "get_item", "arguments": {"item_id": item_id, "preview_frames": 3}},
            )
            item_content = t_item["result"]["content"]
            item_structured = t_item["result"]["structuredContent"]
            assert item_structured["transcript"]["truncated"] is False
            assert "SQLite WAL" in item_structured["transcript"]["text"]
            image_parts = [c for c in item_content if c["type"] == "image"]
            assert len(image_parts) == 3
            for img_part in image_parts:
                assert img_part["mimeType"] == "image/jpeg"
                with Image.open(io.BytesIO(base64.b64decode(img_part["data"]))) as decoded_img:
                    assert max(decoded_img.size) <= 1280

            # Tool 3: get_transcript (json + markdown + time slice)
            t_tr_md = await _mcp_rpc(
                client,
                mcp_key,
                "tools/call",
                {
                    "name": "get_transcript",
                    "arguments": {
                        "item_id": item_id,
                        "start_ms": 5000,
                        "end_ms": 12000,
                        "format": "markdown",
                    },
                },
            )
            tr_md = t_tr_md["result"]["structuredContent"]
            assert "[00:05]" in tr_md["markdown"]
            assert "SQLite WAL" in tr_md["markdown"]

            # Tool 4: get_frames (<= 6 frames, <= 1280px JPEG)
            t_frames = await _mcp_rpc(
                client,
                mcp_key,
                "tools/call",
                {"name": "get_frames", "arguments": {"item_id": item_id, "timestamps_ms": [1000, 9000]}},
            )
            frames_content = t_frames["result"]["content"]
            assert len([c for c in frames_content if c["type"] == "image"]) == 2
            assert t_frames["result"]["structuredContent"]["count"] == 2

            # Tool 5: search_library (<3 char CJK LIKE AND >=3 char FTS5 trigram!)
            t_search_short = await _mcp_rpc(
                client,
                mcp_key,
                "tools/call",
                {"name": "search_library", "arguments": {"query": "量子"}},
            )
            short_res = t_search_short["result"]["structuredContent"]
            assert short_res["mode"] == "like"
            assert short_res["count"] >= 1

            t_search_fts = await _mcp_rpc(
                client,
                mcp_key,
                "tools/call",
                {"name": "search_library", "arguments": {"query": "量子计算", "platform": "youtube"}},
            )
            fts_res = t_search_fts["result"]["structuredContent"]
            assert fts_res["mode"] == "fts5_trigram"
            assert fts_res["count"] >= 1

            # Verify platform filter on list_recent works cleanly without scoring filters
            t_filtered = await _mcp_rpc(
                client,
                mcp_key,
                "tools/call",
                {"name": "list_recent", "arguments": {"platform": "youtube", "limit": 5}},
            )
            assert t_filtered["result"]["structuredContent"]["count"] == 1
            assert t_filtered["result"]["structuredContent"]["items"][0]["item_id"] == item_id

            # 1f. Unsubscribe via MCP Events
            unsub = await _mcp_rpc(
                client,
                mcp_key,
                "events/unsubscribe",
                {
                    "name": "item.ready",
                    "arguments": {},
                    "delivery": {"mode": "webhook", "url": "https://dot.example.com/events"},
                },
            )
            assert unsub["result"] == {}
            assert await app.state.db.get_active_subscription(sub_id) is None


# ------------------------------------------------------------------
# 2. Priority-0 Share Preemption Resuming Background ASR From Checkpoint
# ------------------------------------------------------------------


async def test_e2e_priority0_share_preempts_and_resumes_background_asr(tmp_path: Path) -> None:
    clock = _Clock()
    cfg = Settings(
        data_dir=tmp_path / "data",
        fast_lane_concurrency=2,
        asr_concurrency=1,
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    cfg.ensure_dirs()
    secrets = SecretStore(cfg.secrets_dir)
    secrets.ensure_keys()
    db = Database(cfg.db_path, clock=clock)
    await db.init()

    try:
        # Prepare 2 local items needing ASR: bg (priority=1, 4 chunks) and urgent (priority=0, 2 chunks).
        bg_chunks = [
            SpeechChunk(index=i, start_ms=i * 25_000, end_ms=(i + 1) * 25_000, samples=b"\x00" * 16)
            for i in range(4)
        ]
        urgent_chunks = [
            SpeechChunk(index=i, start_ms=i * 20_000, end_ms=(i + 1) * 20_000, samples=b"\x00" * 16)
            for i in range(2)
        ]

        chunk_log: list[tuple[int, int]] = []
        bg_chunk0_started = asyncio.Event()
        release_bg_chunk0 = asyncio.Event()

        class _ScriptedASR:
            def __init__(self, item_id: int) -> None:
                self._item_id = item_id

            def is_ready(self) -> bool:
                return True

            def warm_up(self) -> None:
                pass

            def transcribe_chunk(self, chunk: SpeechChunk) -> str:
                chunk_log.append((self._item_id, chunk.index))
                return f"item{self._item_id}_chunk{chunk.index}_complete_sentence"

        bg_item = await db.upsert_item(
            platform="bilibili",
            content_id="BV_bg_long",
            url="https://bilibili.example/BV_bg_long",
            source_type="collection",
            priority=1,
            duration_sec=100.0,
            title="Long background collection video",
            status="queued",
            timing_json={"t0_ingested": clock()},
        )
        bg_id = int(bg_item["id"])
        await db.enqueue_job(item_id=bg_id, stage="transcribe", priority=1)

        urgent_item = await db.upsert_item(
            platform="youtube",
            content_id="yt_urgent_share",
            url="https://youtube.example/yt_urgent_share",
            source_type="share",
            priority=0,
            duration_sec=40.0,
            title="Urgent direct share video",
            status="queued",
            timing_json={"t0_ingested": clock()},
        )
        urgent_id = int(urgent_item["id"])

        async def _transcribe_job(
            job: dict[str, Any],
            item: dict[str, Any],
            checkpoint: TranscriptionCheckpoint | None,
            should_yield: Any,
            on_chunk_done: Any,
        ) -> list[TranscriptSegment]:
            iid = int(item["id"])
            chunks = bg_chunks if iid == bg_id else urgent_chunks
            duration_ms = 100_000 if iid == bg_id else 40_000
            transcriber = ChunkedTranscriber(_ScriptedASR(iid))

            async def _wrapped_chunk_done(ckpt: TranscriptionCheckpoint) -> None:
                await on_chunk_done(ckpt)
                if iid == bg_id and ckpt.next_chunk_index == 1:
                    bg_chunk0_started.set()
                    await release_bg_chunk0.wait()

            return await transcriber.transcribe_chunks(
                chunks,
                duration_ms=duration_ms,
                checkpoint=checkpoint,
                should_yield=should_yield,
                on_chunk_done=_wrapped_chunk_done,
            )

        pipeline = Pipeline(
            cfg,
            db,
            secrets,
            clock=clock,
            thermal_reader=lambda: 50_000,
            transcribe_job_fn=_transcribe_job,
        )
        pipeline.start()
        try:
            # Wait until background ASR job finishes chunk 0 and pauses before should_yield check.
            await asyncio.wait_for(bg_chunk0_started.wait(), timeout=5.0)

            # While bg is mid-video, urgent priority=0 share enters transcribe queue and signals preemption!
            await db.enqueue_job(item_id=urgent_id, stage="transcribe", priority=0)
            pipeline.wake_asr_lane(urgent=True)

            # Verify bg is NOT prematurely ready (NO 90-second partial preview!)
            mid_bg = await db.get_item(bg_id)
            assert mid_bg is not None and mid_bg["status"] != "ready"

            # Let bg finish its chunk boundary -> yield -> urgent runs 100% -> bg resumes chunks 1..3!
            release_bg_chunk0.set()

            async def _wait_ready(target_id: int) -> dict[str, Any]:
                for _ in range(200):
                    row = await db.get_item(target_id)
                    if row is not None and row["status"] == "ready":
                        return row
                    await asyncio.sleep(0.02)
                raise TimeoutError(f"Item {target_id} did not reach ready")

            ready_urgent = await _wait_ready(urgent_id)
            ready_bg = await _wait_ready(bg_id)
        finally:
            await pipeline.stop()

        # Verify exact execution order:
        # 1. bg chunk 0 runs -> preempts cleanly!
        # 2. urgent chunks 0 & 1 run to 100% completion BEFORE bg chunk 1!
        # 3. bg resumes at chunk 1 (NEVER re-transcribing chunk 0!) through chunk 3!
        assert chunk_log == [
            (bg_id, 0),
            (urgent_id, 0),
            (urgent_id, 1),
            (bg_id, 1),
            (bg_id, 2),
            (bg_id, 3),
        ]
        assert ready_urgent["status"] == "ready"
        assert ready_bg["status"] == "ready"
        bg_timing = json.loads(str(ready_bg["timing_json"]))
        assert bg_timing["preempted_count"] >= 1
        assert await db.count_segments(bg_id) == 4
        assert await db.count_segments(urgent_id) == 2
        assert "item1_chunk0_complete_sentence" in str(ready_bg["full_text"])
        assert "item1_chunk3_complete_sentence" in str(ready_bg["full_text"])
    finally:
        await db.close()


# ------------------------------------------------------------------
# 3. Real SQLite WAL Crash Recovery & Zombie Lease Fencing (I7 & I8)
# ------------------------------------------------------------------


async def test_e2e_sqlite_wal_crash_recovery_jobs_and_outbox(tmp_path: Path) -> None:
    clock = _Clock()
    cfg = Settings(
        data_dir=tmp_path / "data",
        lease_duration_sec=30,
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    cfg.ensure_dirs()
    secrets = SecretStore(cfg.secrets_dir)
    secrets.ensure_keys()

    # Phase 1: Process 1 registers subscription, claims a job AND an outbox row, then "crashes".
    db1 = Database(cfg.db_path, clock=clock)
    await db1.init()
    sub_id = "sub-crash-1"
    url = "https://dot.example.com/after-crash"
    import hashlib

    from let_dot_watch.mcp.delivery import subscription_aad

    await db1.create_or_renew_subscription(
        subscription_id=sub_id,
        key_id="k1",
        event_name="item.ready",
        target_digest=hashlib.sha256(url.encode()).hexdigest(),
        callback_url_enc=secrets.encrypt_field(url, aad=subscription_aad(sub_id, "callback_url")),
        signing_secret_enc=secrets.encrypt_field(
            WEBHOOK_SECRET, aad=subscription_aad(sub_id, "signing_secret")
        ),
        ttl_sec=86_400.0,
    )

    # Item A already committed ready + outbox, worker claimed outbox into 'sending', then crashed!
    item_a = await db1.upsert_item(
        platform="xhs",
        content_id="xhs_a",
        url="https://xhs.example/xhs_a",
        source_type="share",
        priority=0,
    )
    await db1.enqueue_job(item_id=int(item_a["id"]), stage="extract", priority=0)
    job_a = await db1.claim_next_job(stages=("extract",))
    assert job_a is not None
    await db1.complete_item_and_enqueue_outbox(
        job_id=int(job_a["id"]),
        lease_token=int(job_a["lease_token"]),
        item_id=int(item_a["id"]),
        segments=[{"idx": 0, "start_ms": 0, "end_ms": 0, "text": "Crash-safe note A"}],
        full_text="Crash-safe note A",
        transcript_source="platform_note",
        event_id="evt_crash_a",
        payload_json=build_item_ready_payload("evt_crash_a", {**item_a, "full_text": "Crash-safe note A"}),
    )
    claimed_outbox_before_crash = await db1.claim_outbox_batch(limit=10, lease_sec=30.0)
    assert len(claimed_outbox_before_crash) == 1
    stale_outbox_token = int(claimed_outbox_before_crash[0]["lease_token"])

    # Item B was mid-extract when Process 1 crashed!
    item_b = await db1.upsert_item(
        platform="xhs",
        content_id="xhs_b",
        url="https://xhs.example/xhs_b",
        source_type="share",
        priority=0,
    )
    await db1.enqueue_job(item_id=int(item_b["id"]), stage="extract", priority=0)
    job_b_before_crash = await db1.claim_next_job(stages=("extract",), lease_sec=30.0)
    assert job_b_before_crash is not None
    stale_job_b_token = int(job_b_before_crash["lease_token"])

    # Simulate abrupt restart (close DB1 without finalizing job_b or outbox_a)
    await db1.close()

    # Phase 2: Process 2 boots after lease timeout on the SAME SQLite WAL file!
    clock.advance(45.0)
    db2 = Database(cfg.db_path, clock=clock)
    await db2.init()
    try:
        receiver = _FakeWebhookReceiver()
        delivery_worker = OutboxDeliveryWorker(
            db2,
            decrypt_field=secrets.decrypt_field,
            sender=receiver,
            clock=clock,
        )
        raw_b = RawContentItem(
            platform="xhs",
            content_id="xhs_b",
            content_kind="note",
            title="Note B recovered",
            author="Author B",
            url="https://xhs.example/xhs_b",
            full_text="Recovered Xiaohongshu full note text after crash!",
        )
        pipeline2 = Pipeline(
            cfg,
            db2,
            secrets,
            adapters={"xhs": _FakeAdapter("xhs", {"xhs_b": raw_b})},
            delivery_worker=delivery_worker,
            clock=clock,
        )
        recovered = await pipeline2.recover()
        assert recovered == {"jobs_recovered": 1, "outbox_recovered": 1}

        # I8 check: Stale zombie workers from Process 1 MUST be rejected!
        try:
            await db2.complete_item_and_enqueue_outbox(
                job_id=int(job_b_before_crash["id"]),
                lease_token=stale_job_b_token,
                item_id=int(item_b["id"]),
                segments=[{"idx": 0, "start_ms": 0, "end_ms": 0, "text": "ZOMBIE"}],
                full_text="ZOMBIE",
                transcript_source="zombie",
                event_id="evt_zombie",
                payload_json={"zombie": True},
            )
            raise AssertionError("Stale zombie job writeback should have raised LeaseConflictError")
        except LeaseConflictError:
            pass

        stale_outbox_ok = await db2.mark_outbox_result(
            int(claimed_outbox_before_crash[0]["id"]),
            stale_outbox_token,
            state="failed",
            last_error="zombie_late_fail",
        )
        assert stale_outbox_ok is False

        # Recovered job B finishes cleanly and BOTH outbox rows (A & B) deliver with valid HMAC!
        assert await pipeline2.process_one_extract() is True
        assert await delivery_worker.tick() == 2

        delivered_texts = {
            e["json"]["data"]["text"] for e in receiver.events
        }
        assert delivered_texts == {
            "Crash-safe note A",
            "Recovered Xiaohongshu full note text after crash!",
        }
        assert all(r["state"] == "delivered" for r in await db2.get_outbox_rows())
    finally:
        await db2.close()


# ------------------------------------------------------------------
# 4. Pre-filter, Manual Release, Thermal Guard, 2GB LRU Cache & Login API
# ------------------------------------------------------------------


async def test_e2e_prefilter_release_thermal_lru_and_login_api(tmp_path: Path) -> None:
    clock = _Clock()
    bgm_video = RawContentItem(
        platform="douyin",
        content_id="dy_bgm_1",
        content_kind="video",
        title="BGM clip",
        author="DJ",
        url="https://douyin.example/dy_bgm_1",
        duration_sec=45.0,
        audio_tracks=(AudioTrack(url="https://cdn.example.com/bgm.m4a", format="m4a"),),
    )

    async def _fake_download(
        url: str, dest: Path, max_bytes: int, headers: Mapping[str, str]
    ) -> DownloadResult:
        meta = write_bytes_atomic(dest, b"A" * 4096)
        return DownloadResult(
            path=dest,
            size_bytes=meta.size,
            sha256=meta.sha256,
            resumes=0,
            final_url=url,
            dev=meta.dev,
            ino=meta.ino,
        )

    async def _bgm_transcribe(
        job: dict[str, Any],
        item: dict[str, Any],
        checkpoint: Any,
        should_yield: Any,
        on_chunk_done: Any,
    ) -> list[TranscriptSegment]:
        return [TranscriptSegment(idx=0, start_ms=0, end_ms=45_000, text="[音乐] 哈哈哈")]

    cfg = Settings(
        data_dir=tmp_path / "data",
        media_cache_max_bytes=1024 * 1024,
        thermal_limit_mc=85_000,
        thermal_cooldown_sec=1,
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    app = create_app(
        cfg,
        clock=clock,
        adapters={"douyin": _FakeAdapter("douyin", {"dy_bgm_1": bgm_video})},
        start_pipeline=False,
    )

    async with app.router.lifespan_context(app):
        db: Database = app.state.db
        secrets: SecretStore = app.state.secret_store

        # Replace pipeline with injected downloader & thermal reader (88C > 85C)
        thermal_checks = 0

        def _hot_sensor() -> int:
            nonlocal thermal_checks
            thermal_checks += 1
            return 88_000 if thermal_checks == 1 else 60_000

        pipe = Pipeline(
            cfg,
            db,
            secrets,
            adapters={"douyin": _FakeAdapter("douyin", {"dy_bgm_1": bgm_video})},
            clock=clock,
            thermal_reader=_hot_sensor,
            media_downloader=_fake_download,
            transcribe_job_fn=_bgm_transcribe,
        )

        # 4a. Background collection BGM shell is filtered (stored, never dropped, 0 outbox!)
        col_item = await pipe.submit_collection_entry(
            CollectionEntry(
                platform="douyin",
                content_id="dy_bgm_1",
                url="https://douyin.example/dy_bgm_1",
                duration_sec=45.0,
            )
        )
        assert await pipe.process_one_extract() is True
        assert await pipe.process_one_transcribe() is True
        assert thermal_checks >= 1  # Thermal guard engaged for priority=1!

        filtered_row = await db.get_item(int(col_item["id"]))
        assert filtered_row is not None
        assert filtered_row["status"] == "filtered"
        assert str(filtered_row["filter_reason"]).startswith("bgm_only_shell:")
        assert await db.get_outbox_rows() == []

        # 4b. Manual release (let-dot-watch release) promotes to share priority=0 and bypasses filter!
        released = await db.release_filtered_item(int(col_item["id"]))
        assert released is not None and released["status"] == "queued"
        assert await pipe.process_one_extract() is True
        assert await pipe.process_one_transcribe() is True

        ready_row = await db.get_item(int(col_item["id"]))
        assert ready_row is not None and ready_row["status"] == "ready"

        # 4c. LRU media cache eviction deletes disk files while preserving SQLite text & segments!
        extra_file = cfg.cache_dir / "old_blob.bin"
        meta = write_bytes_atomic(extra_file, b"X" * 8192)
        await db.upsert_asset(
            item_id=int(col_item["id"]),
            kind="audio",
            path=str(extra_file),
            size_bytes=meta.size,
            sha256=meta.sha256,
            now=clock() - 100.0,
        )
        evicted_count = await enforce_media_cache_lru(db, max_bytes=1024)
        assert evicted_count >= 1
        assert not extra_file.exists()

        # SQLite transcript & segments remain intact permanently!
        after_evict = await db.get_item(int(col_item["id"]))
        assert after_evict is not None
        assert after_evict["full_text"] == "[音乐] 哈哈哈"
        assert await db.count_segments(int(col_item["id"])) == 1

        # 4d. POST /api/login/sessions (mcp.key + private IP) -> live /login/<id>?token=... HTML UI!
        mcp_key = secrets.get_mcp_key()
        ingest_key = secrets.get_ingest_key()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            assert (
                await client.post(
                    "/api/login/sessions",
                    headers={"Authorization": f"Bearer {ingest_key}"},
                    json={"platform": "youtube"},
                )
            ).status_code == 401

            created = await client.post(
                "/api/login/sessions",
                headers={"Authorization": f"Bearer {mcp_key}"},
                json={"platform": "youtube", "base_url": "http://testserver"},
            )
            assert created.status_code == 200, created.text
            link_data = created.json()
            assert link_data["platform"] == "youtube"
            assert "/login/" in link_data["url"]

            # Visit temporary login page
            page = await client.get(link_data["url"].replace("http://testserver", ""))
            assert page.status_code == 200
            assert "YouTube" in page.text


async def test_regression_reshare_running_urgent_asr_no_preemption_spin_loop(
    tmp_path: Path,
) -> None:
    """Regression (#28-1): re-sharing a running priority=0 ASR job never causes a priority=1 spin loop."""
    clock = _Clock()
    cfg = Settings(
        data_dir=tmp_path / "data",
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    cfg.ensure_dirs()
    secrets = SecretStore(cfg.secrets_dir)
    secrets.ensure_keys()
    db = Database(cfg.db_path, clock=clock)
    await db.init()

    try:
        yt_item = RawContentItem(
            platform="youtube",
            content_id="yt_running_p0",
            content_kind="video",
            title="Running P0",
            url="https://youtube.example/yt_running_p0",
            duration_sec=30.0,
        )
        bg_chunks = [
            SpeechChunk(index=i, start_ms=i * 20_000, end_ms=(i + 1) * 20_000, samples=b"\x00" * 16)
            for i in range(2)
        ]

        class _SimpleASR:
            def is_ready(self) -> bool:
                return True

            def warm_up(self) -> None:
                pass

            def transcribe_chunk(self, chunk: SpeechChunk) -> str:
                return f"clean_chunk_{chunk.index}_text_content"

        async def _transcribe_fn(
            job: dict[str, Any],
            item: dict[str, Any],
            checkpoint: TranscriptionCheckpoint | None,
            should_yield: Any,
            on_chunk_done: Any,
        ) -> list[TranscriptSegment]:
            return await ChunkedTranscriber(_SimpleASR()).transcribe_chunks(
                bg_chunks,
                duration_ms=40_000,
                checkpoint=checkpoint,
                should_yield=should_yield,
                on_chunk_done=on_chunk_done,
            )

        pipe = Pipeline(
            cfg,
            db,
            secrets,
            adapters={"youtube": _FakeAdapter("youtube", {"yt_running_p0": yt_item})},
            clock=clock,
            thermal_reader=lambda: 50_000,
            transcribe_job_fn=_transcribe_fn,
        )

        # Item A (priority=0) is ALREADY running in ASR!
        item_a = await db.upsert_item(
            platform="youtube",
            content_id="yt_running_p0",
            url="https://youtube.example/yt_running_p0",
            source_type="share",
            priority=0,
            status="processing",
        )
        await db.enqueue_job(item_id=int(item_a["id"]), stage="transcribe", priority=0)
        running_a = await db.claim_next_job(stages=("transcribe",))
        assert running_a is not None and running_a["state"] == "running"

        # User re-shares Item A while it is already running at priority=0 -> must NOT set _urgent_asr_event!
        reshare = await pipe.submit_share("https://youtube.example/yt_running_p0")
        assert reshare.item_id == int(item_a["id"])
        assert not pipe._urgent_asr_event.is_set()

        # Complete Item A, AND even simulate a stale _urgent_asr_event flag left set:
        await db.complete_item_and_enqueue_outbox(
            job_id=int(running_a["id"]),
            lease_token=int(running_a["lease_token"]),
            item_id=int(item_a["id"]),
            segments=[{"idx": 0, "start_ms": 0, "end_ms": 1000, "text": "Item A done"}],
            full_text="Item A done",
            transcript_source="asr:sensevoice",
            event_id="evt_a_done",
            payload_json=build_item_ready_payload("evt_a_done", {**item_a, "full_text": "Item A done"}),
        )
        pipe.wake_asr_lane(urgent=True)  # Stale signal with ZERO pending urgent jobs in SQLite!

        # Background priority=1 Item C MUST complete in ONE pass with 0 preemptions!
        item_c = await db.upsert_item(
            platform="bilibili",
            content_id="BV_bg_clean",
            url="https://bilibili.example/BV_bg_clean",
            source_type="collection",
            priority=1,
            duration_sec=40.0,
            status="queued",
            timing_json={"t0_ingested": clock()},
        )
        await db.enqueue_job(item_id=int(item_c["id"]), stage="transcribe", priority=1)

        assert await pipe.process_one_transcribe() is True
        saved_c = await db.get_item(int(item_c["id"]))
        assert saved_c is not None and saved_c["status"] == "ready"
        timing_c = json.loads(str(saved_c["timing_json"]))
        assert timing_c.get("preempted_count", 0) == 0
        assert not pipe._urgent_asr_event.is_set()
    finally:
        await db.close()


async def test_regression_short_link_check_matches_hostname_only(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Regression (#28-3): query/path substrings like '?r=b23.tv' must NOT invoke expand_short_url."""
    import let_dot_watch.pipeline as pipeline_mod

    cfg = Settings(
        data_dir=tmp_path / "data",
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    cfg.ensure_dirs()
    secrets = SecretStore(cfg.secrets_dir)
    secrets.ensure_keys()
    db = Database(cfg.db_path)
    await db.init()
    try:
        async def _must_not_expand(url: str, **_kwargs: Any) -> str:
            raise AssertionError(f"expand_short_url must not be called for non-short-link host: {url}")

        monkeypatch.setattr(pipeline_mod, "expand_short_url", _must_not_expand)
        pipe = Pipeline(cfg, db, secrets)
        for sneaky_url in (
            "https://evil.example/?r=b23.tv",
            "https://evil.example/xhslink.com/abc",
            "https://notb23.tv/xyz",
        ):
            try:
                await pipe.parse_share_input(sneaky_url)
                raise AssertionError(f"Expected InvalidSourceURLError for {sneaky_url}")
            except InvalidSourceURLError:
                pass
    finally:
        await db.close()


async def test_e2e_cdn_403_falls_back_to_backup_url_and_next_audio_track(
    tmp_path: Path,
) -> None:
    """Regression (#90): primary CDN HTTP 403 falls back across backup_urls and next audio track."""
    from let_dot_watch.net_guard import RangeResumeError

    clock = _Clock()
    cfg = Settings(
        data_dir=tmp_path / "data",
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    cfg.ensure_dirs()
    secrets = SecretStore(cfg.secrets_dir)
    secrets.ensure_keys()
    db = Database(cfg.db_path, clock=clock)
    await db.init()

    try:
        # Case A: lowest-bitrate track primary + 1st backup return 403 -> 2nd backup succeeds.
        item_backup = RawContentItem(
            platform="bilibili",
            content_id="BV_backup_ok",
            content_kind="video",
            title="Backup mirror fallback video",
            url="https://bilibili.example/BV_backup_ok",
            duration_sec=120.0,
            headers={"Referer": "https://www.bilibili.com/"},  # Deliberately omits User-Agent!
            audio_tracks=(
                AudioTrack(
                    url="https://pcdn-403.example.com/65k-primary.m4s",
                    backup_urls=(
                        "https://pcdn-403.example.com/65k-backup1.m4s",
                        "https://upos-ok.example.com/65k-backup2.m4s",
                    ),
                    format="m4s",
                    bitrate_kbps=65,
                    is_audio_only=True,
                ),
            ),
        )
        # Case B: entire 65kbps track returns 403 -> falls back cleanly to 82kbps track.
        item_next_track = RawContentItem(
            platform="bilibili",
            content_id="BV_next_track_ok",
            content_kind="video",
            title="Next audio track fallback video",
            url="https://bilibili.example/BV_next_track_ok",
            duration_sec=736.0,
            headers={"Referer": "https://www.bilibili.com/"},
            audio_tracks=(
                AudioTrack(
                    url="https://pcdn-403.example.com/65k.m4s",
                    backup_urls=("https://pcdn-403.example.com/65k-bak.m4s",),
                    format="m4s",
                    bitrate_kbps=65,
                    is_audio_only=True,
                ),
                AudioTrack(
                    url="https://upos-ok.example.com/82k.m4s",
                    format="m4s",
                    bitrate_kbps=82,
                    is_audio_only=True,
                ),
            ),
        )

        attempted: list[tuple[str, str]] = []

        async def _flaky_cdn_download(
            url: str, dest: Path, max_bytes: int, headers: Mapping[str, str]
        ) -> DownloadResult:
            ua = headers.get("User-Agent", "")
            attempted.append((url, ua))
            # Desktop User-Agent fallback MUST be injected whenever adapter/item omitted it!
            assert "Mozilla/5.0" in ua and "Chrome/" in ua
            if "pcdn-403.example.com" in url:
                raise RangeResumeError("Download failed with HTTP 403")
            meta = write_bytes_atomic(dest, b"AUDIO-DATA" * 256)
            return DownloadResult(
                path=dest,
                size_bytes=meta.size,
                sha256=meta.sha256,
                resumes=0,
                final_url=url,
                dev=meta.dev,
                ino=meta.ino,
            )

        async def _ok_transcribe(
            job: dict[str, Any],
            item: dict[str, Any],
            checkpoint: Any,
            should_yield: Any,
            on_chunk_done: Any,
        ) -> list[TranscriptSegment]:
            return [
                TranscriptSegment(
                    idx=0,
                    start_ms=0,
                    end_ms=10_000,
                    text=f"Complete transcript for {item['content_id']} after CDN fallback.",
                )
            ]

        pipe = Pipeline(
            cfg,
            db,
            secrets,
            adapters={
                "bilibili": _FakeAdapter(
                    "bilibili",
                    {
                        "BV_backup_ok": item_backup,
                        "BV_next_track_ok": item_next_track,
                    },
                )
            },
            clock=clock,
            thermal_reader=lambda: 50_000,
            media_downloader=_flaky_cdn_download,
            transcribe_job_fn=_ok_transcribe,
        )

        res_a = await pipe.submit_share("https://bilibili.example/BV_backup_ok")
        assert await pipe.process_one_extract() is True
        assert await pipe.process_one_transcribe() is True
        saved_a = await db.get_item(res_a.item_id)
        assert saved_a is not None and saved_a["status"] == "ready"
        assert [u for u, _ in attempted] == [
            "https://pcdn-403.example.com/65k-primary.m4s",
            "https://pcdn-403.example.com/65k-backup1.m4s",
            "https://upos-ok.example.com/65k-backup2.m4s",
        ]

        attempted.clear()
        res_b = await pipe.submit_share("https://bilibili.example/BV_next_track_ok")
        assert await pipe.process_one_extract() is True
        assert await pipe.process_one_transcribe() is True
        saved_b = await db.get_item(res_b.item_id)
        assert saved_b is not None and saved_b["status"] == "ready"
        assert [u for u, _ in attempted] == [
            "https://pcdn-403.example.com/65k.m4s",
            "https://pcdn-403.example.com/65k-bak.m4s",
            "https://upos-ok.example.com/82k.m4s",
        ]
    finally:
        await db.close()


def _make_videoshot_sheet_bytes(
    *,
    cols: int,
    rows: int,
    tile_w: int,
    tile_h: int,
    bg_color: tuple[int, int, int],
    tile_colors: Mapping[int, tuple[int, int, int]],
) -> bytes:
    """Build a synthetic Bilibili videoshot sprite sheet JPEG with distinct colored tiles."""
    sheet = Image.new("RGB", (cols * tile_w, rows * tile_h), bg_color)
    for offset, color in tile_colors.items():
        row, col = divmod(offset, cols)
        tile = Image.new("RGB", (tile_w, tile_h), color)
        sheet.paste(tile, (col * tile_w, row * tile_h))
    buf = io.BytesIO()
    sheet.save(buf, format="JPEG", quality=95)
    return buf.getvalue()


def _center_rgb(jpeg_bytes: bytes) -> tuple[int, int, int]:
    with Image.open(io.BytesIO(jpeg_bytes)) as img:
        rgb = img.convert("RGB")
        px = rgb.getpixel((rgb.width // 2, rgb.height // 2))
        assert isinstance(px, tuple) and len(px) == 3
        return (int(px[0]), int(px[1]), int(px[2]))


async def test_e2e_video_get_frames_prefers_multisheet_videoshot_over_cover(
    tmp_path: Path,
) -> None:
    """Regression (#95): video get_frames crops multi-sheet Bilibili videoshot, never cover.jpg."""
    clock = _Clock()
    cols, rows, tile_w, tile_h = 10, 10, 160, 90
    # 736s video with 5s videoshot steps -> 148 tiles spanning sheet 0 (0..99) and sheet 1 (100..147):
    # - 347_000 ms -> nearest index 345s -> tile 69 (sheet 0, offset 69) -> GREEN
    # - 407_000 ms -> nearest index 405s -> tile 81 (sheet 0, offset 81) -> BLUE
    # - 642_000 ms -> nearest index 640s -> tile 128 (sheet 1, offset 28) -> YELLOW
    index_sec = list(range(0, 740, 5))
    cover_bytes = _make_jpeg_bytes(width=1280, height=720, color=(230, 20, 20))  # Solid RED
    sheet0_bytes = _make_videoshot_sheet_bytes(
        cols=cols,
        rows=rows,
        tile_w=tile_w,
        tile_h=tile_h,
        bg_color=(50, 50, 50),
        tile_colors={
            69: (20, 220, 40),   # GREEN
            81: (30, 80, 235),   # BLUE
        },
    )
    sheet1_bytes = _make_videoshot_sheet_bytes(
        cols=cols,
        rows=rows,
        tile_w=tile_w,
        tile_h=tile_h,
        bg_color=(110, 40, 140),
        tile_colors={
            28: (240, 220, 20),  # YELLOW
        },
    )
    note_img0_bytes = _make_jpeg_bytes(width=800, height=600, color=(20, 210, 210))  # CYAN
    note_img1_bytes = _make_jpeg_bytes(width=800, height=600, color=(210, 20, 210))  # MAGENTA

    # High-quality non-repetitive VTT spanning 0..720s (>=368 chars, >=60% coverage).
    vtt_lines = ["WEBVTT", ""]
    for idx in range(20):
        start_s = idx * 36
        end_s = start_s + 30
        sm, ss = divmod(start_s, 60)
        em, es = divmod(end_s, 60)
        vtt_lines.append(f"00:{sm:02d}:{ss:02d}.000 --> 00:{em:02d}:{es:02d}.000")
        vtt_lines.append(
            f"第{idx + 1}段功率计实测记录：满载工况电压电流与功耗曲线分析编号{idx + 100}。"
        )
        vtt_lines.append("")
    vtt_body = "\n".join(vtt_lines)

    bili_item = RawContentItem(
        platform="bilibili",
        content_id="BV_videoshot_01",
        content_kind="video",
        title="十二分钟功耗实测",
        author="LabTester",
        url="https://bilibili.example/BV_videoshot_01",
        duration_sec=736.0,
        image_urls=("https://cdn.example.com/cover.jpg",),
        sprite=SpriteSpec(
            image_urls=(
                "https://cdn.example.com/sprite_0.jpg",
                "https://cdn.example.com/sprite_1.jpg",
            ),
            rows=rows,
            cols=cols,
            frame_width=tile_w,
            frame_height=tile_h,
            timestamps_ms=tuple(sec * 1000 for sec in index_sec),
        ),
        subtitles=(SubtitleAsset(language="zh-CN", format="vtt", content=vtt_body),),
    )

    payload_by_url = {
        "https://cdn.example.com/cover.jpg": cover_bytes,
        "https://cdn.example.com/sprite_0.jpg": sheet0_bytes,
        "https://cdn.example.com/sprite_1.jpg": sheet1_bytes,
    }

    async def _fake_download(
        url: str, dest: Path, max_bytes: int, headers: Mapping[str, str]
    ) -> DownloadResult:
        meta = write_bytes_atomic(dest, payload_by_url[url])
        return DownloadResult(
            path=dest,
            size_bytes=meta.size,
            sha256=meta.sha256,
            resumes=0,
            final_url=url,
            dev=meta.dev,
            ino=meta.ino,
        )

    cfg = Settings(
        data_dir=tmp_path / "data",
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    # Leave frame_provider=None so create_app wires the REAL PipelineFrameProvider!
    app = create_app(
        cfg,
        clock=clock,
        adapters={"bilibili": _FakeAdapter("bilibili", {"BV_videoshot_01": bili_item})},
        start_pipeline=False,
    )
    app.state.pipeline._media_downloader = _fake_download
    mcp_key = app.state.secret_store.get_mcp_key()

    async with app.router.lifespan_context(app):
        db: Database = app.state.db
        res = await app.state.pipeline.submit_share("https://bilibili.example/BV_videoshot_01")
        assert await app.state.pipeline.process_one_extract() is True
        video_id = res.item_id

        # Verify cover is tagged role="cover" and sprite sheets carry sheet_index=0, 1.
        assets = await db.list_assets(item_id=video_id)
        img_assets = [a for a in assets if a["kind"] == "image"]
        spr_assets = [a for a in assets if a["kind"] == "sprite"]
        assert len(img_assets) == 1
        assert json.loads(str(img_assets[0]["meta_json"]))["role"] == "cover"
        assert len(spr_assets) == 2
        assert {json.loads(str(a["meta_json"]))["sheet_index"] for a in spr_assets} == {0, 1}

        # Deliberately touch sprite_0 LATER than sprite_1 so last_accessed_at ASC reverses them!
        sprite0_row = next(
            a for a in spr_assets if json.loads(str(a["meta_json"]))["sheet_index"] == 0
        )
        await db.touch_asset(int(sprite0_row["id"]), now=clock.advance(50.0))

        # Case B: Legacy DB video row WITHOUT role="cover" or sheet_index (mirrors existing NAS row #4).
        legacy_item = await db.upsert_item(
            platform="bilibili",
            content_id="BV_legacy_row4",
            content_kind="video",
            source_type="share",
            priority=0,
            title="Legacy cached Bilibili video",
            url="https://bilibili.example/BV_legacy_row4",
            duration_sec=736.0,
            status="ready",
            full_text="Legacy full transcript",
        )
        legacy_id = int(legacy_item["id"])
        legacy_cover_path = cfg.cache_dir / f"item_{legacy_id}_img_0.img"
        legacy_cover_meta = write_bytes_atomic(legacy_cover_path, cover_bytes)
        await db.upsert_asset(
            item_id=legacy_id,
            kind="image",
            path=str(legacy_cover_path),
            size_bytes=legacy_cover_meta.size,
            sha256=legacy_cover_meta.sha256,
            meta_json={"dev": legacy_cover_meta.dev, "ino": legacy_cover_meta.ino, "timestamp_ms": 0},
            now=clock(),
        )
        legacy_s0_path = cfg.cache_dir / f"item_{legacy_id}_sprite_0.jpg"
        legacy_s0_meta = write_bytes_atomic(legacy_s0_path, sheet0_bytes)
        legacy_s1_path = cfg.cache_dir / f"item_{legacy_id}_sprite_1.jpg"
        legacy_s1_meta = write_bytes_atomic(legacy_s1_path, sheet1_bytes)
        legacy_grid_meta = {
            "img_x_len": cols,
            "img_y_len": rows,
            "img_x_size": tile_w,
            "img_y_size": tile_h,
            "index_sec": index_sec,
        }
        # Insert sprite_1 with older timestamp than sprite_0 to prove filename-based sheet sorting.
        await db.upsert_asset(
            item_id=legacy_id,
            kind="sprite",
            path=str(legacy_s1_path),
            size_bytes=legacy_s1_meta.size,
            sha256=legacy_s1_meta.sha256,
            meta_json=legacy_grid_meta,
            now=clock(),
        )
        await db.upsert_asset(
            item_id=legacy_id,
            kind="sprite",
            path=str(legacy_s0_path),
            size_bytes=legacy_s0_meta.size,
            sha256=legacy_s0_meta.sha256,
            meta_json=legacy_grid_meta,
            now=clock.advance(10.0),
        )

        # Case C: Xiaohongshu content_kind="note" still returns original note images FIRST.
        note_item = await db.upsert_item(
            platform="xhs",
            content_id="xhs_note_imgs",
            content_kind="note",
            source_type="share",
            priority=0,
            title="XHS multi-image note",
            url="https://xhs.example/xhs_note_imgs",
            status="ready",
            full_text="Xiaohongshu note body",
        )
        note_id = int(note_item["id"])
        for n_idx, raw_img in enumerate((note_img0_bytes, note_img1_bytes)):
            n_path = cfg.cache_dir / f"item_{note_id}_img_{n_idx}.img"
            n_meta = write_bytes_atomic(n_path, raw_img)
            await db.upsert_asset(
                item_id=note_id,
                kind="image",
                path=str(n_path),
                size_bytes=n_meta.size,
                sha256=n_meta.sha256,
                meta_json={"dev": n_meta.dev, "ino": n_meta.ino, "timestamp_ms": n_idx * 1000},
                now=clock(),
            )

        # Case D: Video with ONLY a cover (no sprite/video) still falls back to cover gracefully.
        cover_only_item = await db.upsert_item(
            platform="youtube",
            content_id="yt_cover_only",
            content_kind="video",
            source_type="share",
            priority=0,
            title="Cover-only video",
            url="https://youtube.example/yt_cover_only",
            duration_sec=120.0,
            status="ready",
            full_text="Transcript without sprite",
        )
        cover_only_id = int(cover_only_item["id"])
        co_path = cfg.cache_dir / f"item_{cover_only_id}_img_0.img"
        co_meta = write_bytes_atomic(co_path, cover_bytes)
        await db.upsert_asset(
            item_id=cover_only_id,
            kind="image",
            path=str(co_path),
            size_bytes=co_meta.size,
            sha256=co_meta.sha256,
            meta_json={"dev": co_meta.dev, "ino": co_meta.ino, "timestamp_ms": 0, "role": "cover"},
            now=clock(),
        )

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Verify BOTH newly ingested video (Case A) and legacy row (Case B) via /mcp/ get_frames!
            for target_id in (video_id, legacy_id):
                resp = await _mcp_rpc(
                    client,
                    mcp_key,
                    "tools/call",
                    {
                        "name": "get_frames",
                        "arguments": {
                            "item_id": target_id,
                            "timestamps_ms": [347000, 407000, 642000],
                        },
                    },
                )
                structured = resp["result"]["structuredContent"]
                assert structured["count"] == 3
                frame_metas = structured["frames"]
                assert [f["source"] for f in frame_metas] == [
                    "bilibili_videoshot",
                    "bilibili_videoshot",
                    "bilibili_videoshot",
                ]
                assert [f["timestamp_ms"] for f in frame_metas] == [345000, 405000, 640000]
                assert all(f["width"] == tile_w and f["height"] == tile_h for f in frame_metas)

                img_parts = [c for c in resp["result"]["content"] if c["type"] == "image"]
                assert len(img_parts) == 3
                c0 = _center_rgb(base64.b64decode(img_parts[0]["data"]))
                c1 = _center_rgb(base64.b64decode(img_parts[1]["data"]))
                c2 = _center_rgb(base64.b64decode(img_parts[2]["data"]))
                # Sheet 0 tile 69 (GREEN), Sheet 0 tile 81 (BLUE), Sheet 1 tile 28 (YELLOW) — NOT cover RED!
                assert c0[1] > 180 and c0[0] < 80 and c0[2] < 80, f"Expected GREEN tile, got {c0}"
                assert c1[2] > 180 and c1[0] < 80 and c1[1] < 120, f"Expected BLUE tile, got {c1}"
                assert c2[0] > 200 and c2[1] > 180 and c2[2] < 80, f"Expected YELLOW tile, got {c2}"

            # Also check get_item(preview_frames=3) returns 3 videoshot frames, not cover.jpg!
            item_resp = await _mcp_rpc(
                client,
                mcp_key,
                "tools/call",
                {"name": "get_item", "arguments": {"item_id": video_id, "preview_frames": 3}},
            )
            preview_metas = item_resp["result"]["structuredContent"]["preview_frames"]
            assert len(preview_metas) == 3
            assert all(f["source"] == "bilibili_videoshot" for f in preview_metas)
            assert all(f["width"] == tile_w and f["height"] == tile_h for f in preview_metas)

            # Case C: XHS note returns original note images FIRST.
            note_resp = await _mcp_rpc(
                client,
                mcp_key,
                "tools/call",
                {"name": "get_frames", "arguments": {"item_id": note_id}},
            )
            note_metas = note_resp["result"]["structuredContent"]["frames"]
            assert len(note_metas) == 2
            assert all(f["source"] == "image" for f in note_metas)
            assert all(f["width"] == 800 and f["height"] == 600 for f in note_metas)

            # Case D: Video with ONLY cover still returns cover as last-resort fallback.
            co_resp = await _mcp_rpc(
                client,
                mcp_key,
                "tools/call",
                {"name": "get_frames", "arguments": {"item_id": cover_only_id, "timestamps_ms": [30000]}},
            )
            co_metas = co_resp["result"]["structuredContent"]["frames"]
            assert len(co_metas) == 1
            assert co_metas[0]["source"] == "cover"
            co_img = next(c for c in co_resp["result"]["content"] if c["type"] == "image")
            co_rgb = _center_rgb(base64.b64decode(co_img["data"]))
            assert co_rgb[0] > 180 and co_rgb[1] < 80 and co_rgb[2] < 80, f"Expected RED cover, got {co_rgb}"
