"""Dedicated 1-collection-per-platform poller enforcing Invariants I1, I2, I4, and I5.

Invariants enforced:
- **I1 (Baseline silence)**: When ``baseline_at IS NULL``, a full scan records all existing
  items in ``seen_items(in_baseline=1)`` and sets ``baseline_at``, creating ZERO items,
  ZERO processing jobs, and ZERO Dot events.
- **I2 (Pagination termination)**: Whenever ``page.has_more`` is ``False``, pagination
  ALWAYS terminates cleanly even if ``page.next_cursor`` is non-empty.
- **I4 (Deduplication closure)**: Duplicate ``content_id``s within or across pages are
  deduplicated before calling ``record_seen_items`` or enqueueing items.
- **I5 (Incremental watermark & daily reconcile)**:
  - Normal incremental scans stop early ONLY after encountering ``K = 5`` consecutive
    already-seen items (or reaching ``has_more == False``), preventing pinned/reordered
    items from hiding newly added content.
  - Newly discovered items are submitted immediately per page (not buffered until end).
  - Daily full reconcile (every 24h) walks all pages to catch any missed items without
    overwriting already-processed items.
  - Any error (network/risk/auth) NEVER advances ``baseline_at``, ``last_scan_at``, or
    cursor.

Polling cadence & risk backoff (SPEC §4.1):
- ``youtube`` / ``bilibili``: 10 min (600s) + ``±15s`` jitter.
- ``xhs`` / ``douyin``: 45 min (2700s); on 403/captcha/empty-shell, exponential backoff
  ``45m -> 2h -> 6h -> pause & mark auth_expired``.
- Completely isolated from the direct share lane (``POST /api/ingest``).
"""

from __future__ import annotations

import asyncio
import contextlib
import random
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

import structlog

from let_dot_watch.config import SecretStore, Settings
from let_dot_watch.db import Database
from let_dot_watch.sources.base import (
    CollectionEntry,
    CollectionPage,
    Platform,
    SourceAdapter,
    SourceAuthExpiredError,
    SourceRiskControlError,
)
from let_dot_watch.sources.youtube import validate_youtube_playlist_id

logger = structlog.get_logger(__name__)

CONSECUTIVE_SEEN_STOP: Final[int] = 5
DAILY_RECONCILE_INTERVAL_SEC: Final[int] = 86_400
MAX_PAGES_SAFETY_CAP: Final[int] = 200

FAST_PLATFORMS: Final[frozenset[Platform]] = frozenset({"youtube", "bilibili"})
SLOW_PLATFORMS: Final[frozenset[Platform]] = frozenset({"xhs", "douyin"})

#: Exponential backoff sequence for xhs/douyin on 403/captcha/empty-shell:
#: fail 1 -> 45m, fail 2 -> 2h, fail 3 -> 6h, fail >= 4 -> pause & mark auth_expired.
SLOW_RISK_BACKOFF_SCHEDULE: Final[tuple[int, ...]] = (2700, 7200, 21600)
FAST_RISK_BACKOFF_SCHEDULE: Final[tuple[int, ...]] = (600, 1800, 3600, 7200)


@dataclass(frozen=True, slots=True)
class BackoffDecision:
    """Computed next-run delay and source state after a poll error."""

    delay_sec: float | None
    auth_state: str
    pause_source: bool
    consecutive_fails: int


@dataclass(frozen=True, slots=True)
class PureScanResult:
    """Outcome of a pure (in-memory) paginated collection walk."""

    is_baseline: bool
    pages_fetched: int
    total_seen_unique: int
    new_entries: list[CollectionEntry] = field(default_factory=list)
    baseline_ids: list[str] = field(default_factory=list)
    stopped_early_k: bool = False
    stopped_reason: str = "end_of_collection"


@dataclass(frozen=True, slots=True)
class PollScanOutcome:
    """Outcome of one DB-backed collection scan."""

    platform: Platform
    source_id: int
    is_baseline: bool
    is_reconcile: bool
    pages_fetched: int
    recorded_seen: int
    enqueued_item_ids: list[int] = field(default_factory=list)
    stopped_early_k: bool = False
    error: str | None = None
    auth_state: str = "ok"


def compute_normal_delay(
    platform: Platform,
    *,
    interval_sec: int | None = None,
    jitter_sec: int = 15,
    rng: Callable[[float, float], float] = random.uniform,
) -> float:
    """Compute next poll delay for a healthy source."""
    if interval_sec is not None and interval_sec >= 60:
        base = float(interval_sec)
    else:
        base = 600.0 if platform in FAST_PLATFORMS else 2700.0
    if platform in FAST_PLATFORMS and jitter_sec > 0:
        delta = float(rng(-jitter_sec, jitter_sec))
        return max(60.0, base + delta)
    return base


def compute_risk_backoff(
    platform: Platform,
    consecutive_fails: int,
    *,
    is_auth_expired: bool = False,
) -> BackoffDecision:
    """Compute exponential backoff or auth_expired pause for risk/auth failures (SPEC §4.1)."""
    fails = max(1, int(consecutive_fails))
    if is_auth_expired:
        return BackoffDecision(
            delay_sec=None,
            auth_state="auth_expired",
            pause_source=True,
            consecutive_fails=fails,
        )

    if platform in SLOW_PLATFORMS:
        if fails <= len(SLOW_RISK_BACKOFF_SCHEDULE):
            return BackoffDecision(
                delay_sec=float(SLOW_RISK_BACKOFF_SCHEDULE[fails - 1]),
                auth_state="backoff",
                pause_source=False,
                consecutive_fails=fails,
            )
        # 4th consecutive risk control -> pause & mark auth_expired
        return BackoffDecision(
            delay_sec=None,
            auth_state="auth_expired",
            pause_source=True,
            consecutive_fails=fails,
        )

    idx = min(fails - 1, len(FAST_RISK_BACKOFF_SCHEDULE) - 1)
    return BackoffDecision(
        delay_sec=float(FAST_RISK_BACKOFF_SCHEDULE[idx]),
        auth_state="backoff",
        pause_source=False,
        consecutive_fails=fails,
    )


async def walk_collection_pages(
    fetch_page: Callable[[str | None], Awaitable[CollectionPage]],
    *,
    already_seen: set[str],
    is_baseline: bool,
    full_reconcile: bool = False,
    k_consecutive_seen: int = CONSECUTIVE_SEEN_STOP,
    max_pages: int = MAX_PAGES_SAFETY_CAP,
    on_new_entry: Callable[[CollectionEntry], Awaitable[None]] | None = None,
) -> PureScanResult:
    """Pure pagination engine enforcing I1, I2, I4, and I5.

    Args:
        fetch_page: Async callable ``(cursor) -> CollectionPage``.
        already_seen: Existing seen ``content_id``s (mutated in-place only if caller desires;
            internally copied so failed fetches cannot partially corrupt caller's set unless
            new entries were yielded).
        is_baseline: ``True`` when ``baseline_at IS NULL`` (I1: emit ZERO new entries!).
        full_reconcile: ``True`` during daily full reconcile (do not stop early at K).
        k_consecutive_seen: Consecutive seen threshold ``K`` (default 5, I5).
        max_pages: Hard safety cap against runaway pagination.
        on_new_entry: Optional async callback invoked immediately per new entry on its page.
    """
    if k_consecutive_seen < 1:
        raise ValueError("k_consecutive_seen must be >= 1")

    known = set(already_seen)
    scan_seen: set[str] = set()  # I4: deduplicate across & within pages
    visited_cursors: set[str] = set()
    cursor: str | None = None
    pages_fetched = 0
    consecutive_seen = 0
    new_entries: list[CollectionEntry] = []
    baseline_ids: list[str] = []
    stopped_early_k = False
    stopped_reason = "end_of_collection"

    while pages_fetched < max_pages:
        page = await fetch_page(cursor)
        pages_fetched += 1

        for entry in page.items:
            cid = entry.content_id.strip()
            if not cid:
                continue
            # I4: skip duplicates within or across pages
            if cid in scan_seen:
                continue
            scan_seen.add(cid)

            if is_baseline:
                # I1: record into baseline only, NEVER emit new_entries!
                if cid not in known:
                    known.add(cid)
                    baseline_ids.append(cid)
                continue

            if cid in known:
                consecutive_seen += 1
                if not full_reconcile and consecutive_seen >= k_consecutive_seen:
                    stopped_early_k = True
                    stopped_reason = f"consecutive_seen_{k_consecutive_seen}"
                    break
            else:
                consecutive_seen = 0
                known.add(cid)
                new_entries.append(entry)
                if on_new_entry is not None:
                    await on_new_entry(entry)

        if stopped_early_k:
            break

        # I2: has_more == False ALWAYS terminates cleanly even if next_cursor is non-empty!
        if not page.has_more:
            stopped_reason = "has_more_false"
            break

        next_cur = (page.next_cursor or "").strip() or None
        if next_cur is None:
            stopped_reason = "missing_next_cursor"
            break
        if next_cur in visited_cursors:
            stopped_reason = "cursor_cycle_guard"
            break
        visited_cursors.add(next_cur)
        cursor = next_cur
    else:
        stopped_reason = "max_pages_cap"

    return PureScanResult(
        is_baseline=is_baseline,
        pages_fetched=pages_fetched,
        total_seen_unique=len(scan_seen),
        new_entries=new_entries,
        baseline_ids=baseline_ids,
        stopped_early_k=stopped_early_k,
        stopped_reason=stopped_reason,
    )


class CollectionPoller:
    """Dedicated 1-collection-per-platform poller wired to ``Database`` and ``SecretStore``."""

    def __init__(
        self,
        *,
        db: Database,
        settings: Settings,
        secret_store: SecretStore | None = None,
        adapters: Mapping[Platform, SourceAdapter] | None = None,
        clock: Callable[[], float] = time.time,
        rng: Callable[[float, float], float] = random.uniform,
        on_item_enqueued: Callable[[int], Awaitable[None]] | None = None,
    ) -> None:
        self._db = db
        self._settings = settings
        self._secret_store = secret_store
        self._adapters: dict[Platform, SourceAdapter] = dict(adapters or {})
        self._clock = clock
        self._rng = rng
        self._on_item_enqueued = on_item_enqueued
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    def register_adapter(self, adapter: SourceAdapter) -> None:
        self._adapters[adapter.platform] = adapter

    def get_adapter(self, platform: Platform) -> SourceAdapter:
        adapter = self._adapters.get(platform)
        if adapter is None:
            raise KeyError(f"No adapter registered for platform {platform!r}")
        return adapter

    async def bind_source(
        self,
        *,
        platform: Platform,
        collection_id: str,
        label: str = "",
        interval_sec: int | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Bind or update the single dedicated collection for ``platform``."""
        resolved_col = collection_id.strip()
        if platform == "youtube":
            resolved_col = validate_youtube_playlist_id(resolved_col)
        default_interval = (
            self._settings.poll_interval_fast_sec
            if platform in FAST_PLATFORMS
            else self._settings.poll_interval_slow_sec
        )
        return await self._db.upsert_source(
            platform=platform,
            collection_id=resolved_col,
            label=label,
            enabled=enabled,
            interval_sec=interval_sec if interval_sec is not None else default_interval,
            now=self._clock(),
        )

    def _load_auth(self, platform: Platform) -> dict[str, Any] | None:
        if self._secret_store is None:
            return None
        try:
            return self._secret_store.load_platform_auth(platform)
        except Exception as exc:
            logger.warning("poller_auth_load_failed", platform=platform, error=str(exc))
            return None

    async def _load_seen_set(self, source_id: int) -> set[str]:
        async with self._db.read_conn() as conn:
            cur = await conn.execute(
                "SELECT content_id FROM seen_items WHERE source_id = ?",
                (source_id,),
            )
            rows = await cur.fetchall()
            await cur.close()
            return {str(row["content_id"]) for row in rows}

    async def scan_source(
        self,
        source: Mapping[str, Any],
        *,
        force_full_reconcile: bool = False,
    ) -> PollScanOutcome:
        """Scan one dedicated collection source enforcing I1, I2, I4, I5 and risk backoff."""
        source_id = int(source["id"])
        platform: Platform = source["platform"]
        collection_id = str(source["collection_id"])
        is_baseline = source.get("baseline_at") is None
        now = self._clock()

        last_reconcile = source.get("last_reconcile_at")
        is_reconcile = (
            not is_baseline
            and (
                force_full_reconcile
                or last_reconcile is None
                or (now - float(last_reconcile)) >= DAILY_RECONCILE_INTERVAL_SEC
            )
        )

        adapter = self.get_adapter(platform)
        auth = self._load_auth(platform)
        already_seen = await self._load_seen_set(source_id)
        enqueued_ids: list[int] = []

        async def _fetch_page(cursor: str | None) -> CollectionPage:
            return await adapter.fetch_collection_page(collection_id, cursor, auth=auth)

        async def _submit_new_entry(entry: CollectionEntry) -> None:
            # Immediate per-page submission (SPEC §4.1): record seen_items -> upsert_item -> enqueue_job
            t_now = self._clock()
            newly = await self._db.record_seen_items(
                source_id,
                [entry.content_id],
                in_baseline=False,
                now=t_now,
            )
            if not newly:
                return
            item = await self._db.upsert_item(
                platform=platform,
                content_id=entry.content_id,
                part_id=entry.part_id,
                content_kind=entry.content_kind,
                source_type="collection",
                priority=1,
                title=entry.title,
                author=entry.author,
                url=entry.url,
                duration_sec=entry.duration_sec if entry.duration_sec > 0 else None,
                status="queued",
                now=t_now,
            )
            item_id = int(item["id"])
            if item.get("status") not in ("ready", "processing"):
                await self._db.enqueue_job(
                    item_id=item_id,
                    stage="extract",
                    priority=1,
                    now=t_now,
                )
                enqueued_ids.append(item_id)
                if self._on_item_enqueued is not None:
                    await self._on_item_enqueued(item_id)

        try:
            walk = await walk_collection_pages(
                _fetch_page,
                already_seen=already_seen,
                is_baseline=is_baseline,
                full_reconcile=is_reconcile,
                k_consecutive_seen=self._settings.incremental_stop_k,
                on_new_entry=None if is_baseline else _submit_new_entry,
            )
        except (SourceRiskControlError, SourceAuthExpiredError) as exc:
            # I5: NEVER advance baseline_at / last_scan_at on error!
            fails = int(source.get("consecutive_fails", 0)) + 1
            decision = compute_risk_backoff(
                platform,
                fails,
                is_auth_expired=isinstance(exc, SourceAuthExpiredError),
            )
            t_err = self._clock()
            next_run = (t_err + decision.delay_sec) if decision.delay_sec is not None else None
            await self._db.update_source_scan_state(
                source_id,
                next_run_at=next_run,
                consecutive_fails=decision.consecutive_fails,
                auth_state=decision.auth_state,
                enabled=False if decision.pause_source else None,
                now=t_err,
            )
            logger.warning(
                "poller_risk_or_auth_error",
                platform=platform,
                source_id=source_id,
                consecutive_fails=decision.consecutive_fails,
                auth_state=decision.auth_state,
                paused=decision.pause_source,
                error=str(exc),
            )
            return PollScanOutcome(
                platform=platform,
                source_id=source_id,
                is_baseline=is_baseline,
                is_reconcile=is_reconcile,
                pages_fetched=0,
                recorded_seen=0,
                enqueued_item_ids=enqueued_ids,
                error=str(exc),
                auth_state=decision.auth_state,
            )
        except Exception as exc:
            # I5: Network/transient errors NEVER advance watermark/cursor!
            fails = int(source.get("consecutive_fails", 0)) + 1
            t_err = self._clock()
            retry_delay = min(3600.0, 60.0 * (2 ** min(fails - 1, 6)))
            await self._db.update_source_scan_state(
                source_id,
                next_run_at=t_err + retry_delay,
                consecutive_fails=fails,
                now=t_err,
            )
            logger.warning(
                "poller_transient_error",
                platform=platform,
                source_id=source_id,
                consecutive_fails=fails,
                error=str(exc),
            )
            return PollScanOutcome(
                platform=platform,
                source_id=source_id,
                is_baseline=is_baseline,
                is_reconcile=is_reconcile,
                pages_fetched=0,
                recorded_seen=0,
                enqueued_item_ids=enqueued_ids,
                error=str(exc),
                auth_state=str(source.get("auth_state", "ok")),
            )

        t_done = self._clock()
        recorded_seen = len(walk.new_entries)
        if is_baseline:
            # I1: record all baseline IDs with in_baseline=1, ZERO items/jobs/events!
            added = await self._db.record_seen_items(
                source_id,
                walk.baseline_ids,
                in_baseline=True,
                now=t_done,
            )
            recorded_seen = len(added)

        delay = compute_normal_delay(
            platform,
            interval_sec=int(source.get("interval_sec", 0)) or None,
            jitter_sec=self._settings.poll_jitter_sec,
            rng=self._rng,
        )
        await self._db.update_source_scan_state(
            source_id,
            baseline_at=t_done if is_baseline else source.get("baseline_at"),
            last_scan_at=t_done,
            last_reconcile_at=t_done if (is_baseline or is_reconcile) else source.get("last_reconcile_at"),
            next_run_at=t_done + delay,
            consecutive_fails=0,
            auth_state="ok",
            now=t_done,
        )
        return PollScanOutcome(
            platform=platform,
            source_id=source_id,
            is_baseline=is_baseline,
            is_reconcile=is_reconcile,
            pages_fetched=walk.pages_fetched,
            recorded_seen=recorded_seen,
            enqueued_item_ids=enqueued_ids,
            stopped_early_k=walk.stopped_early_k,
            auth_state="ok",
        )

    async def poll_due_sources(self) -> list[PollScanOutcome]:
        """Poll all enabled sources whose ``next_run_at <= now``."""
        now = self._clock()
        sources = await self._db.list_sources(enabled_only=True)
        outcomes: list[PollScanOutcome] = []
        for src in sources:
            platform = src.get("platform")
            if platform not in self._adapters:
                continue
            if src.get("auth_state") == "auth_expired":
                continue
            next_run = src.get("next_run_at")
            if next_run is not None and float(next_run) > now:
                continue
            outcomes.append(await self.scan_source(src))
        return outcomes

    def start(self, *, tick_interval_sec: float = 15.0) -> None:
        """Start background polling loop."""
        if self._task is not None and not self._task.done():
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(
            self._loop(tick_interval_sec=tick_interval_sec),
            name="let-dot-watch-collection-poller",
        )

    async def stop(self) -> None:
        """Stop background polling loop cleanly."""
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def _loop(self, *, tick_interval_sec: float) -> None:
        while not self._stop_event.is_set():
            try:
                await self.poll_due_sources()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.exception("poller_loop_error", error=str(exc))
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=tick_interval_sec)
            except TimeoutError:
                continue


__all__ = [
    "CONSECUTIVE_SEEN_STOP",
    "DAILY_RECONCILE_INTERVAL_SEC",
    "FAST_PLATFORMS",
    "FAST_RISK_BACKOFF_SCHEDULE",
    "SLOW_PLATFORMS",
    "SLOW_RISK_BACKOFF_SCHEDULE",
    "BackoffDecision",
    "CollectionPoller",
    "PollScanOutcome",
    "PureScanResult",
    "compute_normal_delay",
    "compute_risk_backoff",
    "walk_collection_pages",
]
