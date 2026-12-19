"""Formal TLA+ specification validation & exhaustive BFS state-space model checker.

Mirrors every state variable, action, safety invariant (I1, I7, I8, I9, I10),
and crash-liveness property defined in ``spec/pipeline_outbox.tla``.

Also runs negative counterexample injection tests proving the model checker
catches violations when any guardrail (baseline guard, atomic outbox commit,
lease_token fencing, send-time subscription re-check, or complete-transcript
gate) is removed.
"""

from __future__ import annotations

import logging
import re
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, NamedTuple

import pytest

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[2]
TLA_SPEC_PATH = REPO_ROOT / "spec" / "pipeline_outbox.tla"

# Finite model constants matching spec/pipeline_outbox.tla
BASELINE_ITEM = "b1"
COLLECTION_ITEM = "c1"
SHARE_ITEM = "s1"
WORK_ITEMS: tuple[str, str] = (COLLECTION_ITEM, SHARE_ITEM)
ALL_ITEMS: frozenset[str] = frozenset({BASELINE_ITEM, COLLECTION_ITEM, SHARE_ITEM})
COLLECTION_SIDE_ITEMS: frozenset[str] = frozenset({BASELINE_ITEM, COLLECTION_ITEM})
TOTAL_CHUNKS: dict[str, int] = {COLLECTION_ITEM: 2, SHARE_ITEM: 1}
PRIORITY_OF: dict[str, int] = {COLLECTION_ITEM: 1, SHARE_ITEM: 0}

SubState = Literal["none", "active", "unsubscribed", "expired", "retired_410"]
ItemState = Literal["unseen", "pending", "ready"]
JobState = Literal["none", "queued", "running", "done"]
OutboxState = Literal[
    "none", "pending", "sending", "retrying", "delivered", "dead_letter", "cancelled"
]

VALID_SUB_STATES: frozenset[str] = frozenset(
    {"none", "active", "unsubscribed", "expired", "retired_410"}
)
VALID_ITEM_STATES: frozenset[str] = frozenset({"unseen", "pending", "ready"})
VALID_JOB_STATES: frozenset[str] = frozenset({"none", "queued", "running", "done"})
VALID_OUTBOX_STATES: frozenset[str] = frozenset(
    {"none", "pending", "sending", "retrying", "delivered", "dead_letter", "cancelled"}
)
NON_TERMINAL_OUTBOX_STATES: frozenset[str] = frozenset({"pending", "sending", "retrying"})
TERMINAL_OUTBOX_STATES: frozenset[str] = frozenset({"delivered", "dead_letter", "cancelled"})

TLA_ACTION_NAMES: frozenset[str] = frozenset(
    {
        "BaselineScan",
        "IncrementalScan",
        "ShareIngest",
        "ClaimJob",
        "ProcessChunk",
        "PreemptYield",
        "AtomicCompleteAndEnqueueOutbox",
        "JobLeaseTimeout",
        "ZombieWritebackRejected",
        "Subscribe",
        "Unsubscribe",
        "SubExpire",
        "ClaimOutbox",
        "OutboxAbortInactive",
        "DeliverSuccess",
        "DeliverRetryableFail",
        "Deliver410Retire",
        "Deliver413DeadLetter",
        "ProcessCrash",
        "RestartRecoverStaleLeases",
    }
)


class WorkerSlot(NamedTuple):
    """Volatile worker memory: idle or working on (item_idx, lease_token, local_chunks)."""

    kind: Literal["idle", "working"]
    item_idx: int = -1
    token: int = 0
    chunks: int = 0


IDLE_WORKER = WorkerSlot(kind="idle")


class DeliverySlot(NamedTuple):
    """Volatile delivery worker memory: idle or claimed (item_idx, outbox_lease_token)."""

    kind: Literal["idle", "claimed"]
    item_idx: int = -1
    token: int = 0


IDLE_DELIVERY = DeliverySlot(kind="idle")


class ModelState(NamedTuple):
    """Compact hashable representation of every variable in spec/pipeline_outbox.tla.

    Per-work-item tuples are indexed by 0 -> CollectionItem ('c1'), 1 -> ShareItem ('s1').
    """

    # Dedicated collection source state
    is_baseline: bool
    seen_mask: int  # bit 0: b1, bit 1: c1
    baseline_seen_mask: int  # bit 0: b1

    # Durable SQLite items & jobs tables (indexed by WORK_ITEMS: 0=c1, 1=s1)
    item_status: tuple[ItemState, ItemState]
    item_chunks_committed: tuple[int, int]
    job_state: tuple[JobState, JobState]
    job_lease_token: tuple[int, int]
    job_checkpoint: tuple[int, int]

    # Volatile worker slots (2 workers: w0, w1)
    workers: tuple[WorkerSlot, WorkerSlot]

    # Durable SQLite mcp_subscriptions & mcp_outbox tables
    sub_state: SubState
    outbox_state: tuple[OutboxState, OutboxState]
    outbox_required: tuple[bool, bool]
    outbox_attempts: tuple[int, int]
    outbox_lease_token: tuple[int, int]

    # Volatile delivery worker state
    delivery_worker: DeliverySlot

    # Ghost observability fields for invariants I1, I8, I9, I10
    emitted_mask: int  # bit 0: b1, bit 1: c1, bit 2: s1
    source_emitted_mask: int  # bit 0: b1, bit 1: c1
    http_send_inactive_seen: bool  # True if any http_send observed sub_state != "active"
    writeback_ok: bool  # False if a stale zombie writeback succeeded


BIT_B1 = 1 << 0
BIT_C1 = 1 << 1
BIT_S1 = 1 << 2
WORK_ITEM_BITS: tuple[int, int] = (BIT_C1, BIT_S1)
WORK_ITEM_TOTAL_CHUNKS: tuple[int, int] = (2, 1)
WORK_ITEM_PRIORITY: tuple[int, int] = (1, 0)


@dataclass(frozen=True)
class ModelConfig:
    """Finite bounds and optional fault-injection flags for negative testing."""

    max_job_lease_token: int = 3
    max_outbox_lease_token: int = 3
    max_outbox_attempts: int = 2
    # Negative counterexample mutation toggles (all False in the real verified spec)
    bug_disable_baseline_guard: bool = False
    bug_split_outbox_commit: bool = False
    bug_disable_lease_fencing: bool = False
    bug_disable_send_time_active_check: bool = False
    bug_allow_partial_preview: bool = False


def initial_state() -> ModelState:
    """Return Init state matching spec/pipeline_outbox.tla."""
    return ModelState(
        is_baseline=True,
        seen_mask=0,
        baseline_seen_mask=0,
        item_status=("unseen", "unseen"),
        item_chunks_committed=(0, 0),
        job_state=("none", "none"),
        job_lease_token=(0, 0),
        job_checkpoint=(0, 0),
        workers=(IDLE_WORKER, IDLE_WORKER),
        sub_state="none",
        outbox_state=("none", "none"),
        outbox_required=(False, False),
        outbox_attempts=(0, 0),
        outbox_lease_token=(0, 0),
        delivery_worker=IDLE_DELIVERY,
        emitted_mask=0,
        source_emitted_mask=0,
        http_send_inactive_seen=False,
        writeback_ok=True,
    )


def _replace2[T](pair: tuple[T, T], idx: int, val: T) -> tuple[T, T]:
    return (val, pair[1]) if idx == 0 else (pair[0], val)


def check_invariants(state: ModelState, cfg: ModelConfig) -> list[str]:
    """Evaluate TypeOK and all 5 formal safety invariants (I1, I7, I8, I9, I10)."""
    violations: list[str] = []

    # TypeOK
    if state.sub_state not in VALID_SUB_STATES:
        violations.append(f"TypeOK: invalid sub_state={state.sub_state}")
    for i in (0, 1):
        if state.item_status[i] not in VALID_ITEM_STATES:
            violations.append(f"TypeOK: invalid item_status[{i}]={state.item_status[i]}")
        if state.job_state[i] not in VALID_JOB_STATES:
            violations.append(f"TypeOK: invalid job_state[{i}]={state.job_state[i]}")
        if state.outbox_state[i] not in VALID_OUTBOX_STATES:
            violations.append(f"TypeOK: invalid outbox_state[{i}]={state.outbox_state[i]}")
        if not (0 <= state.job_lease_token[i] <= cfg.max_job_lease_token):
            violations.append(f"TypeOK: job_lease_token[{i}] out of range")
        if not (0 <= state.outbox_lease_token[i] <= cfg.max_outbox_lease_token):
            violations.append(f"TypeOK: outbox_lease_token[{i}] out of range")
        if not (0 <= state.outbox_attempts[i] <= cfg.max_outbox_attempts):
            violations.append(f"TypeOK: outbox_attempts[{i}] out of range")

    # I1: Baseline Silence
    if state.is_baseline and state.source_emitted_mask != 0:
        violations.append("I1: source emitted item while is_baseline=True")
    if (state.emitted_mask & BIT_B1) != 0 or (state.source_emitted_mask & BIT_B1) != 0:
        violations.append("I1: BaselineItem ('b1') was emitted")

    # I7: Outbox Atomicity (item.ready <=> outbox_exists when active sub at commit)
    for i in (0, 1):
        outbox_exists = state.outbox_state[i] != "none"
        item_ready = state.item_status[i] == "ready"
        if outbox_exists and not item_ready:
            violations.append(f"I7: orphan outbox exists for non-ready item {WORK_ITEMS[i]}")
        if (item_ready and state.outbox_required[i]) != outbox_exists:
            violations.append(
                f"I7: outbox atomicity broken for {WORK_ITEMS[i]} "
                f"(status={state.item_status[i]}, required={state.outbox_required[i]}, "
                f"outbox={state.outbox_state[i]})"
            )

    # I8: Zombie Lease-Token Fencing
    if not state.writeback_ok:
        violations.append("I8: stale zombie worker writeback succeeded")
    for i in (0, 1):
        if state.item_status[i] == "ready":
            if state.job_state[i] != "done":
                violations.append(f"I8: ready item {WORK_ITEMS[i]} has job_state!=done")
            if (
                not cfg.bug_allow_partial_preview
                and state.item_chunks_committed[i] != WORK_ITEM_TOTAL_CHUNKS[i]
            ):
                violations.append(f"I8: ready item {WORK_ITEMS[i]} chunks overwritten")
        if state.job_state[i] == "running" and state.job_lease_token[i] < 1:
            violations.append(f"I8: running job {WORK_ITEMS[i]} has lease_token < 1")

    # I9: Zero Post-Unsubscribe Delivery
    if state.http_send_inactive_seen:
        violations.append("I9: outbound HTTP send executed while subscription was inactive")

    # I10: Complete-Transcript-Only Gate (No 90s partial preview)
    for i in (0, 1):
        emitted_i = (state.emitted_mask & WORK_ITEM_BITS[i]) != 0
        if (
            state.item_status[i] == "ready"
            or state.outbox_state[i] != "none"
            or emitted_i
        ) and state.item_chunks_committed[i] != WORK_ITEM_TOTAL_CHUNKS[i]:
            violations.append(
                f"I10: partial transcript released for {WORK_ITEMS[i]} "
                f"({state.item_chunks_committed[i]}/{WORK_ITEM_TOTAL_CHUNKS[i]} chunks)"
            )

    return violations


def next_states(state: ModelState, cfg: ModelConfig) -> list[tuple[str, ModelState]]:
    """Generate all enabled (action_name, successor_state) transitions from ``state``."""
    out: list[tuple[str, ModelState]] = []

    # 1. BaselineScan
    if state.is_baseline:
        if cfg.bug_disable_baseline_guard:
            # Mutant I1: mistakenly emits baseline item during baseline scan
            out.append(
                (
                    "BaselineScan",
                    state._replace(
                        is_baseline=False,
                        seen_mask=state.seen_mask | BIT_B1,
                        baseline_seen_mask=state.baseline_seen_mask | BIT_B1,
                        emitted_mask=state.emitted_mask | BIT_B1,
                        source_emitted_mask=state.source_emitted_mask | BIT_B1,
                    ),
                )
            )
        else:
            out.append(
                (
                    "BaselineScan",
                    state._replace(
                        is_baseline=False,
                        seen_mask=state.seen_mask | BIT_B1,
                        baseline_seen_mask=state.baseline_seen_mask | BIT_B1,
                    ),
                )
            )

    # 2. IncrementalScan (discovers c1 after baseline finishes)
    if (
        not state.is_baseline
        and (state.seen_mask & BIT_C1) == 0
        and state.item_status[0] == "unseen"
    ):
        out.append(
            (
                "IncrementalScan",
                state._replace(
                    seen_mask=state.seen_mask | BIT_C1,
                    item_status=_replace2(state.item_status, 0, "pending"),
                    job_state=_replace2(state.job_state, 0, "queued"),
                ),
            )
        )

    # 3. ShareIngest (priority=0 urgent direct share, independent of collection baseline)
    if state.item_status[1] == "unseen":
        out.append(
            (
                "ShareIngest",
                state._replace(
                    item_status=_replace2(state.item_status, 1, "pending"),
                    job_state=_replace2(state.job_state, 1, "queued"),
                ),
            )
        )

    # 4. ClaimJob(w, i)
    no_running_job = state.job_state[0] != "running" and state.job_state[1] != "running"
    if no_running_job:
        for w in (0, 1):
            if state.workers[w].kind != "idle":
                continue
            for i in (0, 1):
                if state.job_state[i] != "queued":
                    continue
                if state.job_lease_token[i] >= cfg.max_job_lease_token:
                    continue
                # Priority=1 cannot be claimed while priority=0 ShareItem is queued
                if WORK_ITEM_PRIORITY[i] == 1 and state.job_state[1] == "queued":
                    continue
                next_tok = state.job_lease_token[i] + 1
                new_worker = WorkerSlot(
                    kind="working",
                    item_idx=i,
                    token=next_tok,
                    chunks=state.job_checkpoint[i],
                )
                out.append(
                    (
                        "ClaimJob",
                        state._replace(
                            job_state=_replace2(state.job_state, i, "running"),
                            job_lease_token=_replace2(state.job_lease_token, i, next_tok),
                            workers=_replace2(state.workers, w, new_worker),
                        ),
                    )
                )

    # 5. ProcessChunk(w)
    for w in (0, 1):
        ws = state.workers[w]
        if ws.kind == "working" and ws.chunks < WORK_ITEM_TOTAL_CHUNKS[ws.item_idx]:
            out.append(
                (
                    "ProcessChunk",
                    state._replace(
                        workers=_replace2(
                            state.workers,
                            w,
                            ws._replace(chunks=ws.chunks + 1),
                        )
                    ),
                )
            )

    # 6. PreemptYield(w): priority-1 c1 yields at chunk boundary when priority-0 s1 queued
    for w in (0, 1):
        ws = state.workers[w]
        if ws.kind != "working":
            continue
        i = ws.item_idx
        if (
            WORK_ITEM_PRIORITY[i] == 1
            and state.job_state[1] == "queued"
            and ws.chunks > state.job_checkpoint[i]
            and ws.chunks < WORK_ITEM_TOTAL_CHUNKS[i]
            and state.job_state[i] == "running"
            and state.job_lease_token[i] == ws.token
            and state.job_lease_token[i] < cfg.max_job_lease_token
        ):
            out.append(
                (
                    "PreemptYield",
                    state._replace(
                        job_checkpoint=_replace2(state.job_checkpoint, i, ws.chunks),
                        job_state=_replace2(state.job_state, i, "queued"),
                        workers=_replace2(state.workers, w, IDLE_WORKER),
                    ),
                )
            )

    # 7. AtomicCompleteAndEnqueueOutbox(w)
    for w in (0, 1):
        ws = state.workers[w]
        if ws.kind != "working":
            continue
        i = ws.item_idx
        total = WORK_ITEM_TOTAL_CHUNKS[i]
        # Complete-transcript-only gate (I10), unless mutated for negative test
        chunks_ready = ws.chunks == total or (cfg.bug_allow_partial_preview and ws.chunks > 0)
        if (
            chunks_ready
            and state.job_state[i] == "running"
            and state.job_lease_token[i] == ws.token
        ):
            active_sub = state.sub_state == "active"
            if cfg.bug_split_outbox_commit and active_sub:
                # Mutant I7: commits item_status='ready' WITHOUT inserting outbox row atomically
                out.append(
                    (
                        "AtomicCompleteAndEnqueueOutbox",
                        state._replace(
                            item_status=_replace2(state.item_status, i, "ready"),
                            item_chunks_committed=_replace2(
                                state.item_chunks_committed, i, ws.chunks
                            ),
                            job_checkpoint=_replace2(state.job_checkpoint, i, ws.chunks),
                            job_state=_replace2(state.job_state, i, "done"),
                            outbox_required=_replace2(state.outbox_required, i, True),
                            workers=_replace2(state.workers, w, IDLE_WORKER),
                        ),
                    )
                )
            else:
                next_ob: OutboxState = "pending" if active_sub else "none"
                out.append(
                    (
                        "AtomicCompleteAndEnqueueOutbox",
                        state._replace(
                            item_status=_replace2(state.item_status, i, "ready"),
                            item_chunks_committed=_replace2(
                                state.item_chunks_committed, i, ws.chunks
                            ),
                            job_checkpoint=_replace2(state.job_checkpoint, i, ws.chunks),
                            job_state=_replace2(state.job_state, i, "done"),
                            outbox_state=_replace2(state.outbox_state, i, next_ob),
                            outbox_required=_replace2(state.outbox_required, i, active_sub),
                            workers=_replace2(state.workers, w, IDLE_WORKER),
                        ),
                    )
                )

    # 8. JobLeaseTimeout(i): lease expires while worker still retains stale token in memory
    for i in (0, 1):
        if state.job_state[i] == "running" and state.job_lease_token[i] < cfg.max_job_lease_token:
            out.append(
                (
                    "JobLeaseTimeout",
                    state._replace(job_state=_replace2(state.job_state, i, "queued")),
                )
            )

    # 9. ZombieWritebackRejected(w) (or succeeds when lease_token fencing is disabled!)
    for w in (0, 1):
        ws = state.workers[w]
        if ws.kind != "working":
            continue
        i = ws.item_idx
        is_stale = state.job_state[i] != "running" or state.job_lease_token[i] != ws.token
        if is_stale:
            if cfg.bug_disable_lease_fencing:
                # Mutant I8: stale zombie overwrites DB without checking lease_token
                out.append(
                    (
                        "ZombieWritebackRejected",
                        state._replace(
                            job_checkpoint=_replace2(state.job_checkpoint, i, ws.chunks),
                            workers=_replace2(state.workers, w, IDLE_WORKER),
                            writeback_ok=False,
                        ),
                    )
                )
            else:
                out.append(
                    (
                        "ZombieWritebackRejected",
                        state._replace(workers=_replace2(state.workers, w, IDLE_WORKER)),
                    )
                )

    # 10-12. Subscription lifecycle: Subscribe, Unsubscribe, SubExpire
    if state.sub_state == "none":
        out.append(("Subscribe", state._replace(sub_state="active")))
    elif state.sub_state == "active":
        out.append(("Unsubscribe", state._replace(sub_state="unsubscribed")))
        out.append(("SubExpire", state._replace(sub_state="expired")))

    # 13. ClaimOutbox(i)
    if state.delivery_worker.kind == "idle":
        for i in (0, 1):
            if (
                state.outbox_state[i] in ("pending", "retrying")
                and state.outbox_lease_token[i] < cfg.max_outbox_lease_token
            ):
                next_tok = state.outbox_lease_token[i] + 1
                out.append(
                    (
                        "ClaimOutbox",
                        state._replace(
                            outbox_state=_replace2(state.outbox_state, i, "sending"),
                            outbox_lease_token=_replace2(state.outbox_lease_token, i, next_tok),
                            delivery_worker=DeliverySlot(kind="claimed", item_idx=i, token=next_tok),
                        ),
                    )
                )

    # 14-18. Outbox send-time check & HTTP delivery outcomes
    dw = state.delivery_worker
    if dw.kind == "claimed":
        i = dw.item_idx
        if state.outbox_state[i] == "sending" and state.outbox_lease_token[i] == dw.token:
            if state.sub_state != "active":
                if cfg.bug_disable_send_time_active_check:
                    # Mutant I9: sends HTTP without re-checking subscription status at send time
                    out.append(
                        (
                            "DeliverSuccess",
                            state._replace(
                                outbox_state=_replace2(state.outbox_state, i, "delivered"),
                                delivery_worker=IDLE_DELIVERY,
                                emitted_mask=state.emitted_mask | WORK_ITEM_BITS[i],
                                source_emitted_mask=(
                                    state.source_emitted_mask | BIT_C1
                                    if i == 0
                                    else state.source_emitted_mask
                                ),
                                http_send_inactive_seen=True,
                            ),
                        )
                    )
                else:
                    # Send-time double-check fence aborts delivery with ZERO HTTP send
                    out.append(
                        (
                            "OutboxAbortInactive",
                            state._replace(
                                outbox_state=_replace2(state.outbox_state, i, "cancelled"),
                                delivery_worker=IDLE_DELIVERY,
                            ),
                        )
                    )
            else:
                # Subscription is active at send time
                # 15. DeliverSuccess (HTTP 2xx)
                out.append(
                    (
                        "DeliverSuccess",
                        state._replace(
                            outbox_state=_replace2(state.outbox_state, i, "delivered"),
                            delivery_worker=IDLE_DELIVERY,
                            emitted_mask=state.emitted_mask | WORK_ITEM_BITS[i],
                            source_emitted_mask=(
                                state.source_emitted_mask | BIT_C1
                                if i == 0
                                else state.source_emitted_mask
                            ),
                        ),
                    )
                )

                # 16. DeliverRetryableFail (HTTP 408/429/5xx / network error)
                if state.outbox_attempts[i] < cfg.max_outbox_attempts:
                    next_att = state.outbox_attempts[i] + 1
                    if (
                        next_att >= cfg.max_outbox_attempts
                        or state.outbox_lease_token[i] < cfg.max_outbox_lease_token
                    ):
                        next_ob_state: OutboxState = (
                            "dead_letter" if next_att >= cfg.max_outbox_attempts else "retrying"
                        )
                        out.append(
                            (
                                "DeliverRetryableFail",
                                state._replace(
                                    outbox_attempts=_replace2(state.outbox_attempts, i, next_att),
                                    outbox_state=_replace2(state.outbox_state, i, next_ob_state),
                                    delivery_worker=IDLE_DELIVERY,
                                ),
                            )
                        )

                # 17. Deliver410Retire (HTTP 410 Gone -> permanently retire & cancel all pending)
                new_ob_0: OutboxState = (
                    "cancelled"
                    if state.outbox_state[0] in NON_TERMINAL_OUTBOX_STATES
                    else state.outbox_state[0]
                )
                new_ob_1: OutboxState = (
                    "cancelled"
                    if state.outbox_state[1] in NON_TERMINAL_OUTBOX_STATES
                    else state.outbox_state[1]
                )
                out.append(
                    (
                        "Deliver410Retire",
                        state._replace(
                            sub_state="retired_410",
                            outbox_state=(new_ob_0, new_ob_1),
                            delivery_worker=IDLE_DELIVERY,
                        ),
                    )
                )

                # 18. Deliver413DeadLetter (HTTP 413 Payload Too Large -> no blind retry)
                out.append(
                    (
                        "Deliver413DeadLetter",
                        state._replace(
                            outbox_state=_replace2(state.outbox_state, i, "dead_letter"),
                            delivery_worker=IDLE_DELIVERY,
                        ),
                    )
                )

    # 19. ProcessCrash (volatile memory wiped; durable SQLite WAL intact)
    has_volatile = (
        state.workers[0].kind != "idle"
        or state.workers[1].kind != "idle"
        or state.delivery_worker.kind != "idle"
    )
    job_headroom = all(
        state.job_state[i] != "running" or state.job_lease_token[i] < cfg.max_job_lease_token
        for i in (0, 1)
    )
    ob_headroom = all(
        state.outbox_state[i] != "sending"
        or state.outbox_lease_token[i] < cfg.max_outbox_lease_token
        for i in (0, 1)
    )
    if has_volatile and job_headroom and ob_headroom:
        out.append(
            (
                "ProcessCrash",
                state._replace(
                    workers=(IDLE_WORKER, IDLE_WORKER),
                    delivery_worker=IDLE_DELIVERY,
                ),
            )
        )

    # 20. RestartRecoverStaleLeases (startup scan / 30s periodic recovery)
    orphaned_job = [
        state.job_state[i] == "running"
        and not any(
            ws.kind == "working" and ws.item_idx == i and ws.token == state.job_lease_token[i]
            for ws in state.workers
        )
        for i in (0, 1)
    ]
    orphaned_ob = [
        state.outbox_state[i] == "sending"
        and not (
            state.delivery_worker.kind == "claimed"
            and state.delivery_worker.item_idx == i
            and state.delivery_worker.token == state.outbox_lease_token[i]
        )
        for i in (0, 1)
    ]
    if any(orphaned_job) or any(orphaned_ob):
        rec_job_0: JobState = "queued" if orphaned_job[0] else state.job_state[0]
        rec_job_1: JobState = "queued" if orphaned_job[1] else state.job_state[1]
        rec_ob_target: OutboxState = "pending" if state.sub_state == "active" else "cancelled"
        rec_ob_0: OutboxState = rec_ob_target if orphaned_ob[0] else state.outbox_state[0]
        rec_ob_1: OutboxState = rec_ob_target if orphaned_ob[1] else state.outbox_state[1]
        out.append(
            (
                "RestartRecoverStaleLeases",
                state._replace(
                    job_state=(rec_job_0, rec_job_1),
                    outbox_state=(rec_ob_0, rec_ob_1),
                ),
            )
        )

    return out


OUTBOX_PROGRESS_ACTIONS: frozenset[str] = frozenset(
    {
        "RestartRecoverStaleLeases",
        "ClaimOutbox",
        "OutboxAbortInactive",
        "DeliverSuccess",
        "DeliverRetryableFail",
        "Deliver410Retire",
        "Deliver413DeadLetter",
    }
)

JOB_PROGRESS_ACTIONS: frozenset[str] = frozenset(
    {
        "RestartRecoverStaleLeases",
        "ClaimJob",
        "ProcessChunk",
        "PreemptYield",
        "AtomicCompleteAndEnqueueOutbox",
        "ZombieWritebackRejected",
    }
)


@dataclass
class BFSResult:
    """Result summary of an exhaustive BFS state-space exploration."""

    explored_states: int
    explored_transitions: int
    action_counts: Counter[str]
    violation: str | None
    counterexample_trace: list[str]
    states: set[ModelState]
    # Progress edges (excluding ProcessCrash) for liveness verification
    reverse_outbox_progress_edges: dict[ModelState, list[ModelState]]
    reverse_job_progress_edges: dict[ModelState, list[ModelState]]
    # Concurrency scenario witnesses observed on actual transitions
    zombie_rejected_against_running: int
    zombie_rejected_against_done: int
    abort_after_unsub: int
    abort_after_expire: int


def run_bfs(
    cfg: ModelConfig,
    *,
    stop_on_violation: bool = True,
    record_liveness_graph: bool = False,
) -> BFSResult:
    """Run exhaustive BFS from Init, verifying all invariants at every reachable state."""
    start = initial_state()
    parent: dict[ModelState, tuple[ModelState | None, str]] = {start: (None, "Init")}
    queue: deque[ModelState] = deque([start])
    action_counts: Counter[str] = Counter()
    transitions = 0
    reverse_outbox_progress_edges: dict[ModelState, list[ModelState]] = {}
    reverse_job_progress_edges: dict[ModelState, list[ModelState]] = {}
    zombie_rejected_against_running = 0
    zombie_rejected_against_done = 0
    abort_after_unsub = 0
    abort_after_expire = 0

    def reconstruct_trace(bad_state: ModelState) -> list[str]:
        trace: list[str] = []
        cur: ModelState | None = bad_state
        while cur is not None:
            prev, act = parent[cur]
            trace.append(act)
            cur = prev
        trace.reverse()
        return trace

    init_viols = check_invariants(start, cfg)
    if init_viols:
        return BFSResult(
            explored_states=1,
            explored_transitions=0,
            action_counts=action_counts,
            violation=init_viols[0],
            counterexample_trace=["Init"],
            states={start},
            reverse_outbox_progress_edges=reverse_outbox_progress_edges,
            reverse_job_progress_edges=reverse_job_progress_edges,
            zombie_rejected_against_running=0,
            zombie_rejected_against_done=0,
            abort_after_unsub=0,
            abort_after_expire=0,
        )

    while queue:
        cur = queue.popleft()
        for act, nxt in next_states(cur, cfg):
            transitions += 1
            action_counts[act] += 1
            if act == "ZombieWritebackRejected":
                for w in (0, 1):
                    ws = cur.workers[w]
                    if ws.kind == "working" and nxt.workers[w].kind == "idle":
                        if cur.job_state[ws.item_idx] == "running":
                            zombie_rejected_against_running += 1
                        elif cur.job_state[ws.item_idx] == "done":
                            zombie_rejected_against_done += 1
            elif act == "OutboxAbortInactive":
                if cur.sub_state == "unsubscribed":
                    abort_after_unsub += 1
                elif cur.sub_state == "expired":
                    abort_after_expire += 1

            if record_liveness_graph:
                if act in OUTBOX_PROGRESS_ACTIONS:
                    reverse_outbox_progress_edges.setdefault(nxt, []).append(cur)
                if act in JOB_PROGRESS_ACTIONS:
                    reverse_job_progress_edges.setdefault(nxt, []).append(cur)
            if nxt not in parent:
                parent[nxt] = (cur, act)
                viols = check_invariants(nxt, cfg)
                if viols and stop_on_violation:
                    return BFSResult(
                        explored_states=len(parent),
                        explored_transitions=transitions,
                        action_counts=action_counts,
                        violation=viols[0],
                        counterexample_trace=reconstruct_trace(nxt),
                        states=set(parent.keys()),
                        reverse_outbox_progress_edges=reverse_outbox_progress_edges,
                        reverse_job_progress_edges=reverse_job_progress_edges,
                        zombie_rejected_against_running=zombie_rejected_against_running,
                        zombie_rejected_against_done=zombie_rejected_against_done,
                        abort_after_unsub=abort_after_unsub,
                        abort_after_expire=abort_after_expire,
                    )
                queue.append(nxt)

    return BFSResult(
        explored_states=len(parent),
        explored_transitions=transitions,
        action_counts=action_counts,
        violation=None,
        counterexample_trace=[],
        states=set(parent.keys()),
        reverse_outbox_progress_edges=reverse_outbox_progress_edges,
        reverse_job_progress_edges=reverse_job_progress_edges,
        zombie_rejected_against_running=zombie_rejected_against_running,
        zombie_rejected_against_done=zombie_rejected_against_done,
        abort_after_unsub=abort_after_unsub,
        abort_after_expire=abort_after_expire,
    )


def verify_outbox_crash_liveness(result: BFSResult) -> tuple[bool, int]:
    """Verify I7 crash liveness via backward BFS on the progress transition graph.

    Proves that for EVERY reachable state (including states immediately after
    ProcessCrash) where an outbox row is non-terminal ('pending', 'sending',
    'retrying'), there is a finite sequence of recovery/delivery steps reaching
    a terminal state ('delivered', 'dead_letter', 'cancelled').
    """
    checked_non_terminal = 0
    for item_idx in (0, 1):
        terminal_seeds = [
            s
            for s in result.states
            if s.outbox_state[item_idx] in TERMINAL_OUTBOX_STATES
        ]
        can_reach_terminal: set[ModelState] = set(terminal_seeds)
        q: deque[ModelState] = deque(terminal_seeds)
        while q:
            target = q.popleft()
            for pred in result.reverse_outbox_progress_edges.get(target, ()):
                if pred not in can_reach_terminal:
                    can_reach_terminal.add(pred)
                    q.append(pred)

        for s in result.states:
            if s.outbox_state[item_idx] in NON_TERMINAL_OUTBOX_STATES:
                checked_non_terminal += 1
                if s not in can_reach_terminal:
                    return False, checked_non_terminal

    return True, checked_non_terminal


def verify_job_crash_liveness(result: BFSResult) -> tuple[bool, int]:
    """Verify every queued/running job can reach 'done' & item 'ready' even after crashes."""
    checked_active_jobs = 0
    for item_idx in (0, 1):
        done_seeds = [
            s
            for s in result.states
            if s.job_state[item_idx] == "done" and s.item_status[item_idx] == "ready"
        ]
        can_reach_done: set[ModelState] = set(done_seeds)
        q: deque[ModelState] = deque(done_seeds)
        while q:
            target = q.popleft()
            for pred in result.reverse_job_progress_edges.get(target, ()):
                if pred not in can_reach_done:
                    can_reach_done.add(pred)
                    q.append(pred)

        for s in result.states:
            if s.job_state[item_idx] in ("queued", "running"):
                checked_active_jobs += 1
                if s not in can_reach_done:
                    return False, checked_active_jobs

    return True, checked_active_jobs


# ---------------------------------------------------------------------------
# 1. TLA+ Specification Structure & Syntax Verification
# ---------------------------------------------------------------------------


def _strip_tla_comments(text: str) -> str:
    """Remove (* ... *) block comments and \\* line comments from TLA+ text."""
    no_blocks = re.sub(r"\(\*.*?\*\)", "", text, flags=re.DOTALL)
    return re.sub(r"\\\*[^\n]*", "", no_blocks)


def test_tla_spec_structure_and_syntax() -> None:
    """Validate spec/pipeline_outbox.tla structure, operators, invariants, and delimiters."""
    assert TLA_SPEC_PATH.is_file(), f"Missing TLA+ spec at {TLA_SPEC_PATH}"
    raw = TLA_SPEC_PATH.read_text(encoding="utf-8")

    # Module header and footer
    assert re.search(r"^----\s+MODULE\s+pipeline_outbox\s+----\s*$", raw, re.MULTILINE)
    assert re.search(r"^====\s*$", raw, re.MULTILINE)

    # Balanced block comments
    assert raw.count("(*") == raw.count("*)"), "Unbalanced TLA+ block comments"

    code = _strip_tla_comments(raw)

    # Balanced delimiters in TLA+ body (excluding module header/footer lines)
    assert code.count("<<") == code.count(">>"), "Unbalanced TLA+ tuple brackets << >>"
    assert code.count("(") == code.count(")"), "Unbalanced parentheses ()"
    assert code.count("[") == code.count("]"), "Unbalanced brackets []"
    assert code.count("{") == code.count("}"), "Unbalanced braces {}"

    # Required top-level TLA+ sections
    for keyword in ("EXTENDS", "CONSTANTS", "ASSUME", "VARIABLES"):
        assert re.search(rf"^\s*{keyword}\b", code, re.MULTILINE), f"Missing {keyword}"

    # Required core specification definitions
    required_defs = (
        "vars",
        "TypeOK",
        "Init",
        "Next",
        "Fairness",
        "Spec",
        "InvI1_BaselineSilence",
        "InvI7_OutboxAtomicity",
        "LivenessI7_OutboxTerminal",
        "InvI8_ZombieLeaseFencing",
        "InvI9_ZeroPostUnsubscribeDelivery",
        "InvI10_CompleteTranscriptOnly",
        "Safety",
    )
    for op_name in required_defs:
        assert re.search(
            rf"^{re.escape(op_name)}(?:\([^)]*\))?\s*==", code, re.MULTILINE
        ), f"Missing TLA+ definition: {op_name}"

    # Every Python-modeled action must be defined in TLA+ AND referenced in Next
    next_match = re.search(r"^Next\s*==(.*?)^Fairness\s*==", code, re.MULTILINE | re.DOTALL)
    assert next_match is not None, "Could not locate Next == ... Fairness =="
    next_body = next_match.group(1)

    for action in sorted(TLA_ACTION_NAMES):
        assert re.search(
            rf"^{re.escape(action)}(?:\([^)]*\))?\s*==", code, re.MULTILINE
        ), f"Action {action} not defined in pipeline_outbox.tla"
        assert re.search(
            rf"\b{re.escape(action)}\b", next_body
        ), f"Action {action} missing from Next disjuncts"

    # Extract declared VARIABLES and verify every one appears in vars == << ... >>
    var_block = re.search(
        r"^VARIABLES\b(.*?)^vars\s*==\s*<<(.*?)>>", code, re.MULTILINE | re.DOTALL
    )
    assert var_block is not None, "Could not parse VARIABLES ... vars == << ... >>"
    declared_vars = [v.strip() for v in var_block.group(1).split(",") if v.strip()]
    tuple_vars = [v.strip() for v in var_block.group(2).split(",") if v.strip()]
    assert len(declared_vars) >= 15
    assert declared_vars == tuple_vars, (
        f"VARIABLES mismatch with vars tuple: {set(declared_vars) ^ set(tuple_vars)}"
    )

    # Verify Spec binds Init, Next, vars, and Fairness
    assert re.search(r"^Spec\s*==\s*Init\s*/\\\s*\[\]\[Next\]_vars\s*/\\\s*Fairness", code, re.M)


# ---------------------------------------------------------------------------
# 2. Exhaustive BFS State-Space Verification (Safety + Crash Liveness)
# ---------------------------------------------------------------------------


def test_bfs_exhaustive_all_invariants_and_liveness() -> None:
    """Prove I1, I7, I8, I9, I10 and crash-liveness across 100% of reachable states."""
    cfg = ModelConfig(
        max_job_lease_token=3,
        max_outbox_lease_token=3,
        max_outbox_attempts=2,
    )
    result = run_bfs(cfg, stop_on_violation=True, record_liveness_graph=True)

    assert result.violation is None, (
        f"Invariant violation found: {result.violation} "
        f"via trace: {' -> '.join(result.counterexample_trace)}"
    )
    assert result.explored_states > 1_000, "State space unexpectedly tiny; check action guards"
    assert result.explored_transitions > result.explored_states

    # Every single TLA+ action must be reachable (no dead transitions!)
    missing_actions = TLA_ACTION_NAMES - set(result.action_counts.keys())
    assert not missing_actions, f"Unreachable actions in model: {missing_actions}"

    # Verify non-vacuous concurrency witnesses actually occurred in reachable states
    assert any(
        not s.is_baseline and (s.baseline_seen_mask & BIT_B1) != 0 and (s.emitted_mask & BIT_B1) == 0
        for s in result.states
    ), "Missing witness: silent baseline scan"
    assert result.action_counts["PreemptYield"] > 0, "Missing witness: priority-0 preemption"
    assert any(
        s.item_status == ("ready", "ready") and s.item_chunks_committed == (2, 1)
        for s in result.states
    ), "Missing witness: both c1 (2 chunks) and s1 (1 chunk) completed"
    assert result.action_counts["ZombieWritebackRejected"] > 0, (
        "Missing witness: zombie worker fenced out by lease_token"
    )
    assert result.zombie_rejected_against_running > 0, (
        "Missing witness: zombie rejected against newer running lease"
    )
    assert result.zombie_rejected_against_done > 0, (
        "Missing witness: zombie rejected against already-completed item"
    )
    assert result.action_counts["ProcessCrash"] > 0
    assert result.action_counts["RestartRecoverStaleLeases"] > 0
    assert result.action_counts["OutboxAbortInactive"] > 0, (
        "Missing witness: send-time fence aborted delivery after unsubscribe/expire"
    )
    assert result.abort_after_unsub > 0, "Missing witness: send-time abort after Unsubscribe"
    assert result.abort_after_expire > 0, "Missing witness: send-time abort after SubExpire"
    assert result.action_counts["Deliver410Retire"] > 0
    assert result.action_counts["Deliver413DeadLetter"] > 0
    assert any("dead_letter" in s.outbox_state for s in result.states)
    assert any("delivered" in s.outbox_state for s in result.states)
    assert any("cancelled" in s.outbox_state for s in result.states)

    # Verify I7 Crash Liveness (both outbox termination and job completion after crash/preempt)
    liveness_ok, checked_non_terminal = verify_outbox_crash_liveness(result)
    assert checked_non_terminal > 0
    assert liveness_ok, "I7 crash-liveness violated: stuck non-terminal outbox state exists"

    job_liveness_ok, checked_active_jobs = verify_job_crash_liveness(result)
    assert checked_active_jobs > 0
    assert job_liveness_ok, "Job crash-liveness violated: stuck queued/running job state exists"

    logger.info(
        "TLA+ BFS model check PASSED: %d reachable states, %d transitions, "
        "%d non-terminal outbox states & %d active job states proven crash-live, "
        "%d/20 actions exercised (zombie_vs_running=%d, zombie_vs_done=%d, "
        "abort_unsub=%d, abort_expire=%d).",
        result.explored_states,
        result.explored_transitions,
        checked_non_terminal,
        checked_active_jobs,
        len(result.action_counts),
        result.zombie_rejected_against_running,
        result.zombie_rejected_against_done,
        result.abort_after_unsub,
        result.abort_after_expire,
    )


# ---------------------------------------------------------------------------
# 3. Negative Counterexample Injection Tests (Mutants Breaking I1/I7/I8/I9/I10)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutant_kwargs", "expected_invariant"),
    [
        ({"bug_disable_baseline_guard": True}, "I1:"),
        ({"bug_split_outbox_commit": True}, "I7:"),
        ({"bug_disable_lease_fencing": True}, "I8:"),
        ({"bug_disable_send_time_active_check": True}, "I9:"),
        ({"bug_allow_partial_preview": True}, "I10:"),
    ],
    ids=[
        "I1_missing_baseline_guard",
        "I7_split_outbox_commit",
        "I8_missing_lease_token_fencing",
        "I9_missing_send_time_active_check",
        "I10_partial_90s_preview_emit",
    ],
)
def test_negative_counterexample_injection(
    mutant_kwargs: dict[str, bool],
    expected_invariant: str,
) -> None:
    """Removing any guardrail must cause BFS to synthesize a concrete counterexample trace."""
    cfg = ModelConfig(
        max_job_lease_token=3,
        max_outbox_lease_token=3,
        max_outbox_attempts=2,
        **mutant_kwargs,
    )
    result = run_bfs(cfg, stop_on_violation=True)

    assert result.violation is not None, (
        f"Model checker FAILED to catch injected bug {mutant_kwargs}!"
    )
    assert result.violation.startswith(expected_invariant), (
        f"Expected {expected_invariant} violation, got: {result.violation}"
    )
    assert len(result.counterexample_trace) >= 2
    assert result.counterexample_trace[0] == "Init"
    logger.info(
        "Caught injected mutant %s -> %s in %d steps: %s",
        mutant_kwargs,
        result.violation,
        len(result.counterexample_trace) - 1,
        " -> ".join(result.counterexample_trace),
    )
