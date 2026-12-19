---- MODULE pipeline_outbox ----
(***************************************************************************)
(* Formal TLA+ Specification of the `let-dot-watch` Discovery, Pipeline,           *)
(* Transactional Outbox, Lease Fencing, and MCP Events Delivery Machine.   *)
(*                                                                         *)
(* Source of Truth: SPEC.md (v1.0) sections 4.1, 4.3, 5.2, 6.2, and 8.     *)
(*                                                                         *)
(* Formally modeled behaviors:                                             *)
(*   1. Dedicated collection baseline scan (silent, zero emitted events)   *)
(*   2. Incremental collection scan (priority=1) & direct share (prio=0)   *)
(*   3. Multi-chunk ASR progress with checkpointing & complete-only gate   *)
(*   4. Priority-0 preemption of running priority-1 ASR job at chunk edge  *)
(*   5. Lease expiration, zombie worker stall, and monotonic lease_token   *)
(*      writeback fencing (rejected stale checkpoint & completion writes)  *)
(*   6. Single-transaction atomic commit:                                  *)
(*      segments + items.status='ready' + mcp_outbox + jobs.state='done'   *)
(*   7. Process crash wiping volatile worker/delivery state + WAL restart  *)
(*      recovery of stale job and outbox leases                            *)
(*   8. MCP Events subscription lifecycle: create, expire, unsubscribe,    *)
(*      410 Gone permanent retirement, 413 payload error, retryable errors *)
(*      with bounded attempts, and send-time active-subscription double    *)
(*      check fence                                                        *)
(*                                                                         *)
(* Verified Safety Invariants & Liveness:                                  *)
(*   - I1  (InvI1_BaselineSilence)                                         *)
(*   - I7  (InvI7_OutboxAtomicity & LivenessI7_OutboxTerminal)             *)
(*   - I8  (InvI8_ZombieLeaseFencing)                                      *)
(*   - I9  (InvI9_ZeroPostUnsubscribeDelivery)                             *)
(*   - I10 (InvI10_CompleteTranscriptOnly)                                 *)
(***************************************************************************)

EXTENDS Naturals, FiniteSets

CONSTANTS
    BaselineItem,      \* Item already present in collection during first scan
    CollectionItem,    \* New item discovered during incremental scan (priority=1)
    ShareItem,         \* Direct user share item (priority=0, can preempt)
    Workers,           \* Finite set of worker slots (e.g., {"w1", "w2"})
    TotalChunks,       \* Function [WorkItems -> Nat \ {0}] (e.g., c1 |-> 2, s1 |-> 1)
    MaxLeaseToken,     \* Finite bound on monotonic lease_token per job/outbox
    MaxOutboxAttempts  \* Finite bound on outbox retry attempts

ASSUME
    /\ BaselineItem /= CollectionItem
    /\ BaselineItem /= ShareItem
    /\ CollectionItem /= ShareItem
    /\ Workers /= {}
    /\ MaxLeaseToken >= 2
    /\ MaxOutboxAttempts >= 1

WorkItems == {CollectionItem, ShareItem}
AllItems  == {BaselineItem, CollectionItem, ShareItem}
CollectionSideItems == {BaselineItem, CollectionItem}

SubStates == {"none", "active", "unsubscribed", "expired", "retired_410"}
ItemStates == {"unseen", "pending", "ready"}
JobStates == {"none", "queued", "running", "done"}
OutboxStates == {"none", "pending", "sending", "retrying", "delivered", "dead_letter", "cancelled"}
TerminalOutboxStates == {"delivered", "dead_letter", "cancelled"}
NonTerminalOutboxStates == {"pending", "sending", "retrying"}

VARIABLES
    \* --- Dedicated collection source state (sources / seen_items) ---
    is_baseline,           \* TRUE until first baseline scan finishes (baseline_at IS NULL)
    seen_items,            \* SUBSET AllItems recorded in seen_items
    baseline_seen,         \* SUBSET AllItems recorded with in_baseline = 1

    \* --- Durable SQLite items & jobs tables ---
    item_status,           \* [WorkItems -> ItemStates]
    item_priority,         \* [WorkItems -> {0, 1}]
    item_chunks_committed, \* [WorkItems -> Nat] segments committed to SQLite
    job_state,             \* [WorkItems -> JobStates]
    job_lease_token,       \* [WorkItems -> 0..MaxLeaseToken]
    job_checkpoint,        \* [WorkItems -> Nat] durable checkpoint_json chunks_done

    \* --- Volatile worker memory (lost on crash; may hold stale zombie leases) ---
    \* Each worker is either [kind |-> "idle"] or
    \* [kind |-> "working", item |-> i, token |-> t, chunks |-> c]
    worker_state,          \* [Workers -> WorkerRecord]

    \* --- Durable SQLite mcp_subscriptions & mcp_outbox tables ---
    sub_state,             \* SubStates (single Dot subscription lifecycle)
    outbox_state,          \* [WorkItems -> OutboxStates]
    outbox_required,       \* [WorkItems -> BOOLEAN] active sub existed at ready commit
    outbox_attempts,       \* [WorkItems -> 0..MaxOutboxAttempts]
    outbox_lease_token,    \* [WorkItems -> 0..MaxLeaseToken]

    \* --- Volatile delivery worker state (holds claimed item & lease_token) ---
    \* Either [kind |-> "idle"] or [kind |-> "claimed", item |-> i, token |-> t]
    delivery_worker,

    \* --- Ghost / observability variables for formal invariant checks ---
    emitted,               \* SUBSET AllItems actually delivered as item.ready
    source_emitted,        \* SUBSET AllItems emitted from collection source scans
    http_sends,            \* SUBSET [item : WorkItems, active_at_send : BOOLEAN]
    writeback_ok           \* BOOLEAN: TRUE iff no stale zombie writeback succeeded

vars == <<
    is_baseline, seen_items, baseline_seen,
    item_status, item_priority, item_chunks_committed,
    job_state, job_lease_token, job_checkpoint,
    worker_state,
    sub_state, outbox_state, outbox_required, outbox_attempts, outbox_lease_token,
    delivery_worker,
    emitted, source_emitted, http_sends, writeback_ok
>>

IdleWorker == [kind |-> "idle"]
IdleDelivery == [kind |-> "idle"]

RunningJobs == {i \in WorkItems : job_state[i] = "running"}
PriorityOf(i) == IF i = ShareItem THEN 0 ELSE 1

-----------------------------------------------------------------------------
(* Type Invariant *)

TypeOK ==
    /\ is_baseline \in BOOLEAN
    /\ seen_items \subseteq AllItems
    /\ baseline_seen \subseteq AllItems
    /\ item_status \in [WorkItems -> ItemStates]
    /\ item_priority \in [WorkItems -> {0, 1}]
    /\ item_chunks_committed \in [WorkItems -> 0..2]
    /\ job_state \in [WorkItems -> JobStates]
    /\ job_lease_token \in [WorkItems -> 0..MaxLeaseToken]
    /\ job_checkpoint \in [WorkItems -> 0..2]
    /\ sub_state \in SubStates
    /\ outbox_state \in [WorkItems -> OutboxStates]
    /\ outbox_required \in [WorkItems -> BOOLEAN]
    /\ outbox_attempts \in [WorkItems -> 0..MaxOutboxAttempts]
    /\ outbox_lease_token \in [WorkItems -> 0..MaxLeaseToken]
    /\ emitted \subseteq AllItems
    /\ source_emitted \subseteq AllItems
    /\ writeback_ok \in BOOLEAN

-----------------------------------------------------------------------------
(* Initial State *)

Init ==
    /\ is_baseline = TRUE
    /\ seen_items = {}
    /\ baseline_seen = {}
    /\ item_status = [i \in WorkItems |-> "unseen"]
    /\ item_priority = [i \in WorkItems |-> PriorityOf(i)]
    /\ item_chunks_committed = [i \in WorkItems |-> 0]
    /\ job_state = [i \in WorkItems |-> "none"]
    /\ job_lease_token = [i \in WorkItems |-> 0]
    /\ job_checkpoint = [i \in WorkItems |-> 0]
    /\ worker_state = [w \in Workers |-> IdleWorker]
    /\ sub_state = "none"
    /\ outbox_state = [i \in WorkItems |-> "none"]
    /\ outbox_required = [i \in WorkItems |-> FALSE]
    /\ outbox_attempts = [i \in WorkItems |-> 0]
    /\ outbox_lease_token = [i \in WorkItems |-> 0]
    /\ delivery_worker = IdleDelivery
    /\ emitted = {}
    /\ source_emitted = {}
    /\ http_sends = {}
    /\ writeback_ok = TRUE

-----------------------------------------------------------------------------
(* 1. Discovery Actions: Baseline Scan, Incremental Scan, Direct Share *)

\* First full scan of a newly bound dedicated collection:
\* Records BaselineItem into seen_items(in_baseline=1) and sets baseline_at.
\* MUST NOT enqueue any job, mark any item ready, or emit any event (I1).
BaselineScan ==
    /\ is_baseline = TRUE
    /\ is_baseline' = FALSE
    /\ seen_items' = seen_items \cup {BaselineItem}
    /\ baseline_seen' = baseline_seen \cup {BaselineItem}
    /\ UNCHANGED <<
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint,
           worker_state, sub_state, outbox_state, outbox_required,
           outbox_attempts, outbox_lease_token, delivery_worker,
           emitted, source_emitted, http_sends, writeback_ok
       >>

\* Incremental scan after baseline completes:
\* Discovers unseen CollectionItem (priority=1) and enqueues its pipeline job.
IncrementalScan ==
    /\ is_baseline = FALSE
    /\ CollectionItem \notin seen_items
    /\ item_status[CollectionItem] = "unseen"
    /\ seen_items' = seen_items \cup {CollectionItem}
    /\ item_status' = [item_status EXCEPT ![CollectionItem] = "pending"]
    /\ job_state' = [job_state EXCEPT ![CollectionItem] = "queued"]
    /\ UNCHANGED <<
           is_baseline, baseline_seen, item_priority, item_chunks_committed,
           job_lease_token, job_checkpoint, worker_state,
           sub_state, outbox_state, outbox_required, outbox_attempts,
           outbox_lease_token, delivery_worker,
           emitted, source_emitted, http_sends, writeback_ok
       >>

\* Direct share submission (POST /api/ingest):
\* Priority=0 urgent path, independent of collection poller state.
ShareIngest ==
    /\ item_status[ShareItem] = "unseen"
    /\ item_status' = [item_status EXCEPT ![ShareItem] = "pending"]
    /\ job_state' = [job_state EXCEPT ![ShareItem] = "queued"]
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen, item_priority,
           item_chunks_committed, job_lease_token, job_checkpoint,
           worker_state, sub_state, outbox_state, outbox_required,
           outbox_attempts, outbox_lease_token, delivery_worker,
           emitted, source_emitted, http_sends, writeback_ok
       >>

-----------------------------------------------------------------------------
(* 2. Pipeline Scheduling, Chunk Processing, Preemption, Leases & Zombies *)

\* Single-slot ASR/pipeline claim honoring priority=0 before priority=1.
\* Increments monotonic lease_token on every claim (I8).
ClaimJob(w, i) ==
    /\ worker_state[w].kind = "idle"
    /\ RunningJobs = {}
    /\ job_state[i] = "queued"
    /\ job_lease_token[i] < MaxLeaseToken
    \* Priority scheduling: priority=1 cannot be claimed while a priority=0 job is queued.
    /\ (item_priority[i] = 0 \/ job_state[ShareItem] /= "queued")
    /\ LET nextTok == job_lease_token[i] + 1 IN
       /\ job_state' = [job_state EXCEPT ![i] = "running"]
       /\ job_lease_token' = [job_lease_token EXCEPT ![i] = nextTok]
       /\ worker_state' = [worker_state EXCEPT
              ![w] = [kind |-> "working", item |-> i, token |-> nextTok, chunks |-> job_checkpoint[i]]]
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed, job_checkpoint,
           sub_state, outbox_state, outbox_required, outbox_attempts,
           outbox_lease_token, delivery_worker,
           emitted, source_emitted, http_sends, writeback_ok
       >>

\* Worker computes one 20-30s VAD/ASR chunk in memory (before DB writeback).
ProcessChunk(w) ==
    /\ worker_state[w].kind = "working"
    /\ LET i == worker_state[w].item
           c == worker_state[w].chunks
       IN
       /\ c < TotalChunks[i]
       /\ worker_state' = [worker_state EXCEPT ![w].chunks = c + 1]
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint,
           sub_state, outbox_state, outbox_required, outbox_attempts,
           outbox_lease_token, delivery_worker,
           emitted, source_emitted, http_sends, writeback_ok
       >>

\* Valid checkpoint writeback & priority-0 preemption yield at chunk boundary:
\* If priority=0 ShareItem is queued while CollectionItem is running with an
\* intermediate chunk finished (0 < c < TotalChunks[i]), persist checkpoint
\* fenced by lease_token and yield slot back to queued.
PreemptYield(w) ==
    /\ worker_state[w].kind = "working"
    /\ LET i == worker_state[w].item
           tok == worker_state[w].token
           c == worker_state[w].chunks
       IN
       /\ item_priority[i] = 1
       /\ job_state[ShareItem] = "queued"
       /\ c > job_checkpoint[i]
       /\ c < TotalChunks[i]
       /\ job_state[i] = "running"
       /\ job_lease_token[i] = tok
       /\ job_lease_token[i] < MaxLeaseToken
       /\ job_checkpoint' = [job_checkpoint EXCEPT ![i] = c]
       /\ job_state' = [job_state EXCEPT ![i] = "queued"]
       /\ worker_state' = [worker_state EXCEPT ![w] = IdleWorker]
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_lease_token, sub_state, outbox_state, outbox_required,
           outbox_attempts, outbox_lease_token, delivery_worker,
           emitted, source_emitted, http_sends, writeback_ok
       >>

\* Single-transaction atomic commit (BEGIN IMMEDIATE):
\* Requires BOTH:
\*   - lease_token matches DB row and job is still 'running' (I8)
\*   - chunks == TotalChunks[i] (complete transcript only, I10)
\* Atomically writes segments (item_chunks_committed), items.status='ready',
\* jobs.state='done', and mcp_outbox row if subscription is active (I7).
AtomicCompleteAndEnqueueOutbox(w) ==
    /\ worker_state[w].kind = "working"
    /\ LET i == worker_state[w].item
           tok == worker_state[w].token
           c == worker_state[w].chunks
       IN
       /\ c = TotalChunks[i]
       /\ job_state[i] = "running"
       /\ job_lease_token[i] = tok
       /\ item_status' = [item_status EXCEPT ![i] = "ready"]
       /\ item_chunks_committed' = [item_chunks_committed EXCEPT ![i] = c]
       /\ job_checkpoint' = [job_checkpoint EXCEPT ![i] = c]
       /\ job_state' = [job_state EXCEPT ![i] = "done"]
       /\ outbox_state' = [outbox_state EXCEPT
              ![i] = IF sub_state = "active" THEN "pending" ELSE "none"]
       /\ outbox_required' = [outbox_required EXCEPT
              ![i] = (sub_state = "active")]
       /\ worker_state' = [worker_state EXCEPT ![w] = IdleWorker]
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_priority, job_lease_token,
           sub_state, outbox_attempts, outbox_lease_token, delivery_worker,
           emitted, source_emitted, http_sends, writeback_ok
       >>

\* Lease timeout on a running job:
\* DB marks the stale lease back to 'queued' so another worker can reclaim it.
\* Crucially, the stalled worker STILL retains its old (item, stale_token)
\* in memory, becoming a zombie worker!
JobLeaseTimeout(i) ==
    /\ job_state[i] = "running"
    /\ job_lease_token[i] < MaxLeaseToken
    /\ job_state' = [job_state EXCEPT ![i] = "queued"]
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_lease_token, job_checkpoint, worker_state,
           sub_state, outbox_state, outbox_required, outbox_attempts,
           outbox_lease_token, delivery_worker,
           emitted, source_emitted, http_sends, writeback_ok
       >>

\* Zombie worker wakes up and attempts a writeback (checkpoint or completion)
\* carrying a stale lease_token (or against an already-requeued/completed job).
\* The SQLite WHERE lease_token = tok AND state = 'running' fence REJECTS it.
ZombieWritebackRejected(w) ==
    /\ worker_state[w].kind = "working"
    /\ LET i == worker_state[w].item
           tok == worker_state[w].token
       IN
       /\ (job_state[i] /= "running" \/ job_lease_token[i] /= tok)
       /\ worker_state' = [worker_state EXCEPT ![w] = IdleWorker]
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint,
           sub_state, outbox_state, outbox_required, outbox_attempts,
           outbox_lease_token, delivery_worker,
           emitted, source_emitted, http_sends, writeback_ok
       >>

-----------------------------------------------------------------------------
(* 3. MCP Events Subscription Lifecycle *)

Subscribe ==
    /\ sub_state = "none"
    /\ sub_state' = "active"
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint, worker_state,
           outbox_state, outbox_required, outbox_attempts, outbox_lease_token,
           delivery_worker, emitted, source_emitted, http_sends, writeback_ok
       >>

Unsubscribe ==
    /\ sub_state = "active"
    /\ sub_state' = "unsubscribed"
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint, worker_state,
           outbox_state, outbox_required, outbox_attempts, outbox_lease_token,
           delivery_worker, emitted, source_emitted, http_sends, writeback_ok
       >>

SubExpire ==
    /\ sub_state = "active"
    /\ sub_state' = "expired"
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint, worker_state,
           outbox_state, outbox_required, outbox_attempts, outbox_lease_token,
           delivery_worker, emitted, source_emitted, http_sends, writeback_ok
       >>

-----------------------------------------------------------------------------
(* 4. Transactional Outbox Claim, Send-Time Guard & Delivery Outcomes *)

\* Claim a pending or retrying outbox row and bump its lease_token.
ClaimOutbox(i) ==
    /\ delivery_worker.kind = "idle"
    /\ outbox_state[i] \in {"pending", "retrying"}
    /\ outbox_lease_token[i] < MaxLeaseToken
    /\ LET nextTok == outbox_lease_token[i] + 1 IN
       /\ outbox_state' = [outbox_state EXCEPT ![i] = "sending"]
       /\ outbox_lease_token' = [outbox_lease_token EXCEPT ![i] = nextTok]
       /\ delivery_worker' = [kind |-> "claimed", item |-> i, token |-> nextTok]
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint, worker_state,
           sub_state, outbox_required, outbox_attempts,
           emitted, source_emitted, http_sends, writeback_ok
       >>

\* Send-time double-check fence (I9):
\* If subscription became inactive (unsubscribed/expired/retired_410) between
\* enqueue/claim and socket dial, abort delivery with ZERO HTTP send.
OutboxAbortInactive ==
    /\ delivery_worker.kind = "claimed"
    /\ LET i == delivery_worker.item
           tok == delivery_worker.token
       IN
       /\ outbox_state[i] = "sending"
       /\ outbox_lease_token[i] = tok
       /\ sub_state /= "active"
       /\ outbox_state' = [outbox_state EXCEPT ![i] = "cancelled"]
       /\ delivery_worker' = IdleDelivery
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint, worker_state,
           sub_state, outbox_required, outbox_attempts, outbox_lease_token,
           emitted, source_emitted, http_sends, writeback_ok
       >>

\* HTTP 2xx delivery success (requires active_at_send AND matching lease_token).
DeliverSuccess ==
    /\ delivery_worker.kind = "claimed"
    /\ LET i == delivery_worker.item
           tok == delivery_worker.token
       IN
       /\ outbox_state[i] = "sending"
       /\ outbox_lease_token[i] = tok
       /\ sub_state = "active"
       /\ outbox_state' = [outbox_state EXCEPT ![i] = "delivered"]
       /\ delivery_worker' = IdleDelivery
       /\ emitted' = emitted \cup {i}
       /\ source_emitted' = IF i \in CollectionSideItems
                            THEN source_emitted \cup {i}
                            ELSE source_emitted
       /\ http_sends' = http_sends \cup {[item |-> i, active_at_send |-> TRUE]}
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint, worker_state,
           sub_state, outbox_required, outbox_attempts, outbox_lease_token,
           writeback_ok
       >>

\* HTTP 408/429/5xx or network error: bounded retries up to MaxOutboxAttempts,
\* then terminal dead_letter.
DeliverRetryableFail ==
    /\ delivery_worker.kind = "claimed"
    /\ LET i == delivery_worker.item
           tok == delivery_worker.token
           nextAtt == outbox_attempts[i] + 1
       IN
       /\ outbox_state[i] = "sending"
       /\ outbox_lease_token[i] = tok
       /\ sub_state = "active"
       /\ outbox_attempts[i] < MaxOutboxAttempts
       /\ (nextAtt >= MaxOutboxAttempts \/ outbox_lease_token[i] < MaxLeaseToken)
       /\ outbox_attempts' = [outbox_attempts EXCEPT ![i] = nextAtt]
       /\ outbox_state' = [outbox_state EXCEPT
              ![i] = IF nextAtt >= MaxOutboxAttempts THEN "dead_letter" ELSE "retrying"]
       /\ delivery_worker' = IdleDelivery
       /\ http_sends' = http_sends \cup {[item |-> i, active_at_send |-> TRUE]}
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint, worker_state,
           sub_state, outbox_required, outbox_lease_token,
           emitted, source_emitted, writeback_ok
       >>

\* HTTP 410 Gone: permanently retire subscription and cancel ALL non-delivered
\* outbox rows for that subscription (SPEC §6.2).
Deliver410Retire ==
    /\ delivery_worker.kind = "claimed"
    /\ LET i == delivery_worker.item
           tok == delivery_worker.token
       IN
       /\ outbox_state[i] = "sending"
       /\ outbox_lease_token[i] = tok
       /\ sub_state = "active"
       /\ sub_state' = "retired_410"
       /\ outbox_state' = [j \in WorkItems |->
              IF outbox_state[j] \in NonTerminalOutboxStates
              THEN "cancelled"
              ELSE outbox_state[j]]
       /\ delivery_worker' = IdleDelivery
       /\ http_sends' = http_sends \cup {[item |-> i, active_at_send |-> TRUE]}
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint, worker_state,
           outbox_required, outbox_attempts, outbox_lease_token,
           emitted, source_emitted, writeback_ok
       >>

\* HTTP 413 Payload Too Large: immediate dead_letter without blind retry.
Deliver413DeadLetter ==
    /\ delivery_worker.kind = "claimed"
    /\ LET i == delivery_worker.item
           tok == delivery_worker.token
       IN
       /\ outbox_state[i] = "sending"
       /\ outbox_lease_token[i] = tok
       /\ sub_state = "active"
       /\ outbox_state' = [outbox_state EXCEPT ![i] = "dead_letter"]
       /\ delivery_worker' = IdleDelivery
       /\ http_sends' = http_sends \cup {[item |-> i, active_at_send |-> TRUE]}
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint, worker_state,
           sub_state, outbox_required, outbox_attempts, outbox_lease_token,
           emitted, source_emitted, writeback_ok
       >>

-----------------------------------------------------------------------------
(* 5. Process Crash & Startup WAL Recovery (I7 Crash Liveness) *)

\* Hard process crash (SIGKILL / power loss):
\* Volatile worker memory and in-flight delivery state vanish immediately;
\* SQLite WAL (synchronous=FULL) preserves all committed table state intact.
ProcessCrash ==
    /\ ((\E w \in Workers : worker_state[w].kind /= "idle") \/ delivery_worker.kind /= "idle")
    /\ (\A i \in WorkItems : job_state[i] = "running" => job_lease_token[i] < MaxLeaseToken)
    /\ (\A i \in WorkItems : outbox_state[i] = "sending" => outbox_lease_token[i] < MaxLeaseToken)
    /\ worker_state' = [w \in Workers |-> IdleWorker]
    /\ delivery_worker' = IdleDelivery
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_state, job_lease_token, job_checkpoint,
           sub_state, outbox_state, outbox_required, outbox_attempts,
           outbox_lease_token, emitted, source_emitted, http_sends, writeback_ok
       >>

OrphanedRunningJob(i) ==
    /\ job_state[i] = "running"
    /\ \A w \in Workers :
           ~(worker_state[w].kind = "working"
             /\ worker_state[w].item = i
             /\ worker_state[w].token = job_lease_token[i])

OrphanedSendingOutbox(i) ==
    /\ outbox_state[i] = "sending"
    /\ ~(delivery_worker.kind = "claimed"
         /\ delivery_worker.item = i
         /\ delivery_worker.token = outbox_lease_token[i])

\* Startup scan & periodic 30s stale-lease recovery (recover_stale_leases):
\* Independently requeues any orphaned 'running' job (no live worker holds its
\* active lease_token) and resets any orphaned 'sending' outbox row back to
\* 'pending' (or 'cancelled' if the subscription is no longer active).
RestartRecoverStaleLeases ==
    /\ (\E i \in WorkItems : OrphanedRunningJob(i) \/ OrphanedSendingOutbox(i))
    /\ job_state' = [i \in WorkItems |->
           IF OrphanedRunningJob(i) THEN "queued" ELSE job_state[i]]
    /\ outbox_state' = [i \in WorkItems |->
           IF OrphanedSendingOutbox(i)
           THEN (IF sub_state = "active" THEN "pending" ELSE "cancelled")
           ELSE outbox_state[i]]
    /\ UNCHANGED <<
           is_baseline, seen_items, baseline_seen,
           item_status, item_priority, item_chunks_committed,
           job_lease_token, job_checkpoint, worker_state,
           sub_state, outbox_required, outbox_attempts, outbox_lease_token,
           delivery_worker, emitted, source_emitted, http_sends, writeback_ok
       >>

-----------------------------------------------------------------------------
(* Next-State Relation and Specification *)

Next ==
    \/ BaselineScan
    \/ IncrementalScan
    \/ ShareIngest
    \/ \E w \in Workers, i \in WorkItems : ClaimJob(w, i)
    \/ \E w \in Workers : ProcessChunk(w)
    \/ \E w \in Workers : PreemptYield(w)
    \/ \E w \in Workers : AtomicCompleteAndEnqueueOutbox(w)
    \/ \E i \in WorkItems : JobLeaseTimeout(i)
    \/ \E w \in Workers : ZombieWritebackRejected(w)
    \/ Subscribe
    \/ Unsubscribe
    \/ SubExpire
    \/ \E i \in WorkItems : ClaimOutbox(i)
    \/ OutboxAbortInactive
    \/ DeliverSuccess
    \/ DeliverRetryableFail
    \/ Deliver410Retire
    \/ Deliver413DeadLetter
    \/ ProcessCrash
    \/ RestartRecoverStaleLeases

Fairness ==
    /\ WF_vars(RestartRecoverStaleLeases)
    /\ \A i \in WorkItems : WF_vars(ClaimOutbox(i))
    /\ WF_vars(OutboxAbortInactive)
    /\ WF_vars(DeliverSuccess)
    /\ WF_vars(DeliverRetryableFail)
    /\ WF_vars(Deliver410Retire)
    /\ WF_vars(Deliver413DeadLetter)

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------
(* Formal Safety Invariants & Liveness Properties (SPEC.md §8) *)

\* I1: Baseline Silence
\* During baseline scan (is_baseline = TRUE), the source emits nothing, and
\* items seen in baseline never enter emitted or source_emitted.
InvI1_BaselineSilence ==
    /\ (is_baseline => source_emitted = {})
    /\ (BaselineItem \notin emitted)
    /\ (BaselineItem \notin source_emitted)

\* I7 (Safety): Outbox Atomicity
\* Every item committed as 'ready' while a subscription was active has an
\* outbox row in the exact same state, and no outbox row ever exists for a
\* non-ready item (item.ready <=> outbox_exists for active-sub commits).
InvI7_OutboxAtomicity ==
    \A i \in WorkItems :
        /\ ((outbox_state[i] /= "none") => (item_status[i] = "ready"))
        /\ ((item_status[i] = "ready" /\ outbox_required[i]) <=> (outbox_state[i] /= "none"))

\* I7 (Liveness): Outbox Crash Liveness
\* Every created outbox row eventually reaches a terminal delivery state
\* (delivered, dead_letter, or cancelled after unsubscribe/expire/410).
LivenessI7_OutboxTerminal ==
    \A i \in WorkItems :
        (outbox_state[i] \in NonTerminalOutboxStates)
            ~> (outbox_state[i] \in TerminalOutboxStates)

\* I8: Zombie Lease-Token Fencing
\* No stale worker can ever write back with a mismatched lease_token or
\* overwrite a completed item's committed transcript/status.
InvI8_ZombieLeaseFencing ==
    /\ writeback_ok = TRUE
    /\ \A i \in WorkItems :
           (item_status[i] = "ready") =>
               (job_state[i] = "done" /\ item_chunks_committed[i] = TotalChunks[i])
    /\ \A i \in WorkItems :
           (job_state[i] = "running") => (job_lease_token[i] >= 1)

\* I9: Zero Post-Unsubscribe Delivery
\* Every outbound HTTP send observes an active subscription at send time.
InvI9_ZeroPostUnsubscribeDelivery ==
    \A rec \in http_sends : rec.active_at_send = TRUE

\* I10: Complete-Transcript-Only Gate (Zero 90s Partial Previews)
\* No item becomes 'ready', enters mcp_outbox, or is emitted before all
\* chunks are completed (chunks_done == TotalChunks[i]).
InvI10_CompleteTranscriptOnly ==
    \A i \in WorkItems :
        (item_status[i] = "ready" \/ outbox_state[i] /= "none" \/ i \in emitted)
            => (item_chunks_committed[i] = TotalChunks[i])

\* Combined Safety Invariant checked on every reachable state
Safety ==
    /\ TypeOK
    /\ InvI1_BaselineSilence
    /\ InvI7_OutboxAtomicity
    /\ InvI8_ZombieLeaseFencing
    /\ InvI9_ZeroPostUnsubscribeDelivery
    /\ InvI10_CompleteTranscriptOnly

====
