"""Real Z3 SMT formal proofs and counterexample witnesses for let-dot-watch invariants.

Proves safety properties by asserting ``z3.unsat`` on the logical negation of
each invariant, and explicitly synthesizes ``z3.sat`` counterexample witnesses
for naive/historical broken designs (including real ``dtk`` bugs):

- **I3**: Post-lock single-``now`` TTL clamping (``0 < ttl <= 86400 => expires_at > now``)
  is UNSAT to violate; the ``dtk`` double-``now`` race (``mcp_events.py:L114-L149``)
  is SAT with a concrete witness writing a born-expired subscription.
- **I5**: Incremental scan with ``K = 5`` consecutive seen items discovers any newly
  added item when ``< K`` items are pinned/reordered (both bounded sequence proof and
  unbounded inductive proof); naive ``K = 1`` has a SAT counterexample.
- **I2 (bonus)**: Pagination terminates iff ``not has_more`` (regardless of cursor);
  ``dtk``'s ``collection_scan.py:L77`` (``not has_more and not cursor``) has a SAT
  non-termination counterexample.
- **I10 (numerical/resource bounds)**:
  1. VAD+ASR merged segment timestamp monotonicity & bounds
     (``0 <= start_ms <= end_ms <= duration_ms``) + unclamped drift SAT counterexample.
  2. Streaming byte ``LimitReader`` cap (``0 <= transferred <= max_bytes``) +
     naive pre-check overshoot SAT counterexample.
  3. 2 GiB LRU media cache eviction termination (strictly decreasing ranking
     function) & post-eviction capacity invariant + oversized-insert counterexample.
  4. Bounded exponential backoff (``15s <= delay <= 21600s`` for ``attempt in [1..6]``),
     monotonicity, cumulative retry ceiling, and uncapped overflow SAT counterexample.
"""

from __future__ import annotations

import logging

import z3

logger = logging.getLogger(__name__)

MAX_SUB_TTL_SEC = 86_400
SCAN_CONSECUTIVE_K = 5
MAX_CACHE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
BACKOFF_MIN_SEC = 15
BACKOFF_MAX_SEC = 21_600  # 6 hours
BACKOFF_MAX_ATTEMPTS = 6


def _z3_min(a: z3.ArithRef, b: z3.ArithRef) -> z3.ArithRef:
    return z3.If(a <= b, a, b)


def _z3_max(a: z3.ArithRef, b: z3.ArithRef) -> z3.ArithRef:
    return z3.If(a >= b, a, b)


def _z3_clamp(val: z3.ArithRef, lo: z3.ArithRef, hi: z3.ArithRef) -> z3.ArithRef:
    return _z3_min(hi, _z3_max(lo, val))


# ---------------------------------------------------------------------------
# Invariant I3: Subscription Positive-Definite Validity (Post-Lock Single `now`)
# ---------------------------------------------------------------------------


def test_z3_i3_post_lock_single_now_ttl_clamping_unsat() -> None:
    """Prove let-dot-watch's post-lock single-`now` TTL clamping guarantees `now < expires_at <= now + 86400`."""
    solver = z3.Solver()

    now = z3.Int("now")
    raw_ttl = z3.Int("raw_ttl")
    default_ttl = z3.Int("default_ttl")
    key_has_expiry = z3.Bool("key_has_expiry")
    key_expires_at = z3.Int("key_expires_at")

    # let-dot-watch post-lock invariants:
    # 1. Single timestamp `now` read AFTER acquiring the write lock.
    # 2. Default TTL lies in (0, 86400]; requested TTL is clamped into [1, 86400]
    #    (or falls back to default_ttl when raw_ttl <= 0).
    solver.add(now >= 0)
    solver.add(default_ttl >= 1, default_ttl <= MAX_SUB_TTL_SEC)
    effective_ttl = z3.If(
        raw_ttl <= 0,
        default_ttl,
        z3.If(raw_ttl > MAX_SUB_TTL_SEC, MAX_SUB_TTL_SEC, raw_ttl),
    )

    # 3. Post-lock key authorization check uses the EXACT SAME `now`.
    solver.add(z3.Implies(key_has_expiry, key_expires_at > now))

    # 4. Compute subscription expiry clamped by optional key expiry.
    expires_at = z3.If(
        key_has_expiry,
        _z3_min(now + effective_ttl, key_expires_at),
        now + effective_ttl,
    )

    # Negation of safety property: born-expired OR exceeds 24h TTL ceiling
    safety_violation = z3.Or(
        expires_at <= now,
        expires_at > now + MAX_SUB_TTL_SEC,
        effective_ttl <= 0,
        effective_ttl > MAX_SUB_TTL_SEC,
    )
    solver.add(safety_violation)

    assert solver.check() == z3.unsat, (
        f"I3 safety property violated! Counterexample: {solver.model()}"
    )


def test_z3_i3_dtk_double_now_counterexample_sat() -> None:
    """Prove the real dtk bug (mcp_events.py:L114-L149) is SAT with a concrete model.

    In dtk, `valid_key(datetime.now(UTC))` is evaluated BEFORE waiting on row
    locks (L114), then `now = datetime.now(UTC)` is re-read AFTER lock wait
    (L121), and L149 writes `min(now + ttl, key.expires_at)`. When wall-clock
    time crosses `key.expires_at` during the lock wait, the committed
    subscription is born already expired (`expires_at <= now_after`).
    """
    solver = z3.Solver()

    now_before = z3.Int("now_before")
    now_after = z3.Int("now_after")
    key_expires_at = z3.Int("key_expires_at")
    ttl = z3.Int("ttl")

    # Pre-lock guard at L114 passes
    solver.add(now_before >= 1_700_000_000)
    solver.add(key_expires_at > now_before)
    # Lock wait advances clock strictly forward
    solver.add(now_after > now_before)
    # Valid requested TTL (0 < ttl <= 86400)
    solver.add(ttl >= 1, ttl <= MAX_SUB_TTL_SEC)

    # L149 calculation using post-lock now_after
    sub_expires_at = _z3_min(now_after + ttl, key_expires_at)

    # Query: can the committed subscription be born already expired?
    solver.add(sub_expires_at <= now_after)

    assert solver.check() == z3.sat, "Expected SAT counterexample for dtk double-now bug"
    model = solver.model()
    nb = model[now_before].as_long()
    na = model[now_after].as_long()
    ke = model[key_expires_at].as_long()
    t = model[ttl].as_long()
    se = min(na + t, ke)

    assert nb < ke <= na
    assert se <= na
    logger.info(
        "Z3 I3 dtk counterexample witness: now_before=%d < key_expires_at=%d <= now_after=%d "
        "(ttl=%d) => committed sub_expires_at=%d <= now_after (BORN EXPIRED)",
        nb,
        ke,
        na,
        t,
        se,
    )


# ---------------------------------------------------------------------------
# Invariant I5: Incremental Scan K=5 Consecutive Seen Watermark
# ---------------------------------------------------------------------------


def test_z3_i5_k5_bounded_sequence_discovers_new_item_unsat() -> None:
    """Prove K=5 early stop NEVER misses a newly added item when < 5 items are pinned/reordered."""
    feed_len = 16
    solver = z3.Solver()

    seen = [z3.Bool(f"seen_{j}") for j in range(feed_len)]
    consec: list[z3.ArithRef] = []
    for j in range(feed_len):
        if j == 0:
            consec.append(z3.If(seen[0], z3.IntVal(1), z3.IntVal(0)))
        else:
            consec.append(z3.If(seen[j], consec[j - 1] + 1, z3.IntVal(0)))

    new_pos = z3.Int("new_pos")
    solver.add(new_pos >= 0, new_pos < feed_len)

    # The item at new_pos is newly added (not seen)
    for j in range(feed_len):
        solver.add(z3.Implies(new_pos == j, z3.Not(seen[j])))

    # Strictly fewer than K=5 already-seen items appear anywhere ahead of new_pos
    seen_ahead = z3.Sum([z3.If(z3.And(j < new_pos, seen[j]), 1, 0) for j in range(feed_len)])
    solver.add(seen_ahead < SCAN_CONSECUTIVE_K)

    # Negation: scanner triggers early stop (consec[j] >= K) at some index j < new_pos
    missed_new_item = z3.Or(
        [z3.And(j < new_pos, consec[j] >= SCAN_CONSECUTIVE_K) for j in range(feed_len)]
    )
    solver.add(missed_new_item)

    assert solver.check() == z3.unsat, (
        f"I5 violated for K={SCAN_CONSECUTIVE_K}! Counterexample: {solver.model()}"
    )


def test_z3_i5_k5_unbounded_inductive_proof_unsat() -> None:
    """Inductive Z3 proof for ALL unbounded feed lengths N: `consec[j] <= total_seen_up_to[j]`.

    Since `total_seen_up_to[j] <= total_seen_before_new < K` for every `j < new_pos`,
    `consec[j] < K` holds unconditionally for all `j < new_pos` and any feed length `N`.
    """
    # Base case (j = 0)
    base_solver = z3.Solver()
    seen_0 = z3.Bool("seen_0")
    consec_0 = z3.If(seen_0, z3.IntVal(1), z3.IntVal(0))
    total_0 = z3.If(seen_0, z3.IntVal(1), z3.IntVal(0))
    base_solver.add(z3.Not(z3.And(consec_0 >= 0, consec_0 <= total_0)))
    assert base_solver.check() == z3.unsat

    # Inductive step (j -> j + 1)
    step_solver = z3.Solver()
    consec_prev = z3.Int("consec_prev")
    total_prev = z3.Int("total_prev")
    seen_next = z3.Bool("seen_next")
    total_before_new = z3.Int("total_before_new")

    # Inductive hypothesis + precondition (< K pinned/reordered seen items ahead of new_pos)
    step_solver.add(consec_prev >= 0, consec_prev <= total_prev)
    step_solver.add(total_prev + z3.If(seen_next, 1, 0) <= total_before_new)
    step_solver.add(total_before_new < SCAN_CONSECUTIVE_K)

    consec_next = z3.If(seen_next, consec_prev + 1, z3.IntVal(0))
    total_next = total_prev + z3.If(seen_next, z3.IntVal(1), z3.IntVal(0))

    # Negation: inductive invariant breaks OR early stop triggers before new_pos
    step_solver.add(
        z3.Or(
            consec_next < 0,
            consec_next > total_next,
            consec_next >= SCAN_CONSECUTIVE_K,
        )
    )
    assert step_solver.check() == z3.unsat


def test_z3_i5_naive_k1_pinned_item_counterexample_sat() -> None:
    """Prove naive K=1 ('stop on first seen item') misses a new item behind 1 pinned old item."""
    feed_len = 8
    naive_k = 1
    solver = z3.Solver()

    seen = [z3.Bool(f"seen_{j}") for j in range(feed_len)]
    consec: list[z3.ArithRef] = []
    for j in range(feed_len):
        if j == 0:
            consec.append(z3.If(seen[0], z3.IntVal(1), z3.IntVal(0)))
        else:
            consec.append(z3.If(seen[j], consec[j - 1] + 1, z3.IntVal(0)))

    new_pos = z3.Int("new_pos")
    solver.add(new_pos >= 0, new_pos < feed_len)
    for j in range(feed_len):
        solver.add(z3.Implies(new_pos == j, z3.Not(seen[j])))

    # Only 1 pinned old item ahead of the new item (well below let-dot-watch's K=5 tolerance!)
    seen_ahead = z3.Sum([z3.If(z3.And(j < new_pos, seen[j]), 1, 0) for j in range(feed_len)])
    solver.add(seen_ahead == 1)

    # Does naive K=1 stop early before reaching new_pos?
    missed_new_item = z3.Or(
        [z3.And(j < new_pos, consec[j] >= naive_k) for j in range(feed_len)]
    )
    solver.add(missed_new_item)

    assert solver.check() == z3.sat, "Expected SAT counterexample for naive K=1 scan"
    model = solver.model()
    pos_val = model[new_pos].as_long()
    seen_prefix = [z3.is_true(model.evaluate(seen[j], model_completion=True)) for j in range(pos_val + 1)]
    assert seen_prefix[pos_val] is False
    assert seen_prefix[:pos_val].count(True) == 1
    logger.info(
        "Z3 I5 naive K=1 counterexample: new_pos=%d missed because seen_prefix=%s",
        pos_val,
        seen_prefix,
    )


# ---------------------------------------------------------------------------
# Invariant I2 (Bonus): Pagination Termination vs dtk collection_scan.py:L77
# ---------------------------------------------------------------------------


def test_z3_i2_pagination_termination_and_dtk_counterexample() -> None:
    """Prove `not has_more => terminate` is UNSAT to violate; dtk L77 has a SAT counterexample."""
    # let-dot-watch rule: terminate iff not has_more
    safe = z3.Solver()
    has_more = z3.Bool("has_more")
    cursor_nonempty = z3.Bool("cursor_nonempty")
    let_dot_watch_terminates = z3.Not(has_more)
    safe.add(z3.Not(has_more), z3.Not(let_dot_watch_terminates))
    assert safe.check() == z3.unsat

    # dtk collection_scan.py:L77 rule: `if not page["has_more"] and not following: return`
    buggy = z3.Solver()
    dtk_terminates = z3.And(z3.Not(has_more), z3.Not(cursor_nonempty))
    buggy.add(z3.Not(has_more), z3.Not(dtk_terminates))
    assert buggy.check() == z3.sat
    m = buggy.model()
    assert z3.is_false(m[has_more])
    assert z3.is_true(m[cursor_nonempty])


# ---------------------------------------------------------------------------
# Invariant I10 (Bounds): VAD+ASR Timestamps, LimitReader, 2GB LRU, Backoff
# ---------------------------------------------------------------------------


def test_z3_i10_vad_asr_timestamp_monotonicity_and_bounds_unsat() -> None:
    """Prove clamped VAD+ASR global timestamp mapping satisfies `0 <= prev_end <= start <= end <= duration`."""
    solver = z3.Solver()

    duration_ms = z3.Int("duration_ms")
    w_start = z3.Int("w_start")
    w_end = z3.Int("w_end")
    prev_end_ms = z3.Int("prev_end_ms")
    # Deliberately unconstrained symbolic local ASR outputs (may be negative, inverted, or drifting!)
    loc_start = z3.Int("loc_start")
    loc_end = z3.Int("loc_end")

    # Preconditions from VAD windowing & inductive hypothesis on prior merged segment
    solver.add(duration_ms >= 0)
    solver.add(w_start >= 0, w_start <= w_end, w_end <= duration_ms)
    solver.add(prev_end_ms >= 0, prev_end_ms <= w_end)

    # let-dot-watch's clamped global segment projection
    raw_start = w_start + _z3_max(z3.IntVal(0), loc_start)
    start_ms = _z3_clamp(raw_start, prev_end_ms, w_end)
    raw_end = w_start + _z3_max(loc_start, loc_end)
    end_ms = _z3_clamp(raw_end, start_ms, w_end)

    # Negation of bounds + monotonicity invariant
    violation = z3.Or(
        start_ms < 0,
        start_ms < prev_end_ms,
        start_ms > end_ms,
        end_ms > duration_ms,
        end_ms > w_end,
    )
    solver.add(violation)

    assert solver.check() == z3.unsat, (
        f"I10 VAD+ASR timestamp invariant violated! Counterexample: {solver.model()}"
    )


def test_z3_i10_unclamped_asr_drift_counterexample_sat() -> None:
    """Prove naive unclamped `w_start + loc_end` can overflow `duration_ms` or break monotonicity."""
    solver = z3.Solver()

    duration_ms = z3.Int("duration_ms")
    w_start = z3.Int("w_start")
    w_end = z3.Int("w_end")
    loc_start = z3.Int("loc_start")
    loc_end = z3.Int("loc_end")

    solver.add(duration_ms > 0)
    solver.add(w_start >= 0, w_start < w_end, w_end <= duration_ms)
    solver.add(loc_start >= 0, loc_start <= loc_end)
    # Realistic 50ms ASR frame drift past the end of the VAD window
    solver.add(loc_end <= (w_end - w_start) + 50)

    naive_end = w_start + loc_end
    solver.add(naive_end > duration_ms)

    assert solver.check() == z3.sat
    m = solver.model()
    assert m[w_start].as_long() + m[loc_end].as_long() > m[duration_ms].as_long()


def test_z3_i10_limit_reader_byte_cap_unsat_and_naive_counterexample_sat() -> None:
    """Prove guarded LimitReader preserves `0 <= transferred <= max_bytes` across arbitrary chunks."""
    # 1. Inductive proof of guarded LimitReader (reject-or-truncate before adding chunk)
    safe = z3.Solver()
    max_bytes = z3.Int("max_bytes")
    transferred = z3.Int("transferred")
    chunk_len = z3.Int("chunk_len")

    safe.add(max_bytes >= 0)
    safe.add(transferred >= 0, transferred <= max_bytes)
    safe.add(chunk_len >= 0)

    # Mode A (reject on overflow): if transferred + chunk_len > max_bytes, abort without adding
    transferred_reject = z3.If(
        transferred + chunk_len <= max_bytes, transferred + chunk_len, transferred
    )
    # Mode B (exact remaining slice): accept min(chunk_len, max_bytes - transferred)
    remaining = max_bytes - transferred
    accepted = _z3_min(chunk_len, remaining)
    transferred_trunc = transferred + accepted

    safe.add(
        z3.Or(
            transferred_reject < 0,
            transferred_reject > max_bytes,
            transferred_trunc < 0,
            transferred_trunc > max_bytes,
            accepted < 0,
            accepted > chunk_len,
        )
    )
    assert safe.check() == z3.unsat

    # 2. SAT counterexample for naive pre-check (`if transferred < max_bytes: transferred += chunk_len`)
    buggy = z3.Solver()
    buggy.add(max_bytes > 0)
    buggy.add(transferred >= 0, transferred < max_bytes)
    buggy.add(chunk_len > 0)
    naive_next = transferred + chunk_len
    buggy.add(naive_next > max_bytes)

    assert buggy.check() == z3.sat
    m = buggy.model()
    assert m[transferred].as_long() + m[chunk_len].as_long() > m[max_bytes].as_long()


def test_z3_i10_lru_2gb_eviction_termination_and_invariant_unsat() -> None:
    """Prove 2 GiB LRU eviction strictly terminates and restores `0 <= total <= 2 GiB`."""
    # Part A: Termination ranking function & preservation of non-negative total/count
    term = z3.Solver()
    total = z3.Int("total")
    count = z3.Int("count")
    evicted_size = z3.Int("evicted_size")

    # Loop guard: total > MAX_CACHE_BYTES and count > 0
    # Valid cache invariant: total >= evicted_size > 0 and (count == 1 => total == evicted_size)
    term.add(total > MAX_CACHE_BYTES)
    term.add(count >= 1)
    term.add(evicted_size > 0, evicted_size <= total)
    term.add(z3.Implies(count == 1, total == evicted_size))

    next_total = total - evicted_size
    next_count = count - 1

    # Negation of strict decrease on well-founded (count, total) in N x N
    term.add(
        z3.Or(
            next_count < 0,
            next_count >= count,
            next_total < 0,
            next_total >= total,
            z3.And(next_count == 0, next_total != 0),
        )
    )
    assert term.check() == z3.unsat

    # Part B: Post-eviction capacity invariant + insertion of any asset <= 2 GiB
    post = z3.Solver()
    final_total = z3.Int("final_total")
    final_count = z3.Int("final_count")
    new_asset_size = z3.Int("new_asset_size")

    post.add(final_count >= 0, final_total >= 0)
    # Consistent cache state: empty cache has 0 bytes
    post.add(z3.Implies(final_count == 0, final_total == 0))
    # New asset guarded to fit within 2 GiB limit
    post.add(new_asset_size >= 0, new_asset_size <= MAX_CACHE_BYTES)
    target_budget = MAX_CACHE_BYTES - new_asset_size
    # Loop exit condition: final_total <= target_budget OR final_count == 0
    post.add(z3.Or(final_total <= target_budget, final_count == 0))

    total_after_insert = final_total + new_asset_size
    post.add(z3.Or(total_after_insert < 0, total_after_insert > MAX_CACHE_BYTES))
    assert post.check() == z3.unsat

    # Part C: SAT counterexample if single oversized asset (> 2 GiB) is inserted without guard
    oversize = z3.Solver()
    oversize.add(final_total >= 0, new_asset_size > MAX_CACHE_BYTES)
    oversize.add(final_total + new_asset_size > MAX_CACHE_BYTES)
    assert oversize.check() == z3.sat


def test_z3_i10_bounded_exponential_backoff_unsat_and_uncapped_counterexample_sat() -> None:
    """Prove `15s <= delay(attempt) <= 21600s` & monotonicity for `attempt in [1..6]`."""

    def clamped_backoff_delay(attempt: z3.ArithRef, factor: int) -> z3.ArithRef:
        # Exact piecewise integer exponentiation for attempt in [1..6]
        raw = z3.IntVal(BACKOFF_MIN_SEC)
        for a in range(2, BACKOFF_MAX_ATTEMPTS + 1):
            raw = z3.If(attempt == a, z3.IntVal(BACKOFF_MIN_SEC * (factor ** (a - 1))), raw)
        return _z3_clamp(raw, z3.IntVal(BACKOFF_MIN_SEC), z3.IntVal(BACKOFF_MAX_SEC))

    # Prove bounds, monotonicity, and bounded jitter preservation across common integer bases
    for factor in (2, 3, 4, 5):
        solver = z3.Solver()
        a1 = z3.Int("a1")
        a2 = z3.Int("a2")
        jitter = z3.Int("jitter")

        solver.add(a1 >= 1, a1 <= BACKOFF_MAX_ATTEMPTS)
        solver.add(a2 >= 1, a2 <= BACKOFF_MAX_ATTEMPTS)
        # Arbitrary jitter up to +/- 15s, re-clamped into [15, 21600]
        solver.add(jitter >= -15, jitter <= 15)

        d1 = clamped_backoff_delay(a1, factor)
        d2 = clamped_backoff_delay(a2, factor)
        d1_jittered = _z3_clamp(
            d1 + jitter, z3.IntVal(BACKOFF_MIN_SEC), z3.IntVal(BACKOFF_MAX_SEC)
        )

        total_wait = z3.Sum(
            [clamped_backoff_delay(z3.IntVal(k), factor) for k in range(1, BACKOFF_MAX_ATTEMPTS + 1)]
        )

        # Negation of bounds + monotonicity + cumulative ceiling
        solver.add(
            z3.Or(
                d1 < BACKOFF_MIN_SEC,
                d1 > BACKOFF_MAX_SEC,
                d1_jittered < BACKOFF_MIN_SEC,
                d1_jittered > BACKOFF_MAX_SEC,
                z3.And(a1 < a2, d1 > d2),
                total_wait < BACKOFF_MAX_ATTEMPTS * BACKOFF_MIN_SEC,
                total_wait > BACKOFF_MAX_ATTEMPTS * BACKOFF_MAX_SEC,
            )
        )
        assert solver.check() == z3.unsat, (
            f"Backoff invariant failed for factor={factor}: {solver.model()}"
        )

    # SAT counterexample: uncapped exponential backoff with factor=5 overflows 6h at attempt=6
    buggy = z3.Solver()
    attempt = z3.Int("attempt")
    buggy.add(attempt >= 1, attempt <= BACKOFF_MAX_ATTEMPTS)
    uncapped = z3.IntVal(BACKOFF_MIN_SEC)
    for a in range(2, BACKOFF_MAX_ATTEMPTS + 1):
        uncapped = z3.If(attempt == a, z3.IntVal(BACKOFF_MIN_SEC * (5 ** (a - 1))), uncapped)
    buggy.add(uncapped > BACKOFF_MAX_SEC)

    assert buggy.check() == z3.sat
    m = buggy.model()
    bad_attempt = m[attempt].as_long()
    assert bad_attempt == 6
    assert BACKOFF_MIN_SEC * (5 ** (bad_attempt - 1)) == 46_875 > BACKOFF_MAX_SEC
