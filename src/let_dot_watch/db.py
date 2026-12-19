"""SQLite WAL database layer with single writer lock and independent read pool.

Enforces SPEC §5 and Invariants I1–I9:
- PRAGMAs on every connection: ``WAL``, ``synchronous=FULL``, ``foreign_keys=ON``,
  ``busy_timeout=5000`` (plus ``query_only=ON`` on read pool connections).
- Single serialized writer lock using explicit ``BEGIN IMMEDIATE`` transactions.
- Never runs network or subprocess I/O inside any transaction.
- I3: ``create_or_renew_subscription`` captures a single post-lock ``now`` and enforces
  ``expires_at > now``.
- I4: ``record_seen_items`` deduplicates batch inputs before ``INSERT OR IGNORE``.
- I6 & #822: ``upsert_item`` normalizes empty/None ``part_id`` -> ``'1'`` and converts
  JSON ``'null'`` strings to SQL ``NULL``.
- I7 & I8: ``complete_item_and_enqueue_outbox`` writes segments, marks ``items.status='ready'``,
  enqueues ``mcp_outbox`` rows for active subscriptions, and completes the job in ONE
  ``BEGIN IMMEDIATE`` transaction fenced by monotonic ``lease_token``.
- I9: ``verify_outbox_sendable`` and ``retire_subscription_410`` prevent post-unsubscribe
  or post-410 delivery.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Final

import aiosqlite
import structlog

from let_dot_watch.config import SUPPORTED_PLATFORMS

log = structlog.get_logger(__name__)

SCHEMA_PATH: Final[Path] = Path(__file__).with_name("schema.sql")
MIN_SQLITE_VERSION: Final[tuple[int, int, int]] = (3, 35, 0)
MAX_SUBSCRIPTION_TTL_SEC: Final[float] = 86400.0
_UNSET: Final[object] = object()


class DatabaseError(RuntimeError):
    """Base error for database operations."""


class LeaseConflictError(DatabaseError):
    """Raised when a stale/zombie worker fails a ``lease_token`` fence check (Invariant I8)."""


class SubscriptionError(DatabaseError):
    """Raised when a subscription request violates TTL or active-key constraints (Invariant I3)."""


def normalize_part_id(part_id: str | int | None) -> str:
    """Normalize empty/None ``part_id`` to ``'1'`` (Invariant I6)."""
    if part_id is None:
        return "1"
    cleaned = str(part_id).strip()
    return cleaned if cleaned else "1"


def normalize_json_col(value: Any) -> str | None:
    """Normalize JSON column values so JSON literal ``'null'`` always maps to SQL ``NULL`` (#822)."""
    if value is None:
        return None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped or stripped.lower() == "null":
            return None
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            return stripped
        if parsed is None:
            return None
        return json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return None if encoded == "null" else encoded


def _normalize_nullable_text(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped or stripped.lower() == "null":
        return None
    return stripped


def escape_like(text: str) -> str:
    """Escape SQLite ``LIKE`` wildcards using backslash as ``ESCAPE '\\'``."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def quote_fts5_trigram(query: str) -> str:
    """Quote an arbitrary string safely for SQLite FTS5 trigram phrase matching."""
    return '"' + query.replace('"', '""') + '"'


def _parse_version(version_str: str) -> tuple[int, int, int]:
    parts = [int(p) for p in version_str.split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def _row_to_dict(row: aiosqlite.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return dict(row)


def _rows_to_dicts(rows: Iterable[aiosqlite.Row]) -> list[dict[str, Any]]:
    return [dict(r) for r in rows]


class Database:
    """Async SQLite WAL database with serialized writer lock and read connection pool."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        read_pool_size: int = 4,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._db_path = Path(db_path)
        self._read_pool_size = max(1, read_pool_size)
        self._clock = clock
        self._write_lock = asyncio.Lock()
        self._write_conn: aiosqlite.Connection | None = None
        self._read_pool: asyncio.Queue[aiosqlite.Connection] = asyncio.Queue()
        self._read_conns: list[aiosqlite.Connection] = []
        self._sqlite_version: str = ""
        self._journal_mode: str = ""
        self._initialized: bool = False

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def sqlite_version(self) -> str:
        return self._sqlite_version

    @property
    def journal_mode(self) -> str:
        return self._journal_mode

    def _now(self, now: float | None = None) -> float:
        return float(self._clock() if now is None else now)

    async def _configure_connection(
        self, conn: aiosqlite.Connection, *, read_only: bool
    ) -> str:
        conn.row_factory = aiosqlite.Row
        await conn.execute("PRAGMA foreign_keys = ON;")
        await conn.execute("PRAGMA busy_timeout = 5000;")
        await conn.execute("PRAGMA synchronous = FULL;")
        cursor = await conn.execute("PRAGMA journal_mode = WAL;")
        mode_row = await cursor.fetchone()
        await cursor.close()
        mode = str(mode_row[0]).lower() if mode_row else ""
        if read_only:
            await conn.execute("PRAGMA query_only = ON;")
        return mode

    async def init(self) -> dict[str, Any]:
        """Initialize connections, verify SQLite version & WAL mode, and apply schema."""
        if self._initialized:
            return {
                "sqlite_version": self._sqlite_version,
                "journal_mode": self._journal_mode,
                "db_path": str(self._db_path),
            }

        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        write_conn = await aiosqlite.connect(str(self._db_path), isolation_level=None)
        try:
            mode = await self._configure_connection(write_conn, read_only=False)
            cur = await write_conn.execute("SELECT sqlite_version();")
            ver_row = await cur.fetchone()
            await cur.close()
            version = str(ver_row[0]) if ver_row else "0.0.0"
            if _parse_version(version) < MIN_SQLITE_VERSION:
                raise DatabaseError(
                    f"SQLite >= {'.'.join(map(str, MIN_SQLITE_VERSION))} required, found {version}"
                )
            if str(self._db_path) != ":memory:" and mode != "wal":
                raise DatabaseError(f"Expected SQLite WAL journal_mode, got {mode!r}")

            schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
            async with self._write_lock:
                await write_conn.executescript(schema_sql)
                # executescript resets implicit state; re-assert strict PRAGMAs
                await self._configure_connection(write_conn, read_only=False)

            self._write_conn = write_conn
            self._sqlite_version = version
            self._journal_mode = mode

            for _ in range(self._read_pool_size):
                rconn = await aiosqlite.connect(str(self._db_path), isolation_level=None)
                await self._configure_connection(rconn, read_only=True)
                self._read_conns.append(rconn)
                self._read_pool.put_nowait(rconn)

            self._initialized = True
            log.info(
                "db_initialized",
                db_path=str(self._db_path),
                sqlite_version=self._sqlite_version,
                journal_mode=self._journal_mode,
                read_pool_size=self._read_pool_size,
            )
            return {
                "sqlite_version": self._sqlite_version,
                "journal_mode": self._journal_mode,
                "db_path": str(self._db_path),
            }
        except Exception:
            await write_conn.close()
            for rconn in self._read_conns:
                await rconn.close()
            self._read_conns.clear()
            raise

    async def close(self) -> None:
        """Close all read pool connections and the single writer connection."""
        while not self._read_pool.empty():
            try:
                self._read_pool.get_nowait()
            except asyncio.QueueEmpty:
                break
        for rconn in self._read_conns:
            await rconn.close()
        self._read_conns.clear()
        if self._write_conn is not None:
            await self._write_conn.close()
            self._write_conn = None
        self._initialized = False

    def _require_write_conn(self) -> aiosqlite.Connection:
        if self._write_conn is None or not self._initialized:
            raise DatabaseError("Database is not initialized; call await db.init() first")
        return self._write_conn

    @asynccontextmanager
    async def write_tx(self) -> AsyncIterator[aiosqlite.Connection]:
        """Acquire the single writer lock and run an explicit ``BEGIN IMMEDIATE`` transaction."""
        conn = self._require_write_conn()
        async with self._write_lock:
            await conn.execute("BEGIN IMMEDIATE;")
            try:
                yield conn
            except Exception:
                await conn.execute("ROLLBACK;")
                raise
            else:
                await conn.execute("COMMIT;")

    @asynccontextmanager
    async def read_conn(self) -> AsyncIterator[aiosqlite.Connection]:
        """Borrow a read-only connection from the pool."""
        if not self._initialized:
            raise DatabaseError("Database is not initialized; call await db.init() first")
        conn = await self._read_pool.get()
        try:
            yield conn
        finally:
            self._read_pool.put_nowait(conn)

    # ------------------------------------------------------------------
    # Sources & Seen Items (Invariants I1, I4, I5)
    # ------------------------------------------------------------------

    async def upsert_source(
        self,
        *,
        platform: str,
        collection_id: str,
        label: str = "",
        enabled: bool = True,
        interval_sec: int | None = None,
        auth_state: str = "ok",
        now: float | None = None,
    ) -> dict[str, Any]:
        if platform not in SUPPORTED_PLATFORMS:
            raise ValueError(f"Unsupported platform {platform!r}")
        cleaned_col = collection_id.strip()
        if not cleaned_col:
            raise ValueError("collection_id cannot be empty")
        default_interval = 600 if platform in ("youtube", "bilibili") else 2700
        resolved_interval = default_interval if interval_sec is None else int(interval_sec)

        async with self.write_tx() as conn:
            t_now = self._now(now)
            cur = await conn.execute(
                "SELECT id, collection_id FROM sources WHERE platform = ?",
                (platform,),
            )
            existing = await cur.fetchone()
            await cur.close()
            if existing is None:
                cur = await conn.execute(
                    """
                    INSERT INTO sources (
                        platform, collection_id, label, enabled, interval_sec,
                        next_run_at, consecutive_fails, auth_state, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                    """,
                    (
                        platform,
                        cleaned_col,
                        label,
                        1 if enabled else 0,
                        resolved_interval,
                        t_now,
                        auth_state,
                        t_now,
                        t_now,
                    ),
                )
                source_id = cur.lastrowid
                await cur.close()
            else:
                source_id = int(existing["id"])
                collection_changed = existing["collection_id"] != cleaned_col
                if collection_changed:
                    await conn.execute(
                        "DELETE FROM seen_items WHERE source_id = ?",
                        (source_id,),
                    )
                    await conn.execute(
                        """
                        UPDATE sources
                        SET collection_id = ?, label = ?, enabled = ?, interval_sec = ?,
                            baseline_at = NULL, last_scan_at = NULL, last_reconcile_at = NULL,
                            next_run_at = ?, consecutive_fails = 0, auth_state = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            cleaned_col,
                            label,
                            1 if enabled else 0,
                            resolved_interval,
                            t_now,
                            auth_state,
                            t_now,
                            source_id,
                        ),
                    )
                else:
                    await conn.execute(
                        """
                        UPDATE sources
                        SET label = ?, enabled = ?, interval_sec = ?, auth_state = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            label,
                            1 if enabled else 0,
                            resolved_interval,
                            auth_state,
                            t_now,
                            source_id,
                        ),
                    )
            cur = await conn.execute("SELECT * FROM sources WHERE id = ?", (source_id,))
            row = await cur.fetchone()
            await cur.close()
            assert row is not None
            return dict(row)

    async def get_source(self, platform: str) -> dict[str, Any] | None:
        async with self.read_conn() as conn:
            cur = await conn.execute("SELECT * FROM sources WHERE platform = ?", (platform,))
            row = await cur.fetchone()
            await cur.close()
            return _row_to_dict(row)

    async def get_source_by_id(self, source_id: int) -> dict[str, Any] | None:
        async with self.read_conn() as conn:
            cur = await conn.execute("SELECT * FROM sources WHERE id = ?", (source_id,))
            row = await cur.fetchone()
            await cur.close()
            return _row_to_dict(row)

    async def list_sources(self, *, enabled_only: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM sources"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY id ASC"
        async with self.read_conn() as conn:
            cur = await conn.execute(sql)
            rows = await cur.fetchall()
            await cur.close()
            return _rows_to_dicts(rows)

    async def update_source_scan_state(
        self,
        source_id: int,
        *,
        baseline_at: float | object | None = _UNSET,
        last_scan_at: float | object | None = _UNSET,
        last_reconcile_at: float | object | None = _UNSET,
        next_run_at: float | object | None = _UNSET,
        consecutive_fails: int | None = None,
        auth_state: str | None = None,
        enabled: bool | None = None,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        sets: list[str] = []
        params: list[Any] = []
        if baseline_at is not _UNSET:
            sets.append("baseline_at = ?")
            params.append(baseline_at)
        if last_scan_at is not _UNSET:
            sets.append("last_scan_at = ?")
            params.append(last_scan_at)
        if last_reconcile_at is not _UNSET:
            sets.append("last_reconcile_at = ?")
            params.append(last_reconcile_at)
        if next_run_at is not _UNSET:
            sets.append("next_run_at = ?")
            params.append(next_run_at)
        if consecutive_fails is not None:
            sets.append("consecutive_fails = ?")
            params.append(int(consecutive_fails))
        if auth_state is not None:
            sets.append("auth_state = ?")
            params.append(auth_state)
        if enabled is not None:
            sets.append("enabled = ?")
            params.append(1 if enabled else 0)

        async with self.write_tx() as conn:
            t_now = self._now(now)
            sets.append("updated_at = ?")
            params.append(t_now)
            params.append(source_id)
            await conn.execute(
                f"UPDATE sources SET {', '.join(sets)} WHERE id = ?",
                tuple(params),
            )
            cur = await conn.execute("SELECT * FROM sources WHERE id = ?", (source_id,))
            row = await cur.fetchone()
            await cur.close()
            return _row_to_dict(row)

    async def record_seen_items(
        self,
        source_id: int,
        content_ids: Sequence[str],
        *,
        in_baseline: bool = False,
        now: float | None = None,
    ) -> list[str]:
        """Deduplicate ``content_ids`` and record unseen ones (Invariant I4).

        Returns the list of newly recorded ``content_id``s in first-seen order.
        """
        deduped = list(
            dict.fromkeys(cid.strip() for cid in content_ids if cid and cid.strip())
        )
        if not deduped:
            return []

        async with self.write_tx() as conn:
            t_now = self._now(now)
            flag = 1 if in_baseline else 0
            newly_added: list[str] = []
            for cid in deduped:
                cur = await conn.execute(
                    """
                    INSERT OR IGNORE INTO seen_items (source_id, content_id, in_baseline, first_seen_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (source_id, cid, flag, t_now),
                )
                if cur.rowcount == 1:
                    newly_added.append(cid)
                await cur.close()
            return newly_added

    async def is_seen(self, source_id: int, content_id: str) -> bool:
        async with self.read_conn() as conn:
            cur = await conn.execute(
                "SELECT 1 FROM seen_items WHERE source_id = ? AND content_id = ? LIMIT 1",
                (source_id, content_id),
            )
            row = await cur.fetchone()
            await cur.close()
            return row is not None

    async def count_seen(self, source_id: int) -> int:
        async with self.read_conn() as conn:
            cur = await conn.execute(
                "SELECT COUNT(*) FROM seen_items WHERE source_id = ?",
                (source_id,),
            )
            row = await cur.fetchone()
            await cur.close()
            return int(row[0]) if row else 0

    # ------------------------------------------------------------------
    # Items (Invariant I6 & #822)
    # ------------------------------------------------------------------

    async def upsert_item(
        self,
        *,
        platform: str,
        content_id: str,
        url: str,
        part_id: str | int | None = "1",
        content_kind: str = "video",
        source_type: str = "share",
        priority: int = 0,
        title: str = "",
        author: str = "",
        duration_sec: float | None = None,
        transcript_source: str | None = None,
        full_text: str | None = None,
        platform_summary: str | None = None,
        status: str = "queued",
        filter_reason: str | None = None,
        timing_json: Any = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        if platform not in SUPPORTED_PLATFORMS:
            raise ValueError(f"Unsupported platform {platform!r}")
        cleaned_cid = content_id.strip()
        if not cleaned_cid:
            raise ValueError("content_id cannot be empty")
        norm_part = normalize_part_id(part_id)
        norm_timing = normalize_json_col(timing_json)
        norm_tsrc = _normalize_nullable_text(transcript_source)
        norm_summary = _normalize_nullable_text(platform_summary)
        norm_filter = _normalize_nullable_text(filter_reason)

        async with self.write_tx() as conn:
            t_now = self._now(now)
            await conn.execute(
                """
                INSERT INTO items (
                    platform, content_id, part_id, content_kind, source_type, priority,
                    title, author, url, duration_sec, transcript_source, full_text,
                    platform_summary, status, filter_reason, timing_json, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(platform, content_id, part_id) DO UPDATE SET
                    content_kind = excluded.content_kind,
                    source_type = CASE
                        WHEN items.source_type = 'share' OR excluded.source_type = 'share' THEN 'share'
                        ELSE excluded.source_type
                    END,
                    priority = MIN(items.priority, excluded.priority),
                    title = CASE WHEN length(excluded.title) > 0 THEN excluded.title ELSE items.title END,
                    author = CASE WHEN length(excluded.author) > 0 THEN excluded.author ELSE items.author END,
                    url = CASE WHEN length(excluded.url) > 0 THEN excluded.url ELSE items.url END,
                    duration_sec = COALESCE(excluded.duration_sec, items.duration_sec),
                    transcript_source = COALESCE(excluded.transcript_source, items.transcript_source),
                    full_text = COALESCE(excluded.full_text, items.full_text),
                    platform_summary = COALESCE(excluded.platform_summary, items.platform_summary),
                    status = CASE
                        WHEN items.status IN ('ready', 'processing') THEN items.status
                        ELSE excluded.status
                    END,
                    filter_reason = CASE
                        WHEN items.status IN ('ready', 'processing') THEN NULL
                        WHEN excluded.status != 'filtered' OR excluded.source_type = 'share' THEN NULL
                        ELSE COALESCE(excluded.filter_reason, items.filter_reason)
                    END,
                    timing_json = COALESCE(excluded.timing_json, items.timing_json),
                    updated_at = excluded.updated_at
                """,
                (
                    platform,
                    cleaned_cid,
                    norm_part,
                    content_kind,
                    source_type,
                    int(priority),
                    title,
                    author,
                    url,
                    duration_sec,
                    norm_tsrc,
                    full_text,
                    norm_summary,
                    status,
                    norm_filter,
                    norm_timing,
                    t_now,
                    t_now,
                ),
            )
            cur = await conn.execute(
                "SELECT * FROM items WHERE platform = ? AND content_id = ? AND part_id = ?",
                (platform, cleaned_cid, norm_part),
            )
            row = await cur.fetchone()
            await cur.close()
            assert row is not None
            return dict(row)

    async def get_item(self, item_id: int) -> dict[str, Any] | None:
        async with self.read_conn() as conn:
            cur = await conn.execute("SELECT * FROM items WHERE id = ?", (item_id,))
            row = await cur.fetchone()
            await cur.close()
            return _row_to_dict(row)

    async def get_item_by_key(
        self, platform: str, content_id: str, part_id: str | int | None = "1"
    ) -> dict[str, Any] | None:
        norm_part = normalize_part_id(part_id)
        async with self.read_conn() as conn:
            cur = await conn.execute(
                "SELECT * FROM items WHERE platform = ? AND content_id = ? AND part_id = ?",
                (platform, content_id.strip(), norm_part),
            )
            row = await cur.fetchone()
            await cur.close()
            return _row_to_dict(row)

    async def list_items(
        self,
        *,
        platform: str | None = None,
        status: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if platform is not None:
            where.append("platform = ?")
            params.append(platform)
        if status is not None:
            where.append("status = ?")
            params.append(status)
        sql = "SELECT * FROM items"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([max(1, int(limit)), max(0, int(offset))])

        async with self.read_conn() as conn:
            cur = await conn.execute(sql, tuple(params))
            rows = await cur.fetchall()
            await cur.close()
            return _rows_to_dicts(rows)

    async def update_item_status(
        self,
        item_id: int,
        *,
        status: str,
        filter_reason: str | object | None = _UNSET,
        timing_json: Any = _UNSET,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        sets = ["status = ?", "updated_at = ?"]
        t_now = self._now(now)
        params: list[Any] = [status, t_now]
        if filter_reason is not _UNSET:
            sets.append("filter_reason = ?")
            params.append(
                _normalize_nullable_text(
                    filter_reason if isinstance(filter_reason, str) else None
                )
            )
        if timing_json is not _UNSET:
            sets.append("timing_json = ?")
            params.append(normalize_json_col(timing_json))
        params.append(item_id)

        async with self.write_tx() as conn:
            await conn.execute(
                f"UPDATE items SET {', '.join(sets)} WHERE id = ?",
                tuple(params),
            )
            cur = await conn.execute("SELECT * FROM items WHERE id = ?", (item_id,))
            row = await cur.fetchone()
            await cur.close()
            return _row_to_dict(row)

    async def release_filtered_item(
        self, item_id: int, *, priority: int = 0, now: float | None = None
    ) -> dict[str, Any] | None:
        """Manually release a locally filtered (or failed) item back into the processing queue."""
        async with self.write_tx() as conn:
            t_now = self._now(now)
            cur = await conn.execute("SELECT * FROM items WHERE id = ?", (item_id,))
            item = await cur.fetchone()
            await cur.close()
            if item is None:
                return None
            await conn.execute(
                """
                UPDATE items
                SET status = 'queued', source_type = 'share', priority = ?,
                    filter_reason = NULL, updated_at = ?
                WHERE id = ?
                """,
                (int(priority), t_now, item_id),
            )
            cur = await conn.execute(
                """
                SELECT id, priority FROM jobs
                WHERE item_id = ? AND stage = 'extract' AND state IN ('queued', 'running')
                """,
                (item_id,),
            )
            existing_job = await cur.fetchone()
            await cur.close()
            if existing_job is None:
                await conn.execute(
                    """
                    INSERT INTO jobs (
                        item_id, stage, priority, state, attempts, next_run_at,
                        lease_token, created_at, updated_at
                    )
                    VALUES (?, 'extract', ?, 'queued', 0, ?, 0, ?, ?)
                    """,
                    (item_id, int(priority), t_now, t_now, t_now),
                )
            elif int(priority) < int(existing_job["priority"]):
                await conn.execute(
                    "UPDATE jobs SET priority = ?, updated_at = ? WHERE id = ?",
                    (int(priority), t_now, int(existing_job["id"])),
                )
            cur = await conn.execute("SELECT * FROM items WHERE id = ?", (item_id,))
            updated = await cur.fetchone()
            await cur.close()
            assert updated is not None
            return dict(updated)

    # ------------------------------------------------------------------
    # Segments & CJK-friendly Search (FTS5 trigram + LIKE fallback)
    # ------------------------------------------------------------------

    async def get_segments(
        self,
        item_id: int,
        *,
        start_ms: int | None = None,
        end_ms: int | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        where = ["item_id = ?"]
        params: list[Any] = [item_id]
        if start_ms is not None:
            where.append("end_ms >= ?")
            params.append(int(start_ms))
        if end_ms is not None:
            where.append("start_ms <= ?")
            params.append(int(end_ms))
        params.extend([max(1, int(limit)), max(0, int(offset))])
        sql = (
            f"SELECT item_id, idx, start_ms, end_ms, text FROM segments "
            f"WHERE {' AND '.join(where)} ORDER BY idx ASC LIMIT ? OFFSET ?"
        )
        async with self.read_conn() as conn:
            cur = await conn.execute(sql, tuple(params))
            rows = await cur.fetchall()
            await cur.close()
            return _rows_to_dicts(rows)

    async def count_segments(self, item_id: int) -> int:
        async with self.read_conn() as conn:
            cur = await conn.execute(
                "SELECT COUNT(*) FROM segments WHERE item_id = ?",
                (item_id,),
            )
            row = await cur.fetchone()
            await cur.close()
            return int(row[0]) if row else 0

    async def search_segments(
        self,
        query: str,
        *,
        platform: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Search transcript segments.

        - ``>= 3`` Unicode characters (without NUL): uses FTS5 ``trigram`` index.
        - ``1–2`` Unicode characters: falls back to bounded escaped ``LIKE``.
        """
        cleaned = query.strip()
        if not cleaned:
            return []

        extra_where: list[str] = []
        extra_params: list[Any] = []
        if platform is not None:
            extra_where.append("i.platform = ?")
            extra_params.append(platform)

        use_fts = len(cleaned) >= 3 and "\x00" not in cleaned
        async with self.read_conn() as conn:
            if use_fts:
                where_clause = ["segments_fts MATCH ?", *extra_where]
                params: list[Any] = [quote_fts5_trigram(cleaned), *extra_params, max(1, int(limit))]
                sql = f"""
                    SELECT s.item_id, i.platform, i.content_id, i.title, i.author,
                           s.idx, s.start_ms, s.end_ms, s.text
                    FROM segments_fts
                    JOIN segments s ON s.rowid = segments_fts.rowid
                    JOIN items i ON i.id = s.item_id
                    WHERE {' AND '.join(where_clause)}
                    ORDER BY i.updated_at DESC, s.item_id DESC, s.idx ASC
                    LIMIT ?
                """
                match_mode = "fts5_trigram"
            else:
                like_pattern = f"%{escape_like(cleaned)}%"
                where_clause = ["s.text LIKE ? ESCAPE '\\'", *extra_where]
                params = [like_pattern, *extra_params, max(1, int(limit))]
                sql = f"""
                    SELECT s.item_id, i.platform, i.content_id, i.title, i.author,
                           s.idx, s.start_ms, s.end_ms, s.text
                    FROM segments s
                    JOIN items i ON i.id = s.item_id
                    WHERE {' AND '.join(where_clause)}
                    ORDER BY i.updated_at DESC, s.item_id DESC, s.idx ASC
                    LIMIT ?
                """
                match_mode = "like_fallback"

            cur = await conn.execute(sql, tuple(params))
            rows = await cur.fetchall()
            await cur.close()
            results: list[dict[str, Any]] = []
            for row in rows:
                d = dict(row)
                d["match_mode"] = match_mode
                results.append(d)
            return results

    # ------------------------------------------------------------------
    # Jobs, Leases, Preemption & Atomic Outbox Completion (I7, I8, I10)
    # ------------------------------------------------------------------

    async def enqueue_job(
        self,
        *,
        item_id: int | None,
        stage: str,
        priority: int = 0,
        next_run_at: float | None = None,
        checkpoint_json: Any = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        norm_ckpt = normalize_json_col(checkpoint_json)
        async with self.write_tx() as conn:
            t_now = self._now(now)
            run_at = t_now if next_run_at is None else float(next_run_at)
            if item_id is not None:
                cur = await conn.execute(
                    """
                    SELECT * FROM jobs
                    WHERE item_id = ? AND stage = ? AND state IN ('queued', 'running')
                    LIMIT 1
                    """,
                    (item_id, stage),
                )
                existing = await cur.fetchone()
                await cur.close()
                if existing is not None:
                    job_id = int(existing["id"])
                    if int(priority) < int(existing["priority"]):
                        await conn.execute(
                            """
                            UPDATE jobs
                            SET priority = ?, next_run_at = MIN(next_run_at, ?), updated_at = ?
                            WHERE id = ?
                            """,
                            (int(priority), run_at, t_now, job_id),
                        )
                        cur = await conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,))
                        updated = await cur.fetchone()
                        await cur.close()
                        assert updated is not None
                        return dict(updated)
                    return dict(existing)

            cur = await conn.execute(
                """
                INSERT INTO jobs (
                    item_id, stage, priority, state, attempts, next_run_at,
                    lease_token, checkpoint_json, created_at, updated_at
                )
                VALUES (?, ?, ?, 'queued', 0, ?, 0, ?, ?, ?)
                """,
                (item_id, stage, int(priority), run_at, norm_ckpt, t_now, t_now),
            )
            job_id = int(cur.lastrowid or 0)
            await cur.close()
            cur = await conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,))
            row = await cur.fetchone()
            await cur.close()
            assert row is not None
            return dict(row)

    async def get_job(self, job_id: int) -> dict[str, Any] | None:
        async with self.read_conn() as conn:
            cur = await conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,))
            row = await cur.fetchone()
            await cur.close()
            return _row_to_dict(row)

    async def list_jobs(
        self, *, state: str | None = None, stage: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if state is not None:
            where.append("state = ?")
            params.append(state)
        if stage is not None:
            where.append("stage = ?")
            params.append(stage)
        sql = "SELECT * FROM jobs"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY priority ASC, next_run_at ASC, id ASC LIMIT ?"
        params.append(max(1, int(limit)))
        async with self.read_conn() as conn:
            cur = await conn.execute(sql, tuple(params))
            rows = await cur.fetchall()
            await cur.close()
            return _rows_to_dicts(rows)

    async def has_pending_urgent_job(
        self, *, stage: str | None = None, now: float | None = None
    ) -> bool:
        t_now = self._now(now)
        where = ["state = 'queued'", "priority = 0", "next_run_at <= ?"]
        params: list[Any] = [t_now]
        if stage is not None:
            where.append("stage = ?")
            params.append(stage)
        async with self.read_conn() as conn:
            cur = await conn.execute(
                f"SELECT 1 FROM jobs WHERE {' AND '.join(where)} LIMIT 1",
                tuple(params),
            )
            row = await cur.fetchone()
            await cur.close()
            return row is not None

    async def claim_next_job(
        self,
        *,
        stages: Sequence[str] | None = None,
        lease_sec: float = 120.0,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Atomically claim the highest-priority due job (priority 0 before 1) and increment ``lease_token``."""
        async with self.write_tx() as conn:
            t_now = self._now(now)
            where = ["state = 'queued'", "next_run_at <= ?"]
            params: list[Any] = [t_now]
            if stages:
                placeholders = ",".join("?" for _ in stages)
                where.append(f"stage IN ({placeholders})")
                params.extend(stages)

            cur = await conn.execute(
                f"""
                SELECT id, item_id FROM jobs
                WHERE {' AND '.join(where)}
                ORDER BY priority ASC, next_run_at ASC, id ASC
                LIMIT 1
                """,
                tuple(params),
            )
            candidate = await cur.fetchone()
            await cur.close()
            if candidate is None:
                return None

            job_id = int(candidate["id"])
            item_id = candidate["item_id"]
            await conn.execute(
                """
                UPDATE jobs
                SET state = 'running',
                    attempts = attempts + 1,
                    lease_until = ?,
                    lease_token = lease_token + 1,
                    updated_at = ?
                WHERE id = ? AND state = 'queued'
                """,
                (t_now + float(lease_sec), t_now, job_id),
            )
            if item_id is not None:
                await conn.execute(
                    """
                    UPDATE items
                    SET status = 'processing', updated_at = ?
                    WHERE id = ? AND status = 'queued'
                    """,
                    (t_now, int(item_id)),
                )
            cur = await conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,))
            claimed = await cur.fetchone()
            await cur.close()
            assert claimed is not None
            return dict(claimed)

    async def renew_job_lease(
        self,
        job_id: int,
        lease_token: int,
        *,
        lease_sec: float = 120.0,
        now: float | None = None,
    ) -> bool:
        async with self.write_tx() as conn:
            t_now = self._now(now)
            cur = await conn.execute(
                """
                UPDATE jobs
                SET lease_until = ?, updated_at = ?
                WHERE id = ? AND state = 'running' AND lease_token = ?
                """,
                (t_now + float(lease_sec), t_now, job_id, lease_token),
            )
            ok = cur.rowcount == 1
            await cur.close()
            return ok

    async def update_job_checkpoint(
        self,
        job_id: int,
        lease_token: int,
        checkpoint: dict[str, Any] | None,
        *,
        lease_sec: float | None = None,
        now: float | None = None,
    ) -> bool:
        """Persist resumable ASR chunk checkpoint, fenced by ``lease_token`` (Invariant I8)."""
        norm_ckpt = normalize_json_col(checkpoint)
        async with self.write_tx() as conn:
            t_now = self._now(now)
            if lease_sec is not None:
                cur = await conn.execute(
                    """
                    UPDATE jobs
                    SET checkpoint_json = ?, lease_until = ?, updated_at = ?
                    WHERE id = ? AND state = 'running' AND lease_token = ?
                    """,
                    (norm_ckpt, t_now + float(lease_sec), t_now, job_id, lease_token),
                )
            else:
                cur = await conn.execute(
                    """
                    UPDATE jobs
                    SET checkpoint_json = ?, updated_at = ?
                    WHERE id = ? AND state = 'running' AND lease_token = ?
                    """,
                    (norm_ckpt, t_now, job_id, lease_token),
                )
            ok = cur.rowcount == 1
            await cur.close()
            return ok

    async def requeue_job_for_preemption(
        self,
        job_id: int,
        lease_token: int,
        checkpoint: dict[str, Any] | None,
        *,
        next_run_at: float | None = None,
        now: float | None = None,
    ) -> bool:
        """Safely yield a running background job with its checkpoint preserved (Invariant I8)."""
        norm_ckpt = normalize_json_col(checkpoint)
        async with self.write_tx() as conn:
            t_now = self._now(now)
            run_at = t_now if next_run_at is None else float(next_run_at)
            cur = await conn.execute(
                """
                UPDATE jobs
                SET state = 'queued',
                    lease_until = NULL,
                    checkpoint_json = ?,
                    next_run_at = ?,
                    updated_at = ?
                WHERE id = ? AND state = 'running' AND lease_token = ?
                """,
                (norm_ckpt, run_at, t_now, job_id, lease_token),
            )
            ok = cur.rowcount == 1
            await cur.close()
            return ok

    async def handoff_extract_to_transcribe(
        self,
        job_id: int,
        lease_token: int,
        item_id: int,
        *,
        priority: int,
        checkpoint: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Atomically complete an ``extract`` job and enqueue its ``transcribe`` job (fenced by ``lease_token``)."""
        norm_ckpt = normalize_json_col(checkpoint)
        async with self.write_tx() as conn:
            t_now = self._now(now)
            cur = await conn.execute(
                """
                UPDATE jobs
                SET state = 'done', lease_until = NULL, updated_at = ?
                WHERE id = ? AND item_id = ? AND state = 'running' AND lease_token = ?
                """,
                (t_now, job_id, item_id, lease_token),
            )
            updated = cur.rowcount
            await cur.close()
            if updated != 1:
                raise LeaseConflictError(
                    f"Job {job_id} lease_token {lease_token} is stale during handoff"
                )
            cur = await conn.execute(
                """
                SELECT * FROM jobs
                WHERE item_id = ? AND stage = 'transcribe' AND state IN ('queued', 'running')
                LIMIT 1
                """,
                (item_id,),
            )
            existing = await cur.fetchone()
            await cur.close()
            if existing is not None:
                transcribe_id = int(existing["id"])
                if int(priority) < int(existing["priority"]):
                    await conn.execute(
                        "UPDATE jobs SET priority = ?, updated_at = ? WHERE id = ?",
                        (int(priority), t_now, transcribe_id),
                    )
            else:
                cur = await conn.execute(
                    """
                    INSERT INTO jobs (
                        item_id, stage, priority, state, attempts, next_run_at,
                        lease_token, checkpoint_json, created_at, updated_at
                    )
                    VALUES (?, 'transcribe', ?, 'queued', 0, ?, 0, ?, ?, ?)
                    """,
                    (item_id, int(priority), t_now, norm_ckpt, t_now, t_now),
                )
                transcribe_id = int(cur.lastrowid or 0)
                await cur.close()
            cur = await conn.execute("SELECT * FROM jobs WHERE id = ?", (transcribe_id,))
            row = await cur.fetchone()
            await cur.close()
            assert row is not None
            return dict(row)

    async def fail_job(
        self,
        job_id: int,
        lease_token: int,
        *,
        error: str,
        retry_delay_sec: float | None = None,
        mark_item_failed: bool = False,
        now: float | None = None,
    ) -> bool:
        async with self.write_tx() as conn:
            t_now = self._now(now)
            cur = await conn.execute(
                "SELECT item_id FROM jobs WHERE id = ? AND state = 'running' AND lease_token = ?",
                (job_id, lease_token),
            )
            row = await cur.fetchone()
            await cur.close()
            if row is None:
                return False
            item_id = row["item_id"]
            if retry_delay_sec is not None:
                await conn.execute(
                    """
                    UPDATE jobs
                    SET state = 'queued',
                        lease_until = NULL,
                        next_run_at = ?,
                        last_error = ?,
                        updated_at = ?
                    WHERE id = ? AND state = 'running' AND lease_token = ?
                    """,
                    (t_now + float(retry_delay_sec), error[:1000], t_now, job_id, lease_token),
                )
            else:
                await conn.execute(
                    """
                    UPDATE jobs
                    SET state = 'failed',
                        lease_until = NULL,
                        last_error = ?,
                        updated_at = ?
                    WHERE id = ? AND state = 'running' AND lease_token = ?
                    """,
                    (error[:1000], t_now, job_id, lease_token),
                )
                if mark_item_failed and item_id is not None:
                    await conn.execute(
                        "UPDATE items SET status = 'failed', updated_at = ? WHERE id = ? AND status != 'ready'",
                        (t_now, int(item_id)),
                    )
            return True

    async def complete_job_filtered(
        self,
        *,
        job_id: int,
        lease_token: int,
        item_id: int,
        segments: Sequence[dict[str, Any]],
        full_text: str,
        transcript_source: str,
        filter_reason: str,
        platform_summary: str | None = None,
        duration_sec: float | None = None,
        timing_json: Any = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Atomically persist a locally filtered collection item without creating any outbox events."""
        norm_timing = normalize_json_col(timing_json)
        norm_summary = _normalize_nullable_text(platform_summary)
        norm_reason = _normalize_nullable_text(filter_reason) or "filtered"

        async with self.write_tx() as conn:
            t_now = self._now(now)
            cur = await conn.execute(
                """
                UPDATE jobs
                SET state = 'done', lease_until = NULL, checkpoint_json = NULL, updated_at = ?
                WHERE id = ? AND item_id = ? AND state = 'running' AND lease_token = ?
                """,
                (t_now, job_id, item_id, lease_token),
            )
            updated = cur.rowcount
            await cur.close()
            if updated != 1:
                raise LeaseConflictError(
                    f"Job {job_id} lease_token {lease_token} is stale during filtered completion"
                )
            await self._replace_segments_in_tx(conn, item_id, segments)
            await conn.execute(
                """
                UPDATE items
                SET status = 'filtered',
                    filter_reason = ?,
                    full_text = ?,
                    transcript_source = ?,
                    platform_summary = COALESCE(?, platform_summary),
                    duration_sec = COALESCE(?, duration_sec),
                    timing_json = COALESCE(?, timing_json),
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    norm_reason,
                    full_text,
                    _normalize_nullable_text(transcript_source),
                    norm_summary,
                    duration_sec,
                    norm_timing,
                    t_now,
                    item_id,
                ),
            )
            return {"item_id": item_id, "job_id": job_id, "status": "filtered", "outbox_count": 0}

    async def _replace_segments_in_tx(
        self,
        conn: aiosqlite.Connection,
        item_id: int,
        segments: Sequence[dict[str, Any]],
    ) -> None:
        await conn.execute("DELETE FROM segments WHERE item_id = ?", (item_id,))
        for fallback_idx, seg in enumerate(segments):
            idx = int(seg.get("idx", fallback_idx))
            start_ms = int(seg["start_ms"])
            end_ms = int(seg["end_ms"])
            text = str(seg["text"])
            if start_ms < 0 or end_ms < start_ms:
                raise ValueError(f"Invalid segment timestamps: start_ms={start_ms}, end_ms={end_ms}")
            await conn.execute(
                """
                INSERT INTO segments (item_id, idx, start_ms, end_ms, text)
                VALUES (?, ?, ?, ?, ?)
                """,
                (item_id, idx, start_ms, end_ms, text),
            )

    async def complete_item_and_enqueue_outbox(
        self,
        *,
        job_id: int,
        lease_token: int,
        item_id: int,
        segments: Sequence[dict[str, Any]],
        full_text: str,
        transcript_source: str,
        event_id: str,
        payload_json: str | dict[str, Any],
        event_name: str = "item.ready",
        platform_summary: str | None = None,
        duration_sec: float | None = None,
        timing_json: Any = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Single atomic ``BEGIN IMMEDIATE`` completion commit (Invariants I7, I8, I10).

        Fenced by ``lease_token``: writes complete segments, marks ``items.status='ready'``,
        enqueues ``mcp_outbox`` rows for all active subscriptions, and marks the job ``done``.
        """
        norm_payload = normalize_json_col(payload_json)
        if norm_payload is None:
            raise ValueError("payload_json cannot be empty or JSON null")
        norm_timing = normalize_json_col(timing_json)
        norm_summary = _normalize_nullable_text(platform_summary)
        norm_tsrc = _normalize_nullable_text(transcript_source)

        async with self.write_tx() as conn:
            t_now = self._now(now)
            cur = await conn.execute(
                """
                UPDATE jobs
                SET state = 'done', lease_until = NULL, checkpoint_json = NULL, updated_at = ?
                WHERE id = ? AND item_id = ? AND state = 'running' AND lease_token = ?
                """,
                (t_now, job_id, item_id, lease_token),
            )
            updated = cur.rowcount
            await cur.close()
            if updated != 1:
                raise LeaseConflictError(
                    f"Job {job_id} lease_token {lease_token} is stale; zombie writeback rejected"
                )

            await self._replace_segments_in_tx(conn, item_id, segments)

            await conn.execute(
                """
                UPDATE items
                SET status = 'ready',
                    filter_reason = NULL,
                    full_text = ?,
                    transcript_source = ?,
                    platform_summary = COALESCE(?, platform_summary),
                    duration_sec = COALESCE(?, duration_sec),
                    timing_json = COALESCE(?, timing_json),
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    full_text,
                    norm_tsrc,
                    norm_summary,
                    duration_sec,
                    norm_timing,
                    t_now,
                    item_id,
                ),
            )

            cur = await conn.execute(
                """
                SELECT id FROM mcp_subscriptions
                WHERE event_name = ? AND cancelled_at IS NULL AND expires_at > ?
                ORDER BY created_at ASC
                """,
                (event_name, t_now),
            )
            active_subs = await cur.fetchall()
            await cur.close()

            outbox_ids: list[int] = []
            for sub in active_subs:
                sub_id = str(sub["id"])
                cur = await conn.execute(
                    """
                    INSERT OR IGNORE INTO mcp_outbox (
                        event_id, subscription_id, payload_json, state, attempts,
                        next_attempt_at, lease_token, created_at, updated_at
                    )
                    VALUES (?, ?, ?, 'pending', 0, ?, 0, ?, ?)
                    """,
                    (event_id, sub_id, norm_payload, t_now, t_now, t_now),
                )
                if cur.rowcount == 1 and cur.lastrowid is not None:
                    outbox_ids.append(int(cur.lastrowid))
                await cur.close()

            return {
                "item_id": item_id,
                "job_id": job_id,
                "event_id": event_id,
                "outbox_count": len(outbox_ids),
                "outbox_ids": outbox_ids,
            }

    async def recover_stale_leases(self, *, now: float | None = None) -> dict[str, int]:
        """Reclaim expired running jobs and sending outbox rows while incrementing ``lease_token``."""
        async with self.write_tx() as conn:
            t_now = self._now(now)
            cur = await conn.execute(
                """
                UPDATE jobs
                SET state = 'queued',
                    lease_until = NULL,
                    next_run_at = ?,
                    lease_token = lease_token + 1,
                    updated_at = ?
                WHERE state = 'running' AND lease_until IS NOT NULL AND lease_until <= ?
                """,
                (t_now, t_now, t_now),
            )
            jobs_recovered = cur.rowcount
            await cur.close()

            cur = await conn.execute(
                """
                UPDATE mcp_outbox
                SET state = 'retrying',
                    lease_until = NULL,
                    next_attempt_at = ?,
                    lease_token = lease_token + 1,
                    updated_at = ?
                WHERE state = 'sending' AND lease_until IS NOT NULL AND lease_until <= ?
                """,
                (t_now, t_now, t_now),
            )
            outbox_recovered = cur.rowcount
            await cur.close()
            return {"jobs_recovered": jobs_recovered, "outbox_recovered": outbox_recovered}

    # ------------------------------------------------------------------
    # Assets & 2GB LRU Media Cache
    # ------------------------------------------------------------------

    async def upsert_asset(
        self,
        *,
        item_id: int,
        kind: str,
        path: str,
        size_bytes: int,
        sha256: str,
        meta_json: Any = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        norm_meta = normalize_json_col(meta_json)
        async with self.write_tx() as conn:
            t_now = self._now(now)
            await conn.execute(
                """
                INSERT INTO assets (
                    item_id, kind, path, size_bytes, sha256, meta_json, last_accessed_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET
                    item_id = excluded.item_id,
                    kind = excluded.kind,
                    size_bytes = excluded.size_bytes,
                    sha256 = excluded.sha256,
                    meta_json = COALESCE(excluded.meta_json, assets.meta_json),
                    last_accessed_at = excluded.last_accessed_at
                """,
                (item_id, kind, path, int(size_bytes), sha256, norm_meta, t_now, t_now),
            )
            cur = await conn.execute("SELECT * FROM assets WHERE path = ?", (path,))
            row = await cur.fetchone()
            await cur.close()
            assert row is not None
            return dict(row)

    async def get_asset(self, asset_id: int) -> dict[str, Any] | None:
        async with self.read_conn() as conn:
            cur = await conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,))
            row = await cur.fetchone()
            await cur.close()
            return _row_to_dict(row)

    async def list_assets(
        self, *, item_id: int | None = None, kind: str | None = None
    ) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if item_id is not None:
            where.append("item_id = ?")
            params.append(item_id)
        if kind is not None:
            where.append("kind = ?")
            params.append(kind)
        sql = "SELECT * FROM assets"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY last_accessed_at ASC, id ASC"
        async with self.read_conn() as conn:
            cur = await conn.execute(sql, tuple(params))
            rows = await cur.fetchall()
            await cur.close()
            return _rows_to_dicts(rows)

    async def touch_asset(self, asset_id: int, *, now: float | None = None) -> None:
        async with self.write_tx() as conn:
            t_now = self._now(now)
            await conn.execute(
                "UPDATE assets SET last_accessed_at = ? WHERE id = ?",
                (t_now, asset_id),
            )

    async def total_asset_bytes(self) -> int:
        async with self.read_conn() as conn:
            cur = await conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM assets")
            row = await cur.fetchone()
            await cur.close()
            return int(row[0]) if row else 0

    async def evict_lru_assets(
        self,
        max_bytes: int,
        *,
        protect_item_ids: set[int] | None = None,
    ) -> list[dict[str, Any]]:
        """Evict least-recently-accessed asset records until total size ``<= max_bytes``.

        Returns evicted asset records so the caller can unlink files on disk outside
        the SQLite transaction. Never deletes transcripts or item metadata.
        """
        protected = protect_item_ids or set()
        async with self.write_tx() as conn:
            cur = await conn.execute(
                "SELECT * FROM assets ORDER BY last_accessed_at ASC, id ASC"
            )
            rows = await cur.fetchall()
            await cur.close()
            total = sum(int(r["size_bytes"]) for r in rows)
            if total <= max_bytes:
                return []

            evicted: list[dict[str, Any]] = []
            for r in rows:
                if total <= max_bytes:
                    break
                if int(r["item_id"]) in protected:
                    continue
                await conn.execute("DELETE FROM assets WHERE id = ?", (int(r["id"]),))
                total -= int(r["size_bytes"])
                evicted.append(dict(r))
            return evicted

    # ------------------------------------------------------------------
    # MCP Subscriptions & Transactional Outbox (Invariants I3, I7, I8, I9)
    # ------------------------------------------------------------------

    async def create_or_renew_subscription(
        self,
        *,
        subscription_id: str,
        key_id: str,
        event_name: str,
        target_digest: str,
        callback_url_enc: bytes,
        signing_secret_enc: bytes,
        ttl_sec: float,
        max_ttl_sec: float = MAX_SUBSCRIPTION_TTL_SEC,
        key_expires_at: float | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Create or renew a subscription using ONE single post-lock ``now`` (Invariant I3)."""
        if ttl_sec <= 0:
            raise SubscriptionError("Subscription TTL must be strictly positive")
        if max_ttl_sec <= 0:
            raise SubscriptionError("max_ttl_sec must be strictly positive")
        effective_ttl = min(float(ttl_sec), float(max_ttl_sec))

        async with self.write_tx() as conn:
            t_now = self._now(now)
            if key_expires_at is not None:
                if float(key_expires_at) <= t_now:
                    raise SubscriptionError("API key is expired; refusing dead-on-arrival subscription")
                expires_at = min(t_now + effective_ttl, float(key_expires_at))
            else:
                expires_at = t_now + effective_ttl

            if not (expires_at > t_now):
                raise SubscriptionError("Invariant I3 violated: expires_at must be > now")

            # Retire any previously expired subscriptions for this target
            await conn.execute(
                """
                UPDATE mcp_subscriptions
                SET cancelled_at = COALESCE(cancelled_at, ?)
                WHERE key_id = ? AND event_name = ? AND target_digest = ?
                  AND cancelled_at IS NULL AND expires_at <= ?
                """,
                (t_now, key_id, event_name, target_digest, t_now),
            )

            cur = await conn.execute(
                """
                SELECT * FROM mcp_subscriptions
                WHERE key_id = ? AND event_name = ? AND target_digest = ?
                  AND cancelled_at IS NULL AND expires_at > ?
                LIMIT 1
                """,
                (key_id, event_name, target_digest, t_now),
            )
            existing = await cur.fetchone()
            await cur.close()

            if existing is not None:
                sub_id = str(existing["id"])
                await conn.execute(
                    """
                    UPDATE mcp_subscriptions
                    SET callback_url_enc = ?, signing_secret_enc = ?,
                        expires_at = ?, renewed_at = ?
                    WHERE id = ?
                    """,
                    (callback_url_enc, signing_secret_enc, expires_at, t_now, sub_id),
                )
            else:
                sub_id = subscription_id
                await conn.execute(
                    """
                    INSERT INTO mcp_subscriptions (
                        id, key_id, event_name, target_digest,
                        callback_url_enc, signing_secret_enc,
                        expires_at, cancelled_at, renewed_at, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                    """,
                    (
                        sub_id,
                        key_id,
                        event_name,
                        target_digest,
                        callback_url_enc,
                        signing_secret_enc,
                        expires_at,
                        t_now,
                        t_now,
                    ),
                )

            cur = await conn.execute("SELECT * FROM mcp_subscriptions WHERE id = ?", (sub_id,))
            row = await cur.fetchone()
            await cur.close()
            assert row is not None
            return dict(row)

    async def cancel_subscription(
        self,
        subscription_id: str,
        *,
        key_id: str | None = None,
        now: float | None = None,
    ) -> bool:
        """Cancel a subscription and immediately cancel all live outbox rows (Invariant I9)."""
        async with self.write_tx() as conn:
            t_now = self._now(now)
            if key_id is not None:
                cur = await conn.execute(
                    """
                    UPDATE mcp_subscriptions
                    SET cancelled_at = COALESCE(cancelled_at, ?)
                    WHERE id = ? AND key_id = ? AND cancelled_at IS NULL
                    """,
                    (t_now, subscription_id, key_id),
                )
            else:
                cur = await conn.execute(
                    """
                    UPDATE mcp_subscriptions
                    SET cancelled_at = COALESCE(cancelled_at, ?)
                    WHERE id = ? AND cancelled_at IS NULL
                    """,
                    (t_now, subscription_id),
                )
            cancelled = cur.rowcount > 0
            await cur.close()
            if cancelled:
                await conn.execute(
                    """
                    UPDATE mcp_outbox
                    SET state = 'cancelled',
                        lease_until = NULL,
                        lease_token = lease_token + 1,
                        last_error = COALESCE(last_error, 'subscription_cancelled'),
                        updated_at = ?
                    WHERE subscription_id = ? AND state IN ('pending', 'retrying', 'sending')
                    """,
                    (t_now, subscription_id),
                )
            return cancelled

    async def get_active_subscription(
        self, subscription_id: str, *, now: float | None = None
    ) -> dict[str, Any] | None:
        t_now = self._now(now)
        async with self.read_conn() as conn:
            cur = await conn.execute(
                """
                SELECT * FROM mcp_subscriptions
                WHERE id = ? AND cancelled_at IS NULL AND expires_at > ?
                """,
                (subscription_id, t_now),
            )
            row = await cur.fetchone()
            await cur.close()
            return _row_to_dict(row)

    async def list_subscriptions(
        self,
        *,
        key_id: str | None = None,
        active_only: bool = True,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        t_now = self._now(now)
        where: list[str] = []
        params: list[Any] = []
        if key_id is not None:
            where.append("key_id = ?")
            params.append(key_id)
        if active_only:
            where.append("cancelled_at IS NULL")
            where.append("expires_at > ?")
            params.append(t_now)
        sql = "SELECT * FROM mcp_subscriptions"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY created_at ASC"
        async with self.read_conn() as conn:
            cur = await conn.execute(sql, tuple(params))
            rows = await cur.fetchall()
            await cur.close()
            return _rows_to_dicts(rows)

    async def claim_outbox_batch(
        self,
        *,
        limit: int = 10,
        lease_sec: float = 30.0,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Claim due outbox deliveries whose subscriptions are still active."""
        async with self.write_tx() as conn:
            t_now = self._now(now)
            # First cancel any queued deliveries for subscriptions that have expired or been cancelled.
            await conn.execute(
                """
                UPDATE mcp_outbox
                SET state = 'cancelled',
                    lease_until = NULL,
                    lease_token = lease_token + 1,
                    last_error = COALESCE(last_error, 'subscription_inactive'),
                    updated_at = ?
                WHERE state IN ('pending', 'retrying')
                  AND subscription_id IN (
                      SELECT id FROM mcp_subscriptions
                      WHERE cancelled_at IS NOT NULL OR expires_at <= ?
                  )
                """,
                (t_now, t_now),
            )

            cur = await conn.execute(
                """
                SELECT o.id
                FROM mcp_outbox o
                JOIN mcp_subscriptions s ON s.id = o.subscription_id
                WHERE o.state IN ('pending', 'retrying')
                  AND o.next_attempt_at <= ?
                  AND s.cancelled_at IS NULL
                  AND s.expires_at > ?
                ORDER BY o.next_attempt_at ASC, o.id ASC
                LIMIT ?
                """,
                (t_now, t_now, max(1, int(limit))),
            )
            ids = [int(r["id"]) for r in await cur.fetchall()]
            await cur.close()
            if not ids:
                return []

            claimed: list[dict[str, Any]] = []
            for oid in ids:
                await conn.execute(
                    """
                    UPDATE mcp_outbox
                    SET state = 'sending',
                        attempts = attempts + 1,
                        lease_until = ?,
                        lease_token = lease_token + 1,
                        updated_at = ?
                    WHERE id = ? AND state IN ('pending', 'retrying')
                    """,
                    (t_now + float(lease_sec), t_now, oid),
                )
                cur = await conn.execute(
                    """
                    SELECT o.*, s.callback_url_enc, s.signing_secret_enc,
                           s.expires_at AS subscription_expires_at,
                           s.cancelled_at AS subscription_cancelled_at,
                           s.event_name
                    FROM mcp_outbox o
                    JOIN mcp_subscriptions s ON s.id = o.subscription_id
                    WHERE o.id = ?
                    """,
                    (oid,),
                )
                row = await cur.fetchone()
                await cur.close()
                if row is not None:
                    claimed.append(dict(row))
            return claimed

    async def verify_outbox_sendable(
        self,
        outbox_id: int,
        lease_token: int,
        *,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Send-time secondary fence verifying active subscription & matching ``lease_token`` (I8, I9)."""
        t_now = self._now(now)
        async with self.read_conn() as conn:
            cur = await conn.execute(
                """
                SELECT o.*, s.callback_url_enc, s.signing_secret_enc,
                       s.expires_at AS subscription_expires_at,
                       s.cancelled_at AS subscription_cancelled_at,
                       s.event_name
                FROM mcp_outbox o
                JOIN mcp_subscriptions s ON s.id = o.subscription_id
                WHERE o.id = ?
                  AND o.state = 'sending'
                  AND o.lease_token = ?
                  AND s.cancelled_at IS NULL
                  AND s.expires_at > ?
                """,
                (outbox_id, lease_token, t_now),
            )
            row = await cur.fetchone()
            await cur.close()
            return _row_to_dict(row)

    async def mark_outbox_result(
        self,
        outbox_id: int,
        lease_token: int,
        *,
        state: str,
        http_status: int | None = None,
        last_error: str | None = None,
        next_attempt_at: float | None = None,
        now: float | None = None,
    ) -> bool:
        """Record outbox delivery outcome, fenced by ``lease_token`` (Invariant I8)."""
        if state not in ("delivered", "retrying", "failed", "cancelled"):
            raise ValueError(f"Invalid outbox terminal/retry state: {state!r}")
        async with self.write_tx() as conn:
            t_now = self._now(now)
            next_at = t_now if next_attempt_at is None else float(next_attempt_at)
            cur = await conn.execute(
                """
                UPDATE mcp_outbox
                SET state = ?,
                    http_status = COALESCE(?, http_status),
                    last_error = ?,
                    next_attempt_at = CASE WHEN ? = 'retrying' THEN ? ELSE next_attempt_at END,
                    lease_until = NULL,
                    updated_at = ?
                WHERE id = ? AND state = 'sending' AND lease_token = ?
                """,
                (
                    state,
                    http_status,
                    last_error[:1000] if last_error else None,
                    state,
                    next_at,
                    t_now,
                    outbox_id,
                    lease_token,
                ),
            )
            ok = cur.rowcount == 1
            await cur.close()
            return ok

    async def retire_subscription_410(
        self,
        subscription_id: str,
        *,
        outbox_id: int | None = None,
        lease_token: int | None = None,
        now: float | None = None,
    ) -> int:
        """Permanently retire a subscription after HTTP 410 Gone and cancel all live deliveries."""
        async with self.write_tx() as conn:
            t_now = self._now(now)
            await conn.execute(
                """
                UPDATE mcp_subscriptions
                SET cancelled_at = COALESCE(cancelled_at, ?)
                WHERE id = ?
                """,
                (t_now, subscription_id),
            )
            total_cancelled = 0
            if outbox_id is not None and lease_token is not None:
                cur = await conn.execute(
                    """
                    UPDATE mcp_outbox
                    SET state = 'cancelled',
                        http_status = 410,
                        last_error = 'subscription_gone_410',
                        lease_until = NULL,
                        updated_at = ?
                    WHERE id = ? AND state = 'sending' AND lease_token = ?
                    """,
                    (t_now, outbox_id, lease_token),
                )
                total_cancelled += cur.rowcount
                await cur.close()

            cur = await conn.execute(
                """
                UPDATE mcp_outbox
                SET state = 'cancelled',
                    lease_until = NULL,
                    lease_token = lease_token + 1,
                    last_error = COALESCE(last_error, 'subscription_retired_410'),
                    updated_at = ?
                WHERE subscription_id = ? AND state IN ('pending', 'retrying', 'sending')
                """,
                (t_now, subscription_id),
            )
            total_cancelled += cur.rowcount
            await cur.close()
            return total_cancelled

    async def get_outbox_rows(
        self,
        *,
        subscription_id: str | None = None,
        event_id: str | None = None,
        state: str | None = None,
    ) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if subscription_id is not None:
            where.append("subscription_id = ?")
            params.append(subscription_id)
        if event_id is not None:
            where.append("event_id = ?")
            params.append(event_id)
        if state is not None:
            where.append("state = ?")
            params.append(state)
        sql = "SELECT * FROM mcp_outbox"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id ASC"
        async with self.read_conn() as conn:
            cur = await conn.execute(sql, tuple(params))
            rows = await cur.fetchall()
            await cur.close()
            return _rows_to_dicts(rows)


__all__ = [
    "MAX_SUBSCRIPTION_TTL_SEC",
    "MIN_SQLITE_VERSION",
    "SCHEMA_PATH",
    "Database",
    "DatabaseError",
    "LeaseConflictError",
    "SubscriptionError",
    "escape_like",
    "normalize_json_col",
    "normalize_part_id",
    "quote_fts5_trigram",
]
