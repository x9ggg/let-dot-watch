-- let-dot-watch core SQLite schema (8 core tables + FTS5 trigram index)
-- Requires SQLite >= 3.35 with FTS5 trigram tokenizer.
-- Connection PRAGMAs (enforced by let_dot_watch.db):
--   PRAGMA journal_mode = WAL;
--   PRAGMA synchronous = FULL;
--   PRAGMA foreign_keys = ON;
--   PRAGMA busy_timeout = 5000;

-- 1. sources: one dedicated collection/playlist per supported platform
CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    platform TEXT NOT NULL UNIQUE CHECK (platform IN ('youtube', 'bilibili', 'xhs', 'douyin')),
    collection_id TEXT NOT NULL CHECK (length(trim(collection_id)) > 0),
    label TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    interval_sec INTEGER NOT NULL DEFAULT 600 CHECK (interval_sec >= 60),
    baseline_at REAL,
    last_scan_at REAL,
    last_reconcile_at REAL,
    next_run_at REAL,
    consecutive_fails INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_fails >= 0),
    auth_state TEXT NOT NULL DEFAULT 'ok' CHECK (auth_state IN ('ok', 'auth_expired', 'unconfigured', 'backoff')),
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

-- 2. seen_items: permanent per-source deduplication table (Invariants I1, I4, I5)
CREATE TABLE IF NOT EXISTS seen_items (
    source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    content_id TEXT NOT NULL CHECK (length(trim(content_id)) > 0),
    in_baseline INTEGER NOT NULL DEFAULT 0 CHECK (in_baseline IN (0, 1)),
    first_seen_at REAL NOT NULL,
    PRIMARY KEY (source_id, content_id)
);

-- 3. items: unified cross-platform content ledger (Invariant I6: non-null part_id='1')
CREATE TABLE IF NOT EXISTS items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    platform TEXT NOT NULL CHECK (platform IN ('youtube', 'bilibili', 'xhs', 'douyin')),
    content_id TEXT NOT NULL CHECK (length(trim(content_id)) > 0),
    part_id TEXT NOT NULL DEFAULT '1' CHECK (length(trim(part_id)) > 0),
    content_kind TEXT NOT NULL DEFAULT 'video' CHECK (content_kind IN ('video', 'note', 'article', 'gallery')),
    source_type TEXT NOT NULL DEFAULT 'share' CHECK (source_type IN ('share', 'collection')),
    priority INTEGER NOT NULL DEFAULT 0 CHECK (priority IN (0, 1)),
    title TEXT NOT NULL DEFAULT '',
    author TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL,
    duration_sec REAL CHECK (duration_sec IS NULL OR duration_sec >= 0),
    transcript_source TEXT CHECK (transcript_source IS NULL OR lower(trim(transcript_source)) != 'null'),
    full_text TEXT,
    platform_summary TEXT CHECK (platform_summary IS NULL OR lower(trim(platform_summary)) != 'null'),
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'processing', 'ready', 'filtered', 'failed')),
    filter_reason TEXT CHECK (filter_reason IS NULL OR lower(trim(filter_reason)) != 'null'),
    timing_json TEXT CHECK (timing_json IS NULL OR lower(trim(timing_json)) != 'null'),
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE (platform, content_id, part_id)
);

CREATE INDEX IF NOT EXISTS idx_items_status_updated ON items(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_platform_updated ON items(platform, updated_at DESC);

-- 4. segments + segments_fts: full timestamped transcript + CJK trigram FTS5
CREATE TABLE IF NOT EXISTS segments (
    item_id INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    idx INTEGER NOT NULL CHECK (idx >= 0),
    start_ms INTEGER NOT NULL CHECK (start_ms >= 0),
    end_ms INTEGER NOT NULL CHECK (end_ms >= start_ms),
    text TEXT NOT NULL,
    PRIMARY KEY (item_id, idx)
);

CREATE VIRTUAL TABLE IF NOT EXISTS segments_fts USING fts5(
    text,
    content='segments',
    content_rowid='rowid',
    tokenize='trigram'
);

CREATE TRIGGER IF NOT EXISTS segments_ai AFTER INSERT ON segments BEGIN
    INSERT INTO segments_fts(rowid, text) VALUES (new.rowid, new.text);
END;

CREATE TRIGGER IF NOT EXISTS segments_ad AFTER DELETE ON segments BEGIN
    INSERT INTO segments_fts(segments_fts, rowid, text) VALUES ('delete', old.rowid, old.text);
END;

CREATE TRIGGER IF NOT EXISTS segments_au AFTER UPDATE ON segments BEGIN
    INSERT INTO segments_fts(segments_fts, rowid, text) VALUES ('delete', old.rowid, old.text);
    INSERT INTO segments_fts(rowid, text) VALUES (new.rowid, new.text);
END;

-- 5. assets: local <=2GB LRU media cache index + anti-TOCTOU checksum metadata
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('audio', 'video', 'frame', 'image', 'sprite')),
    path TEXT NOT NULL UNIQUE,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    meta_json TEXT CHECK (meta_json IS NULL OR lower(trim(meta_json)) != 'null'),
    last_accessed_at REAL NOT NULL,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_assets_lru ON assets(last_accessed_at ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_assets_item_kind ON assets(item_id, kind);

-- 6. jobs: durable priority queue, preemption checkpoint, monotonic lease_token (Invariant I8)
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id INTEGER REFERENCES items(id) ON DELETE CASCADE,
    stage TEXT NOT NULL CHECK (stage IN ('extract', 'transcribe', 'scan')),
    priority INTEGER NOT NULL DEFAULT 0 CHECK (priority IN (0, 1)),
    state TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_run_at REAL NOT NULL,
    lease_until REAL,
    lease_token INTEGER NOT NULL DEFAULT 0 CHECK (lease_token >= 0),
    checkpoint_json TEXT CHECK (checkpoint_json IS NULL OR lower(trim(checkpoint_json)) != 'null'),
    last_error TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    CHECK (stage = 'scan' OR item_id IS NOT NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_jobs_active_item_stage
    ON jobs(item_id, stage)
    WHERE state IN ('queued', 'running') AND item_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_jobs_claim
    ON jobs(state, priority ASC, next_run_at ASC, id ASC);

-- 7. mcp_subscriptions: encrypted ChatGPT Dot MCP Events subscriptions (Invariant I3)
CREATE TABLE IF NOT EXISTS mcp_subscriptions (
    id TEXT PRIMARY KEY,
    key_id TEXT NOT NULL,
    event_name TEXT NOT NULL,
    target_digest TEXT NOT NULL,
    callback_url_enc BLOB NOT NULL,
    signing_secret_enc BLOB NOT NULL,
    expires_at REAL NOT NULL,
    cancelled_at REAL,
    renewed_at REAL NOT NULL,
    created_at REAL NOT NULL,
    CHECK (expires_at > renewed_at)
);

CREATE INDEX IF NOT EXISTS idx_mcp_subs_active
    ON mcp_subscriptions(event_name, cancelled_at, expires_at);

CREATE INDEX IF NOT EXISTS idx_mcp_subs_target
    ON mcp_subscriptions(key_id, event_name, target_digest);

-- 8. mcp_outbox: Transactional Outbox delivery ledger (Invariants I7, I8, I9)
CREATE TABLE IF NOT EXISTS mcp_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    subscription_id TEXT NOT NULL REFERENCES mcp_subscriptions(id) ON DELETE CASCADE,
    payload_json TEXT NOT NULL CHECK (lower(trim(payload_json)) != 'null'),
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'sending', 'delivered', 'retrying', 'failed', 'cancelled')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at REAL NOT NULL,
    lease_until REAL,
    lease_token INTEGER NOT NULL DEFAULT 0 CHECK (lease_token >= 0),
    http_status INTEGER,
    last_error TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE (event_id, subscription_id)
);

CREATE INDEX IF NOT EXISTS idx_mcp_outbox_due
    ON mcp_outbox(state, next_attempt_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_mcp_outbox_sub
    ON mcp_outbox(subscription_id, state);
