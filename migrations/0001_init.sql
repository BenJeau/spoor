CREATE TABLE list_meta (
    source             TEXT PRIMARY KEY NOT NULL CHECK (source IN ('chrome', 'apple')),
    version            TEXT NOT NULL,
    log_list_timestamp TEXT,
    is_all_logs        INTEGER CHECK (is_all_logs IN (0, 1)),
    asset_version      INTEGER,
    asset_version_v2   INTEGER,
    synced_at          TEXT NOT NULL
);

CREATE TABLE operators (
    id          INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    name        TEXT NOT NULL UNIQUE,
    chrome_name TEXT,
    apple_name  TEXT,
    emails_json TEXT NOT NULL
);

CREATE TABLE logs (
    log_id          TEXT PRIMARY KEY NOT NULL,
    operator_id     INTEGER NOT NULL REFERENCES operators(id),
    key             TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('rfc6962', 'tiled')),
    url             TEXT NOT NULL,
    submission_url  TEXT,
    description     TEXT,
    chrome_state    TEXT,
    apple_state     TEXT,
    temporal_start  TEXT,
    temporal_end    TEXT,
    final_tree_size INTEGER CHECK (final_tree_size >= 0),
    chrome_json     TEXT,
    apple_json      TEXT,
    updated_at      TEXT NOT NULL
);

CREATE INDEX idx_logs_operator_id ON logs(operator_id);
CREATE INDEX idx_logs_kind ON logs(kind);

CREATE TABLE log_progress (
    log_id     TEXT PRIMARY KEY NOT NULL REFERENCES logs(log_id) ON DELETE CASCADE,
    next_index INTEGER NOT NULL DEFAULT 0 CHECK (next_index >= 0),
    tree_size  INTEGER NOT NULL DEFAULT 0 CHECK (tree_size >= 0),
    status     TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'done', 'error')),
    last_error TEXT,
    updated_at TEXT NOT NULL
);
