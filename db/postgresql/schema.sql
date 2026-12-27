-- data-stack platform schema — PostgreSQL dialect (production).
--
-- Mirrors db/sqlite/schema.sql one-to-one. Two deliberate type choices keep the
-- Rust access layer identical across both backends:
--   * timestamps are TEXT holding RFC3339 UTC strings (same encoding as SQLite),
--   * booleans are BIGINT 0/1 (same encoding as SQLite INTEGER).
-- Converting those to TIMESTAMPTZ / BOOLEAN is a follow-up that must land
-- together with the Postgres access layer, not before.

CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    strict_mode BIGINT NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS instances (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    engine TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    port BIGINT NOT NULL DEFAULT 0,
    username TEXT NOT NULL DEFAULT '',
    password TEXT NOT NULL DEFAULT '',
    database TEXT NOT NULL DEFAULT '',
    options TEXT NOT NULL DEFAULT '{}',
    read_only BIGINT NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(workspace_id, name)
);

CREATE TABLE IF NOT EXISTS databases (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    instance_id TEXT NOT NULL REFERENCES instances(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    charset TEXT NOT NULL DEFAULT '',
    collation TEXT NOT NULL DEFAULT '',
    sync_status TEXT NOT NULL DEFAULT 'never',
    last_synced_at TEXT,
    sync_error TEXT,
    table_count BIGINT NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(instance_id, name)
);

CREATE TABLE IF NOT EXISTS tables (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    database_id TEXT NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
    schema_name TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    table_type TEXT NOT NULL DEFAULT 'table',
    comment TEXT NOT NULL DEFAULT '',
    row_count_estimate BIGINT NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(database_id, schema_name, name)
);

CREATE TABLE IF NOT EXISTS columns (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    table_id TEXT NOT NULL REFERENCES tables(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    data_type TEXT NOT NULL DEFAULT '',
    nullable BIGINT NOT NULL DEFAULT 1,
    is_primary_key BIGINT NOT NULL DEFAULT 0,
    default_value TEXT,
    comment TEXT NOT NULL DEFAULT '',
    ordinal BIGINT NOT NULL DEFAULT 0,
    classification_id TEXT,
    sensitivity TEXT NOT NULL DEFAULT 'L1',
    mask_strategy TEXT,
    semantic_type TEXT,
    UNIQUE(table_id, name)
);

CREATE TABLE IF NOT EXISTS classifications (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'L3',
    description TEXT NOT NULL DEFAULT '',
    column_pattern TEXT NOT NULL,
    comment_pattern TEXT,
    mask_strategy TEXT NOT NULL DEFAULT 'full',
    priority BIGINT NOT NULL DEFAULT 0,
    enabled BIGINT NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(workspace_id, name)
);

CREATE TABLE IF NOT EXISTS semantic_models (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    table_id TEXT NOT NULL REFERENCES tables(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(workspace_id, name)
);

CREATE TABLE IF NOT EXISTS semantic_fields (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    model_id TEXT NOT NULL REFERENCES semantic_models(id) ON DELETE CASCADE,
    column_name TEXT NOT NULL,
    name TEXT NOT NULL,
    semantic_type TEXT NOT NULL DEFAULT 'dimension',
    expression TEXT,
    unit TEXT,
    description TEXT NOT NULL DEFAULT '',
    ordinal BIGINT NOT NULL DEFAULT 0,
    UNIQUE(model_id, name)
);

CREATE TABLE IF NOT EXISTS metrics (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    model_id TEXT NOT NULL REFERENCES semantic_models(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    expression TEXT NOT NULL,
    aggregation TEXT NOT NULL DEFAULT 'sum',
    description TEXT NOT NULL DEFAULT '',
    synonyms TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(model_id, name)
);

CREATE TABLE IF NOT EXISTS query_logs (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    instance_id TEXT NOT NULL DEFAULT '',
    database_id TEXT NOT NULL DEFAULT '',
    caller TEXT NOT NULL DEFAULT '',
    statement TEXT NOT NULL,
    statement_kind TEXT NOT NULL DEFAULT 'unknown',
    status TEXT NOT NULL DEFAULT 'success',
    row_count BIGINT NOT NULL DEFAULT 0,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    error TEXT,
    masked_columns TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS access_grants (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    principal TEXT NOT NULL,
    database_id TEXT NOT NULL DEFAULT '',
    max_level TEXT NOT NULL DEFAULT 'L2',
    allow_write BIGINT NOT NULL DEFAULT 0,
    expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(workspace_id, principal, database_id)
);

CREATE TABLE IF NOT EXISTS mcp_logs (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    caller TEXT NOT NULL DEFAULT '',
    ok BIGINT NOT NULL DEFAULT 1,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    error TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_databases_instance ON databases(instance_id);
CREATE INDEX IF NOT EXISTS idx_tables_database ON tables(database_id);
CREATE INDEX IF NOT EXISTS idx_columns_table ON columns(table_id);
CREATE INDEX IF NOT EXISTS idx_query_logs_ws ON query_logs(workspace_id, created_at);
CREATE INDEX IF NOT EXISTS idx_mcp_logs_ws ON mcp_logs(workspace_id, created_at);

-- OAuth 2.1 resource-server state -------------------------------------------

CREATE TABLE IF NOT EXISTS auth_sessions (
    id TEXT PRIMARY KEY,
    subject TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    issuer TEXT NOT NULL DEFAULT '',
    workspace TEXT,
    roles TEXT NOT NULL DEFAULT '[]',
    scopes TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS login_states (
    state TEXT PRIMARY KEY,
    nonce TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    return_to TEXT NOT NULL DEFAULT '/',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_logs (
    id TEXT PRIMARY KEY,
    subject TEXT NOT NULL DEFAULT '',
    issuer TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT 'bearer',
    event TEXT NOT NULL,
    ok BIGINT NOT NULL DEFAULT 1,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_subject ON auth_sessions(subject);
CREATE INDEX IF NOT EXISTS idx_auth_logs_created ON auth_logs(created_at);
