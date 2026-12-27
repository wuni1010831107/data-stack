-- data-stack seed data — PostgreSQL dialect (production).
--
-- Same rows and same fixed ids as db/sqlite/data.sql, with ON CONFLICT DO NOTHING
-- in place of SQLite's INSERT OR IGNORE. Keep the two files in sync.

BEGIN;

-- Workspace ------------------------------------------------------------------

INSERT INTO workspaces (id, name, title, description, strict_mode, created_at, updated_at)
VALUES (
    'ws_default', 'default', '默认工作区', '演示用工作区', 0,
    '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z'
)
ON CONFLICT (id) DO NOTHING;

-- Instance -------------------------------------------------------------------

INSERT INTO instances (
    id, workspace_id, name, title, engine, host, port, username, password,
    database, options, read_only, created_at, updated_at
)
VALUES (
    'inst_demo', 'ws_default', 'demo', '演示数据源', 'demo', '', 0, '', '',
    'demo', '{}', 1,
    '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z'
)
ON CONFLICT (id) DO NOTHING;

-- Classification rules -------------------------------------------------------

INSERT INTO classifications (
    id, workspace_id, name, level, description, column_pattern, comment_pattern,
    mask_strategy, priority, enabled, created_at, updated_at
)
VALUES
    ('cls_phone',  'ws_default', '手机号', 'L4', '手机号码，保留后四位', '(?i)^(phone|mobile|tel)$', NULL, 'last4', 20, 1, '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z'),
    ('cls_email',  'ws_default', '邮箱',   'L3', '电子邮件地址',         '(?i)email',              NULL, 'email', 10, 1, '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z'),
    ('cls_amount', 'ws_default', '金额',   'L2', '金额类字段',           '(?i)^(amount|price|salary|balance)$', NULL, 'null',  5, 1, '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z')
ON CONFLICT (id) DO NOTHING;

-- Default access grant -------------------------------------------------------

INSERT INTO access_grants (
    id, workspace_id, principal, database_id, max_level, allow_write, expires_at,
    created_at, updated_at
)
VALUES (
    'grant_default', 'ws_default', 'default', '', 'L2', 0, NULL,
    '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z'
)
ON CONFLICT (id) DO NOTHING;

COMMIT;
