use ds_core::{
    AccessGrant, Classification, DsError, MaskStrategy, McpLog, QueryLog, QueryStatus, Result,
    SensitivityLevel, StatementKind,
};
use rusqlite::{params, OptionalExtension, Row};

use crate::{bool_to_i64, i64_to_bool, map_err, now, Store};

fn row_to_classification(r: &Row<'_>) -> rusqlite::Result<Classification> {
    let level: String = r.get("level")?;
    let mask: String = r.get("mask_strategy")?;
    Ok(Classification {
        id: r.get("id")?,
        workspace_id: r.get("workspace_id")?,
        name: r.get("name")?,
        level: level.parse::<SensitivityLevel>().unwrap_or(SensitivityLevel::L3),
        description: r.get("description")?,
        column_pattern: r.get("column_pattern")?,
        comment_pattern: r.get("comment_pattern")?,
        mask_strategy: mask.parse::<MaskStrategy>().unwrap_or(MaskStrategy::Full),
        priority: r.get("priority")?,
        enabled: i64_to_bool(r.get("enabled")?),
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn row_to_grant(r: &Row<'_>) -> rusqlite::Result<AccessGrant> {
    let level: String = r.get("max_level")?;
    Ok(AccessGrant {
        id: r.get("id")?,
        workspace_id: r.get("workspace_id")?,
        principal: r.get("principal")?,
        database_id: r.get("database_id")?,
        max_level: level.parse::<SensitivityLevel>().unwrap_or(SensitivityLevel::L1),
        allow_write: i64_to_bool(r.get("allow_write")?),
        expires_at: r.get("expires_at")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn row_to_query_log(r: &Row<'_>) -> rusqlite::Result<QueryLog> {
    let kind: String = r.get("statement_kind")?;
    let status: String = r.get("status")?;
    let masked: String = r.get("masked_columns")?;
    Ok(QueryLog {
        id: r.get("id")?,
        workspace_id: r.get("workspace_id")?,
        instance_id: r.get("instance_id")?,
        database_id: r.get("database_id")?,
        caller: r.get("caller")?,
        statement: r.get("statement")?,
        statement_kind: match kind.as_str() {
            "read" => StatementKind::Read,
            "write" => StatementKind::Write,
            "ddl" => StatementKind::Ddl,
            _ => StatementKind::Unknown,
        },
        status: match status.as_str() {
            "success" => QueryStatus::Success,
            "denied" => QueryStatus::Denied,
            _ => QueryStatus::Failed,
        },
        row_count: r.get("row_count")?,
        duration_ms: r.get("duration_ms")?,
        error: r.get("error")?,
        masked_columns: serde_json::from_str(&masked).unwrap_or_default(),
        created_at: r.get("created_at")?,
    })
}

/// Input for creating or updating a classification rule.
#[derive(Debug, Clone)]
pub struct ClassificationInput {
    pub name: String,
    pub level: SensitivityLevel,
    pub description: String,
    pub column_pattern: String,
    pub comment_pattern: Option<String>,
    pub mask_strategy: MaskStrategy,
    pub priority: i64,
    pub enabled: bool,
}

impl Store {
    // ------------------------------------------------------- classifications

    pub fn create_classification(
        &self,
        id: &str,
        workspace_id: &str,
        input: &ClassificationInput,
    ) -> Result<Classification> {
        self.ensure_workspace(workspace_id)?;
        let ts = now();
        self.with(|c| {
            c.execute(
                "INSERT INTO classifications (id, workspace_id, name, level, description, column_pattern,
                    comment_pattern, mask_strategy, priority, enabled, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
                params![
                    id,
                    workspace_id,
                    input.name,
                    input.level.as_str(),
                    input.description,
                    input.column_pattern,
                    input.comment_pattern,
                    input.mask_strategy.as_str(),
                    input.priority,
                    bool_to_i64(input.enabled),
                    ts
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    DsError::Conflict(format!("classification already exists: {}", input.name))
                }
                other => map_err(other),
            })?;
            Ok(())
        })?;
        self.require_classification(workspace_id, id)
    }

    pub fn require_classification(&self, workspace_id: &str, id_or_name: &str) -> Result<Classification> {
        self.get_classification(workspace_id, id_or_name)?
            .ok_or_else(|| DsError::NotFound(format!("classification {id_or_name}")))
    }

    pub fn get_classification(
        &self,
        workspace_id: &str,
        id_or_name: &str,
    ) -> Result<Option<Classification>> {
        self.with(|c| {
            c.query_row(
                "SELECT * FROM classifications WHERE workspace_id = ?1 AND (id = ?2 OR name = ?2)",
                params![workspace_id, id_or_name],
                row_to_classification,
            )
            .optional()
            .map_err(map_err)
        })
    }

    pub fn list_classifications(&self, workspace_id: &str) -> Result<Vec<Classification>> {
        self.with(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT * FROM classifications WHERE workspace_id = ?1
                     ORDER BY enabled DESC, priority DESC, name",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![workspace_id], row_to_classification)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    pub fn update_classification(
        &self,
        workspace_id: &str,
        id: &str,
        input: &ClassificationInput,
    ) -> Result<Classification> {
        let existing = self.require_classification(workspace_id, id)?;
        let ts = now();
        self.with(|c| {
            c.execute(
                "UPDATE classifications SET name = ?3, level = ?4, description = ?5, column_pattern = ?6,
                    comment_pattern = ?7, mask_strategy = ?8, priority = ?9, enabled = ?10, updated_at = ?11
                 WHERE workspace_id = ?1 AND id = ?2",
                params![
                    workspace_id,
                    existing.id,
                    input.name,
                    input.level.as_str(),
                    input.description,
                    input.column_pattern,
                    input.comment_pattern,
                    input.mask_strategy.as_str(),
                    input.priority,
                    bool_to_i64(input.enabled),
                    ts
                ],
            )
            .map_err(map_err)?;
            Ok(())
        })?;
        self.require_classification(workspace_id, &existing.id)
    }

    pub fn delete_classification(&self, workspace_id: &str, id: &str) -> Result<()> {
        let existing = self.require_classification(workspace_id, id)?;
        self.with(|c| {
            c.execute(
                "DELETE FROM classifications WHERE workspace_id = ?1 AND id = ?2",
                params![workspace_id, existing.id],
            )
            .map_err(map_err)
        })?;
        Ok(())
    }

    // -------------------------------------------------------------- access

    pub fn upsert_access_grant(
        &self,
        id: &str,
        workspace_id: &str,
        principal: &str,
        database_id: &str,
        max_level: SensitivityLevel,
        allow_write: bool,
        expires_at: Option<&str>,
    ) -> Result<AccessGrant> {
        self.ensure_workspace(workspace_id)?;
        let ts = now();
        self.with(|c| {
            c.execute(
                "INSERT INTO access_grants (id, workspace_id, principal, database_id, max_level, allow_write, expires_at, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
                 ON CONFLICT(workspace_id, principal, database_id) DO UPDATE SET
                    max_level = excluded.max_level,
                    allow_write = excluded.allow_write,
                    expires_at = excluded.expires_at,
                    updated_at = excluded.updated_at",
                params![
                    id,
                    workspace_id,
                    principal,
                    database_id,
                    max_level.as_str(),
                    bool_to_i64(allow_write),
                    expires_at,
                    ts
                ],
            )
            .map_err(map_err)?;
            Ok(())
        })?;
        self.require_access_grant(workspace_id, principal, database_id)
    }

    pub fn require_access_grant(
        &self,
        workspace_id: &str,
        principal: &str,
        database_id: &str,
    ) -> Result<AccessGrant> {
        self.find_access_grant(workspace_id, principal, database_id)?
            .ok_or_else(|| DsError::NotFound(format!("access grant for {principal}")))
    }

    /// Resolve the effective grant: database-scoped first, then workspace-wide.
    pub fn find_access_grant(
        &self,
        workspace_id: &str,
        principal: &str,
        database_id: &str,
    ) -> Result<Option<AccessGrant>> {
        self.with(|c| {
            c.query_row(
                "SELECT * FROM access_grants WHERE workspace_id = ?1 AND principal = ?2 AND database_id IN (?3, '')
                 ORDER BY database_id DESC LIMIT 1",
                params![workspace_id, principal, database_id],
                row_to_grant,
            )
            .optional()
            .map_err(map_err)
        })
    }

    pub fn list_access_grants(&self, workspace_id: &str) -> Result<Vec<AccessGrant>> {
        self.with(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT * FROM access_grants WHERE workspace_id = ?1 ORDER BY principal, database_id",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![workspace_id], row_to_grant)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    pub fn delete_access_grant(&self, workspace_id: &str, id: &str) -> Result<()> {
        let affected = self.with(|c| {
            c.execute(
                "DELETE FROM access_grants WHERE workspace_id = ?1 AND id = ?2",
                params![workspace_id, id],
            )
            .map_err(map_err)
        })?;
        if affected == 0 {
            return Err(DsError::NotFound(format!("access grant {id}")));
        }
        Ok(())
    }

    // ------------------------------------------------------------- query logs

    #[allow(clippy::too_many_arguments)]
    pub fn insert_query_log(
        &self,
        id: &str,
        workspace_id: &str,
        instance_id: &str,
        database_id: &str,
        caller: &str,
        statement: &str,
        kind: StatementKind,
        status: QueryStatus,
        row_count: i64,
        duration_ms: i64,
        error: Option<&str>,
        masked_columns: &[String],
    ) -> Result<()> {
        let ts = now();
        let masked = serde_json::to_string(masked_columns)?;
        self.with(|c| {
            c.execute(
                "INSERT INTO query_logs (id, workspace_id, instance_id, database_id, caller, statement,
                    statement_kind, status, row_count, duration_ms, error, masked_columns, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    id,
                    workspace_id,
                    instance_id,
                    database_id,
                    caller,
                    statement,
                    kind.as_str(),
                    status.as_str(),
                    row_count,
                    duration_ms,
                    error,
                    masked,
                    ts
                ],
            )
            .map_err(map_err)?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn list_query_logs(&self, workspace_id: &str, limit: i64) -> Result<Vec<QueryLog>> {
        self.with(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT * FROM query_logs WHERE workspace_id = ?1 ORDER BY created_at DESC, id DESC LIMIT ?2",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![workspace_id, limit], row_to_query_log)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    // --------------------------------------------------------------- mcp logs

    pub fn insert_mcp_log(
        &self,
        workspace_id: &str,
        tool: &str,
        caller: &str,
        ok: bool,
        duration_ms: i64,
        error: Option<&str>,
    ) -> Result<()> {
        let id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
        let ts = now();
        self.with(|c| {
            c.execute(
                "INSERT INTO mcp_logs (id, workspace_id, tool, caller, ok, duration_ms, error, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id,
                    workspace_id,
                    tool,
                    caller,
                    bool_to_i64(ok),
                    duration_ms,
                    error,
                    ts
                ],
            )
            .map_err(map_err)?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn list_mcp_logs(&self, workspace_id: &str, limit: i64) -> Result<Vec<McpLog>> {
        self.with(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT * FROM mcp_logs WHERE workspace_id = ?1 ORDER BY created_at DESC, id DESC LIMIT ?2",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![workspace_id, limit], |r| {
                    Ok(McpLog {
                        id: r.get("id")?,
                        workspace_id: r.get("workspace_id")?,
                        tool: r.get("tool")?,
                        caller: r.get("caller")?,
                        ok: i64_to_bool(r.get("ok")?),
                        duration_ms: r.get("duration_ms")?,
                        error: r.get("error")?,
                        created_at: r.get("created_at")?,
                    })
                })
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }
}
