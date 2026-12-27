use std::collections::BTreeMap;
use std::time::Instant;

use ds_core::policy;
use ds_core::{
    AccessGrant, DsError, MaskStrategy, QueryStatus, Result, SensitivityLevel, StatementKind,
};
use uuid::Uuid;

use crate::DataStack;

/// Caller-supplied execution options.
#[derive(Debug, Clone)]
pub struct QueryRequest {
    pub workspace: String,
    pub database: String,
    pub sql: String,
    /// Identity used for grants and audit. Defaults to `anonymous`.
    pub caller: String,
    /// Hard cap on returned rows.
    pub max_rows: usize,
}

impl QueryRequest {
    pub fn new(workspace: &str, database: &str, sql: &str) -> Self {
        QueryRequest {
            workspace: workspace.to_string(),
            database: database.to_string(),
            sql: sql.to_string(),
            caller: "anonymous".to_string(),
            max_rows: 200,
        }
    }

    pub fn with_caller(mut self, caller: &str) -> Self {
        self.caller = caller.to_string();
        self
    }

    pub fn with_max_rows(mut self, max_rows: usize) -> Self {
        self.max_rows = max_rows.clamp(1, 1000);
        self
    }
}

/// Query result plus everything the caller needs to know about masking.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct QueryResponse {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    pub row_count: usize,
    pub truncated: bool,
    pub masked_columns: Vec<String>,
    pub statement_kind: StatementKind,
    pub duration_ms: i64,
    pub log_id: String,
}

/// Input for creating or updating an access grant.
#[derive(Debug, Clone)]
pub struct GrantSpec {
    pub principal: String,
    pub database_id: String,
    pub max_level: SensitivityLevel,
    pub allow_write: bool,
    pub expires_at: Option<String>,
}

impl DataStack {
    /// Execute a SQL statement on behalf of `caller`.
    ///
    /// Enforces, in order: workspace/database resolution, dangerous-statement
    /// denial, write permission, read-only instance guard, row limit, column
    /// masking, and finally writes an audit record.
    pub fn query(&self, req: &QueryRequest) -> Result<QueryResponse> {
        let started = Instant::now();
        let ws = self.store.resolve_workspace(&req.workspace)?;
        let db = self.store.require_database(&ws.id, &req.database)?;
        let instance = self.store.require_instance(&ws.id, &db.instance_id)?;

        let statements = policy::split_statements(&req.sql);
        if statements.is_empty() {
            return Err(DsError::Invalid("statement is empty".into()));
        }
        let kind = policy::script_kind(&req.sql);

        let grant = self.effective_grant(&ws.id, &req.caller, &db.id)?;

        // ---- guards -------------------------------------------------------
        let deny = |reason: String| -> Result<QueryResponse> {
            let _ = self.store.insert_query_log(
                &format!("q_{}", Uuid::new_v4().simple()),
                &ws.id,
                &instance.id,
                &db.id,
                &req.caller,
                &req.sql,
                kind,
                QueryStatus::Denied,
                0,
                started.elapsed().as_millis() as i64,
                Some(&reason),
                &[],
            );
            Err(DsError::Denied(reason))
        };

        if let Some(reason) = policy::dangerous_reason(&req.sql) {
            return deny(reason);
        }
        if kind == StatementKind::Unknown {
            return deny("statement type could not be determined".into());
        }
        if kind != StatementKind::Read
            && !grant.as_ref().map(|g| g.allow_write).unwrap_or(false)
        {
            return deny(format!(
                "{} statements are not allowed for `{}`",
                kind.as_str(),
                req.caller
            ));
        }
        if kind != StatementKind::Read && instance.read_only {
            return deny(format!(
                "instance `{}` is registered as read-only",
                instance.name
            ));
        }

        // ---- execute ------------------------------------------------------
        let sql = if kind == StatementKind::Read {
            policy::enforce_limit(&req.sql, req.max_rows)
        } else {
            req.sql.trim().trim_end_matches(';').to_string()
        };

        let connector = self.connector(&instance)?;
        // Ask for one extra row so truncation is detectable downstream.
        let mut result = match connector.query(&db.name, &sql, req.max_rows + 1) {
            Ok(r) => r,
            Err(e) => {
                let _ = self.store.insert_query_log(
                    &format!("q_{}", Uuid::new_v4().simple()),
                    &ws.id,
                    &instance.id,
                    &db.id,
                    &req.caller,
                    &req.sql,
                    kind,
                    QueryStatus::Failed,
                    0,
                    started.elapsed().as_millis() as i64,
                    Some(&e.to_string()),
                    &[],
                );
                return Err(e);
            }
        };

        // ---- masking ------------------------------------------------------
        let masks = self.mask_plan(&ws.id, &db.id, &req.caller, grant.as_ref(), ws.strict_mode, &result.columns)?;
        let masked_columns = policy::mask_rows(&result.columns, &mut result.rows, &masks);

        // The executor may return one extra row (we ask for `max_rows + 1` to
        // detect truncation). Drop it and flag the response.
        if result.rows.len() > req.max_rows {
            result.rows.truncate(req.max_rows);
            result.truncated = true;
        }

        let duration = started.elapsed().as_millis() as i64;
        let log_id = format!("q_{}", Uuid::new_v4().simple());
        let _ = self.store.insert_query_log(
            &log_id,
            &ws.id,
            &instance.id,
            &db.id,
            &req.caller,
            &req.sql,
            kind,
            QueryStatus::Success,
            result.row_count(),
            duration,
            None,
            &masked_columns,
        );

        Ok(QueryResponse {
            row_count: result.rows.len(),
            columns: result.columns,
            rows: result.rows,
            truncated: result.truncated,
            masked_columns,
            statement_kind: kind,
            duration_ms: duration,
            log_id,
        })
    }

    /// Build the mask plan for a result set.
    ///
    /// A column is masked when its sensitivity exceeds the caller's clearance.
    /// In strict mode, exceeding clearance is a hard denial instead.
    fn mask_plan(
        &self,
        workspace_id: &str,
        database_id: &str,
        caller: &str,
        grant: Option<&AccessGrant>,
        strict_mode: bool,
        result_columns: &[String],
    ) -> Result<BTreeMap<String, MaskStrategy>> {
        let clearance = grant
            .map(|g| g.max_level)
            .unwrap_or(SensitivityLevel::L1);

        let pairs = self.store.list_database_columns(database_id)?;
        let mut masks = BTreeMap::new();
        for (_, column) in pairs {
            if column.sensitivity <= clearance {
                continue;
            }
            // Only bother if the column actually shows up in the projection,
            // unless it is a SELECT * (no way to know, so plan it anyway).
            let projected = result_columns
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&column.name));
            if !projected {
                continue;
            }
            if strict_mode && column.sensitivity.rank() >= SensitivityLevel::L4.rank() {
                return Err(DsError::Denied(format!(
                    "workspace is in strict mode: `{}` requires clearance above {} (caller `{caller}`)",
                    column.name,
                    clearance.as_str()
                )));
            }
            masks.insert(
                column.name.to_ascii_lowercase(),
                column.mask_strategy.unwrap_or(MaskStrategy::Full),
            );
        }
        let _ = workspace_id;
        Ok(masks)
    }

    fn effective_grant(
        &self,
        workspace_id: &str,
        caller: &str,
        database_id: &str,
    ) -> Result<Option<AccessGrant>> {
        let grant = self.store.find_access_grant(workspace_id, caller, database_id)?;
        // Expired grants are ignored.
        Ok(grant.filter(|g| match &g.expires_at {
            Some(exp) if !exp.is_empty() => exp.as_str() > ds_store::now().as_str(),
            _ => true,
        }))
    }

    // ------------------------------------------------------------- grants

    pub fn upsert_grant(&self, workspace: &str, spec: &GrantSpec) -> Result<AccessGrant> {
        let ws = self.store.resolve_workspace(workspace)?;
        if spec.principal.trim().is_empty() {
            return Err(DsError::Invalid("principal must not be empty".into()));
        }
        let database_id = if spec.database_id.is_empty() {
            String::new()
        } else {
            self.store
                .require_database(&ws.id, &spec.database_id)?
                .id
        };
        let id = format!("grant_{}", Uuid::new_v4().simple());
        self.store.upsert_access_grant(
            &id,
            &ws.id,
            spec.principal.trim(),
            &database_id,
            spec.max_level,
            spec.allow_write,
            spec.expires_at.as_deref(),
        )
    }

    pub fn list_grants(&self, workspace: &str) -> Result<Vec<AccessGrant>> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.list_access_grants(&ws.id)
    }

    pub fn delete_grant(&self, workspace: &str, id: &str) -> Result<()> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.delete_access_grant(&ws.id, id)
    }

    /// Audit trail, newest first.
    pub fn query_logs(&self, workspace: &str, limit: i64) -> Result<Vec<ds_core::QueryLog>> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.list_query_logs(&ws.id, limit.clamp(1, 500))
    }

    pub fn mcp_logs(&self, workspace: &str, limit: i64) -> Result<Vec<ds_core::McpLog>> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.list_mcp_logs(&ws.id, limit.clamp(1, 500))
    }
}
