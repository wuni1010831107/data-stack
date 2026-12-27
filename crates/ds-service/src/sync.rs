use ds_connector::Connector;
use ds_core::{
    Column, Database, Result, SyncStatus, Table, TableType,
};
use ds_store::catalog::{SyncedColumn, SyncedTable};
use uuid::Uuid;

use crate::DataStack;

/// Result of one metadata sync run.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SyncReport {
    pub instance_id: String,
    pub database_id: String,
    pub database_name: String,
    pub status: SyncStatus,
    pub table_count: usize,
    pub column_count: usize,
    pub duration_ms: i64,
    pub error: Option<String>,
}

/// A table plus its columns, as returned to API callers.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TableDetail {
    pub table: Table,
    pub columns: Vec<Column>,
}

impl DataStack {
    /// Discover + sync every database on an instance.
    ///
    /// Engines without a driver cannot be discovered: their existing database
    /// records (if any) are re-synced and reported as failed instead of
    /// aborting the whole call.
    pub fn sync_instance(&self, workspace: &str, instance_id_or_name: &str) -> Result<Vec<SyncReport>> {
        let ws = self.store.resolve_workspace(workspace)?;
        let instance = self.store.require_instance(&ws.id, instance_id_or_name)?;
        let connector = self.connector(&instance)?;

        let databases = match connector.list_databases() {
            Ok(found) => {
                let mut out = Vec::new();
                for db in found {
                    let id = format!("db_{}", Uuid::new_v4().simple());
                    out.push(self.store.upsert_database(
                        &id,
                        &ws.id,
                        &instance.id,
                        &db.name,
                        &db.charset,
                        &db.collation,
                    )?);
                }
                out
            }
            Err(e) if instance.engine.metadata_only() => {
                let existing = self.store.list_databases(&ws.id, Some(&instance.id))?;
                if existing.is_empty() {
                    return Ok(vec![SyncReport {
                        instance_id: instance.id.clone(),
                        database_id: String::new(),
                        database_name: instance.database.clone(),
                        status: SyncStatus::Failed,
                        table_count: 0,
                        column_count: 0,
                        duration_ms: 0,
                        error: Some(e.to_string()),
                    }]);
                }
                existing
            }
            Err(e) => return Err(e),
        };

        let mut reports = Vec::new();
        for db in databases {
            // A metadata-only engine reports Unsupported; surface it per database
            // instead of aborting the whole run.
            reports.push(self.sync_database_record(&ws.id, &db));
        }
        Ok(reports)
    }

    /// Refresh the catalog of one database.
    pub fn sync_database(&self, workspace: &str, database_id_or_name: &str) -> Result<SyncReport> {
        let db = self.get_database(workspace, database_id_or_name)?;
        Ok(self.sync_database_record(workspace, &db))
    }

    fn sync_database_record(&self, workspace: &str, db: &Database) -> SyncReport {
        let started = std::time::Instant::now();
        match self.try_sync(workspace, db) {
            Ok((tables, columns)) => {
                let duration = started.elapsed().as_millis() as i64;
                let status = SyncStatus::Ok;
                let _ = self.store.mark_database_sync(
                    &db.workspace_id,
                    &db.id,
                    status,
                    None,
                    tables as i64,
                );
                SyncReport {
                    instance_id: db.instance_id.clone(),
                    database_id: db.id.clone(),
                    database_name: db.name.clone(),
                    status,
                    table_count: tables,
                    column_count: columns,
                    duration_ms: duration,
                    error: None,
                }
            }
            Err(e) => {
                let duration = started.elapsed().as_millis() as i64;
                let message = e.to_string();
                let _ = self.store.mark_database_sync(
                    &db.workspace_id,
                    &db.id,
                    SyncStatus::Failed,
                    Some(&message),
                    db.table_count,
                );
                SyncReport {
                    instance_id: db.instance_id.clone(),
                    database_id: db.id.clone(),
                    database_name: db.name.clone(),
                    status: SyncStatus::Failed,
                    table_count: 0,
                    column_count: 0,
                    duration_ms: duration,
                    error: Some(message),
                }
            }
        }
    }

    fn try_sync(&self, _workspace: &str, db: &Database) -> Result<(usize, usize)> {
        let instance = self
            .store
            .require_instance(&db.workspace_id, &db.instance_id)?;
        let connector = self.connector(&instance)?;
        let tables = connector.sync_schema(&db.name)?;

        let synced: Vec<SyncedTable> = tables
            .into_iter()
            .map(|t| SyncedTable {
                schema_name: t.schema_name,
                name: t.name,
                table_type: t.table_type,
                comment: t.comment,
                row_count_estimate: t.row_count_estimate,
                columns: t
                    .columns
                    .into_iter()
                    .map(|c| SyncedColumn {
                        name: c.name,
                        data_type: c.data_type,
                        nullable: c.nullable,
                        is_primary_key: c.is_primary_key,
                        default_value: c.default_value,
                        comment: c.comment,
                        ordinal: c.ordinal,
                    })
                    .collect(),
            })
            .collect();

        let column_count: usize = synced.iter().map(|t| t.columns.len()).sum();
        let table_count = self
            .store
            .replace_catalog(&db.workspace_id, &db.id, &synced)?;

        // Re-apply classification rules so freshly synced columns get tagged.
        let _ = self.classify_database(&db.workspace_id, &db.id);

        Ok((table_count, column_count))
    }

    pub fn list_tables(&self, workspace: &str, database_id_or_name: &str) -> Result<Vec<Table>> {
        let ws = self.store.resolve_workspace(workspace)?;
        let db = self.store.require_database(&ws.id, database_id_or_name)?;
        self.store.list_tables(&ws.id, &db.id)
    }

    pub fn list_columns(
        &self,
        workspace: &str,
        table_id_or_name: &str,
    ) -> Result<Vec<Column>> {
        let ws = self.store.resolve_workspace(workspace)?;
        let table = self.store.require_table(&ws.id, table_id_or_name)?;
        self.store.list_columns(&table.id)
    }

    /// Table + columns in one call, used by the schema browser and MCP.
    pub fn describe_table(&self, workspace: &str, table_id_or_name: &str) -> Result<TableDetail> {
        let ws = self.store.resolve_workspace(workspace)?;
        let table = self.store.require_table(&ws.id, table_id_or_name)?;
        let columns = self.store.list_columns(&table.id)?;
        Ok(TableDetail { table, columns })
    }

    /// Full database outline: tables with their columns.
    pub fn database_outline(
        &self,
        workspace: &str,
        database_id_or_name: &str,
    ) -> Result<Vec<TableDetail>> {
        let ws = self.store.resolve_workspace(workspace)?;
        let db = self.store.require_database(&ws.id, database_id_or_name)?;
        let tables = self.store.list_tables(&ws.id, &db.id)?;
        let mut out = Vec::with_capacity(tables.len());
        for table in tables {
            let columns = self.store.list_columns(&table.id)?;
            out.push(TableDetail { table, columns });
        }
        Ok(out)
    }

    /// Create a table through DDL on a live instance (used by propose flows).
    pub fn execute_ddl(&self, workspace: &str, database: &str, sql: &str) -> Result<()> {
        let ws = self.store.resolve_workspace(workspace)?;
        let db = self.store.require_database(&ws.id, database)?;
        let instance = self.store.require_instance(&ws.id, &db.instance_id)?;
        let connector = self.connector(&instance)?;
        connector.query(&db.name, sql, 0)?;
        Ok(())
    }

    /// Convenience: build a `TableType` filter for list endpoints.
    pub fn tables_of_type(
        &self,
        workspace: &str,
        database: &str,
        table_type: TableType,
    ) -> Result<Vec<Table>> {
        let tables = self.list_tables(workspace, database)?;
        Ok(tables
            .into_iter()
            .filter(|t| t.table_type == table_type)
            .collect())
    }
}

/// Helper used by tests and by the demo seed.
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::new_v4().simple())
}

/// Unused import guard: keep `Connector` in scope for downstream crates.
#[allow(dead_code)]
fn _assert_connector_trait_object(_c: &dyn Connector) {}
