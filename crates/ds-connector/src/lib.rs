//! Multi-engine data source connectors.
//!
//! A connector turns an [`ds_core::Instance`] into live metadata + query
//! results. Engines without a driver in this build still resolve, they just
//! report [`DsError::Unsupported`] when asked to execute.

pub mod clickhouse;
pub mod demo;
pub mod metadata_only;
pub mod mysql_conn;
pub mod postgres_conn;
pub mod sqlite_conn;

use ds_core::{EngineType, Instance, Result, TableType};

/// A database visible on an instance.
#[derive(Debug, Clone)]
pub struct DatabaseInfo {
    pub name: String,
    pub charset: String,
    pub collation: String,
}

/// A table as reported by an engine.
#[derive(Debug, Clone)]
pub struct TableInfo {
    pub schema_name: String,
    pub name: String,
    pub table_type: TableType,
    pub comment: String,
    pub row_count_estimate: i64,
    pub columns: Vec<ColumnInfo>,
}

/// A column as reported by an engine.
#[derive(Debug, Clone)]
pub struct ColumnInfo {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub is_primary_key: bool,
    pub default_value: Option<String>,
    pub comment: String,
    pub ordinal: i64,
}

/// Result of a query.
#[derive(Debug, Clone)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    pub truncated: bool,
}

impl QueryResult {
    pub fn row_count(&self) -> i64 {
        self.rows.len() as i64
    }
}

/// Uniform interface implemented by every engine driver.
pub trait Connector {
    fn engine(&self) -> EngineType;

    /// Cheap connectivity check.
    fn ping(&self) -> Result<()>;

    /// Databases hosted by this instance. Single-file engines return one entry.
    fn list_databases(&self) -> Result<Vec<DatabaseInfo>>;

    /// Full metadata snapshot of one database.
    fn sync_schema(&self, database: &str) -> Result<Vec<TableInfo>>;

    /// Execute a statement and return at most `max_rows` rows.
    fn query(&self, database: &str, sql: &str, max_rows: usize) -> Result<QueryResult>;
}

/// Build the connector matching the instance engine.
pub fn for_instance(instance: &Instance) -> Result<Box<dyn Connector>> {
    match instance.engine {
        EngineType::Sqlite => Ok(Box::new(sqlite_conn::SqliteConnector::open(instance)?)),
        // MySQL, TiDB, OceanBase, Doris and StarRocks all speak the MySQL wire protocol.
        e if e.speaks_mysql() => Ok(Box::new(mysql_conn::MySqlConnector::new(instance))),
        EngineType::Postgres => Ok(Box::new(postgres_conn::PostgresConnector::new(instance))),
        EngineType::ClickHouse => Ok(Box::new(clickhouse::ClickHouseConnector::new(instance)?)),
        EngineType::Demo => Ok(Box::new(demo::DemoConnector::new(instance))),
        other => Ok(Box::new(metadata_only::MetadataOnlyConnector::new(other))),
    }
}
