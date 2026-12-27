use serde::{Deserialize, Serialize};

use crate::types::*;

/// A tenant boundary. Every other entity belongs to exactly one workspace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Workspace {
    pub id: String,
    pub name: String,
    pub title: String,
    pub description: String,
    /// When true, queries touching L4+ columns are denied outright instead of masked.
    pub strict_mode: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// A registered data source instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Instance {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    pub title: String,
    pub engine: EngineType,
    pub host: String,
    pub port: i64,
    pub username: String,
    /// Never returned by the API; only used when opening connections.
    #[serde(skip_serializing)]
    pub password: String,
    pub database: String,
    /// Extra engine-specific options (ssl, charset, file path, ...).
    pub options: serde_json::Value,
    pub read_only: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// A database discovered inside an instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Database {
    pub id: String,
    pub workspace_id: String,
    pub instance_id: String,
    pub name: String,
    pub charset: String,
    pub collation: String,
    pub sync_status: SyncStatus,
    pub last_synced_at: Option<String>,
    pub sync_error: Option<String>,
    pub table_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// A table or view inside a database, captured by metadata sync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Table {
    pub id: String,
    pub workspace_id: String,
    pub database_id: String,
    pub schema_name: String,
    pub name: String,
    pub table_type: TableType,
    pub comment: String,
    pub row_count_estimate: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// A column of a table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Column {
    pub id: String,
    pub workspace_id: String,
    pub table_id: String,
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub is_primary_key: bool,
    pub default_value: Option<String>,
    pub comment: String,
    pub ordinal: i64,
    /// Classification assigned by the classification engine or manually.
    pub classification_id: Option<String>,
    pub sensitivity: SensitivityLevel,
    pub mask_strategy: Option<MaskStrategy>,
    pub semantic_type: Option<SemanticType>,
}

/// A data classification rule (regex based column tagger).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Classification {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    pub level: SensitivityLevel,
    pub description: String,
    /// Regex matched against the column name.
    pub column_pattern: String,
    /// Optional regex matched against the column comment.
    pub comment_pattern: Option<String>,
    pub mask_strategy: MaskStrategy,
    pub priority: i64,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// A semantic model bound to one table: dimensions, measures, metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticModel {
    pub id: String,
    pub workspace_id: String,
    pub table_id: String,
    pub name: String,
    pub description: String,
    pub created_at: String,
    pub updated_at: String,
}

/// A field inside a semantic model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticField {
    pub id: String,
    pub workspace_id: String,
    pub model_id: String,
    pub column_name: String,
    pub name: String,
    pub semantic_type: SemanticType,
    pub expression: Option<String>,
    pub unit: Option<String>,
    pub description: String,
    pub ordinal: i64,
}

/// A metric defined over a semantic model (measure + aggregation + filters).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metric {
    pub id: String,
    pub workspace_id: String,
    pub model_id: String,
    pub name: String,
    pub display_name: String,
    pub expression: String,
    pub aggregation: String,
    pub description: String,
    pub synonyms: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// A query execution record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryLog {
    pub id: String,
    pub workspace_id: String,
    pub instance_id: String,
    pub database_id: String,
    pub caller: String,
    pub statement: String,
    pub statement_kind: StatementKind,
    pub status: QueryStatus,
    pub row_count: i64,
    pub duration_ms: i64,
    pub error: Option<String>,
    pub masked_columns: Vec<String>,
    pub created_at: String,
}

/// A column-level access grant for a principal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessGrant {
    pub id: String,
    pub workspace_id: String,
    pub principal: String,
    /// Empty means "all databases in the workspace".
    pub database_id: String,
    /// Maximum sensitivity level the principal may see unmasked.
    pub max_level: SensitivityLevel,
    /// Optional statement-level ceiling.
    pub allow_write: bool,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// An MCP tool invocation record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpLog {
    pub id: String,
    pub workspace_id: String,
    pub tool: String,
    pub caller: String,
    pub ok: bool,
    pub duration_ms: i64,
    pub error: Option<String>,
    pub created_at: String,
}
