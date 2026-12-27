use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Supported data source engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineType {
    /// Embedded SQLite file (also used for local scratch databases).
    Sqlite,
    MySql,
    Postgres,
    /// HTTP-accessible SQL endpoint (DuckDB/Trino gateway style) — metadata only.
    HttpSql,
    ClickHouse,
    /// Apache Doris (MySQL wire protocol).
    Doris,
    /// StarRocks (MySQL wire protocol).
    StarRocks,
    /// OceanBase (MySQL wire protocol).
    OceanBase,
    /// TiDB (MySQL wire protocol).
    TiDB,
    Snowflake,
    BigQuery,
    /// Synthetic engine used for demos and tests; never touches the network.
    Demo,
}

impl EngineType {
    pub const ALL: &'static [EngineType] = &[
        EngineType::Sqlite,
        EngineType::MySql,
        EngineType::Postgres,
        EngineType::HttpSql,
        EngineType::ClickHouse,
        EngineType::Doris,
        EngineType::StarRocks,
        EngineType::OceanBase,
        EngineType::TiDB,
        EngineType::Snowflake,
        EngineType::BigQuery,
        EngineType::Demo,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            EngineType::Sqlite => "sqlite",
            EngineType::MySql => "mysql",
            EngineType::Postgres => "postgres",
            EngineType::HttpSql => "http_sql",
            EngineType::ClickHouse => "clickhouse",
            EngineType::Doris => "doris",
            EngineType::StarRocks => "starrocks",
            EngineType::OceanBase => "oceanbase",
            EngineType::TiDB => "tidb",
            EngineType::Snowflake => "snowflake",
            EngineType::BigQuery => "bigquery",
            EngineType::Demo => "demo",
        }
    }

    /// Engines with a live SQL executor wired into `ds-connector`.
    pub fn is_executable(&self) -> bool {
        matches!(
            self,
            EngineType::Sqlite
                | EngineType::MySql
                | EngineType::Postgres
                | EngineType::ClickHouse
                | EngineType::Doris
                | EngineType::StarRocks
                | EngineType::OceanBase
                | EngineType::TiDB
                | EngineType::Demo
        )
    }

    /// Engines that speak the MySQL wire protocol (one driver, several products).
    pub fn speaks_mysql(&self) -> bool {
        matches!(
            self,
            EngineType::MySql
                | EngineType::Doris
                | EngineType::StarRocks
                | EngineType::OceanBase
                | EngineType::TiDB
        )
    }

    /// Schemas that hold engine internals and should never be surfaced.
    pub fn system_schemas(&self) -> &'static [&'static str] {
        match self {
            EngineType::MySql => &["mysql", "information_schema", "performance_schema", "sys"],
            EngineType::TiDB => &[
                "mysql",
                "information_schema",
                "performance_schema",
                "metrics_schema",
                "sys",
            ],
            EngineType::OceanBase => &[
                "mysql",
                "information_schema",
                "performance_schema",
                "sys",
                "oceanbase",
                "__oceanbase_inner_drc",
            ],
            EngineType::Doris => &["information_schema", "__internal_schema", "mysql"],
            EngineType::StarRocks => &["information_schema", "_statistics_", "sys", "mysql"],
            EngineType::ClickHouse => &["system", "INFORMATION_SCHEMA", "information_schema"],
            _ => &[],
        }
    }

    /// Engines that only support metadata browsing in this build.
    pub fn metadata_only(&self) -> bool {
        !self.is_executable()
    }

    pub fn default_port(&self) -> Option<u16> {
        match self {
            EngineType::MySql => Some(3306),
            EngineType::Postgres => Some(5432),
            EngineType::ClickHouse => Some(8123),
            EngineType::Doris => Some(9030),
            EngineType::StarRocks => Some(9030),
            EngineType::OceanBase => Some(2881),
            EngineType::TiDB => Some(4000),
            _ => None,
        }
    }

    /// Whether the engine supports the concept of multiple databases per instance.
    pub fn multi_database(&self) -> bool {
        matches!(
            self,
            EngineType::MySql
                | EngineType::Postgres
                | EngineType::ClickHouse
                | EngineType::Doris
                | EngineType::StarRocks
                | EngineType::OceanBase
                | EngineType::TiDB
                | EngineType::Snowflake
                | EngineType::BigQuery
        )
    }
}

impl fmt::Display for EngineType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EngineType {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase().replace('-', "_");
        EngineType::ALL
            .iter()
            .copied()
            .find(|e| e.as_str() == norm)
            .ok_or_else(|| format!("unknown engine type: {s}"))
    }
}

/// Object kind inside a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableType {
    Table,
    View,
    MaterializedView,
    System,
}

impl TableType {
    pub fn as_str(&self) -> &'static str {
        match self {
            TableType::Table => "table",
            TableType::View => "view",
            TableType::MaterializedView => "materialized_view",
            TableType::System => "system",
        }
    }
}

impl FromStr for TableType {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "table" => Ok(TableType::Table),
            "view" => Ok(TableType::View),
            "materialized_view" | "materializedview" => Ok(TableType::MaterializedView),
            "system" => Ok(TableType::System),
            other => Err(format!("unknown table type: {other}")),
        }
    }
}

/// Result of the most recent metadata sync for a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncStatus {
    Never,
    Ok,
    Failed,
}

impl SyncStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            SyncStatus::Never => "never",
            SyncStatus::Ok => "ok",
            SyncStatus::Failed => "failed",
        }
    }
}

impl FromStr for SyncStatus {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "never" => Ok(SyncStatus::Never),
            "ok" => Ok(SyncStatus::Ok),
            "failed" => Ok(SyncStatus::Failed),
            other => Err(format!("unknown sync status: {other}")),
        }
    }
}

/// Sensitivity level used by data classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityLevel {
    L1,
    L2,
    L3,
    L4,
    L5,
}

impl SensitivityLevel {
    pub const ALL: &'static [SensitivityLevel] = &[
        SensitivityLevel::L1,
        SensitivityLevel::L2,
        SensitivityLevel::L3,
        SensitivityLevel::L4,
        SensitivityLevel::L5,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            SensitivityLevel::L1 => "L1",
            SensitivityLevel::L2 => "L2",
            SensitivityLevel::L3 => "L3",
            SensitivityLevel::L4 => "L4",
            SensitivityLevel::L5 => "L5",
        }
    }

    pub fn rank(&self) -> i64 {
        match self {
            SensitivityLevel::L1 => 1,
            SensitivityLevel::L2 => 2,
            SensitivityLevel::L3 => 3,
            SensitivityLevel::L4 => 4,
            SensitivityLevel::L5 => 5,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            SensitivityLevel::L1 => "公开",
            SensitivityLevel::L2 => "内部",
            SensitivityLevel::L3 => "敏感",
            SensitivityLevel::L4 => "机密",
            SensitivityLevel::L5 => "绝密",
        }
    }
}

impl FromStr for SensitivityLevel {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "L1" | "1" => Ok(SensitivityLevel::L1),
            "L2" | "2" => Ok(SensitivityLevel::L2),
            "L3" | "3" => Ok(SensitivityLevel::L3),
            "L4" | "4" => Ok(SensitivityLevel::L4),
            "L5" | "5" => Ok(SensitivityLevel::L5),
            other => Err(format!("unknown sensitivity level: {other}")),
        }
    }
}

/// Semantic role a column plays in the analytics model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticType {
    Dimension,
    Measure,
    Identifier,
    TimeDimension,
    Metric,
}

impl SemanticType {
    pub const ALL: &'static [SemanticType] = &[
        SemanticType::Dimension,
        SemanticType::Measure,
        SemanticType::Identifier,
        SemanticType::TimeDimension,
        SemanticType::Metric,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            SemanticType::Dimension => "dimension",
            SemanticType::Measure => "measure",
            SemanticType::Identifier => "identifier",
            SemanticType::TimeDimension => "time_dimension",
            SemanticType::Metric => "metric",
        }
    }
}

impl FromStr for SemanticType {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase().replace('-', "_");
        SemanticType::ALL
            .iter()
            .copied()
            .find(|t| t.as_str() == norm)
            .ok_or_else(|| format!("unknown semantic type: {s}"))
    }
}

/// How to mask a value when the caller is not cleared for the column level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaskStrategy {
    /// Replace every character with `*`.
    Full,
    /// Keep the last 4 characters (phone / card style).
    Last4,
    /// Keep the first and last character.
    Edge,
    /// Keep the domain part of an email.
    Email,
    /// Replace with a constant placeholder.
    Null,
}

impl MaskStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            MaskStrategy::Full => "full",
            MaskStrategy::Last4 => "last4",
            MaskStrategy::Edge => "edge",
            MaskStrategy::Email => "email",
            MaskStrategy::Null => "null",
        }
    }

    pub fn apply(&self, value: &str) -> String {
        match self {
            MaskStrategy::Null => "******".to_string(),
            MaskStrategy::Full => "*".repeat(value.chars().count().max(3)),
            MaskStrategy::Last4 => {
                let n = value.chars().count();
                if n <= 4 {
                    "*".repeat(n.max(3))
                } else {
                    let tail: String = value.chars().skip(n - 4).collect();
                    format!("{}{}", "*".repeat(n - 4), tail)
                }
            }
            MaskStrategy::Edge => {
                let chars: Vec<char> = value.chars().collect();
                if chars.len() <= 2 {
                    "*".repeat(chars.len().max(3))
                } else {
                    let mut out = String::new();
                    out.push(chars[0]);
                    out.push_str(&"*".repeat(chars.len() - 2));
                    out.push(chars[chars.len() - 1]);
                    out
                }
            }
            MaskStrategy::Email => match value.split_once('@') {
                Some((user, domain)) => {
                    let first = user.chars().next().map(|c| c.to_string()).unwrap_or_default();
                    format!("{}***@{}", first, "*".repeat(domain.len()))
                }
                None => MaskStrategy::Full.apply(value),
            },
        }
    }
}

impl FromStr for MaskStrategy {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "full" => Ok(MaskStrategy::Full),
            "last4" => Ok(MaskStrategy::Last4),
            "edge" => Ok(MaskStrategy::Edge),
            "email" => Ok(MaskStrategy::Email),
            "null" => Ok(MaskStrategy::Null),
            other => Err(format!("unknown mask strategy: {other}")),
        }
    }
}

/// Outcome of an executed query (audit + result envelope).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryStatus {
    Success,
    Failed,
    Denied,
}

impl QueryStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            QueryStatus::Success => "success",
            QueryStatus::Failed => "failed",
            QueryStatus::Denied => "denied",
        }
    }
}

/// Whether a statement may change data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementKind {
    Read,
    Write,
    Ddl,
    Unknown,
}

impl StatementKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            StatementKind::Read => "read",
            StatementKind::Write => "write",
            StatementKind::Ddl => "ddl",
            StatementKind::Unknown => "unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_roundtrip() {
        for e in EngineType::ALL {
            assert_eq!(e.as_str().parse::<EngineType>().unwrap(), *e);
        }
        assert_eq!("PostgreSQL".to_string(), "PostgreSQL".to_string());
        assert!("postgres".parse::<EngineType>().unwrap() == EngineType::Postgres);
        assert!("http-sql".parse::<EngineType>().unwrap() == EngineType::HttpSql);
        assert!("nope".parse::<EngineType>().is_err());
    }

    #[test]
    fn mask_strategies() {
        assert_eq!(MaskStrategy::Full.apply("abc"), "***");
        assert_eq!(MaskStrategy::Last4.apply("13800138000"), "*******8000");
        assert_eq!(MaskStrategy::Last4.apply("123"), "***");
        assert_eq!(MaskStrategy::Edge.apply("张三丰"), "张*丰");
        assert_eq!(MaskStrategy::Email.apply("alice@example.com"), "a***@***********");
        assert_eq!(MaskStrategy::Null.apply("anything"), "******");
    }

    #[test]
    fn sensitivity_ordering() {
        assert!(SensitivityLevel::L1 < SensitivityLevel::L5);
        assert_eq!(SensitivityLevel::L3.rank(), 3);
        assert_eq!("l4".parse::<SensitivityLevel>().unwrap(), SensitivityLevel::L4);
    }
}
