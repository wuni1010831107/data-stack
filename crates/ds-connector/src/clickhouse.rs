//! ClickHouse connector — speaks the HTTP interface (default port 8123).
//!
//! Queries are sent as the request body and results are requested with
//! `FORMAT JSON`, which returns `{ "meta": [...], "data": [...], "rows": N }`.

use std::time::Duration;

use ds_core::{DsError, EngineType, Instance, Result, TableType};
use serde_json::Value;
use ureq::Agent;

use crate::{ColumnInfo, Connector, DatabaseInfo, QueryResult, TableInfo};

pub struct ClickHouseConnector {
    base: String,
    user: String,
    password: String,
    agent: Agent,
}

impl ClickHouseConnector {
    pub fn new(instance: &Instance) -> Result<Self> {
        let scheme = if instance
            .options
            .get("tls")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            "https"
        } else {
            "http"
        };
        let port = if instance.port <= 0 {
            instance
                .engine
                .default_port()
                .unwrap_or(8123)
        } else {
            instance.port as u16
        };
        if instance.host.trim().is_empty() {
            return Err(DsError::Invalid(
                "clickhouse instance requires a host".into(),
            ));
        }
        let config = Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .build();
        Ok(ClickHouseConnector {
            base: format!("{scheme}://{}:{port}", instance.host.trim()),
            user: instance.username.clone(),
            password: instance.password.clone(),
            agent: Agent::new_with_config(config),
        })
    }

    /// POST a statement, returning the raw response body or an error message.
    fn send(&self, database: &str, sql: &str) -> Result<String> {
        let url = if database.is_empty() {
            self.base.clone()
        } else {
            format!("{}/?database={}", self.base, urlencode(database))
        };
        let mut builder = self.agent.post(&url);
        if !self.user.is_empty() {
            builder = builder.header("X-ClickHouse-User", self.user.as_str());
        }
        if !self.password.is_empty() {
            builder = builder.header("X-ClickHouse-Key", self.password.as_str());
        }
        let response = builder
            .send(sql.to_string())
            .map_err(|e| DsError::Connector(format!("clickhouse request: {e}")))?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .read_to_string()
            .map_err(|e| DsError::Connector(format!("clickhouse body: {e}")))?;
        if status >= 400 {
            return Err(DsError::Connector(format!(
                "clickhouse error {status}: {}",
                body.trim()
            )));
        }
        Ok(body)
    }
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

fn escape_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

/// `FORMAT JSON` envelope: `{ "meta": [{"name":..}], "data": [{..}], "rows": n }`.
fn parse_json_result(body: &str) -> Result<QueryResult> {
    let value: Value = serde_json::from_str(body)
        .map_err(|e| DsError::Connector(format!("clickhouse json: {e}")))?;
    let columns: Vec<String> = value
        .get("meta")
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let mut rows = Vec::new();
    if let Some(data) = value.get("data").and_then(|d| d.as_array()) {
        for item in data {
            let cells = columns
                .iter()
                .map(|col| item.get(col).cloned().unwrap_or(Value::Null))
                .collect();
            rows.push(cells);
        }
    }
    Ok(QueryResult {
        columns,
        rows,
        truncated: false,
    })
}

fn starts_with_keyword(sql: &str) -> bool {
    let first = sql
        .trim_start()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        first.as_str(),
        "select" | "with" | "show" | "describe" | "desc" | "explain"
    )
}

impl Connector for ClickHouseConnector {
    fn engine(&self) -> EngineType {
        EngineType::ClickHouse
    }

    fn ping(&self) -> Result<()> {
        let mut builder = self.agent.get(format!("{}/ping", self.base));
        if !self.user.is_empty() {
            builder = builder.header("X-ClickHouse-User", self.user.as_str());
        }
        if !self.password.is_empty() {
            builder = builder.header("X-ClickHouse-Key", self.password.as_str());
        }
        let response = builder
            .call()
            .map_err(|e| DsError::Connector(format!("clickhouse ping: {e}")))?;
        if response.status().as_u16() >= 400 {
            return Err(DsError::Connector("clickhouse ping rejected".into()));
        }
        Ok(())
    }

    fn list_databases(&self) -> Result<Vec<DatabaseInfo>> {
        let excluded = self
            .engine()
            .system_schemas()
            .iter()
            .map(|s| format!("'{}'", s))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT name FROM system.databases WHERE name NOT IN ({excluded}) ORDER BY name FORMAT JSON"
        );
        let body = self.send("", &sql)?;
        let result = parse_json_result(&body)?;
        Ok(result
            .rows
            .into_iter()
            .filter_map(|row| row.first().and_then(|v| v.as_str()).map(|s| s.to_string()))
            .map(|name| DatabaseInfo {
                name,
                charset: String::new(),
                collation: String::new(),
            })
            .collect())
    }

    fn sync_schema(&self, database: &str) -> Result<Vec<TableInfo>> {
        let db = escape_string(database);
        let tables_sql = format!(
            "SELECT name, engine, total_rows, comment FROM system.tables \
             WHERE database = '{db}' ORDER BY name FORMAT JSON"
        );
        let tables = parse_json_result(&self.send("", &tables_sql)?)?;

        let columns_sql = format!(
            "SELECT table, name, type, comment, position FROM system.columns \
             WHERE database = '{db}' ORDER BY table, position FORMAT JSON"
        );
        let columns = parse_json_result(&self.send("", &columns_sql)?)?;

        let mut out = Vec::with_capacity(tables.rows.len());
        for row in &tables.rows {
            let name = row.first().and_then(|v| v.as_str()).unwrap_or("").to_string();
            if name.is_empty() {
                continue;
            }
            let engine = row.get(1).and_then(|v| v.as_str()).unwrap_or("");
            let row_count = row
                .get(2)
                .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                .unwrap_or(0);
            let comment = row.get(3).and_then(|v| v.as_str()).unwrap_or("").to_string();

            let cols: Vec<ColumnInfo> = columns
                .rows
                .iter()
                .filter(|c| c.first().and_then(|v| v.as_str()) == Some(name.as_str()))
                .map(|c| {
                    let data_type = c.get(2).and_then(|v| v.as_str()).unwrap_or("").to_string();
                    ColumnInfo {
                        name: c.get(1).and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        nullable: data_type.starts_with("Nullable("),
                        data_type,
                        is_primary_key: false,
                        default_value: None,
                        comment: c.get(3).and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        ordinal: c.get(4).and_then(|v| v.as_i64()).unwrap_or(0),
                    }
                })
                .collect();

            out.push(TableInfo {
                schema_name: database.to_string(),
                name,
                table_type: if engine.eq_ignore_ascii_case("view") {
                    TableType::View
                } else {
                    TableType::Table
                },
                comment,
                row_count_estimate: row_count,
                columns: cols,
            });
        }
        Ok(out)
    }

    fn query(&self, database: &str, sql: &str, max_rows: usize) -> Result<QueryResult> {
        let trimmed = sql.trim().trim_end_matches(';').trim();
        if starts_with_keyword(trimmed) {
            // `FORMAT JSON` gives us column names alongside the rows.
            let statement = if trimmed.to_ascii_lowercase().contains("format json") {
                trimmed.to_string()
            } else {
                format!("{trimmed} FORMAT JSON")
            };
            let body = self.send(database, &statement)?;
            let mut result = parse_json_result(&body)?;
            if result.rows.len() > max_rows {
                result.rows.truncate(max_rows);
                result.truncated = true;
            }
            return Ok(result);
        }

        // DDL / DML: ClickHouse answers with an empty body on success.
        self.send(database, trimmed)?;
        Ok(QueryResult {
            columns: vec!["affected_rows".into()],
            rows: vec![vec![serde_json::json!(0)]],
            truncated: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_envelope() {
        let body = r#"{
            "meta": [{"name":"id","type":"UInt64"},{"name":"name","type":"String"}],
            "data": [{"id":1,"name":"a"},{"id":2,"name":null}],
            "rows": 2
        }"#;
        let r = parse_json_result(body).unwrap();
        assert_eq!(r.columns, vec!["id".to_string(), "name".to_string()]);
        assert_eq!(r.rows.len(), 2);
        assert_eq!(r.rows[0][0], serde_json::json!(1));
        assert_eq!(r.rows[1][1], Value::Null);
    }

    #[test]
    fn escapes_identifiers() {
        assert_eq!(escape_string("a'b"), "a\\'b");
        assert_eq!(urlencode("my db"), "my%20db");
    }

    #[test]
    fn detects_row_returning_statements() {
        assert!(starts_with_keyword("SELECT 1"));
        assert!(starts_with_keyword("  with x as (select 1) select * from x"));
        assert!(!starts_with_keyword("INSERT INTO t VALUES (1)"));
    }
}
