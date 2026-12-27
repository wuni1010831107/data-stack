//! SQLite connector — the default engine for local files and tests.

use ds_core::{DsError, EngineType, Instance, Result, TableType};
use rusqlite::Connection;

use crate::{ColumnInfo, Connector, DatabaseInfo, QueryResult, TableInfo};

pub struct SqliteConnector {
    path: String,
}

impl SqliteConnector {
    pub fn open(instance: &Instance) -> Result<Self> {
        let path = instance
            .options
            .get("path")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                if instance.database.is_empty() {
                    None
                } else {
                    Some(instance.database.clone())
                }
            })
            .ok_or_else(|| {
                DsError::Invalid(
                    "sqlite instance needs `database` or options.path pointing at the db file".into(),
                )
            })?;
        Ok(SqliteConnector { path })
    }

    fn connect(&self) -> Result<Connection> {
        Connection::open(&self.path).map_err(|e| DsError::Connector(e.to_string()))
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}

fn map_err<E: std::fmt::Display>(e: E) -> DsError {
    DsError::Connector(e.to_string())
}

impl Connector for SqliteConnector {
    fn engine(&self) -> EngineType {
        EngineType::Sqlite
    }

    fn ping(&self) -> Result<()> {
        let conn = self.connect()?;
        conn.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
            .map_err(map_err)?;
        Ok(())
    }

    fn list_databases(&self) -> Result<Vec<DatabaseInfo>> {
        let name = std::path::Path::new(&self.path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("main")
            .to_string();
        Ok(vec![DatabaseInfo {
            name,
            charset: "UTF-8".into(),
            collation: "BINARY".into(),
        }])
    }

    fn sync_schema(&self, _database: &str) -> Result<Vec<TableInfo>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT name, type FROM sqlite_master
                 WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%'
                 ORDER BY name",
            )
            .map_err(map_err)?;
        let tables: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(map_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_err)?;

        let mut out = Vec::new();
        for (name, kind) in tables {
            let mut col_stmt = conn
                .prepare(&format!("PRAGMA table_info(\"{}\")", name.replace('"', "\"\"")))
                .map_err(map_err)?;
            let columns = col_stmt
                .query_map([], |r| {
                    let pk: i64 = r.get(5)?;
                    Ok(ColumnInfo {
                        name: r.get(1)?,
                        data_type: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        nullable: r.get::<_, Option<i64>>(3)?.unwrap_or(1) != 0,
                        is_primary_key: pk > 0,
                        default_value: r.get(4)?,
                        comment: String::new(),
                        ordinal: r.get::<_, i64>(0)?,
                    })
                })
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;

            let rows: i64 = conn
                .query_row(
                    &format!("SELECT count(*) FROM \"{}\"", name.replace('"', "\"\"")),
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);

            out.push(TableInfo {
                schema_name: "main".into(),
                name,
                table_type: if kind == "view" {
                    TableType::View
                } else {
                    TableType::Table
                },
                comment: String::new(),
                row_count_estimate: rows,
                columns,
            });
        }
        Ok(out)
    }

    fn query(&self, _database: &str, sql: &str, max_rows: usize) -> Result<QueryResult> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(sql).map_err(map_err)?;
        let columns: Vec<String> = stmt.column_names().into_iter().map(|s| s.to_string()).collect();
        let col_count = columns.len();

        // Non-SELECT statements report affected rows instead of a result set.
        if col_count == 0 {
            let affected = stmt.execute([]).map_err(map_err)?;
            return Ok(QueryResult {
                columns: vec!["affected_rows".into()],
                rows: vec![vec![serde_json::json!(affected)]],
                truncated: false,
            });
        }

        let mut rows_out: Vec<Vec<serde_json::Value>> = Vec::new();
        let mut truncated = false;
        let mut rows = stmt.query([]).map_err(map_err)?;
        while let Some(row) = rows.next().map_err(map_err)? {
            if rows_out.len() >= max_rows {
                truncated = true;
                break;
            }
            let mut cells = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let value: rusqlite::types::Value = row.get(i).map_err(map_err)?;
                cells.push(sqlite_value_to_json(value));
            }
            rows_out.push(cells);
        }
        Ok(QueryResult {
            columns,
            rows: rows_out,
            truncated,
        })
    }
}

fn sqlite_value_to_json(v: rusqlite::types::Value) -> serde_json::Value {
    use rusqlite::types::Value as V;
    match v {
        V::Null => serde_json::Value::Null,
        V::Integer(i) => serde_json::json!(i),
        V::Real(f) => serde_json::json!(f),
        V::Text(s) => serde_json::Value::String(s),
        V::Blob(b) => serde_json::json!(format!("<blob {} bytes>", b.len())),
    }
}
