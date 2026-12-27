//! Portable data transfer between backends.
//!
//! The development store is SQLite and production is PostgreSQL, so moving data
//! must not go through a dialect-specific dump. Instead every table is exported
//! to a dialect-neutral JSON document:
//!
//! ```json
//! {"version": 1, "tables": {"workspaces": [{"id": "ws_default", ...}]}}
//! ```
//!
//! Restoring uses the same document on both targets: SQLite inserts with
//! `INSERT OR REPLACE`, PostgreSQL rehydrates rows through
//! `json_populate_record(NULL::t, ...)` so column types come from the table
//! definition instead of from a hand-maintained mapping.

use ds_core::{DsError, Result};
use rusqlite::types::ValueRef;
use serde_json::{json, Map, Value};

/// Bump when the document shape changes incompatibly.
pub const TRANSFER_VERSION: i64 = 1;

/// Tables in dependency order: parents before children, so a restore never
/// violates a foreign key.
pub const TABLE_ORDER: &[&str] = &[
    "workspaces",
    "instances",
    "databases",
    "tables",
    "columns",
    "classifications",
    "semantic_models",
    "semantic_fields",
    "metrics",
    "saved_queries",
    "query_logs",
    "access_grants",
    "mcp_logs",
    "auth_sessions",
    "login_states",
    "auth_logs",
];

/// Bookkeeping tables that describe the target, not the data.
const EXCLUDED_TABLES: &[&str] = &["schema_migrations"];

/// Export every table of a SQLite connection into a JSON document.
pub fn dump_sqlite(conn: &rusqlite::Connection) -> Result<Value> {
    let mut tables = Map::new();

    for table in ordered_tables_sqlite(conn)? {
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM {table}"))
            .map_err(|e| DsError::Db(format!("dump {table}: {e}")))?;
        let columns: Vec<String> = stmt
            .column_names()
            .into_iter()
            .map(|c| c.to_string())
            .collect();

        let mut rows_out = Vec::new();
        let mut rows = stmt
            .query([])
            .map_err(|e| DsError::Db(format!("dump {table}: {e}")))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| DsError::Db(format!("dump {table}: {e}")))?
        {
            let mut obj = Map::new();
            for (idx, name) in columns.iter().enumerate() {
                let raw = row
                    .get_ref(idx)
                    .map_err(|e| DsError::Db(format!("dump {table}.{name}: {e}")))?;
                obj.insert(name.clone(), value_to_json(raw));
            }
            rows_out.push(Value::Object(obj));
        }
        tables.insert(table, Value::Array(rows_out));
    }

    Ok(json!({
        "version": TRANSFER_VERSION,
        "tables": Value::Object(tables),
    }))
}

/// Restore a transfer document into SQLite. Rows replace existing ones by
/// primary key, so restoring twice is a no-op.
pub fn restore_sqlite(conn: &mut rusqlite::Connection, doc: &Value) -> Result<usize> {
    check_version(doc)?;
    let tables = tables_of(doc)?;
    let mut total = 0;

    let tx = conn
        .transaction()
        .map_err(|e| DsError::Db(format!("restore: {e}")))?;
    for table in TABLE_ORDER {
        let Some(rows) = tables.get(*table) else {
            continue;
        };
        let Some(rows) = rows.as_array() else {
            return Err(DsError::Db(format!(
                "restore: table {table} is not an array"
            )));
        };
        if rows.is_empty() {
            continue;
        }
        // Column set comes from the document, so a table whose columns differ
        // from the target surfaces as a SQL error rather than silent data loss.
        let columns: Vec<String> = rows[0]
            .as_object()
            .ok_or_else(|| DsError::Db(format!("restore: row of {table} is not an object")))?
            .keys()
            .cloned()
            .collect();
        let placeholders = vec!["?"; columns.len()].join(", ");
        let sql = format!(
            "INSERT OR REPLACE INTO {table} ({}) VALUES ({placeholders})",
            columns.join(", ")
        );
        let mut stmt = tx
            .prepare(&sql)
            .map_err(|e| DsError::Db(format!("restore {table}: {e}")))?;

        for row in rows {
            let obj = row
                .as_object()
                .ok_or_else(|| DsError::Db(format!("restore: row of {table} is not an object")))?;
            let params: Vec<rusqlite::types::Value> = columns
                .iter()
                .map(|c| json_to_sqlite(obj.get(c).unwrap_or(&Value::Null)))
                .collect();
            stmt.execute(rusqlite::params_from_iter(params.iter()))
                .map_err(|e| DsError::Db(format!("restore {table}: {e}")))?;
            total += 1;
        }
    }
    tx.commit()
        .map_err(|e| DsError::Db(format!("restore commit: {e}")))?;
    Ok(total)
}

/// Restore a transfer document into PostgreSQL.
///
/// Each row is handed to `json_populate_record`, which converts JSON into the
/// table's own row type — no per-column type table to keep in sync.
pub fn restore_postgres(client: &mut postgres::Client, doc: &Value) -> Result<usize> {
    check_version(doc)?;
    let tables = tables_of(doc)?;
    let mut total = 0;

    let mut tx = client
        .transaction()
        .map_err(|e| DsError::Db(format!("restore begin: {e}")))?;
    for table in TABLE_ORDER {
        let Some(rows) = tables.get(*table) else {
            continue;
        };
        let Some(rows) = rows.as_array() else {
            return Err(DsError::Db(format!(
                "restore: table {table} is not an array"
            )));
        };
        if rows.is_empty() {
            continue;
        }
        let sql = format!(
            "INSERT INTO {table} SELECT * FROM json_populate_record(NULL::{table}, $1::json) \
             ON CONFLICT DO NOTHING"
        );
        for row in rows {
            let payload = row.to_string();
            tx.execute(&sql, &[&payload])
                .map_err(|e| DsError::Db(format!("restore {table}: {e}")))?;
            total += 1;
        }
    }
    tx.commit()
        .map_err(|e| DsError::Db(format!("restore commit: {e}")))?;
    Ok(total)
}

/// Table names present in a SQLite connection, in dependency order.
fn ordered_tables_sqlite(conn: &rusqlite::Connection) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        )
        .map_err(|e| DsError::Db(format!("list tables: {e}")))?;
    let mut found: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| DsError::Db(format!("list tables: {e}")))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| DsError::Db(format!("list tables: {e}")))?;

    found.retain(|t| !EXCLUDED_TABLES.contains(&t.as_str()));
    found.sort_by_key(|t| {
        TABLE_ORDER
            .iter()
            .position(|known| known == t)
            .unwrap_or(usize::MAX)
    });
    Ok(found)
}

fn tables_of(doc: &Value) -> Result<&Map<String, Value>> {
    doc.get("tables")
        .and_then(Value::as_object)
        .ok_or_else(|| DsError::Db("transfer document has no `tables` object".into()))
}

fn check_version(doc: &Value) -> Result<()> {
    let version = doc.get("version").and_then(Value::as_i64).unwrap_or(-1);
    if version != TRANSFER_VERSION {
        return Err(DsError::Db(format!(
            "unsupported transfer document version {version} (expected {TRANSFER_VERSION})"
        )));
    }
    Ok(())
}

fn value_to_json(raw: ValueRef<'_>) -> Value {
    match raw {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) => json!(s),
            Err(_) => Value::Null,
        },
    }
}

fn json_to_sqlite(value: &Value) -> rusqlite::types::Value {
    use rusqlite::types::Value as Sql;
    match value {
        Value::Null => Sql::Null,
        Value::Bool(b) => Sql::Integer(i64::from(*b)),
        Value::Number(n) => match n.as_i64() {
            Some(i) => Sql::Integer(i),
            None => Sql::Real(n.as_f64().unwrap_or(0.0)),
        },
        Value::String(s) => Sql::Text(s.clone()),
        // Nested JSON (arrays/objects stored in a TEXT column) is re-serialized.
        other => Sql::Text(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    fn seeded() -> Store {
        let store = Store::open_in_memory().unwrap();
        store
            .with_mut(|conn| {
                crate::seed::apply_sqlite(conn)?;
                Ok(())
            })
            .unwrap();
        store
    }

    #[test]
    fn dump_contains_seeded_rows() {
        let store = seeded();
        let doc = store.with(dump_sqlite).unwrap();

        assert_eq!(doc["version"], json!(TRANSFER_VERSION));
        let workspaces = doc["tables"]["workspaces"].as_array().unwrap();
        assert_eq!(workspaces.len(), 1);
        assert_eq!(workspaces[0]["id"], json!("ws_default"));
        assert_eq!(
            doc["tables"]["classifications"].as_array().unwrap().len(),
            3
        );
        // Bookkeeping tables must not leak into the transfer document.
        assert!(doc["tables"].get("schema_migrations").is_none());
    }

    /// A dump restored into an empty database reproduces the same rows.
    #[test]
    fn round_trip_restores_rows() {
        let source = seeded();
        let doc = source.with(dump_sqlite).unwrap();

        let target = Store::open_in_memory().unwrap();
        let restored = target
            .with_mut(|conn| restore_sqlite(conn, &doc))
            .unwrap();
        assert!(restored >= 4);

        let after = target.with(dump_sqlite).unwrap();
        assert_eq!(after["tables"]["workspaces"], doc["tables"]["workspaces"]);
        assert_eq!(
            after["tables"]["classifications"],
            doc["tables"]["classifications"]
        );
        assert_eq!(
            after["tables"]["access_grants"],
            doc["tables"]["access_grants"]
        );
    }

    /// Restoring twice must not duplicate rows.
    #[test]
    fn restore_is_idempotent() {
        let store = seeded();
        let doc = store.with(dump_sqlite).unwrap();
        store.with_mut(|conn| restore_sqlite(conn, &doc)).unwrap();

        let count: i64 = store
            .with(|conn| {
                conn.query_row("SELECT count(*) FROM classifications", [], |r| r.get(0))
                    .map_err(crate::map_err)
            })
            .unwrap();
        assert_eq!(count, 3);
    }

    #[test]
    fn rejects_unknown_version() {
        let store = Store::open_in_memory().unwrap();
        let bad = json!({"version": 99, "tables": {}});
        let err = store.with_mut(|conn| restore_sqlite(conn, &bad)).unwrap_err();
        assert!(err.to_string().contains("version"), "got: {err}");
    }
}
