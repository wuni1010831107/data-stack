//! PostgreSQL connector (sync driver, blocking).

use ds_core::{DsError, EngineType, Instance, Result, TableType};
use postgres::types::Type;
use postgres::{Client, NoTls};

use crate::{ColumnInfo, Connector, DatabaseInfo, QueryResult, TableInfo};

pub struct PostgresConnector {
    host: String,
    port: u16,
    user: String,
    password: String,
    database: String,
}

impl PostgresConnector {
    pub fn new(instance: &Instance) -> Self {
        PostgresConnector {
            host: if instance.host.is_empty() {
                "127.0.0.1".into()
            } else {
                instance.host.clone()
            },
            port: if instance.port <= 0 {
                5432
            } else {
                instance.port as u16
            },
            user: instance.username.clone(),
            password: instance.password.clone(),
            database: instance.database.clone(),
        }
    }

    fn connect(&self, database: &str) -> Result<Client> {
        let db = if database.is_empty() {
            self.database.clone()
        } else {
            database.to_string()
        };
        let mut cfg = postgres::Config::new();
        cfg.host(&self.host)
            .port(self.port)
            .user(&self.user)
            .application_name("data-stack");
        if !self.password.is_empty() {
            cfg.password(&self.password);
        }
        if !db.is_empty() {
            cfg.dbname(&db);
        }
        cfg.connect(NoTls)
            .map_err(|e| DsError::Connector(format!("postgres connect: {e}")))
    }
}

fn map_err<E: std::fmt::Display>(e: E) -> DsError {
    DsError::Connector(e.to_string())
}

impl Connector for PostgresConnector {
    fn engine(&self) -> EngineType {
        EngineType::Postgres
    }

    fn ping(&self) -> Result<()> {
        let mut client = self.connect("")?;
        client.simple_query("SELECT 1").map_err(map_err)?;
        Ok(())
    }

    fn list_databases(&self) -> Result<Vec<DatabaseInfo>> {
        let mut client = self.connect("")?;
        let rows = client
            .query(
                "SELECT datname, pg_encoding_to_char(encoding), datcollate FROM pg_database
                 WHERE datistemplate = false AND datallowconn = true ORDER BY datname",
                &[],
            )
            .map_err(map_err)?;
        Ok(rows
            .iter()
            .map(|r| DatabaseInfo {
                name: r.get::<_, String>(0),
                charset: r.get::<_, String>(1),
                collation: r.get::<_, String>(2),
            })
            .collect())
    }

    fn sync_schema(&self, database: &str) -> Result<Vec<TableInfo>> {
        let mut client = self.connect(database)?;

        let tables = client
            .query(
                "SELECT n.nspname, c.relname,
                        CASE c.relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized_view' ELSE 'table' END,
                        COALESCE(obj_description(c.oid, 'pg_class'), ''),
                        GREATEST(c.reltuples::bigint, 0)
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE c.relkind IN ('r','p','v','m')
                   AND n.nspname NOT IN ('pg_catalog','information_schema')
                 ORDER BY n.nspname, c.relname",
                &[],
            )
            .map_err(map_err)?;

        let columns = client
            .query(
                "SELECT n.nspname, c.relname, a.attname,
                        format_type(a.atttypid, a.atttypmod),
                        NOT a.attnotnull,
                        COALESCE(pg_get_expr(d.adbin, d.adrelid), ''),
                        COALESCE(col_description(c.oid, a.attnum), ''),
                        a.attnum,
                        EXISTS (SELECT 1 FROM pg_index i
                                WHERE i.indrelid = c.oid AND i.indisprimary
                                  AND a.attnum = ANY(i.indkey))
                 FROM pg_attribute a
                 JOIN pg_class c ON c.oid = a.attrelid
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
                 WHERE a.attnum > 0 AND NOT a.attisdropped
                   AND n.nspname NOT IN ('pg_catalog','information_schema')
                 ORDER BY n.nspname, c.relname, a.attnum",
                &[],
            )
            .map_err(map_err)?;

        let mut out = Vec::new();
        for t in &tables {
            let schema: String = t.get(0);
            let name: String = t.get(1);
            let kind: String = t.get(2);
            let comment: String = t.get(3);
            let estimate: i64 = t.get(4);

            let cols = columns
                .iter()
                .filter(|c| c.get::<_, String>(0) == schema && c.get::<_, String>(1) == name)
                .map(|c| ColumnInfo {
                    name: c.get(2),
                    data_type: c.get(3),
                    nullable: c.get(4),
                    default_value: Some(c.get::<_, String>(5)).filter(|s| !s.is_empty()),
                    comment: c.get(6),
                    ordinal: c.get::<_, i16>(7) as i64,
                    is_primary_key: c.get(8),
                })
                .collect();

            out.push(TableInfo {
                schema_name: schema,
                name,
                table_type: match kind.as_str() {
                    "view" => TableType::View,
                    "materialized_view" => TableType::MaterializedView,
                    _ => TableType::Table,
                },
                comment,
                row_count_estimate: estimate,
                columns: cols,
            });
        }
        Ok(out)
    }

    fn query(&self, database: &str, sql: &str, max_rows: usize) -> Result<QueryResult> {
        let mut client = self.connect(database)?;
        let trimmed = sql.trim().trim_end_matches(';').trim();

        // Statements without a result set (DML/DDL) are executed as-is.
        let stmt = match client.prepare(trimmed) {
            Ok(s) => s,
            Err(e) => return Err(DsError::Connector(e.to_string())),
        };

        if stmt.columns().is_empty() {
            let affected = client.execute(trimmed, &[]).map_err(map_err)?;
            return Ok(QueryResult {
                columns: vec!["affected_rows".into()],
                rows: vec![vec![serde_json::json!(affected)]],
                truncated: false,
            });
        }

        let types: Vec<Type> = stmt.columns().iter().map(|c| c.type_().clone()).collect();
        let names: Vec<String> = stmt.columns().iter().map(|c| c.name().to_string()).collect();

        // Types that cannot be decoded into JSON natively are cast to text.
        let needs_cast = types.iter().any(|t| !is_native(t));
        let (sql, names) = if needs_cast {
            let projection = names
                .iter()
                .map(|n| format!("_ds_src.\"{}\"::text AS \"{}\"", n.replace('"', "\"\""), n.replace('"', "\"\"")))
                .collect::<Vec<_>>()
                .join(", ");
            (
                format!("SELECT {projection} FROM ({trimmed}) AS _ds_src LIMIT {max_rows}"),
                names.clone(),
            )
        } else {
            (trimmed.to_string(), names.clone())
        };

        let rows = client.query(sql.as_str(), &[]).map_err(map_err)?;
        let mut out = Vec::new();
        let mut truncated = false;
        for row in rows {
            if out.len() >= max_rows {
                truncated = true;
                break;
            }
            let mut cells = Vec::with_capacity(names.len());
            for (i, ty) in types.iter().enumerate() {
                let value = if needs_cast {
                    json_text_cell(&row, i)
                } else {
                    decode_native(&row, i, ty)
                };
                cells.push(value);
            }
            out.push(cells);
        }
        Ok(QueryResult {
            columns: names,
            rows: out,
            truncated,
        })
    }
}

fn is_native(ty: &Type) -> bool {
    matches!(
        *ty,
        Type::BOOL
            | Type::INT2
            | Type::INT4
            | Type::INT8
            | Type::FLOAT4
            | Type::FLOAT8
            | Type::TEXT
            | Type::VARCHAR
            | Type::BPCHAR
            | Type::NAME
            | Type::UNKNOWN
    )
}

fn json_text_cell(row: &postgres::Row, idx: usize) -> serde_json::Value {
    match row.try_get::<_, Option<String>>(idx) {
        Ok(Some(s)) => serde_json::Value::String(s),
        Ok(None) => serde_json::Value::Null,
        Err(_) => serde_json::Value::Null,
    }
}

fn decode_native(row: &postgres::Row, idx: usize, ty: &Type) -> serde_json::Value {
    match *ty {
        Type::BOOL => row
            .try_get::<_, Option<bool>>(idx)
            .ok()
            .flatten()
            .map(serde_json::Value::Bool)
            .unwrap_or(serde_json::Value::Null),
        Type::INT2 => row
            .try_get::<_, Option<i16>>(idx)
            .ok()
            .flatten()
            .map(|v| serde_json::json!(v))
            .unwrap_or(serde_json::Value::Null),
        Type::INT4 => row
            .try_get::<_, Option<i32>>(idx)
            .ok()
            .flatten()
            .map(|v| serde_json::json!(v))
            .unwrap_or(serde_json::Value::Null),
        Type::INT8 => row
            .try_get::<_, Option<i64>>(idx)
            .ok()
            .flatten()
            .map(|v| serde_json::json!(v))
            .unwrap_or(serde_json::Value::Null),
        Type::FLOAT4 => row
            .try_get::<_, Option<f32>>(idx)
            .ok()
            .flatten()
            .map(|v| serde_json::json!(v))
            .unwrap_or(serde_json::Value::Null),
        Type::FLOAT8 => row
            .try_get::<_, Option<f64>>(idx)
            .ok()
            .flatten()
            .map(|v| serde_json::json!(v))
            .unwrap_or(serde_json::Value::Null),
        _ => match row.try_get::<_, Option<String>>(idx) {
            Ok(Some(s)) => serde_json::Value::String(s),
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::Null,
        },
    }
}
