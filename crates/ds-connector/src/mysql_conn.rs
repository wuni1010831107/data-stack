//! MySQL connector (sync driver, blocking).

use ds_core::{DsError, EngineType, Instance, Result, TableType};
use mysql::prelude::*;
use mysql::{Conn, OptsBuilder, Value as MyValue};

use crate::{ColumnInfo, Connector, DatabaseInfo, QueryResult, TableInfo};

pub struct MySqlConnector {
    opts: OptsBuilder,
    engine: EngineType,
}

impl MySqlConnector {
    pub fn new(instance: &Instance) -> Self {
        let engine = instance.engine;
        let port = if instance.port <= 0 {
            engine.default_port().unwrap_or(3306)
        } else {
            instance.port as u16
        };
        let opts = OptsBuilder::new()
            .ip_or_hostname(Some(instance.host.clone()))
            .tcp_port(port)
            .user(Some(instance.username.clone()))
            .pass(Some(instance.password.clone()));
        MySqlConnector { opts, engine }
    }

    fn connect(&self, database: &str) -> Result<Conn> {
        let mut opts = self.opts.clone();
        opts = opts.db_name(Some(database.to_string()));
        Conn::new(opts).map_err(|e| DsError::Connector(format!("mysql connect: {e}")))
    }
}

fn map_err<E: std::fmt::Display>(e: E) -> DsError {
    DsError::Connector(e.to_string())
}

impl Connector for MySqlConnector {
    fn engine(&self) -> EngineType {
        self.engine
    }

    fn ping(&self) -> Result<()> {
        let mut conn = Conn::new(self.opts.clone()).map_err(map_err)?;
        conn.query_drop("SELECT 1").map_err(map_err)
    }

    fn list_databases(&self) -> Result<Vec<DatabaseInfo>> {
        let mut conn = Conn::new(self.opts.clone()).map_err(map_err)?;
        let sql = format!(
            "SELECT SCHEMA_NAME, DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME
             FROM information_schema.SCHEMATA
             WHERE SCHEMA_NAME NOT IN ({})
             ORDER BY SCHEMA_NAME",
            self.engine
                .system_schemas()
                .iter()
                .map(|s| format!("'{}'", s))
                .collect::<Vec<_>>()
                .join(",")
        );
        let rows: Vec<(String, Option<String>, Option<String>)> =
            conn.query(sql).map_err(map_err)?;
        Ok(rows
            .into_iter()
            .map(|(name, charset, collation)| DatabaseInfo {
                name,
                charset: charset.unwrap_or_default(),
                collation: collation.unwrap_or_default(),
            })
            .collect())
    }

    fn sync_schema(&self, database: &str) -> Result<Vec<TableInfo>> {
        let mut conn = self.connect(database)?;

        let tables: Vec<(String, String, Option<String>)> = conn
            .exec(
                "SELECT TABLE_NAME, TABLE_TYPE, TABLE_COMMENT
                 FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME",
                (database,),
            )
            .map_err(map_err)?;

        let columns: Vec<(String, String, String, String, Option<String>, Option<String>, i64)> = conn
            .exec(
                "SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT, COLUMN_COMMENT, ORDINAL_POSITION
                 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME, ORDINAL_POSITION",
                (database,),
            )
            .map_err(map_err)?;

        // Doris/StarRocks do not expose primary keys the way MySQL does; a
        // failure here must not abort the whole sync.
        let pks: Vec<(String, String)> = conn
            .exec(
                "SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE
                 WHERE TABLE_SCHEMA = ? AND CONSTRAINT_NAME = 'PRIMARY'",
                (database,),
            )
            .unwrap_or_default();

        let mut out = Vec::new();
        for (name, ttype, comment) in tables {
            let pk_names: Vec<&str> = pks
                .iter()
                .filter(|(t, _)| *t == name)
                .map(|(_, c)| c.as_str())
                .collect();
            let cols = columns
                .iter()
                .filter(|(t, ..)| *t == name)
                .enumerate()
                .map(|(i, (_, cname, ctype, nullable, default, ccomment, _))| ColumnInfo {
                    name: cname.clone(),
                    data_type: ctype.clone(),
                    nullable: nullable.eq_ignore_ascii_case("YES"),
                    is_primary_key: pk_names.contains(&cname.as_str()),
                    default_value: default.clone(),
                    comment: ccomment.clone().unwrap_or_default(),
                    ordinal: i as i64,
                })
                .collect();

            out.push(TableInfo {
                schema_name: String::new(),
                name,
                table_type: if ttype.to_ascii_uppercase().contains("VIEW") {
                    TableType::View
                } else {
                    TableType::Table
                },
                comment: comment.unwrap_or_default(),
                row_count_estimate: 0,
                columns: cols,
            });
        }
        Ok(out)
    }

    fn query(&self, database: &str, sql: &str, max_rows: usize) -> Result<QueryResult> {
        let mut conn = self.connect(database)?;
        let mut result = conn.query_iter(sql).map_err(map_err)?;

        let columns: Vec<String> = result
            .columns()
            .as_ref()
            .iter()
            .map(|c| c.name_str().to_string())
            .collect();

        if columns.is_empty() {
            // No result set: statement mutated state.
            let affected = result.affected_rows();
            return Ok(QueryResult {
                columns: vec!["affected_rows".into()],
                rows: vec![vec![serde_json::json!(affected)]],
                truncated: false,
            });
        }

        let mut rows_out: Vec<Vec<serde_json::Value>> = Vec::new();
        let mut truncated = false;
        for row in result.by_ref() {
            if rows_out.len() >= max_rows {
                truncated = true;
                break;
            }
            let row = row.map_err(map_err)?;
            let cells = row.unwrap().into_iter().map(my_value_to_json).collect();
            rows_out.push(cells);
        }
        Ok(QueryResult {
            columns,
            rows: rows_out,
            truncated,
        })
    }
}

fn my_value_to_json(v: MyValue) -> serde_json::Value {
    match v {
        MyValue::NULL => serde_json::Value::Null,
        MyValue::Bytes(b) => match String::from_utf8(b) {
            Ok(s) => serde_json::Value::String(s),
            Err(e) => serde_json::json!(format!("<blob {} bytes>", e.as_bytes().len())),
        },
        MyValue::Int(i) => serde_json::json!(i),
        MyValue::UInt(u) => serde_json::json!(u),
        MyValue::Float(f) => serde_json::json!(f),
        MyValue::Double(d) => serde_json::json!(d),
        MyValue::Date(y, mo, d, h, mi, s, us) => {
            if us > 0 {
                serde_json::json!(format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{us:06}"))
            } else {
                serde_json::json!(format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}"))
            }
        }
        MyValue::Time(neg, days, h, mi, s, us) => {
            let sign = if neg { "-" } else { "" };
            let total_h = u32::from(days) * 24 + u32::from(h);
            serde_json::json!(format!("{sign}{total_h:02}:{mi:02}:{s:02}.{us:06}"))
        }
    }
}
