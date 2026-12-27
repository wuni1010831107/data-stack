//! Demo connector: a deterministic in-memory dataset used for tests and for the
//! `demo` engine type. It exercises the same code path as a real driver,
//! including projection and aggregate evaluation, so masking and metrics can be
//! verified without a live database.
//!
//! Supported SQL subset: `SELECT [* | col | agg(col) [AS alias], ...] FROM <table>`.
//! `WHERE` / `GROUP BY` / `ORDER BY` are ignored — this engine is for demos only.

use ds_core::{DsError, EngineType, Instance, Result, TableType};

use crate::{ColumnInfo, Connector, DatabaseInfo, QueryResult, TableInfo};

pub struct DemoConnector {
    name: String,
}

impl DemoConnector {
    pub fn new(instance: &Instance) -> Self {
        DemoConnector {
            name: if instance.database.is_empty() {
                "demo".to_string()
            } else {
                instance.database.clone()
            },
        }
    }
}

/// Fixed dataset: orders + users, enough to show classification, masking and
/// semantic modelling end to end.
const DEMO_TABLES: &[(&str, &[(&str, &str, bool, bool)])] = &[
    (
        "users",
        &[
            ("id", "integer", false, true),
            ("name", "text", false, false),
            ("phone", "text", true, false),
            ("email", "text", true, false),
            ("created_at", "timestamp", false, false),
        ],
    ),
    (
        "orders",
        &[
            ("id", "integer", false, true),
            ("user_id", "integer", false, false),
            ("amount", "numeric", false, false),
            ("status", "text", false, false),
            ("paid_at", "timestamp", true, false),
        ],
    ),
];

fn users_rows() -> Vec<Vec<serde_json::Value>> {
    vec![
        vec![
            serde_json::json!(1),
            serde_json::json!("张三"),
            serde_json::json!("13800138000"),
            serde_json::json!("zhangsan@example.com"),
            serde_json::json!("2024-01-05T09:00:00Z"),
        ],
        vec![
            serde_json::json!(2),
            serde_json::json!("李四"),
            serde_json::json!("13900139000"),
            serde_json::json!("lisi@example.com"),
            serde_json::json!("2024-02-11T10:30:00Z"),
        ],
        vec![
            serde_json::json!(3),
            serde_json::json!("王五"),
            serde_json::json!("13700137000"),
            serde_json::json!("wangwu@example.com"),
            serde_json::json!("2024-03-02T14:15:00Z"),
        ],
    ]
}

fn orders_rows() -> Vec<Vec<serde_json::Value>> {
    vec![
        vec![
            serde_json::json!(101),
            serde_json::json!(1),
            serde_json::json!(199.5),
            serde_json::json!("paid"),
            serde_json::json!("2024-01-06T08:00:00Z"),
        ],
        vec![
            serde_json::json!(102),
            serde_json::json!(2),
            serde_json::json!(88.0),
            serde_json::json!("paid"),
            serde_json::json!("2024-02-12T09:20:00Z"),
        ],
        vec![
            serde_json::json!(103),
            serde_json::json!(1),
            serde_json::json!(12.75),
            serde_json::json!("refunded"),
            serde_json::Value::Null,
        ],
    ]
}

fn table_columns(name: &str) -> Vec<String> {
    DEMO_TABLES
        .iter()
        .find(|(t, _)| *t == name)
        .map(|(_, cols)| cols.iter().map(|(n, ..)| n.to_string()).collect())
        .unwrap_or_default()
}

fn table_rows(name: &str) -> Vec<Vec<serde_json::Value>> {
    match name {
        "users" => users_rows(),
        "orders" => orders_rows(),
        _ => Vec::new(),
    }
}

/// One projection item: either a plain column or an aggregate call.
#[derive(Debug, Clone)]
struct SelectItem {
    column: String,
    aggregate: Option<String>,
    alias: String,
}

fn parse_select(sql: &str) -> Option<(Vec<SelectItem>, String)> {
    let lower = sql.to_ascii_lowercase();
    let select_at = lower.find("select")?;
    let from_at = lower.find(" from ")?;
    if from_at <= select_at {
        return None;
    }
    let select_list = sql[select_at + 6..from_at].trim();

    let after_from = &sql[from_at + 6..];
    let first_token = after_from
        .split_whitespace()
        .next()?
        .trim_matches(|c: char| c == '"' || c == '`' || c == ';' || c == ',')
        .trim_end_matches(';');
    // Tolerate schema-qualified names: `"public"."orders"` -> `orders`.
    let table = first_token
        .rsplit('.')
        .next()
        .unwrap_or(first_token)
        .trim_matches(|c: char| c == '"' || c == '`')
        .to_ascii_lowercase();

    let mut items = Vec::new();
    for raw in split_projection(select_list) {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        // alias: `<expr> AS <alias>`
        let (expr, alias) = match split_as(item) {
            Some((e, a)) => (e.trim().to_string(), a.trim().to_string()),
            None => (item.to_string(), default_alias(item)),
        };
        let expr_lower = expr.to_ascii_lowercase();
        if let Some(open) = expr_lower.find('(') {
            if expr_lower.ends_with(')') {
                let func = expr_lower[..open].trim().to_string();
                let arg = expr[open + 1..expr.len() - 1].trim().trim_matches('"').to_string();
                items.push(SelectItem {
                    column: arg,
                    aggregate: Some(func),
                    alias,
                });
                continue;
            }
        }
        items.push(SelectItem {
            column: expr.trim_matches('"').trim_matches('`').to_string(),
            aggregate: None,
            alias,
        });
    }
    Some((items, table))
}

fn split_projection(list: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut current = String::new();
    for c in list.chars() {
        match c {
            '(' => {
                depth += 1;
                current.push(c);
            }
            ')' => {
                depth -= 1;
                current.push(c);
            }
            ',' if depth == 0 => {
                out.push(current.clone());
                current.clear();
            }
            _ => current.push(c),
        }
    }
    out.push(current);
    out
}

fn split_as(item: &str) -> Option<(&str, &str)> {
    let lower = item.to_ascii_lowercase();
    let idx = lower.rfind(" as ")?;
    Some((&item[..idx], &item[idx + 4..]))
}

fn default_alias(item: &str) -> String {
    let trimmed = item.trim();
    if let Some(open) = trimmed.find('(') {
        // e.g. SUM(amount) -> sum
        return trimmed[..open].trim().to_ascii_lowercase();
    }
    trimmed.trim_matches('"').trim_matches('`').to_string()
}

fn column_index(table: &str, column: &str) -> Option<usize> {
    table_columns(table)
        .iter()
        .position(|c| c.eq_ignore_ascii_case(column))
}

fn numeric(v: &serde_json::Value) -> Option<f64> {
    match v {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.parse::<f64>().ok(),
        _ => None,
    }
}

fn aggregate(func: &str, values: &[&serde_json::Value]) -> serde_json::Value {
    match func {
        "count" => serde_json::json!(values.len() as i64),
        "sum" => {
            let sum: f64 = values.iter().filter_map(|v| numeric(v)).sum();
            round_json(sum)
        }
        "avg" => {
            let nums: Vec<f64> = values.iter().filter_map(|v| numeric(v)).collect();
            if nums.is_empty() {
                serde_json::Value::Null
            } else {
                let avg = nums.iter().sum::<f64>() / nums.len() as f64;
                round_json(avg)
            }
        }
        "min" => values
            .iter()
            .filter_map(|v| numeric(v))
            .fold(None, |acc: Option<f64>, v| {
                Some(match acc {
                    Some(a) => a.min(v),
                    None => v,
                })
            })
            .map(round_json)
            .unwrap_or(serde_json::Value::Null),
        "max" => values
            .iter()
            .filter_map(|v| numeric(v))
            .fold(None, |acc: Option<f64>, v| {
                Some(match acc {
                    Some(a) => a.max(v),
                    None => v,
                })
            })
            .map(round_json)
            .unwrap_or(serde_json::Value::Null),
        _ => serde_json::Value::Null,
    }
}

fn round_json(v: f64) -> serde_json::Value {
    let rounded = (v * 1_000_000.0).round() / 1_000_000.0;
    if rounded.fract() == 0.0 && rounded.abs() < i64::MAX as f64 {
        serde_json::json!(rounded as i64)
    } else {
        serde_json::json!(rounded)
    }
}

impl Connector for DemoConnector {
    fn engine(&self) -> EngineType {
        EngineType::Demo
    }

    fn ping(&self) -> Result<()> {
        Ok(())
    }

    fn list_databases(&self) -> Result<Vec<DatabaseInfo>> {
        Ok(vec![DatabaseInfo {
            name: self.name.clone(),
            charset: "UTF-8".into(),
            collation: "BINARY".into(),
        }])
    }

    fn sync_schema(&self, _database: &str) -> Result<Vec<TableInfo>> {
        Ok(DEMO_TABLES
            .iter()
            .map(|(table, cols)| TableInfo {
                schema_name: "public".into(),
                name: table.to_string(),
                table_type: TableType::Table,
                comment: format!("demo table {table}"),
                row_count_estimate: table_rows(table).len() as i64,
                columns: cols
                    .iter()
                    .enumerate()
                    .map(|(i, (name, dtype, nullable, pk))| ColumnInfo {
                        name: name.to_string(),
                        data_type: dtype.to_string(),
                        nullable: *nullable,
                        is_primary_key: *pk,
                        default_value: None,
                        comment: String::new(),
                        ordinal: i as i64,
                    })
                    .collect(),
            })
            .collect())
    }

    fn query(&self, _database: &str, sql: &str, max_rows: usize) -> Result<QueryResult> {
        let lowered = sql.trim().to_ascii_lowercase();
        if !lowered.starts_with("select") {
            return Err(DsError::Unsupported(
                "demo engine only supports SELECT statements".into(),
            ));
        }

        let Some((items, table)) = parse_select(sql) else {
            return Err(DsError::Invalid(
                "demo engine expects `SELECT ... FROM <table>`".into(),
            ));
        };
        let available = table_columns(&table);
        if available.is_empty() {
            return Err(DsError::NotFound(format!("demo table `{table}`")));
        }
        let rows = table_rows(&table);

        // `SELECT *` expands to every column of the table.
        let items: Vec<SelectItem> = if items.len() == 1 && items[0].column.trim() == "*" {
            available
                .iter()
                .map(|c| SelectItem {
                    column: c.clone(),
                    aggregate: None,
                    alias: c.clone(),
                })
                .collect()
        } else {
            items
        };

        for item in &items {
            if item.aggregate.is_none()
                && item.column != "*"
                && column_index(&table, &item.column).is_none()
            {
                return Err(DsError::Invalid(format!(
                    "demo table `{table}` has no column `{}`",
                    item.column
                )));
            }
        }

        let has_aggregate = items.iter().any(|i| i.aggregate.is_some());
        let columns: Vec<String> = items.iter().map(|i| i.alias.clone()).collect();

        let out_rows: Vec<Vec<serde_json::Value>> = if has_aggregate {
            let mut row = Vec::with_capacity(items.len());
            for item in &items {
                let func = item.aggregate.clone().unwrap_or_else(|| "count".into());
                if item.column == "*" {
                    row.push(serde_json::json!(rows.len() as i64));
                    continue;
                }
                let Some(idx) = column_index(&table, &item.column) else {
                    return Err(DsError::Invalid(format!(
                        "demo table `{table}` has no column `{}`",
                        item.column
                    )));
                };
                let values: Vec<&serde_json::Value> = rows
                    .iter()
                    .filter_map(|r| r.get(idx))
                    .filter(|v| !v.is_null())
                    .collect();
                row.push(aggregate(&func, &values));
            }
            vec![row]
        } else {
            rows.iter()
                .map(|r| {
                    items
                        .iter()
                        .map(|i| {
                            column_index(&table, &i.column)
                                .and_then(|idx| r.get(idx).cloned())
                                .unwrap_or(serde_json::Value::Null)
                        })
                        .collect()
                })
                .collect()
        };

        let truncated = out_rows.len() > max_rows;
        Ok(QueryResult {
            columns,
            rows: out_rows.into_iter().take(max_rows).collect(),
            truncated,
        })
    }
}
