//! Query policy: statement classification, read-only guards and result masking.
//!
//! This is a deliberately small, dependency-free SQL analyser. It is not a full
//! parser: it recognises the leading keyword of every statement in a script and
//! rejects anything that could mutate state when the caller is not cleared for
//! writes.

use crate::types::*;

/// Words that make a statement read-only.
const READ_KEYWORDS: &[&str] = &["select", "show", "describe", "desc", "explain", "with", "table", "values"];

/// Statements that change schema.
const DDL_KEYWORDS: &[&str] = &[
    "create", "alter", "drop", "truncate", "rename", "comment", "grant", "revoke",
];

/// Statements that change data.
const WRITE_KEYWORDS: &[&str] = &["insert", "update", "delete", "merge", "replace", "upsert", "copy", "load"];

/// Classify a single SQL statement by its leading keyword.
pub fn classify_statement(sql: &str) -> StatementKind {
    let stripped = strip_leading_comments(sql);
    let first = stripped
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(|c: char| !c.is_alphanumeric())
        .to_ascii_lowercase();
    if first.is_empty() {
        return StatementKind::Unknown;
    }
    if READ_KEYWORDS.contains(&first.as_str()) {
        // `WITH ... INSERT` is a write in disguise.
        let lower = stripped.to_ascii_lowercase();
        if first == "with"
            && WRITE_KEYWORDS
                .iter()
                .any(|w| contains_word(&lower, w))
        {
            return StatementKind::Write;
        }
        return StatementKind::Read;
    }
    if DDL_KEYWORDS.contains(&first.as_str()) {
        return StatementKind::Ddl;
    }
    if WRITE_KEYWORDS.contains(&first.as_str()) {
        return StatementKind::Write;
    }
    StatementKind::Unknown
}

/// Split a script into statements on `;` while respecting single/double quotes.
pub fn split_statements(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' if !in_double => {
                in_single = !in_single;
                current.push(c);
            }
            '"' if !in_single => {
                in_double = !in_double;
                current.push(c);
            }
            ';' if !in_single && !in_double => {
                let trimmed = current.trim().to_string();
                if !trimmed.is_empty() {
                    out.push(trimmed);
                }
                current.clear();
            }
            _ => current.push(c),
        }
    }
    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() {
        out.push(trimmed);
    }
    out
}

/// True when the script contains only read statements (and at least one).
pub fn is_read_only_script(sql: &str) -> bool {
    let statements = split_statements(sql);
    !statements.is_empty()
        && statements
            .iter()
            .all(|s| classify_statement(s) == StatementKind::Read)
}

/// The most severe kind present in the script.
pub fn script_kind(sql: &str) -> StatementKind {
    let statements = split_statements(sql);
    if statements.is_empty() {
        return StatementKind::Unknown;
    }
    let mut worst = StatementKind::Read;
    for s in &statements {
        match classify_statement(s) {
            StatementKind::Unknown => return StatementKind::Unknown,
            StatementKind::Ddl => worst = StatementKind::Ddl,
            StatementKind::Write if worst != StatementKind::Ddl => worst = StatementKind::Write,
            _ => {}
        }
    }
    worst
}

/// Reject statements that can escape the sandbox even for read-only callers.
pub fn dangerous_reason(sql: &str) -> Option<String> {
    let lower = sql.to_ascii_lowercase();
    for (needle, reason) in [
        ("into outfile", "SELECT ... INTO OUTFILE is not allowed"),
        ("into dumpfile", "SELECT ... INTO DUMPFILE is not allowed"),
        ("load_file(", "LOAD_FILE() is not allowed"),
        ("pg_read_file", "pg_read_file() is not allowed"),
        ("pg_ls_dir", "pg_ls_dir() is not allowed"),
        ("lo_import", "lo_import() is not allowed"),
        ("dblink", "dblink is not allowed"),
        ("attach database", "ATTACH DATABASE is not allowed"),
        ("pragma writable_schema", "PRAGMA writable_schema is not allowed"),
    ] {
        if lower.contains(needle) {
            return Some(reason.to_string());
        }
    }
    None
}

/// Ensure at most `max_rows` are returned by appending a LIMIT when absent.
///
/// We ask for one extra row so the executor can tell whether the result was
/// truncated; the caller drops the extra row.
pub fn enforce_limit(sql: &str, max_rows: usize) -> String {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains(" limit ") || lower.ends_with(" limit") {
        return trimmed.to_string();
    }
    if classify_statement(trimmed) == StatementKind::Read {
        format!("{trimmed} LIMIT {}", max_rows.saturating_add(1))
    } else {
        trimmed.to_string()
    }
}

/// Apply column masks to a result set.
///
/// `masks` maps lower-cased column name -> strategy. Only the first `limit`
/// rows are touched, matching the executor's own row cap.
pub fn mask_rows(
    columns: &[String],
    rows: &mut [Vec<serde_json::Value>],
    masks: &std::collections::BTreeMap<String, MaskStrategy>,
) -> Vec<String> {
    let mut masked = Vec::new();
    for (idx, col) in columns.iter().enumerate() {
        if let Some(strategy) = masks.get(&col.to_ascii_lowercase()) {
            masked.push(col.clone());
            for row in rows.iter_mut() {
                if let Some(cell) = row.get_mut(idx) {
                    *cell = mask_value(cell, *strategy);
                }
            }
        }
    }
    masked
}

fn mask_value(value: &serde_json::Value, strategy: MaskStrategy) -> serde_json::Value {
    match value {
        serde_json::Value::Null => serde_json::Value::Null,
        serde_json::Value::String(s) => serde_json::Value::String(strategy.apply(s)),
        serde_json::Value::Number(n) => serde_json::Value::String(strategy.apply(&n.to_string())),
        serde_json::Value::Bool(b) => serde_json::Value::String(strategy.apply(&b.to_string())),
        other => serde_json::Value::String(strategy.apply(&other.to_string())),
    }
}

fn strip_leading_comments(sql: &str) -> &str {
    let mut s = sql.trim_start();
    loop {
        if let Some(rest) = s.strip_prefix("--") {
            match rest.find('\n') {
                Some(i) => s = rest[i + 1..].trim_start(),
                None => return "",
            }
        } else if let Some(rest) = s.strip_prefix("/*") {
            match rest.find("*/") {
                Some(i) => s = rest[i + 2..].trim_start(),
                None => return "",
            }
        } else {
            return s;
        }
    }
}

fn contains_word(haystack: &str, word: &str) -> bool {
    haystack
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|w| w == word)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn classify_basic() {
        assert_eq!(classify_statement("SELECT 1"), StatementKind::Read);
        assert_eq!(classify_statement("  -- c\n select * from t"), StatementKind::Read);
        assert_eq!(classify_statement("/* x */ UPDATE t SET a=1"), StatementKind::Write);
        assert_eq!(classify_statement("CREATE TABLE t(a int)"), StatementKind::Ddl);
        assert_eq!(classify_statement("DROP TABLE t"), StatementKind::Ddl);
        assert_eq!(classify_statement("  "), StatementKind::Unknown);
        assert_eq!(classify_statement("EXPLAIN SELECT 1"), StatementKind::Read);
    }

    #[test]
    fn with_insert_is_write() {
        assert_eq!(
            classify_statement("WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x"),
            StatementKind::Write
        );
        assert_eq!(
            classify_statement("WITH x AS (SELECT 1) SELECT * FROM x"),
            StatementKind::Read
        );
    }

    #[test]
    fn split_respects_quotes() {
        let parts = split_statements("SELECT ';' AS a; SELECT 2;");
        assert_eq!(parts.len(), 2);
        assert!(parts[0].contains("';'"));
    }

    #[test]
    fn script_guard() {
        assert!(is_read_only_script("SELECT 1; SELECT 2"));
        assert!(!is_read_only_script("SELECT 1; DELETE FROM t"));
        assert_eq!(script_kind("SELECT 1; DROP TABLE t"), StatementKind::Ddl);
        assert_eq!(script_kind("SELECT 1; INSERT INTO t VALUES(1)"), StatementKind::Write);
    }

    #[test]
    fn dangerous() {
        assert!(dangerous_reason("SELECT * FROM t INTO OUTFILE '/tmp/x'").is_some());
        assert!(dangerous_reason("SELECT load_file('/etc/passwd')").is_some());
        assert!(dangerous_reason("SELECT * FROM t").is_none());
    }

    #[test]
    fn limit_injection() {
        assert_eq!(enforce_limit("SELECT * FROM t", 10), "SELECT * FROM t LIMIT 11");
        assert_eq!(enforce_limit("SELECT * FROM t LIMIT 5;", 10), "SELECT * FROM t LIMIT 5");
        assert_eq!(enforce_limit("DELETE FROM t", 10), "DELETE FROM t");
    }

    #[test]
    fn masking() {
        let columns = vec!["id".to_string(), "phone".to_string()];
        let mut rows = vec![vec![
            serde_json::json!(1),
            serde_json::json!("13800138000"),
        ]];
        let mut masks = BTreeMap::new();
        masks.insert("phone".to_string(), MaskStrategy::Last4);
        let masked = mask_rows(&columns, &mut rows, &masks);
        assert_eq!(masked, vec!["phone".to_string()]);
        assert_eq!(rows[0][0], serde_json::json!(1));
        assert_eq!(rows[0][1], serde_json::json!("*******8000"));
    }
}
