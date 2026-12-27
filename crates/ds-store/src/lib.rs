//! SQLite persistence for the data-stack platform.
//!
//! Every entity carries a `workspace_id` so all queries are tenant-scoped.

pub mod auth_repo;
pub mod catalog;
pub mod governance;
pub mod instances;
pub mod migrations;
pub mod seed;
pub mod semantic;
pub mod transfer;
pub mod workspaces;

use ds_core::{DsError, Result};
use rusqlite::Connection;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Shared handle around a single SQLite connection.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    /// Open (or create) a store at `path`. Use `":memory:"` for tests.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path.as_ref()).map_err(|e| DsError::Db(e.to_string()))?;
        Self::from_conn(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(|e| DsError::Db(e.to_string()))?;
        Self::from_conn(conn)
    }

    fn from_conn(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL").ok();
        conn.pragma_update(None, "foreign_keys", "ON").ok();
        let store = Store {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.migrate()?;
        Ok(store)
    }

    /// Run the idempotent schema migration.
    fn migrate(&self) -> Result<()> {
        let mut conn = self.lock()?;
        migrations::run(&mut *conn, Dialect::Sqlite).map_err(|e| match e {
            DsError::Db(msg) => DsError::Db(format!("migrate: {msg}")),
            other => other,
        })?;
        Ok(())
    }

    pub(crate) fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|e| DsError::Db(format!("mutex poisoned: {e}")))
    }

    /// Execute a closure with the raw connection (used by repositories).
    pub(crate) fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self.lock()?;
        f(&conn)
    }

    /// Execute a closure that needs a mutable connection, e.g. to own a
    /// transaction while restoring a data transfer document.
    #[cfg(test)]
    pub(crate) fn with_mut<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        let mut conn = self.lock()?;
        f(&mut conn)
    }

    /// Re-run the migration runner and report what changed. `Store::open`
    /// already migrates; this exposes the outcome so the CLI can print it.
    pub fn migrate_report(&self) -> Result<migrations::MigrationReport> {
        let mut conn = self.lock()?;
        migrations::run(&mut *conn, Dialect::Sqlite)
    }

    /// Apply `db/sqlite/data.sql`. Idempotent.
    pub fn seed(&self) -> Result<()> {
        let mut conn = self.lock()?;
        seed::apply_sqlite(&mut conn)
    }

    /// Export every table as a dialect-neutral JSON document (see [`transfer`]).
    pub fn export_json(&self) -> Result<serde_json::Value> {
        let conn = self.lock()?;
        transfer::dump_sqlite(&conn)
    }

    /// Restore a document produced by [`Store::export_json`]. Idempotent.
    pub fn import_json(&self, doc: &serde_json::Value) -> Result<usize> {
        let mut conn = self.lock()?;
        transfer::restore_sqlite(&mut conn, doc)
    }
}

/// Dialect-neutral DDL lives in dedicated SQL files so that both the SQLite
/// (development / test) and PostgreSQL (production) backends are reviewable
/// and versionable outside of Rust source.
pub const SCHEMA_SQLITE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../db/sqlite/schema.sql"
));

/// PostgreSQL dialect DDL, mirroring `db/sqlite/schema.sql` one-to-one.
pub const SCHEMA_POSTGRESQL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../db/postgresql/schema.sql"
));

/// Which SQL dialect a database speaks. Development and test run on SQLite;
/// production runs on PostgreSQL. Both share the migration runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Sqlite,
    Postgresql,
}

impl Dialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Dialect::Sqlite => "sqlite",
            Dialect::Postgresql => "postgresql",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sqlite" | "sqlite3" => Some(Dialect::Sqlite),
            "postgres" | "postgresql" | "pg" => Some(Dialect::Postgresql),
            _ => None,
        }
    }
}

/// Current UTC timestamp in RFC3339 with a trailing `Z`.
pub fn now() -> String {
    // Avoid a chrono dependency: use the system clock and format manually.
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    format_utc(secs)
}

/// Convert unix seconds to `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Howard Hinnant's days-from-civil inverse.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as i64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub(crate) fn bool_to_i64(b: bool) -> i64 {
    if b {
        1
    } else {
        0
    }
}

pub(crate) fn i64_to_bool(v: i64) -> bool {
    v != 0
}

pub(crate) fn map_err<E: std::fmt::Display>(e: E) -> DsError {
    DsError::Db(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_formatting() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_utc(1_709_164_800), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn store_migrates() {
        let store = Store::open_in_memory().unwrap();
        let count: i64 = store
            .with(|c| {
                c.query_row("SELECT count(*) FROM sqlite_master WHERE type='table'", [], |r| {
                    r.get(0)
                })
                .map_err(map_err)
            })
            .unwrap();
        assert!(count >= 12);
    }
}
