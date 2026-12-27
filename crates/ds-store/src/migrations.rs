//! Schema migration runner shared by the SQLite (development/test) and
//! PostgreSQL (production) backends.
//!
//! Migration sources, in order:
//!   1. `db/<dialect>/schema.sql` — the baseline DDL, recorded as version `0001`
//!   2. `db/migrations/<dialect>/NNNN_slug.sql` — incremental migrations
//!
//! Applied versions are tracked in a `schema_migrations` table, so opening an
//! already-migrated database applies nothing. The baseline is written with
//! `IF NOT EXISTS` guards, which means a database created before versioning
//! existed heals itself on the next open.

use crate::Dialect;
use ds_core::{DsError, Result};
use rusqlite::params;

include!(concat!(env!("OUT_DIR"), "/migrations.rs"));

/// One migration unit: a version, a human-readable name, and its SQL.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub version: &'static str,
    pub name: &'static str,
    pub sql: &'static str,
}

/// Outcome of a migration run.
#[derive(Debug, Default)]
pub struct MigrationReport {
    /// Versions applied by this run, in order.
    pub applied: Vec<String>,
    /// Versions that were already recorded and therefore skipped.
    pub skipped: Vec<String>,
}

impl MigrationReport {
    pub fn has_pending(&self) -> bool {
        !self.applied.is_empty()
    }
}

/// The ordered migration list for one dialect, baseline first.
pub fn migrations(dialect: Dialect) -> Vec<Migration> {
    let (baseline, rest) = match dialect {
        Dialect::Sqlite => (crate::SCHEMA_SQLITE, MIGRATIONS_SQLITE),
        Dialect::Postgresql => (crate::SCHEMA_POSTGRESQL, MIGRATIONS_POSTGRESQL),
    };

    let mut out = Vec::with_capacity(rest.len() + 1);
    out.push(Migration {
        version: "0001",
        name: "baseline",
        sql: baseline,
    });
    for (version, name, sql) in rest {
        out.push(Migration {
            version,
            name,
            sql,
        });
    }
    out.sort_by(|a, b| a.version.cmp(b.version));
    out
}

/// A target that can apply SQL and remember which versions it applied.
pub trait MigrationSink {
    fn ensure_migration_table(&mut self) -> Result<()>;
    fn applied_versions(&mut self) -> Result<Vec<String>>;
    fn apply(&mut self, migration: &Migration) -> Result<()>;
}

/// Apply every pending migration for `dialect`, in version order.
pub fn run(sink: &mut dyn MigrationSink, dialect: Dialect) -> Result<MigrationReport> {
    sink.ensure_migration_table()?;
    let already = sink.applied_versions()?;
    let mut report = MigrationReport::default();

    for migration in migrations(dialect) {
        if already.iter().any(|v| v == migration.version) {
            report.skipped.push(migration.version.to_string());
            continue;
        }
        validate(&migration)?;
        sink.apply(&migration)?;
        report.applied.push(migration.version.to_string());
    }

    Ok(report)
}

/// Connect to PostgreSQL by URL and apply every pending migration.
///
/// This is the production entry point: `ds migrate --url postgres://...`.
/// `TLS` is negotiated by the `postgres` crate itself (NoTls below means the
/// connection must be plain or tunnel-terminated; TLS support is a follow-up).
pub fn migrate_postgres_url(url: &str) -> Result<MigrationReport> {
    let mut client = postgres::Client::connect(url, postgres::NoTls)
        .map_err(|e| DsError::Db(format!("connect postgres: {e}")))?;
    run(&mut client, Dialect::Postgresql)
}

/// Seed a PostgreSQL database by URL. Idempotent.
pub fn seed_postgres_url(url: &str) -> Result<()> {
    let mut client = postgres::Client::connect(url, postgres::NoTls)
        .map_err(|e| DsError::Db(format!("connect postgres: {e}")))?;
    crate::seed::apply_postgres(&mut client)
}

/// Migration SQL is executed inside a transaction owned by the runner, so a
/// file that opens its own transaction would silently break atomicity.
fn validate(migration: &Migration) -> Result<()> {
    for raw in migration.sql.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("--") {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        for keyword in ["BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT"] {
            if upper == keyword
                || upper.starts_with(&format!("{keyword} "))
                || upper.starts_with(&format!("{keyword};"))
            {
                return Err(DsError::Db(format!(
                    "migration {} ({}) contains a transaction statement ({keyword}); \
                     the migration runner owns the transaction",
                    migration.version, migration.name
                )));
            }
        }
    }
    Ok(())
}

const CREATE_MIGRATION_TABLE: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
)";

/// SQLite / rusqlite implementation.
impl MigrationSink for rusqlite::Connection {
    fn ensure_migration_table(&mut self) -> Result<()> {
        self.execute_batch(CREATE_MIGRATION_TABLE)
            .map_err(|e| DsError::Db(format!("create schema_migrations: {e}")))
    }

    fn applied_versions(&mut self) -> Result<Vec<String>> {
        let mut stmt = self
            .prepare("SELECT version FROM schema_migrations ORDER BY version")
            .map_err(|e| DsError::Db(format!("read schema_migrations: {e}")))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| DsError::Db(format!("read schema_migrations: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| DsError::Db(format!("read schema_migrations: {e}")))?);
        }
        Ok(out)
    }

    fn apply(&mut self, migration: &Migration) -> Result<()> {
        // One transaction per migration: either the DDL lands together with its
        // version row, or neither does.
        let tx = self
            .transaction()
            .map_err(|e| DsError::Db(format!("begin {}: {e}", migration.version)))?;
        tx.execute_batch(migration.sql)
            .map_err(|e| DsError::Db(format!("migration {}: {e}", migration.version)))?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
            params![migration.version, migration.name, crate::now()],
        )
        .map_err(|e| DsError::Db(format!("record {}: {e}", migration.version)))?;
        tx.commit()
            .map_err(|e| DsError::Db(format!("commit {}: {e}", migration.version)))
    }
}

/// PostgreSQL implementation. Same SQL, same ordering, same bookkeeping; the
/// production backend reuses the runner unchanged.
impl MigrationSink for postgres::Client {
    fn ensure_migration_table(&mut self) -> Result<()> {
        self.batch_execute(CREATE_MIGRATION_TABLE)
            .map_err(|e| DsError::Db(format!("create schema_migrations: {e}")))
    }

    fn applied_versions(&mut self) -> Result<Vec<String>> {
        let rows = self
            .query("SELECT version FROM schema_migrations ORDER BY version", &[])
            .map_err(|e| DsError::Db(format!("read schema_migrations: {e}")))?;
        Ok(rows.iter().map(|row| row.get::<_, String>(0)).collect())
    }

    fn apply(&mut self, migration: &Migration) -> Result<()> {
        let mut tx = self
            .transaction()
            .map_err(|e| DsError::Db(format!("begin {}: {e}", migration.version)))?;
        tx.batch_execute(migration.sql)
            .map_err(|e| DsError::Db(format!("migration {}: {e}", migration.version)))?;

        let version: &str = migration.version;
        let name: &str = migration.name;
        let applied_at = crate::now();
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES ($1, $2, $3)",
            &[&version, &name, &applied_at],
        )
        .map_err(|e| DsError::Db(format!("record {}: {e}", migration.version)))?;
        tx.commit()
            .map_err(|e| DsError::Db(format!("commit {}: {e}", migration.version)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    /// A fresh SQLite database gets every migration, baseline first.
    #[test]
    fn applies_all_migrations_in_version_order() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        let report = run(&mut conn, Dialect::Sqlite).unwrap();

        let expected: Vec<String> = migrations(Dialect::Sqlite)
            .iter()
            .map(|m| m.version.to_string())
            .collect();
        assert_eq!(report.applied, expected);
        assert!(report.skipped.is_empty());
        assert_eq!(report.applied.first().map(String::as_str), Some("0001"));
    }

    /// Re-running an already-migrated database applies nothing.
    #[test]
    fn second_run_is_a_noop() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        run(&mut conn, Dialect::Sqlite).unwrap();

        let report = run(&mut conn, Dialect::Sqlite).unwrap();
        assert!(
            report.applied.is_empty(),
            "re-run applied {:?}",
            report.applied
        );
        assert_eq!(
            report.skipped.len(),
            migrations(Dialect::Sqlite).len(),
            "every version should be skipped on re-run"
        );
    }

    /// Versions land in schema_migrations, one row per migration.
    #[test]
    fn records_applied_versions() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        run(&mut conn, Dialect::Sqlite).unwrap();

        let recorded = &mut conn as &mut dyn MigrationSink;
        let versions = recorded.applied_versions().unwrap();
        let expected: Vec<String> = migrations(Dialect::Sqlite)
            .iter()
            .map(|m| m.version.to_string())
            .collect();
        assert_eq!(versions, expected);
    }

    /// A migration must not own its transaction — the runner does.
    #[test]
    fn rejects_transaction_statements() {
        let bad = Migration {
            version: "9999",
            name: "bad",
            sql: "BEGIN;\nCREATE TABLE t (id TEXT);\nCOMMIT;",
        };
        let err = validate(&bad).unwrap_err();
        assert!(err.to_string().contains("transaction"), "got: {err}");

        let ok = Migration {
            version: "9998",
            name: "ok",
            sql: "-- comment\nCREATE TABLE t (id TEXT);",
        };
        assert!(validate(&ok).is_ok());
    }

    /// A migration that fails must not be recorded, so the next run retries it.
    #[test]
    fn failed_migration_is_not_recorded() {
        struct Flaky {
            conn: rusqlite::Connection,
            fail: bool,
        }
        impl MigrationSink for Flaky {
            fn ensure_migration_table(&mut self) -> Result<()> {
                self.conn.ensure_migration_table()
            }
            fn applied_versions(&mut self) -> Result<Vec<String>> {
                self.conn.applied_versions()
            }
            fn apply(&mut self, migration: &Migration) -> Result<()> {
                if self.fail {
                    return Err(DsError::Db("boom".into()));
                }
                self.conn.apply(migration)
            }
        }

        let mut flaky = Flaky {
            conn: rusqlite::Connection::open_in_memory().unwrap(),
            fail: true,
        };
        assert!(run(&mut flaky, Dialect::Sqlite).is_err());
        assert!(flaky.conn.applied_versions().unwrap().is_empty());

        flaky.fail = false;
        let report = run(&mut flaky, Dialect::Sqlite).unwrap();
        assert_eq!(report.applied.first().map(String::as_str), Some("0001"));
    }

    /// Opening the store runs the migrations; the tables exist afterwards.
    #[test]
    fn store_open_runs_migrations() {
        let store = Store::open_in_memory().unwrap();
        let applied: i64 = store
            .with(|c| {
                c.query_row("SELECT count(*) FROM schema_migrations", [], |r| r.get(0))
                    .map_err(crate::map_err)
            })
            .unwrap();
        assert_eq!(applied as usize, migrations(Dialect::Sqlite).len());

        // A table introduced by an incremental migration is present.
        let has_saved_queries: i64 = store
            .with(|c| {
                c.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='saved_queries'",
                    [],
                    |r| r.get(0),
                )
                .map_err(crate::map_err)
            })
            .unwrap();
        assert_eq!(has_saved_queries, 1);
    }

    /// Both dialects must expose the same version set, or production would drift.
    #[test]
    fn dialects_have_parallel_migrations() {
        let sqlite: Vec<String> = migrations(Dialect::Sqlite)
            .iter()
            .map(|m| format!("{}_{}", m.version, m.name))
            .collect();
        let pg: Vec<String> = migrations(Dialect::Postgresql)
            .iter()
            .map(|m| format!("{}_{}", m.version, m.name))
            .collect();
        assert_eq!(sqlite, pg);
    }
}
