//! Seed data loading.
//!
//! `db/<dialect>/data.sql` holds the stable reference rows (default workspace,
//! demo instance, classification presets, default access grant). Every statement
//! in those files is idempotent, so seeding is safe to run on an existing
//! database.

use crate::Dialect;
use ds_core::{DsError, Result};

pub const SEED_SQLITE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../db/sqlite/data.sql"
));

pub const SEED_POSTGRESQL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../db/postgresql/data.sql"
));

/// Seed SQL for one dialect.
pub fn seed_sql(dialect: Dialect) -> &'static str {
    match dialect {
        Dialect::Sqlite => SEED_SQLITE,
        Dialect::Postgresql => SEED_POSTGRESQL,
    }
}

/// Apply the SQLite seed data. Idempotent.
pub fn apply_sqlite(conn: &mut rusqlite::Connection) -> Result<()> {
    conn.execute_batch(SEED_SQLITE)
        .map_err(|e| DsError::Db(format!("seed: {e}")))
}

/// Apply the PostgreSQL seed data. Idempotent.
pub fn apply_postgres(client: &mut postgres::Client) -> Result<()> {
    client
        .batch_execute(SEED_POSTGRESQL)
        .map_err(|e| DsError::Db(format!("seed: {e}")))
}
