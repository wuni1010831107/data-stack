use ds_core::{Database, DsError, EngineType, Instance, Result, SyncStatus};
use rusqlite::{params, OptionalExtension, Row};

use crate::{bool_to_i64, i64_to_bool, map_err, now, Store};

fn row_to_instance(r: &Row<'_>) -> rusqlite::Result<Instance> {
    let engine: String = r.get("engine")?;
    let options: String = r.get("options")?;
    Ok(Instance {
        id: r.get("id")?,
        workspace_id: r.get("workspace_id")?,
        name: r.get("name")?,
        title: r.get("title")?,
        engine: engine.parse::<EngineType>().unwrap_or(EngineType::Demo),
        host: r.get("host")?,
        port: r.get("port")?,
        username: r.get("username")?,
        password: r.get("password")?,
        database: r.get("database")?,
        options: serde_json::from_str(&options).unwrap_or(serde_json::json!({})),
        read_only: i64_to_bool(r.get("read_only")?),
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn row_to_database(r: &Row<'_>) -> rusqlite::Result<Database> {
    let status: String = r.get("sync_status")?;
    Ok(Database {
        id: r.get("id")?,
        workspace_id: r.get("workspace_id")?,
        instance_id: r.get("instance_id")?,
        name: r.get("name")?,
        charset: r.get("charset")?,
        collation: r.get("collation")?,
        sync_status: status.parse::<SyncStatus>().unwrap_or(SyncStatus::Never),
        last_synced_at: r.get("last_synced_at")?,
        sync_error: r.get("sync_error")?,
        table_count: r.get("table_count")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

/// Payload for creating or updating an instance.
#[derive(Debug, Clone)]
pub struct InstanceInput {
    pub name: String,
    pub title: String,
    pub engine: EngineType,
    pub host: String,
    pub port: i64,
    pub username: String,
    pub password: String,
    pub database: String,
    pub options: serde_json::Value,
    pub read_only: bool,
}

impl Store {
    pub fn create_instance(&self, id: &str, workspace_id: &str, input: &InstanceInput) -> Result<Instance> {
        self.ensure_workspace(workspace_id)?;
        let ts = now();
        let options = input.options.to_string();
        self.with(|c| {
            c.execute(
                "INSERT INTO instances (id, workspace_id, name, title, engine, host, port, username, password, database, options, read_only, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)",
                params![
                    id,
                    workspace_id,
                    input.name,
                    input.title,
                    input.engine.as_str(),
                    input.host,
                    input.port,
                    input.username,
                    input.password,
                    input.database,
                    options,
                    bool_to_i64(input.read_only),
                    ts
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    DsError::Conflict(format!("instance name already used: {}", input.name))
                }
                other => map_err(other),
            })?;
            Ok(())
        })?;
        self.get_instance(workspace_id, id)?
            .ok_or_else(|| DsError::Internal("instance vanished after insert".into()))
    }

    pub fn get_instance(&self, workspace_id: &str, id: &str) -> Result<Option<Instance>> {
        self.with(|c| {
            c.query_row(
                "SELECT * FROM instances WHERE workspace_id = ?1 AND (id = ?2 OR name = ?2)",
                params![workspace_id, id],
                row_to_instance,
            )
            .optional()
            .map_err(map_err)
        })
    }

    pub fn require_instance(&self, workspace_id: &str, id_or_name: &str) -> Result<Instance> {
        self.get_instance(workspace_id, id_or_name)?
            .ok_or_else(|| DsError::NotFound(format!("instance {id_or_name}")))
    }

    pub fn list_instances(&self, workspace_id: &str) -> Result<Vec<Instance>> {
        self.with(|c| {
            let mut stmt = c
                .prepare("SELECT * FROM instances WHERE workspace_id = ?1 ORDER BY created_at, name")
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![workspace_id], row_to_instance)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    pub fn update_instance(&self, workspace_id: &str, id: &str, input: &InstanceInput) -> Result<Instance> {
        let existing = self.require_instance(workspace_id, id)?;
        let ts = now();
        let options = input.options.to_string();
        self.with(|c| {
            c.execute(
                "UPDATE instances SET name = ?3, title = ?4, engine = ?5, host = ?6, port = ?7,
                    username = ?8, password = ?9, database = ?10, options = ?11, read_only = ?12, updated_at = ?13
                 WHERE workspace_id = ?1 AND id = ?2",
                params![
                    workspace_id,
                    existing.id,
                    input.name,
                    input.title,
                    input.engine.as_str(),
                    input.host,
                    input.port,
                    input.username,
                    input.password,
                    input.database,
                    options,
                    bool_to_i64(input.read_only),
                    ts
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    DsError::Conflict(format!("instance name already used: {}", input.name))
                }
                other => map_err(other),
            })?;
            Ok(())
        })?;
        self.get_instance(workspace_id, &existing.id)?
            .ok_or_else(|| DsError::Internal("instance vanished after update".into()))
    }

    pub fn delete_instance(&self, workspace_id: &str, id: &str) -> Result<()> {
        let instance = self.require_instance(workspace_id, id)?;
        self.with(|c| {
            c.execute(
                "DELETE FROM instances WHERE workspace_id = ?1 AND id = ?2",
                params![workspace_id, instance.id],
            )
            .map_err(map_err)
        })?;
        Ok(())
    }

    // ---------------------------------------------------------------- databases

    pub fn upsert_database(
        &self,
        id: &str,
        workspace_id: &str,
        instance_id: &str,
        name: &str,
        charset: &str,
        collation: &str,
    ) -> Result<Database> {
        let ts = now();
        self.with(|c| {
            c.execute(
                "INSERT INTO databases (id, workspace_id, instance_id, name, charset, collation, sync_status, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'never', ?7, ?7)
                 ON CONFLICT(instance_id, name) DO UPDATE SET
                    charset = excluded.charset,
                    collation = excluded.collation,
                    updated_at = excluded.updated_at",
                params![id, workspace_id, instance_id, name, charset, collation, ts],
            )
            .map_err(map_err)?;
            Ok(())
        })?;
        self.require_database_by_name(workspace_id, instance_id, name)
    }

    pub fn get_database(&self, workspace_id: &str, id_or_name: &str) -> Result<Option<Database>> {
        self.with(|c| {
            c.query_row(
                "SELECT * FROM databases WHERE workspace_id = ?1 AND (id = ?2 OR name = ?2)",
                params![workspace_id, id_or_name],
                row_to_database,
            )
            .optional()
            .map_err(map_err)
        })
    }

    pub fn require_database(&self, workspace_id: &str, id_or_name: &str) -> Result<Database> {
        self.get_database(workspace_id, id_or_name)?
            .ok_or_else(|| DsError::NotFound(format!("database {id_or_name}")))
    }

    pub fn require_database_by_name(
        &self,
        workspace_id: &str,
        instance_id: &str,
        name: &str,
    ) -> Result<Database> {
        self.with(|c| {
            c.query_row(
                "SELECT * FROM databases WHERE workspace_id = ?1 AND instance_id = ?2 AND name = ?3",
                params![workspace_id, instance_id, name],
                row_to_database,
            )
            .optional()
            .map_err(map_err)
        })?
        .ok_or_else(|| DsError::NotFound(format!("database {name}")))
    }

    pub fn list_databases(&self, workspace_id: &str, instance_id: Option<&str>) -> Result<Vec<Database>> {
        self.with(|c| {
            let (sql, args): (&str, Vec<String>) = match instance_id {
                Some(iid) => (
                    "SELECT * FROM databases WHERE workspace_id = ?1 AND instance_id = ?2 ORDER BY name",
                    vec![workspace_id.to_string(), iid.to_string()],
                ),
                None => (
                    "SELECT * FROM databases WHERE workspace_id = ?1 ORDER BY name",
                    vec![workspace_id.to_string()],
                ),
            };
            let mut stmt = c.prepare(sql).map_err(map_err)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(args), row_to_database)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    pub fn mark_database_sync(
        &self,
        workspace_id: &str,
        database_id: &str,
        status: SyncStatus,
        error: Option<&str>,
        table_count: i64,
    ) -> Result<()> {
        let ts = now();
        self.with(|c| {
            c.execute(
                "UPDATE databases SET sync_status = ?3, last_synced_at = ?4, sync_error = ?5,
                    table_count = ?6, updated_at = ?4
                 WHERE workspace_id = ?1 AND id = ?2",
                params![
                    workspace_id,
                    database_id,
                    status.as_str(),
                    ts,
                    error,
                    table_count
                ],
            )
            .map_err(map_err)?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn delete_database(&self, workspace_id: &str, id: &str) -> Result<()> {
        let db = self.require_database(workspace_id, id)?;
        self.with(|c| {
            c.execute(
                "DELETE FROM databases WHERE workspace_id = ?1 AND id = ?2",
                params![workspace_id, db.id],
            )
            .map_err(map_err)
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(store: &Store) {
        store.create_workspace("ws1", "default", "", "").unwrap();
        let input = InstanceInput {
            name: "prod-mysql".into(),
            title: "生产 MySQL".into(),
            engine: EngineType::MySql,
            host: "127.0.0.1".into(),
            port: 3306,
            username: "root".into(),
            password: "secret".into(),
            database: "app".into(),
            options: serde_json::json!({"ssl": false}),
            read_only: true,
        };
        store.create_instance("inst1", "ws1", &input).unwrap();
    }

    #[test]
    fn instance_crud() {
        let s = Store::open_in_memory().unwrap();
        seed(&s);
        let list = s.list_instances("ws1").unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].engine, EngineType::MySql);
        assert_eq!(list[0].port, 3306);

        // name is resolvable too
        let by_name = s.require_instance("ws1", "prod-mysql").unwrap();
        assert_eq!(by_name.id, "inst1");

        // password is never serialized
        let json = serde_json::to_string(&list[0]).unwrap();
        assert!(!json.contains("secret"));

        s.delete_instance("ws1", "inst1").unwrap();
        assert!(s.list_instances("ws1").unwrap().is_empty());
    }

    #[test]
    fn database_upsert_and_sync_status() {
        let s = Store::open_in_memory().unwrap();
        seed(&s);
        let db = s
            .upsert_database("db1", "ws1", "inst1", "app_db", "utf8mb4", "utf8mb4_general_ci")
            .unwrap();
        assert_eq!(db.sync_status, SyncStatus::Never);

        s.mark_database_sync("ws1", "db1", SyncStatus::Ok, None, 7).unwrap();
        let db = s.require_database("ws1", "db1").unwrap();
        assert_eq!(db.sync_status, SyncStatus::Ok);
        assert_eq!(db.table_count, 7);
        assert!(db.last_synced_at.is_some());

        // upsert same name keeps one row
        let again = s
            .upsert_database("db-other-id", "ws1", "inst1", "app_db", "utf8mb4", "")
            .unwrap();
        assert_eq!(again.id, "db1");
        assert_eq!(s.list_databases("ws1", Some("inst1")).unwrap().len(), 1);
    }
}
