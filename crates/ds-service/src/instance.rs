use ds_connector::{for_instance, Connector};
use ds_core::{Database, DsError, EngineType, Instance, Result};
use ds_store::instances::InstanceInput;
use uuid::Uuid;

use crate::DataStack;

/// Parameters for creating or updating an instance.
#[derive(Debug, Clone)]
pub struct InstanceSpec {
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

impl Default for InstanceSpec {
    fn default() -> Self {
        InstanceSpec {
            name: String::new(),
            title: String::new(),
            engine: EngineType::Sqlite,
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            database: String::new(),
            options: serde_json::json!({}),
            read_only: true,
        }
    }
}

impl InstanceSpec {
    fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(DsError::Invalid("instance name must not be empty".into()));
        }
        match self.engine {
            EngineType::Sqlite => {
                let path = self
                    .options
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&self.database);
                if path.trim().is_empty() {
                    return Err(DsError::Invalid(
                        "sqlite instance requires `database` (file path) or options.path".into(),
                    ));
                }
            }
            EngineType::Demo => {}
            _ => {
                if self.host.trim().is_empty() {
                    return Err(DsError::Invalid(format!(
                        "engine `{}` requires host",
                        self.engine
                    )));
                }
            }
        }
        Ok(())
    }

    fn to_input(&self) -> InstanceInput {
        InstanceInput {
            name: self.name.trim().to_string(),
            title: if self.title.is_empty() {
                self.name.trim().to_string()
            } else {
                self.title.clone()
            },
            engine: self.engine,
            host: self.host.clone(),
            port: if self.port == 0 {
                self.engine.default_port().map(i64::from).unwrap_or(0)
            } else {
                self.port
            },
            username: self.username.clone(),
            password: self.password.clone(),
            database: self.database.clone(),
            options: if self.options.is_null() {
                serde_json::json!({})
            } else {
                self.options.clone()
            },
            read_only: self.read_only,
        }
    }
}

impl DataStack {
    pub fn create_instance(
        &self,
        workspace: &str,
        spec: &InstanceSpec,
    ) -> Result<Instance> {
        let ws = self.store.resolve_workspace(workspace)?;
        spec.validate()?;
        let id = format!("inst_{}", Uuid::new_v4().simple());
        self.store.create_instance(&id, &ws.id, &spec.to_input())
    }

    pub fn update_instance(
        &self,
        workspace: &str,
        id_or_name: &str,
        spec: &InstanceSpec,
    ) -> Result<Instance> {
        let ws = self.store.resolve_workspace(workspace)?;
        spec.validate()?;
        let existing = self.store.require_instance(&ws.id, id_or_name)?;
        self.store.update_instance(&ws.id, &existing.id, &spec.to_input())
    }

    pub fn list_instances(&self, workspace: &str) -> Result<Vec<Instance>> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.list_instances(&ws.id)
    }

    pub fn get_instance(&self, workspace: &str, id_or_name: &str) -> Result<Instance> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.require_instance(&ws.id, id_or_name)
    }

    pub fn delete_instance(&self, workspace: &str, id_or_name: &str) -> Result<()> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.delete_instance(&ws.id, id_or_name)
    }

    /// Open a connector for the instance.
    pub fn connector(&self, instance: &Instance) -> Result<Box<dyn Connector>> {
        for_instance(instance)
    }

    /// Connectivity check that surfaces a readable error instead of failing the request.
    pub fn ping_instance(&self, workspace: &str, id_or_name: &str) -> Result<()> {
        let instance = self.get_instance(workspace, id_or_name)?;
        self.connector(&instance)?.ping()
    }

    /// Discover databases on the instance and register the new ones.
    ///
    /// Existing databases keep their catalog, id and access grants.
    pub fn discover_databases(&self, workspace: &str, id_or_name: &str) -> Result<Vec<Database>> {
        let ws = self.store.resolve_workspace(workspace)?;
        let instance = self.store.require_instance(&ws.id, id_or_name)?;
        let connector = self.connector(&instance)?;
        let found = connector.list_databases()?;

        let mut out = Vec::new();
        for db in found {
            let id = format!("db_{}", Uuid::new_v4().simple());
            let record = self.store.upsert_database(
                &id,
                &ws.id,
                &instance.id,
                &db.name,
                &db.charset,
                &db.collation,
            )?;
            out.push(record);
        }
        Ok(out)
    }

    pub fn list_databases(&self, workspace: &str, instance: Option<&str>) -> Result<Vec<Database>> {
        let ws = self.store.resolve_workspace(workspace)?;
        let instance_id = match instance {
            Some(i) => Some(self.store.require_instance(&ws.id, i)?.id),
            None => None,
        };
        self.store.list_databases(&ws.id, instance_id.as_deref())
    }

    pub fn get_database(&self, workspace: &str, id_or_name: &str) -> Result<Database> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.require_database(&ws.id, id_or_name)
    }

    pub fn delete_database(&self, workspace: &str, id_or_name: &str) -> Result<()> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.delete_database(&ws.id, id_or_name)
    }
}
