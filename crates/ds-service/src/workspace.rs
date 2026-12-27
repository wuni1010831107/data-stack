use ds_core::{DsError, Result, Workspace};
use uuid::Uuid;

use crate::DataStack;

impl DataStack {
    pub fn create_workspace(
        &self,
        name: &str,
        title: Option<&str>,
        description: Option<&str>,
    ) -> Result<Workspace> {
        let name = name.trim();
        if name.is_empty() {
            return Err(DsError::Invalid("workspace name must not be empty".into()));
        }
        if name.len() > 64 {
            return Err(DsError::Invalid("workspace name must be <= 64 chars".into()));
        }
        let id = format!("ws_{}", Uuid::new_v4().simple());
        self.store.create_workspace(
            &id,
            name,
            title.unwrap_or(name),
            description.unwrap_or(""),
        )
    }

    pub fn list_workspaces(&self) -> Result<Vec<Workspace>> {
        self.store.list_workspaces()
    }

    pub fn get_workspace(&self, id_or_name: &str) -> Result<Workspace> {
        self.store.resolve_workspace(id_or_name)
    }

    pub fn update_workspace(
        &self,
        id_or_name: &str,
        title: Option<&str>,
        description: Option<&str>,
        strict_mode: Option<bool>,
    ) -> Result<Workspace> {
        let ws = self.store.resolve_workspace(id_or_name)?;
        self.store
            .update_workspace(&ws.id, title, description, strict_mode)
    }

    pub fn delete_workspace(&self, id_or_name: &str) -> Result<()> {
        let ws = self.store.resolve_workspace(id_or_name)?;
        self.store.delete_workspace(&ws.id)
    }

    /// Overview counters used by the dashboard and by `describe_workspace`.
    pub fn workspace_summary(&self, id_or_name: &str) -> Result<WorkspaceSummary> {
        let ws = self.store.resolve_workspace(id_or_name)?;
        let instances = self.store.list_instances(&ws.id)?;
        let databases = self.store.list_databases(&ws.id, None)?;
        let models = self.store.list_semantic_models(&ws.id)?;
        let classifications = self.store.list_classifications(&ws.id)?;
        let grants = self.store.list_access_grants(&ws.id)?;
        Ok(WorkspaceSummary {
            workspace: ws,
            instance_count: instances.len(),
            database_count: databases.len(),
            semantic_model_count: models.len(),
            classification_count: classifications.len(),
            access_grant_count: grants.len(),
        })
    }
}

/// Aggregate counters for one workspace.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WorkspaceSummary {
    pub workspace: Workspace,
    pub instance_count: usize,
    pub database_count: usize,
    pub semantic_model_count: usize,
    pub classification_count: usize,
    pub access_grant_count: usize,
}
