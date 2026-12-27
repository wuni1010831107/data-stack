use ds_core::{DsError, Result, Workspace};
use rusqlite::{params, OptionalExtension, Row};

use crate::{bool_to_i64, i64_to_bool, map_err, now, Store};

fn row_to_workspace(r: &Row<'_>) -> rusqlite::Result<Workspace> {
    Ok(Workspace {
        id: r.get("id")?,
        name: r.get("name")?,
        title: r.get("title")?,
        description: r.get("description")?,
        strict_mode: i64_to_bool(r.get("strict_mode")?),
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

impl Store {
    pub fn create_workspace(
        &self,
        id: &str,
        name: &str,
        title: &str,
        description: &str,
    ) -> Result<Workspace> {
        let ts = now();
        self.with(|c| {
            c.execute(
                "INSERT INTO workspaces (id, name, title, description, strict_mode, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?5)",
                params![id, name, title, description, ts],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    DsError::Conflict(format!("workspace name already used: {name}"))
                }
                other => map_err(other),
            })?;
            Ok(())
        })?;
        self.get_workspace(id)?
            .ok_or_else(|| DsError::Internal("workspace vanished after insert".into()))
    }

    pub fn get_workspace(&self, id: &str) -> Result<Option<Workspace>> {
        self.with(|c| {
            c.query_row(
                "SELECT * FROM workspaces WHERE id = ?1",
                params![id],
                row_to_workspace,
            )
            .optional()
            .map_err(map_err)
        })
    }

    /// Resolve by id or by unique name.
    pub fn resolve_workspace(&self, id_or_name: &str) -> Result<Workspace> {
        self.with(|c| {
            c.query_row(
                "SELECT * FROM workspaces WHERE id = ?1 OR name = ?1",
                params![id_or_name],
                row_to_workspace,
            )
            .optional()
            .map_err(map_err)
        })?
        .ok_or_else(|| DsError::NotFound(format!("workspace {id_or_name}")))
    }

    pub fn list_workspaces(&self) -> Result<Vec<Workspace>> {
        self.with(|c| {
            let mut stmt = c
                .prepare("SELECT * FROM workspaces ORDER BY created_at, name")
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], row_to_workspace)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    pub fn update_workspace(
        &self,
        id: &str,
        title: Option<&str>,
        description: Option<&str>,
        strict_mode: Option<bool>,
    ) -> Result<Workspace> {
        let existing = self
            .get_workspace(id)?
            .ok_or_else(|| DsError::NotFound(format!("workspace {id}")))?;
        let ts = now();
        self.with(|c| {
            c.execute(
                "UPDATE workspaces SET title = ?2, description = ?3, strict_mode = ?4, updated_at = ?5 WHERE id = ?1",
                params![
                    id,
                    title.unwrap_or(&existing.title),
                    description.unwrap_or(&existing.description),
                    bool_to_i64(strict_mode.unwrap_or(existing.strict_mode)),
                    ts
                ],
            )
            .map_err(map_err)?;
            Ok(())
        })?;
        self.get_workspace(id)?
            .ok_or_else(|| DsError::Internal("workspace vanished after update".into()))
    }

    pub fn delete_workspace(&self, id: &str) -> Result<()> {
        let affected = self.with(|c| {
            c.execute("DELETE FROM workspaces WHERE id = ?1", params![id])
                .map_err(map_err)
        })?;
        if affected == 0 {
            return Err(DsError::NotFound(format!("workspace {id}")));
        }
        Ok(())
    }

    /// Require that a workspace exists (used as a guard before writes).
    pub fn ensure_workspace(&self, id: &str) -> Result<()> {
        if self.get_workspace(id)?.is_none() {
            return Err(DsError::NotFound(format!("workspace {id}")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crud_and_unique_name() {
        let s = Store::open_in_memory().unwrap();
        let ws = s.create_workspace("ws1", "default", "默认工作区", "").unwrap();
        assert_eq!(ws.name, "default");
        assert!(!ws.strict_mode);

        let dup = s.create_workspace("ws2", "default", "", "");
        assert!(matches!(dup, Err(DsError::Conflict(_))));

        let resolved = s.resolve_workspace("default").unwrap();
        assert_eq!(resolved.id, "ws1");

        let updated = s.update_workspace("ws1", Some("新标题"), None, Some(true)).unwrap();
        assert_eq!(updated.title, "新标题");
        assert!(updated.strict_mode);

        s.delete_workspace("ws1").unwrap();
        assert!(s.get_workspace("ws1").unwrap().is_none());
        assert!(matches!(s.delete_workspace("ws1"), Err(DsError::NotFound(_))));
    }
}
