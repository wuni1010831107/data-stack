use ds_core::{DsError, Metric, Result, SemanticField, SemanticModel, SemanticType};
use rusqlite::{params, OptionalExtension, Row};

use crate::{map_err, now, Store};

fn row_to_model(r: &Row<'_>) -> rusqlite::Result<SemanticModel> {
    Ok(SemanticModel {
        id: r.get("id")?,
        workspace_id: r.get("workspace_id")?,
        table_id: r.get("table_id")?,
        name: r.get("name")?,
        description: r.get("description")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn row_to_field(r: &Row<'_>) -> rusqlite::Result<SemanticField> {
    let st: String = r.get("semantic_type")?;
    Ok(SemanticField {
        id: r.get("id")?,
        workspace_id: r.get("workspace_id")?,
        model_id: r.get("model_id")?,
        column_name: r.get("column_name")?,
        name: r.get("name")?,
        semantic_type: st.parse::<SemanticType>().unwrap_or(SemanticType::Dimension),
        expression: r.get("expression")?,
        unit: r.get("unit")?,
        description: r.get("description")?,
        ordinal: r.get("ordinal")?,
    })
}

fn row_to_metric(r: &Row<'_>) -> rusqlite::Result<Metric> {
    let syn: String = r.get("synonyms")?;
    Ok(Metric {
        id: r.get("id")?,
        workspace_id: r.get("workspace_id")?,
        model_id: r.get("model_id")?,
        name: r.get("name")?,
        display_name: r.get("display_name")?,
        expression: r.get("expression")?,
        aggregation: r.get("aggregation")?,
        description: r.get("description")?,
        synonyms: serde_json::from_str(&syn).unwrap_or_default(),
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

/// Input for creating a semantic model.
#[derive(Debug, Clone)]
pub struct ModelInput {
    pub table_id: String,
    pub name: String,
    pub description: String,
}

/// Input for creating or updating a semantic field.
#[derive(Debug, Clone)]
pub struct FieldInput {
    pub column_name: String,
    pub name: String,
    pub semantic_type: SemanticType,
    pub expression: Option<String>,
    pub unit: Option<String>,
    pub description: String,
    pub ordinal: i64,
}

/// Input for creating or updating a metric.
#[derive(Debug, Clone)]
pub struct MetricInput {
    pub name: String,
    pub display_name: String,
    pub expression: String,
    pub aggregation: String,
    pub description: String,
    pub synonyms: Vec<String>,
}

impl Store {
    pub fn create_semantic_model(
        &self,
        id: &str,
        workspace_id: &str,
        input: &ModelInput,
    ) -> Result<SemanticModel> {
        self.ensure_workspace(workspace_id)?;
        // The table must exist inside the same workspace.
        let table = self.require_table(workspace_id, &input.table_id)?;
        let ts = now();
        self.with(|c| {
            c.execute(
                "INSERT INTO semantic_models (id, workspace_id, table_id, name, description, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![id, workspace_id, table.id, input.name, input.description, ts],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    DsError::Conflict(format!("semantic model already exists: {}", input.name))
                }
                other => map_err(other),
            })?;
            Ok(())
        })?;
        self.require_semantic_model(workspace_id, id)
    }

    pub fn require_semantic_model(&self, workspace_id: &str, id_or_name: &str) -> Result<SemanticModel> {
        self.get_semantic_model(workspace_id, id_or_name)?
            .ok_or_else(|| DsError::NotFound(format!("semantic model {id_or_name}")))
    }

    pub fn get_semantic_model(
        &self,
        workspace_id: &str,
        id_or_name: &str,
    ) -> Result<Option<SemanticModel>> {
        self.with(|c| {
            c.query_row(
                "SELECT * FROM semantic_models WHERE workspace_id = ?1 AND (id = ?2 OR name = ?2)",
                params![workspace_id, id_or_name],
                row_to_model,
            )
            .optional()
            .map_err(map_err)
        })
    }

    pub fn list_semantic_models(&self, workspace_id: &str) -> Result<Vec<SemanticModel>> {
        self.with(|c| {
            let mut stmt = c
                .prepare("SELECT * FROM semantic_models WHERE workspace_id = ?1 ORDER BY name")
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![workspace_id], row_to_model)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    pub fn update_semantic_model(
        &self,
        workspace_id: &str,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
        table_id: Option<&str>,
    ) -> Result<SemanticModel> {
        let existing = self.require_semantic_model(workspace_id, id)?;
        let table_id = match table_id {
            Some(t) => self.require_table(workspace_id, t)?.id,
            None => existing.table_id.clone(),
        };
        let ts = now();
        self.with(|c| {
            c.execute(
                "UPDATE semantic_models SET table_id = ?3, name = ?4, description = ?5, updated_at = ?6
                 WHERE workspace_id = ?1 AND id = ?2",
                params![
                    workspace_id,
                    existing.id,
                    table_id,
                    name.unwrap_or(&existing.name),
                    description.unwrap_or(&existing.description),
                    ts
                ],
            )
            .map_err(map_err)?;
            Ok(())
        })?;
        self.require_semantic_model(workspace_id, &existing.id)
    }

    pub fn delete_semantic_model(&self, workspace_id: &str, id: &str) -> Result<()> {
        let existing = self.require_semantic_model(workspace_id, id)?;
        self.with(|c| {
            c.execute(
                "DELETE FROM semantic_models WHERE workspace_id = ?1 AND id = ?2",
                params![workspace_id, existing.id],
            )
            .map_err(map_err)
        })?;
        Ok(())
    }

    // ---------------------------------------------------------------- fields

    pub fn upsert_semantic_field(
        &self,
        workspace_id: &str,
        model_id: &str,
        input: &FieldInput,
    ) -> Result<SemanticField> {
        let model = self.require_semantic_model(workspace_id, model_id)?;
        let id = format!("sf_{}", uuid::Uuid::new_v4().simple());
        self.with(|c| {
            c.execute(
                "INSERT INTO semantic_fields (id, workspace_id, model_id, column_name, name, semantic_type,
                    expression, unit, description, ordinal)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(model_id, name) DO UPDATE SET
                    column_name = excluded.column_name,
                    semantic_type = excluded.semantic_type,
                    expression = excluded.expression,
                    unit = excluded.unit,
                    description = excluded.description,
                    ordinal = excluded.ordinal",
                params![
                    id,
                    workspace_id,
                    model.id,
                    input.column_name,
                    input.name,
                    input.semantic_type.as_str(),
                    input.expression,
                    input.unit,
                    input.description,
                    input.ordinal
                ],
            )
            .map_err(map_err)?;
            Ok(())
        })?;
        // Mirror the semantic type onto the underlying column for discovery.
        if let Ok(table) = self.require_table(workspace_id, &model.table_id) {
            if let Ok(columns) = self.list_columns(&table.id) {
                if let Some(col) = columns.iter().find(|c| c.name == input.column_name) {
                    let _ = self.set_column_semantic(&col.id, Some(input.semantic_type));
                }
            }
        }
        let fields = self.list_semantic_fields(workspace_id, &model.id)?;
        fields
            .into_iter()
            .find(|f| f.name == input.name)
            .ok_or_else(|| DsError::Internal("semantic field vanished after upsert".into()))
    }

    pub fn list_semantic_fields(&self, workspace_id: &str, model_id: &str) -> Result<Vec<SemanticField>> {
        let model = self.require_semantic_model(workspace_id, model_id)?;
        self.with(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT * FROM semantic_fields WHERE model_id = ?1 ORDER BY ordinal, name",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![model.id], row_to_field)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    pub fn delete_semantic_field(&self, workspace_id: &str, model_id: &str, name_or_id: &str) -> Result<()> {
        let model = self.require_semantic_model(workspace_id, model_id)?;
        let affected = self.with(|c| {
            c.execute(
                "DELETE FROM semantic_fields WHERE model_id = ?1 AND (id = ?2 OR name = ?2)",
                params![model.id, name_or_id],
            )
            .map_err(map_err)
        })?;
        if affected == 0 {
            return Err(DsError::NotFound(format!("semantic field {name_or_id}")));
        }
        Ok(())
    }

    // --------------------------------------------------------------- metrics

    pub fn upsert_metric(
        &self,
        workspace_id: &str,
        model_id: &str,
        input: &MetricInput,
    ) -> Result<Metric> {
        let model = self.require_semantic_model(workspace_id, model_id)?;
        let id = format!("mt_{}", uuid::Uuid::new_v4().simple());
        let ts = now();
        let synonyms = serde_json::to_string(&input.synonyms)?;
        self.with(|c| {
            c.execute(
                "INSERT INTO metrics (id, workspace_id, model_id, name, display_name, expression, aggregation,
                    description, synonyms, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)
                 ON CONFLICT(model_id, name) DO UPDATE SET
                    display_name = excluded.display_name,
                    expression = excluded.expression,
                    aggregation = excluded.aggregation,
                    description = excluded.description,
                    synonyms = excluded.synonyms,
                    updated_at = excluded.updated_at",
                params![
                    id,
                    workspace_id,
                    model.id,
                    input.name,
                    input.display_name,
                    input.expression,
                    input.aggregation,
                    input.description,
                    synonyms,
                    ts
                ],
            )
            .map_err(map_err)?;
            Ok(())
        })?;
        let metrics = self.list_metrics(workspace_id, &model.id)?;
        metrics
            .into_iter()
            .find(|m| m.name == input.name)
            .ok_or_else(|| DsError::Internal("metric vanished after upsert".into()))
    }

    pub fn list_metrics(&self, workspace_id: &str, model_id: &str) -> Result<Vec<Metric>> {
        let model = self.require_semantic_model(workspace_id, model_id)?;
        self.with(|c| {
            let mut stmt = c
                .prepare("SELECT * FROM metrics WHERE model_id = ?1 ORDER BY name")
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![model.id], row_to_metric)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    pub fn delete_metric(&self, workspace_id: &str, model_id: &str, name_or_id: &str) -> Result<()> {
        let model = self.require_semantic_model(workspace_id, model_id)?;
        let affected = self.with(|c| {
            c.execute(
                "DELETE FROM metrics WHERE model_id = ?1 AND (id = ?2 OR name = ?2)",
                params![model.id, name_or_id],
            )
            .map_err(map_err)
        })?;
        if affected == 0 {
            return Err(DsError::NotFound(format!("metric {name_or_id}")));
        }
        Ok(())
    }
}
