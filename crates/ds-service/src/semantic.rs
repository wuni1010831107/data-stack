use ds_core::{
    DsError, Metric, Result, SemanticField, SemanticModel, SemanticType, SensitivityLevel,
};
use ds_store::semantic::{FieldInput, MetricInput, ModelInput};
use uuid::Uuid;

use crate::access::QueryRequest;
use crate::DataStack;

/// Input for creating a semantic model.
#[derive(Debug, Clone)]
pub struct ModelSpec {
    pub table: String,
    pub name: String,
    pub description: String,
}

/// Input for creating or updating a semantic field.
#[derive(Debug, Clone)]
pub struct FieldSpec {
    pub column: String,
    pub name: String,
    pub semantic_type: SemanticType,
    pub expression: Option<String>,
    pub unit: Option<String>,
    pub description: String,
    pub ordinal: i64,
}

/// Input for creating or updating a metric.
#[derive(Debug, Clone)]
pub struct MetricSpec {
    pub name: String,
    pub display_name: String,
    pub expression: String,
    pub aggregation: String,
    pub description: String,
    pub synonyms: Vec<String>,
}

/// A semantic model with its fields and metrics.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SemanticModelDetail {
    pub model: SemanticModel,
    pub fields: Vec<SemanticField>,
    pub metrics: Vec<Metric>,
}

/// Result of asking for a metric by name.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetricQueryResult {
    pub model: String,
    pub metric: String,
    pub sql: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    pub masked_columns: Vec<String>,
}

impl DataStack {
    pub fn create_semantic_model(
        &self,
        workspace: &str,
        spec: &ModelSpec,
    ) -> Result<SemanticModel> {
        let ws = self.store.resolve_workspace(workspace)?;
        if spec.name.trim().is_empty() {
            return Err(DsError::Invalid("semantic model name must not be empty".into()));
        }
        let id = format!("sm_{}", Uuid::new_v4().simple());
        self.store.create_semantic_model(
            &id,
            &ws.id,
            &ModelInput {
                table_id: spec.table.clone(),
                name: spec.name.trim().to_string(),
                description: spec.description.clone(),
            },
        )
    }

    pub fn list_semantic_models(&self, workspace: &str) -> Result<Vec<SemanticModel>> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.list_semantic_models(&ws.id)
    }

    pub fn get_semantic_model(
        &self,
        workspace: &str,
        id_or_name: &str,
    ) -> Result<SemanticModelDetail> {
        let ws = self.store.resolve_workspace(workspace)?;
        let model = self.store.require_semantic_model(&ws.id, id_or_name)?;
        let fields = self.store.list_semantic_fields(&ws.id, &model.id)?;
        let metrics = self.store.list_metrics(&ws.id, &model.id)?;
        Ok(SemanticModelDetail {
            model,
            fields,
            metrics,
        })
    }

    pub fn delete_semantic_model(&self, workspace: &str, id_or_name: &str) -> Result<()> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.delete_semantic_model(&ws.id, id_or_name)
    }

    pub fn upsert_semantic_field(
        &self,
        workspace: &str,
        model: &str,
        spec: &FieldSpec,
    ) -> Result<SemanticField> {
        let ws = self.store.resolve_workspace(workspace)?;
        if spec.name.trim().is_empty() {
            return Err(DsError::Invalid("field name must not be empty".into()));
        }
        self.store.upsert_semantic_field(
            &ws.id,
            model,
            &FieldInput {
                column_name: spec.column.clone(),
                name: spec.name.trim().to_string(),
                semantic_type: spec.semantic_type,
                expression: spec.expression.clone(),
                unit: spec.unit.clone(),
                description: spec.description.clone(),
                ordinal: spec.ordinal,
            },
        )
    }

    pub fn delete_semantic_field(
        &self,
        workspace: &str,
        model: &str,
        field: &str,
    ) -> Result<()> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.delete_semantic_field(&ws.id, model, field)
    }

    pub fn upsert_metric(&self, workspace: &str, model: &str, spec: &MetricSpec) -> Result<Metric> {
        let ws = self.store.resolve_workspace(workspace)?;
        if spec.name.trim().is_empty() {
            return Err(DsError::Invalid("metric name must not be empty".into()));
        }
        if spec.expression.trim().is_empty() {
            return Err(DsError::Invalid("metric expression must not be empty".into()));
        }
        let agg = spec.aggregation.trim().to_ascii_lowercase();
        if !matches!(agg.as_str(), "sum" | "count" | "avg" | "min" | "max" | "none") {
            return Err(DsError::Invalid(format!(
                "unsupported aggregation `{}` (use sum/count/avg/min/max/none)",
                spec.aggregation
            )));
        }
        self.store.upsert_metric(
            &ws.id,
            model,
            &MetricInput {
                name: spec.name.trim().to_string(),
                display_name: if spec.display_name.is_empty() {
                    spec.name.trim().to_string()
                } else {
                    spec.display_name.clone()
                },
                expression: spec.expression.trim().to_string(),
                aggregation: agg,
                description: spec.description.clone(),
                synonyms: spec.synonyms.clone(),
            },
        )
    }

    pub fn delete_metric(&self, workspace: &str, model: &str, metric: &str) -> Result<()> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.delete_metric(&ws.id, model, metric)
    }

    /// Compile a metric into SQL and run it through the normal access path so
    /// masking and audit still apply.
    pub fn query_metric(
        &self,
        workspace: &str,
        metric_name: &str,
        caller: &str,
        limit: usize,
    ) -> Result<MetricQueryResult> {
        let ws = self.store.resolve_workspace(workspace)?;
        let models = self.store.list_semantic_models(&ws.id)?;
        for model in models {
            let metrics = self.store.list_metrics(&ws.id, &model.id)?;
            let Some(metric) = metrics.into_iter().find(|m| m.name == metric_name) else {
                continue;
            };
            let table = self.store.require_table(&ws.id, &model.table_id)?;
            let db = self.store.require_database(&ws.id, &table.database_id)?;

            let aggregate = match metric.aggregation.as_str() {
                "sum" => format!("SUM({})", metric.expression),
                "count" => format!("COUNT({})", metric.expression),
                "avg" => format!("AVG({})", metric.expression),
                "min" => format!("MIN({})", metric.expression),
                "max" => format!("MAX({})", metric.expression),
                _ => metric.expression.clone(),
            };
            let qualified = if table.schema_name.is_empty() {
                format!("\"{}\"", table.name)
            } else {
                format!("\"{}\".\"{}\"", table.schema_name, table.name)
            };
            let sql = format!(
                "SELECT {} AS {} FROM {} LIMIT {}",
                aggregate,
                metric.name,
                qualified,
                limit.clamp(1, 1000)
            );

            let response = self.query(
                &QueryRequest::new(&ws.id, &db.id, &sql)
                    .with_caller(caller)
                    .with_max_rows(limit),
            )?;

            return Ok(MetricQueryResult {
                model: model.name,
                metric: metric.name,
                sql,
                columns: response.columns,
                rows: response.rows,
                masked_columns: response.masked_columns,
            });
        }
        Err(DsError::NotFound(format!("metric {metric_name}")))
    }

    /// Columns that are still unclassified in a workspace — a governance TODO list.
    pub fn unclassified_columns(
        &self,
        workspace: &str,
        min_level: SensitivityLevel,
    ) -> Result<Vec<(String, String, String)>> {
        let ws = self.store.resolve_workspace(workspace)?;
        let databases = self.store.list_databases(&ws.id, None)?;
        let mut out = Vec::new();
        for db in databases {
            for (table, column) in self.store.list_database_columns(&db.id)? {
                if column.sensitivity < min_level {
                    out.push((db.name.clone(), table.name.clone(), column.name.clone()));
                }
            }
        }
        Ok(out)
    }
}
