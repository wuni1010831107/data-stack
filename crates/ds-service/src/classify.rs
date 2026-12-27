use ds_core::{
    Classification, Column, DsError, MaskStrategy, Result, SensitivityLevel,
};
use ds_store::governance::ClassificationInput;
use regex::Regex;
use uuid::Uuid;

use crate::DataStack;

/// One column matched by a classification rule.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ClassificationHit {
    pub table: String,
    pub column: String,
    pub classification: String,
    pub level: SensitivityLevel,
    pub mask_strategy: MaskStrategy,
    pub reason: String,
}

/// Result of a classification run over one database.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ClassifyReport {
    pub database_id: String,
    pub scanned_columns: usize,
    pub matched_columns: usize,
    pub hits: Vec<ClassificationHit>,
}

/// Specification for creating a classification rule.
#[derive(Debug, Clone)]
pub struct ClassificationSpec {
    pub name: String,
    pub level: SensitivityLevel,
    pub description: String,
    pub column_pattern: String,
    pub comment_pattern: Option<String>,
    pub mask_strategy: MaskStrategy,
    pub priority: i64,
    pub enabled: bool,
}

impl ClassificationSpec {
    fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(DsError::Invalid("classification name must not be empty".into()));
        }
        Regex::new(&self.column_pattern)
            .map_err(|e| DsError::Invalid(format!("invalid column_pattern: {e}")))?;
        if let Some(p) = &self.comment_pattern {
            if !p.is_empty() {
                Regex::new(p)
                    .map_err(|e| DsError::Invalid(format!("invalid comment_pattern: {e}")))?;
            }
        }
        Ok(())
    }

    fn to_input(&self) -> ClassificationInput {
        ClassificationInput {
            name: self.name.trim().to_string(),
            level: self.level,
            description: self.description.clone(),
            column_pattern: self.column_pattern.clone(),
            comment_pattern: self.comment_pattern.clone().filter(|s| !s.is_empty()),
            mask_strategy: self.mask_strategy,
            priority: self.priority,
            enabled: self.enabled,
        }
    }
}

impl DataStack {
    pub fn create_classification(
        &self,
        workspace: &str,
        spec: &ClassificationSpec,
    ) -> Result<Classification> {
        let ws = self.store.resolve_workspace(workspace)?;
        spec.validate()?;
        let id = format!("cls_{}", Uuid::new_v4().simple());
        self.store
            .create_classification(&id, &ws.id, &spec.to_input())
    }

    pub fn update_classification(
        &self,
        workspace: &str,
        id_or_name: &str,
        spec: &ClassificationSpec,
    ) -> Result<Classification> {
        let ws = self.store.resolve_workspace(workspace)?;
        spec.validate()?;
        let existing = self.store.require_classification(&ws.id, id_or_name)?;
        self.store
            .update_classification(&ws.id, &existing.id, &spec.to_input())
    }

    pub fn list_classifications(&self, workspace: &str) -> Result<Vec<Classification>> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.list_classifications(&ws.id)
    }

    pub fn delete_classification(&self, workspace: &str, id_or_name: &str) -> Result<()> {
        let ws = self.store.resolve_workspace(workspace)?;
        self.store.delete_classification(&ws.id, id_or_name)
    }

    /// Apply the enabled rules to every column of a database.
    ///
    /// Higher `priority` wins; when two rules tie, the higher sensitivity wins.
    /// Columns that no rule matches are reset to L1 so re-running is idempotent.
    pub fn classify_database(
        &self,
        workspace: &str,
        database_id_or_name: &str,
    ) -> Result<ClassifyReport> {
        let ws = self.store.resolve_workspace(workspace)?;
        let db = self.store.require_database(&ws.id, database_id_or_name)?;
        let rules = self.store.list_classifications(&ws.id)?;
        let compiled: Vec<(Classification, Regex, Option<Regex>)> = rules
            .into_iter()
            .filter(|r| r.enabled)
            .filter_map(|r| {
                let col_re = Regex::new(&r.column_pattern).ok()?;
                let comment_re = r
                    .comment_pattern
                    .as_ref()
                    .filter(|p| !p.is_empty())
                    .and_then(|p| Regex::new(p).ok());
                Some((r, col_re, comment_re))
            })
            .collect();

        let pairs = self.store.list_database_columns(&db.id)?;
        let mut scanned = 0usize;
        let mut hits = Vec::new();

        for (table, column) in &pairs {
            scanned += 1;
            let best = compiled
                .iter()
                .filter(|(_, col_re, comment_re)| {
                    col_re.is_match(&column.name)
                        || comment_re
                            .as_ref()
                            .map(|re| re.is_match(&column.comment))
                            .unwrap_or(false)
                })
                .max_by_key(|(rule, _, _)| (rule.priority, rule.level.rank()));

            match best {
                Some((rule, _, _)) => {
                    self.store.set_column_classification(
                        &column.id,
                        Some(&rule.id),
                        rule.level,
                        Some(rule.mask_strategy),
                    )?;
                    hits.push(ClassificationHit {
                        table: table.name.clone(),
                        column: column.name.clone(),
                        classification: rule.name.clone(),
                        level: rule.level,
                        mask_strategy: rule.mask_strategy,
                        reason: format!(
                            "matched rule `{}` (column pattern `{}`)",
                            rule.name, rule.column_pattern
                        ),
                    });
                }
                None => {
                    // Only reset columns that were previously auto-classified.
                    if column.classification_id.is_some() {
                        self.store
                            .set_column_classification(&column.id, None, SensitivityLevel::L1, None)?;
                    }
                }
            }
        }

        Ok(ClassifyReport {
            database_id: db.id,
            scanned_columns: scanned,
            matched_columns: hits.len(),
            hits,
        })
    }

    /// Classify every database in the workspace.
    pub fn classify_workspace(&self, workspace: &str) -> Result<Vec<ClassifyReport>> {
        let ws = self.store.resolve_workspace(workspace)?;
        let databases = self.store.list_databases(&ws.id, None)?;
        let mut out = Vec::new();
        for db in databases {
            out.push(self.classify_database(&ws.id, &db.id)?);
        }
        Ok(out)
    }

    /// Manually override a column's classification.
    pub fn set_column_classification(
        &self,
        workspace: &str,
        table: &str,
        column: &str,
        classification: Option<&str>,
        level: Option<SensitivityLevel>,
        mask: Option<MaskStrategy>,
    ) -> Result<Column> {
        let ws = self.store.resolve_workspace(workspace)?;
        let table = self.store.require_table(&ws.id, table)?;
        let columns = self.store.list_columns(&table.id)?;
        let target = columns
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(column))
            .ok_or_else(|| DsError::NotFound(format!("column {column}")))?;

        let (class_id, class_level, class_mask) = match classification {
            Some(name) => {
                let rule = self.store.require_classification(&ws.id, name)?;
                (
                    Some(rule.id.clone()),
                    Some(rule.level),
                    Some(rule.mask_strategy),
                )
            }
            None => (None, None, None),
        };

        let final_level = level
            .or(class_level)
            .unwrap_or(target.sensitivity);
        let final_mask = mask.or(class_mask).or(target.mask_strategy);

        self.store.set_column_classification(
            &target.id,
            class_id.as_deref().or(target.classification_id.as_deref()),
            final_level,
            final_mask,
        )?;

        let updated = self
            .store
            .list_columns(&table.id)?
            .into_iter()
            .find(|c| c.id == target.id)
            .ok_or_else(|| DsError::Internal("column vanished after update".into()))?;
        Ok(updated)
    }
}
