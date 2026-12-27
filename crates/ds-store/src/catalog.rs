use ds_core::{
    Column, DsError, MaskStrategy, Result, SensitivityLevel, SemanticType, Table, TableType,
};
use rusqlite::{params, OptionalExtension, Row};

use crate::{bool_to_i64, i64_to_bool, map_err, now, Store};

fn row_to_table(r: &Row<'_>) -> rusqlite::Result<Table> {
    let tt: String = r.get("table_type")?;
    Ok(Table {
        id: r.get("id")?,
        workspace_id: r.get("workspace_id")?,
        database_id: r.get("database_id")?,
        schema_name: r.get("schema_name")?,
        name: r.get("name")?,
        table_type: tt.parse::<TableType>().unwrap_or(TableType::Table),
        comment: r.get("comment")?,
        row_count_estimate: r.get("row_count_estimate")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn row_to_column(r: &Row<'_>) -> rusqlite::Result<Column> {
    let level: String = r.get("sensitivity")?;
    let mask: Option<String> = r.get("mask_strategy")?;
    let semantic: Option<String> = r.get("semantic_type")?;
    Ok(Column {
        id: r.get("id")?,
        workspace_id: r.get("workspace_id")?,
        table_id: r.get("table_id")?,
        name: r.get("name")?,
        data_type: r.get("data_type")?,
        nullable: i64_to_bool(r.get("nullable")?),
        is_primary_key: i64_to_bool(r.get("is_primary_key")?),
        default_value: r.get("default_value")?,
        comment: r.get("comment")?,
        ordinal: r.get("ordinal")?,
        classification_id: r.get("classification_id")?,
        sensitivity: level.parse::<SensitivityLevel>().unwrap_or(SensitivityLevel::L1),
        mask_strategy: mask.and_then(|m| m.parse::<MaskStrategy>().ok()),
        semantic_type: semantic.and_then(|s| s.parse::<SemanticType>().ok()),
    })
}

/// A table + columns pair produced by a connector during metadata sync.
#[derive(Debug, Clone)]
pub struct SyncedTable {
    pub schema_name: String,
    pub name: String,
    pub table_type: TableType,
    pub comment: String,
    pub row_count_estimate: i64,
    pub columns: Vec<SyncedColumn>,
}

/// A column as reported by a connector.
#[derive(Debug, Clone)]
pub struct SyncedColumn {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub is_primary_key: bool,
    pub default_value: Option<String>,
    pub comment: String,
    pub ordinal: i64,
}

impl Store {
    /// Replace the catalog of a database with the freshly synced tables.
    ///
    /// Columns that already exist keep their classification / semantic tags,
    /// matched by (schema, table, column) name.
    pub fn replace_catalog(
        &self,
        workspace_id: &str,
        database_id: &str,
        tables: &[SyncedTable],
    ) -> Result<usize> {
        let ts = now();
        self.with(|c| {
            let tx = c.unchecked_transaction().map_err(map_err)?;

            // Preserve existing column annotations keyed by schema.table.column
            let mut preserved: std::collections::HashMap<String, (Option<String>, String, Option<String>, Option<String>)> =
                std::collections::HashMap::new();
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT t.schema_name, t.name, col.name, col.classification_id, col.sensitivity,
                                col.mask_strategy, col.semantic_type
                         FROM columns col JOIN tables t ON t.id = col.table_id
                         WHERE t.database_id = ?1",
                    )
                    .map_err(map_err)?;
                let rows = stmt
                    .query_map(params![database_id], |r| {
                        Ok((
                            format!(
                                "{}.{}.{}",
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?
                            ),
                            (
                                r.get::<_, Option<String>>(3)?,
                                r.get::<_, String>(4)?,
                                r.get::<_, Option<String>>(5)?,
                                r.get::<_, Option<String>>(6)?,
                            ),
                        ))
                    })
                    .map_err(map_err)?;
                for row in rows {
                    let (k, v) = row.map_err(map_err)?;
                    preserved.insert(k, v);
                }
            }

            tx.execute("DELETE FROM tables WHERE database_id = ?1", params![database_id])
                .map_err(map_err)?;

            for t in tables {
                let table_id = format!("tbl_{}", uuid::Uuid::new_v4().simple());
                tx.execute(
                    "INSERT INTO tables (id, workspace_id, database_id, schema_name, name, table_type, comment, row_count_estimate, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                    params![
                        table_id,
                        workspace_id,
                        database_id,
                        t.schema_name,
                        t.name,
                        t.table_type.as_str(),
                        t.comment,
                        t.row_count_estimate,
                        ts
                    ],
                )
                .map_err(map_err)?;

                for col in &t.columns {
                    let key = format!("{}.{}.{}", t.schema_name, t.name, col.name);
                    let (class_id, level, mask, semantic) = preserved
                        .get(&key)
                        .cloned()
                        .unwrap_or((None, "L1".to_string(), None, None));
                    tx.execute(
                        "INSERT INTO columns (id, workspace_id, table_id, name, data_type, nullable, is_primary_key,
                            default_value, comment, ordinal, classification_id, sensitivity, mask_strategy, semantic_type)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                        params![
                            format!("col_{}", uuid::Uuid::new_v4().simple()),
                            workspace_id,
                            table_id,
                            col.name,
                            col.data_type,
                            bool_to_i64(col.nullable),
                            bool_to_i64(col.is_primary_key),
                            col.default_value,
                            col.comment,
                            col.ordinal,
                            class_id,
                            level,
                            mask,
                            semantic
                        ],
                    )
                    .map_err(map_err)?;
                }
            }

            tx.commit().map_err(map_err)?;
            Ok(tables.len())
        })
    }

    pub fn list_tables(&self, workspace_id: &str, database_id: &str) -> Result<Vec<Table>> {
        self.with(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT * FROM tables WHERE workspace_id = ?1 AND database_id = ?2
                     ORDER BY schema_name, name",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![workspace_id, database_id], row_to_table)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    pub fn require_table(&self, workspace_id: &str, id_or_name: &str) -> Result<Table> {
        self.get_table(workspace_id, id_or_name)?
            .ok_or_else(|| DsError::NotFound(format!("table {id_or_name}")))
    }

    /// Resolve a table by id, bare name, or `schema.name`.
    pub fn get_table(&self, workspace_id: &str, id_or_name: &str) -> Result<Option<Table>> {
        self.with(|c| {
            c.query_row(
                "SELECT * FROM tables WHERE workspace_id = ?1 AND (id = ?2 OR name = ?2 OR (schema_name || '.' || name) = ?2)
                 ORDER BY name LIMIT 1",
                params![workspace_id, id_or_name],
                row_to_table,
            )
            .optional()
            .map_err(map_err)
        })
    }

    pub fn list_columns(&self, table_id: &str) -> Result<Vec<Column>> {
        self.with(|c| {
            let mut stmt = c
                .prepare("SELECT * FROM columns WHERE table_id = ?1 ORDER BY ordinal, name")
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![table_id], row_to_column)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    /// All columns of a database joined with their table name.
    pub fn list_database_columns(&self, database_id: &str) -> Result<Vec<(Table, Column)>> {
        self.with(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT t.id AS tid, t.workspace_id AS tws, t.database_id AS tdb, t.schema_name AS tschema,
                            t.name AS tname, t.table_type AS ttype, t.comment AS tcomment,
                            t.row_count_estimate AS trows, t.created_at AS tcreated, t.updated_at AS tupdated,
                            col.id AS cid, col.workspace_id AS cws, col.table_id AS ctable, col.name AS cname,
                            col.data_type AS ctype, col.nullable AS cnullable, col.is_primary_key AS cpk,
                            col.default_value AS cdefault, col.comment AS ccomment, col.ordinal AS cordinal,
                            col.classification_id AS cclass, col.sensitivity AS clevel,
                            col.mask_strategy AS cmask, col.semantic_type AS csemantic
                     FROM columns col JOIN tables t ON t.id = col.table_id
                     WHERE t.database_id = ?1
                     ORDER BY t.schema_name, t.name, col.ordinal",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![database_id], |r| {
                    let table = Table {
                        id: r.get("tid")?,
                        workspace_id: r.get("tws")?,
                        database_id: r.get("tdb")?,
                        schema_name: r.get("tschema")?,
                        name: r.get("tname")?,
                        table_type: r
                            .get::<_, String>("ttype")?
                            .parse::<TableType>()
                            .unwrap_or(TableType::Table),
                        comment: r.get("tcomment")?,
                        row_count_estimate: r.get("trows")?,
                        created_at: r.get("tcreated")?,
                        updated_at: r.get("tupdated")?,
                    };
                    let level: String = r.get("clevel")?;
                    let mask: Option<String> = r.get("cmask")?;
                    let semantic: Option<String> = r.get("csemantic")?;
                    let column = Column {
                        id: r.get("cid")?,
                        workspace_id: r.get("cws")?,
                        table_id: r.get("ctable")?,
                        name: r.get("cname")?,
                        data_type: r.get("ctype")?,
                        nullable: i64_to_bool(r.get("cnullable")?),
                        is_primary_key: i64_to_bool(r.get("cpk")?),
                        default_value: r.get("cdefault")?,
                        comment: r.get("ccomment")?,
                        ordinal: r.get("cordinal")?,
                        classification_id: r.get("cclass")?,
                        sensitivity: level.parse::<SensitivityLevel>().unwrap_or(SensitivityLevel::L1),
                        mask_strategy: mask.and_then(|m| m.parse::<MaskStrategy>().ok()),
                        semantic_type: semantic.and_then(|s| s.parse::<SemanticType>().ok()),
                    };
                    Ok((table, column))
                })
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    /// Update classification metadata on a single column.
    pub fn set_column_classification(
        &self,
        column_id: &str,
        classification_id: Option<&str>,
        sensitivity: SensitivityLevel,
        mask: Option<MaskStrategy>,
    ) -> Result<()> {
        let affected = self.with(|c| {
            c.execute(
                "UPDATE columns SET classification_id = ?2, sensitivity = ?3, mask_strategy = ?4 WHERE id = ?1",
                params![
                    column_id,
                    classification_id,
                    sensitivity.as_str(),
                    mask.map(|m| m.as_str().to_string())
                ],
            )
            .map_err(map_err)
        })?;
        if affected == 0 {
            return Err(DsError::NotFound(format!("column {column_id}")));
        }
        Ok(())
    }

    pub fn set_column_semantic(&self, column_id: &str, semantic: Option<SemanticType>) -> Result<()> {
        let affected = self.with(|c| {
            c.execute(
                "UPDATE columns SET semantic_type = ?2 WHERE id = ?1",
                params![column_id, semantic.map(|s| s.as_str().to_string())],
            )
            .map_err(map_err)
        })?;
        if affected == 0 {
            return Err(DsError::NotFound(format!("column {column_id}")));
        }
        Ok(())
    }

    /// All columns of a table with their mask metadata (used to mask results).
    pub fn table_mask_map(&self, workspace_id: &str, table_name: &str) -> Result<Vec<Column>> {
        self.with(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT col.* FROM columns col JOIN tables t ON t.id = col.table_id
                     WHERE col.workspace_id = ?1 AND (t.name = ?2 OR (t.schema_name || '.' || t.name) = ?2)",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![workspace_id, table_name], row_to_column)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }
}
