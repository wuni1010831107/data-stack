//! Placeholder connector for engines that only support metadata registration in
//! this build (ClickHouse / Snowflake / BigQuery / HTTP SQL gateway).

use ds_core::{DsError, EngineType, Result};

use crate::{Connector, DatabaseInfo, QueryResult, TableInfo};

pub struct MetadataOnlyConnector {
    engine: EngineType,
}

impl MetadataOnlyConnector {
    pub fn new(engine: EngineType) -> Self {
        MetadataOnlyConnector { engine }
    }
}

impl Connector for MetadataOnlyConnector {
    fn engine(&self) -> EngineType {
        self.engine
    }

    fn ping(&self) -> Result<()> {
        Err(DsError::Unsupported(format!(
            "engine `{}` has no driver in this build",
            self.engine
        )))
    }

    fn list_databases(&self) -> Result<Vec<DatabaseInfo>> {
        Err(DsError::Unsupported(format!(
            "engine `{}` has no driver in this build",
            self.engine
        )))
    }

    fn sync_schema(&self, _database: &str) -> Result<Vec<TableInfo>> {
        Err(DsError::Unsupported(format!(
            "engine `{}` has no driver in this build",
            self.engine
        )))
    }

    fn query(&self, _database: &str, _sql: &str, _max_rows: usize) -> Result<QueryResult> {
        Err(DsError::Unsupported(format!(
            "engine `{}` has no driver in this build",
            self.engine
        )))
    }
}
