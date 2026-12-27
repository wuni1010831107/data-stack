//! MCP tool definitions and dispatch.

use ds_core::{
    EngineType, MaskStrategy, SemanticType, SensitivityLevel,
};
use ds_service::access::{GrantSpec, QueryRequest};
use ds_service::classify::ClassificationSpec;
use ds_service::instance::InstanceSpec;
use ds_service::semantic::{FieldSpec, MetricSpec, ModelSpec};
use ds_service::DataStack;
use serde_json::{json, Value};

/// Context passed to every tool invocation.
pub struct ToolContext<'a> {
    pub stack: &'a DataStack,
    pub default_workspace: Option<&'a str>,
    pub default_caller: &'a str,
}

impl<'a> ToolContext<'a> {
    /// Resolve the workspace from arguments, falling back to the server default.
    fn workspace(&self, args: &Value) -> ds_core::Result<String> {
        if let Some(ws) = args.get("workspace").and_then(|v| v.as_str()) {
            if !ws.is_empty() {
                return Ok(ws.to_string());
            }
        }
        self.default_workspace
            .map(|s| s.to_string())
            .ok_or_else(|| {
                ds_core::DsError::Invalid(
                    "`workspace` is required (no default workspace configured)".into(),
                )
            })
    }

    fn caller(&self, args: &Value) -> String {
        args.get("caller")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(self.default_caller)
            .to_string()
    }
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str()).filter(|s| !s.is_empty())
}

fn require_str<'a>(args: &'a Value, key: &str) -> ds_core::Result<&'a str> {
    arg_str(args, key).ok_or_else(|| {
        ds_core::DsError::Invalid(format!("missing required argument `{key}`"))
    })
}

fn arg_i64(args: &Value, key: &str, default: i64) -> i64 {
    args.get(key).and_then(|v| v.as_i64()).unwrap_or(default)
}

fn arg_bool(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}

/// The tool catalogue advertised through `tools/list`.
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "list_workspaces",
            "description": "列出所有工作区（多租户边界）及其资源计数。",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "describe_workspace",
            "description": "查看单个工作区的概览：实例数、数据库数、语义模型数、分类规则数、授权数。",
            "inputSchema": {
                "type": "object",
                "properties": { "workspace": { "type": "string", "description": "工作区 id 或名称" } },
                "required": ["workspace"]
            }
        }),
        json!({
            "name": "list_instances",
            "description": "列出工作区内的数据实例（支持 sqlite/mysql/postgres/clickhouse/snowflake/bigquery/http_sql/demo）。",
            "inputSchema": {
                "type": "object",
                "properties": { "workspace": { "type": "string" } },
                "required": ["workspace"]
            }
        }),
        json!({
            "name": "list_databases",
            "description": "列出工作区内的数据库，可按实例过滤。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "instance": { "type": "string", "description": "实例 id 或名称，可选" }
                },
                "required": ["workspace"]
            }
        }),
        json!({
            "name": "sync_schema",
            "description": "触发库表元数据同步：连接数据源、拉取表/列并写入本地目录（保留既有分类标注）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "instance": { "type": "string", "description": "同步该实例下的全部数据库" },
                    "database": { "type": "string", "description": "只同步指定数据库" }
                },
                "required": ["workspace"]
            }
        }),
        json!({
            "name": "get_schema",
            "description": "获取库表结构：传 database 返回整库大纲，传 table 返回单表列详情（含敏感级别、脱敏策略、语义类型）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "database": { "type": "string" },
                    "table": { "type": "string", "description": "表名或 id，可选" }
                },
                "required": ["workspace"]
            }
        }),
        json!({
            "name": "query_database",
            "description": "执行受控 SQL：自动做语句分类、只读/写权限校验、危险语句拦截、行数限制与列级脱敏，并写入审计日志。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "database": { "type": "string" },
                    "sql": { "type": "string" },
                    "caller": { "type": "string", "description": "调用方身份，用于授权与审计，默认 mcp-client" },
                    "max_rows": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200 }
                },
                "required": ["workspace", "database", "sql"]
            }
        }),
        json!({
            "name": "classify_database",
            "description": "运行数据分类分级：按正则规则扫描列名/注释，打上敏感级别与脱敏策略。不传 database 则扫描整个工作区。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "database": { "type": "string", "description": "可选，缺省则全工作区" }
                },
                "required": ["workspace"]
            }
        }),
        json!({
            "name": "list_classifications",
            "description": "列出数据分类规则（正则 + 敏感级别 + 脱敏策略）。",
            "inputSchema": {
                "type": "object",
                "properties": { "workspace": { "type": "string" } },
                "required": ["workspace"]
            }
        }),
        json!({
            "name": "list_semantic_models",
            "description": "列出语义模型及其维度、度量、指标定义。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "model": { "type": "string", "description": "模型 id 或名称，可选；传入则返回该模型详情" }
                },
                "required": ["workspace"]
            }
        }),
        json!({
            "name": "query_metric",
            "description": "按语义指标名查询：把指标编译为聚合 SQL 并经正常访问链路执行（同样脱敏与审计）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "metric": { "type": "string" },
                    "caller": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 10 }
                },
                "required": ["workspace", "metric"]
            }
        }),
        json!({
            "name": "list_grants",
            "description": "列出列级访问授权（主体 + 数据库 + 可见最高敏感级别 + 是否可写）。",
            "inputSchema": {
                "type": "object",
                "properties": { "workspace": { "type": "string" } },
                "required": ["workspace"]
            }
        }),
        json!({
            "name": "query_audit_log",
            "description": "查看数据访问审计日志（语句、身份、结果状态、脱敏列、耗时）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 }
                },
                "required": ["workspace"]
            }
        }),
    ]
}

/// Tool catalogue, kept as a function for callers that want a fresh copy.
pub fn tools() -> Vec<Value> {
    tool_definitions()
}

/// Dispatch a tool call.
pub fn dispatch(ctx: &ToolContext<'_>, name: &str, args: &Value) -> ds_core::Result<Value> {
    match name {
        "list_workspaces" => {
            let list = ctx.stack.list_workspaces()?;
            Ok(json!({ "workspaces": list }))
        }
        "describe_workspace" => {
            let ws = ctx.workspace(args)?;
            let summary = ctx.stack.workspace_summary(&ws)?;
            Ok(serde_json::to_value(summary)?)
        }
        "list_instances" => {
            let ws = ctx.workspace(args)?;
            let list = ctx.stack.list_instances(&ws)?;
            Ok(json!({ "instances": list }))
        }
        "list_databases" => {
            let ws = ctx.workspace(args)?;
            let instance = arg_str(args, "instance");
            let list = ctx.stack.list_databases(&ws, instance)?;
            Ok(json!({ "databases": list }))
        }
        "sync_schema" => {
            let ws = ctx.workspace(args)?;
            if let Some(db) = arg_str(args, "database") {
                let report = ctx.stack.sync_database(&ws, db)?;
                Ok(json!({ "reports": [report] }))
            } else {
                let instance = require_str(args, "instance")?;
                let reports = ctx.stack.sync_instance(&ws, instance)?;
                Ok(json!({ "reports": reports }))
            }
        }
        "get_schema" => {
            let ws = ctx.workspace(args)?;
            if let Some(table) = arg_str(args, "table") {
                let detail = ctx.stack.describe_table(&ws, table)?;
                Ok(serde_json::to_value(detail)?)
            } else {
                let database = require_str(args, "database")?;
                let outline = ctx.stack.database_outline(&ws, database)?;
                Ok(json!({ "tables": outline }))
            }
        }
        "query_database" => {
            let ws = ctx.workspace(args)?;
            let database = require_str(args, "database")?;
            let sql = require_str(args, "sql")?;
            let caller = ctx.caller(args);
            let max_rows = arg_i64(args, "max_rows", 200).clamp(1, 1000) as usize;
            let response = ctx.stack.query(
                &QueryRequest::new(&ws, database, sql)
                    .with_caller(&caller)
                    .with_max_rows(max_rows),
            )?;
            Ok(serde_json::to_value(response)?)
        }
        "classify_database" => {
            let ws = ctx.workspace(args)?;
            match arg_str(args, "database") {
                Some(db) => {
                    let report = ctx.stack.classify_database(&ws, db)?;
                    Ok(json!({ "reports": [report] }))
                }
                None => {
                    let reports = ctx.stack.classify_workspace(&ws)?;
                    Ok(json!({ "reports": reports }))
                }
            }
        }
        "list_classifications" => {
            let ws = ctx.workspace(args)?;
            let rules = ctx.stack.list_classifications(&ws)?;
            Ok(json!({ "classifications": rules }))
        }
        "list_semantic_models" => {
            let ws = ctx.workspace(args)?;
            match arg_str(args, "model") {
                Some(model) => {
                    let detail = ctx.stack.get_semantic_model(&ws, model)?;
                    Ok(serde_json::to_value(detail)?)
                }
                None => {
                    let models = ctx.stack.list_semantic_models(&ws)?;
                    Ok(json!({ "models": models }))
                }
            }
        }
        "query_metric" => {
            let ws = ctx.workspace(args)?;
            let metric = require_str(args, "metric")?;
            let caller = ctx.caller(args);
            let limit = arg_i64(args, "limit", 10).clamp(1, 1000) as usize;
            let result = ctx.stack.query_metric(&ws, metric, &caller, limit)?;
            Ok(serde_json::to_value(result)?)
        }
        "list_grants" => {
            let ws = ctx.workspace(args)?;
            let grants = ctx.stack.list_grants(&ws)?;
            Ok(json!({ "grants": grants }))
        }
        "query_audit_log" => {
            let ws = ctx.workspace(args)?;
            let limit = arg_i64(args, "limit", 50).clamp(1, 500);
            let logs = ctx.stack.query_logs(&ws, limit)?;
            Ok(json!({ "logs": logs }))
        }
        other => Err(ds_core::DsError::NotFound(format!("unknown tool: {other}"))),
    }
}

// ---- write-side helpers used by the REST API (and by tests) ----------------

/// Build an [`InstanceSpec`] from a JSON object.
pub fn instance_spec_from_json(value: &Value) -> ds_core::Result<InstanceSpec> {
    let name = require_str(value, "name")?.to_string();
    let engine: EngineType = arg_str(value, "engine")
        .unwrap_or("sqlite")
        .parse()
        .map_err(ds_core::DsError::Invalid)?;
    Ok(InstanceSpec {
        name,
        title: arg_str(value, "title").unwrap_or("").to_string(),
        engine,
        host: arg_str(value, "host").unwrap_or("").to_string(),
        port: arg_i64(value, "port", 0),
        username: arg_str(value, "username").unwrap_or("").to_string(),
        password: arg_str(value, "password").unwrap_or("").to_string(),
        database: arg_str(value, "database").unwrap_or("").to_string(),
        options: value.get("options").cloned().unwrap_or(json!({})),
        read_only: arg_bool(value, "read_only", true),
    })
}

/// Build a [`ClassificationSpec`] from a JSON object.
pub fn classification_spec_from_json(value: &Value) -> ds_core::Result<ClassificationSpec> {
    let level: SensitivityLevel = arg_str(value, "level")
        .unwrap_or("L3")
        .parse()
        .map_err(ds_core::DsError::Invalid)?;
    let mask: MaskStrategy = arg_str(value, "mask_strategy")
        .unwrap_or("full")
        .parse()
        .map_err(ds_core::DsError::Invalid)?;
    Ok(ClassificationSpec {
        name: require_str(value, "name")?.to_string(),
        level,
        description: arg_str(value, "description").unwrap_or("").to_string(),
        column_pattern: require_str(value, "column_pattern")?.to_string(),
        comment_pattern: arg_str(value, "comment_pattern").map(|s| s.to_string()),
        mask_strategy: mask,
        priority: arg_i64(value, "priority", 0),
        enabled: arg_bool(value, "enabled", true),
    })
}

/// Build a [`GrantSpec`] from a JSON object.
pub fn grant_spec_from_json(value: &Value) -> ds_core::Result<GrantSpec> {
    let max_level: SensitivityLevel = arg_str(value, "max_level")
        .unwrap_or("L2")
        .parse()
        .map_err(ds_core::DsError::Invalid)?;
    Ok(GrantSpec {
        principal: require_str(value, "principal")?.to_string(),
        database_id: arg_str(value, "database").unwrap_or("").to_string(),
        max_level,
        allow_write: arg_bool(value, "allow_write", false),
        expires_at: arg_str(value, "expires_at").map(|s| s.to_string()),
    })
}

/// Build a [`ModelSpec`] from a JSON object.
pub fn model_spec_from_json(value: &Value) -> ds_core::Result<ModelSpec> {
    Ok(ModelSpec {
        table: require_str(value, "table")?.to_string(),
        name: require_str(value, "name")?.to_string(),
        description: arg_str(value, "description").unwrap_or("").to_string(),
    })
}

/// Build a [`FieldSpec`] from a JSON object.
pub fn field_spec_from_json(value: &Value) -> ds_core::Result<FieldSpec> {
    let semantic_type: SemanticType = arg_str(value, "semantic_type")
        .unwrap_or("dimension")
        .parse()
        .map_err(ds_core::DsError::Invalid)?;
    Ok(FieldSpec {
        column: require_str(value, "column")?.to_string(),
        name: require_str(value, "name")?.to_string(),
        semantic_type,
        expression: arg_str(value, "expression").map(|s| s.to_string()),
        unit: arg_str(value, "unit").map(|s| s.to_string()),
        description: arg_str(value, "description").unwrap_or("").to_string(),
        ordinal: arg_i64(value, "ordinal", 0),
    })
}

/// Build a [`MetricSpec`] from a JSON object.
pub fn metric_spec_from_json(value: &Value) -> ds_core::Result<MetricSpec> {
    Ok(MetricSpec {
        name: require_str(value, "name")?.to_string(),
        display_name: arg_str(value, "display_name").unwrap_or("").to_string(),
        expression: require_str(value, "expression")?.to_string(),
        aggregation: arg_str(value, "aggregation").unwrap_or("sum").to_string(),
        description: arg_str(value, "description").unwrap_or("").to_string(),
        synonyms: value
            .get("synonyms")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// The tool catalogue as JSON values (used by `tools/list`).
pub fn definitions() -> Vec<Value> {
    tool_definitions()
}
