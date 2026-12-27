//! HTTP transport: REST API + MCP endpoint on one router.

pub mod auth_layer;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use ds_auth::AuthService;
use ds_core::{DsError, ErrorBody};
use ds_mcp::McpServer;
use ds_service::DataStack;

/// Shared application state.
#[derive(Clone)]
pub struct AppState {
    pub stack: DataStack,
    pub mcp: Arc<McpServer>,
    /// `None` means authentication is disabled (local development).
    pub auth: Option<Arc<AuthService>>,
}

impl AppState {
    pub fn new(stack: DataStack) -> Self {
        let mcp = Arc::new(McpServer::new(stack.clone()));
        AppState {
            stack,
            mcp,
            auth: None,
        }
    }

    /// Attach an OAuth 2.1 resource-server configuration.
    pub fn with_auth(mut self, auth: Arc<AuthService>) -> Self {
        self.auth = Some(auth);
        self
    }
}

/// Error wrapper that renders `{ "error": { code, message } }`.
pub struct ApiError(pub DsError);

impl From<DsError> for ApiError {
    fn from(e: DsError) -> Self {
        ApiError(e)
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        ApiError(DsError::Internal(format!("json: {e}")))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = ErrorBody::from(&self.0);
        (status, Json(json!({ "error": body }))).into_response()
    }
}

type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

/// Build the full router.
///
/// Public routes (health, OAuth endpoints, RFC 9728 metadata) are never behind
/// authentication. Everything else is wrapped in [`auth_layer::auth_middleware`].
pub fn router(state: AppState) -> Router {
    let public = auth_layer::public_router(state.clone());
    let protected = protected_router(state.clone()).layer(middleware::from_fn_with_state(
        state.clone(),
        auth_layer::auth_middleware,
    ));

    public.merge(protected)
}

/// Routes that require an authenticated principal.
fn protected_router(state: AppState) -> Router {
    Router::new()
        .route("/api/engines", get(list_engines))
        // workspaces
        .route("/api/workspaces", get(list_workspaces).post(create_workspace))
        .route(
            "/api/workspaces/{ws}",
            get(get_workspace).patch(update_workspace).delete(delete_workspace),
        )
        .route("/api/workspaces/{ws}/summary", get(workspace_summary))
        // instances
        .route(
            "/api/workspaces/{ws}/instances",
            get(list_instances).post(create_instance),
        )
        .route(
            "/api/workspaces/{ws}/instances/{instance}",
            get(get_instance).patch(update_instance).delete(delete_instance),
        )
        .route("/api/workspaces/{ws}/instances/{instance}/ping", post(ping_instance))
        .route("/api/workspaces/{ws}/instances/{instance}/sync", post(sync_instance))
        // databases
        .route("/api/workspaces/{ws}/databases", get(list_databases))
        .route(
            "/api/workspaces/{ws}/databases/{database}",
            get(get_database).delete(delete_database),
        )
        .route("/api/workspaces/{ws}/databases/{database}/sync", post(sync_database))
        .route("/api/workspaces/{ws}/databases/{database}/tables", get(list_tables))
        .route(
            "/api/workspaces/{ws}/databases/{database}/outline",
            get(database_outline),
        )
        .route(
            "/api/workspaces/{ws}/databases/{database}/classify",
            post(classify_database),
        )
        // tables
        .route("/api/workspaces/{ws}/tables/{table}", get(describe_table))
        .route("/api/workspaces/{ws}/tables/{table}/columns", get(list_columns))
        .route(
            "/api/workspaces/{ws}/tables/{table}/columns/{column}/classification",
            patch(set_column_classification),
        )
        // query + audit
        .route("/api/workspaces/{ws}/query", post(run_query))
        .route("/api/workspaces/{ws}/query-logs", get(query_logs))
        .route("/api/workspaces/{ws}/mcp-logs", get(mcp_logs))
        // access grants
        .route(
            "/api/workspaces/{ws}/grants",
            get(list_grants).post(upsert_grant),
        )
        .route("/api/workspaces/{ws}/grants/{grant}", delete(delete_grant))
        // classifications
        .route(
            "/api/workspaces/{ws}/classifications",
            get(list_classifications).post(create_classification),
        )
        .route(
            "/api/workspaces/{ws}/classifications/{name}",
            patch(update_classification).delete(delete_classification),
        )
        .route("/api/workspaces/{ws}/classify", post(classify_workspace))
        // semantic layer
        .route(
            "/api/workspaces/{ws}/semantic-models",
            get(list_semantic_models).post(create_semantic_model),
        )
        .route(
            "/api/workspaces/{ws}/semantic-models/{model}",
            get(get_semantic_model).delete(delete_semantic_model),
        )
        .route(
            "/api/workspaces/{ws}/semantic-models/{model}/fields",
            post(upsert_field),
        )
        .route(
            "/api/workspaces/{ws}/semantic-models/{model}/fields/{field}",
            delete(delete_field),
        )
        .route(
            "/api/workspaces/{ws}/semantic-models/{model}/metrics",
            post(upsert_metric),
        )
        .route(
            "/api/workspaces/{ws}/semantic-models/{model}/metrics/{metric}",
            delete(delete_metric),
        )
        .route("/api/workspaces/{ws}/metric-query", post(query_metric))
        // MCP over HTTP
        .route("/mcp", post(mcp_endpoint))
        .with_state(state)
}

// ---------------------------------------------------------------- health

/// Bind and serve the router until the process is terminated.
pub async fn serve(state: AppState, addr: &str) -> std::io::Result<std::net::SocketAddr> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    let app = router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(local)
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "data-stack", "version": env!("CARGO_PKG_VERSION") }))
}

async fn list_engines() -> Json<Value> {
    let engines: Vec<Value> = ds_core::EngineType::ALL
        .iter()
        .map(|e| {
            json!({
                "engine": e.as_str(),
                "executable": e.is_executable(),
                "default_port": e.default_port(),
                "multi_database": e.multi_database(),
            })
        })
        .collect();
    Json(json!({ "engines": engines }))
}

// ------------------------------------------------------------ workspaces

async fn list_workspaces(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!({ "workspaces": s.stack.list_workspaces()? })))
}

#[derive(Deserialize)]
struct CreateWorkspaceBody {
    name: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

async fn create_workspace(
    State(s): State<AppState>,
    Json(body): Json<CreateWorkspaceBody>,
) -> ApiResult<Value> {
    let ws = s
        .stack
        .create_workspace(&body.name, body.title.as_deref(), body.description.as_deref())?;
    Ok(Json(json!({ "workspace": ws })))
}

async fn get_workspace(State(s): State<AppState>, Path(ws): Path<String>) -> ApiResult<Value> {
    Ok(Json(json!({ "workspace": s.stack.get_workspace(&ws)? })))
}

#[derive(Deserialize)]
struct UpdateWorkspaceBody {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    strict_mode: Option<bool>,
}

async fn update_workspace(
    State(s): State<AppState>,
    Path(ws): Path<String>,
    Json(body): Json<UpdateWorkspaceBody>,
) -> ApiResult<Value> {
    let ws = s.stack.update_workspace(
        &ws,
        body.title.as_deref(),
        body.description.as_deref(),
        body.strict_mode,
    )?;
    Ok(Json(json!({ "workspace": ws })))
}

async fn delete_workspace(State(s): State<AppState>, Path(ws): Path<String>) -> ApiResult<Value> {
    s.stack.delete_workspace(&ws)?;
    Ok(Json(json!({ "deleted": true })))
}

async fn workspace_summary(State(s): State<AppState>, Path(ws): Path<String>) -> ApiResult<Value> {
    Ok(Json(serde_json::to_value(s.stack.workspace_summary(&ws)?)?))
}

// ------------------------------------------------------------- instances

async fn list_instances(State(s): State<AppState>, Path(ws): Path<String>) -> ApiResult<Value> {
    Ok(Json(json!({ "instances": s.stack.list_instances(&ws)? })))
}

async fn create_instance(
    State(s): State<AppState>,
    Path(ws): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Value> {
    let spec = ds_mcp::tools::instance_spec_from_json(&body)?;
    Ok(Json(json!({ "instance": s.stack.create_instance(&ws, &spec)? })))
}

async fn get_instance(
    State(s): State<AppState>,
    Path((ws, instance)): Path<(String, String)>,
) -> ApiResult<Value> {
    Ok(Json(json!({ "instance": s.stack.get_instance(&ws, &instance)? })))
}

async fn update_instance(
    State(s): State<AppState>,
    Path((ws, instance)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> ApiResult<Value> {
    let spec = ds_mcp::tools::instance_spec_from_json(&body)?;
    Ok(Json(json!({ "instance": s.stack.update_instance(&ws, &instance, &spec)? })))
}

async fn delete_instance(
    State(s): State<AppState>,
    Path((ws, instance)): Path<(String, String)>,
) -> ApiResult<Value> {
    s.stack.delete_instance(&ws, &instance)?;
    Ok(Json(json!({ "deleted": true })))
}

async fn ping_instance(
    State(s): State<AppState>,
    Path((ws, instance)): Path<(String, String)>,
) -> ApiResult<Value> {
    s.stack.ping_instance(&ws, &instance)?;
    Ok(Json(json!({ "reachable": true })))
}

async fn sync_instance(
    State(s): State<AppState>,
    Path((ws, instance)): Path<(String, String)>,
) -> ApiResult<Value> {
    Ok(Json(json!({ "reports": s.stack.sync_instance(&ws, &instance)? })))
}

// ------------------------------------------------------------- databases

#[derive(Deserialize)]
struct ListDatabasesQuery {
    #[serde(default)]
    instance: Option<String>,
}

async fn list_databases(
    State(s): State<AppState>,
    Path(ws): Path<String>,
    Query(q): Query<ListDatabasesQuery>,
) -> ApiResult<Value> {
    Ok(Json(json!({
        "databases": s.stack.list_databases(&ws, q.instance.as_deref())?
    })))
}

async fn get_database(
    State(s): State<AppState>,
    Path((ws, database)): Path<(String, String)>,
) -> ApiResult<Value> {
    Ok(Json(json!({ "database": s.stack.get_database(&ws, &database)? })))
}

async fn delete_database(
    State(s): State<AppState>,
    Path((ws, database)): Path<(String, String)>,
) -> ApiResult<Value> {
    s.stack.delete_database(&ws, &database)?;
    Ok(Json(json!({ "deleted": true })))
}

async fn sync_database(
    State(s): State<AppState>,
    Path((ws, database)): Path<(String, String)>,
) -> ApiResult<Value> {
    Ok(Json(json!({ "report": s.stack.sync_database(&ws, &database)? })))
}

async fn list_tables(
    State(s): State<AppState>,
    Path((ws, database)): Path<(String, String)>,
) -> ApiResult<Value> {
    Ok(Json(json!({ "tables": s.stack.list_tables(&ws, &database)? })))
}

async fn database_outline(
    State(s): State<AppState>,
    Path((ws, database)): Path<(String, String)>,
) -> ApiResult<Value> {
    Ok(Json(json!({ "tables": s.stack.database_outline(&ws, &database)? })))
}

async fn classify_database(
    State(s): State<AppState>,
    Path((ws, database)): Path<(String, String)>,
) -> ApiResult<Value> {
    Ok(Json(json!({ "report": s.stack.classify_database(&ws, &database)? })))
}

// ---------------------------------------------------------------- tables

async fn describe_table(
    State(s): State<AppState>,
    Path((ws, table)): Path<(String, String)>,
) -> ApiResult<Value> {
    Ok(Json(serde_json::to_value(s.stack.describe_table(&ws, &table)?)?))
}

async fn list_columns(
    State(s): State<AppState>,
    Path((ws, table)): Path<(String, String)>,
) -> ApiResult<Value> {
    Ok(Json(json!({ "columns": s.stack.list_columns(&ws, &table)? })))
}

#[derive(Deserialize)]
struct ColumnClassificationBody {
    #[serde(default)]
    classification: Option<String>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    mask_strategy: Option<String>,
}

async fn set_column_classification(
    State(s): State<AppState>,
    Path((ws, table, column)): Path<(String, String, String)>,
    Json(body): Json<ColumnClassificationBody>,
) -> ApiResult<Value> {
    let level = match &body.level {
        Some(l) => Some(l.parse().map_err(DsError::Invalid)?),
        None => None,
    };
    let mask = match &body.mask_strategy {
        Some(m) => Some(m.parse().map_err(DsError::Invalid)?),
        None => None,
    };
    let updated = s.stack.set_column_classification(
        &ws,
        &table,
        &column,
        body.classification.as_deref(),
        level,
        mask,
    )?;
    Ok(Json(json!({ "column": updated })))
}

// ----------------------------------------------------------- query + audit

#[derive(Deserialize)]
struct QueryBody {
    database: String,
    sql: String,
    #[serde(default)]
    caller: Option<String>,
    #[serde(default)]
    max_rows: Option<usize>,
}

async fn run_query(
    State(s): State<AppState>,
    Path(ws): Path<String>,
    Json(body): Json<QueryBody>,
) -> ApiResult<Value> {
    let mut req = ds_service::access::QueryRequest::new(&ws, &body.database, &body.sql);
    if let Some(caller) = &body.caller {
        req = req.with_caller(caller);
    }
    if let Some(max) = body.max_rows {
        req = req.with_max_rows(max);
    }
    Ok(Json(serde_json::to_value(s.stack.query(&req)?)?))
}

#[derive(Deserialize)]
struct LimitQuery {
    #[serde(default)]
    limit: Option<i64>,
}

async fn query_logs(
    State(s): State<AppState>,
    Path(ws): Path<String>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Value> {
    Ok(Json(json!({
        "logs": s.stack.query_logs(&ws, q.limit.unwrap_or(50))?
    })))
}

async fn mcp_logs(
    State(s): State<AppState>,
    Path(ws): Path<String>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Value> {
    Ok(Json(json!({
        "logs": s.stack.mcp_logs(&ws, q.limit.unwrap_or(50))?
    })))
}

// --------------------------------------------------------------- grants

async fn list_grants(State(s): State<AppState>, Path(ws): Path<String>) -> ApiResult<Value> {
    Ok(Json(json!({ "grants": s.stack.list_grants(&ws)? })))
}

async fn upsert_grant(
    State(s): State<AppState>,
    Path(ws): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Value> {
    let spec = ds_mcp::tools::grant_spec_from_json(&body)?;
    Ok(Json(json!({ "grant": s.stack.upsert_grant(&ws, &spec)? })))
}

async fn delete_grant(
    State(s): State<AppState>,
    Path((ws, grant)): Path<(String, String)>,
) -> ApiResult<Value> {
    s.stack.delete_grant(&ws, &grant)?;
    Ok(Json(json!({ "deleted": true })))
}

// ------------------------------------------------------ classifications

async fn list_classifications(State(s): State<AppState>, Path(ws): Path<String>) -> ApiResult<Value> {
    Ok(Json(json!({ "classifications": s.stack.list_classifications(&ws)? })))
}

async fn create_classification(
    State(s): State<AppState>,
    Path(ws): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Value> {
    let spec = ds_mcp::tools::classification_spec_from_json(&body)?;
    Ok(Json(json!({ "classification": s.stack.create_classification(&ws, &spec)? })))
}

async fn update_classification(
    State(s): State<AppState>,
    Path((ws, name)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> ApiResult<Value> {
    let spec = ds_mcp::tools::classification_spec_from_json(&body)?;
    Ok(Json(json!({ "classification": s.stack.update_classification(&ws, &name, &spec)? })))
}

async fn delete_classification(
    State(s): State<AppState>,
    Path((ws, name)): Path<(String, String)>,
) -> ApiResult<Value> {
    s.stack.delete_classification(&ws, &name)?;
    Ok(Json(json!({ "deleted": true })))
}

async fn classify_workspace(State(s): State<AppState>, Path(ws): Path<String>) -> ApiResult<Value> {
    Ok(Json(json!({ "reports": s.stack.classify_workspace(&ws)? })))
}

// ------------------------------------------------------- semantic layer

async fn list_semantic_models(
    State(s): State<AppState>,
    Path(ws): Path<String>,
) -> ApiResult<Value> {
    Ok(Json(json!({ "models": s.stack.list_semantic_models(&ws)? })))
}

async fn create_semantic_model(
    State(s): State<AppState>,
    Path(ws): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Value> {
    let spec = ds_mcp::tools::model_spec_from_json(&body)?;
    Ok(Json(json!({ "model": s.stack.create_semantic_model(&ws, &spec)? })))
}

async fn get_semantic_model(
    State(s): State<AppState>,
    Path((ws, model)): Path<(String, String)>,
) -> ApiResult<Value> {
    Ok(Json(serde_json::to_value(s.stack.get_semantic_model(&ws, &model)?)?))
}

async fn delete_semantic_model(
    State(s): State<AppState>,
    Path((ws, model)): Path<(String, String)>,
) -> ApiResult<Value> {
    s.stack.delete_semantic_model(&ws, &model)?;
    Ok(Json(json!({ "deleted": true })))
}

async fn upsert_field(
    State(s): State<AppState>,
    Path((ws, model)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> ApiResult<Value> {
    let spec = ds_mcp::tools::field_spec_from_json(&body)?;
    Ok(Json(json!({ "field": s.stack.upsert_semantic_field(&ws, &model, &spec)? })))
}

async fn delete_field(
    State(s): State<AppState>,
    Path((ws, model, field)): Path<(String, String, String)>,
) -> ApiResult<Value> {
    s.stack.delete_semantic_field(&ws, &model, &field)?;
    Ok(Json(json!({ "deleted": true })))
}

async fn upsert_metric(
    State(s): State<AppState>,
    Path((ws, model)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> ApiResult<Value> {
    let spec = ds_mcp::tools::metric_spec_from_json(&body)?;
    Ok(Json(json!({ "metric": s.stack.upsert_metric(&ws, &model, &spec)? })))
}

async fn delete_metric(
    State(s): State<AppState>,
    Path((ws, model, metric)): Path<(String, String, String)>,
) -> ApiResult<Value> {
    s.stack.delete_metric(&ws, &model, &metric)?;
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
struct MetricQueryBody {
    metric: String,
    #[serde(default)]
    caller: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn query_metric(
    State(s): State<AppState>,
    Path(ws): Path<String>,
    Json(body): Json<MetricQueryBody>,
) -> ApiResult<Value> {
    let caller = body.caller.clone().unwrap_or_else(|| "api-client".to_string());
    let limit = body.limit.unwrap_or(10);
    Ok(Json(serde_json::to_value(
        s.stack.query_metric(&ws, &body.metric, &caller, limit)?,
    )?))
}

// ------------------------------------------------------------------ MCP

async fn mcp_endpoint(State(s): State<AppState>, body: String) -> Response {
    match s.mcp.handle(&body) {
        Some(response) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            response,
        )
            .into_response(),
        // Notifications get an empty 202 per the MCP streamable-HTTP spec.
        None => StatusCode::ACCEPTED.into_response(),
    }
}
