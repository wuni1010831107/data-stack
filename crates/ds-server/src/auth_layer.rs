//! Authentication layer for the HTTP transport.
//!
//! The router is split in two: a *public* router (health, engines, OAuth
//! endpoints, protected-resource metadata) and a *protected* router wrapped in
//! [`auth_middleware`], which:
//!
//! 1. authenticates the caller (bearer JWT or session cookie),
//! 2. rejects 401 with an RFC 6750 `WWW-Authenticate` challenge,
//! 3. enforces the coarse scope required by the route,
//! 4. enforces the token's workspace binding against `{ws}`,
//! 5. stores the [`Principal`] in the request extensions for handlers.

use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use ds_auth::session;
use ds_auth::AuthService;
use ds_core::{DsError, ErrorBody, Principal, Scope};

use crate::{ApiError, AppState};

/// Everything the protected router needs.
#[derive(Clone)]
pub struct AuthLayer {
    pub service: Arc<AuthService>,
}

// ---------------------------------------------------------------- middleware

/// Authenticate + authorize every request on the protected router.
pub async fn auth_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(auth) = state.auth.clone() else {
        // Auth disabled: behave as an anonymous admin.
        let mut request = request;
        request.extensions_mut().insert(Principal::anonymous());
        return next.run(request).await;
    };

    let headers = request.headers().clone();
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let cookie_header = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let session_id = cookie_header.and_then(session::session_from_cookie_header);

    let principal = match auth.authenticate(authorization, session_id.as_deref()) {
        Ok(p) => p,
        Err(e) => return challenge(&auth, &e),
    };

    // ---- scope check --------------------------------------------------
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let required = required_scope(&method, &path);
    if !principal.has(required) {
        return forbidden(&principal, required);
    }

    // ---- workspace binding --------------------------------------------
    if let Some(ws) = workspace_segment(&path) {
        if let Ok(ws_record) = state.stack.get_workspace(&ws) {
            if !principal.may_access_workspace(&ws_record.id, &ws_record.name) {
                return forbidden_workspace(&principal, &ws);
            }
        }
    }

    let mut request = request;
    request.extensions_mut().insert(principal);
    next.run(request).await
}

/// Coarse scope required by a route, derived from method + path suffix.
fn required_scope(method: &Method, path: &str) -> Scope {
    if path.ends_with("/query") || path.ends_with("/metric-query") {
        return Scope::Query;
    }
    if path.ends_with("/query-logs") || path.ends_with("/mcp-logs") {
        return Scope::Audit;
    }
    if path.ends_with("/sync") || path.ends_with("/classify") {
        return Scope::Admin;
    }
    if path == "/mcp" {
        return Scope::Mcp;
    }
    match *method {
        Method::GET => Scope::Read,
        _ => Scope::Write,
    }
}

/// Extract the first path segment after `/api/workspaces/`.
fn workspace_segment(path: &str) -> Option<String> {
    let rest = path.split("/api/workspaces/").nth(1)?;
    let seg = rest.split('/').next()?;
    if seg.is_empty() {
        None
    } else {
        Some(seg.to_string())
    }
}

fn challenge(auth: &AuthService, error: &DsError) -> Response {
    let public = auth.config().public_url.trim_end_matches('/');
    let metadata = format!("{public}/.well-known/oauth-protected-resource");
    let header_value = format!(
        "Bearer realm=\"data-stack\", resource_metadata=\"{metadata}\", error=\"invalid_token\", error_description=\"{}\"",
        error.to_string().replace('"', "'")
    );
    let body = ErrorBody::from(error);
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, header_value)],
        Json(json!({ "error": body })),
    )
        .into_response()
}

fn forbidden(principal: &Principal, required: Scope) -> Response {
    let err = DsError::Denied(format!(
        "principal `{}` lacks scope `{required}`",
        principal.subject
    ));
    let status = StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::FORBIDDEN);
    let body = ErrorBody::from(&err);
    (status, Json(json!({ "error": body }))).into_response()
}

fn forbidden_workspace(principal: &Principal, workspace: &str) -> Response {
    let err = DsError::Denied(format!(
        "token for `{}` is bound to workspace `{}` and may not access `{workspace}`",
        principal.subject,
        principal.workspace.clone().unwrap_or_default()
    ));
    let body = ErrorBody::from(&err);
    (StatusCode::FORBIDDEN, Json(json!({ "error": body }))).into_response()
}

// ------------------------------------------------------------ public routes

/// OAuth endpoints + discovery metadata. Never behind the auth middleware.
pub fn public_router(state: AppState) -> Router {
    Router::new()
        .route("/auth/config", get(auth_config))
        .route("/auth/login", get(auth_login))
        .route("/auth/callback", get(auth_callback))
        .route("/auth/logout", post(auth_logout))
        .route("/auth/logout-idp", get(auth_logout_redirect))
        .route("/auth/me", get(auth_me))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route("/api/health", get(crate::health))
        .with_state(state)
}

/// RFC 9728 protected resource metadata.
async fn protected_resource_metadata(State(state): State<AppState>) -> Json<Value> {
    let Some(auth) = state.auth.clone() else {
        return Json(json!({ "resource": "", "authorization_servers": [] }));
    };
    let cfg = auth.config();
    let public = cfg.public_url.trim_end_matches('/');
    Json(json!({
        "resource": public,
        "authorization_servers": [cfg.issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": Scope::ALL.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        "resource_name": "data-stack",
        "resource_documentation": format!("{public}/api/engines"),
    }))
}

/// `GET /auth/config` — non-secret provider information, also used by the CLI.
async fn auth_config(State(state): State<AppState>) -> Json<Value> {
    match &state.auth {
        Some(auth) => Json(auth.describe()),
        None => Json(json!({ "enabled": false, "reason": "authentication disabled" })),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    #[serde(default)]
    return_to: Option<String>,
}

/// `GET /auth/login` — redirect the browser to the IdP (authorization code + PKCE).
async fn auth_login(State(state): State<AppState>, Query(q): Query<LoginQuery>) -> Response {
    let Some(auth) = state.auth.clone() else {
        return Redirect::to("/").into_response();
    };
    let return_to = q.return_to.unwrap_or_else(|| "/".to_string());
    match auth.start_login(&return_to) {
        Ok((url, _state)) => Redirect::to(&url).into_response(),
        Err(e) => ApiError(e).into_response(),
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

/// `GET /auth/callback` — exchange the code, mint a session, set the cookie.
async fn auth_callback(
    State(state): State<AppState>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(auth) = state.auth.clone() else {
        return Redirect::to("/").into_response();
    };
    if let Some(error) = q.error {
        let detail = q.error_description.unwrap_or_default();
        let _ = auth.store().insert_auth_log(
            "",
            &auth.config().issuer,
            "session",
            "login_failed",
            false,
            &format!("{error}: {detail}"),
        );
        return ApiError(DsError::Unauthorized(format!("IdP returned {error}: {detail}")))
            .into_response();
    }
    let (Some(code), Some(state_param)) = (q.code, q.state) else {
        return ApiError(DsError::Invalid(
            "callback requires `code` and `state` query parameters".into(),
        ))
        .into_response();
    };

    match auth.complete_login(&code, &state_param) {
        Ok((session_id, return_to)) => {
            let secure = session::is_secure(&auth.config().public_url);
            let cookie = session::session_cookie(
                &session_id,
                auth.config().session_ttl_secs,
                secure,
            );
            let mut response = Redirect::to(&return_to).into_response();
            if let Ok(value) = header::HeaderValue::from_str(&cookie) {
                response.headers_mut().insert(header::SET_COOKIE, value);
            }
            response
        }
        Err(e) => ApiError(e).into_response(),
    }
}

/// `POST /auth/logout` — revoke the session and clear the cookie.
async fn auth_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let Some(auth) = state.auth.clone() else {
        return Json(json!({ "logged_out": true })).into_response();
    };
    let session_id = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(session::session_from_cookie_header);
    if let Some(id) = session_id {
        let _ = auth.revoke_session(&id);
    }
    let secure = session::is_secure(&auth.config().public_url);
    let mut response = Json(json!({ "logged_out": true })).into_response();
    if let Ok(value) = header::HeaderValue::from_str(&session::clear_cookie(secure)) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

/// `GET /auth/me` — the caller's identity, for the UI and `ds auth whoami`.
async fn auth_me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let Some(auth) = state.auth.clone() else {
        return Json(json!({ "principal": Principal::anonymous() })).into_response();
    };
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let session_id = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(session::session_from_cookie_header);
    match auth.authenticate(authorization, session_id.as_deref()) {
        Ok(principal) => Json(json!({ "principal": principal })).into_response(),
        Err(e) => challenge(&auth, &e),
    }
}

/// `GET /auth/logout` convenience: redirect to the IdP end-session endpoint.
async fn auth_logout_redirect(State(state): State<AppState>) -> Response {
    match &state.auth {
        Some(auth) => {
            let url = auth.logout_url();
            if url.is_empty() {
                Redirect::to("/").into_response()
            } else {
                Redirect::to(&url).into_response()
            }
        }
        None => Redirect::to("/").into_response(),
    }
}

// ------------------------------------------------------- small extractors

/// Handler-side access to the authenticated caller.
pub async fn principal_of(Extension(p): Extension<Principal>) -> Json<Principal> {
    Json(p)
}

// Re-exported so `lib.rs` can wire the route without importing axum pieces.
pub fn logout_route() -> Router<AppState> {
    Router::new().route("/auth/logout-idp", get(auth_logout_redirect))
}

// Keep unused import warnings away: these are used conditionally above.
#[allow(dead_code)]
fn _types(_: Path<String>) {}
