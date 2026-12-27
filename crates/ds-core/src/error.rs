use serde::{Deserialize, Serialize};

/// Unified error type shared by store, connectors, services and transport layers.
#[derive(Debug, thiserror::Error)]
pub enum DsError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid argument: {0}")]
    Invalid(String),
    #[error("already exists: {0}")]
    Conflict(String),
    #[error("permission denied: {0}")]
    Denied(String),
    /// Missing or invalid credentials (401, carries a `WWW-Authenticate` challenge).
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("storage error: {0}")]
    Db(String),
    #[error("connector error: {0}")]
    Connector(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("internal error: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, DsError>;

impl DsError {
    /// Stable machine-readable code used by REST + MCP error envelopes.
    pub fn code(&self) -> &'static str {
        match self {
            DsError::NotFound(_) => "NOT_FOUND",
            DsError::Invalid(_) => "INVALID_ARGUMENT",
            DsError::Conflict(_) => "ALREADY_EXISTS",
            DsError::Denied(_) => "PERMISSION_DENIED",
            DsError::Unauthorized(_) => "UNAUTHORIZED",
            DsError::Db(_) => "STORAGE_ERROR",
            DsError::Connector(_) => "CONNECTOR_ERROR",
            DsError::Unsupported(_) => "UNSUPPORTED",
            DsError::Internal(_) => "INTERNAL",
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            DsError::NotFound(_) => 404,
            DsError::Invalid(_) => 400,
            DsError::Conflict(_) => 409,
            DsError::Denied(_) => 403,
            DsError::Unauthorized(_) => 401,
            DsError::Unsupported(_) => 501,
            DsError::Db(_) | DsError::Connector(_) | DsError::Internal(_) => 500,
        }
    }
}

impl From<serde_json::Error> for DsError {
    fn from(e: serde_json::Error) -> Self {
        DsError::Internal(format!("json: {e}"))
    }
}

/// Serialize as `{ "code": ..., "message": ... }` for transport layers.
#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

impl From<&DsError> for ErrorBody {
    fn from(e: &DsError) -> Self {
        ErrorBody {
            code: e.code().to_string(),
            message: e.to_string(),
        }
    }
}
