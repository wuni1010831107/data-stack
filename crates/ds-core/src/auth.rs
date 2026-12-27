//! Authentication / authorization vocabulary.
//!
//! The platform itself is a pure OAuth 2.1 *resource server*: tokens are issued
//! by an external IdP (Keycloak, Microsoft Entra ID, Auth0, or any OIDC provider)
//! and validated locally against the IdP's JWKS. Nothing here talks to the
//! network — see the `ds-auth` crate for discovery, JWKS caching and JWT
//! verification.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Supported identity provider families.
///
/// Each family has slightly different endpoint paths; the preset encodes that
/// knowledge so operators only supply the issuer URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdpPreset {
    Keycloak,
    Entra,
    Auth0,
    /// Any OIDC provider that publishes `/.well-known/openid-configuration`.
    Generic,
    /// Local in-process issuer used by tests.
    Mock,
}

impl IdpPreset {
    pub const ALL: &'static [IdpPreset] = &[
        IdpPreset::Keycloak,
        IdpPreset::Entra,
        IdpPreset::Auth0,
        IdpPreset::Generic,
        IdpPreset::Mock,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            IdpPreset::Keycloak => "keycloak",
            IdpPreset::Entra => "entra",
            IdpPreset::Auth0 => "auth0",
            IdpPreset::Generic => "generic",
            IdpPreset::Mock => "mock",
        }
    }

    /// Endpoint paths relative to the issuer base, when the provider follows a
    /// fixed layout. `None` means we must rely on OIDC discovery.
    pub fn static_paths(&self) -> Option<EndpointPaths> {
        match self {
            IdpPreset::Keycloak => Some(EndpointPaths {
                authorize: "protocol/openid-connect/auth",
                token: "protocol/openid-connect/token",
                jwks: "protocol/openid-connect/certs",
                logout: Some("protocol/openid-connect/logout"),
                userinfo: Some("protocol/openid-connect/userinfo"),
                discovery: "protocol/openid-connect/userinfo",
            }),
            IdpPreset::Entra => None,
            IdpPreset::Auth0 => Some(EndpointPaths {
                authorize: "authorize",
                token: "oauth/token",
                jwks: ".well-known/jwks.json",
                logout: Some("v2/logout"),
                userinfo: Some("userinfo"),
                discovery: ".well-known/openid-configuration",
            }),
            IdpPreset::Generic | IdpPreset::Mock => None,
        }
    }
}

impl fmt::Display for IdpPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IdpPreset {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase();
        match norm.as_str() {
            "keycloak" | "kc" => Ok(IdpPreset::Keycloak),
            "entra" | "entra_id" | "azure" | "azure_ad" | "microsoft" => Ok(IdpPreset::Entra),
            "auth0" => Ok(IdpPreset::Auth0),
            "generic" | "oidc" | "openid" => Ok(IdpPreset::Generic),
            "mock" | "local" => Ok(IdpPreset::Mock),
            other => Err(format!("unknown idp preset: {other}")),
        }
    }
}

/// Relative endpoint paths for providers with a fixed layout.
#[derive(Debug, Clone, Copy)]
pub struct EndpointPaths {
    pub authorize: &'static str,
    pub token: &'static str,
    pub jwks: &'static str,
    pub logout: Option<&'static str>,
    pub userinfo: Option<&'static str>,
    pub discovery: &'static str,
}

/// Coarse-grained permissions the platform understands.
///
/// Roles are bundles of scopes; individual scopes can also be granted directly
/// through the IdP's `scope` claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Read workspace metadata, instances, databases, tables, semantic models.
    Read,
    /// Create/update/delete workspaces, instances, classifications, semantic models.
    Write,
    /// Trigger metadata sync and classification runs.
    Admin,
    /// Execute SQL through the governed query path.
    Query,
    /// Read the audit trail.
    Audit,
    /// Invoke MCP tools.
    Mcp,
}

impl Scope {
    pub const ALL: &'static [Scope] = &[
        Scope::Read,
        Scope::Write,
        Scope::Admin,
        Scope::Query,
        Scope::Audit,
        Scope::Mcp,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Scope::Read => "datastack:read",
            Scope::Write => "datastack:write",
            Scope::Admin => "datastack:admin",
            Scope::Query => "datastack:query",
            Scope::Audit => "datastack:audit",
            Scope::Mcp => "datastack:mcp",
        }
    }

    /// Short form without the `datastack:` prefix, accepted in token claims.
    pub fn short(&self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::Write => "write",
            Scope::Admin => "admin",
            Scope::Query => "query",
            Scope::Audit => "audit",
            Scope::Mcp => "mcp",
        }
    }

    pub fn parse_loose(s: &str) -> Option<Scope> {
        let norm = s.trim().to_ascii_lowercase();
        let norm = norm
            .strip_prefix("datastack:")
            .or_else(|| norm.strip_prefix("datastack."))
            .unwrap_or(&norm);
        Scope::ALL.iter().copied().find(|x| x.short() == norm)
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Scope {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Scope::parse_loose(s).ok_or_else(|| format!("unknown scope: {s}"))
    }
}

/// Roles map to scope bundles. A role name is looked up in the token's role
/// claim (configurable), or inferred from the IdP group/role name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Full control.
    Admin,
    /// Read + write metadata (instances, classifications, semantic models).
    Developer,
    /// Read + query.
    Analyst,
    /// Read + audit.
    Auditor,
    /// Read only.
    Viewer,
}

impl Role {
    pub const ALL: &'static [Role] = &[
        Role::Admin,
        Role::Developer,
        Role::Analyst,
        Role::Auditor,
        Role::Viewer,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Developer => "developer",
            Role::Analyst => "analyst",
            Role::Auditor => "auditor",
            Role::Viewer => "viewer",
        }
    }

    pub fn scopes(&self) -> &'static [Scope] {
        match self {
            Role::Admin => &[Scope::Read, Scope::Write, Scope::Admin, Scope::Query, Scope::Audit, Scope::Mcp],
            Role::Developer => &[Scope::Read, Scope::Write, Scope::Query, Scope::Mcp],
            Role::Analyst => &[Scope::Read, Scope::Query, Scope::Mcp],
            Role::Auditor => &[Scope::Read, Scope::Audit],
            Role::Viewer => &[Scope::Read],
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase();
        // Accept IdP-specific spellings such as `data-stack-admin`.
        let norm = norm
            .strip_prefix("data-stack-")
            .or_else(|| norm.strip_prefix("datastack-"))
            .or_else(|| norm.strip_prefix("datastack_"))
            .unwrap_or(&norm);
        Role::ALL
            .iter()
            .copied()
            .find(|r| r.as_str() == norm)
            .ok_or_else(|| format!("unknown role: {s}"))
    }
}

/// How the caller proved their identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    /// Authorization header `Bearer <jwt>` validated against the IdP JWKS.
    Bearer,
    /// Browser login flow: an opaque session cookie backed by a server session.
    Session,
    /// Auth disabled (local development).
    Anonymous,
}

impl AuthMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthMethod::Bearer => "bearer",
            AuthMethod::Session => "session",
            AuthMethod::Anonymous => "anonymous",
        }
    }
}

/// The authenticated caller. Produced by `ds-auth`, consumed by the services.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Principal {
    /// Stable subject id (`sub` claim).
    pub subject: String,
    pub email: String,
    pub name: String,
    /// Token issuer, used to bind the principal to a configured provider.
    pub issuer: String,
    /// Workspace the token is allowed to act in, taken from the tenant claim.
    pub workspace: Option<String>,
    pub roles: Vec<Role>,
    pub scopes: Vec<Scope>,
    /// Expiry as unix seconds.
    pub expires_at: i64,
    pub method: AuthMethod,
}

impl Principal {
    /// Anonymous caller used when authentication is disabled.
    pub fn anonymous() -> Self {
        Principal {
            subject: "anonymous".into(),
            email: String::new(),
            name: "Anonymous".into(),
            issuer: String::new(),
            workspace: None,
            roles: vec![Role::Admin],
            scopes: Scope::ALL.to_vec(),
            expires_at: i64::MAX,
            method: AuthMethod::Anonymous,
        }
    }

    pub fn has(&self, scope: Scope) -> bool {
        self.scopes.contains(&scope)
    }

    pub fn require(&self, scope: Scope) -> ds_core_result::Result<()> {
        if self.has(scope) {
            Ok(())
        } else {
            Err(ds_core_result::DsError::Denied(format!(
                "principal `{}` lacks scope `{}`",
                self.subject,
                scope
            )))
        }
    }

    /// Workspace binding check: a token bound to workspace A may not act in B.
    pub fn may_access_workspace(&self, workspace_id: &str, workspace_name: &str) -> bool {
        match &self.workspace {
            None => true,
            Some(bound) => bound == workspace_id || bound == workspace_name,
        }
    }
}

/// Alias so this module does not need to import the crate root.
mod ds_core_result {
    pub use crate::error::{DsError, Result};
}

/// Runtime configuration for the resource server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    /// Master switch. When false every request is treated as an anonymous admin.
    pub enabled: bool,
    pub preset: IdpPreset,
    /// Issuer URL exactly as it appears in the token's `iss` claim.
    pub issuer: String,
    pub client_id: String,
    /// Only needed for the authorization-code + PKCE login flow.
    pub client_secret: String,
    /// Scopes requested during login.
    pub scopes: Vec<String>,
    /// Expected `aud` claim. Empty = do not check audience.
    pub audience: String,
    /// Claim that carries the workspace binding (tenant / org / group).
    pub workspace_claim: String,
    /// Claim that carries roles.
    pub role_claim: String,
    /// Prefix stripping for role values, e.g. `data-stack-`.
    pub allow_anonymous: bool,
    /// Lifetime of a browser session.
    pub session_ttl_secs: i64,
    /// Public base URL of this server (used to build the redirect URI).
    pub public_url: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        AuthConfig {
            enabled: false,
            preset: IdpPreset::Generic,
            issuer: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            audience: String::new(),
            workspace_claim: "tenant".into(),
            role_claim: "roles".into(),
            allow_anonymous: false,
            session_ttl_secs: 8 * 3600,
            public_url: "http://127.0.0.1:8899".into(),
        }
    }
}

impl AuthConfig {
    pub fn redirect_uri(&self) -> String {
        format!("{}/auth/callback", self.public_url.trim_end_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_parsing() {
        assert_eq!("keycloak".parse::<IdpPreset>().unwrap(), IdpPreset::Keycloak);
        assert_eq!("Azure_AD".parse::<IdpPreset>().unwrap(), IdpPreset::Entra);
        assert_eq!("auth0".parse::<IdpPreset>().unwrap(), IdpPreset::Auth0);
        assert!("nope".parse::<IdpPreset>().is_err());
    }

    #[test]
    fn scope_parsing_accepts_prefixed_and_short_forms() {
        assert_eq!("datastack:query".parse::<Scope>().unwrap(), Scope::Query);
        assert_eq!("query".parse::<Scope>().unwrap(), Scope::Query);
        assert_eq!("datastack.write".parse::<Scope>().unwrap(), Scope::Write);
        assert!("bogus".parse::<Scope>().is_err());
    }

    #[test]
    fn roles_expand_to_scopes() {
        assert!(Role::Admin.scopes().contains(&Scope::Admin));
        assert!(Role::Analyst.scopes().contains(&Scope::Query));
        assert!(!Role::Analyst.scopes().contains(&Scope::Write));
        assert!(Role::Auditor.scopes().contains(&Scope::Audit));
        assert!(!Role::Auditor.scopes().contains(&Scope::Query));
        assert_eq!("data-stack-admin".parse::<Role>().unwrap(), Role::Admin);
    }

    #[test]
    fn workspace_binding() {
        let mut p = Principal::anonymous();
        p.workspace = Some("team-a".into());
        assert!(p.may_access_workspace("ws_1", "team-a"));
        assert!(!p.may_access_workspace("ws_2", "team-b"));

        let free = Principal::anonymous();
        assert!(free.may_access_workspace("anything", "anything"));
    }

    #[test]
    fn scope_enforcement() {
        let mut p = Principal::anonymous();
        p.scopes = vec![Scope::Read];
        assert!(p.require(Scope::Read).is_ok());
        assert!(p.require(Scope::Write).is_err());
    }
}
