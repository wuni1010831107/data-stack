//! OAuth 2.1 resource-server building blocks for the data-stack platform.
//!
//! The platform never issues tokens itself: an external IdP (Keycloak,
//! Microsoft Entra ID, Auth0, or any OIDC provider) is the authorization
//! server, and this crate validates what it issues.
//!
//! Layers:
//! * [`discovery`] — resolve IdP endpoints (preset layout, or OIDC discovery)
//! * [`jwks`] — fetch + cache the provider's public signing keys
//! * [`verify`] — verify a bearer JWT and turn it into a [`ds_core::Principal`]
//! * [`login`] — authorization-code + PKCE browser flow
//! * [`session`] — opaque server-side sessions issued after a successful login

pub mod discovery;
pub mod jwks;
pub mod login;
pub mod session;
pub mod verify;

use std::sync::{Arc, Mutex};

use ds_core::{AuthConfig, DsError, IdpPreset, Principal, Result};
use ds_store::Store;

use crate::discovery::ProviderEndpoints;
use crate::verify::TokenVerifier;

/// Everything the resource server needs to authenticate a request.
pub struct AuthService {
    config: AuthConfig,
    endpoints: ProviderEndpoints,
    verifier: TokenVerifier,
    store: Store,
}

impl AuthService {
    /// Build the service from configuration: resolve endpoints, then wire up the
    /// verifier against the provider's JWKS.
    ///
    /// For providers that need discovery and have no network access this fails;
    /// callers should fall back to `AuthConfig::default()` (auth disabled).
    pub fn from_config(config: AuthConfig, store: Store) -> Result<Self> {
        let endpoints = discovery::resolve_endpoints(&config)?;
        let verifier = TokenVerifier::new(config.clone(), endpoints.jwks_uri.clone());
        Ok(AuthService {
            config,
            endpoints,
            verifier,
            store,
        })
    }

    /// Build with explicitly supplied endpoints (tests, offline setups).
    pub fn with_endpoints(config: AuthConfig, endpoints: ProviderEndpoints, store: Store) -> Self {
        let verifier = TokenVerifier::new(config.clone(), endpoints.jwks_uri.clone());
        AuthService {
            config,
            endpoints,
            verifier,
            store,
        }
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    pub fn endpoints(&self) -> &ProviderEndpoints {
        &self.endpoints
    }

    pub fn verifier(&self) -> &TokenVerifier {
        &self.verifier
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Whether authentication is enforced.
    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    // ------------------------------------------------------------ principals

    /// Authenticate a request.
    ///
    /// Accepts either an `Authorization: Bearer <jwt>` header or a session
    /// cookie. Returns `Principal::anonymous()` when auth is disabled.
    pub fn authenticate(
        &self,
        authorization: Option<&str>,
        session_cookie: Option<&str>,
    ) -> Result<Principal> {
        if !self.config.enabled {
            return Ok(Principal::anonymous());
        }

        if let Some(header) = authorization {
            let token = header
                .strip_prefix("Bearer ")
                .or_else(|| header.strip_prefix("bearer "))
                .ok_or_else(|| {
                    DsError::Unauthorized(
                        "Authorization header must use the Bearer scheme".into(),
                    )
                })?;
            match self.verifier.verify(token.trim()) {
                Ok(principal) => {
                    let _ = self.store.insert_auth_log(
                        &principal.subject,
                        &principal.issuer,
                        "bearer",
                        "token_accepted",
                        true,
                        "",
                    );
                    return Ok(principal);
                }
                Err(e) => {
                    let _ = self.store.insert_auth_log(
                        "",
                        &self.config.issuer,
                        "bearer",
                        "token_rejected",
                        false,
                        &e.to_string(),
                    );
                    return Err(e);
                }
            }
        }

        if let Some(session_id) = session_cookie {
            if let Some(session) = self.store.find_live_session(session_id)? {
                return Ok(session.to_principal());
            }
            return Err(DsError::Unauthorized("session is missing or expired".into()));
        }

        Err(DsError::Unauthorized(
            "no bearer token or session cookie presented".into(),
        ))
    }

    // -------------------------------------------------------------- sessions

    /// Mint a session after a successful login and return its id (cookie value).
    pub fn issue_session(&self, principal: &Principal) -> Result<String> {
        let id = login::random_token(32);
        self.store
            .create_auth_session(&id, principal, self.config.session_ttl_secs)?;
        let _ = self.store.insert_auth_log(
            &principal.subject,
            &principal.issuer,
            "session",
            "login_succeeded",
            true,
            "",
        );
        Ok(id)
    }

    pub fn revoke_session(&self, session_id: &str) -> Result<()> {
        if let Ok(Some(session)) = self.store.get_auth_session(session_id) {
            let _ = self.store.insert_auth_log(
                &session.subject,
                &session.issuer,
                "session",
                "logout",
                true,
                "",
            );
        }
        self.store.revoke_auth_session(session_id)
    }

    /// Resolve a session id to a live session, without erroring on a stale one.
    pub fn live_session(&self, session_id: &str) -> Result<Option<ds_store::auth_repo::AuthSession>> {
        self.store.find_live_session(session_id)
    }

    // -------------------------------------------------------- login flow glue

    /// Start a login: persist state and return the URL to redirect the browser to.
    pub fn start_login(&self, return_to: &str) -> Result<(String, String)> {
        let redirect_uri = self.config.redirect_uri();
        let req = login::build_authorize_request(
            &self.config,
            &self.endpoints,
            &redirect_uri,
            return_to,
        );
        self.store.save_login_state(
            &req.state,
            &req.nonce,
            &req.code_verifier,
            &redirect_uri,
            return_to,
            600,
        )?;
        Ok((req.url, req.state))
    }

    /// Complete a login: consume the state, exchange the code, issue a session.
    ///
    /// Returns the session id and the URL the browser should be sent to next.
    pub fn complete_login(&self, code: &str, state: &str) -> Result<(String, String)> {
        let saved = self
            .store
            .take_login_state(state)?
            .ok_or_else(|| DsError::Unauthorized("login state is unknown or expired".into()))?;

        let principal = login::exchange_code(
            &self.config,
            &self.endpoints,
            &self.verifier,
            code,
            &saved.code_verifier,
            &saved.redirect_uri,
            &saved.nonce,
        )?;

        let session_id = self.issue_session(&principal)?;
        Ok((session_id, saved.return_to))
    }

    /// Build the IdP logout URL for a session.
    pub fn logout_url(&self) -> String {
        login::logout_url(&self.config, &self.endpoints, &self.config.public_url)
    }

    // ------------------------------------------------------------ diagnostics

    /// Summary used by `GET /auth/config` and the CLI.
    pub fn describe(&self) -> serde_json::Value {
        serde_json::json!({
            "enabled": self.config.enabled,
            "preset": self.config.preset.as_str(),
            "issuer": self.config.issuer,
            "client_id": self.config.client_id,
            "audience": self.config.audience,
            "scopes": self.config.scopes,
            "workspace_claim": self.config.workspace_claim,
            "role_claim": self.config.role_claim,
            "redirect_uri": self.config.redirect_uri(),
            "endpoints": {
                "authorize": self.endpoints.authorize_endpoint,
                "token": self.endpoints.token_endpoint,
                "jwks": self.endpoints.jwks_uri,
                "userinfo": self.endpoints.userinfo_endpoint,
                "end_session": self.endpoints.end_session_endpoint,
                "source": self.endpoints.source,
            }
        })
    }
}

/// Parse `.env`-style configuration into an [`AuthConfig`].
///
/// Recognised variables:
/// `DS_AUTH_ENABLED`, `DS_AUTH_PRESET`, `DS_ISSUER`, `DS_CLIENT_ID`,
/// `DS_CLIENT_SECRET`, `DS_AUDIENCE`, `DS_SCOPES`, `DS_WORKSPACE_CLAIM`,
/// `DS_ROLE_CLAIM`, `DS_PUBLIC_URL`, `DS_SESSION_TTL`.
pub fn config_from_env() -> AuthConfig {
    let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let mut cfg = AuthConfig::default();

    cfg.enabled = get("DS_AUTH_ENABLED")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false);
    if let Some(p) = get("DS_AUTH_PRESET") {
        if let Ok(preset) = p.parse::<IdpPreset>() {
            cfg.preset = preset;
        }
    }
    if let Some(v) = get("DS_ISSUER") {
        cfg.issuer = v;
    }
    if let Some(v) = get("DS_CLIENT_ID") {
        cfg.client_id = v;
    }
    if let Some(v) = get("DS_CLIENT_SECRET") {
        cfg.client_secret = v;
    }
    if let Some(v) = get("DS_AUDIENCE") {
        cfg.audience = v;
    }
    if let Some(v) = get("DS_SCOPES") {
        cfg.scopes = v
            .split(|c: char| c == ' ' || c == ',')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
    }
    if let Some(v) = get("DS_WORKSPACE_CLAIM") {
        cfg.workspace_claim = v;
    }
    if let Some(v) = get("DS_ROLE_CLAIM") {
        cfg.role_claim = v;
    }
    if let Some(v) = get("DS_PUBLIC_URL") {
        cfg.public_url = v;
    }
    if let Some(v) = get("DS_SESSION_TTL") {
        if let Ok(n) = v.parse::<i64>() {
            cfg.session_ttl_secs = n;
        }
    }
    cfg
}

/// Shared handle used by the HTTP layer.
pub type SharedAuth = Arc<Mutex<Option<Arc<AuthService>>>>;

#[cfg(test)]
mod tests {
    use super::*;
    use ds_core::IdpPreset;

    fn test_config() -> AuthConfig {
        AuthConfig {
            enabled: true,
            preset: IdpPreset::Keycloak,
            issuer: "https://kc.example.com/realms/demo".into(),
            client_id: "data-stack".into(),
            ..Default::default()
        }
    }

    #[test]
    fn disabled_auth_yields_anonymous_admin() {
        let store = Store::open_in_memory().unwrap();
        let cfg = AuthConfig::default(); // enabled = false
        let svc = AuthService::with_endpoints(
            cfg,
            discovery::resolve_endpoints(&test_config()).unwrap(),
            store,
        );
        let principal = svc.authenticate(None, None).unwrap();
        assert_eq!(principal.subject, "anonymous");
        assert!(principal.has(ds_core::Scope::Admin));
    }

    #[test]
    fn enabled_auth_requires_credentials() {
        let store = Store::open_in_memory().unwrap();
        let svc = AuthService::with_endpoints(
            test_config(),
            discovery::resolve_endpoints(&test_config()).unwrap(),
            store,
        );
        let err = svc.authenticate(None, None).unwrap_err();
        assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");

        let bad = svc.authenticate(Some("Basic abc"), None).unwrap_err();
        assert!(matches!(bad, DsError::Unauthorized(_)));
    }

    #[test]
    fn rejects_alg_none_tokens() {
        let store = Store::open_in_memory().unwrap();
        let svc = AuthService::with_endpoints(
            test_config(),
            discovery::resolve_endpoints(&test_config()).unwrap(),
            store,
        );
        // header {"alg":"none"} payload {"sub":"evil"} signature empty
        let token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJldmlsIn0.";
        let err = svc.authenticate(Some(&format!("Bearer {token}")), None).unwrap_err();
        assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");
    }

    #[test]
    fn describe_exposes_resolved_endpoints() {
        let store = Store::open_in_memory().unwrap();
        let svc = AuthService::with_endpoints(
            test_config(),
            discovery::resolve_endpoints(&test_config()).unwrap(),
            store,
        );
        let described = svc.describe();
        assert_eq!(described["preset"], "keycloak");
        assert_eq!(described["endpoints"]["source"], "preset");
        assert!(described["endpoints"]["jwks"]
            .as_str()
            .unwrap()
            .ends_with("/protocol/openid-connect/certs"));
    }
}
