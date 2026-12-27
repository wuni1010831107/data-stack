//! JWT verification against an external IdP.
//!
//! Security posture (OAuth 2.1 / RFC 9068 access-token profile):
//! * only asymmetric algorithms are accepted — `alg: none` and symmetric HS*
//!   tokens are rejected outright, so a leaked public key can never be used to
//!   forge a token;
//! * `exp` is mandatory and must be in the future;
//! * `iss` must match the configured issuer exactly;
//! * `aud` is checked whenever an audience is configured;
//! * the signing key is resolved by `kid` from the provider's JWKS.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use ds_core::{AuthConfig, AuthMethod, DsError, Principal, Result, Role, Scope};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::Value;

use crate::jwks::JwksCache;

/// Algorithms this server is willing to verify.
const ALLOWED_ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// Verifies bearer tokens for one configured provider.
pub struct TokenVerifier {
    config: AuthConfig,
    jwks: Arc<Mutex<JwksCache>>,
    /// Rejects tokens whose `exp` is further out than this, defending against
    /// never-expiring tokens minted by a misconfigured IdP. 0 = no limit.
    pub max_token_lifetime_secs: i64,
}

impl TokenVerifier {
    pub fn new(config: AuthConfig, jwks_uri: impl Into<String>) -> Self {
        TokenVerifier {
            config,
            jwks: Arc::new(Mutex::new(JwksCache::new(jwks_uri))),
            max_token_lifetime_secs: 0,
        }
    }

    pub fn with_jwks_cache(config: AuthConfig, cache: JwksCache) -> Self {
        TokenVerifier {
            config,
            jwks: Arc::new(Mutex::new(cache)),
            max_token_lifetime_secs: 0,
        }
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    /// Expose the cache so tests can observe fetch counts.
    pub fn jwks(&self) -> Arc<Mutex<JwksCache>> {
        self.jwks.clone()
    }

    /// Verify a raw JWT and turn it into a [`Principal`].
    pub fn verify(&self, token: &str) -> Result<Principal> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|e| DsError::Unauthorized(format!("malformed token header: {e}")))?;

        // ---- algorithm pinning -------------------------------------------
        if !ALLOWED_ALGORITHMS.contains(&header.alg) {
            return Err(DsError::Unauthorized(format!(
                "algorithm `{:?}` is not accepted (asymmetric only)",
                header.alg
            )));
        }

        // ---- key resolution ----------------------------------------------
        let key = {
            let mut cache = self
                .jwks
                .lock()
                .map_err(|_| DsError::Internal("jwks cache poisoned".into()))?;
            match header.kid.as_deref() {
                Some(kid) => cache.find(kid)?,
                None => cache.find_without_kid()?,
            }
        };

        // ---- claim validation --------------------------------------------
        let mut validation = Validation::new(header.alg);
        validation.leeway = 30;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "sub"]);
        validation.iss = Some(std::collections::HashSet::from([self
            .config
            .issuer
            .clone()]));
        if !self.config.audience.is_empty() {
            validation.set_audience(&[self.config.audience.as_str()]);
            validation.validate_aud = true;
        } else {
            // Misconfigured IdPs sometimes emit a string audience; do not fail
            // on it when we were not asked to check an audience.
            validation.validate_aud = false;
            validation.aud = None;
        }

        let data = jsonwebtoken::decode::<Value>(token, &key.key, &validation)
            .map_err(|e| DsError::Unauthorized(auth_error_message(&e)))?;

        let claims = data.claims;
        self.claims_to_principal(&claims, key.alg.as_deref())
    }

    fn claims_to_principal(&self, claims: &Value, _key_alg: Option<&str>) -> Result<Principal> {
        let subject = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DsError::Unauthorized("token has no `sub` claim".into()))?
            .to_string();

        // `exp` is validated by jsonwebtoken, but has to be required above.
        let expires_at = claims
            .get("exp")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| DsError::Unauthorized("token has no `exp` claim".into()))?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if self.max_token_lifetime_secs > 0 && expires_at - now > self.max_token_lifetime_secs {
            return Err(DsError::Unauthorized(format!(
                "token lifetime exceeds the {}s ceiling",
                self.max_token_lifetime_secs
            )));
        }

        let email = claims
            .get("email")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let name = claims
            .get("name")
            .or_else(|| claims.get("preferred_username"))
            .and_then(|v| v.as_str())
            .unwrap_or(&subject)
            .to_string();

        let workspace = lookup_path(claims, &self.config.workspace_claim)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());

        // ---- roles (direct claim + IdP-specific nesting) ------------------
        let mut role_names: Vec<String> = Vec::new();
        if let Some(value) = lookup_path(claims, &self.config.role_claim) {
            role_names.extend(extract_string_list(value));
        }
        // Keycloak puts realm roles under `realm_access.roles`.
        if let Some(value) = lookup_path(claims, "realm_access.roles") {
            role_names.extend(extract_string_list(value));
        }
        // Entra ID exposes app roles under `roles` (already covered) and groups
        // under `groups`; treat group names as role candidates too.
        if let Some(value) = lookup_path(claims, "groups") {
            role_names.extend(extract_string_list(value));
        }

        let mut roles: Vec<Role> = Vec::new();
        for name in &role_names {
            if let Ok(role) = name.parse::<Role>() {
                if !roles.contains(&role) {
                    roles.push(role);
                }
            }
        }

        // ---- scopes --------------------------------------------------------
        let mut scopes: Vec<Scope> = Vec::new();
        // RFC 8693 / OIDC: `scope` is a space-delimited string.
        if let Some(scope_str) = claims.get("scope").and_then(|v| v.as_str()) {
            for token in scope_str.split_whitespace() {
                if let Some(s) = Scope::parse_loose(token) {
                    if !scopes.contains(&s) {
                        scopes.push(s);
                    }
                }
            }
        }
        // Some providers emit `scp` as an array instead.
        if let Some(value) = claims.get("scp") {
            for token in extract_string_list(value) {
                if let Some(s) = Scope::parse_loose(&token) {
                    if !scopes.contains(&s) {
                        scopes.push(s);
                    }
                }
            }
        }
        // Coarse scopes are also emitted in the `datastack:...` namespace.
        if let Some(value) = claims.get("permissions") {
            for token in extract_string_list(value) {
                if let Some(s) = Scope::parse_loose(&token) {
                    if !scopes.contains(&s) {
                        scopes.push(s);
                    }
                }
            }
        }

        // Scopes implied by roles are added on top of explicit scopes, so an
        // IdP that only ships roles still works.
        for role in &roles {
            for s in role.scopes() {
                if !scopes.contains(s) {
                    scopes.push(*s);
                }
            }
        }

        // With authentication enabled a token that grants nothing is useless;
        // surface it early instead of returning 403 everywhere.
        if roles.is_empty() && scopes.is_empty() {
            return Err(DsError::Denied(format!(
                "token for `{subject}` carries neither a known role nor a datastack scope"
            )));
        }

        Ok(Principal {
            subject,
            email,
            name,
            issuer: self.config.issuer.clone(),
            workspace,
            roles,
            scopes,
            expires_at,
            method: AuthMethod::Bearer,
        })
    }
}

/// Resolve a claim path.
///
/// An exact key match wins, so providers that namespace custom claims with a URL
/// (Auth0 requires this, e.g. `https://api.example.com/roles`) work as-is. Only
/// when no such literal key exists do we walk a dotted path (`realm_access.roles`).
fn lookup_path<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return None;
    }
    if let Some(exact) = claims.get(path) {
        return Some(exact);
    }
    let mut current = claims;
    for segment in path.split('.') {
        current = current.get(segment)?;
    }
    Some(current)
}

fn extract_string_list(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        Value::String(s) => s
            .split(|c: char| c == ' ' || c == ',')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect(),
        _ => Vec::new(),
    }
}

fn auth_error_message(e: &jsonwebtoken::errors::Error) -> String {
    use jsonwebtoken::errors::ErrorKind;
    match e.kind() {
        ErrorKind::ExpiredSignature => "token has expired".to_string(),
        ErrorKind::InvalidIssuer => "token issuer does not match".to_string(),
        ErrorKind::InvalidAudience => "token audience does not match".to_string(),
        ErrorKind::ImmatureSignature => "token is not valid yet (nbf)".to_string(),
        ErrorKind::InvalidSignature => "token signature is invalid".to_string(),
        ErrorKind::MissingRequiredClaim(c) => format!("token is missing the `{c}` claim"),
        other => format!("token rejected: {other:?}"),
    }
}

/// Base64url-decode the payload without verifying it. Used only for logging and
/// by the CLI's `decode` helper — never for authorization decisions.
pub fn peek_claims(token: &str) -> Result<Value> {
    use base64::Engine;
    let payload = token
        .split('.')
        .nth(1)
        .ok_or_else(|| DsError::Invalid("not a JWT".into()))?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|e| DsError::Invalid(format!("payload is not base64url: {e}")))?;
    serde_json::from_slice(&bytes).map_err(|e| DsError::Invalid(format!("payload is not JSON: {e}")))
}

/// Build a `DecodingKey` from a raw secret — test helper for HS256 tokens, which
/// the verifier itself always rejects.
pub fn secret_key(secret: &[u8]) -> Result<DecodingKey> {
    DecodingKey::from_secret(secret)
        .map_err(|e| DsError::Internal(format!("secret key: {e}")))
}
