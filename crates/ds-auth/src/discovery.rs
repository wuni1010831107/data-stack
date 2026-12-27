//! OIDC discovery and IdP endpoint resolution.
//!
//! Providers with a fixed layout (Keycloak, Auth0) can be resolved without a
//! network call; everything else falls back to `/.well-known/openid-configuration`.

use ds_core::{AuthConfig, DsError, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// The subset of the OIDC discovery document this server needs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryDoc {
    pub issuer: String,
    #[serde(default)]
    pub authorization_endpoint: String,
    #[serde(default)]
    pub token_endpoint: String,
    #[serde(default)]
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: String,
    #[serde(default)]
    pub end_session_endpoint: String,
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
}

/// Fully resolved endpoint set for one provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderEndpoints {
    pub issuer: String,
    pub authorize_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: String,
    pub end_session_endpoint: String,
    /// How the endpoints were obtained: `preset` or `discovery`.
    pub source: String,
}

fn join(base: &str, path: &str) -> String {
    format!("{}/{}", base.trim_end_matches('/'), path.trim_start_matches('/'))
}

/// Resolve endpoints for a configured provider.
///
/// Order:
/// 1. IdP preset with a fixed layout (Keycloak, Auth0) → no network round trip.
/// 2. `/.well-known/openid-configuration` discovery (Entra, generic).
pub fn resolve_endpoints(cfg: &AuthConfig) -> Result<ProviderEndpoints> {
    if cfg.issuer.trim().is_empty() {
        return Err(DsError::Invalid("auth issuer is empty".into()));
    }

    // Auth0 issuers look like `https://<tenant>.auth0.com/` — paths hang off the root.
    if let Some(paths) = cfg.preset.static_paths() {
        // Auth0's authorize/token/jwks live at the domain root, not under the
        // issuer path, so strip a trailing `/` only.
        let base = cfg.issuer.trim_end_matches('/');
        return Ok(ProviderEndpoints {
            issuer: cfg.issuer.clone(),
            authorize_endpoint: join(base, paths.authorize),
            token_endpoint: join(base, paths.token),
            jwks_uri: join(base, paths.jwks),
            userinfo_endpoint: paths
                .userinfo
                .map(|u| join(base, u))
                .unwrap_or_default(),
            end_session_endpoint: paths
                .logout
                .map(|u| join(base, u))
                .unwrap_or_default(),
            source: "preset".into(),
        });
    }

    let doc = fetch_discovery(cfg)?;
    Ok(ProviderEndpoints {
        issuer: if doc.issuer.is_empty() {
            cfg.issuer.clone()
        } else {
            doc.issuer
        },
        authorize_endpoint: doc.authorization_endpoint,
        token_endpoint: doc.token_endpoint,
        jwks_uri: doc.jwks_uri,
        userinfo_endpoint: doc.userinfo_endpoint,
        end_session_endpoint: doc.end_session_endpoint,
        source: "discovery".into(),
    })
}

/// Fetch and parse `/.well-known/openid-configuration`.
pub fn fetch_discovery(cfg: &AuthConfig) -> Result<DiscoveryDoc> {
    let url = join(cfg.issuer.trim_end_matches('/'), ".well-known/openid-configuration");
    let body = http_get(&url, Duration::from_secs(10))?;
    serde_json::from_str(&body)
        .map_err(|e| DsError::Connector(format!("discovery document is not valid JSON: {e}")))
}

/// Minimal blocking GET used by discovery, JWKS fetch and the token exchange.
pub fn http_get(url: &str, timeout: Duration) -> Result<String> {
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::new_with_config(agent);
    let response = agent
        .get(url)
        .call()
        .map_err(|e| DsError::Connector(format!("GET {url}: {e}")))?;
    let status = response.status().as_u16();
    let body = response
        .into_body()
        .read_to_string()
        .map_err(|e| DsError::Connector(format!("GET {url} body: {e}")))?;
    if status >= 400 {
        return Err(DsError::Connector(format!(
            "GET {url} returned {status}: {}",
            body.trim()
        )));
    }
    Ok(body)
}

/// POST a form body and return the JSON response.
pub fn http_post_form(url: &str, form: &[(String, String)], timeout: Duration) -> Result<serde_json::Value> {
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::new_with_config(agent);
    let encoded = form
        .iter()
        .map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let response = agent
        .post(url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .send(encoded)
        .map_err(|e| DsError::Connector(format!("POST {url}: {e}")))?;
    let status = response.status().as_u16();
    let body = response
        .into_body()
        .read_to_string()
        .map_err(|e| DsError::Connector(format!("POST {url} body: {e}")))?;
    if status >= 400 {
        return Err(DsError::Unauthorized(format!(
            "token endpoint returned {status}: {}",
            body.trim()
        )));
    }
    serde_json::from_str(&body)
        .map_err(|e| DsError::Connector(format!("token endpoint returned invalid JSON: {e}")))
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_core::IdpPreset;

    #[test]
    fn keycloak_preset_is_offline() {
        let cfg = AuthConfig {
            preset: IdpPreset::Keycloak,
            issuer: "https://kc.example.com/realms/demo".into(),
            ..Default::default()
        };
        let ep = resolve_endpoints(&cfg).unwrap();
        assert_eq!(ep.source, "preset");
        assert_eq!(
            ep.jwks_uri,
            "https://kc.example.com/realms/demo/protocol/openid-connect/certs"
        );
        assert_eq!(
            ep.authorize_endpoint,
            "https://kc.example.com/realms/demo/protocol/openid-connect/auth"
        );
        assert_eq!(
            ep.token_endpoint,
            "https://kc.example.com/realms/demo/protocol/openid-connect/token"
        );
    }

    #[test]
    fn auth0_preset_uses_root_paths() {
        let cfg = AuthConfig {
            preset: IdpPreset::Auth0,
            issuer: "https://acme.us.auth0.com/".into(),
            ..Default::default()
        };
        let ep = resolve_endpoints(&cfg).unwrap();
        assert_eq!(ep.authorize_endpoint, "https://acme.us.auth0.com/authorize");
        assert_eq!(ep.token_endpoint, "https://acme.us.auth0.com/oauth/token");
        assert_eq!(ep.jwks_uri, "https://acme.us.auth0.com/.well-known/jwks.json");
    }

    #[test]
    fn empty_issuer_is_rejected() {
        let cfg = AuthConfig {
            preset: IdpPreset::Generic,
            ..Default::default()
        };
        assert!(matches!(resolve_endpoints(&cfg), Err(DsError::Invalid(_))));
    }

    #[test]
    fn urlencode_escapes_reserved_characters() {
        assert_eq!(urlencode("a b&c=d"), "a%20b%26c%3Dd");
    }
}
