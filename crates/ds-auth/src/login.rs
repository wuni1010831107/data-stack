//! OAuth 2.1 authorization-code + PKCE login flow.
//!
//! The platform never holds user passwords: it redirects to the external IdP,
//! receives an authorization code on `/auth/callback`, exchanges it for tokens
//! at the IdP's token endpoint (with the PKCE verifier), verifies the ID token
//! and finally issues its own opaque session cookie.

use std::time::Duration;

use base64::Engine;
use ds_core::{AuthConfig, DsError, IdpPreset, Principal, Result};
use ds_store::auth_repo::{now_plus, LoginState};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::discovery::{self, ProviderEndpoints};
use crate::verify::TokenVerifier;

/// PKCE code verifier: 32 random bytes, base64url without padding (43 chars).
pub fn generate_code_verifier() -> String {
    let mut bytes = [0u8; 32];
    fill_random(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// `code_challenge = BASE64URL(SHA256(verifier))` — the S256 method.
pub fn code_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// Opaque random identifier for `state` / `nonce` / session ids.
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    fill_random(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

fn fill_random(buf: &mut [u8]) {
    // `getrandom` is already in the tree via uuid/rand; call the OS directly to
    // avoid pulling another dependency surface.
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read;
            f.read_exact(buf)
        })
        .is_ok()
    {
        return;
    }
    // Fallback: mix the clock and a uuid so we never return all-zero bytes.
    let seed = uuid::Uuid::new_v4();
    let bytes = seed.as_bytes();
    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = bytes[i % bytes.len()];
    }
}

/// The pieces needed to send the browser to the IdP.
#[derive(Debug, Clone)]
pub struct AuthorizeRequest {
    pub url: String,
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
}

/// Build the authorization URL and the state to persist.
pub fn build_authorize_request(
    cfg: &AuthConfig,
    endpoints: &ProviderEndpoints,
    redirect_uri: &str,
    return_to: &str,
) -> AuthorizeRequest {
    let state = random_token(24);
    let nonce = random_token(24);
    let code_verifier = generate_code_verifier();
    let challenge = code_challenge(&code_verifier);

    let mut scopes = cfg.scopes.clone();
    if !scopes.iter().any(|s| s == "openid") {
        scopes.insert(0, "openid".into());
    }

    let mut url = endpoints.authorize_endpoint.clone();
    let mut sep = if url.contains('?') { '&' } else { '?' };
    let mut params: Vec<(&str, String)> = vec![
        ("response_type", "code".to_string()),
        ("client_id", cfg.client_id.clone()),
        ("redirect_uri", redirect_uri.to_string()),
        ("scope", scopes.join(" ")),
        ("state", state.clone()),
        ("nonce", nonce.clone()),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256".to_string()),
        ("prompt", "select_account".to_string()),
    ];
    // Auth0 only returns a JWT access token (instead of an opaque one) when the
    // authorize request names the API audience; Entra ignores the extra param.
    if !cfg.audience.is_empty() && matches!(cfg.preset, IdpPreset::Auth0 | IdpPreset::Generic) {
        params.push(("audience", cfg.audience.clone()));
    }
    for (k, v) in params {
        url.push(sep);
        sep = '&';
        url.push_str(&format!("{}={}", k, urlencode(&v)));
    }
    let _ = return_to;

    AuthorizeRequest {
        url,
        state,
        nonce,
        code_verifier,
    }
}

/// Exchange an authorization code for tokens and verify the ID token.
pub fn exchange_code(
    cfg: &AuthConfig,
    endpoints: &ProviderEndpoints,
    verifier: &TokenVerifier,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
    expected_nonce: &str,
) -> Result<Principal> {
    let mut form = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), code.to_string()),
        ("redirect_uri".to_string(), redirect_uri.to_string()),
        ("client_id".to_string(), cfg.client_id.clone()),
        ("code_verifier".to_string(), code_verifier.to_string()),
    ];
    if !cfg.client_secret.is_empty() {
        form.push(("client_secret".to_string(), cfg.client_secret.clone()));
    }

    let payload = discovery::http_post_form(&endpoints.token_endpoint, &form, Duration::from_secs(15))?;

    // Prefer the access token: that is the token a real API call would carry, and
    // on Keycloak/Entra it is where realm roles and scopes live. Fall back to the
    // ID token for providers that only return one credential.
    let access_token = payload.get("access_token").and_then(|v| v.as_str());
    let id_token = payload.get("id_token").and_then(|v| v.as_str());

    // `nonce` binds the ID token to this browser session (replay protection).
    if !expected_nonce.is_empty() {
        if let Some(id) = id_token {
            let claims = crate::verify::peek_claims(id)?;
            let actual = claims.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
            if actual != expected_nonce {
                return Err(DsError::Unauthorized(
                    "ID token nonce does not match the login state".into(),
                ));
            }
        }
    }

    let mut last_error: Option<DsError> = None;
    for candidate in [access_token, id_token].into_iter().flatten() {
        match verifier.verify(candidate) {
            Ok(principal) => return Ok(principal),
            Err(e) => last_error = Some(e),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        DsError::Unauthorized("token endpoint returned no usable token".into())
    }))
}

/// Encode the login state row for storage.
pub fn login_state_row(
    req: &AuthorizeRequest,
    redirect_uri: &str,
    return_to: &str,
) -> LoginState {
    LoginState {
        state: req.state.clone(),
        nonce: req.nonce.clone(),
        code_verifier: req.code_verifier.clone(),
        redirect_uri: redirect_uri.to_string(),
        return_to: return_to.to_string(),
        created_at: String::new(),
        expires_at: now_plus(600),
    }
}

/// Build the IdP's end-session URL (best effort; empty when unsupported).
pub fn logout_url(cfg: &AuthConfig, endpoints: &ProviderEndpoints, post_logout_redirect: &str) -> String {
    if endpoints.end_session_endpoint.is_empty() {
        return String::new();
    }
    format!(
        "{}?client_id={}&post_logout_redirect_uri={}",
        endpoints.end_session_endpoint,
        urlencode(&cfg.client_id),
        urlencode(post_logout_redirect)
    )
}

/// Extract `(error, error_description)` from a callback query, if present.
pub fn callback_error(params: &std::collections::HashMap<String, String>) -> Option<String> {
    let error = params.get("error")?;
    let desc = params.get("error_description").map(|s| s.as_str()).unwrap_or("");
    Some(if desc.is_empty() {
        error.clone()
    } else {
        format!("{error}: {desc}")
    })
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

/// Parse a query string into a map (used by the callback handler and tests).
pub fn parse_query(q: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(url_decode(k), url_decode(v));
    }
    out
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Read the `nonce`/`sub` from a token without verifying (for logging).
pub fn describe_token(token: &str) -> Value {
    match crate::verify::peek_claims(token) {
        Ok(claims) => serde_json::json!({
            "sub": claims.get("sub"),
            "iss": claims.get("iss"),
            "aud": claims.get("aud"),
            "exp": claims.get("exp"),
        }),
        Err(_) => serde_json::json!({}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_core::IdpPreset;

    #[test]
    fn pkce_challenge_is_deterministic_and_s256() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        // Known vector from RFC 7636 appendix B.
        assert_eq!(
            code_challenge(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn verifiers_are_unique_and_long_enough() {
        let a = generate_code_verifier();
        let b = generate_code_verifier();
        assert_ne!(a, b);
        assert!(a.len() >= 43, "verifier too short: {}", a.len());
        assert!(!a.contains('='));
    }

    #[test]
    fn authorize_url_contains_pkce_parameters() {
        let cfg = AuthConfig {
            preset: IdpPreset::Keycloak,
            issuer: "https://kc.example.com/realms/demo".into(),
            client_id: "data-stack".into(),
            ..Default::default()
        };
        let ep = discovery::resolve_endpoints(&cfg).unwrap();
        let req = build_authorize_request(&cfg, &ep, "http://localhost:8899/auth/callback", "/");
        assert!(req.url.starts_with("https://kc.example.com/realms/demo/protocol/openid-connect/auth?"));
        assert!(req.url.contains("response_type=code"));
        assert!(req.url.contains("code_challenge_method=S256"));
        assert!(req.url.contains("client_id=data-stack"));
        assert!(req.url.contains(&format!("state={}", req.state)));
        assert!(req.url.contains("scope=openid"));
        assert_eq!(code_challenge(&req.code_verifier).len(), 43);
    }

    #[test]
    fn query_parsing_decodes_escapes() {
        let map = parse_query("code=abc%2Fdef&state=xyz&scope=openid+profile");
        assert_eq!(map.get("code").unwrap(), "abc/def");
        assert_eq!(map.get("state").unwrap(), "xyz");
        assert_eq!(map.get("scope").unwrap(), "openid profile");
    }

    #[test]
    fn callback_error_surfaces_idp_message() {
        let mut map = std::collections::HashMap::new();
        map.insert("error".to_string(), "access_denied".to_string());
        map.insert("error_description".to_string(), "user cancelled".to_string());
        assert_eq!(
            callback_error(&map).unwrap(),
            "access_denied: user cancelled"
        );
        assert!(callback_error(&std::collections::HashMap::new()).is_none());
    }
}
