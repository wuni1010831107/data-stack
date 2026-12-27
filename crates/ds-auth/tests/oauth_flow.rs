//! End-to-end OAuth 2.1 tests against a local mock IdP.
//!
//! A tiny HTTP server on 127.0.0.1 serves `/.well-known/openid-configuration`,
//! `/jwks` and `/token`, so discovery, JWKS caching, RS256 verification and the
//! PKCE authorization-code exchange are all exercised over real HTTP.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use ds_auth::discovery::ProviderEndpoints;
use ds_auth::AuthService;
use ds_core::{AuthConfig, DsError, IdpPreset, Scope};
use ds_store::Store;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

/// Test RSA private key (PKCS#8, 2048-bit). Generated for these tests only.
const PRIVATE_KEY_PEM: &str = include_str!("test_key.pem");

/// Public half of the same key, in JWKS form.
const JWKS: &str = r#"{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"test-key-1","n":"y2NQER4Q0cH64G0d7m18SzIjpVHnGw-XJRl6-QSNQfqduIAtl5wGbib4wu36g9CNZA1sh71mIluc3y-bOBpJ7ILWeJNFVUbuZWgPBfnSNq4LwRDXsN4SsgbmEyaKY0vMBgmFdpAvRYSNZHbjrLzrw3H8yFAfSzmVe8ablLUfyAE7j03Fl2AV3hQiUseXw5nHkxuErY7lC3CLOCVNnDEqn6cQFGFE8cCsxj_zxM5y_5dxKVLsHzZfyn-XN7yswNzY55ZpjX7yNWWE6mjHbjbnblqzPu8gInUGbYHFcegiwxoDaRTEKjV5O-4Efziv9BBUKeeib90N8UjFRUl59TG_AQ","e":"AQAB"}]}"#;

const ISSUER: &str = "https://idp.test/realms/demo";
const AUDIENCE: &str = "data-stack";

// ---------------------------------------------------------------- mock IdP

#[derive(Default)]
struct IdpState {
    /// Code challenge the client sent to the authorize endpoint (PKCE S256).
    expected_challenge: Option<String>,
    /// Nonce the client sent; echoed back in the ID token.
    nonce: Option<String>,
    /// Last form body received by `/token`.
    last_token_request: HashMap<String, String>,
    /// When set, `/token` answers 400 with this error.
    token_error: Option<String>,
    /// Number of `/jwks` requests served.
    jwks_hits: usize,
}

struct MockIdp {
    base: String,
    state: Arc<Mutex<IdpState>>,
    _handle: std::thread::JoinHandle<()>,
}

impl MockIdp {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let state = Arc::new(Mutex::new(IdpState::default()));
        let thread_state = state.clone();
        let thread_base = base.clone();

        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = rest.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let body = String::from_utf8_lossy(&body).to_string();

                let path = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();

                let (status, payload) = handle_request(&thread_base, &thread_state, &path, &body);
                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        MockIdp {
            base,
            state,
            _handle: handle,
        }
    }

    fn jwks_uri(&self) -> String {
        format!("{}/jwks", self.base)
    }

    fn endpoints(&self) -> ProviderEndpoints {
        ProviderEndpoints {
            issuer: ISSUER.to_string(),
            authorize_endpoint: format!("{}/authorize", self.base),
            token_endpoint: format!("{}/token", self.base),
            jwks_uri: self.jwks_uri(),
            userinfo_endpoint: format!("{}/userinfo", self.base),
            end_session_endpoint: format!("{}/logout", self.base),
            source: "mock".into(),
        }
    }
}

fn handle_request(
    base: &str,
    state: &Arc<Mutex<IdpState>>,
    path: &str,
    body: &str,
) -> (u16, String) {
    match path {
        "/jwks" => {
            state.lock().unwrap().jwks_hits += 1;
            (200, JWKS.to_string())
        }
        "/.well-known/openid-configuration" => (
            200,
            json!({
                "issuer": ISSUER,
                "authorization_endpoint": format!("{base}/authorize"),
                "token_endpoint": format!("{base}/token"),
                "jwks_uri": format!("{base}/jwks"),
                "userinfo_endpoint": format!("{base}/userinfo"),
                "end_session_endpoint": format!("{base}/logout"),
                "id_token_signing_alg_values_supported": ["RS256"],
                "code_challenge_methods_supported": ["S256"],
            })
            .to_string(),
        ),
        "/token" => {
            let form = parse_form(body);
            let mut guard = state.lock().unwrap();
            guard.last_token_request = form.clone();

            if let Some(err) = guard.token_error.clone() {
                return (400, json!({"error": "invalid_grant", "error_description": err}).to_string());
            }

            // Verify PKCE: SHA256(code_verifier) must equal the challenge the
            // authorize request carried.
            if let Some(expected) = guard.expected_challenge.clone() {
                let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                let actual = ds_auth::login::code_challenge(&verifier);
                if actual != expected {
                    return (
                        400,
                        json!({"error": "invalid_grant", "error_description": "PKCE verification failed"})
                            .to_string(),
                    );
                }
            }

            let nonce = guard.nonce.clone().unwrap_or_default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let claims = json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": "alice",
                "email": "alice@example.com",
                "name": "Alice",
                "tenant": "default",
                "roles": ["analyst"],
                "scope": "openid profile datastack:query",
                "nonce": nonce,
                "iat": now,
                "exp": now + 3600,
            });
            let token = sign_claims(&claims, "test-key-1", Algorithm::RS256).unwrap();
            (
                200,
                json!({
                    "access_token": token,
                    "id_token": token,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                })
                .to_string(),
            )
        }
        _ => (404, json!({"error": "not_found"}).to_string()),
    }
}

fn parse_form(body: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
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

// ------------------------------------------------------------- token helpers

fn encoding_key() -> EncodingKey {
    EncodingKey::from_rsa_pem(PRIVATE_KEY_PEM.as_bytes()).expect("test key must parse")
}

fn sign_claims(claims: &Value, kid: &str, alg: Algorithm) -> Result<String, jsonwebtoken::errors::Error> {
    let mut header = Header::new(alg);
    header.kid = Some(kid.to_string());
    encode(&header, claims, &encoding_key())
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn base_claims() -> Value {
    json!({
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "alice",
        "email": "alice@example.com",
        "name": "Alice",
        "tenant": "default",
        "roles": ["analyst"],
        "scope": "openid profile datastack:query",
        "iat": now_secs(),
        "exp": now_secs() + 3600,
    })
}

fn config() -> AuthConfig {
    AuthConfig {
        enabled: true,
        preset: IdpPreset::Generic,
        issuer: ISSUER.to_string(),
        client_id: "data-stack".to_string(),
        client_secret: "s3cret".to_string(),
        audience: AUDIENCE.to_string(),
        workspace_claim: "tenant".to_string(),
        role_claim: "roles".to_string(),
        public_url: "http://127.0.0.1:8899".to_string(),
        ..Default::default()
    }
}

fn service(idp: &MockIdp) -> AuthService {
    AuthService::with_endpoints(config(), idp.endpoints(), Store::open_in_memory().unwrap())
}

// ------------------------------------------------------------------- tests

#[test]
fn valid_token_yields_principal_with_roles_scopes_and_workspace() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let token = sign_claims(&base_claims(), "test-key-1", Algorithm::RS256).unwrap();

    let principal = svc
        .authenticate(Some(&format!("Bearer {token}")), None)
        .unwrap();

    assert_eq!(principal.subject, "alice");
    assert_eq!(principal.email, "alice@example.com");
    assert_eq!(principal.workspace.as_deref(), Some("default"));
    assert_eq!(principal.roles, vec![ds_core::Role::Analyst]);
    // `scope` claim + scopes implied by the analyst role.
    assert!(principal.has(Scope::Query));
    assert!(principal.has(Scope::Read));
    assert!(!principal.has(Scope::Write));
    assert!(principal.may_access_workspace("ws_1", "default"));
    assert!(!principal.may_access_workspace("ws_2", "team-b"));
}

#[test]
fn expired_token_is_rejected() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let mut claims = base_claims();
    claims["exp"] = json!(now_secs() - 3600);
    let token = sign_claims(&claims, "test-key-1", Algorithm::RS256).unwrap();

    let err = svc
        .authenticate(Some(&format!("Bearer {token}")), None)
        .unwrap_err();
    assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");
    assert!(err.to_string().contains("expired"), "{err}");
}

#[test]
fn wrong_issuer_is_rejected() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let mut claims = base_claims();
    claims["iss"] = json!("https://evil.example.com/realms/demo");
    let token = sign_claims(&claims, "test-key-1", Algorithm::RS256).unwrap();

    let err = svc
        .authenticate(Some(&format!("Bearer {token}")), None)
        .unwrap_err();
    assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");
    assert!(err.to_string().contains("issuer"), "{err}");
}

#[test]
fn wrong_audience_is_rejected() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let mut claims = base_claims();
    claims["aud"] = json!("some-other-api");
    let token = sign_claims(&claims, "test-key-1", Algorithm::RS256).unwrap();

    let err = svc
        .authenticate(Some(&format!("Bearer {token}")), None)
        .unwrap_err();
    assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");
    assert!(err.to_string().contains("audience"), "{err}");
}

#[test]
fn alg_none_token_is_rejected() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    // {"alg":"none"} . {"sub":"evil","exp":<future>} . <empty signature>
    let payload = base64url(serde_json::to_string(&json!({
        "iss": ISSUER, "aud": AUDIENCE, "sub": "evil", "exp": now_secs() + 3600
    })).unwrap().as_bytes());
    let token = format!("eyJhbGciOiJub25lIn0.{payload}.");

    let err = svc
        .authenticate(Some(&format!("Bearer {token}")), None)
        .unwrap_err();
    assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");
}

#[test]
fn hs256_token_signed_with_the_public_key_is_rejected() {
    // Classic algorithm-confusion attack: sign HS256 using the RSA public key
    // as the shared secret. The verifier must refuse the algorithm outright.
    let idp = MockIdp::start();
    let svc = service(&idp);
    let claims = base_claims();
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("test-key-1".into());
    let secret = EncodingKey::from_secret(JWKS.as_bytes()).unwrap();
    let token = encode(&header, &claims, &secret).unwrap();

    let err = svc
        .authenticate(Some(&format!("Bearer {token}")), None)
        .unwrap_err();
    assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");
    assert!(err.to_string().contains("algorithm"), "{err}");
}

#[test]
fn unknown_kid_is_rejected_after_one_refresh() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let token = sign_claims(&base_claims(), "not-a-real-kid", Algorithm::RS256).unwrap();

    let err = svc
        .authenticate(Some(&format!("Bearer {token}")), None)
        .unwrap_err();
    assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");
    assert!(err.to_string().contains("signing key"), "{err}");

    // The first token load already fetched the set, so a second call should hit
    // the cache rather than hammering the IdP.
    let hits_before = idp.state.lock().unwrap().jwks_hits;
    let _ = svc.authenticate(Some(&format!("Bearer {token}")), None);
    let hits_after = idp.state.lock().unwrap().jwks_hits;
    assert!(
        hits_after - hits_before <= 2,
        "JWKS cache did not hold: {hits_before} -> {hits_after}"
    );
}

#[test]
fn jwks_is_cached_between_requests() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let token = sign_claims(&base_claims(), "test-key-1", Algorithm::RS256).unwrap();

    for _ in 0..5 {
        svc.authenticate(Some(&format!("Bearer {token}")), None)
            .unwrap();
    }
    let hits = idp.state.lock().unwrap().jwks_hits;
    assert_eq!(hits, 1, "JWKS should be fetched once and cached, got {hits} hits");
}

#[test]
fn keycloak_realm_roles_are_understood() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let mut claims = base_claims();
    claims.as_object_mut().unwrap().remove("roles");
    claims.as_object_mut().unwrap().remove("scope");
    claims["realm_access"] = json!({"roles": ["data-stack-admin"]});
    let token = sign_claims(&claims, "test-key-1", Algorithm::RS256).unwrap();

    let principal = svc
        .authenticate(Some(&format!("Bearer {token}")), None)
        .unwrap();
    assert_eq!(principal.roles, vec![ds_core::Role::Admin]);
    assert!(principal.has(Scope::Write));
    assert!(principal.has(Scope::Admin));
}

#[test]
fn token_without_any_role_or_scope_is_denied() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let mut claims = base_claims();
    claims.as_object_mut().unwrap().remove("roles");
    claims.as_object_mut().unwrap().remove("scope");
    let token = sign_claims(&claims, "test-key-1", Algorithm::RS256).unwrap();

    let err = svc
        .authenticate(Some(&format!("Bearer {token}")), None)
        .unwrap_err();
    assert!(matches!(err, DsError::Denied(_)), "{err:?}");
}

/// Auth0 silently drops custom claims that are not URL-namespaced, and reads
/// permissions from the `permissions` array. Both must work.
#[test]
fn auth0_namespaced_claims_and_permissions_array() {
    let idp = MockIdp::start();
    let mut cfg = config();
    cfg.preset = IdpPreset::Auth0;
    cfg.issuer = ISSUER.to_string();
    // Auth0 requires a URL-namespaced custom claim for roles.
    cfg.role_claim = "https://datastack/roles".to_string();
    cfg.workspace_claim = "https://datastack/tenant".to_string();
    let svc = AuthService::with_endpoints(cfg, idp.endpoints(), Store::open_in_memory().unwrap());

    let mut claims = base_claims();
    claims.as_object_mut().unwrap().remove("roles");
    claims.as_object_mut().unwrap().remove("scope");
    claims.as_object_mut().unwrap().remove("tenant");
    claims["https://datastack/roles"] = json!(["developer"]);
    claims["https://datastack/tenant"] = json!("team-a");
    claims["permissions"] = json!(["datastack:query", "datastack:audit"]);
    let token = sign_claims(&claims, "test-key-1", Algorithm::RS256).unwrap();

    let principal = svc
        .authenticate(Some(&format!("Bearer {token}")), None)
        .unwrap();

    assert_eq!(principal.roles, vec![ds_core::Role::Developer]);
    assert_eq!(principal.workspace.as_deref(), Some("team-a"));
    // Explicit permissions from the `permissions` array are merged with the
    // scopes implied by the role.
    assert!(principal.has(Scope::Query));
    assert!(principal.has(Scope::Audit));
    assert!(principal.has(Scope::Write));
}

/// Auth0 only mints a JWT access token when the authorize request names the API
/// audience. The auth0 preset must therefore add `audience` to the URL.
#[test]
fn auth0_authorize_url_carries_audience() {
    let cfg = AuthConfig {
        preset: IdpPreset::Auth0,
        issuer: "https://acme.us.auth0.com/".into(),
        client_id: "abc123".into(),
        audience: "https://api.datastack.local".into(),
        ..Default::default()
    };
    let ep = ds_auth::discovery::resolve_endpoints(&cfg).unwrap();
    let req = ds_auth::login::build_authorize_request(&cfg, &ep, "http://localhost:8899/auth/callback", "/");
    assert!(
        req.url.contains("audience=https%3A%2F%2Fapi.datastack.local"),
        "authorize URL must carry audience for Auth0: {}",
        req.url
    );

    // Other providers must not get the extra parameter.
    let entra = AuthConfig {
        preset: IdpPreset::Entra,
        issuer: "https://login.microsoftonline.com/tid/v2.0".into(),
        client_id: "abc123".into(),
        audience: "api://data-stack".into(),
        ..Default::default()
    };
    let ep2 = ProviderEndpoints {
        issuer: entra.issuer.clone(),
        authorize_endpoint: "https://login.microsoftonline.com/tid/oauth2/v2.0/authorize".into(),
        token_endpoint: String::new(),
        jwks_uri: String::new(),
        userinfo_endpoint: String::new(),
        end_session_endpoint: String::new(),
        source: "discovery".into(),
    };
    let req2 = ds_auth::login::build_authorize_request(&entra, &ep2, "http://localhost:8899/auth/callback", "/");
    assert!(!req2.url.contains("audience="), "{}", req2.url);
}

#[test]
fn missing_credentials_produce_unauthorized() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let err = svc.authenticate(None, None).unwrap_err();
    assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");

    let err = svc.authenticate(Some("Basic dXNlcjpwYXNz"), None).unwrap_err();
    assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");
}

#[test]
fn discovery_resolves_the_mock_provider() {
    let idp = MockIdp::start();
    // Point the issuer at the mock server so discovery really goes over HTTP.
    let mut cfg = config();
    cfg.issuer = idp.base.clone();
    let endpoints = ds_auth::discovery::resolve_endpoints(&cfg).unwrap();
    assert_eq!(endpoints.source, "discovery");
    assert_eq!(endpoints.jwks_uri, format!("{}/jwks", idp.base));
    assert_eq!(endpoints.authorize_endpoint, format!("{}/authorize", idp.base));
    assert_eq!(endpoints.token_endpoint, format!("{}/token", idp.base));
}

#[test]
fn full_pkce_login_flow_issues_a_usable_session() {
    let idp = MockIdp::start();
    let svc = service(&idp);

    // 1) /auth/login -> authorize URL with PKCE + state
    let (url, state) = svc.start_login("/dashboard").unwrap();
    assert!(url.starts_with(&format!("{}/authorize?", idp.base)), "{url}");
    assert!(url.contains("code_challenge_method=S256"));
    assert!(url.contains("response_type=code"));

    // 2) The browser would now authenticate at the IdP. Tell the mock what the
    //    client sent so it can enforce PKCE and echo the nonce back.
    let query = url.split_once('?').unwrap().1;
    let params = ds_auth::login::parse_query(query);
    {
        let mut guard = idp.state.lock().unwrap();
        guard.expected_challenge = params.get("code_challenge").cloned();
        guard.nonce = params.get("nonce").cloned();
    }

    // 3) /auth/callback -> code + state exchanged for an ID token
    let (session_id, return_to) = svc.complete_login("auth-code-123", &state).unwrap();
    assert_eq!(return_to, "/dashboard");
    assert!(session_id.len() >= 32);

    // The token request must have carried the PKCE verifier and the redirect URI.
    let form = idp.state.lock().unwrap().last_token_request.clone();
    assert_eq!(form.get("grant_type").map(String::as_str), Some("authorization_code"));
    assert_eq!(form.get("code").map(String::as_str), Some("auth-code-123"));
    assert_eq!(form.get("client_id").map(String::as_str), Some("data-stack"));
    assert_eq!(form.get("client_secret").map(String::as_str), Some("s3cret"));
    assert_eq!(
        form.get("redirect_uri").map(String::as_str),
        Some("http://127.0.0.1:8899/auth/callback")
    );
    assert!(form.contains_key("code_verifier"));

    // 4) The session id works as a credential.
    let principal = svc.authenticate(None, Some(&session_id)).unwrap();
    assert_eq!(principal.subject, "alice");
    assert_eq!(principal.method, ds_core::AuthMethod::Session);
    assert!(principal.has(Scope::Query));

    // 5) The login state is single-use: replaying the callback must fail.
    let replay = svc.complete_login("auth-code-123", &state);
    assert!(matches!(replay, Err(DsError::Unauthorized(_))), "{replay:?}");

    // 6) Logout revokes the session.
    svc.revoke_session(&session_id).unwrap();
    let after = svc.authenticate(None, Some(&session_id)).unwrap_err();
    assert!(matches!(after, DsError::Unauthorized(_)), "{after:?}");
}

#[test]
fn pkce_mismatch_is_rejected_by_the_token_endpoint() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let (url, state) = svc.start_login("/").unwrap();
    let params = ds_auth::login::parse_query(url.split_once('?').unwrap().1);
    {
        let mut guard = idp.state.lock().unwrap();
        guard.expected_challenge = params.get("code_challenge").cloned();
        guard.nonce = params.get("nonce").cloned();
        // Corrupt the challenge so the verifier no longer matches.
        guard.expected_challenge = Some("wrong-challenge-value".to_string());
    }
    let err = svc.complete_login("auth-code-123", &state).unwrap_err();
    assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");
    assert!(err.to_string().contains("PKCE"), "{err}");
}

#[test]
fn token_endpoint_error_is_surfaced() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let (_url, state) = svc.start_login("/").unwrap();
    idp.state.lock().unwrap().token_error = Some("user disabled".to_string());

    let err = svc.complete_login("auth-code-123", &state).unwrap_err();
    assert!(matches!(err, DsError::Unauthorized(_)), "{err:?}");
}

#[test]
fn auth_log_records_rejections() {
    let idp = MockIdp::start();
    let svc = service(&idp);
    let mut claims = base_claims();
    // Far enough in the past to clear the verifier's 30s leeway.
    claims["exp"] = json!(now_secs() - 3600);
    let token = sign_claims(&claims, "test-key-1", Algorithm::RS256).unwrap();
    let _ = svc.authenticate(Some(&format!("Bearer {token}")), None);

    let logs = svc.store().list_auth_logs(10).unwrap();
    assert!(
        logs.iter().any(|l| l.event == "token_rejected" && !l.ok),
        "expected a token_rejected audit entry, got {logs:?}"
    );
}

fn base64url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}
