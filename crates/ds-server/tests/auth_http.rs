//! HTTP-layer authentication tests: 401 challenge, scope enforcement, workspace
//! binding, public routes, and the RFC 9728 metadata document.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ds_auth::discovery::ProviderEndpoints;
use ds_auth::AuthService;
use ds_core::{AuthConfig, IdpPreset};
use ds_server::AppState;
use ds_service::DataStack;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

const PRIVATE_KEY_PEM: &str = include_str!("test_key.pem");

const JWKS: &str = r#"{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"test-key-1","n":"y2NQER4Q0cH64G0d7m18SzIjpVHnGw-XJRl6-QSNQfqduIAtl5wGbib4wu36g9CNZA1sh71mIluc3y-bOBpJ7ILWeJNFVUbuZWgPBfnSNq4LwRDXsN4SsgbmEyaKY0vMBgmFdpAvRYSNZHbjrLzrw3H8yFAfSzmVe8ablLUfyAE7j03Fl2AV3hQiUseXw5nHkxuErY7lC3CLOCVNnDEqn6cQFGFE8cCsxj_zxM5y_5dxKVLsHzZfyn-XN7yswNzY55ZpjX7yNWWE6mjHbjbnblqzPu8gInUGbYHFcegiwxoDaRTEKjV5O-4Efziv9BBUKeeib90N8UjFRUl59TG_AQ","e":"AQAB"}]}"#;

const ISSUER: &str = "https://idp.test/realms/demo";
const AUDIENCE: &str = "data-stack";

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Serves the JWKS document over HTTP and counts hits.
fn start_jwks_server() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let thread_hits = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            // Drain headers.
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                    break;
                }
            }
            thread_hits.fetch_add(1, Ordering::SeqCst);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                JWKS.len(),
                JWKS
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    (format!("http://127.0.0.1:{port}/jwks"), hits)
}

fn sign(claims: Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key-1".to_string());
    let key = EncodingKey::from_rsa_pem(PRIVATE_KEY_PEM.as_bytes()).unwrap();
    encode(&header, &claims, &key).unwrap()
}

fn claims(roles: &[&str], scope: &str, tenant: &str) -> Value {
    json!({
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "alice",
        "email": "alice@example.com",
        "name": "Alice",
        "tenant": tenant,
        "roles": roles,
        "scope": scope,
        "iat": now_secs(),
        "exp": now_secs() + 3600,
    })
}

/// Boot a server with authentication enabled against the local JWKS.
async fn start_server() -> (String, reqwest_like::Client) {
    let (jwks_uri, _hits) = start_jwks_server();
    let stack = DataStack::in_memory().unwrap();
    let store = stack.store.clone();
    let cfg = AuthConfig {
        enabled: true,
        preset: IdpPreset::Generic,
        issuer: ISSUER.to_string(),
        client_id: "data-stack".to_string(),
        audience: AUDIENCE.to_string(),
        workspace_claim: "tenant".to_string(),
        role_claim: "roles".to_string(),
        public_url: "http://127.0.0.1:0".to_string(),
        ..Default::default()
    };
    let endpoints = ProviderEndpoints {
        issuer: ISSUER.to_string(),
        authorize_endpoint: "https://idp.test/authorize".to_string(),
        token_endpoint: "https://idp.test/token".to_string(),
        jwks_uri,
        userinfo_endpoint: String::new(),
        end_session_endpoint: String::new(),
        source: "test".to_string(),
    };
    let auth = AuthService::with_endpoints(cfg, endpoints, store);

    // Seed two workspaces so workspace binding can be exercised.
    stack.create_workspace("team-a", None, None).unwrap();
    stack.create_workspace("team-b", None, None).unwrap();

    let state = AppState::new(stack).with_auth(Arc::new(auth));
    let addr = ds_server::serve(state, "127.0.0.1:0").await.unwrap();
    (format!("http://{addr}"), reqwest_like::Client)
}

/// Minimal blocking HTTP client wrapper so the test does not need another crate.
mod reqwest_like {
    pub struct Client;

    impl Client {
        pub fn get(&self, url: &str) -> (u16, String) {
            request("GET", url, None, &[])
        }

        pub fn get_with(&self, url: &str, headers: &[(&str, &str)]) -> (u16, String) {
            request("GET", url, None, headers)
        }

        pub fn post_json(&self, url: &str, body: &str, headers: &[(&str, &str)]) -> (u16, String) {
            request("POST", url, Some(body), headers)
        }
    }

    fn request(method: &str, url: &str, body: Option<&str>, headers: &[(&str, &str)]) -> (u16, String) {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build();
        let agent = ureq::Agent::new_with_config(agent);

        let response = if method == "POST" {
            let mut builder = agent.post(url).header("Content-Type", "application/json");
            for (k, v) in headers {
                builder = builder.header(*k, *v);
            }
            builder.send(body.unwrap_or(""))
        } else {
            let mut builder = agent.get(url);
            for (k, v) in headers {
                builder = builder.header(*k, *v);
            }
            builder.call()
        };

        match response {
            Ok(r) => {
                let status = r.status().as_u16();
                let text = r.into_body().read_to_string().unwrap_or_default();
                (status, text)
            }
            Err(e) => (0, format!("transport error: {e}")),
        }
    }
}

fn bearer(token: &str) -> Vec<(&'static str, String)> {
    vec![("Authorization", format!("Bearer {token}"))]
}

// ------------------------------------------------------------------- tests

#[tokio::test(flavor = "multi_thread")]
async fn public_routes_need_no_token() {
    let (base, client) = start_server().await;

    let (status, body) = client.get(&format!("{base}/api/health"));
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("ok"), "{body}");

    // RFC 9728 protected-resource metadata.
    let (status, body) = client.get(&format!("{base}/.well-known/oauth-protected-resource"));
    assert_eq!(status, 200, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["authorization_servers"][0], ISSUER);
    assert!(doc["scopes_supported"]
        .as_array()
        .unwrap()
        .contains(&json!("datastack:query")));

    // Auth config (non-secret provider details).
    let (status, body) = client.get(&format!("{base}/auth/config"));
    assert_eq!(status, 200, "{body}");
    let cfg: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cfg["enabled"], true);
    assert_eq!(cfg["preset"], "generic");
}

#[tokio::test(flavor = "multi_thread")]
async fn protected_route_without_token_returns_401_challenge() {
    let (base, client) = start_server().await;
    let (status, body) = client.get(&format!("{base}/api/workspaces"));
    assert_eq!(status, 401, "{body}");
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["error"]["code"], "UNAUTHORIZED");
    assert!(value["error"]["message"]
        .as_str()
        .unwrap()
        .contains("no bearer token"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn valid_reader_token_lists_workspaces() {
    let (base, client) = start_server().await;
    let token = sign(claims(&["viewer"], "", "team-a"));
    let headers: Vec<(&str, String)> = bearer(&token);
    let hdr: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();

    let (status, body) = client.get_with(&format!("{base}/api/workspaces"), &hdr);
    assert_eq!(status, 200, "{body}");
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["workspaces"].as_array().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn token_bound_to_one_workspace_cannot_touch_another() {
    let (base, client) = start_server().await;
    // Token bound to team-a.
    let token = sign(claims(&["admin"], "", "team-a"));
    let headers: Vec<(&str, String)> = bearer(&token);
    let hdr: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();

    // team-a is fine.
    let (status, body) = client.get_with(&format!("{base}/api/workspaces/team-a/instances"), &hdr);
    assert_eq!(status, 200, "{body}");

    // team-b must be refused with a workspace-binding error.
    let (status, body) = client.get_with(&format!("{base}/api/workspaces/team-b/instances"), &hdr);
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("bound to workspace"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn viewer_cannot_write_or_sync() {
    let (base, client) = start_server().await;
    let token = sign(claims(&["viewer"], "", "team-a"));
    let headers: Vec<(&str, String)> = bearer(&token);
    let hdr: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();

    // POST needs the write scope; viewer only has read.
    let (status, body) = client.post_json(
        &format!("{base}/api/workspaces/team-a/instances"),
        r#"{"name":"x","engine":"demo"}"#,
        &hdr,
    );
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("lacks scope"), "{body}");

    // /sync and /classify need the admin scope.
    let (status, body) = client.post_json(
        &format!("{base}/api/workspaces/team-a/instances/demo/sync"),
        "{}",
        &hdr,
    );
    assert_eq!(status, 403, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn analyst_with_query_scope_can_run_sql_but_not_write() {
    let (base, client) = start_server().await;
    // Analyst: read + query + mcp.
    let token = sign(claims(&["analyst"], "", "team-a"));
    let headers: Vec<(&str, String)> = bearer(&token);
    let hdr: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();

    // The analyst may not create an instance (needs write).
    let (status, _body) = client.post_json(
        &format!("{base}/api/workspaces/team-a/instances"),
        r#"{"name":"demo","engine":"demo"}"#,
        &hdr,
    );
    assert_eq!(status, 403);

    // But an admin token can, and then the analyst can query.
    let admin = sign(claims(&["admin"], "", "team-a"));
    let admin_headers: Vec<(&str, String)> = bearer(&admin);
    let admin_hdr: Vec<(&str, &str)> = admin_headers
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();

    let (status, body) = client.post_json(
        &format!("{base}/api/workspaces/team-a/instances"),
        r#"{"name":"demo","engine":"demo"}"#,
        &admin_hdr,
    );
    assert_eq!(status, 200, "{body}");

    let (status, body) = client.post_json(
        &format!("{base}/api/workspaces/team-a/instances/demo/sync"),
        "{}",
        &admin_hdr,
    );
    assert_eq!(status, 200, "{body}");

    let (status, body) = client.get_with(&format!("{base}/api/workspaces/team-a/databases"), &hdr);
    assert_eq!(status, 200, "{body}");
    let value: Value = serde_json::from_str(&body).unwrap();
    let db_id = value["databases"][0]["id"].as_str().unwrap().to_string();

    // Query scope is present on the analyst token.
    let query_body = json!({"database": db_id, "sql": "SELECT * FROM users"}).to_string();
    let (status, body) = client.post_json(
        &format!("{base}/api/workspaces/team-a/query"),
        &query_body,
        &hdr,
    );
    assert_eq!(status, 200, "{body}");
    // Anonymous-for-columns analyst has no access grant, so L4 phone is masked.
    assert!(body.contains("masked_columns"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_token_gets_401_with_challenge_metadata() {
    let (base, client) = start_server().await;
    let token = sign(claims(&["viewer"], "", "team-a"));
    // Tamper with the signature.
    let mut corrupted = token.clone();
    corrupted.push('x');
    let headers: Vec<(&str, String)> = bearer(&corrupted);
    let hdr: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();

    let (status, body) = client.get_with(&format!("{base}/api/workspaces"), &hdr);
    assert_eq!(status, 401, "{body}");
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["error"]["code"], "UNAUTHORIZED");
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_requires_the_mcp_scope() {
    let (base, client) = start_server().await;
    // viewer has read only -> mcp is refused.
    let viewer = sign(claims(&["viewer"], "", "team-a"));
    let headers: Vec<(&str, String)> = bearer(&viewer);
    let hdr: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();

    let mcp_body = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string();
    let (status, body) = client.post_json(&format!("{base}/mcp"), &mcp_body, &hdr);
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("datastack:mcp"), "{body}");

    // analyst has mcp -> allowed.
    let analyst = sign(claims(&["analyst"], "", "team-a"));
    let headers: Vec<(&str, String)> = bearer(&analyst);
    let hdr: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (status, body) = client.post_json(&format!("{base}/mcp"), &mcp_body, &hdr);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("tools"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn whoami_returns_the_principal() {
    let (base, client) = start_server().await;
    let token = sign(claims(&["analyst"], "", "team-a"));
    let headers: Vec<(&str, String)> = bearer(&token);
    let hdr: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();

    let (status, body) = client.get_with(&format!("{base}/auth/me"), &hdr);
    assert_eq!(status, 200, "{body}");
    let value: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["principal"]["subject"], "alice");
    assert_eq!(value["principal"]["workspace"], "team-a");
    assert_eq!(value["principal"]["method"], "bearer");
}
