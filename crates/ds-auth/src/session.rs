//! Session cookie helpers.
//!
//! Sessions are opaque random ids stored server-side (`auth_sessions`), so a
//! stolen cookie can be revoked without invalidating everything else. The
//! cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` when the public URL is
//! HTTPS.

/// Name of the session cookie.
pub const COOKIE_NAME: &str = "ds_session";

/// Build the `Set-Cookie` value for a fresh session.
pub fn session_cookie(value: &str, ttl_secs: i64, secure: bool) -> String {
    let mut cookie = format!(
        "{COOKIE_NAME}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl_secs}"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Build the `Set-Cookie` value that clears the session cookie.
pub fn clear_cookie(secure: bool) -> String {
    let mut cookie = format!("{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Parse one `Cookie` header value and return the session id, if present.
pub fn session_from_cookie_header(header: &str) -> Option<String> {
    for part in header.split(';') {
        let (name, value) = part.trim().split_once('=')?;
        if name.trim() == COOKIE_NAME {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// True when the configured public URL is HTTPS (cookie gets the `Secure` flag).
pub fn is_secure(public_url: &str) -> bool {
    public_url.to_ascii_lowercase().starts_with("https://")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_attributes() {
        let c = session_cookie("abc123", 3600, true);
        assert!(c.contains("ds_session=abc123"));
        assert!(c.contains("HttpOnly"));
        assert!(c.contains("SameSite=Lax"));
        assert!(c.contains("Max-Age=3600"));
        assert!(c.contains("Secure"));

        let plain = session_cookie("abc123", 60, false);
        assert!(!plain.contains("Secure"));
    }

    #[test]
    fn clearing_cookie_expires_immediately() {
        assert!(clear_cookie(false).contains("Max-Age=0"));
    }

    #[test]
    fn parses_session_from_cookie_header() {
        assert_eq!(
            session_from_cookie_header("other=1; ds_session=xyz; theme=dark").unwrap(),
            "xyz"
        );
        assert!(session_from_cookie_header("other=1").is_none());
        assert!(session_from_cookie_header("ds_session=").is_none());
    }

    #[test]
    fn detects_https() {
        assert!(is_secure("https://ds.example.com"));
        assert!(!is_secure("http://127.0.0.1:8899"));
    }
}
