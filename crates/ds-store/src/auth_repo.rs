use ds_core::{AuthMethod, DsError, Principal, Result, Role, Scope};
use rusqlite::{params, OptionalExtension, Row};

use crate::{bool_to_i64, i64_to_bool, map_err, now, Store};

/// A browser session created by the authorization-code + PKCE flow.
#[derive(Debug, Clone)]
pub struct AuthSession {
    pub id: String,
    pub subject: String,
    pub email: String,
    pub name: String,
    pub issuer: String,
    pub workspace: Option<String>,
    pub roles: Vec<Role>,
    pub scopes: Vec<Scope>,
    pub created_at: String,
    pub expires_at: String,
    pub revoked: bool,
}

impl AuthSession {
    /// Convert the session into the same principal shape a bearer token yields.
    pub fn to_principal(&self) -> Principal {
        Principal {
            subject: self.subject.clone(),
            email: self.email.clone(),
            name: self.name.clone(),
            issuer: self.issuer.clone(),
            workspace: self.workspace.clone(),
            roles: self.roles.clone(),
            scopes: self.scopes.clone(),
            expires_at: 0,
            method: AuthMethod::Session,
        }
    }
}

/// A pending login: short-lived state binding the browser to the PKCE verifier.
#[derive(Debug, Clone)]
pub struct LoginState {
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub return_to: String,
    pub created_at: String,
    pub expires_at: String,
}

/// An authentication event (login, token rejected, logout, ...).
#[derive(Debug, Clone)]
pub struct AuthLogEntry {
    pub id: String,
    pub subject: String,
    pub issuer: String,
    pub method: String,
    pub event: String,
    pub ok: bool,
    pub detail: String,
    pub created_at: String,
}

fn row_to_session(r: &Row<'_>) -> rusqlite::Result<AuthSession> {
    let roles: String = r.get("roles")?;
    let scopes: String = r.get("scopes")?;
    Ok(AuthSession {
        id: r.get("id")?,
        subject: r.get("subject")?,
        email: r.get("email")?,
        name: r.get("name")?,
        issuer: r.get("issuer")?,
        workspace: r.get("workspace")?,
        roles: serde_json::from_str(&roles).unwrap_or_default(),
        scopes: serde_json::from_str(&scopes).unwrap_or_default(),
        created_at: r.get("created_at")?,
        expires_at: r.get("expires_at")?,
        revoked: i64_to_bool(r.get("revoked")?),
    })
}

fn row_to_login_state(r: &Row<'_>) -> rusqlite::Result<LoginState> {
    Ok(LoginState {
        state: r.get("state")?,
        nonce: r.get("nonce")?,
        code_verifier: r.get("code_verifier")?,
        redirect_uri: r.get("redirect_uri")?,
        return_to: r.get("return_to")?,
        created_at: r.get("created_at")?,
        expires_at: r.get("expires_at")?,
    })
}

fn row_to_auth_log(r: &Row<'_>) -> rusqlite::Result<AuthLogEntry> {
    Ok(AuthLogEntry {
        id: r.get("id")?,
        subject: r.get("subject")?,
        issuer: r.get("issuer")?,
        method: r.get("method")?,
        event: r.get("event")?,
        ok: i64_to_bool(r.get("ok")?),
        detail: r.get("detail")?,
        created_at: r.get("created_at")?,
    })
}

/// Timestamp `ttl_secs` in the future, in the same format `now()` produces.
pub fn now_plus(ttl_secs: i64) -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    crate::format_utc(dur.as_secs() as i64 + ttl_secs)
}

impl Store {
    // ------------------------------------------------------------- sessions

    pub fn create_auth_session(
        &self,
        id: &str,
        principal: &Principal,
        ttl_secs: i64,
    ) -> Result<AuthSession> {
        let created = now();
        let expires = now_plus(ttl_secs);
        let roles = serde_json::to_string(&principal.roles)?;
        let scopes = serde_json::to_string(&principal.scopes)?;
        self.with(|c| {
            c.execute(
                "INSERT INTO auth_sessions (id, subject, email, name, issuer, workspace, roles, scopes,
                    created_at, expires_at, revoked)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)",
                params![
                    id,
                    principal.subject,
                    principal.email,
                    principal.name,
                    principal.issuer,
                    principal.workspace,
                    roles,
                    scopes,
                    created,
                    expires
                ],
            )
            .map_err(map_err)?;
            Ok(())
        })?;
        self.require_auth_session(id)
    }

    pub fn require_auth_session(&self, id: &str) -> Result<AuthSession> {
        self.get_auth_session(id)?
            .ok_or_else(|| DsError::Unauthorized("session not found".into()))
    }

    pub fn get_auth_session(&self, id: &str) -> Result<Option<AuthSession>> {
        self.with(|c| {
            c.query_row(
                "SELECT * FROM auth_sessions WHERE id = ?1",
                params![id],
                row_to_session,
            )
            .optional()
            .map_err(map_err)
        })
    }

    /// Fetch a session only if it is neither revoked nor expired.
    pub fn find_live_session(&self, id: &str) -> Result<Option<AuthSession>> {
        let Some(session) = self.get_auth_session(id)? else {
            return Ok(None);
        };
        if session.revoked {
            return Ok(None);
        }
        // Expiry is an RFC3339 UTC string, so lexicographic comparison is valid.
        if session.expires_at.as_str() <= now().as_str() {
            return Ok(None);
        }
        Ok(Some(session))
    }

    pub fn list_auth_sessions(&self, subject: Option<&str>) -> Result<Vec<AuthSession>> {
        self.with(|c| {
            let (sql, args): (&str, Vec<String>) = match subject {
                Some(s) => (
                    "SELECT * FROM auth_sessions WHERE subject = ?1 ORDER BY created_at DESC",
                    vec![s.to_string()],
                ),
                None => (
                    "SELECT * FROM auth_sessions ORDER BY created_at DESC",
                    Vec::new(),
                ),
            };
            let mut stmt = c.prepare(sql).map_err(map_err)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(args), row_to_session)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    pub fn revoke_auth_session(&self, id: &str) -> Result<()> {
        let affected = self.with(|c| {
            c.execute(
                "UPDATE auth_sessions SET revoked = 1 WHERE id = ?1",
                params![id],
            )
            .map_err(map_err)
        })?;
        if affected == 0 {
            return Err(DsError::NotFound(format!("session {id}")));
        }
        Ok(())
    }

    /// Drop expired sessions; returns how many rows were removed.
    pub fn purge_expired_sessions(&self) -> Result<usize> {
        let current = now();
        self.with(|c| {
            c.execute(
                "DELETE FROM auth_sessions WHERE expires_at <= ?1 OR revoked = 1",
                params![current],
            )
            .map_err(map_err)
        })
    }

    // --------------------------------------------------------- login states

    pub fn save_login_state(
        &self,
        state: &str,
        nonce: &str,
        code_verifier: &str,
        redirect_uri: &str,
        return_to: &str,
        ttl_secs: i64,
    ) -> Result<()> {
        let created = now();
        let expires = now_plus(ttl_secs);
        self.with(|c| {
            c.execute(
                "INSERT INTO login_states (state, nonce, code_verifier, redirect_uri, return_to, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![state, nonce, code_verifier, redirect_uri, return_to, created, expires],
            )
            .map_err(map_err)?;
            Ok(())
        })
    }

    /// Consume a login state exactly once (deletes it as it is read).
    pub fn take_login_state(&self, state: &str) -> Result<Option<LoginState>> {
        let found = self.with(|c| {
            c.query_row(
                "SELECT * FROM login_states WHERE state = ?1",
                params![state],
                row_to_login_state,
            )
            .optional()
            .map_err(map_err)
        })?;
        if found.is_none() {
            return Ok(None);
        }
        self.with(|c| {
            c.execute("DELETE FROM login_states WHERE state = ?1", params![state])
                .map_err(map_err)?;
            Ok(())
        })?;
        let state_row = found.unwrap();
        if state_row.expires_at.as_str() <= now().as_str() {
            return Ok(None);
        }
        Ok(Some(state_row))
    }

    pub fn purge_expired_login_states(&self) -> Result<usize> {
        let current = now();
        self.with(|c| {
            c.execute(
                "DELETE FROM login_states WHERE expires_at <= ?1",
                params![current],
            )
            .map_err(map_err)
        })
    }

    // ------------------------------------------------------------ auth logs

    #[allow(clippy::too_many_arguments)]
    pub fn insert_auth_log(
        &self,
        subject: &str,
        issuer: &str,
        method: &str,
        event: &str,
        ok: bool,
        detail: &str,
    ) -> Result<()> {
        let id = format!("auth_{}", uuid::Uuid::new_v4().simple());
        let created = now();
        self.with(|c| {
            c.execute(
                "INSERT INTO auth_logs (id, subject, issuer, method, event, ok, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![id, subject, issuer, method, event, bool_to_i64(ok), detail, created],
            )
            .map_err(map_err)?;
            Ok(())
        })
    }

    pub fn list_auth_logs(&self, limit: i64) -> Result<Vec<AuthLogEntry>> {
        self.with(|c| {
            let mut stmt = c
                .prepare("SELECT * FROM auth_logs ORDER BY created_at DESC, id DESC LIMIT ?1")
                .map_err(map_err)?;
            let rows = stmt
                .query_map(params![limit], row_to_auth_log)
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal() -> Principal {
        Principal {
            subject: "alice".into(),
            email: "alice@example.com".into(),
            name: "Alice".into(),
            issuer: "https://idp.example.com/realms/demo".into(),
            workspace: Some("default".into()),
            roles: vec![Role::Analyst],
            scopes: vec![Scope::Read, Scope::Query],
            expires_at: 0,
            method: AuthMethod::Bearer,
        }
    }

    #[test]
    fn session_lifecycle() {
        let s = Store::open_in_memory().unwrap();
        let session = s.create_auth_session("sess1", &principal(), 3600).unwrap();
        assert_eq!(session.subject, "alice");
        assert!(!session.revoked);
        assert!(session.scopes.contains(&Scope::Query));

        let live = s.find_live_session("sess1").unwrap().unwrap();
        assert_eq!(live.to_principal().method, AuthMethod::Session);

        s.revoke_auth_session("sess1").unwrap();
        assert!(s.find_live_session("sess1").unwrap().is_none());
        assert!(s.revoke_auth_session("nope").is_err());
    }

    #[test]
    fn expired_session_is_not_live() {
        let s = Store::open_in_memory().unwrap();
        // TTL of -10s puts expiry in the past.
        s.create_auth_session("sess-old", &principal(), -10).unwrap();
        assert!(s.find_live_session("sess-old").unwrap().is_none());
        let purged = s.purge_expired_sessions().unwrap();
        assert_eq!(purged, 1);
    }

    #[test]
    fn login_state_is_single_use() {
        let s = Store::open_in_memory().unwrap();
        s.save_login_state("st1", "nonce1", "verifier1", "http://cb", "/ui", 300)
            .unwrap();
        let taken = s.take_login_state("st1").unwrap().unwrap();
        assert_eq!(taken.code_verifier, "verifier1");
        // Second read must fail: the row was consumed.
        assert!(s.take_login_state("st1").unwrap().is_none());
    }

    #[test]
    fn auth_log_roundtrip() {
        let s = Store::open_in_memory().unwrap();
        s.insert_auth_log("alice", "iss", "bearer", "token_rejected", false, "expired")
            .unwrap();
        let logs = s.list_auth_logs(10).unwrap();
        assert_eq!(logs.len(), 1);
        assert!(!logs[0].ok);
        assert_eq!(logs[0].event, "token_rejected");
    }
}
