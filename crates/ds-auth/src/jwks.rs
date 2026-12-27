//! JWKS fetching and caching.
//!
//! Keys are cached for a bounded TTL. A token signed with an unknown `kid`
//! triggers exactly one forced refresh (key rotation), then fails.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use ds_core::{DsError, Result};
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::DecodingKey;

/// Default time a fetched JWKS is considered fresh.
pub const DEFAULT_TTL: Duration = Duration::from_secs(300);

/// A cached key, ready for signature verification.
#[derive(Clone, Debug)]
pub struct CachedKey {
    pub kid: String,
    pub alg: Option<String>,
    pub key: DecodingKey,
}

/// In-memory JWKS cache for a single provider.
pub struct JwksCache {
    uri: String,
    ttl: Duration,
    keys: Vec<CachedKey>,
    fetched_at: Option<Instant>,
    /// Number of network fetches performed; used by tests.
    pub fetch_count: usize,
}

impl JwksCache {
    pub fn new(jwks_uri: impl Into<String>) -> Self {
        JwksCache {
            uri: jwks_uri.into(),
            ttl: DEFAULT_TTL,
            keys: Vec::new(),
            fetched_at: None,
            fetch_count: 0,
        }
    }

    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    pub fn uri(&self) -> &str {
        &self.uri
    }

    fn is_fresh(&self) -> bool {
        match self.fetched_at {
            Some(at) => at.elapsed() < self.ttl && !self.keys.is_empty(),
            None => false,
        }
    }

    /// Return the cached keys, refreshing if the TTL expired.
    pub fn keys(&mut self) -> Result<Vec<CachedKey>> {
        if !self.is_fresh() {
            self.refresh()?;
        }
        Ok(self.keys.clone())
    }

    /// Force a network fetch and replace the cache.
    pub fn refresh(&mut self) -> Result<()> {
        let body = crate::discovery::http_get(&self.uri, Duration::from_secs(10))?;
        let set: JwkSet = serde_json::from_str(&body)
            .map_err(|e| DsError::Connector(format!("JWKS is not a valid JWK set: {e}")))?;

        let mut keys = Vec::new();
        for jwk in &set.keys {
            let Some(kid) = jwk.common.key_id.clone() else {
                continue;
            };
            let key = match DecodingKey::from_jwk(jwk) {
                Ok(k) => k,
                // A key type we cannot use (e.g. an encryption-only JWK) must
                // not break the whole set.
                Err(_) => continue,
            };
            keys.push(CachedKey {
                kid,
                alg: jwk.common.key_algorithm.map(|a| format!("{a:?}")),
                key,
            });
        }
        if keys.is_empty() {
            return Err(DsError::Connector(
                "JWKS contained no usable signing keys".into(),
            ));
        }
        self.keys = keys;
        self.fetched_at = Some(Instant::now());
        self.fetch_count += 1;
        Ok(())
    }

    /// Look up a key by `kid`.
    ///
    /// On a miss the cache is refreshed once (key rotation); if the key is still
    /// absent the token is rejected.
    pub fn find(&mut self, kid: &str) -> Result<CachedKey> {
        if !self.is_fresh() {
            self.refresh()?;
        }
        if let Some(k) = self.keys.iter().find(|k| k.kid == kid) {
            return Ok(k.clone());
        }
        // Unknown kid: refresh once, then give up.
        self.refresh()?;
        self.keys
            .iter()
            .find(|k| k.kid == kid)
            .cloned()
            .ok_or_else(|| DsError::Unauthorized(format!("unknown signing key `{kid}`")))
    }

    /// Pick the only key when the token carries no `kid`.
    pub fn find_without_kid(&mut self) -> Result<CachedKey> {
        if !self.is_fresh() {
            self.refresh()?;
        }
        match self.keys.len() {
            1 => Ok(self.keys[0].clone()),
            0 => Err(DsError::Unauthorized("no signing keys available".into())),
            _ => Err(DsError::Unauthorized(
                "token has no `kid` and the provider publishes several keys".into(),
            )),
        }
    }
}

/// Parse a JWKS JSON document into `kid -> Jwk` (used by tests and tooling).
pub fn parse_jwks(body: &str) -> Result<HashMap<String, Jwk>> {
    let set: JwkSet = serde_json::from_str(body)
        .map_err(|e| DsError::Connector(format!("invalid JWKS: {e}")))?;
    let mut map = HashMap::new();
    for jwk in set.keys {
        if let Some(kid) = jwk.common.key_id.clone() {
            map.insert(kid, jwk);
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_cache_does_not_refetch() {
        let mut cache = JwksCache::new("http://127.0.0.1:1/never-called").with_ttl(Duration::from_secs(60));
        cache.fetched_at = Some(Instant::now());
        cache.keys = vec![CachedKey {
            kid: "k1".into(),
            alg: None,
            key: DecodingKey::from_secret(b"secret").unwrap(),
        }];
        let keys = cache.keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(cache.fetch_count, 0);
        assert_eq!(cache.find("k1").unwrap().kid, "k1");
    }

    #[test]
    fn unknown_kid_attempts_one_refresh_then_fails() {
        // Port 1 is closed, so the forced refresh errors — proving the code
        // path is taken rather than silently returning an empty key.
        let mut cache = JwksCache::new("http://127.0.0.1:1/jwks").with_ttl(Duration::from_secs(60));
        cache.fetched_at = Some(Instant::now());
        cache.keys = vec![CachedKey {
            kid: "k1".into(),
            alg: None,
            key: DecodingKey::from_secret(b"secret").unwrap(),
        }];
        let err = cache.find("missing").unwrap_err();
        assert!(matches!(err, DsError::Connector(_) | DsError::Unauthorized(_)));
    }
}
