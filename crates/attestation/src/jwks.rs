//! Google Play Integrity key rotation: JWKS seam + TTL cache.
//!
//! Google signs Play Integrity responses with keys that rotate; a `kid` in a
//! token header selects the signing key. This module supplies the **no-network**
//! half of that lifecycle:
//!
//! * [`GoogleKeySet`] — a snapshot of verification keys (ES256 SEC1 points and
//!   RS256 PKCS#1 DER keys), keyed by `kid`.
//! * [`JwksProvider`] — the online seam. The operator implements it (fetch
//!   Google's JWKS and map each JWK into a [`GoogleKeySet`]); this crate ships
//!   no HTTP client.
//! * [`StaticJwks`] — an immutable in-memory provider (pinned JWKS, fixtures).
//! * [`CachingJwks`] — wraps a fetch closure with a TTL cache and a cooldown on
//!   forced refreshes. It is a [`JwksProvider`] itself, so it can be handed
//!   straight to [`crate::PlayIntegrityVerifier::with_jwks`].
//!
//! The verifier consults pinned [`crate::TrustAnchorProvider`] keys **and** the
//! JWKS provider (if configured). Pinned keys remain the offline fallback. On
//! an unknown `kid`, the verifier asks the provider to refresh once for
//! rotation. **Fail-closed:** an unknown `kid`, an empty key set, a failed fetch
//! with no pinned match, or an expired cache with a failed refresh all reject
//! the token.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default JWKS cache TTL: 1 hour.
pub const DEFAULT_JWKS_TTL_MS: i64 = 60 * 60 * 1_000;
/// Default minimum interval between forced (unknown-`kid`) refreshes: 60 s.
pub const DEFAULT_JWKS_MIN_REFRESH_INTERVAL_MS: i64 = 60_000;

/// A snapshot of Play Integrity verification keys, keyed by `kid`.
///
/// Mirrors the two algorithms the verifier supports: ES256 keys are SEC1
/// uncompressed P-256 points, RS256 keys are RSA PKCS#1 DER public keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoogleKeySet {
    p256_keys: Vec<(String, Vec<u8>)>,
    rsa_keys: Vec<(String, Vec<u8>)>,
}

impl GoogleKeySet {
    /// An empty key set (which the verifier always rejects).
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an ES256 key: `kid` and a SEC1 uncompressed P-256 point.
    pub fn with_p256_key(mut self, kid: impl Into<String>, public_key: Vec<u8>) -> Self {
        self.p256_keys.push((kid.into(), public_key));
        self
    }

    /// Add an RS256 key: `kid` and an RSA PKCS#1 DER public key.
    pub fn with_rsa_key(mut self, kid: impl Into<String>, public_key: Vec<u8>) -> Self {
        self.rsa_keys.push((kid.into(), public_key));
        self
    }

    /// `true` when the snapshot contains no keys at all.
    pub fn is_empty(&self) -> bool {
        self.p256_keys.is_empty() && self.rsa_keys.is_empty()
    }

    /// Number of keys in the snapshot.
    pub fn len(&self) -> usize {
        self.p256_keys.len() + self.rsa_keys.len()
    }

    /// ES256 keys: `(kid, SEC1 uncompressed P-256 point)`.
    pub fn p256_keys(&self) -> &[(String, Vec<u8>)] {
        &self.p256_keys
    }

    /// RS256 keys: `(kid, RSA PKCS#1 DER)`.
    pub fn rsa_keys(&self) -> &[(String, Vec<u8>)] {
        &self.rsa_keys
    }

    /// Keys usable with `alg` (empty for an unsupported algorithm).
    pub fn keys_for_alg(&self, alg: &str) -> &[(String, Vec<u8>)] {
        match alg {
            "ES256" => &self.p256_keys,
            "RS256" => &self.rsa_keys,
            _ => &[],
        }
    }
}

/// A source of rotating Play Integrity signing keys (a JWKS snapshot).
///
/// This is the online seam: implementations may fetch Google's JWKS over the
/// network, while [`StaticJwks`] and [`CachingJwks`] stay entirely offline. An
/// `Err` is a hard failure for this verification attempt — the verifier only
/// falls back to operator-pinned [`crate::TrustAnchorProvider`] keys, never to
/// stale JWKS material past its cache TTL.
pub trait JwksProvider: Send + Sync {
    /// Return the current key set. May be served from a cache or fetched over
    /// the network.
    fn current_keys(&self) -> Result<GoogleKeySet, String>;

    /// Refresh the key set after an unknown `kid` (key rotation).
    ///
    /// The default simply re-reads [`Self::current_keys`]. [`CachingJwks`]
    /// implements this as a forced fetch with a rate limit.
    fn refresh_keys(&self) -> Result<GoogleKeySet, String> {
        self.current_keys()
    }
}

/// An immutable, in-memory [`JwksProvider`]: operator-pinned keys or a test
/// fixture. Never refreshes; `refresh_keys` returns the same snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaticJwks {
    keys: GoogleKeySet,
}

impl StaticJwks {
    /// An empty key set (which the verifier always rejects).
    pub fn new() -> Self {
        Self::default()
    }

    /// Wrap an existing [`GoogleKeySet`].
    pub fn from_key_set(keys: GoogleKeySet) -> Self {
        Self { keys }
    }

    /// Pin an ES256 key: `kid` and a SEC1 uncompressed P-256 point.
    pub fn with_p256_key(mut self, kid: impl Into<String>, public_key: Vec<u8>) -> Self {
        self.keys = self.keys.with_p256_key(kid, public_key);
        self
    }

    /// Pin an RS256 key: `kid` and an RSA PKCS#1 DER public key.
    pub fn with_rsa_key(mut self, kid: impl Into<String>, public_key: Vec<u8>) -> Self {
        self.keys = self.keys.with_rsa_key(kid, public_key);
        self
    }

    /// The pinned snapshot.
    pub fn key_set(&self) -> &GoogleKeySet {
        &self.keys
    }
}

impl JwksProvider for StaticJwks {
    fn current_keys(&self) -> Result<GoogleKeySet, String> {
        Ok(self.keys.clone())
    }
}

type JwksFetcher = Arc<dyn Fn() -> Result<GoogleKeySet, String> + Send + Sync>;
type Clock = Box<dyn Fn() -> Result<i64, String> + Send + Sync>;

fn system_now_ms() -> Result<i64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .map_err(|e| format!("clock error: {e}"))
}

#[derive(Debug, Default)]
struct JwksCacheState {
    keys: Option<GoogleKeySet>,
    fetched_at_ms: Option<i64>,
    /// When the last forced (unknown-`kid`) refresh was attempted.
    last_refresh_ms: Option<i64>,
}

/// TTL cache + rotation refresh around a key-set fetch closure.
///
/// This is the caching/rotation logic half of the JWKS lifecycle, with no
/// network of its own: `fetch` is the operator's JWKS fetch (or a test
/// closure), called outside the cache lock.
///
/// * [`JwksProvider::current_keys`] serves the cached snapshot while it is
///   younger than `ttl_ms`, otherwise it fetches a new one. A failed fetch is a
///   hard error: stale keys are **not** served past the TTL (fail-closed).
/// * [`JwksProvider::refresh_keys`] is what the verifier calls on an unknown
///   `kid`: it fetches a new snapshot immediately, unless a previous forced
///   refresh is younger than `min_refresh_interval_ms` (so a flood of bogus
///   `kid`s cannot cause one fetch per request). A failed forced refresh still
///   returns the cached snapshot if it is within its TTL; an absent or expired
///   cache fails closed.
pub struct CachingJwks {
    fetch: JwksFetcher,
    ttl_ms: i64,
    min_refresh_interval_ms: i64,
    clock: Clock,
    state: Mutex<JwksCacheState>,
}

impl std::fmt::Debug for CachingJwks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachingJwks")
            .field("ttl_ms", &self.ttl_ms)
            .field("min_refresh_interval_ms", &self.min_refresh_interval_ms)
            .finish_non_exhaustive()
    }
}

impl CachingJwks {
    /// Wrap a key-set fetch closure. `fetch` is the only place a network call
    /// would happen; it is invoked outside the cache lock.
    pub fn new(fetch: impl Fn() -> Result<GoogleKeySet, String> + Send + Sync + 'static) -> Self {
        Self {
            fetch: Arc::new(fetch),
            ttl_ms: DEFAULT_JWKS_TTL_MS,
            min_refresh_interval_ms: DEFAULT_JWKS_MIN_REFRESH_INTERVAL_MS,
            clock: Box::new(system_now_ms),
            state: Mutex::new(JwksCacheState::default()),
        }
    }

    /// Override the cache TTL (ms). A non-positive TTL makes every
    /// `current_keys` call fetch.
    pub fn with_ttl_ms(mut self, ttl_ms: i64) -> Self {
        self.ttl_ms = ttl_ms;
        self
    }

    /// Override the minimum interval (ms) between forced (unknown-`kid`)
    /// refreshes. Zero allows a forced refresh on every unknown `kid`.
    pub fn with_min_refresh_interval_ms(mut self, min_refresh_interval_ms: i64) -> Self {
        self.min_refresh_interval_ms = min_refresh_interval_ms;
        self
    }

    /// Override the current time (ms since the Unix epoch) for deterministic
    /// tests. `None` restores the system clock.
    pub fn with_now_ms(mut self, now_ms: Option<i64>) -> Self {
        self.clock = match now_ms {
            Some(ms) => Box::new(move || Ok(ms)),
            None => Box::new(system_now_ms),
        };
        self
    }

    /// Use a custom clock (ms since the Unix epoch); a clock error fails
    /// closed.
    pub fn with_clock(
        mut self,
        clock: impl Fn() -> Result<i64, String> + Send + Sync + 'static,
    ) -> Self {
        self.clock = Box::new(clock);
        self
    }

    fn now_ms(&self) -> Result<i64, String> {
        (self.clock)()
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, JwksCacheState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn is_fresh(state: &JwksCacheState, now: i64, ttl_ms: i64) -> bool {
        match (state.keys.as_ref(), state.fetched_at_ms) {
            (Some(_), Some(at)) => now >= at && now.saturating_sub(at) < ttl_ms,
            _ => false,
        }
    }

    /// Store a successful fetch and return the keys.
    fn accept_fetch(state: &mut JwksCacheState, fetched: GoogleKeySet, now: i64) -> GoogleKeySet {
        state.keys = Some(fetched.clone());
        state.fetched_at_ms = Some(now);
        fetched
    }
}

impl JwksProvider for CachingJwks {
    fn current_keys(&self) -> Result<GoogleKeySet, String> {
        let now = self.now_ms()?;
        {
            let state = self.lock_state();
            if Self::is_fresh(&state, now, self.ttl_ms) {
                if let Some(keys) = state.keys.as_ref() {
                    return Ok(keys.clone());
                }
            }
        }
        // Fetch outside the lock. A failure is fail-closed: an expired snapshot
        // is never served, and there is no stale fallback past the TTL.
        let fetched = (self.fetch)();
        let mut state = self.lock_state();
        match fetched {
            Ok(keys) => Ok(Self::accept_fetch(&mut state, keys, now)),
            Err(e) => Err(format!("Play Integrity JWKS fetch failed: {e}")),
        }
    }

    fn refresh_keys(&self) -> Result<GoogleKeySet, String> {
        let now = self.now_ms()?;
        {
            let state = self.lock_state();
            if let Some(last) = state.last_refresh_ms {
                if now >= last && now.saturating_sub(last) < self.min_refresh_interval_ms {
                    // Rate-limited: answer only from a still-fresh snapshot (the
                    // caller still fails closed if the unknown kid is not in it);
                    // an expired snapshot is never served.
                    if Self::is_fresh(&state, now, self.ttl_ms) {
                        if let Some(keys) = state.keys.clone() {
                            return Ok(keys);
                        }
                    }
                    return Err(
                        "Play Integrity JWKS refresh is rate-limited and no fresh key set is cached"
                            .to_string(),
                    );
                }
            }
        }
        let fetched = (self.fetch)();
        let mut state = self.lock_state();
        state.last_refresh_ms = Some(now);
        match fetched {
            Ok(keys) => Ok(Self::accept_fetch(&mut state, keys, now)),
            Err(e) => {
                // A still-fresh snapshot remains usable; an expired or absent
                // one fails closed.
                if Self::is_fresh(&state, now, self.ttl_ms) {
                    if let Some(keys) = state.keys.as_ref() {
                        return Ok(keys.clone());
                    }
                }
                Err(format!("Play Integrity JWKS refresh failed: {e}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_set_reports_emptiness_and_selects_by_alg() {
        let empty = GoogleKeySet::new();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);

        let set = GoogleKeySet::new()
            .with_p256_key("ec", vec![1, 2, 3])
            .with_rsa_key("rsa", vec![4, 5, 6]);
        assert!(!set.is_empty());
        assert_eq!(set.len(), 2);
        assert_eq!(set.keys_for_alg("ES256").len(), 1);
        assert_eq!(set.keys_for_alg("RS256").len(), 1);
        assert!(set.keys_for_alg("HS256").is_empty());
    }
}
