//! Challenge construction and validation.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::error::{Error, Result};
use crate::types::{GeoHint, PresenceChallenge, TimestampMs};
use crate::util::random_nonce;

/// Allowed clock-skew tolerance for challenge validation.
pub const ALLOWED_CLOCK_SKEW_MS: u64 = 5_000;
/// Default challenge lifetime.
pub const DEFAULT_CHALLENGE_TTL_MS: u64 = 60_000;
/// Minimum nonce length accepted by `validate_challenge`.
const MIN_NONCE_LEN: usize = 12;

/// Fluent builder for [`PresenceChallenge`].
#[derive(Debug, Clone, Default)]
pub struct ChallengeBuilder {
    audience: Option<String>,
    geo: Option<GeoHint>,
    ttl_ms: Option<u64>,
    metadata: Option<BTreeMap<String, Value>>,
    now_ms: Option<u64>,
}

impl ChallengeBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn audience(mut self, value: impl Into<String>) -> Self {
        self.audience = Some(value.into());
        self
    }

    pub fn geo(mut self, value: GeoHint) -> Self {
        self.geo = Some(value);
        self
    }

    pub fn ttl_ms(mut self, value: u64) -> Self {
        self.ttl_ms = Some(value);
        self
    }

    pub fn metadata(mut self, value: BTreeMap<String, Value>) -> Self {
        self.metadata = Some(value);
        self
    }

    /// Override the current time, primarily for deterministic tests.
    pub fn now_ms(mut self, value: u64) -> Self {
        self.now_ms = Some(value);
        self
    }

    pub fn build(self) -> Result<PresenceChallenge> {
        let now_ms = match self.now_ms {
            Some(ms) => ms,
            None => system_time_ms()?,
        };
        let ttl_ms = self.ttl_ms.unwrap_or(DEFAULT_CHALLENGE_TTL_MS);
        let issued_at = now_ms;
        let expires_at = issued_at.checked_add(ttl_ms).ok_or_else(|| {
            Error::InvalidChallenge("challenge TTL overflows the timestamp".to_string())
        })?;
        Ok(PresenceChallenge {
            id: create_challenge_id(),
            nonce: random_nonce(16),
            issued_at,
            expires_at,
            audience: self.audience,
            geo: self.geo,
            metadata: self.metadata,
        })
    }
}

/// Generate a unique challenge id (UUIDv4).
pub fn create_challenge_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Validate the structural integrity and freshness of a challenge.
pub fn validate_challenge(challenge: &PresenceChallenge, now_ms: TimestampMs) -> Result<()> {
    if challenge.nonce.len() < MIN_NONCE_LEN {
        return Err(Error::InvalidChallenge(
            "nonce is missing or too short".to_string(),
        ));
    }
    if challenge.expires_at <= challenge.issued_at {
        return Err(Error::InvalidChallenge(
            "challenge expires before it is issued".to_string(),
        ));
    }
    if now_ms.saturating_add(ALLOWED_CLOCK_SKEW_MS) < challenge.issued_at {
        return Err(Error::InvalidChallenge(
            "challenge was issued in the future".to_string(),
        ));
    }
    if now_ms > challenge.expires_at {
        return Err(Error::InvalidChallenge("challenge has expired".to_string()));
    }
    Ok(())
}

/// Current system time in milliseconds since the Unix epoch.
///
/// Fails closed: a clock that predates the epoch returns an error rather than a
/// sentinel `0`, which would silently disable server-side expiry checks.
pub fn system_time_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .map_err(|e| Error::Clock(format!("system clock is before the Unix epoch: {e}")))
}
