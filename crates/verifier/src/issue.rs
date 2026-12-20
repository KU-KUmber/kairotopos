//! Challenge issuance: build a fresh, stored single-use challenge.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use kairotopos_core::challenge::{system_time_ms, ChallengeBuilder};
use kairotopos_core::types::{GeoHint, PresenceChallenge};
use kairotopos_core::Result;

use crate::store::{ChallengeRecord, ChallengeStore};

/// Metadata key under which the issuer advertises the chosen policy id to the
/// client (the client runs exactly this policy and collects its evidence).
pub const POLICY_ID_METADATA_KEY: &str = "policy_id";

/// Issues and stores fresh, single-use challenges.
pub struct ChallengeIssuer {
    store: Arc<dyn ChallengeStore>,
    now_ms: Option<u64>,
}

impl ChallengeIssuer {
    pub fn new(store: Arc<dyn ChallengeStore>) -> Self {
        Self {
            store,
            now_ms: None,
        }
    }

    /// Override the current time for deterministic tests.
    pub fn with_now_ms(mut self, now_ms: u64) -> Self {
        self.now_ms = Some(now_ms);
        self
    }

    fn now(&self) -> Result<u64> {
        match self.now_ms {
            Some(ms) => Ok(ms),
            None => system_time_ms(),
        }
    }

    /// Build and store a fresh single-use challenge, returning it for the client.
    ///
    /// `subject`, `action`, `policy_id` and `policy_hash` are **server-side**
    /// and do not live in the returned challenge; they are recorded in the
    /// [`ChallengeRecord`] and compared at verify time. `policy_id` is embedded
    /// into `challenge.metadata` so the client knows which policy to run.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        subject: &str,
        action: &str,
        policy_id: &str,
        policy_hash: [u8; 32],
        audience: &str,
        geo: Option<GeoHint>,
        ttl_ms: Option<u64>,
    ) -> Result<PresenceChallenge> {
        let now = self.now()?;

        let mut metadata = BTreeMap::new();
        metadata.insert(
            POLICY_ID_METADATA_KEY.to_string(),
            Value::String(policy_id.to_string()),
        );

        let mut builder = ChallengeBuilder::new()
            .now_ms(now)
            .audience(audience)
            .metadata(metadata);
        if let Some(geo) = geo {
            builder = builder.geo(geo);
        }
        if let Some(ttl_ms) = ttl_ms {
            builder = builder.ttl_ms(ttl_ms);
        }
        let challenge = builder.build()?;

        let record = ChallengeRecord {
            challenge: challenge.clone(),
            subject: subject.to_string(),
            action: action.to_string(),
            policy_id: policy_id.to_string(),
            policy_hash,
            consumed: false,
            issued_at: challenge.issued_at,
            expires_at: challenge.expires_at,
        };
        self.store.insert(record)?;
        Ok(challenge)
    }
}
