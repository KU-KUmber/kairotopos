//! Server-side challenge store: single-use challenge records with atomic
//! consume (the replay/race primitive).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use kairotopos_core::types::{PresenceChallenge, TimestampMs};
use kairotopos_core::{Error, Result};

/// Server-side state attached to every issued challenge.
#[derive(Debug, Clone, PartialEq)]
pub struct ChallengeRecord {
    /// The challenge handed to the client (id, nonce, issued_at, expires_at,
    /// audience, geo, metadata).
    pub challenge: PresenceChallenge,
    /// Who must prove presence (device/account id). Server-side only.
    pub subject: String,
    /// The action being authorized. Server-side only.
    pub action: String,
    /// Server-chosen (allowlisted) policy id.
    pub policy_id: String,
    /// Hash of the canonical policy, binding the challenge to that policy.
    pub policy_hash: [u8; 32],
    /// Single-use flag; consumed by [`ChallengeStore::consume`].
    pub consumed: bool,
    pub issued_at: TimestampMs,
    pub expires_at: TimestampMs,
}

/// Persistence for issued challenges with single-use semantics.
pub trait ChallengeStore: Send + Sync {
    /// Persist a freshly issued challenge. Fails if the id already exists.
    fn insert(&self, record: ChallengeRecord) -> Result<()>;

    /// Look up a challenge by id (unknown id ⇒ `None`, not an error).
    fn get(&self, challenge_id: &str) -> Result<Option<ChallengeRecord>>;

    /// Atomically mark a challenge consumed.
    ///
    /// `Ok(true)`  = this call performed the consume,
    /// `Ok(false)` = already consumed (replay),
    /// `Err(_)`    = store failure or unknown id (fail closed upstream).
    fn consume(&self, challenge_id: &str) -> Result<bool>;

    /// Remove records whose `expires_at` has passed; returns how many were
    /// removed.
    fn prune_expired(&self, now_ms: u64) -> usize;
}

/// In-memory [`ChallengeStore`] with a mutex-protected map.
#[derive(Default)]
pub struct InMemoryChallengeStore {
    records: Mutex<HashMap<String, ChallengeRecord>>,
}

impl InMemoryChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, ChallengeRecord>> {
        // The critical sections never panic; recover from a poisoned lock
        // rather than turning a prior panic elsewhere into a new one here.
        self.records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl ChallengeStore for InMemoryChallengeStore {
    fn insert(&self, record: ChallengeRecord) -> Result<()> {
        let id = record.challenge.id.clone();
        let mut records = self.lock();
        if records.contains_key(&id) {
            return Err(Error::Verification(format!(
                "challenge id already exists: {id}"
            )));
        }
        records.insert(id, record);
        Ok(())
    }

    fn get(&self, challenge_id: &str) -> Result<Option<ChallengeRecord>> {
        Ok(self.lock().get(challenge_id).cloned())
    }

    fn consume(&self, challenge_id: &str) -> Result<bool> {
        let mut records = self.lock();
        match records.get_mut(challenge_id) {
            Some(record) if !record.consumed => {
                record.consumed = true;
                Ok(true)
            }
            Some(_) => Ok(false),
            None => Err(Error::Verification(format!(
                "challenge not in store: {challenge_id}"
            ))),
        }
    }

    fn prune_expired(&self, now_ms: u64) -> usize {
        let mut records = self.lock();
        let before = records.len();
        records.retain(|_, record| record.expires_at > now_ms);
        before - records.len()
    }
}
