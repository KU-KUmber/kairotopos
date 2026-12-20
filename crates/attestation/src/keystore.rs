//! App Attest key storage and `key_id` pinning.
//!
//! * [`AppAttestKeyStore`] holds each attested P-256 public key and its read
//!   counter, enforcing strict counter monotonicity (replay protection).
//! * [`AttestedKeyRegistry`] pins `key_id → attested public key`, so a payload
//!   signed by a `key_id` only counts once that `key_id` has an attested key.

use std::collections::HashMap;
use std::sync::Mutex;

/// An attested App Attest key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAttestKey {
    /// SEC1 uncompressed P-256 point (65 bytes).
    pub public_key: Vec<u8>,
    /// Highest signature counter accepted for this key.
    pub counter: u32,
}

/// A counter-advance failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CounterError {
    /// The `key_id` has no attested key.
    UnknownKey,
    /// The presented counter did not strictly increase (replay / regression).
    Regressed {
        /// Currently stored counter.
        current: u32,
        /// The counter that was presented.
        presented: u32,
    },
}

/// Server-side storage for App Attest keys and their read counters.
pub trait AppAttestKeyStore: Send + Sync {
    /// Register a new attested key. Fails if `key_id` is already present —
    /// registration must never silently overwrite an existing key or reset its
    /// counter.
    fn register(&self, key_id: String, public_key: Vec<u8>, counter: u32) -> Result<(), String>;
    fn get(&self, key_id: &str) -> Option<AppAttestKey>;
    /// Accept a presented counter, advancing the stored high-water mark.
    ///
    /// Returns the previous counter on success, or [`CounterError`] on an
    /// unknown key or a non-increasing counter. The stored counter is a `u32`:
    /// `u32::MAX` is a valid (terminal) high-water mark, and a presented
    /// `u32::MAX` is accepted exactly once; anything after that regresses (the
    /// counter can no longer increase, so the key must be re-attested).
    fn advance_counter(&self, key_id: &str, presented: u32) -> Result<u32, CounterError>;
}

/// In-memory [`AppAttestKeyStore`].
#[derive(Debug, Default)]
pub struct InMemoryAppAttestKeyStore {
    keys: Mutex<HashMap<String, AppAttestKey>>,
}

impl InMemoryAppAttestKeyStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl AppAttestKeyStore for InMemoryAppAttestKeyStore {
    fn register(&self, key_id: String, public_key: Vec<u8>, counter: u32) -> Result<(), String> {
        let mut guard = self
            .keys
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.contains_key(&key_id) {
            return Err(format!("key_id {key_id:?} is already registered"));
        }
        guard.insert(
            key_id,
            AppAttestKey {
                public_key,
                counter,
            },
        );
        Ok(())
    }

    fn get(&self, key_id: &str) -> Option<AppAttestKey> {
        self.keys
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(key_id)
            .cloned()
    }

    fn advance_counter(&self, key_id: &str, presented: u32) -> Result<u32, CounterError> {
        let mut guard = self
            .keys
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(key) = guard.get_mut(key_id) else {
            return Err(CounterError::UnknownKey);
        };
        if presented <= key.counter {
            return Err(CounterError::Regressed {
                current: key.counter,
                presented,
            });
        }
        let previous = key.counter;
        key.counter = presented;
        Ok(previous)
    }
}

/// Pins `key_id → attested public key` (Layer A `key_id` → Layer B key).
pub trait AttestedKeyRegistry: Send + Sync {
    /// Register a `key_id → public key` binding. Fails if `key_id` is already
    /// bound, so a second registration can never silently re-pin a key.
    fn register(&self, key_id: String, public_key: Vec<u8>) -> Result<(), String>;
    fn get(&self, key_id: &str) -> Option<Vec<u8>>;
    /// Retire (remove) a pinned `key_id`. Returns `true` if it was present.
    fn retire(&self, key_id: &str) -> bool;
    /// Atomically rotate a key: register `new_key_id` and retire `old_key_id`.
    ///
    /// The new key is registered first (so a duplicate `new_key_id` fails
    /// without touching the old key); then the old key is retired.
    fn rotate(
        &self,
        old_key_id: &str,
        new_key_id: &str,
        new_public_key: Vec<u8>,
    ) -> Result<(), String> {
        self.register(new_key_id.to_string(), new_public_key)?;
        self.retire(old_key_id);
        Ok(())
    }
}

/// In-memory [`AttestedKeyRegistry`].
#[derive(Debug, Default)]
pub struct InMemoryAttestedKeyRegistry {
    keys: Mutex<HashMap<String, Vec<u8>>>,
}

impl InMemoryAttestedKeyRegistry {
    pub fn new() -> Self {
        Self::default()
    }
}

impl AttestedKeyRegistry for InMemoryAttestedKeyRegistry {
    fn register(&self, key_id: String, public_key: Vec<u8>) -> Result<(), String> {
        let mut guard = self
            .keys
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.contains_key(&key_id) {
            return Err(format!("key_id {key_id:?} is already registered"));
        }
        guard.insert(key_id, public_key);
        Ok(())
    }

    fn get(&self, key_id: &str) -> Option<Vec<u8>> {
        self.keys
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(key_id)
            .cloned()
    }

    fn retire(&self, key_id: &str) -> bool {
        self.keys
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(key_id)
            .is_some()
    }
}

/// A server-side revocation list for attested keys.
pub trait RevocationList: Send + Sync {
    /// Revoke `key_id` with a reason. Idempotent: a second revoke overwrites the
    /// reason.
    fn revoke(&self, key_id: &str, reason: &str) -> Result<(), String>;
    fn is_revoked(&self, key_id: &str) -> bool;
}

/// In-memory [`RevocationList`].
#[derive(Debug, Default)]
pub struct InMemoryRevocationList {
    revoked: Mutex<HashMap<String, String>>,
}

impl InMemoryRevocationList {
    pub fn new() -> Self {
        Self::default()
    }
}

impl RevocationList for InMemoryRevocationList {
    fn revoke(&self, key_id: &str, reason: &str) -> Result<(), String> {
        self.revoked
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(key_id.to_string(), reason.to_string());
        Ok(())
    }

    fn is_revoked(&self, key_id: &str) -> bool {
        self.revoked
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(key_id)
    }
}
