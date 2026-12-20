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
    fn register(&self, key_id: String, public_key: Vec<u8>, counter: u32);
    fn get(&self, key_id: &str) -> Option<AppAttestKey>;
    /// Accept a presented counter, advancing the stored high-water mark.
    ///
    /// Returns the previous counter on success, or [`CounterError`] on an
    /// unknown key or a non-increasing counter.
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
    fn register(&self, key_id: String, public_key: Vec<u8>, counter: u32) {
        self.keys.lock().unwrap().insert(
            key_id,
            AppAttestKey {
                public_key,
                counter,
            },
        );
    }

    fn get(&self, key_id: &str) -> Option<AppAttestKey> {
        self.keys.lock().unwrap().get(key_id).cloned()
    }

    fn advance_counter(&self, key_id: &str, presented: u32) -> Result<u32, CounterError> {
        let mut guard = self.keys.lock().unwrap();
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
    fn register(&self, key_id: String, public_key: Vec<u8>);
    fn get(&self, key_id: &str) -> Option<Vec<u8>>;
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
    fn register(&self, key_id: String, public_key: Vec<u8>) {
        self.keys.lock().unwrap().insert(key_id, public_key);
    }

    fn get(&self, key_id: &str) -> Option<Vec<u8>> {
        self.keys.lock().unwrap().get(key_id).cloned()
    }
}
