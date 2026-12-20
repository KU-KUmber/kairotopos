#![no_main]

use libfuzzer_sys::fuzz_target;

use kairotopos_core::policy::{policy_hash, Policy};

/// Fuzz `policy_hash`: arbitrary input that deserializes to a `Policy` must
/// hash deterministically (no panic) and reject non-finite floats gracefully.
fuzz_target!(|data: &[u8]| {
    if let Ok(policy) = serde_json::from_slice::<Policy>(data) {
        let first = policy_hash(&policy);
        let second = policy_hash(&policy);
        assert_eq!(first, second, "policy_hash must be deterministic");
    }
});
