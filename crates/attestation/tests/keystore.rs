//! Key-store lifecycle tests: revocation, rotation, and per-key counter reset.

use kairotopos_attestation::{
    AppAttestKeyStore, AttestedKeyRegistry, CounterError, InMemoryAppAttestKeyStore,
    InMemoryAttestedKeyRegistry, InMemoryRevocationList, RevocationList,
};

#[test]
fn revocation_list_revoke_and_check() {
    let list = InMemoryRevocationList::new();
    assert!(!list.is_revoked("key-1"));
    list.revoke("key-1", "operator decision").unwrap();
    assert!(list.is_revoked("key-1"));
    assert!(!list.is_revoked("key-2"));
    // Idempotent revoke overwrites the reason.
    list.revoke("key-1", "counter regression").unwrap();
    assert!(list.is_revoked("key-1"));
}

#[test]
fn rotation_retires_old_key_and_accepts_new() {
    let registry = InMemoryAttestedKeyRegistry::new();
    registry
        .register("old".to_string(), vec![0x04, 0x01])
        .unwrap();
    registry.rotate("old", "new", vec![0x04, 0x02]).unwrap();
    // Old key retired, new key bound.
    assert!(registry.get("old").is_none());
    assert_eq!(registry.get("new"), Some(vec![0x04, 0x02]));
    // The retired key id can now be re-registered (a new attestation).
    registry
        .register("old".to_string(), vec![0x04, 0x03])
        .unwrap();
    assert_eq!(registry.get("old"), Some(vec![0x04, 0x03]));
}

#[test]
fn rotate_fails_without_touching_old_key_on_duplicate_new() {
    let registry = InMemoryAttestedKeyRegistry::new();
    registry
        .register("old".to_string(), vec![0x04, 0x01])
        .unwrap();
    registry
        .register("new".to_string(), vec![0x04, 0x02])
        .unwrap();
    // `new` already exists → rotate fails, and `old` is untouched.
    assert!(registry.rotate("old", "new", vec![0x04, 0x03]).is_err());
    assert_eq!(registry.get("old"), Some(vec![0x04, 0x01]));
}

#[test]
fn reinstall_counter_reset_is_per_key_not_global() {
    let store = InMemoryAppAttestKeyStore::new();
    store.register("key-1".to_string(), vec![0x04], 10).unwrap();
    // A reinstall produces a brand-new key with its own counter starting at 0.
    store.register("key-2".to_string(), vec![0x05], 0).unwrap();
    assert_eq!(store.get("key-1").unwrap().counter, 10);
    assert_eq!(store.get("key-2").unwrap().counter, 0);
    // Advancing key-2 does not touch key-1's high-water mark.
    assert_eq!(store.advance_counter("key-2", 1), Ok(0));
    assert_eq!(store.get("key-1").unwrap().counter, 10);
    // key-1 still rejects a non-increasing counter.
    assert!(matches!(
        store.advance_counter("key-1", 10),
        Err(CounterError::Regressed { .. })
    ));
}
