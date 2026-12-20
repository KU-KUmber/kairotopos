//! App Attest verification tests: self-consistent fixtures (test-only P-256
//! keys + a test-only certificate), no real Apple data.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use kairotopos_attestation::AppAttestKeyStore;
use kairotopos_attestation::{
    extract_nonce_extension, extract_public_key, parse_assertion, parse_attestation,
    parse_authenticator_data, AppAttestVerifier, CounterError, InMemoryAppAttestKeyStore,
};
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use p256::SecretKey;
use rand::rngs::OsRng;
use serde_json::Value;
use sha2::{Digest, Sha256};

const RP_ID: &str = "com.kairotopos.app";

fn hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn authenticator_data(counter: u32) -> Vec<u8> {
    let mut data = hash(RP_ID.as_bytes()).to_vec();
    data.push(0x01); // UP flag: user presence.
    data.extend_from_slice(&counter.to_be_bytes());
    data
}

fn key_pair() -> (SigningKey, Vec<u8>) {
    let secret = SecretKey::random(&mut OsRng);
    let signing_key = SigningKey::from(secret);
    let public_key = signing_key.verifying_key().to_sec1_bytes().to_vec();
    (signing_key, public_key)
}

fn assertion_cbor(signature: &[u8], authenticator_data: &[u8]) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Assertion<'a> {
        signature: &'a [u8],
        #[serde(rename = "authenticatorData")]
        authenticator_data: &'a [u8],
    }
    let mut buf = Vec::new();
    ciborium::ser::into_writer(
        &Assertion {
            signature,
            authenticator_data,
        },
        &mut buf,
    )
    .unwrap();
    buf
}

fn attestation_cbor(x5c: Vec<Vec<u8>>, auth_data: Vec<u8>) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Stmt {
        x5c: Vec<Vec<u8>>,
        receipt: Option<Vec<u8>>,
    }
    #[derive(serde::Serialize)]
    struct Attestation {
        fmt: String,
        #[serde(rename = "attStmt")]
        att_stmt: Stmt,
        #[serde(rename = "authData")]
        auth_data: Vec<u8>,
    }
    let mut buf = Vec::new();
    ciborium::ser::into_writer(
        &Attestation {
            fmt: "apple-appattest".to_string(),
            att_stmt: Stmt { x5c, receipt: None },
            auth_data,
        },
        &mut buf,
    )
    .unwrap();
    buf
}

fn challenge() -> PresenceChallenge {
    PresenceChallenge {
        id: "challenge-1".to_string(),
        nonce: "nonce-0123456789".to_string(),
        issued_at: 0,
        expires_at: 1,
        audience: None,
        geo: None,
        metadata: None,
    }
}

fn tee_evidence(assertion: &[u8], key_id: &str) -> PresenceEvidence {
    let mut raw = BTreeMap::new();
    raw.insert("key_id".to_string(), Value::String(key_id.to_string()));
    raw.insert(
        "assertion".to_string(),
        Value::String(URL_SAFE_NO_PAD.encode(assertion)),
    );
    PresenceEvidence {
        provider_id: "tee-attest".to_string(),
        kind: EvidenceKind::TeeAttest,
        challenge_id: "challenge-1".to_string(),
        nonce: "nonce-0123456789".to_string(),
        collected_at: 0,
        confidence: 0.0,
        raw: Some(raw),
        anti_spoof: None,
    }
}

#[test]
fn parses_assertion_cbor() {
    let auth = authenticator_data(1);
    let signature = vec![0x30, 0x02, 0x01, 0x00];
    let parsed = parse_assertion(&assertion_cbor(&signature, &auth)).unwrap();
    assert_eq!(parsed.signature, signature);
    assert_eq!(parsed.authenticator_data, auth);
}

#[test]
fn parses_attestation_cbor() {
    let cert = vec![0x30, 0x82, 0x00, 0x01];
    let auth = authenticator_data(0);
    let parsed = parse_attestation(&attestation_cbor(vec![cert.clone()], auth.clone())).unwrap();
    assert_eq!(parsed.fmt, "apple-appattest");
    assert_eq!(parsed.x5c, vec![cert]);
    assert_eq!(parsed.auth_data, auth);
}

#[test]
fn parses_authenticator_data_bytes() {
    let auth = authenticator_data(7);
    let parsed = parse_authenticator_data(&auth).unwrap();
    assert_eq!(parsed.rp_id_hash, hash(RP_ID.as_bytes()));
    assert_eq!(parsed.flags, 0x01);
    assert_eq!(parsed.counter, 7);
}

#[test]
fn verifies_assertion_signature_with_attested_key() {
    let (signing_key, public_key) = key_pair();
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    store.register("key-1".to_string(), public_key, 0);
    let verifier = AppAttestVerifier::new(store, RP_ID);

    let client_data_hash = hash(b"client-data");
    let auth = authenticator_data(1);
    let mut message = auth.clone();
    message.extend_from_slice(&client_data_hash);
    let signature: p256::ecdsa::Signature = signing_key.sign(&message);
    let assertion = assertion_cbor(signature.to_der().as_bytes(), &auth);

    assert_eq!(
        verifier.verify_assertion("key-1", &client_data_hash, &assertion),
        EvidenceVerdict::Pass
    );
}

#[test]
fn rejects_assertion_over_different_client_data_hash() {
    let (signing_key, public_key) = key_pair();
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    store.register("key-1".to_string(), public_key, 0);
    let verifier = AppAttestVerifier::new(store, RP_ID);

    let auth = authenticator_data(1);
    let mut message = auth.clone();
    message.extend_from_slice(&hash(b"client-data"));
    let signature: p256::ecdsa::Signature = signing_key.sign(&message);
    let assertion = assertion_cbor(signature.to_der().as_bytes(), &auth);

    // Verifying under a different hash must fail (payload swap).
    assert!(matches!(
        verifier.verify_assertion("key-1", &hash(b"other-client-data"), &assertion),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn rejects_assertion_with_wrong_rpid_hash() {
    let (signing_key, public_key) = key_pair();
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    store.register("key-1".to_string(), public_key, 0);
    let verifier = AppAttestVerifier::new(store, "other.rp.id");

    let client_data_hash = hash(b"client-data");
    let auth = authenticator_data(1); // rpIdHash for RP_ID, not "other.rp.id"
    let mut message = auth.clone();
    message.extend_from_slice(&client_data_hash);
    let signature: p256::ecdsa::Signature = signing_key.sign(&message);
    let assertion = assertion_cbor(signature.to_der().as_bytes(), &auth);

    assert!(matches!(
        verifier.verify_assertion("key-1", &client_data_hash, &assertion),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn rejects_assertion_with_stale_counter() {
    let (signing_key, public_key) = key_pair();
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    store.register("key-1".to_string(), public_key, 5);
    let verifier = AppAttestVerifier::new(store, RP_ID);
    let client_data_hash = hash(b"client-data");

    for counter in [5u32, 4, 0] {
        let auth = authenticator_data(counter);
        let mut message = auth.clone();
        message.extend_from_slice(&client_data_hash);
        let signature: p256::ecdsa::Signature = signing_key.sign(&message);
        let assertion = assertion_cbor(signature.to_der().as_bytes(), &auth);
        assert!(
            matches!(
                verifier.verify_assertion("key-1", &client_data_hash, &assertion),
                EvidenceVerdict::Fail(_)
            ),
            "counter {counter} must be rejected"
        );
    }
}

#[test]
fn counter_regression_marks_key_for_review() {
    let store = InMemoryAppAttestKeyStore::new();
    store.register("k".to_string(), vec![0x04], 10);
    assert_eq!(store.advance_counter("k", 11), Ok(10));
    assert_eq!(
        store.advance_counter("k", 11),
        Err(CounterError::Regressed {
            current: 11,
            presented: 11
        })
    );
    assert_eq!(
        store.advance_counter("k", 9),
        Err(CounterError::Regressed {
            current: 11,
            presented: 9
        })
    );
    assert_eq!(
        store.advance_counter("unknown", 1),
        Err(CounterError::UnknownKey)
    );
}

#[test]
fn tee_attest_evidence_passes_hook_end_to_end() {
    let (signing_key, public_key) = key_pair();
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    store.register("key-1".to_string(), public_key, 0);
    let verifier = AppAttestVerifier::new(store, RP_ID);

    let challenge = challenge();
    let client_data_hash = AppAttestVerifier::client_data_hash_for(&challenge);
    let auth = authenticator_data(1);
    let mut message = auth.clone();
    message.extend_from_slice(&client_data_hash);
    let signature: p256::ecdsa::Signature = signing_key.sign(&message);
    let assertion = assertion_cbor(signature.to_der().as_bytes(), &auth);

    let evidence = tee_evidence(&assertion, "key-1");
    assert_eq!(
        verifier.verify(&evidence, &challenge),
        EvidenceVerdict::Pass
    );
}

#[test]
fn unknown_key_id_fails() {
    let verifier = AppAttestVerifier::new(Arc::new(InMemoryAppAttestKeyStore::new()), RP_ID);
    let client_data_hash = hash(b"client-data");
    assert!(matches!(
        verifier.verify_assertion("missing", &client_data_hash, &[]),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn nonce_extension_and_public_key_reject_garbage_cert() {
    // Without a valid X.509 cert, both extractors fail closed (None / Err) —
    // they must never invent a nonce or a public key from malformed input.
    assert_eq!(extract_nonce_extension(b"not a certificate"), None);
    assert!(extract_public_key(b"not a certificate").is_err());
    assert_eq!(extract_nonce_extension(&[]), None);
    assert!(extract_public_key(&[]).is_err());
}
