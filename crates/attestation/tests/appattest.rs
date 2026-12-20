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
    InMemoryRevocationList, RevocationList, StaticTrustAnchors,
};
use kairotopos_core::canonicalize_payload;
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{
    EvaluationResult, EvidenceKind, PresenceChallenge, PresenceDecision, PresenceEvidence,
    PresencePayload, PAYLOAD_SCHEMA,
};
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

fn minimal_payload(challenge: &PresenceChallenge) -> PresencePayload {
    PresencePayload {
        schema: PAYLOAD_SCHEMA.to_string(),
        challenge: challenge.clone(),
        result: EvaluationResult {
            policy_id: "p".to_string(),
            decision: PresenceDecision::Accepted,
            confidence: 0.0,
            threshold: 0.5,
            contributions: vec![],
            degraded: false,
            reason: String::new(),
        },
        issued_at: 0,
        expires_at: 1,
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
    store.register("key-1".to_string(), public_key, 0).unwrap();
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);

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
    store.register("key-1".to_string(), public_key, 0).unwrap();
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);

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
    store.register("key-1".to_string(), public_key, 0).unwrap();
    let verifier =
        AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), "other.rp.id");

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
    store.register("key-1".to_string(), public_key, 5).unwrap();
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);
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
    store.register("k".to_string(), vec![0x04], 10).unwrap();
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
    store.register("key-1".to_string(), public_key, 0).unwrap();
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);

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
    let verifier = AppAttestVerifier::new(
        Arc::new(InMemoryAppAttestKeyStore::new()),
        Arc::new(StaticTrustAnchors::new()),
        RP_ID,
    );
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

// ---------------------------------------------------------------------------
// Negative hook paths
// ---------------------------------------------------------------------------

#[test]
fn tee_attest_evidence_fails_without_raw() {
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);
    let mut evidence = tee_evidence(&[], "key-1");
    evidence.raw = None;
    assert!(matches!(
        verifier.verify(&evidence, &challenge()),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn tee_attest_evidence_fails_without_key_id() {
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);
    let mut raw = BTreeMap::new();
    raw.insert("assertion".to_string(), Value::String("AAAA".to_string()));
    let evidence = PresenceEvidence {
        provider_id: "tee-attest".to_string(),
        kind: EvidenceKind::TeeAttest,
        challenge_id: "challenge-1".to_string(),
        nonce: "nonce-0123456789".to_string(),
        collected_at: 0,
        confidence: 0.0,
        raw: Some(raw),
        anti_spoof: None,
    };
    assert!(matches!(
        verifier.verify(&evidence, &challenge()),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn tee_attest_evidence_fails_without_assertion() {
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);
    let mut raw = BTreeMap::new();
    raw.insert("key_id".to_string(), Value::String("key-1".to_string()));
    let evidence = PresenceEvidence {
        provider_id: "tee-attest".to_string(),
        kind: EvidenceKind::TeeAttest,
        challenge_id: "challenge-1".to_string(),
        nonce: "nonce-0123456789".to_string(),
        collected_at: 0,
        confidence: 0.0,
        raw: Some(raw),
        anti_spoof: None,
    };
    assert!(matches!(
        verifier.verify(&evidence, &challenge()),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn tee_attest_evidence_fails_with_bad_base64() {
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);
    let mut raw = BTreeMap::new();
    raw.insert("key_id".to_string(), Value::String("key-1".to_string()));
    raw.insert(
        "assertion".to_string(),
        Value::String("not base64!!!".to_string()),
    );
    let evidence = PresenceEvidence {
        provider_id: "tee-attest".to_string(),
        kind: EvidenceKind::TeeAttest,
        challenge_id: "challenge-1".to_string(),
        nonce: "nonce-0123456789".to_string(),
        collected_at: 0,
        confidence: 0.0,
        raw: Some(raw),
        anti_spoof: None,
    };
    assert!(matches!(
        verifier.verify(&evidence, &challenge()),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn tee_attest_evidence_fails_with_forged_assertion() {
    let (_, public_key) = key_pair();
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    store.register("key-1".to_string(), public_key, 0).unwrap();
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);

    let challenge = challenge();
    let client_data_hash = AppAttestVerifier::client_data_hash_for(&challenge);
    let auth = authenticator_data(1);
    let mut message = auth.clone();
    message.extend_from_slice(&client_data_hash);

    // Sign with a different key than the one registered.
    let (other_signing_key, _) = key_pair();
    let signature: p256::ecdsa::Signature = other_signing_key.sign(&message);
    let assertion = assertion_cbor(signature.to_der().as_bytes(), &auth);

    let evidence = tee_evidence(&assertion, "key-1");
    assert!(matches!(
        verifier.verify(&evidence, &challenge),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn verify_attestation_fails_closed_without_pinned_root() {
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);
    let attestation = attestation_cbor(vec![vec![0x30, 0x00]], authenticator_data(0));
    let client_data_hash = hash(b"client-data");
    assert!(matches!(
        verifier.verify_attestation("key-1", &client_data_hash, &attestation),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn verify_attestation_rejects_wrong_fmt() {
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);
    // Build an attestation with a non-App-Attest fmt.
    #[derive(serde::Serialize)]
    struct Stmt {
        x5c: Vec<Vec<u8>>,
        receipt: Option<Vec<u8>>,
    }
    #[derive(serde::Serialize)]
    struct Att {
        fmt: String,
        #[serde(rename = "attStmt")]
        att_stmt: Stmt,
        #[serde(rename = "authData")]
        auth_data: Vec<u8>,
    }
    let mut buf = Vec::new();
    ciborium::ser::into_writer(
        &Att {
            fmt: "not-apple".to_string(),
            att_stmt: Stmt {
                x5c: vec![vec![0x30, 0x00]],
                receipt: None,
            },
            auth_data: authenticator_data(0),
        },
        &mut buf,
    )
    .unwrap();
    assert!(matches!(
        verifier.verify_attestation("key-1", &hash(b"x"), &buf),
        EvidenceVerdict::Fail(_)
    ));
}

// ---------------------------------------------------------------------------
// Parse negatives + key store edge cases
// ---------------------------------------------------------------------------

#[test]
fn parse_assertion_rejects_malformed_cbor() {
    assert!(parse_assertion(b"not cbor").is_err());
    assert!(parse_assertion(&[]).is_err());
}

#[test]
fn parse_attestation_rejects_empty_x5c() {
    let mut buf = Vec::new();
    #[derive(serde::Serialize)]
    struct Stmt {
        x5c: Vec<Vec<u8>>,
        receipt: Option<Vec<u8>>,
    }
    #[derive(serde::Serialize)]
    struct Att {
        fmt: String,
        #[serde(rename = "attStmt")]
        att_stmt: Stmt,
        #[serde(rename = "authData")]
        auth_data: Vec<u8>,
    }
    ciborium::ser::into_writer(
        &Att {
            fmt: "apple-appattest".to_string(),
            att_stmt: Stmt {
                x5c: vec![],
                receipt: None,
            },
            auth_data: authenticator_data(0),
        },
        &mut buf,
    )
    .unwrap();
    assert!(parse_attestation(&buf).is_err());
}

#[test]
fn register_rejects_duplicate_key_id() {
    let store = InMemoryAppAttestKeyStore::new();
    store.register("k".to_string(), vec![0x04], 0).unwrap();
    assert!(store.register("k".to_string(), vec![0x04], 0).is_err());
    // The original key is preserved, not silently overwritten.
    assert_eq!(store.get("k").unwrap().counter, 0);
}

#[test]
fn counter_u32_max_is_terminal() {
    let store = InMemoryAppAttestKeyStore::new();
    store.register("k".to_string(), vec![0x04], 0).unwrap();
    assert_eq!(store.advance_counter("k", u32::MAX), Ok(0));
    assert!(matches!(
        store.advance_counter("k", u32::MAX),
        Err(CounterError::Regressed { .. })
    ));
}

#[test]
fn concurrent_advance_counter_is_monotonic() {
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    store.register("k".to_string(), vec![0x04], 0).unwrap();
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let store = Arc::clone(&store);
            std::thread::spawn(move || {
                let mut ok = 0u32;
                for i in 1..=100u32 {
                    if store.advance_counter("k", i).is_ok() {
                        ok += 1;
                    }
                }
                ok
            })
        })
        .collect();
    let total: u32 = handles.into_iter().map(|h| h.join().unwrap()).sum();
    // Exactly one successful advance per counter value, regardless of interleaving.
    assert_eq!(total, 100);
    assert_eq!(store.get("k").unwrap().counter, 100);
}

#[test]
fn verify_with_payload_binds_to_canonical_payload() {
    let (signing_key, public_key) = key_pair();
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    store.register("key-1".to_string(), public_key, 0).unwrap();
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID);

    let challenge = challenge();
    let payload = minimal_payload(&challenge);
    let canonical = canonicalize_payload(&payload).unwrap();
    let client_data_hash: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();

    let auth = authenticator_data(1);
    let mut message = auth.clone();
    message.extend_from_slice(&client_data_hash);
    let signature: p256::ecdsa::Signature = signing_key.sign(&message);
    let assertion = assertion_cbor(signature.to_der().as_bytes(), &auth);
    let evidence = tee_evidence(&assertion, "key-1");

    assert_eq!(
        verifier.verify_with_payload(&evidence, &challenge, &payload),
        EvidenceVerdict::Pass
    );

    // A different payload → different canonical hash → rejected.
    let mut other = payload.clone();
    other.result.reason = "changed".to_string();
    assert!(matches!(
        verifier.verify_with_payload(&evidence, &challenge, &other),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn revoked_key_is_rejected() {
    let store = Arc::new(InMemoryAppAttestKeyStore::new());
    store.register("key-1".to_string(), vec![0x04], 0).unwrap();
    let revocation = Arc::new(InMemoryRevocationList::new());
    revocation.revoke("key-1", "operator decision").unwrap();
    let verifier = AppAttestVerifier::new(store, Arc::new(StaticTrustAnchors::new()), RP_ID)
        .with_revocation_list(revocation);

    // The revocation check runs before parsing, so even an empty assertion fails
    // with a revocation verdict.
    let client_data_hash = hash(b"client-data");
    assert!(matches!(
        verifier.verify_assertion("key-1", &client_data_hash, &[]),
        EvidenceVerdict::Fail(_)
    ));
    // A non-revoked, unknown key still fails on the unknown-key path.
    assert!(matches!(
        verifier.verify_assertion("key-2", &client_data_hash, &[]),
        EvidenceVerdict::Fail(_)
    ));
}
