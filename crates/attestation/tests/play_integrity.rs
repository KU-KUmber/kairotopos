//! Play Integrity verification tests: self-consistent JWS fixtures with a
//! test-only P-256 key, no real Google data.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use kairotopos_attestation::{
    parse_claims, parse_jws, verify_es256, ParsedJws, PlayIntegrityClaims, PlayIntegrityVerifier,
    StaticTrustAnchors,
};
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use p256::SecretKey;
use rand::rngs::OsRng;
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::{Keypair, SignatureEncoding};
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PACKAGE: &str = "com.kairotopos.app";

fn key_pair() -> (SigningKey, Vec<u8>) {
    let secret = SecretKey::random(&mut OsRng);
    let signing_key = SigningKey::from(secret);
    let public_key = signing_key.verifying_key().to_sec1_bytes().to_vec();
    (signing_key, public_key)
}

fn request_hash(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(data))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn make_jws(signing_key: &SigningKey, payload: &Value) -> String {
    let header = json!({"alg": "ES256"});
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    let signature_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{signing_input}.{signature_b64}")
}

fn valid_payload(request_hash: &str) -> Value {
    json!({
        "requestDetails": {
            "requestHash": request_hash,
            "requestPackageName": PACKAGE,
            "timestampMillis": now_ms()
        },
        "appIntegrity": { "appRecognitionVerdict": "PLAY_RECOGNIZED" },
        "deviceIntegrity": { "deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"] }
    })
}

fn verifier(public_key: Vec<u8>) -> PlayIntegrityVerifier {
    let anchors = Arc::new(StaticTrustAnchors::new().with_google_key("kid-1", public_key));
    PlayIntegrityVerifier::new(anchors, PACKAGE)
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

fn tee_evidence(jws: &str) -> PresenceEvidence {
    let mut raw = BTreeMap::new();
    raw.insert(
        "platform".to_string(),
        Value::String("google_play_integrity".into()),
    );
    raw.insert(
        "assertion".to_string(),
        Value::String(URL_SAFE_NO_PAD.encode(jws.as_bytes())),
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
fn parses_jws_compact_form() {
    let (signing_key, _) = key_pair();
    let payload = json!({"hello": "world"});
    let jws = make_jws(&signing_key, &payload);
    let parsed: ParsedJws = parse_jws(&jws).unwrap();
    assert_eq!(parsed.header["alg"], "ES256");
    assert_eq!(parsed.payload["hello"], "world");
    assert_eq!(parsed.signature.len(), 64);
}

#[test]
fn verifies_es256_signature() {
    let (signing_key, public_key) = key_pair();
    let signing_input = b"header.payload";
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input);
    assert!(verify_es256(
        &public_key,
        signing_input,
        &signature.to_bytes()
    ));
}

#[test]
fn rejects_wrong_key() {
    let (signing_key, _) = key_pair();
    let (_, other_public_key) = key_pair();
    let signing_input = b"header.payload";
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input);
    assert!(!verify_es256(
        &other_public_key,
        signing_input,
        &signature.to_bytes()
    ));
}

#[test]
fn parses_play_integrity_claims() {
    let payload = valid_payload("abc");
    let claims: PlayIntegrityClaims = parse_claims(&payload).unwrap();
    assert_eq!(claims.package_name, PACKAGE);
    assert_eq!(claims.app_verdict, "PLAY_RECOGNIZED");
    assert!(claims
        .device_verdicts
        .contains(&"MEETS_DEVICE_INTEGRITY".to_string()));
}

#[test]
fn verifies_play_integrity_response_end_to_end() {
    let (signing_key, public_key) = key_pair();
    let verifier = verifier(public_key);
    let rh = request_hash(b"request");
    let jws = make_jws(&signing_key, &valid_payload(&rh));
    assert_eq!(verifier.verify_response(&jws, &rh), EvidenceVerdict::Pass);
}

#[test]
fn rejects_request_hash_mismatch() {
    let (signing_key, public_key) = key_pair();
    let verifier = verifier(public_key);
    let rh = request_hash(b"request");
    let jws = make_jws(&signing_key, &valid_payload(&rh));
    assert!(matches!(
        verifier.verify_response(&jws, &request_hash(b"other")),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn rejects_tampered_signature() {
    let (signing_key, public_key) = key_pair();
    let verifier = verifier(public_key);
    let rh = request_hash(b"request");
    let jws = make_jws(&signing_key, &valid_payload(&rh));
    // Flip the last signature character.
    let mut parts: Vec<&str> = jws.split('.').collect();
    let mut sig = parts[2].as_bytes().to_vec();
    sig[0] ^= 0x01;
    parts[2] = std::str::from_utf8(&sig).unwrap();
    let tampered = parts.join(".");
    assert!(matches!(
        verifier.verify_response(&tampered, &rh),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn rejects_stale_timestamp() {
    let (signing_key, public_key) = key_pair();
    let verifier = verifier(public_key);
    let rh = request_hash(b"request");
    let mut payload = valid_payload(&rh);
    payload["requestDetails"]["timestampMillis"] = json!(0);
    let jws = make_jws(&signing_key, &payload);
    assert!(matches!(
        verifier.verify_response(&jws, &rh),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn tee_attest_evidence_passes_hook_end_to_end() {
    let (signing_key, public_key) = key_pair();
    let verifier = verifier(public_key);
    let challenge = challenge();
    let rh = PlayIntegrityVerifier::request_hash_for(&challenge);
    let jws = make_jws(&signing_key, &valid_payload(&rh));
    let evidence = tee_evidence(&jws);
    assert_eq!(
        verifier.verify(&evidence, &challenge),
        EvidenceVerdict::Pass
    );
}

// ---------------------------------------------------------------------------
// Negative hook paths + parse negatives + boundary/kid selection
// ---------------------------------------------------------------------------

#[test]
fn tee_attest_evidence_fails_without_raw() {
    let (_, public_key) = key_pair();
    let verifier = verifier(public_key);
    let mut evidence = tee_evidence("");
    evidence.raw = None;
    assert!(matches!(
        verifier.verify(&evidence, &challenge()),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn tee_attest_evidence_fails_with_bad_base64_or_garbage() {
    let (_, public_key) = key_pair();
    let verifier = verifier(public_key);
    let mut raw = BTreeMap::new();
    raw.insert(
        "assertion".to_string(),
        Value::String("not base64!!!".into()),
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
fn parse_jws_rejects_wrong_part_count() {
    assert!(parse_jws("a.b").is_err());
    assert!(parse_jws("a.b.c.d").is_err());
    assert!(parse_jws("").is_err());
}

#[test]
fn parse_claims_rejects_missing_fields() {
    for (field, payload) in [
        (
            "requestHash",
            json!({"requestDetails": {"requestPackageName": PACKAGE, "timestampMillis": 0}}),
        ),
        (
            "requestPackageName",
            json!({"requestDetails": {"requestHash": "h", "timestampMillis": 0}}),
        ),
        (
            "timestampMillis",
            json!({"requestDetails": {"requestHash": "h", "requestPackageName": PACKAGE}}),
        ),
    ] {
        assert!(
            parse_claims(&payload).is_err(),
            "missing {field} should fail"
        );
    }
    // Missing verdicts.
    let no_verdict = json!({
        "requestDetails": {"requestHash": "h", "requestPackageName": PACKAGE, "timestampMillis": 0},
        "appIntegrity": {}
    });
    assert!(parse_claims(&no_verdict).is_err());
}

#[test]
fn request_hash_for_is_deterministic_and_nonce_bound() {
    let a = challenge();
    let b = challenge();
    let mut b = b;
    b.nonce = "nonce-OTHER".to_string();
    let ha = PlayIntegrityVerifier::request_hash_for(&a);
    assert_eq!(ha, PlayIntegrityVerifier::request_hash_for(&a));
    assert_ne!(ha, PlayIntegrityVerifier::request_hash_for(&b));
}

#[test]
fn timestamp_boundary_respected_with_injected_clock() {
    let (signing_key, public_key) = key_pair();
    let anchors = Arc::new(StaticTrustAnchors::new().with_google_key("kid-1", public_key));
    let verifier = PlayIntegrityVerifier::new(anchors, PACKAGE)
        .with_max_age_ms(10_000)
        .with_now_ms(Some(1_000_000));

    let rh = request_hash(b"request");

    let mut at_boundary = valid_payload(&rh);
    at_boundary["requestDetails"]["timestampMillis"] = json!(1_000_000 - 10_000);
    assert_eq!(
        verifier.verify_response(&make_jws(&signing_key, &at_boundary), &rh),
        EvidenceVerdict::Pass
    );

    let mut over = valid_payload(&rh);
    over["requestDetails"]["timestampMillis"] = json!(1_000_000 - 10_001);
    assert!(matches!(
        verifier.verify_response(&make_jws(&signing_key, &over), &rh),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn rejects_unsupported_alg() {
    let (signing_key, public_key) = key_pair();
    let anchors = Arc::new(StaticTrustAnchors::new().with_google_key("kid-1", public_key));
    let verifier = PlayIntegrityVerifier::new(anchors, PACKAGE);
    let rh = request_hash(b"request");
    let payload = valid_payload(&rh);
    let header = json!({"alg": "RS256"});
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    let jws = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    );
    assert!(matches!(
        verifier.verify_response(&jws, &rh),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn no_pinned_key_fails() {
    let (signing_key, _) = key_pair();
    let verifier = PlayIntegrityVerifier::new(Arc::new(StaticTrustAnchors::new()), PACKAGE);
    let rh = request_hash(b"request");
    let jws = make_jws(&signing_key, &valid_payload(&rh));
    assert!(matches!(
        verifier.verify_response(&jws, &rh),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn kid_selection_matches_exact_key() {
    let (signing_key_a, public_key_a) = key_pair();
    let (signing_key_b, public_key_b) = key_pair();
    let anchors = Arc::new(
        StaticTrustAnchors::new()
            .with_google_key("a", public_key_a)
            .with_google_key("b", public_key_b),
    );
    let verifier = PlayIntegrityVerifier::new(anchors, PACKAGE);
    let rh = request_hash(b"request");

    // A JWS signed by key A with kid "a" verifies.
    let payload = valid_payload(&rh);
    let header = json!({"alg": "ES256", "kid": "a"});
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature: p256::ecdsa::Signature = signing_key_a.sign(signing_input.as_bytes());
    let jws = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    );
    assert_eq!(verifier.verify_response(&jws, &rh), EvidenceVerdict::Pass);

    // Same kid "a" but signed by key B must fail (kid does not silently fall back).
    let signature_b: p256::ecdsa::Signature = signing_key_b.sign(signing_input.as_bytes());
    let jws = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature_b.to_bytes())
    );
    assert!(matches!(
        verifier.verify_response(&jws, &rh),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn play_integrity_rs256_verifies() {
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let signing_key = RsaSigningKey::<Sha256>::new(private_key);
    let public_key_der = signing_key
        .verifying_key()
        .to_pkcs1_der()
        .unwrap()
        .as_bytes()
        .to_vec();

    let anchors = Arc::new(StaticTrustAnchors::new().with_google_rsa_key("rsa-1", public_key_der));
    let verifier = PlayIntegrityVerifier::new(anchors, PACKAGE).with_now_ms(Some(now_ms()));

    let rh = request_hash(b"request");
    let payload = valid_payload(&rh);
    let header = json!({"alg": "RS256", "kid": "rsa-1"});
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature: rsa::pkcs1v15::Signature = signing_key.sign(signing_input.as_bytes());
    let jws = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_vec())
    );

    assert_eq!(verifier.verify_response(&jws, &rh), EvidenceVerdict::Pass);
}
