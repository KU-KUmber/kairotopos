use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::signer::{Ed25519Signer, Ed25519Verifier, ED25519_ALGORITHM};
use kairotopos_core::types::{PresencePayload, PAYLOAD_SCHEMA};

fn payload() -> PresencePayload {
    let challenge = ChallengeBuilder::new().now_ms(0).build().unwrap();
    PresencePayload {
        schema: PAYLOAD_SCHEMA.to_string(),
        challenge,
        result: kairotopos_core::types::EvaluationResult {
            policy_id: "p".to_string(),
            decision: kairotopos_core::types::PresenceDecision::Accepted,
            confidence: 1.0,
            threshold: 0.5,
            contributions: vec![],
            degraded: false,
            reason: "ok".to_string(),
        },
        issued_at: 0,
        expires_at: 30_000,
    }
}

#[test]
fn sign_and_verify_roundtrip() {
    let signer = Ed25519Signer::generate(None);
    let verifier = Ed25519Verifier::from_public(&signer.public_key_bytes()).unwrap();

    let envelope = signer.sign_payload(&payload()).unwrap();

    assert_eq!(envelope.algorithm, ED25519_ALGORITHM);
    assert!(!envelope.signature.is_empty());
    assert!(verifier.verify_payload(&envelope).unwrap());
}

#[test]
fn rejects_a_tampered_payload() {
    let signer = Ed25519Signer::generate(None);
    let verifier = Ed25519Verifier::from_public(&signer.public_key_bytes()).unwrap();

    let mut envelope = signer.sign_payload(&payload()).unwrap();
    envelope.payload.result.confidence = 0.0;

    assert!(!verifier.verify_payload(&envelope).unwrap());
}

#[test]
fn rejects_a_signature_from_a_different_key() {
    let signer = Ed25519Signer::generate(None);
    let other = Ed25519Signer::generate(None);
    let other_verifier = Ed25519Verifier::from_public(&other.public_key_bytes()).unwrap();

    let envelope = signer.sign_payload(&payload()).unwrap();

    assert!(!other_verifier.verify_payload(&envelope).unwrap());
}
