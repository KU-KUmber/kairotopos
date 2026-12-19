use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::signer::Ed25519Signer;
use kairotopos_core::types::{EvaluationResult, PresenceDecision, PresencePayload, PAYLOAD_SCHEMA};
use kairotopos_verifier::{PresencePayloadVerifier, VerificationResult};

fn accepted_payload() -> PresencePayload {
    let challenge = ChallengeBuilder::new()
        .now_ms(0)
        .ttl_ms(60_000)
        .build()
        .unwrap();
    PresencePayload {
        schema: PAYLOAD_SCHEMA.to_string(),
        challenge,
        result: EvaluationResult {
            policy_id: "p".to_string(),
            decision: PresenceDecision::Accepted,
            confidence: 1.0,
            threshold: 0.5,
            contributions: vec![],
            degraded: false,
            reason: "accepted".to_string(),
        },
        issued_at: 0,
        expires_at: 30_000,
    }
}

#[test]
fn accepts_a_valid_signed_payload() {
    let signer = Ed25519Signer::generate(None);
    let envelope = signer.sign_payload(&accepted_payload()).unwrap();
    let verifier = PresencePayloadVerifier::new(&signer.public_key_bytes())
        .unwrap()
        .now_ms(1000);

    let result = verifier.verify(&envelope).unwrap();
    assert_eq!(
        result,
        VerificationResult {
            valid: true,
            reason: None
        }
    );
}

#[test]
fn rejects_a_payload_signed_with_a_different_key() {
    let signer = Ed25519Signer::generate(None);
    let other = Ed25519Signer::generate(None);
    let envelope = signer.sign_payload(&accepted_payload()).unwrap();
    let verifier = PresencePayloadVerifier::new(&other.public_key_bytes())
        .unwrap()
        .now_ms(1000);

    let result = verifier.verify(&envelope).unwrap();
    assert!(!result.valid);
    assert_eq!(
        result.reason.as_deref(),
        Some("signature verification failed")
    );
}

#[test]
fn rejects_an_expired_payload() {
    let signer = Ed25519Signer::generate(None);
    let envelope = signer.sign_payload(&accepted_payload()).unwrap();
    let verifier = PresencePayloadVerifier::new(&signer.public_key_bytes())
        .unwrap()
        .now_ms(40_000);

    let result = verifier.verify(&envelope).unwrap();
    assert!(!result.valid);
    assert_eq!(result.reason.as_deref(), Some("payload expired"));
}

#[test]
fn rejects_a_rejected_decision() {
    let signer = Ed25519Signer::generate(None);
    let mut payload = accepted_payload();
    payload.result.decision = PresenceDecision::Rejected;
    payload.result.confidence = 0.1;
    let envelope = signer.sign_payload(&payload).unwrap();
    let verifier = PresencePayloadVerifier::new(&signer.public_key_bytes())
        .unwrap()
        .now_ms(1000);

    let result = verifier.verify(&envelope).unwrap();
    assert!(!result.valid);
    assert_eq!(result.reason.as_deref(), Some("decision is not accepted"));
}

#[test]
fn rejects_a_payload_with_an_unsupported_algorithm() {
    let signer = Ed25519Signer::generate(None);
    let mut envelope = signer.sign_payload(&accepted_payload()).unwrap();
    envelope.algorithm = "EdDSA".to_string();
    let verifier = PresencePayloadVerifier::new(&signer.public_key_bytes())
        .unwrap()
        .now_ms(1000);

    let result = verifier.verify(&envelope).unwrap();
    assert!(!result.valid);
    assert_eq!(
        result.reason.as_deref(),
        Some("unsupported algorithm: EdDSA")
    );
}

#[test]
fn rejects_a_payload_with_a_structurally_invalid_challenge() {
    let signer = Ed25519Signer::generate(None);
    let mut payload = accepted_payload();
    payload.challenge.nonce = "short".to_string();
    let envelope = signer.sign_payload(&payload).unwrap();
    let verifier = PresencePayloadVerifier::new(&signer.public_key_bytes())
        .unwrap()
        .now_ms(1000);

    let result = verifier.verify(&envelope).unwrap();
    assert!(!result.valid);
    assert!(result
        .reason
        .as_deref()
        .is_some_and(|r| r.contains("invalid challenge")));
}
