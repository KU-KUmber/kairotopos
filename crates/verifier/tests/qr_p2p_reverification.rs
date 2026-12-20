//! End-to-end `ServerVerifier` tests for the real `qr-dynamic` and
//! `p2p-witness` evidence hooks:
//! client provider → signed payload → server re-verification → policy.
//!
//! The scanned QR payload / counted witness proofs travel in `evidence.raw`
//! only; the payload's challenge is the exact challenge the server issued (no
//! metadata mutation), so `ServerVerifier`'s `payload.challenge ==
//! record.challenge` check passes.

use std::collections::BTreeMap;
use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;

use kairotopos_core::challenge::ALLOWED_CLOCK_SKEW_MS;
use kairotopos_core::evidence::EvidenceVerdict;
use kairotopos_core::policy::{policy_hash, Policy, Rule};
use kairotopos_core::privacy::{redact_evidence, PrivacyProfile};
use kairotopos_core::provider::PresenceProvider;
use kairotopos_core::signer::Ed25519Signer;
use kairotopos_core::types::{
    Contribution, EvaluationResult, EvidenceKind, PresenceChallenge, PresenceDecision,
    PresenceEvidence, PresencePayload, SignedPresencePayload, PAYLOAD_SCHEMA,
};
use kairotopos_core::{Error, Result};
use kairotopos_provider_p2p_witness::{
    decode_raw_proofs, encode_raw_proofs, encode_witness_proof, witness_signing_message,
    P2pWitnessEvidenceConfig, P2pWitnessEvidenceVerifier, P2pWitnessProvider,
    P2pWitnessProviderConfig, WitnessProof, WitnessSource, RAW_PROOFS_KEY,
};
use kairotopos_provider_qr_dynamic::{
    QrPresenceProvider, QrTotpEvidenceVerifier, RAW_KEY_ISSUED_AT, RAW_KEY_TOTP,
};
use kairotopos_totp::base32_decode;
use kairotopos_verifier::{
    ChallengeIssuer, InMemoryChallengeStore, MapKeyRegistry, PolicyRegistry, ServerVerifier,
    VerifyContext,
};

const NOW: u64 = 1_800_000_000_000;
const AUDIENCE: &str = "kiosk-7";
const SUBJECT: &str = "alice";
const ACTION: &str = "enter";
// "Hello!" in base32 (shared TOTP secret).
const QR_SECRET_BASE32: &str = "JBSWY3DPEHPK3PXP";

// ---------------------------------------------------------------------------
// Shared verifier helpers
// ---------------------------------------------------------------------------

fn policy_for(provider_id: &str) -> Policy {
    Policy {
        id: format!("p-{provider_id}"),
        rule: Rule::provider(provider_id),
        threshold: Some(0.5),
        fallbacks: Vec::new(),
        min_contributors: None,
        privacy_profile: None,
        require_distance_bounded: false,
    }
}

fn ctx() -> VerifyContext {
    VerifyContext {
        expected_audience: AUDIENCE.to_string(),
        subject: SUBJECT.to_string(),
        action: ACTION.to_string(),
    }
}

fn keys(signer: &Ed25519Signer) -> Arc<MapKeyRegistry> {
    Arc::new(MapKeyRegistry::new().register(SUBJECT, signer.public_key_bytes()))
}

fn issue(store: &Arc<InMemoryChallengeStore>, policy: &Policy) -> PresenceChallenge {
    ChallengeIssuer::new(store.clone())
        .with_now_ms(NOW)
        .issue(
            SUBJECT,
            ACTION,
            &policy.id,
            policy_hash(policy).unwrap(),
            AUDIENCE,
            None,
            Some(60_000),
        )
        .expect("issue challenge")
}

fn payload(
    challenge: &PresenceChallenge,
    policy: &Policy,
    evidence: PresenceEvidence,
) -> PresencePayload {
    PresencePayload {
        schema: PAYLOAD_SCHEMA.to_string(),
        challenge: challenge.clone(),
        result: EvaluationResult {
            policy_id: policy.id.clone(),
            decision: PresenceDecision::Accepted,
            confidence: 0.9,
            threshold: 0.5,
            contributions: vec![Contribution {
                provider_id: evidence.provider_id.clone(),
                weight: 1.0,
                confidence: evidence.confidence,
                evidence: Some(evidence),
                skipped_reason: None,
            }],
            degraded: false,
            reason: "client advisory".to_string(),
        },
        issued_at: NOW,
        expires_at: NOW + 30_000,
    }
}

fn sign(payload: &PresencePayload, signer: &Ed25519Signer) -> SignedPresencePayload {
    signer.sign_payload(payload).expect("sign payload")
}

fn register(policy: &Policy) -> PolicyRegistry {
    let mut registry = PolicyRegistry::new();
    registry.register(policy.clone());
    registry
}

fn assert_rejected_with_hook_fail(result: &kairotopos_verifier::ServerVerificationResult) {
    assert!(!result.valid, "server must reject: {:?}", result.reason);
    assert_ne!(result.decision, PresenceDecision::Accepted);
    assert_eq!(result.evidence_status.len(), 1);
    assert!(
        matches!(result.evidence_status[0].verdict, EvidenceVerdict::Fail(_)),
        "expected the hook to Fail, got {:?}",
        result.evidence_status[0].verdict
    );
}

// ---------------------------------------------------------------------------
// qr-dynamic end-to-end
// ---------------------------------------------------------------------------

fn qr_secret() -> Vec<u8> {
    base32_decode(QR_SECRET_BASE32).unwrap()
}

/// Client side: create the QR for the challenge, "scan" it, and emit evidence
/// through the builder API — without mutating the challenge.
fn qr_evidence(challenge: &PresenceChallenge) -> PresenceEvidence {
    let provider = QrPresenceProvider::new(qr_secret()).now_ms(NOW);
    let scanned = provider.create_challenge_payload(challenge).unwrap();
    provider
        .with_scanned_payload(scanned)
        .verify(challenge)
        .unwrap()
}

fn qr_server(
    store: Arc<InMemoryChallengeStore>,
    signer: &Ed25519Signer,
    registry: PolicyRegistry,
) -> ServerVerifier {
    ServerVerifier::new(store, keys(signer), registry)
        .with_evidence_verifier(Arc::new(
            QrTotpEvidenceVerifier::new(qr_secret()).now_ms(NOW),
        ))
        .with_now_ms(NOW)
}

#[test]
fn server_accepts_qr_scan_delivered_through_evidence_not_metadata() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("qr-dynamic");
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);

    // The server-issued challenge carries only the policy id — no QR payload
    // leaks to the prover, and the client does not need to modify it.
    let metadata = challenge.metadata.as_ref().expect("policy metadata");
    assert!(metadata.contains_key("policy_id"));
    assert!(!metadata.contains_key("qrPayload"));

    let evidence = qr_evidence(&challenge);
    assert_eq!(evidence.confidence, 1.0);
    let raw = evidence.raw.as_ref().expect("qr proof material");
    assert_eq!(
        raw.get("qr_challenge_id").and_then(Value::as_str),
        Some(challenge.id.as_str())
    );
    assert_eq!(
        raw.get("qr_nonce").and_then(Value::as_str),
        Some(challenge.nonce.as_str())
    );

    let envelope = sign(&payload(&challenge, &policy, evidence), &signer);
    assert_eq!(envelope.payload.challenge, challenge);
    let server = qr_server(store, &signer, register(&policy));

    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(
        result.valid,
        "server rejected valid QR scan: {:?}",
        result.reason
    );
    assert_eq!(result.decision, PresenceDecision::Accepted);
    assert_eq!(result.evidence_status[0].provider_id, "qr-dynamic");
    assert_eq!(result.evidence_status[0].verdict, EvidenceVerdict::Pass);

    // The consumed challenge cannot be replayed, even with valid evidence.
    let replay = server.verify(&envelope, &ctx()).unwrap();
    assert!(!replay.valid);
    assert!(
        replay
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("replay")),
        "expected replay rejection, got {:?}",
        replay.reason
    );
}

#[test]
fn server_accepts_qr_scan_after_minimal_redaction() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("qr-dynamic");
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);

    // `PresenceVerifier` redacts under Minimal before signing; the qr_* fields
    // are hook-required and must survive.
    let evidence = redact_evidence(&qr_evidence(&challenge), PrivacyProfile::Minimal);
    assert_eq!(
        evidence.raw.as_ref().unwrap().get(RAW_KEY_TOTP),
        qr_evidence(&challenge)
            .raw
            .as_ref()
            .unwrap()
            .get(RAW_KEY_TOTP)
    );
    let envelope = sign(&payload(&challenge, &policy, evidence), &signer);
    let server = qr_server(store, &signer, register(&policy));
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(
        result.valid,
        "Minimal redaction broke QR re-verification: {:?}",
        result.reason
    );
}

#[test]
fn server_rejects_qr_scan_with_tampered_totp() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("qr-dynamic");
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);

    let mut evidence = qr_evidence(&challenge);
    evidence
        .raw
        .as_mut()
        .unwrap()
        .insert(RAW_KEY_TOTP.to_string(), Value::from("000000"));
    // The client still asserts full confidence; the server ignores it.
    evidence.confidence = 1.0;
    let envelope = sign(&payload(&challenge, &policy, evidence), &signer);
    let server = qr_server(store, &signer, register(&policy));

    let result = server.verify(&envelope, &ctx()).unwrap();
    assert_rejected_with_hook_fail(&result);
    assert!(
        matches!(&result.evidence_status[0].verdict, EvidenceVerdict::Fail(reason) if reason.contains("TOTP")),
        "expected a TOTP failure, got {:?}",
        result.evidence_status[0].verdict
    );
}

#[test]
fn server_rejects_qr_scan_that_is_too_old() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("qr-dynamic");
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);

    let mut evidence = qr_evidence(&challenge);
    evidence
        .raw
        .as_mut()
        .unwrap()
        .insert(RAW_KEY_ISSUED_AT.to_string(), Value::from(NOW - 61_000));
    let envelope = sign(&payload(&challenge, &policy, evidence), &signer);
    let server = qr_server(store, &signer, register(&policy));

    let result = server.verify(&envelope, &ctx()).unwrap();
    assert_rejected_with_hook_fail(&result);
    assert!(
        matches!(&result.evidence_status[0].verdict, EvidenceVerdict::Fail(reason) if reason.contains("too old")),
        "expected a stale-scan failure, got {:?}",
        result.evidence_status[0].verdict
    );
}

#[test]
fn server_rejects_qr_scan_scanned_for_another_challenge() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("qr-dynamic");
    let store = Arc::new(InMemoryChallengeStore::new());
    let first = issue(&store, &policy);
    let second = issue(&store, &policy);
    assert_ne!(first.nonce, second.nonce);

    // A genuine scan of `first` submitted against `second`: the raw proof
    // still names `first`, so the hook must reject the cross-challenge replay.
    let evidence = qr_evidence(&first);
    let envelope = sign(&payload(&second, &policy, evidence), &signer);
    let server = qr_server(store, &signer, register(&policy));

    let result = server.verify(&envelope, &ctx()).unwrap();
    assert_rejected_with_hook_fail(&result);
    assert!(
        matches!(&result.evidence_status[0].verdict, EvidenceVerdict::Fail(reason) if reason.contains("not bound")),
        "expected a challenge-binding failure, got {:?}",
        result.evidence_status[0].verdict
    );
}

#[test]
fn client_added_qr_metadata_still_fails_the_exact_challenge_check() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("qr-dynamic");
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);

    // Old metadata-based delivery: the client mutates the issued challenge.
    // `ServerVerifier` rejects the challenge mismatch before any hook runs —
    // which is exactly why the scan now travels in evidence instead.
    let provider = QrPresenceProvider::new(qr_secret()).now_ms(NOW);
    let scanned = provider.create_challenge_payload(&challenge).unwrap();
    let mut tampered = challenge.clone();
    let mut metadata = tampered.metadata.clone().unwrap_or_default();
    metadata.insert("qrPayload".to_string(), Value::from(scanned));
    tampered.metadata = Some(metadata);
    let scanned_tampered = provider.create_challenge_payload(&tampered).unwrap();
    // Build evidence for the tampered challenge, then submit under it.
    let evidence = provider
        .with_scanned_payload(scanned_tampered)
        .verify(&tampered)
        .unwrap();

    let envelope = sign(&payload(&tampered, &policy, evidence), &signer);
    let server = qr_server(store, &signer, register(&policy));
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(!result.valid);
    assert_eq!(result.reason.as_deref(), Some("challenge mismatch"));
}

// ---------------------------------------------------------------------------
// p2p-witness end-to-end
// ---------------------------------------------------------------------------

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public_key(key: &SigningKey) -> Vec<u8> {
    key.verifying_key().to_bytes().to_vec()
}

fn sign_proof(device_id: &str, key: &SigningKey, nonce: &str, t_ms: u64) -> WitnessProof {
    let signature = key
        .sign(&witness_signing_message(device_id, nonce, t_ms))
        .to_bytes()
        .to_vec();
    WitnessProof {
        witness_device_id: device_id.to_string(),
        witness_public_key: public_key(key),
        signature,
        t_ms,
    }
}

/// A witness source whose peers sign the nonce they are given.
struct SigningSource {
    peers: Vec<(String, String, SigningKey)>,
    t_ms: u64,
}

impl WitnessSource for SigningSource {
    fn check_availability(&self) -> kairotopos_core::provider::AvailabilityReport {
        kairotopos_core::provider::AvailabilityReport::available()
    }

    fn request_permissions(&self) -> kairotopos_core::provider::PermissionReport {
        kairotopos_core::provider::PermissionReport::granted()
    }

    fn discover_peers(&self) -> Result<Vec<String>> {
        Ok(self
            .peers
            .iter()
            .map(|(peer_id, _, _)| peer_id.clone())
            .collect())
    }

    fn exchange(&self, peer_id: String, my_proof: Vec<u8>) -> Result<Vec<u8>> {
        let (_, device_id, key) = self
            .peers
            .iter()
            .find(|(id, _, _)| *id == peer_id)
            .ok_or_else(|| {
                Error::Provider("p2p-witness".to_string(), "unknown peer".to_string())
            })?;
        let nonce = String::from_utf8(my_proof)
            .map_err(|e| Error::Provider("p2p-witness".to_string(), e.to_string()))?;
        let proof = sign_proof(device_id, key, &nonce, self.t_ms);
        encode_witness_proof(&proof)
    }
}

fn p2p_evidence(
    challenge: &PresenceChallenge,
    trusted: &[SigningKey],
    witnesses: &[(&str, &SigningKey)],
    k: usize,
) -> PresenceEvidence {
    let source = Arc::new(SigningSource {
        peers: witnesses
            .iter()
            .enumerate()
            .map(|(index, (device_id, key))| {
                (
                    format!("peer-{index}"),
                    (*device_id).to_string(),
                    (*key).clone(),
                )
            })
            .collect(),
        t_ms: NOW,
    });
    P2pWitnessProvider::new(source)
        .with_config(P2pWitnessProviderConfig {
            trusted_witnesses: trusted.iter().map(public_key).collect(),
            threshold_k: k,
            max_proof_age_ms: 30_000,
            base_confidence: 0.85,
        })
        .with_now_ms(NOW)
        .verify(challenge)
        .unwrap()
}

fn p2p_server(
    store: Arc<InMemoryChallengeStore>,
    signer: &Ed25519Signer,
    registry: PolicyRegistry,
    trusted: &[SigningKey],
    k: usize,
) -> ServerVerifier {
    ServerVerifier::new(store, keys(signer), registry)
        .with_evidence_verifier(Arc::new(
            P2pWitnessEvidenceVerifier::new(P2pWitnessEvidenceConfig {
                trusted_witnesses: trusted.iter().map(public_key).collect(),
                threshold_k: k,
                max_proof_age_ms: 30_000,
                max_future_skew_ms: ALLOWED_CLOCK_SKEW_MS,
            })
            .with_now_ms(NOW),
        ))
        .with_now_ms(NOW)
}

fn rewrite_proofs(evidence: &mut PresenceEvidence, proofs: &[WitnessProof]) {
    evidence
        .raw
        .as_mut()
        .unwrap()
        .insert(RAW_PROOFS_KEY.to_string(), encode_raw_proofs(proofs));
}

#[test]
fn server_accepts_p2p_policy_with_reverified_quorum() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("p2p-witness");
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);
    let trusted = [signing_key(1), signing_key(2)];

    let evidence = p2p_evidence(
        &challenge,
        &trusted,
        &[("witness-a", &trusted[0]), ("witness-b", &trusted[1])],
        2,
    );
    assert_eq!(evidence.confidence, 0.85);
    let proofs = decode_raw_proofs(
        evidence
            .raw
            .as_ref()
            .unwrap()
            .get(RAW_PROOFS_KEY)
            .expect("raw proofs"),
    )
    .unwrap();
    assert_eq!(proofs.len(), 2);

    let envelope = sign(&payload(&challenge, &policy, evidence), &signer);
    let server = p2p_server(store, &signer, register(&policy), &trusted, 2);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(
        result.valid,
        "server rejected valid witness quorum: {:?}",
        result.reason
    );
    assert_eq!(result.decision, PresenceDecision::Accepted);
    assert_eq!(result.evidence_status[0].provider_id, "p2p-witness");
    assert_eq!(result.evidence_status[0].verdict, EvidenceVerdict::Pass);

    // Replay of the valid envelope is rejected (nonce already consumed).
    let replay = server.verify(&envelope, &ctx()).unwrap();
    assert!(!replay.valid);
    assert!(
        replay
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("replay")),
        "expected replay rejection, got {:?}",
        replay.reason
    );
}

#[test]
fn server_accepts_p2p_evidence_after_minimal_redaction() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("p2p-witness");
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);
    let trusted = [signing_key(1), signing_key(2)];

    let evidence = p2p_evidence(
        &challenge,
        &trusted,
        &[("witness-a", &trusted[0]), ("witness-b", &trusted[1])],
        2,
    );
    let redacted = redact_evidence(&evidence, PrivacyProfile::Minimal);
    assert_eq!(
        redacted.raw, evidence.raw,
        "Minimal must keep raw['proofs']"
    );

    let envelope = sign(&payload(&challenge, &policy, redacted), &signer);
    let server = p2p_server(store, &signer, register(&policy), &trusted, 2);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(
        result.valid,
        "Minimal redaction broke witness re-verification: {:?}",
        result.reason
    );
}

#[test]
fn server_rejects_p2p_evidence_with_tampered_signature() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("p2p-witness");
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);
    let trusted = [signing_key(1), signing_key(2)];

    let mut evidence = p2p_evidence(
        &challenge,
        &trusted,
        &[("witness-a", &trusted[0]), ("witness-b", &trusted[1])],
        2,
    );
    let mut proofs = decode_raw_proofs(&evidence.raw.as_ref().unwrap()[RAW_PROOFS_KEY]).unwrap();
    proofs[0].signature[0] ^= 0x01;
    rewrite_proofs(&mut evidence, &proofs);
    // Client still asserts a full-confidence quorum; the counts are ignored.
    evidence.confidence = 0.85;

    let envelope = sign(&payload(&challenge, &policy, evidence), &signer);
    let server = p2p_server(store, &signer, register(&policy), &trusted, 2);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert_rejected_with_hook_fail(&result);
    assert!(
        matches!(&result.evidence_status[0].verdict, EvidenceVerdict::Fail(reason) if reason.contains("signature")),
        "expected a signature failure, got {:?}",
        result.evidence_status[0].verdict
    );
}

#[test]
fn server_rejects_p2p_evidence_signed_for_another_nonce() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("p2p-witness");
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);
    let trusted = [signing_key(1), signing_key(2)];

    // Correctly signed proofs for a different nonce, placed in evidence that
    // claims this challenge.
    let mut evidence = p2p_evidence(
        &challenge,
        &trusted,
        &[("witness-a", &trusted[0]), ("witness-b", &trusted[1])],
        2,
    );
    let forged = [
        sign_proof("witness-a", &trusted[0], "another-nonce", NOW),
        sign_proof("witness-b", &trusted[1], "another-nonce", NOW),
    ];
    rewrite_proofs(&mut evidence, &forged);

    let envelope = sign(&payload(&challenge, &policy, evidence), &signer);
    let server = p2p_server(store, &signer, register(&policy), &trusted, 2);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert_rejected_with_hook_fail(&result);
    assert!(
        matches!(&result.evidence_status[0].verdict, EvidenceVerdict::Fail(reason) if reason.contains("signature")),
        "expected a nonce-binding signature failure, got {:?}",
        result.evidence_status[0].verdict
    );
}

#[test]
fn server_rejects_p2p_evidence_with_untrusted_witness() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("p2p-witness");
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);
    let trusted = [signing_key(1), signing_key(2)];
    let rogue = signing_key(9);

    let mut evidence = p2p_evidence(
        &challenge,
        &trusted,
        &[("witness-a", &trusted[0]), ("witness-b", &trusted[1])],
        2,
    );
    let mut proofs = decode_raw_proofs(&evidence.raw.as_ref().unwrap()[RAW_PROOFS_KEY]).unwrap();
    proofs.push(sign_proof("rogue", &rogue, &challenge.nonce, NOW));
    rewrite_proofs(&mut evidence, &proofs);

    let envelope = sign(&payload(&challenge, &policy, evidence), &signer);
    let server = p2p_server(store, &signer, register(&policy), &trusted, 2);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert_rejected_with_hook_fail(&result);
    assert!(
        matches!(&result.evidence_status[0].verdict, EvidenceVerdict::Fail(reason) if reason.contains("untrusted")),
        "expected an untrusted-key failure, got {:?}",
        result.evidence_status[0].verdict
    );
}

#[test]
fn server_rejects_p2p_evidence_below_its_own_quorum_or_without_proofs() {
    let signer = Ed25519Signer::generate(None);
    let policy = policy_for("p2p-witness");
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);
    let trusted = [signing_key(1), signing_key(2)];

    // The client provider was configured with k=1, so it emits one trusted
    // proof and confidence 0.85. The server's k=2 must still reject it.
    let one_proof = p2p_evidence(&challenge, &trusted, &[("witness-a", &trusted[0])], 1);
    assert_eq!(one_proof.confidence, 0.85);
    let envelope = sign(&payload(&challenge, &policy, one_proof), &signer);
    let server = p2p_server(store.clone(), &signer, register(&policy), &trusted, 2);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert_rejected_with_hook_fail(&result);
    assert!(
        matches!(&result.evidence_status[0].verdict, EvidenceVerdict::Fail(reason) if reason.contains("quorum not met")),
        "expected a quorum failure, got {:?}",
        result.evidence_status[0].verdict
    );

    // Forged counts with no proofs at all: the server must not trust them.
    let store = Arc::new(InMemoryChallengeStore::new());
    let challenge = issue(&store, &policy);
    let mut forged = payload(
        &challenge,
        &policy,
        PresenceEvidence {
            provider_id: "p2p-witness".to_string(),
            kind: EvidenceKind::P2pWitness,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at: NOW,
            confidence: 0.85,
            raw: Some(BTreeMap::from([
                ("threshold_k".to_string(), Value::from(2)),
                ("valid_proofs".to_string(), Value::from(9)),
                (RAW_PROOFS_KEY.to_string(), Value::Array(Vec::new())),
            ])),
            anti_spoof: None,
        },
    );
    forged.result.contributions[0].confidence = 0.85;
    let envelope = sign(&forged, &signer);
    let server = p2p_server(store, &signer, register(&policy), &trusted, 2);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert_rejected_with_hook_fail(&result);
    assert!(
        matches!(&result.evidence_status[0].verdict, EvidenceVerdict::Fail(reason) if reason.contains("quorum not met")),
        "expected a quorum failure, got {:?}",
        result.evidence_status[0].verdict
    );
}
