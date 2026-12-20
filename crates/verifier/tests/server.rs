//! Stateful server-authoritative verification tests: store semantics, the
//! 12-step verify flow, and evidence re-verification hooks.

use std::sync::{Arc, OnceLock};
use std::thread;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::policy::{policy_hash, Policy, Rule};
use kairotopos_core::signer::Ed25519Signer;
use kairotopos_core::types::{
    Contribution, EvaluationResult, EvidenceKind, GeoHint, GeoPoint, PresenceChallenge,
    PresenceDecision, PresenceEvidence, PresencePayload, SignedPresencePayload, PAYLOAD_SCHEMA,
};
use kairotopos_provider_zk_location::{
    challenge_binding_hash, ZkCircuitParams, ZkLocationVerifier, ZkProof, ZkProver,
};
use kairotopos_verifier::{
    ChallengeIssuer, ChallengeRecord, ChallengeStore, InMemoryChallengeStore, MapKeyRegistry,
    PolicyRegistry, ServerVerifier, TeeAttestEvidenceVerifier, VerifyContext,
};

const NOW: u64 = 1_800_000_000_000;
const AUDIENCE: &str = "kiosk-7";
const SUBJECT: &str = "alice";
const ACTION: &str = "enter";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn gnss_policy() -> Policy {
    Policy {
        id: "p-gnss".to_string(),
        rule: Rule::provider("gnss"),
        threshold: Some(0.5),
        fallbacks: Vec::new(),
        min_contributors: None,
    }
}

fn gnss_evidence(challenge: &PresenceChallenge, confidence: f64) -> PresenceEvidence {
    PresenceEvidence {
        provider_id: "gnss".to_string(),
        kind: EvidenceKind::Gnss,
        challenge_id: challenge.id.clone(),
        nonce: challenge.nonce.clone(),
        collected_at: NOW,
        confidence,
        raw: None,
        anti_spoof: None,
    }
}

fn contribution(evidence: Option<PresenceEvidence>) -> Contribution {
    Contribution {
        provider_id: evidence
            .as_ref()
            .map(|e| e.provider_id.clone())
            .unwrap_or_else(|| "gnss".to_string()),
        weight: 1.0,
        confidence: evidence.as_ref().map(|e| e.confidence).unwrap_or(0.0),
        evidence,
        skipped_reason: None,
    }
}

fn payload(
    challenge: &PresenceChallenge,
    decision: PresenceDecision,
    client_confidence: f64,
    contributions: Vec<Contribution>,
    degraded: bool,
) -> PresencePayload {
    PresencePayload {
        schema: PAYLOAD_SCHEMA.to_string(),
        challenge: challenge.clone(),
        result: EvaluationResult {
            policy_id: "p-gnss".to_string(),
            decision,
            confidence: client_confidence,
            threshold: 0.5,
            contributions,
            degraded,
            reason: "client advisory".to_string(),
        },
        issued_at: NOW,
        expires_at: NOW + 30_000,
    }
}

fn sign(payload: &PresencePayload, signer: &Ed25519Signer) -> SignedPresencePayload {
    signer.sign_payload(payload).expect("sign payload")
}

/// Issue + sign a well-formed, acceptable GNSS payload.
struct IssuedFixture {
    store: Arc<InMemoryChallengeStore>,
    challenge: PresenceChallenge,
    policy: Policy,
}

fn issue_gnss() -> IssuedFixture {
    let store = Arc::new(InMemoryChallengeStore::new());
    let policy = gnss_policy();
    let issuer = ChallengeIssuer::new(store.clone()).with_now_ms(NOW);
    let challenge = issuer
        .issue(
            SUBJECT,
            ACTION,
            &policy.id,
            policy_hash(&policy).unwrap(),
            AUDIENCE,
            None,
            Some(60_000),
        )
        .expect("issue challenge");
    IssuedFixture {
        store,
        challenge,
        policy,
    }
}

fn keys(signer: &Ed25519Signer) -> Arc<MapKeyRegistry> {
    Arc::new(MapKeyRegistry::new().register(SUBJECT, signer.public_key_bytes()))
}

fn ctx() -> VerifyContext {
    VerifyContext {
        expected_audience: AUDIENCE.to_string(),
        subject: SUBJECT.to_string(),
        action: ACTION.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Store / issue
// ---------------------------------------------------------------------------

fn record(id: &str, subject: &str, expires_at: u64) -> ChallengeRecord {
    let mut challenge = ChallengeBuilder::new()
        .now_ms(NOW)
        .ttl_ms(60_000)
        .build()
        .expect("build challenge");
    challenge.id = id.to_string();
    challenge.expires_at = expires_at;
    ChallengeRecord {
        challenge,
        subject: subject.to_string(),
        action: ACTION.to_string(),
        policy_id: "p".to_string(),
        policy_hash: [0u8; 32],
        consumed: false,
        issued_at: NOW,
        expires_at,
    }
}

#[test]
fn insert_then_get_roundtrips() {
    let store = InMemoryChallengeStore::new();
    let r = record("c-1", SUBJECT, NOW + 60_000);
    store.insert(r.clone()).unwrap();
    assert_eq!(store.get("c-1").unwrap().unwrap().challenge.id, "c-1");
    assert_eq!(store.get("c-1").unwrap().unwrap().subject, SUBJECT);
}

#[test]
fn insert_duplicate_id_rejected() {
    let store = InMemoryChallengeStore::new();
    store.insert(record("c-1", SUBJECT, NOW + 60_000)).unwrap();
    assert!(store.insert(record("c-1", SUBJECT, NOW + 60_000)).is_err());
}

#[test]
fn get_unknown_id_returns_none() {
    let store = InMemoryChallengeStore::new();
    assert_eq!(store.get("missing").unwrap(), None);
}

#[test]
fn consume_returns_true_once_then_false() {
    let store = InMemoryChallengeStore::new();
    store.insert(record("c-1", SUBJECT, NOW + 60_000)).unwrap();
    assert!(store.consume("c-1").unwrap());
    assert!(!store.consume("c-1").unwrap());
}

#[test]
fn consume_missing_id_fails_closed() {
    let store = InMemoryChallengeStore::new();
    assert!(store.consume("missing").is_err());
}

#[test]
fn prune_expired_removes_only_expired() {
    let store = InMemoryChallengeStore::new();
    store.insert(record("expired", SUBJECT, NOW - 1)).unwrap();
    store
        .insert(record("fresh", SUBJECT, NOW + 60_000))
        .unwrap();
    let removed = store.prune_expired(NOW);
    assert_eq!(removed, 1);
    assert_eq!(store.get("expired").unwrap(), None);
    assert!(store.get("fresh").unwrap().is_some());
}

#[test]
fn consume_is_atomic_under_concurrency() {
    let store = Arc::new(InMemoryChallengeStore::new());
    store.insert(record("c-1", SUBJECT, NOW + 60_000)).unwrap();

    let threads: Vec<_> = (0..16)
        .map(|_| {
            let store = Arc::clone(&store);
            thread::spawn(move || store.consume("c-1").unwrap())
        })
        .collect();

    let consumed: Vec<bool> = threads
        .into_iter()
        .map(|t| t.join().expect("worker panicked"))
        .collect();
    assert_eq!(consumed.iter().filter(|&&v| v).count(), 1);
}

#[test]
fn issuer_embeds_policy_id_and_stores_record() {
    let store = Arc::new(InMemoryChallengeStore::new());
    let policy = gnss_policy();
    let issuer = ChallengeIssuer::new(store.clone()).with_now_ms(NOW);
    let challenge = issuer
        .issue(
            SUBJECT,
            ACTION,
            &policy.id,
            policy_hash(&policy).unwrap(),
            AUDIENCE,
            None,
            Some(60_000),
        )
        .unwrap();

    // The client learns the policy id via challenge metadata.
    assert_eq!(
        challenge.metadata.as_ref().unwrap()["policy_id"],
        serde_json::json!("p-gnss")
    );
    let stored = store.get(&challenge.id).unwrap().unwrap();
    assert_eq!(stored.subject, SUBJECT);
    assert_eq!(stored.action, ACTION);
    assert!(!stored.consumed);
}

// ---------------------------------------------------------------------------
// Server verifier flow (no hooks; GNSS is NotApplicable)
// ---------------------------------------------------------------------------

#[test]
fn accepts_valid_payload_then_rejects_replay() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());

    let envelope = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            false,
        ),
        &signer,
    );

    let server = ServerVerifier::new(f.store.clone(), keys(&signer), registry).with_now_ms(NOW);
    let first = server.verify(&envelope, &ctx()).unwrap();
    assert!(first.valid);
    assert_eq!(first.decision, PresenceDecision::Accepted);

    let second = server.verify(&envelope, &ctx()).unwrap();
    assert!(!second.valid);
    assert!(second.reason.as_deref().unwrap().contains("replay"));
}

#[test]
fn rejects_unknown_challenge_not_in_store() {
    let signer = Ed25519Signer::generate(None);
    // Self-minted challenge (never issued by this server).
    let self_minted = ChallengeBuilder::new()
        .now_ms(NOW)
        .audience(AUDIENCE)
        .build()
        .unwrap();
    let envelope = sign(
        &payload(
            &self_minted,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&self_minted, 0.9)))],
            false,
        ),
        &signer,
    );

    let store = Arc::new(InMemoryChallengeStore::new());
    let server = ServerVerifier::new(store, keys(&signer), PolicyRegistry::new()).with_now_ms(NOW);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(!result.valid);
    assert!(result
        .reason
        .as_deref()
        .unwrap()
        .contains("unknown challenge"));
}

#[test]
fn rejects_tampered_signature() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());

    let mut envelope = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            false,
        ),
        &signer,
    );
    envelope.payload.result.confidence = 0.0; // tamper ⇒ signature invalid

    let server = ServerVerifier::new(f.store.clone(), keys(&signer), registry).with_now_ms(NOW);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(!result.valid);
    assert!(result.reason.as_deref().unwrap().contains("signature"));
}

#[test]
fn garbage_signature_does_not_burn_nonce() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());
    let server = ServerVerifier::new(f.store.clone(), keys(&signer), registry).with_now_ms(NOW);

    // A tampered (garbage) payload fails the signature check.
    let mut garbage = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            false,
        ),
        &signer,
    );
    garbage.payload.result.decision = PresenceDecision::Rejected;
    assert!(!server.verify(&garbage, &ctx()).unwrap().valid);

    // The same nonce is still usable: a correctly signed payload is accepted.
    let good = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            false,
        ),
        &signer,
    );
    assert!(server.verify(&good, &ctx()).unwrap().valid);
}

#[test]
fn rejects_wrong_algorithm_or_schema() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());
    let server = ServerVerifier::new(f.store.clone(), keys(&signer), registry).with_now_ms(NOW);

    let good = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            false,
        ),
        &signer,
    );

    let mut wrong_algo = good.clone();
    wrong_algo.algorithm = "EdDSA".to_string();
    let result = server.verify(&wrong_algo, &ctx()).unwrap();
    assert!(!result.valid);
    assert!(result.reason.as_deref().unwrap().contains("algorithm"));

    // A tampered schema is rejected too: the signature covers the schema, so it
    // surfaces as a signature failure before the schema check runs.
    let mut wrong_schema = good;
    wrong_schema.payload.schema = "other/v1".to_string();
    let result = server.verify(&wrong_schema, &ctx()).unwrap();
    assert!(!result.valid);
}

#[test]
fn rejects_expired_challenge() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());

    let envelope = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            false,
        ),
        &signer,
    );

    // Verify far in the future: the challenge is expired.
    let server =
        ServerVerifier::new(f.store.clone(), keys(&signer), registry).with_now_ms(NOW + 120_000);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(!result.valid);
    assert!(result.reason.as_deref().unwrap().contains("expired"));
}

#[test]
fn rejects_wrong_audience() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());
    let server = ServerVerifier::new(f.store.clone(), keys(&signer), registry).with_now_ms(NOW);

    let envelope = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            false,
        ),
        &signer,
    );

    let wrong = VerifyContext {
        expected_audience: "other-rp".to_string(),
        ..ctx()
    };
    let result = server.verify(&envelope, &wrong).unwrap();
    assert!(!result.valid);
    assert!(result.reason.as_deref().unwrap().contains("audience"));
}

#[test]
fn rejects_wrong_subject() {
    let signer = Ed25519Signer::generate(None);
    let other_signer = Ed25519Signer::generate(None);
    let f = issue_gnss(); // issued for "alice"
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());

    // A second subject's key is also registered; the payload is signed by it.
    let keys = Arc::new(
        MapKeyRegistry::new()
            .register(SUBJECT, signer.public_key_bytes())
            .register("bob", other_signer.public_key_bytes()),
    );
    let server = ServerVerifier::new(f.store.clone(), keys, registry).with_now_ms(NOW);

    let envelope = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            false,
        ),
        &other_signer,
    );

    let wrong = VerifyContext {
        subject: "bob".to_string(),
        ..ctx()
    };
    let result = server.verify(&envelope, &wrong).unwrap();
    assert!(!result.valid);
    assert!(result.reason.as_deref().unwrap().contains("subject"));
}

#[test]
fn rejects_wrong_action() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());
    let server = ServerVerifier::new(f.store.clone(), keys(&signer), registry).with_now_ms(NOW);

    let envelope = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            false,
        ),
        &signer,
    );

    let wrong = VerifyContext {
        action: "exit".to_string(),
        ..ctx()
    };
    let result = server.verify(&envelope, &wrong).unwrap();
    assert!(!result.valid);
    assert!(result.reason.as_deref().unwrap().contains("action"));
}

#[test]
fn rejects_policy_not_in_allowlist() {
    let signer = Ed25519Signer::generate(None);
    let store = Arc::new(InMemoryChallengeStore::new());
    let unknown_policy = Policy {
        id: "p-not-registered".to_string(),
        rule: Rule::provider("gnss"),
        threshold: Some(0.5),
        fallbacks: Vec::new(),
        min_contributors: None,
    };
    let issuer = ChallengeIssuer::new(store.clone()).with_now_ms(NOW);
    let challenge = issuer
        .issue(
            SUBJECT,
            ACTION,
            &unknown_policy.id,
            policy_hash(&unknown_policy).unwrap(),
            AUDIENCE,
            None,
            Some(60_000),
        )
        .unwrap();

    let envelope = sign(
        &payload(
            &challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&challenge, 0.9)))],
            false,
        ),
        &signer,
    );

    // The registry does NOT contain p-not-registered.
    let server = ServerVerifier::new(store, keys(&signer), PolicyRegistry::new()).with_now_ms(NOW);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(!result.valid);
    assert!(result.reason.as_deref().unwrap().contains("allowlist"));
}

#[test]
fn rejects_policy_hash_mismatch() {
    let signer = Ed25519Signer::generate(None);
    let store = Arc::new(InMemoryChallengeStore::new());
    let policy = gnss_policy();
    // Issue with a policy_hash that does NOT match the registered policy.
    let issuer = ChallengeIssuer::new(store.clone()).with_now_ms(NOW);
    let challenge = issuer
        .issue(
            SUBJECT,
            ACTION,
            &policy.id,
            [0xAA; 32],
            AUDIENCE,
            None,
            Some(60_000),
        )
        .unwrap();

    let envelope = sign(
        &payload(
            &challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&challenge, 0.9)))],
            false,
        ),
        &signer,
    );

    let mut registry = PolicyRegistry::new();
    registry.register(policy.clone());
    let server = ServerVerifier::new(store, keys(&signer), registry).with_now_ms(NOW);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(!result.valid);
    assert!(result.reason.as_deref().unwrap().contains("policy hash"));
}

#[test]
fn rejects_when_server_policy_rejects_even_if_client_said_accepted() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());
    let server = ServerVerifier::new(f.store.clone(), keys(&signer), registry).with_now_ms(NOW);

    // Client claims Accepted, but the evidence is weak (0.1 < 0.5): the server
    // re-evaluates and rejects.
    let envelope = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            1.0, // client lies about its confidence
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.1)))],
            false,
        ),
        &signer,
    );

    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(!result.valid);
    assert_eq!(result.decision, PresenceDecision::Rejected);
    assert!(result.reason.as_deref().unwrap().contains("server policy"));
}

#[test]
fn accepts_when_server_policy_accepts_and_client_agrees() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());
    let server = ServerVerifier::new(f.store.clone(), keys(&signer), registry).with_now_ms(NOW);

    let envelope = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            false,
        ),
        &signer,
    );

    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(result.valid);
    assert_eq!(result.decision, PresenceDecision::Accepted);
    assert_eq!(result.confidence, 0.9);
}

#[test]
fn rejects_degraded_by_default() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());
    let server = ServerVerifier::new(f.store.clone(), keys(&signer), registry).with_now_ms(NOW);

    let envelope = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            true, // client reports degraded
        ),
        &signer,
    );

    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(!result.valid);
    assert!(result.reason.as_deref().unwrap().contains("degraded"));
}

#[test]
fn accepts_degraded_when_allow_degraded_true() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());
    let server = ServerVerifier::new(f.store.clone(), keys(&signer), registry)
        .with_now_ms(NOW)
        .with_allow_degraded(true);

    let envelope = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            true,
        ),
        &signer,
    );

    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(result.valid);
}

#[test]
fn rejects_missing_required_provider() {
    let signer = Ed25519Signer::generate(None);
    let store = Arc::new(InMemoryChallengeStore::new());
    // The server policy requires "ble", but the payload only carries "gnss".
    let policy = Policy {
        id: "p-ble".to_string(),
        rule: Rule::provider("ble"),
        threshold: Some(0.5),
        fallbacks: Vec::new(),
        min_contributors: None,
    };
    let issuer = ChallengeIssuer::new(store.clone()).with_now_ms(NOW);
    let challenge = issuer
        .issue(
            SUBJECT,
            ACTION,
            &policy.id,
            policy_hash(&policy).unwrap(),
            AUDIENCE,
            None,
            Some(60_000),
        )
        .unwrap();

    let envelope = sign(
        &payload(
            &challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&challenge, 0.9)))],
            false,
        ),
        &signer,
    );

    let mut registry = PolicyRegistry::new();
    registry.register(policy);
    let server = ServerVerifier::new(store, keys(&signer), registry).with_now_ms(NOW);
    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(!result.valid);
}

// ---------------------------------------------------------------------------
// Evidence hooks
// ---------------------------------------------------------------------------

fn zk_square() -> Vec<GeoPoint> {
    vec![
        GeoPoint {
            latitude: 55.75,
            longitude: 37.61,
        },
        GeoPoint {
            latitude: 55.75,
            longitude: 37.62,
        },
        GeoPoint {
            latitude: 55.76,
            longitude: 37.62,
        },
        GeoPoint {
            latitude: 55.76,
            longitude: 37.61,
        },
    ]
}

fn zk_inside() -> GeoPoint {
    GeoPoint {
        latitude: 55.755,
        longitude: 37.615,
    }
}

fn zk_challenge() -> PresenceChallenge {
    PresenceChallenge {
        id: "challenge-zk-1".to_string(),
        nonce: "zk-nonce-0123456789".to_string(),
        issued_at: NOW,
        expires_at: NOW + 60_000,
        audience: Some(AUDIENCE.to_string()),
        geo: Some(GeoHint {
            center: None,
            radius_meters: None,
            polygon: Some(zk_square()),
        }),
        metadata: None,
    }
}

fn zk_fixture() -> &'static (ZkProver, ZkLocationVerifier) {
    static FIXTURE: OnceLock<(ZkProver, ZkLocationVerifier)> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let params = ZkCircuitParams::default();
        let prover =
            ZkProver::setup_with_seed("zk-loc-v1", params.clone(), [7u8; 32]).expect("zk setup");
        let verifier = ZkLocationVerifier::from_prover(&prover).expect("verifier");
        (prover, verifier)
    })
}

fn zk_evidence(challenge: &PresenceChallenge) -> PresenceEvidence {
    let (prover, _) = zk_fixture();
    let proof = prover
        .prove(
            &zk_inside(),
            &zk_square(),
            &challenge_binding_hash(challenge),
        )
        .expect("prove inside");
    PresenceEvidence {
        provider_id: "zk-location".to_string(),
        kind: EvidenceKind::ZkLocation,
        challenge_id: challenge.id.clone(),
        nonce: challenge.nonce.clone(),
        collected_at: NOW,
        confidence: 0.45,
        raw: Some(proof.to_raw()),
        anti_spoof: None,
    }
}

#[test]
fn accepts_zk_evidence_passing_hook() {
    let (_, verifier) = zk_fixture();
    let challenge = zk_challenge();
    let evidence = zk_evidence(&challenge);
    assert_eq!(
        verifier.verify(&evidence, &challenge),
        EvidenceVerdict::Pass
    );
}

#[test]
fn rejects_zk_evidence_failing_hook() {
    let (_, verifier) = zk_fixture();
    let challenge = zk_challenge();
    let mut evidence = zk_evidence(&challenge);
    // Forge the proof: flip a byte.
    let mut proof = ZkProof::from_raw(evidence.raw.as_ref().unwrap()).unwrap();
    proof.proof_bytes[0] ^= 0x01;
    evidence.raw = Some(proof.to_raw());
    assert!(matches!(
        verifier.verify(&evidence, &challenge),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn rejects_replayed_zk_proof() {
    let (_, verifier) = zk_fixture();
    let challenge = zk_challenge();
    let mut evidence = zk_evidence(&challenge);
    // Rebind the proof to a different nonce ⇒ the binding hash no longer matches.
    evidence.nonce = "some-other-nonce-value".to_string();
    assert!(matches!(
        verifier.verify(&evidence, &challenge),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn tee_attest_evidence_is_unverifiable_until_hook_implemented() {
    let hook = TeeAttestEvidenceVerifier;
    assert_eq!(hook.provider_id(), "tee-attest");
    let challenge = zk_challenge();
    let evidence = PresenceEvidence {
        provider_id: "tee-attest".to_string(),
        kind: EvidenceKind::TeeAttest,
        challenge_id: challenge.id.clone(),
        nonce: challenge.nonce.clone(),
        collected_at: NOW,
        confidence: 0.45,
        raw: None,
        anti_spoof: None,
    };
    assert!(matches!(
        hook.verify(&evidence, &challenge),
        EvidenceVerdict::Fail(_)
    ));
}

#[test]
fn unknown_provider_evidence_is_not_applicable() {
    let signer = Ed25519Signer::generate(None);
    let f = issue_gnss();
    let mut registry = PolicyRegistry::new();
    registry.register(f.policy.clone());
    let server = ServerVerifier::new(f.store.clone(), keys(&signer), registry).with_now_ms(NOW);

    let envelope = sign(
        &payload(
            &f.challenge,
            PresenceDecision::Accepted,
            0.9,
            vec![contribution(Some(gnss_evidence(&f.challenge, 0.9)))],
            false,
        ),
        &signer,
    );

    let result = server.verify(&envelope, &ctx()).unwrap();
    assert!(result.valid);
    // GNSS has no registered hook, so its status is NotApplicable.
    assert_eq!(result.evidence_status.len(), 1);
    assert_eq!(result.evidence_status[0].provider_id, "gnss");
    assert_eq!(
        result.evidence_status[0].verdict,
        EvidenceVerdict::NotApplicable
    );
}
