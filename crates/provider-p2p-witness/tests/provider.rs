use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer, SigningKey};

use kairotopos_core::challenge::{ChallengeBuilder, ALLOWED_CLOCK_SKEW_MS};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence};
use kairotopos_core::{Error, Result};
use kairotopos_provider_p2p_witness::{
    decode_raw_proofs, decode_witness_proof, encode_raw_proofs, encode_witness_proof,
    witness_signing_message, P2pWitnessProvider, P2pWitnessProviderConfig, WitnessProof,
    WitnessSource, MAX_ENCODED_PROOF_BYTES, RAW_PROOFS_KEY,
};

const NOW_MS: u64 = 1_700_000_000_000;
const MAX_PROOF_AGE_MS: u64 = 30_000;
const BASE_CONFIDENCE: f64 = 0.85;

// ---------------------------------------------------------------------------
// Signing helpers and mock source
// ---------------------------------------------------------------------------

/// Deterministic Ed25519 keypair from a seed byte.
fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public_key(key: &SigningKey) -> Vec<u8> {
    key.verifying_key().to_bytes().to_vec()
}

/// Build a correctly signed proof for `(device_id, nonce, t_ms)`.
fn sign_proof(device_id: &str, key: &SigningKey, nonce: &str, t_ms: u64) -> WitnessProof {
    let message = witness_signing_message(device_id, nonce, t_ms);
    let signature = key.sign(&message).to_bytes().to_vec();
    WitnessProof {
        witness_device_id: device_id.to_string(),
        witness_public_key: public_key(key),
        signature,
        t_ms,
    }
}

fn challenge() -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(NOW_MS).build().unwrap()
}

fn config(trusted: &[&SigningKey], threshold_k: usize) -> P2pWitnessProviderConfig {
    P2pWitnessProviderConfig {
        trusted_witnesses: trusted.iter().map(|key| public_key(key)).collect(),
        threshold_k,
        max_proof_age_ms: MAX_PROOF_AGE_MS,
        base_confidence: BASE_CONFIDENCE,
    }
}

fn build_provider(
    source: Arc<MockSource>,
    config: P2pWitnessProviderConfig,
    now_ms: u64,
) -> P2pWitnessProvider {
    P2pWitnessProvider::new(source)
        .with_config(config)
        .with_now_ms(now_ms)
}

fn count(evidence: &PresenceEvidence, key: &str) -> u64 {
    evidence
        .raw
        .as_ref()
        .and_then(|raw| raw.get(key))
        .and_then(|value| value.as_u64())
        .unwrap_or_else(|| panic!("evidence.raw is missing counter '{key}'"))
}

fn reason(evidence: &PresenceEvidence) -> Option<&str> {
    evidence
        .raw
        .as_ref()
        .and_then(|raw| raw.get("rejection_reason"))
        .and_then(|value| value.as_str())
}

fn replay_detected(evidence: &PresenceEvidence) -> Option<bool> {
    evidence
        .anti_spoof
        .as_ref()
        .and_then(|signals| signals.replay_detected)
}

/// What a mock peer does when the provider calls `exchange`.
#[derive(Clone)]
enum Behavior {
    /// Sign the nonce received from the provider (the honest witness).
    Sign {
        device_id: String,
        key: SigningKey,
        t_ms: u64,
    },
    /// Sign a different nonce than the one the provider sent.
    SignWrongNonce {
        device_id: String,
        key: SigningKey,
        t_ms: u64,
        nonce: String,
    },
    /// Answer with bytes that are not a witness proof.
    Malformed,
    /// Fail the exchange operationally.
    Fail,
    /// Return a pre-built proof unchanged.
    Fixed(WitnessProof),
}

#[derive(Clone)]
struct Peer {
    id: String,
    behavior: Behavior,
}

impl Peer {
    fn sign(id: &str, device_id: &str, key: &SigningKey, t_ms: u64) -> Self {
        Self {
            id: id.to_string(),
            behavior: Behavior::Sign {
                device_id: device_id.to_string(),
                key: key.clone(),
                t_ms,
            },
        }
    }

    fn sign_wrong_nonce(
        id: &str,
        device_id: &str,
        key: &SigningKey,
        t_ms: u64,
        nonce: &str,
    ) -> Self {
        Self {
            id: id.to_string(),
            behavior: Behavior::SignWrongNonce {
                device_id: device_id.to_string(),
                key: key.clone(),
                t_ms,
                nonce: nonce.to_string(),
            },
        }
    }

    fn malformed(id: &str) -> Self {
        Self {
            id: id.to_string(),
            behavior: Behavior::Malformed,
        }
    }

    fn failing(id: &str) -> Self {
        Self {
            id: id.to_string(),
            behavior: Behavior::Fail,
        }
    }

    fn fixed(id: &str, proof: WitnessProof) -> Self {
        Self {
            id: id.to_string(),
            behavior: Behavior::Fixed(proof),
        }
    }
}

struct MockSource {
    peers: Vec<Peer>,
    exchange_log: Mutex<Vec<(String, Vec<u8>)>>,
    discover_calls: AtomicUsize,
    discover_error: Option<String>,
}

impl MockSource {
    fn new(peers: Vec<Peer>) -> Self {
        Self {
            peers,
            exchange_log: Mutex::new(Vec::new()),
            discover_calls: AtomicUsize::new(0),
            discover_error: None,
        }
    }

    fn with_discover_error(mut self, message: &str) -> Self {
        self.discover_error = Some(message.to_string());
        self
    }
}

impl WitnessSource for MockSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn discover_peers(&self) -> Result<Vec<String>> {
        self.discover_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(message) = &self.discover_error {
            return Err(Error::Provider("p2p-witness".to_string(), message.clone()));
        }
        Ok(self.peers.iter().map(|peer| peer.id.clone()).collect())
    }

    fn exchange(&self, peer_id: String, my_proof: Vec<u8>) -> Result<Vec<u8>> {
        self.exchange_log
            .lock()
            .unwrap()
            .push((peer_id.clone(), my_proof.clone()));
        let peer = self
            .peers
            .iter()
            .find(|peer| peer.id == peer_id)
            .expect("mock peer exists");
        match &peer.behavior {
            Behavior::Sign {
                device_id,
                key,
                t_ms,
            } => {
                let nonce = String::from_utf8(my_proof).expect("challenge nonce is UTF-8");
                encode_witness_proof(&sign_proof(device_id, key, &nonce, *t_ms))
            }
            Behavior::SignWrongNonce {
                device_id,
                key,
                t_ms,
                nonce,
            } => encode_witness_proof(&sign_proof(device_id, key, nonce, *t_ms)),
            Behavior::Malformed => Ok(b"this is not a witness proof".to_vec()),
            Behavior::Fail => Err(Error::Provider(
                "p2p-witness".to_string(),
                "peer unreachable".to_string(),
            )),
            Behavior::Fixed(proof) => encode_witness_proof(proof),
        }
    }
}

/// A source that reports unusable availability and missing permissions.
struct DegradedSource;

impl WitnessSource for DegradedSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::unavailable("bluetooth is off")
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport {
            granted: false,
            missing: vec!["bluetooth".to_string()],
            permanently_denied: true,
        }
    }

    fn discover_peers(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn exchange(&self, _peer_id: String, _my_proof: Vec<u8>) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[test]
fn default_config_is_safe_and_valid() {
    let config = P2pWitnessProviderConfig::default();
    assert!(config.validate().is_ok());
    assert!(config.trusted_witnesses.is_empty(), "must fail closed");
    assert_eq!(config.threshold_k, 2);
    assert_eq!(config.max_proof_age_ms, 30_000);
    assert_eq!(config.base_confidence, 0.85);
}

#[test]
fn validate_rejects_bad_config() {
    let key = signing_key(1);
    let base = config(&[&key], 1);
    assert!(base.validate().is_ok());

    let mut c = base.clone();
    c.trusted_witnesses = vec![vec![0u8; 31]];
    assert!(c.validate().is_err(), "short public key");

    let mut c = base.clone();
    c.trusted_witnesses = vec![vec![0u8; 32]];
    assert!(c.validate().is_err(), "weak/identity public key");

    let mut c = base.clone();
    c.trusted_witnesses = vec![public_key(&key), public_key(&key)];
    assert!(c.validate().is_err(), "duplicate trust anchor");

    let mut c = base.clone();
    c.threshold_k = 0;
    assert!(c.validate().is_err(), "zero quorum");

    let mut c = base.clone();
    c.max_proof_age_ms = 0;
    assert!(c.validate().is_err(), "zero freshness window");

    let mut c = base.clone();
    c.base_confidence = 1.5;
    assert!(c.validate().is_err(), "confidence above range");

    let mut c = base.clone();
    c.base_confidence = f64::NAN;
    assert!(c.validate().is_err(), "non-finite confidence");
}

#[test]
fn sanitized_config_drops_bad_anchors_and_repairs_numbers() {
    let key = signing_key(1);
    let other = signing_key(2);
    let raw = P2pWitnessProviderConfig {
        trusted_witnesses: vec![
            vec![0u8; 32], // weak key: dropped
            public_key(&key),
            public_key(&key), // duplicate: dropped
            vec![7u8; 33],    // wrong length: dropped
            public_key(&other),
        ],
        threshold_k: 0,
        max_proof_age_ms: 0,
        base_confidence: f64::INFINITY,
    };
    assert!(raw.validate().is_err());

    let fixed = raw.sanitized();
    assert_eq!(
        fixed.trusted_witnesses,
        vec![public_key(&key), public_key(&other)]
    );
    assert_eq!(fixed.threshold_k, 2);
    assert_eq!(fixed.max_proof_age_ms, 30_000);
    assert_eq!(fixed.base_confidence, 0.85);
    assert!(fixed.validate().is_ok());
}

#[test]
fn zero_threshold_and_invalid_confidence_are_sanitized_at_construction() {
    let key = signing_key(1);
    let key2 = signing_key(2);
    let unsafe_config = P2pWitnessProviderConfig {
        threshold_k: 0,
        max_proof_age_ms: 0,
        base_confidence: f64::NAN,
        ..config(&[&key, &key2], 2)
    };

    // A zero threshold must not let an empty peer list pass: it is repaired to
    // the default anti-collusion quorum of 2.
    let source = Arc::new(MockSource::new(Vec::new()));
    let evidence = build_provider(source, unsafe_config.clone(), NOW_MS)
        .verify(&challenge())
        .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));
    assert_eq!(count(&evidence, "threshold_k"), 2);

    // The NaN confidence is replaced by the default, and the zero age window
    // by the default window. Two distinct witnesses meet the repaired quorum,
    // so the proof is accepted with a finite score.
    let source = Arc::new(MockSource::new(vec![
        Peer::sign("peer-a", "witness-a", &key, NOW_MS),
        Peer::sign("peer-b", "witness-b", &key2, NOW_MS),
    ]));
    let evidence = build_provider(source, unsafe_config, NOW_MS)
        .verify(&challenge())
        .unwrap();
    assert!(evidence.confidence.is_finite());
    assert_eq!(evidence.confidence, 0.85);
}

// ---------------------------------------------------------------------------
// Happy path and evidence shape
// ---------------------------------------------------------------------------

#[test]
fn provider_id_and_evidence_metadata() {
    let key = signing_key(1);
    let source = Arc::new(MockSource::new(vec![Peer::sign(
        "peer-a",
        "witness-a",
        &key,
        NOW_MS,
    )]));
    let provider = build_provider(source, config(&[&key], 1), NOW_MS);
    assert_eq!(provider.id(), "p2p-witness");
    assert_eq!(
        provider.check_availability(),
        AvailabilityReport::available()
    );
    assert_eq!(provider.request_permissions(), PermissionReport::granted());

    let challenge = challenge();
    let evidence = provider.verify(&challenge).unwrap();
    assert_eq!(evidence.provider_id, "p2p-witness");
    assert_eq!(evidence.kind, EvidenceKind::P2pWitness);
    assert_eq!(evidence.challenge_id, challenge.id);
    assert_eq!(evidence.nonce, challenge.nonce);
    assert_eq!(evidence.collected_at, NOW_MS);
    assert_eq!(count(&evidence, "valid_proofs"), 1);
    assert_eq!(count(&evidence, "threshold_k"), 1);
    assert_eq!(count(&evidence, "peers_discovered"), 1);
    assert_eq!(count(&evidence, "responses_received"), 1);
}

#[test]
fn accepts_valid_mutual_signature() {
    let key = signing_key(1);
    let source = Arc::new(MockSource::new(vec![Peer::sign(
        "peer-a",
        "witness-a",
        &key,
        NOW_MS,
    )]));
    let provider = build_provider(source.clone(), config(&[&key], 1), NOW_MS);
    let challenge = challenge();
    let evidence = provider.verify(&challenge).unwrap();

    assert_eq!(evidence.confidence, BASE_CONFIDENCE);
    assert_eq!(count(&evidence, "valid_proofs"), 1);
    assert_eq!(count(&evidence, "duplicate_proofs"), 0);
    assert_eq!(count(&evidence, "rejected_untrusted_key"), 0);
    assert_eq!(count(&evidence, "rejected_bad_signature"), 0);
    assert_eq!(count(&evidence, "rejected_stale"), 0);
    assert!(evidence
        .raw
        .as_ref()
        .unwrap()
        .get("rejection_reason")
        .is_none());
    assert!(evidence.anti_spoof.is_none());

    // The provider sent its fresh challenge nonce to the peer as `my_proof`,
    // and the mock signed exactly that nonce.
    let log = source.exchange_log.lock().unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].0, "peer-a");
    assert_eq!(log[0].1.as_slice(), challenge.nonce.as_bytes());
    assert_eq!(source.discover_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn empty_trust_list_rejects_even_a_valid_signature() {
    let key = signing_key(1);
    let source = Arc::new(MockSource::new(vec![Peer::sign(
        "peer-a",
        "witness-a",
        &key,
        NOW_MS,
    )]));
    let provider = build_provider(source, P2pWitnessProviderConfig::default(), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "valid_proofs"), 0);
    assert_eq!(count(&evidence, "rejected_untrusted_key"), 1);
    assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));
}

#[test]
fn delegates_availability_and_permissions_to_the_source() {
    let provider = P2pWitnessProvider::new(Arc::new(DegradedSource)).with_now_ms(NOW_MS);

    let availability = provider.check_availability();
    assert!(!availability.available);
    assert_eq!(availability.reason.as_deref(), Some("bluetooth is off"));

    let permissions = provider.request_permissions();
    assert!(!permissions.granted);
    assert_eq!(permissions.missing, vec!["bluetooth".to_string()]);
    assert!(permissions.permanently_denied);

    // No peers means no quorum: a rejection, not an error.
    let evidence = provider.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "peers_discovered"), 0);
    assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));
}

// ---------------------------------------------------------------------------
// Anti-spoof: trust, nonce binding, freshness, tampering
// ---------------------------------------------------------------------------

#[test]
fn rejects_proof_from_unenrolled_key() {
    let trusted = signing_key(1);
    let rogue = signing_key(9);
    let source = Arc::new(MockSource::new(vec![Peer::sign(
        "peer-rogue",
        "rogue-device",
        &rogue,
        NOW_MS,
    )]));
    let provider = build_provider(source, config(&[&trusted], 1), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "valid_proofs"), 0);
    assert_eq!(count(&evidence, "rejected_untrusted_key"), 1);
    assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn rejects_signature_made_for_wrong_nonce() {
    let key = signing_key(1);
    let peer = Peer::sign_wrong_nonce(
        "peer-a",
        "witness-a",
        &key,
        NOW_MS,
        "a-completely-different-nonce",
    );
    let source = Arc::new(MockSource::new(vec![peer]));
    let provider = build_provider(source, config(&[&key], 1), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "valid_proofs"), 0);
    assert_eq!(count(&evidence, "rejected_bad_signature"), 1);
    assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));
    assert_eq!(replay_detected(&evidence), Some(true));
}

#[test]
fn rejects_stale_proof() {
    let key = signing_key(1);
    let stale_t_ms = NOW_MS - MAX_PROOF_AGE_MS - 1;
    let source = Arc::new(MockSource::new(vec![Peer::sign(
        "peer-a",
        "witness-a",
        &key,
        stale_t_ms,
    )]));
    let provider = build_provider(source, config(&[&key], 1), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "valid_proofs"), 0);
    assert_eq!(count(&evidence, "rejected_stale"), 1);
    assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));
    assert_eq!(replay_detected(&evidence), Some(true));
}

#[test]
fn accepts_proof_at_exact_freshness_boundary() {
    let key = signing_key(1);
    let boundary_t_ms = NOW_MS - MAX_PROOF_AGE_MS;
    let source = Arc::new(MockSource::new(vec![Peer::sign(
        "peer-a",
        "witness-a",
        &key,
        boundary_t_ms,
    )]));
    let provider = build_provider(source, config(&[&key], 1), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, BASE_CONFIDENCE);
    assert_eq!(count(&evidence, "valid_proofs"), 1);
    assert_eq!(count(&evidence, "rejected_stale"), 0);
}

#[test]
fn rejects_far_future_proof_but_tolerates_small_clock_skew() {
    let key = signing_key(1);

    // Beyond the allowed forward skew: rejected, otherwise a far-future
    // timestamp would never age out of the freshness window.
    let too_far = NOW_MS + ALLOWED_CLOCK_SKEW_MS + 1;
    let source = Arc::new(MockSource::new(vec![Peer::sign(
        "peer-a",
        "witness-a",
        &key,
        too_far,
    )]));
    let provider = build_provider(source, config(&[&key], 1), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "valid_proofs"), 0);
    assert_eq!(count(&evidence, "rejected_future"), 1);
    assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));

    // Within the allowed skew: accepted.
    let within_skew = NOW_MS + ALLOWED_CLOCK_SKEW_MS;
    let source = Arc::new(MockSource::new(vec![Peer::sign(
        "peer-a",
        "witness-a",
        &key,
        within_skew,
    )]));
    let provider = build_provider(source, config(&[&key], 1), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, BASE_CONFIDENCE);
    assert_eq!(count(&evidence, "valid_proofs"), 1);
    assert_eq!(count(&evidence, "rejected_future"), 0);
}

#[test]
fn tampered_timestamp_invalidates_signature() {
    let key = signing_key(1);
    let challenge = challenge();
    // Signed for an older (still fresh) timestamp, then the timestamp is
    // rewritten to look fresh. The signature no longer matches the message.
    let mut proof = sign_proof("witness-a", &key, &challenge.nonce, NOW_MS - 5_000);
    proof.t_ms = NOW_MS;

    let source = Arc::new(MockSource::new(vec![Peer::fixed("peer-a", proof)]));
    let provider = build_provider(source, config(&[&key], 1), NOW_MS);
    let evidence = provider.verify(&challenge).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "valid_proofs"), 0);
    assert_eq!(count(&evidence, "rejected_stale"), 0);
    assert_eq!(count(&evidence, "rejected_future"), 0);
    assert_eq!(count(&evidence, "rejected_bad_signature"), 1);
    assert_eq!(replay_detected(&evidence), Some(true));
}

#[test]
fn tampered_device_id_invalidates_signature() {
    let key = signing_key(1);
    let challenge = challenge();
    let mut proof = sign_proof("witness-a", &key, &challenge.nonce, NOW_MS);
    proof.witness_device_id = "witness-b".to_string();

    let source = Arc::new(MockSource::new(vec![Peer::fixed("peer-a", proof)]));
    let provider = build_provider(source, config(&[&key], 1), NOW_MS);
    let evidence = provider.verify(&challenge).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "valid_proofs"), 0);
    assert_eq!(count(&evidence, "rejected_bad_signature"), 1);
    assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));
}

#[test]
fn rejects_empty_or_whitespace_device_id_even_with_valid_signature() {
    let key = signing_key(1);
    let challenge = challenge();

    for blank in ["", "   "] {
        let proof = sign_proof(blank, &key, &challenge.nonce, NOW_MS);
        let source = Arc::new(MockSource::new(vec![Peer::fixed("peer-a", proof)]));
        let provider = build_provider(source, config(&[&key], 1), NOW_MS);
        let evidence = provider.verify(&challenge).unwrap();

        assert_eq!(evidence.confidence, 0.0, "device id {blank:?}");
        assert_eq!(count(&evidence, "valid_proofs"), 0);
        assert_eq!(count(&evidence, "rejected_empty_device_id"), 1);
        assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));
    }
}

#[test]
fn proof_signature_check_is_bound_to_nonce_key_and_contents() {
    let key = signing_key(1);
    let proof = sign_proof("witness-a", &key, "nonce-123", NOW_MS);
    assert!(proof.has_valid_signature("nonce-123"));
    assert!(!proof.has_valid_signature("nonce-456"));

    let mut flipped = proof.clone();
    flipped.signature[0] ^= 0x01;
    assert!(!flipped.has_valid_signature("nonce-123"));

    let mut other_key = proof.clone();
    other_key.witness_public_key = public_key(&signing_key(2));
    assert!(!other_key.has_valid_signature("nonce-123"));

    let mut short_sig = proof.clone();
    short_sig.signature.truncate(63);
    assert!(!short_sig.has_valid_signature("nonce-123"));

    let mut bad_key = proof.clone();
    bad_key.witness_public_key = vec![0u8; 31];
    assert!(!bad_key.has_valid_signature("nonce-123"));
}

// ---------------------------------------------------------------------------
// k-of-n quorum
// ---------------------------------------------------------------------------

#[test]
fn k_of_n_quorum_accepted() {
    let keys = [signing_key(1), signing_key(2), signing_key(3)];
    let peers = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            Peer::sign(
                &format!("peer-{index}"),
                &format!("witness-{index}"),
                key,
                NOW_MS,
            )
        })
        .collect();
    let source = Arc::new(MockSource::new(peers));
    let provider = build_provider(source, config(&[&keys[0], &keys[1], &keys[2]], 2), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, BASE_CONFIDENCE);
    assert_eq!(count(&evidence, "valid_proofs"), 3);
    assert_eq!(count(&evidence, "threshold_k"), 2);
    assert_eq!(count(&evidence, "peers_discovered"), 3);
    assert!(evidence
        .raw
        .as_ref()
        .unwrap()
        .get("rejection_reason")
        .is_none());
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn k_of_n_accepts_exactly_k_valid_witnesses() {
    let keys = [signing_key(1), signing_key(2), signing_key(3)];
    let peers = vec![
        Peer::sign("peer-0", "witness-0", &keys[0], NOW_MS),
        Peer::sign("peer-1", "witness-1", &keys[1], NOW_MS),
    ];
    let source = Arc::new(MockSource::new(peers));
    let provider = build_provider(source, config(&[&keys[0], &keys[1], &keys[2]], 2), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, BASE_CONFIDENCE);
    assert_eq!(count(&evidence, "valid_proofs"), 2);
    assert_eq!(count(&evidence, "threshold_k"), 2);
}

#[test]
fn insufficient_witnesses_rejected() {
    let keys = [signing_key(1), signing_key(2), signing_key(3)];
    let source = Arc::new(MockSource::new(vec![Peer::sign(
        "peer-0",
        "witness-0",
        &keys[0],
        NOW_MS,
    )]));
    let provider = build_provider(source, config(&[&keys[0], &keys[1], &keys[2]], 2), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "valid_proofs"), 1);
    assert_eq!(count(&evidence, "threshold_k"), 2);
    assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));
}

#[test]
fn quorum_counts_only_valid_trusted_proofs() {
    let trusted = [signing_key(1), signing_key(2), signing_key(3)];
    let rogue = signing_key(9);
    let source = Arc::new(MockSource::new(vec![
        Peer::sign("peer-0", "witness-0", &trusted[0], NOW_MS),
        Peer::sign("peer-1", "witness-1", &trusted[1], NOW_MS),
        Peer::sign("peer-rogue", "rogue", &rogue, NOW_MS),
        Peer::malformed("peer-malformed"),
        Peer::failing("peer-offline"),
    ]));
    let provider = build_provider(
        source,
        config(&[&trusted[0], &trusted[1], &trusted[2]], 2),
        NOW_MS,
    );
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, BASE_CONFIDENCE);
    assert_eq!(count(&evidence, "valid_proofs"), 2);
    assert_eq!(count(&evidence, "rejected_untrusted_key"), 1);
    assert_eq!(count(&evidence, "malformed_proofs"), 1);
    assert_eq!(count(&evidence, "exchange_failures"), 1);
    assert_eq!(count(&evidence, "responses_received"), 4);
    assert_eq!(count(&evidence, "peers_discovered"), 5);
    assert!(evidence
        .raw
        .as_ref()
        .unwrap()
        .get("rejection_reason")
        .is_none());
}

#[test]
fn raw_carries_the_counted_valid_proofs_for_server_reverification() {
    let trusted = [signing_key(1), signing_key(2)];
    let rogue = signing_key(9);
    let source = Arc::new(MockSource::new(vec![
        Peer::sign("peer-0", "witness-0", &trusted[0], NOW_MS),
        Peer::sign("peer-1", "witness-1", &trusted[1], NOW_MS),
        Peer::sign("peer-rogue", "rogue", &rogue, NOW_MS),
    ]));
    let provider = build_provider(source, config(&[&trusted[0], &trusted[1]], 2), NOW_MS);
    let challenge = challenge();
    let evidence = provider.verify(&challenge).unwrap();

    let raw = evidence.raw.as_ref().unwrap();
    let proofs_value = raw
        .get(RAW_PROOFS_KEY)
        .expect("raw must carry the counted proofs");
    // Wire encoding is a JSON array; hex key/signature; the rogue proof is not
    // among the counted (valid, trusted) proofs.
    let items = proofs_value.as_array().expect("proofs is an array");
    assert_eq!(items.len(), 2);
    let proofs = decode_raw_proofs(proofs_value).unwrap();
    assert_eq!(proofs.len(), 2);
    assert_eq!(encode_raw_proofs(&proofs), *proofs_value);
    for proof in &proofs {
        assert!(proof.has_valid_signature(&challenge.nonce));
        assert!(trusted
            .iter()
            .any(|key| public_key(key) == proof.witness_public_key));
    }
    assert_eq!(count(&evidence, "valid_proofs"), 2);
    assert!(items.iter().all(|item| item["witness_public_key"]
        .as_str()
        .is_some_and(|hex| hex.len() == 64)));
    assert!(items.iter().all(|item| item["signature"]
        .as_str()
        .is_some_and(|hex| hex.len() == 128)));
}

#[test]
fn raw_proofs_include_only_counted_proofs_when_quorum_is_not_met() {
    let trusted = [signing_key(1), signing_key(2)];
    let rogue = signing_key(9);
    let source = Arc::new(MockSource::new(vec![
        Peer::sign("peer-valid", "witness-valid", &trusted[0], NOW_MS),
        Peer::sign("peer-rogue", "rogue", &rogue, NOW_MS),
    ]));
    let provider = build_provider(source, config(&[&trusted[0], &trusted[1]], 2), NOW_MS);
    let challenge = challenge();
    let evidence = provider.verify(&challenge).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "valid_proofs"), 1);
    let raw = evidence.raw.as_ref().unwrap();
    let proofs = decode_raw_proofs(raw.get(RAW_PROOFS_KEY).unwrap()).unwrap();
    // One valid trusted proof is enough for the server to reproduce the
    // "quorum not met" verdict; the untrusted proof is excluded.
    assert_eq!(proofs.len(), 1);
    assert_eq!(proofs[0].witness_device_id, "witness-valid");
    assert!(proofs[0].has_valid_signature(&challenge.nonce));
}

#[test]
fn duplicate_witness_key_is_stored_once_in_raw_proofs() {
    let keys = [signing_key(1), signing_key(2)];
    let source = Arc::new(MockSource::new(vec![
        Peer::sign("peer-a", "witness-a", &keys[0], NOW_MS),
        Peer::sign("peer-b", "witness-b", &keys[0], NOW_MS),
    ]));
    let provider = build_provider(source, config(&[&keys[0], &keys[1]], 2), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(count(&evidence, "duplicate_proofs"), 1);
    let raw = evidence.raw.as_ref().unwrap();
    let proofs = decode_raw_proofs(raw.get(RAW_PROOFS_KEY).unwrap()).unwrap();
    assert_eq!(proofs.len(), 1);
}

#[test]
fn duplicate_witness_key_counts_once() {
    let keys = [signing_key(1), signing_key(2)];
    // Two peers both claim the same enrolled key (under different device ids).
    let source = Arc::new(MockSource::new(vec![
        Peer::sign("peer-a", "witness-a", &keys[0], NOW_MS),
        Peer::sign("peer-b", "witness-b", &keys[0], NOW_MS),
    ]));
    let provider = build_provider(source, config(&[&keys[0], &keys[1]], 2), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "valid_proofs"), 1);
    assert_eq!(count(&evidence, "duplicate_proofs"), 1);
    assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));
}

// ---------------------------------------------------------------------------
// Robustness: malformed responses, unreachable peers, errors, invalid nonce
// ---------------------------------------------------------------------------

#[test]
fn malformed_proof_bytes_are_rejected_not_error() {
    let key = signing_key(1);
    let source = Arc::new(MockSource::new(vec![Peer::malformed("peer-a")]));
    let provider = build_provider(source, config(&[&key], 1), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(count(&evidence, "malformed_proofs"), 1);
    assert_eq!(count(&evidence, "valid_proofs"), 0);
    assert_eq!(count(&evidence, "responses_received"), 1);
    assert_eq!(reason(&evidence), Some("insufficient_valid_witnesses"));
}

#[test]
fn unreachable_peer_does_not_erase_valid_witness() {
    let key = signing_key(1);
    let source = Arc::new(MockSource::new(vec![
        Peer::failing("peer-offline"),
        Peer::sign("peer-a", "witness-a", &key, NOW_MS),
    ]));
    let provider = build_provider(source, config(&[&key], 1), NOW_MS);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, BASE_CONFIDENCE);
    assert_eq!(count(&evidence, "valid_proofs"), 1);
    assert_eq!(count(&evidence, "exchange_failures"), 1);
    assert_eq!(count(&evidence, "responses_received"), 1);
}

#[test]
fn discovery_failure_is_propagated_as_error() {
    let source =
        Arc::new(MockSource::new(Vec::new()).with_discover_error("witness radio unavailable"));
    let provider = build_provider(source, P2pWitnessProviderConfig::default(), NOW_MS);
    let error = provider.verify(&challenge()).unwrap_err();
    assert!(
        matches!(
            error,
            Error::Provider(ref id, ref message)
                if id == "p2p-witness" && message == "witness radio unavailable"
        ),
        "unexpected error: {error:?}"
    );
}

#[test]
fn empty_nonce_is_rejected_without_contacting_peers() {
    let key = signing_key(1);
    let source = Arc::new(MockSource::new(vec![Peer::sign(
        "peer-a",
        "witness-a",
        &key,
        NOW_MS,
    )]));
    let provider = build_provider(source.clone(), config(&[&key], 1), NOW_MS);
    let mut challenge = challenge();
    challenge.nonce = String::new();

    let evidence = provider.verify(&challenge).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(reason(&evidence), Some("empty_nonce"));
    assert_eq!(count(&evidence, "valid_proofs"), 0);
    assert_eq!(source.discover_calls.load(Ordering::SeqCst), 0);
    assert!(source.exchange_log.lock().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Canonical message and wire encoding
// ---------------------------------------------------------------------------

#[test]
fn canonical_message_layout_binds_every_field() {
    let message = witness_signing_message("witness-a", "nonce-123", 42);

    let mut expected = b"kairotopos.p2p-witness/v1".to_vec();
    expected.extend_from_slice(&9u64.to_be_bytes());
    expected.extend_from_slice(b"witness-a");
    expected.extend_from_slice(&9u64.to_be_bytes());
    expected.extend_from_slice(b"nonce-123");
    expected.extend_from_slice(&42u64.to_be_bytes());
    assert_eq!(message, expected);

    // Length prefixes prevent concatenation ambiguity between neighbouring
    // fields.
    assert_ne!(
        witness_signing_message("ab", "c", 1),
        witness_signing_message("a", "bc", 1)
    );

    // Every bound field changes the message.
    let base = witness_signing_message("witness-a", "nonce-123", 42);
    assert_ne!(base, witness_signing_message("witness-b", "nonce-123", 42));
    assert_ne!(base, witness_signing_message("witness-a", "nonce-124", 42));
    assert_ne!(base, witness_signing_message("witness-a", "nonce-123", 43));
}

#[test]
fn wire_encoding_round_trips_and_rejects_garbage() {
    let key = signing_key(1);
    let proof = sign_proof("witness-a", &key, "nonce-123", NOW_MS);
    let encoded = encode_witness_proof(&proof).unwrap();
    assert_eq!(decode_witness_proof(&encoded).unwrap(), proof);

    assert!(decode_witness_proof(b"not json").is_err());
    assert!(decode_witness_proof(&[b' '; MAX_ENCODED_PROOF_BYTES + 1]).is_err());

    let oversized = WitnessProof {
        witness_device_id: "x".repeat(MAX_ENCODED_PROOF_BYTES),
        ..proof
    };
    assert!(encode_witness_proof(&oversized).is_err());
}
