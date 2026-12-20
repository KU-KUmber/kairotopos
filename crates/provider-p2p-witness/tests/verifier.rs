//! Tests for the server-side `P2pWitnessEvidenceVerifier`.

use std::collections::BTreeMap;
use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;

use kairotopos_core::challenge::{ChallengeBuilder, ALLOWED_CLOCK_SKEW_MS};
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::privacy::{redact_evidence, PrivacyProfile};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence};
use kairotopos_core::{Error, Result};
use kairotopos_provider_p2p_witness::{
    decode_raw_proofs, encode_raw_proofs, encode_witness_proof, witness_signing_message,
    P2pWitnessEvidenceConfig, P2pWitnessEvidenceVerifier, P2pWitnessProvider,
    P2pWitnessProviderConfig, WitnessProof, WitnessSource, MAX_RAW_PROOFS, RAW_PROOFS_KEY,
};

const NOW_MS: u64 = 1_700_000_000_000;
const MAX_PROOF_AGE_MS: u64 = 30_000;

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

fn challenge() -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(NOW_MS).build().unwrap()
}

fn verifier(trusted: &[&SigningKey], threshold_k: usize) -> P2pWitnessEvidenceVerifier {
    P2pWitnessEvidenceVerifier::new(P2pWitnessEvidenceConfig {
        trusted_witnesses: trusted.iter().map(|key| public_key(key)).collect(),
        threshold_k,
        max_proof_age_ms: MAX_PROOF_AGE_MS,
        max_future_skew_ms: ALLOWED_CLOCK_SKEW_MS,
    })
    .with_now_ms(NOW_MS)
}

fn assert_fail(verdict: EvidenceVerdict, needle: &str) {
    match verdict {
        EvidenceVerdict::Fail(reason) => assert!(
            reason.contains(needle),
            "expected failure reason containing {needle:?}, got {reason:?}"
        ),
        other => panic!("expected Fail({needle:?}), got {other:?}"),
    }
}

fn evidence_with_raw(
    challenge: &PresenceChallenge,
    raw: BTreeMap<String, Value>,
) -> PresenceEvidence {
    PresenceEvidence {
        provider_id: "p2p-witness".to_string(),
        kind: EvidenceKind::P2pWitness,
        challenge_id: challenge.id.clone(),
        nonce: challenge.nonce.clone(),
        collected_at: NOW_MS,
        confidence: 0.85,
        raw: Some(raw),
        anti_spoof: None,
    }
}

fn evidence_with_proofs(
    challenge: &PresenceChallenge,
    proofs: &[WitnessProof],
) -> PresenceEvidence {
    evidence_with_raw(
        challenge,
        BTreeMap::from([(RAW_PROOFS_KEY.to_string(), encode_raw_proofs(proofs))]),
    )
}

/// A witness source whose peers sign the nonce they are given with their key.
struct SigningSource {
    peers: Vec<(String, String, SigningKey)>,
    t_ms: u64,
}

impl WitnessSource for SigningSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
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

/// Run the real client provider with `witnesses`, trusting `trusted` and
/// requiring quorum `k`, and return the evidence it emitted.
fn provider_evidence(
    challenge: &PresenceChallenge,
    witnesses: &[(&str, &SigningKey)],
    trusted: &[&SigningKey],
    k: usize,
    t_ms: u64,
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
        t_ms,
    });
    let provider = P2pWitnessProvider::new(source)
        .with_config(P2pWitnessProviderConfig {
            trusted_witnesses: trusted.iter().map(|key| public_key(key)).collect(),
            threshold_k: k,
            max_proof_age_ms: MAX_PROOF_AGE_MS,
            base_confidence: 0.85,
        })
        .with_now_ms(NOW_MS);
    provider.verify(challenge).unwrap()
}

#[test]
fn valid_provider_evidence_passes_server_reverification() {
    let trusted = [signing_key(1), signing_key(2)];
    let challenge = challenge();
    let evidence = provider_evidence(
        &challenge,
        &[("witness-a", &trusted[0]), ("witness-b", &trusted[1])],
        &[&trusted[0], &trusted[1]],
        2,
        NOW_MS,
    );
    assert_eq!(evidence.confidence, 0.85);

    let hook = verifier(&[&trusted[0], &trusted[1]], 2);
    assert_eq!(hook.provider_id(), "p2p-witness");
    assert_eq!(hook.verify(&evidence, &challenge), EvidenceVerdict::Pass);
    assert_eq!(
        hook.verify_evidence(&evidence, &challenge),
        EvidenceVerdict::Pass
    );

    // The raw proof list decodes back to the two real, signed proofs.
    let raw = evidence.raw.as_ref().unwrap();
    let proofs = decode_raw_proofs(raw.get(RAW_PROOFS_KEY).unwrap()).unwrap();
    assert_eq!(proofs.len(), 2);
    assert_eq!(encode_raw_proofs(&proofs), raw[RAW_PROOFS_KEY]);
    for proof in &proofs {
        assert!(proof.has_valid_signature(&challenge.nonce));
    }
}

#[test]
fn tampered_signature_fails() {
    let trusted = [signing_key(1), signing_key(2)];
    let challenge = challenge();
    let evidence = provider_evidence(
        &challenge,
        &[("witness-a", &trusted[0]), ("witness-b", &trusted[1])],
        &[&trusted[0], &trusted[1]],
        2,
        NOW_MS,
    );
    let mut proofs = decode_raw_proofs(&evidence.raw.as_ref().unwrap()[RAW_PROOFS_KEY]).unwrap();
    proofs[0].signature[0] ^= 0x01;
    let forged = evidence_with_proofs(&challenge, &proofs);
    forged_signature_case(&forged, &challenge, &trusted);
}

fn forged_signature_case(
    forged: &PresenceEvidence,
    challenge: &PresenceChallenge,
    trusted: &[SigningKey],
) {
    let hook = verifier(&[&trusted[0], &trusted[1]], 2);
    assert_fail(hook.verify(forged, challenge), "invalid Ed25519 signature");
}

#[test]
fn wrong_nonce_fails() {
    let trusted = [signing_key(1), signing_key(2)];
    let challenge = challenge();
    // Both proofs are correctly signed — but over a different challenge nonce.
    let proofs = [
        sign_proof("witness-a", &trusted[0], "a-different-nonce", NOW_MS),
        sign_proof("witness-b", &trusted[1], "a-different-nonce", NOW_MS),
    ];
    let evidence = evidence_with_proofs(&challenge, &proofs);
    assert_fail(
        verifier(&[&trusted[0], &trusted[1]], 2).verify(&evidence, &challenge),
        "invalid Ed25519 signature",
    );
}

#[test]
fn untrusted_key_fails() {
    let trusted = [signing_key(1)];
    let rogue = signing_key(9);
    let challenge = challenge();
    let proof = sign_proof("rogue", &rogue, &challenge.nonce, NOW_MS);
    let evidence = evidence_with_proofs(&challenge, &[proof]);
    assert_fail(
        verifier(&[&trusted[0]], 1).verify(&evidence, &challenge),
        "untrusted witness key",
    );
}

#[test]
fn quorum_not_met_fails() {
    let trusted = [signing_key(1), signing_key(2)];
    let challenge = challenge();
    let evidence = provider_evidence(
        &challenge,
        &[("witness-a", &trusted[0])],
        &[&trusted[0], &trusted[1]],
        1,
        NOW_MS,
    );
    assert_fail(
        verifier(&[&trusted[0], &trusted[1]], 2).verify(&evidence, &challenge),
        "quorum not met",
    );
}

#[test]
fn duplicate_witness_key_counts_once_and_cannot_reach_quorum() {
    let trusted = [signing_key(1), signing_key(2)];
    let challenge = challenge();
    // Two different device ids, same enrolled key, two valid signatures.
    let proofs = [
        sign_proof("witness-a", &trusted[0], &challenge.nonce, NOW_MS),
        sign_proof("witness-b", &trusted[0], &challenge.nonce, NOW_MS),
    ];
    let evidence = evidence_with_proofs(&challenge, &proofs);
    assert_fail(
        verifier(&[&trusted[0], &trusted[1]], 2).verify(&evidence, &challenge),
        "quorum not met: 1 distinct",
    );
}

#[test]
fn stale_proof_fails() {
    let trusted = [signing_key(1)];
    let challenge = challenge();
    let stale = sign_proof(
        "witness-a",
        &trusted[0],
        &challenge.nonce,
        NOW_MS - MAX_PROOF_AGE_MS - 1,
    );
    let evidence = evidence_with_proofs(&challenge, &[stale]);
    assert_fail(
        verifier(&[&trusted[0]], 1).verify(&evidence, &challenge),
        "stale",
    );
}

#[test]
fn future_proof_fails_but_clock_skew_is_tolerated() {
    let trusted = [signing_key(1)];
    let challenge = challenge();
    let hook = verifier(&[&trusted[0]], 1);

    let too_far = sign_proof(
        "witness-a",
        &trusted[0],
        &challenge.nonce,
        NOW_MS + ALLOWED_CLOCK_SKEW_MS + 1,
    );
    assert_fail(
        hook.verify(&evidence_with_proofs(&challenge, &[too_far]), &challenge),
        "future",
    );

    let within_skew = sign_proof(
        "witness-a",
        &trusted[0],
        &challenge.nonce,
        NOW_MS + ALLOWED_CLOCK_SKEW_MS,
    );
    assert_eq!(
        hook.verify(
            &evidence_with_proofs(&challenge, &[within_skew]),
            &challenge
        ),
        EvidenceVerdict::Pass
    );
}

#[test]
fn client_asserted_counts_alone_are_not_trusted() {
    let trusted = [signing_key(1), signing_key(2)];
    let challenge = challenge();

    // Counts claim a full quorum, but there are no proofs to re-check.
    let counts_only = evidence_with_raw(
        &challenge,
        BTreeMap::from([
            ("threshold_k".to_string(), Value::from(2)),
            ("valid_proofs".to_string(), Value::from(5)),
            ("proofs".to_string(), Value::from(Vec::<Value>::new())),
        ]),
    );
    assert_fail(
        verifier(&[&trusted[0], &trusted[1]], 2).verify(&counts_only, &challenge),
        "quorum not met",
    );

    // Conversely, the server passes on the proofs even if the counts lie low.
    let mut evidence = provider_evidence(
        &challenge,
        &[("witness-a", &trusted[0]), ("witness-b", &trusted[1])],
        &[&trusted[0], &trusted[1]],
        2,
        NOW_MS,
    );
    let raw = evidence.raw.as_mut().unwrap();
    raw.insert("valid_proofs".to_string(), Value::from(0));
    raw.insert("threshold_k".to_string(), Value::from(1));
    assert_eq!(
        verifier(&[&trusted[0], &trusted[1]], 2).verify(&evidence, &challenge),
        EvidenceVerdict::Pass
    );
}

#[test]
fn missing_or_malformed_raw_fails_closed() {
    let trusted = [signing_key(1)];
    let challenge = challenge();
    let hook = verifier(&[&trusted[0]], 1);

    let mut no_raw = evidence_with_proofs(&challenge, &[]);
    no_raw.raw = None;
    assert_fail(hook.verify(&no_raw, &challenge), "no raw proof material");

    let mut missing_list = evidence_with_raw(
        &challenge,
        BTreeMap::from([("valid_proofs".to_string(), Value::from(1))]),
    );
    assert_fail(
        hook.verify(&missing_list, &challenge),
        "missing raw 'proofs'",
    );

    // A non-array `proofs` value.
    let raw = missing_list.raw.as_mut().unwrap();
    raw.insert("proofs".to_string(), Value::from("not-an-array"));
    assert_fail(hook.verify(&missing_list, &challenge), "malformed");

    // A bad hex key.
    let bad_hex = evidence_with_raw(
        &challenge,
        BTreeMap::from([(
            "proofs".to_string(),
            serde_json::json!([{
                "witness_device_id": "witness-a",
                "witness_public_key": "zz",
                "signature": "00",
                "t_ms": NOW_MS,
            }]),
        )]),
    );
    assert_fail(hook.verify(&bad_hex, &challenge), "malformed");

    // Oversized proof arrays are rejected before any signature work.
    let oversized = evidence_with_raw(
        &challenge,
        BTreeMap::from([(
            "proofs".to_string(),
            Value::Array(vec![serde_json::json!({}); MAX_RAW_PROOFS + 1]),
        )]),
    );
    assert_fail(hook.verify(&oversized, &challenge), "malformed");
}

#[test]
fn wrong_provider_kind_or_evidence_binding_fails() {
    let trusted = [signing_key(1)];
    let challenge = challenge();
    let hook = verifier(&[&trusted[0]], 1);
    let evidence = evidence_with_proofs(
        &challenge,
        &[sign_proof(
            "witness-a",
            &trusted[0],
            &challenge.nonce,
            NOW_MS,
        )],
    );

    let mut wrong_provider = evidence.clone();
    wrong_provider.provider_id = "qr-dynamic".to_string();
    assert_fail(hook.verify(&wrong_provider, &challenge), "provider");

    let mut wrong_kind = evidence.clone();
    wrong_kind.kind = EvidenceKind::Qr;
    assert_fail(hook.verify(&wrong_kind, &challenge), "EvidenceKind");

    let mut wrong_binding = evidence.clone();
    wrong_binding.nonce = "some-other-nonce".to_string();
    assert_fail(hook.verify(&wrong_binding, &challenge), "not bound");
}

#[test]
fn minimal_redaction_keeps_proofs_and_they_still_verify() {
    let trusted = [signing_key(1), signing_key(2)];
    let challenge = challenge();
    let evidence = provider_evidence(
        &challenge,
        &[("witness-a", &trusted[0]), ("witness-b", &trusted[1])],
        &[&trusted[0], &trusted[1]],
        2,
        NOW_MS,
    );
    let redacted = redact_evidence(&evidence, PrivacyProfile::Minimal);
    assert_eq!(
        redacted.raw, evidence.raw,
        "Minimal must keep the hook-required `proofs` field and counts"
    );
    assert_eq!(
        verifier(&[&trusted[0], &trusted[1]], 2).verify(&redacted, &challenge),
        EvidenceVerdict::Pass
    );
}

#[test]
fn config_validation_and_sanitization_fail_closed() {
    let trusted = [signing_key(1), signing_key(2)];
    let good = P2pWitnessEvidenceConfig {
        trusted_witnesses: vec![public_key(&trusted[0]), public_key(&trusted[1])],
        threshold_k: 2,
        max_proof_age_ms: MAX_PROOF_AGE_MS,
        max_future_skew_ms: ALLOWED_CLOCK_SKEW_MS,
    };
    assert_eq!(good.validate(), Ok(()));

    // Malformed key / zero quorum / zero age are rejected by validate().
    let mut bad_key = good.clone();
    bad_key.trusted_witnesses.push(vec![1, 2, 3]);
    assert!(bad_key.validate().is_err());

    let mut zero_k = good.clone();
    zero_k.threshold_k = 0;
    assert!(zero_k.validate().is_err());

    let mut zero_age = good.clone();
    zero_age.max_proof_age_ms = 0;
    assert!(zero_age.validate().is_err());

    // Sanitization drops invalid/duplicate trust anchors and repairs zeros.
    let messy = P2pWitnessEvidenceConfig {
        trusted_witnesses: vec![
            public_key(&trusted[0]),
            vec![1, 2, 3],
            public_key(&trusted[0]),
            public_key(&trusted[1]),
        ],
        threshold_k: 0,
        max_proof_age_ms: 0,
        max_future_skew_ms: ALLOWED_CLOCK_SKEW_MS,
    };
    let sanitized = messy.sanitized();
    assert_eq!(sanitized.trusted_witnesses.len(), 2);
    assert_eq!(sanitized.threshold_k, 2);
    assert_eq!(sanitized.max_proof_age_ms, MAX_PROOF_AGE_MS);

    let hook = P2pWitnessEvidenceVerifier::from_trusted_keys(
        vec![public_key(&trusted[0]), public_key(&trusted[1])],
        2,
    )
    .with_now_ms(NOW_MS);
    assert_eq!(hook.config().trusted_witnesses.len(), 2);

    // An empty trust list trusts no witness, so even a valid proof fails.
    let challenge = challenge();
    let evidence = evidence_with_proofs(
        &challenge,
        &[sign_proof(
            "witness-a",
            &trusted[0],
            &challenge.nonce,
            NOW_MS,
        )],
    );
    assert_fail(
        P2pWitnessEvidenceVerifier::new(P2pWitnessEvidenceConfig::default())
            .with_now_ms(NOW_MS)
            .verify(&evidence, &challenge),
        "untrusted witness key",
    );
}
