//! RFC 8785 JCS canonicalization tests, including a cross-language test vector.

use std::collections::BTreeMap;

use kairotopos_core::canonicalize_payload;
use kairotopos_core::types::{
    AntiSpoofSignals, Contribution, EvaluationResult, EvidenceKind, GeoHint, GeoPoint,
    PresenceChallenge, PresenceDecision, PresenceEvidence, PresencePayload, PAYLOAD_SCHEMA,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// A fully-populated, deterministic reference payload for the cross-language
/// test vector (exercise maps for key sorting and f64 values for number form).
fn reference_payload() -> PresencePayload {
    let mut metadata = BTreeMap::new();
    metadata.insert("kiosk".to_string(), Value::String("A-12".to_string()));
    metadata.insert("attempt".to_string(), Value::from(2u64));

    let mut raw = BTreeMap::new();
    raw.insert("accuracy_m".to_string(), Value::from(5.0));
    raw.insert("satellites".to_string(), Value::from(9u64));

    PresencePayload {
        schema: PAYLOAD_SCHEMA.to_string(),
        challenge: PresenceChallenge {
            id: "challenge-0123456789abcdef".to_string(),
            nonce: "nonce-0123456789".to_string(),
            issued_at: 1_700_000_000_000,
            expires_at: 1_700_000_060_000,
            audience: Some("kiosk-7".to_string()),
            geo: Some(GeoHint {
                center: Some(GeoPoint {
                    latitude: 55.7558,
                    longitude: 37.6173,
                }),
                radius_meters: Some(150.0),
                polygon: None,
            }),
            metadata: Some(metadata),
        },
        result: EvaluationResult {
            policy_id: "p-gnss".to_string(),
            decision: PresenceDecision::Accepted,
            confidence: 0.9,
            threshold: 0.5,
            contributions: vec![Contribution {
                provider_id: "gnss".to_string(),
                weight: 1.0,
                confidence: 0.9,
                evidence: Some(PresenceEvidence {
                    provider_id: "gnss".to_string(),
                    kind: EvidenceKind::Gnss,
                    challenge_id: "challenge-0123456789abcdef".to_string(),
                    nonce: "nonce-0123456789".to_string(),
                    collected_at: 1_700_000_000_000,
                    confidence: 0.9,
                    raw: Some(raw),
                    anti_spoof: Some(AntiSpoofSignals {
                        mock_location_detected: Some(false),
                        velocity_anomaly: None,
                        replay_detected: None,
                        timestamp_delta_ms: Some(12),
                        ..AntiSpoofSignals::default()
                    }),
                }),
                skipped_reason: None,
            }],
            degraded: false,
            reason: "accepted with confidence 0.900 >= 0.500 using 1 provider(s)".to_string(),
        },
        issued_at: 1_700_000_000_000,
        expires_at: 1_700_000_030_000,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn canonicalization_is_deterministic() {
    let payload = reference_payload();
    let a = canonicalize_payload(&payload).unwrap();
    let b = canonicalize_payload(&payload).unwrap();
    assert_eq!(a, b);
}

#[test]
fn jcs_sorts_object_keys() {
    // serde_jcs sorts object keys; feed it an intentionally unsorted map.
    let value = serde_json::json!({"z": 1, "a": 2, "m": 3});
    let canonical = serde_jcs::to_string(&value).unwrap();
    assert_eq!(canonical, r#"{"a":2,"m":3,"z":1}"#);
}

#[test]
fn jcs_uses_ecmascript_number_format() {
    // 1.0 → 1, -0.0 → 0, 0.5 → 0.5.
    let value = serde_json::json!({"one": 1.0, "neg_zero": -0.0, "half": 0.5});
    let canonical = serde_jcs::to_string(&value).unwrap();
    assert_eq!(canonical, r#"{"half":0.5,"neg_zero":0,"one":1}"#);
}

#[test]
fn canonicalize_payload_rejects_non_finite() {
    let mut payload = reference_payload();
    payload.result.confidence = f64::NAN;
    assert!(canonicalize_payload(&payload).is_err());
}

#[test]
fn canonicalization_cross_language_test_vector() {
    let payload = reference_payload();
    let canonical = canonicalize_payload(&payload).unwrap();
    let sha256 = sha256_hex(canonical.as_bytes());

    // The exact canonical bytes and their SHA-256 must be stable so a
    // Swift/Kotlin/Python/Go verifier can reproduce them (RFC 8785 JCS): object
    // keys sorted, ECMAScript shortest-form numbers (1.0 → 1, 150.0 → 150,
    // 5.0 → 5), and `-0.0`/non-finite normalized/rejected.
    let expected = r#"{"challenge":{"audience":"kiosk-7","expires_at":1700000060000,"geo":{"center":{"latitude":55.7558,"longitude":37.6173},"radius_meters":150},"id":"challenge-0123456789abcdef","issued_at":1700000000000,"metadata":{"attempt":2,"kiosk":"A-12"},"nonce":"nonce-0123456789"},"expires_at":1700000030000,"issued_at":1700000000000,"result":{"confidence":0.9,"contributions":[{"confidence":0.9,"evidence":{"anti_spoof":{"mock_location_detected":false,"timestamp_delta_ms":12},"challenge_id":"challenge-0123456789abcdef","collected_at":1700000000000,"confidence":0.9,"kind":"gnss","nonce":"nonce-0123456789","provider_id":"gnss","raw":{"accuracy_m":5,"satellites":9}},"provider_id":"gnss","weight":1}],"decision":"accepted","degraded":false,"policy_id":"p-gnss","reason":"accepted with confidence 0.900 >= 0.500 using 1 provider(s)","threshold":0.5},"schema":"kairotopos.attestation/v2"}"#;
    assert_eq!(canonical, expected);
    assert_eq!(
        sha256,
        "7dfd28d8111410a2375e7e4fac71b8b00d255d1eda7c33c375b1cf60c20f9328"
    );
}
