//! Property-based tests for canonicalization, the policy engine, policy hashing
//! and challenge validation.
//!
//! Uses `proptest` to assert invariants over randomized inputs rather than
//! hand-picked vectors.

use std::collections::{BTreeMap, HashMap};

use proptest::collection::vec;
use proptest::prelude::*;

use kairotopos_core::policy::{
    policy_hash, Policy, PolicyEngine, ProviderRule, Rule, WeightedEntry,
};
use kairotopos_core::types::{
    Contribution, EvaluationResult, EvidenceKind, GeoHint, GeoPoint, PresenceChallenge,
    PresenceDecision, PresenceEvidence, PresencePayload, PAYLOAD_SCHEMA,
};
use kairotopos_core::{canonicalize_payload, validate_challenge};

/// A finite `f64` (no NaN / infinity), since JCS canonicalization rejects those.
fn finite() -> impl Strategy<Value = f64> {
    -1_000_000.0f64..1_000_000.0
}

/// A `f64` in `[0, 1]`.
fn unit() -> impl Strategy<Value = f64> {
    0.0f64..1.0
}

/// A short alphanumeric identifier.
fn short_string() -> impl Strategy<Value = String> {
    vec(prop::char::range('a', 'z'), 12..40).prop_map(|chars| chars.into_iter().collect())
}

fn geo_point() -> impl Strategy<Value = GeoPoint> {
    ((-90.0..90.0), (-180.0..180.0)).prop_map(|(latitude, longitude)| GeoPoint {
        latitude,
        longitude,
    })
}

fn geo_hint() -> impl Strategy<Value = GeoHint> {
    prop_oneof![
        Just(GeoHint::default()),
        (
            proptest::option::of(geo_point()),
            proptest::option::of(finite()),
            proptest::option::of(vec(geo_point(), 3..8)),
        )
            .prop_map(|(center, radius_meters, polygon)| GeoHint {
                center,
                radius_meters,
                polygon,
            }),
    ]
}

fn challenge() -> impl Strategy<Value = PresenceChallenge> {
    (
        short_string(),
        short_string(),
        0u64..1_000_000_000_000u64,
        1u64..1_000_000u64,
        proptest::option::of(geo_hint()),
        proptest::option::of(short_string()),
    )
        .prop_map(
            |(id, nonce, issued_at, ttl, geo, audience)| PresenceChallenge {
                id,
                nonce,
                issued_at,
                expires_at: issued_at.saturating_add(ttl).max(issued_at + 1),
                audience,
                geo,
                metadata: None,
            },
        )
}

fn evidence() -> impl Strategy<Value = PresenceEvidence> {
    (
        Just("x".to_string()),
        Just(EvidenceKind::Custom),
        Just("c".to_string()),
        Just("n".to_string()),
        0u64..1_000_000u64,
        unit(),
    )
        .prop_map(
            |(provider_id, kind, challenge_id, nonce, collected_at, confidence)| PresenceEvidence {
                provider_id,
                kind,
                challenge_id,
                nonce,
                collected_at,
                confidence,
                raw: None,
                anti_spoof: None,
            },
        )
}

fn contribution() -> impl Strategy<Value = Contribution> {
    (
        short_string(),
        finite(),
        unit(),
        proptest::option::of(evidence()),
        proptest::option::of(short_string()),
    )
        .prop_map(
            |(provider_id, weight, confidence, evidence, skipped_reason)| Contribution {
                provider_id,
                weight,
                confidence,
                evidence,
                skipped_reason,
            },
        )
}

fn evaluation_result() -> impl Strategy<Value = EvaluationResult> {
    (
        short_string(),
        prop_oneof![
            Just(PresenceDecision::Accepted),
            Just(PresenceDecision::Rejected),
            Just(PresenceDecision::Insufficient),
        ],
        unit(),
        unit(),
        vec(contribution(), 0..4),
        any::<bool>(),
        short_string(),
    )
        .prop_map(
            |(policy_id, decision, confidence, threshold, contributions, degraded, reason)| {
                EvaluationResult {
                    policy_id,
                    decision,
                    confidence,
                    threshold,
                    contributions,
                    degraded,
                    reason,
                }
            },
        )
}

fn payload() -> impl Strategy<Value = PresencePayload> {
    (
        Just(PAYLOAD_SCHEMA.to_string()),
        challenge(),
        evaluation_result(),
        0u64..1_000_000_000_000u64,
        1u64..1_000_000u64,
    )
        .prop_map(
            |(schema, challenge, result, issued_at, ttl)| PresencePayload {
                schema,
                challenge,
                result,
                issued_at,
                expires_at: issued_at.saturating_add(ttl).max(issued_at + 1),
            },
        )
}

fn leaf_rule() -> impl Strategy<Value = Rule> {
    (short_string(), proptest::option::of(unit())).prop_map(|(provider_id, weight)| {
        Rule::Provider(ProviderRule {
            provider_id,
            weight,
        })
    })
}

fn weighted_entry() -> impl Strategy<Value = WeightedEntry> {
    (leaf_rule(), proptest::option::of(unit()))
        .prop_map(|(rule, weight)| WeightedEntry { rule, weight })
}

fn rule() -> impl Strategy<Value = Rule> {
    prop_oneof![
        leaf_rule(),
        vec(leaf_rule(), 1..3).prop_map(Rule::All),
        vec(leaf_rule(), 1..3).prop_map(Rule::Any),
        vec(weighted_entry(), 1..3).prop_map(Rule::Weighted),
        (unit(), leaf_rule()).prop_map(|(threshold, rule)| Rule::Threshold {
            threshold,
            rule: Box::new(rule),
        }),
    ]
}

fn policy() -> impl Strategy<Value = Policy> {
    (
        Just("p".to_string()),
        rule(),
        proptest::option::of(unit()),
        proptest::option::of(0usize..5),
    )
        .prop_map(|(id, rule, threshold, min_contributors)| Policy {
            id,
            rule,
            threshold,
            fallbacks: vec![],
            min_contributors,
            privacy_profile: None,
            require_distance_bounded: false,
        })
}

fn evidence_map() -> impl Strategy<Value = HashMap<String, PresenceEvidence>> {
    proptest::collection::hash_map(short_string(), evidence(), 0..5)
}

proptest! {
    #[test]
    fn canonicalization_is_deterministic(payload in payload()) {
        let first = canonicalize_payload(&payload).unwrap();
        let second = canonicalize_payload(&payload).unwrap();
        prop_assert_eq!(first, second);
    }

    #[test]
    fn canonicalization_is_a_fixpoint(payload in payload()) {
        let canonical = canonicalize_payload(&payload).unwrap();
        // JCS output must parse back into the same struct and re-canonicalize
        // identically (a fixed point of the JSON serializer).
        let parsed: PresencePayload = serde_json::from_str(&canonical).unwrap();
        let recanonicalized = canonicalize_payload(&parsed).unwrap();
        prop_assert_eq!(canonical, recanonicalized);
    }

    #[test]
    fn policy_confidence_is_bounded((policy, evidence) in (policy(), evidence_map())) {
        let engine = PolicyEngine::new();
        let result = engine.evaluate(&policy, &evidence, false);
        prop_assert!(result.confidence.is_finite());
        prop_assert!((0.0..=1.0).contains(&result.confidence));
        prop_assert!((0.0..=1.0).contains(&result.threshold));
    }

    #[test]
    fn policy_confidence_is_monotonic(
        (base, delta) in (0.0f64..0.9, 0.01f64..0.1),
    ) {
        let engine = PolicyEngine::new();
        let policy = Policy {
            id: "p".to_string(),
            rule: Rule::provider("x"),
            threshold: None,
            fallbacks: vec![],
            min_contributors: None,
            privacy_profile: None,
            require_distance_bounded: false,
        };
        let evaluate = |confidence: f64| {
            let mut map = HashMap::new();
            map.insert(
                "x".to_string(),
                PresenceEvidence {
                    provider_id: "x".to_string(),
                    kind: EvidenceKind::Custom,
                    challenge_id: "c".to_string(),
                    nonce: "n".to_string(),
                    collected_at: 0,
                    confidence,
                    raw: None,
                    anti_spoof: None,
                },
            );
            engine.evaluate(&policy, &map, false).confidence
        };
        let low = evaluate(base);
        let high = evaluate(base + delta);
        prop_assert!(high >= low);
    }

    #[test]
    fn decision_consistent_with_threshold(
        (confidence, threshold) in (0.0f64..1.0, 0.0f64..1.0),
    ) {
        let engine = PolicyEngine::new();
        let policy = Policy {
            id: "p".to_string(),
            rule: Rule::provider("x"),
            threshold: Some(threshold),
            fallbacks: vec![],
            min_contributors: None,
            privacy_profile: None,
            require_distance_bounded: false,
        };
        let mut map = HashMap::new();
        map.insert(
            "x".to_string(),
            PresenceEvidence {
                provider_id: "x".to_string(),
                kind: EvidenceKind::Custom,
                challenge_id: "c".to_string(),
                nonce: "n".to_string(),
                collected_at: 0,
                confidence,
                raw: None,
                anti_spoof: None,
            },
        );
        let result = engine.evaluate(&policy, &map, false);
        if confidence >= threshold {
            prop_assert_eq!(result.decision, PresenceDecision::Accepted);
        } else {
            prop_assert_eq!(result.decision, PresenceDecision::Rejected);
        }
    }

    #[test]
    fn policy_hash_is_deterministic(policy in policy()) {
        let first = policy_hash(&policy).unwrap();
        let second = policy_hash(&policy).unwrap();
        prop_assert_eq!(first, second);
    }

    #[test]
    fn challenge_validation_accepts_valid_range(
        (issued_at, ttl, now) in (0u64..1_000_000_000, 1u64..1_000_000, 0u64..1_000_000_000),
    ) {
        let challenge = PresenceChallenge {
            id: "id".to_string(),
            nonce: "nonce-0123456789".to_string(),
            issued_at,
            expires_at: issued_at + ttl,
            audience: None,
            geo: None,
            metadata: None,
        };
        // Within [issued_at, expires_at] the challenge is valid.
        if now >= issued_at && now <= issued_at + ttl {
            prop_assert!(validate_challenge(&challenge, now).is_ok());
        }
    }

    #[test]
    fn base64url_roundtrip(bytes in vec(any::<u8>(), 0..256)) {
        let encoded = kairotopos_core::util::base64url_encode(&bytes);
        let decoded = kairotopos_core::util::base64url_decode(&encoded).unwrap();
        prop_assert_eq!(decoded, bytes);
    }
}

/// A small hand-picked sanity case for `raw` map ordering (JCS sorts object
/// keys, so a `BTreeMap` raw map always canonicalizes independently of the
/// order its entries were inserted).
#[test]
fn canonicalization_ignores_raw_map_insertion_order() {
    let mk = |insert_b_first: bool| {
        let mut raw = BTreeMap::new();
        if insert_b_first {
            raw.insert("b".to_string(), serde_json::Value::from(2));
            raw.insert("a".to_string(), serde_json::Value::from(1));
        } else {
            raw.insert("a".to_string(), serde_json::Value::from(1));
            raw.insert("b".to_string(), serde_json::Value::from(2));
        }
        PresencePayload {
            schema: PAYLOAD_SCHEMA.to_string(),
            challenge: PresenceChallenge {
                id: "c".to_string(),
                nonce: "nonce-0123456789".to_string(),
                issued_at: 1,
                expires_at: 2,
                audience: None,
                geo: None,
                metadata: None,
            },
            result: EvaluationResult {
                policy_id: "p".to_string(),
                decision: PresenceDecision::Accepted,
                confidence: 0.5,
                threshold: 0.5,
                contributions: vec![Contribution {
                    provider_id: "nfc".to_string(),
                    weight: 1.0,
                    confidence: 0.5,
                    evidence: Some(PresenceEvidence {
                        provider_id: "nfc".to_string(),
                        kind: EvidenceKind::Nfc,
                        challenge_id: "c".to_string(),
                        nonce: "nonce-0123456789".to_string(),
                        collected_at: 1,
                        confidence: 0.5,
                        raw: Some(raw),
                        anti_spoof: None,
                    }),
                    skipped_reason: None,
                }],
                degraded: false,
                reason: String::new(),
            },
            issued_at: 1,
            expires_at: 2,
        }
    };

    let a = canonicalize_payload(&mk(false)).unwrap();
    let b = canonicalize_payload(&mk(true)).unwrap();
    assert_eq!(a, b);
}
