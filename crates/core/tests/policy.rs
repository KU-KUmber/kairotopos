use std::collections::HashMap;

use kairotopos_core::policy::{policy_hash, Policy, PolicyEngine, Rule};
use kairotopos_core::types::{AntiSpoofSignals, EvidenceKind, PresenceDecision, PresenceEvidence};

fn evidence(provider_id: &str, confidence: f64) -> PresenceEvidence {
    PresenceEvidence {
        provider_id: provider_id.to_string(),
        kind: EvidenceKind::Custom,
        challenge_id: "c1".to_string(),
        nonce: "n1".to_string(),
        collected_at: 0,
        confidence,
        raw: None,
        anti_spoof: None,
    }
}

fn map(entries: &[(&str, f64)]) -> HashMap<String, PresenceEvidence> {
    entries
        .iter()
        .map(|(id, confidence)| (id.to_string(), evidence(id, *confidence)))
        .collect()
}

fn policy(rule: Rule) -> Policy {
    Policy {
        id: "p".to_string(),
        rule,
        threshold: None,
        fallbacks: vec![],
        min_contributors: None,
        privacy_profile: None,
        require_distance_bounded: false,
    }
}

#[test]
fn and_takes_the_weakest_link() {
    let engine = PolicyEngine::new();
    let policy = policy(Rule::All(vec![Rule::provider("a"), Rule::provider("b")]));
    let result = engine.evaluate(&policy, &map(&[("a", 1.0), ("b", 0.4)]), false);
    assert!((result.confidence - 0.4).abs() < 1e-9);
    assert_eq!(result.decision, PresenceDecision::Rejected);
}

#[test]
fn or_takes_the_strongest_contributor() {
    let engine = PolicyEngine::new();
    let policy = policy(Rule::Any(vec![Rule::provider("a"), Rule::provider("b")]));
    let result = engine.evaluate(&policy, &map(&[("a", 0.2), ("b", 0.9)]), false);
    assert!((result.confidence - 0.9).abs() < 1e-9);
    assert_eq!(result.decision, PresenceDecision::Accepted);
}

#[test]
fn weighted_node_computes_the_weighted_mean() {
    let engine = PolicyEngine::new();
    let policy = policy(Rule::Weighted(vec![
        kairotopos_core::policy::WeightedEntry {
            rule: Rule::provider("a"),
            weight: Some(3.0),
        },
        kairotopos_core::policy::WeightedEntry {
            rule: Rule::provider("b"),
            weight: Some(1.0),
        },
    ]));
    let result = engine.evaluate(&policy, &map(&[("a", 1.0), ("b", 0.0)]), false);
    assert!((result.confidence - 0.75).abs() < 1e-9);
}

#[test]
fn threshold_gate_zeroes_out_insufficient_children() {
    let engine = PolicyEngine::new();
    let policy = policy(Rule::Threshold {
        threshold: 0.8,
        rule: Box::new(Rule::provider("a")),
    });
    let result = engine.evaluate(&policy, &map(&[("a", 0.7)]), false);
    assert_eq!(result.confidence, 0.0);
    assert_eq!(result.decision, PresenceDecision::Rejected);
}

#[test]
fn missing_provider_is_skipped() {
    let engine = PolicyEngine::new();
    let policy = policy(Rule::provider("missing"));
    let result = engine.evaluate(&policy, &HashMap::new(), false);
    assert_eq!(result.confidence, 0.0);
    assert!(result.contributions[0].skipped_reason.is_some());
}

#[test]
fn min_contributors_forces_insufficient() {
    let engine = PolicyEngine::new();
    let policy = Policy {
        id: "p".to_string(),
        rule: Rule::All(vec![Rule::provider("a"), Rule::provider("b")]),
        threshold: None,
        fallbacks: vec![],
        min_contributors: Some(2),
        privacy_profile: None,
        require_distance_bounded: false,
    };
    let result = engine.evaluate(&policy, &map(&[("a", 1.0), ("b", 0.0)]), false);
    assert_eq!(result.decision, PresenceDecision::Insufficient);
}

#[test]
fn provider_weight_is_applied_to_the_returned_confidence() {
    let engine = PolicyEngine::new();
    let policy = policy(Rule::Provider(kairotopos_core::policy::ProviderRule {
        provider_id: "a".to_string(),
        weight: Some(0.5),
    }));
    let result = engine.evaluate(&policy, &map(&[("a", 1.0)]), false);
    assert!((result.confidence - 0.5).abs() < 1e-9);
    assert_eq!(result.decision, PresenceDecision::Accepted);
}

#[test]
fn nan_threshold_fails_closed() {
    let engine = PolicyEngine::new();
    let mut policy = policy(Rule::provider("a"));
    policy.threshold = Some(f64::NAN);
    // A NaN threshold must not accept; `confidence >= NaN` is always false.
    let result = engine.evaluate(&policy, &map(&[("a", 1.0)]), false);
    assert_eq!(result.decision, PresenceDecision::Rejected);
}

#[test]
fn threshold_is_clamped_to_the_unit_interval() {
    let engine = PolicyEngine::new();
    let mut high = policy(Rule::provider("a"));
    high.threshold = Some(1.5);
    assert_eq!(
        engine.evaluate(&high, &map(&[("a", 1.0)]), false).threshold,
        1.0
    );

    let mut low = policy(Rule::provider("a"));
    low.threshold = Some(-0.5);
    assert_eq!(
        engine.evaluate(&low, &map(&[("a", 0.0)]), false).threshold,
        0.0
    );
}

#[test]
fn weighted_node_rejects_non_finite_weights() {
    let engine = PolicyEngine::new();
    let policy = policy(Rule::Weighted(vec![
        kairotopos_core::policy::WeightedEntry {
            rule: Rule::provider("a"),
            weight: Some(f64::NAN),
        },
    ]));
    let result = engine.evaluate(&policy, &map(&[("a", 1.0)]), false);
    assert_eq!(result.confidence, 0.0);
}

#[test]
fn policy_hash_is_deterministic_and_sensitive() {
    let base = policy(Rule::provider("gnss"));
    let h1 = policy_hash(&base).unwrap();
    let h2 = policy_hash(&base).unwrap();
    assert_eq!(h1, h2);

    // Any structural change changes the hash.
    let mut changed_rule = base.clone();
    changed_rule.rule = Rule::provider("ble");
    assert_ne!(h1, policy_hash(&changed_rule).unwrap());

    let mut changed_threshold = base.clone();
    changed_threshold.threshold = Some(0.9);
    assert_ne!(h1, policy_hash(&changed_threshold).unwrap());

    let mut changed_fallback = base.clone();
    changed_fallback.fallbacks = vec!["ble".to_string()];
    assert_ne!(h1, policy_hash(&changed_fallback).unwrap());

    // A non-finite threshold is not hashable (serde_json rejects NaN/inf).
    let mut nan = base.clone();
    nan.threshold = Some(f64::NAN);
    assert!(policy_hash(&nan).is_err());
}

#[test]
fn policy_hash_normalizes_signed_zero() {
    // -0.0 and +0.0 in a weight or threshold must hash identically.
    let neg_weight = policy(Rule::Provider(kairotopos_core::policy::ProviderRule {
        provider_id: "a".to_string(),
        weight: Some(-0.0),
    }));
    let pos_weight = policy(Rule::Provider(kairotopos_core::policy::ProviderRule {
        provider_id: "a".to_string(),
        weight: Some(0.0),
    }));
    assert_eq!(
        policy_hash(&neg_weight).unwrap(),
        policy_hash(&pos_weight).unwrap()
    );

    let mut neg_threshold = policy(Rule::provider("a"));
    neg_threshold.threshold = Some(-0.0);
    let mut pos_threshold = policy(Rule::provider("a"));
    pos_threshold.threshold = Some(0.0);
    assert_eq!(
        policy_hash(&neg_threshold).unwrap(),
        policy_hash(&pos_threshold).unwrap()
    );
}

fn distance_bounded_evidence(
    provider_id: &str,
    confidence: f64,
    bounded: bool,
) -> PresenceEvidence {
    let mut ev = evidence(provider_id, confidence);
    ev.anti_spoof = Some(AntiSpoofSignals {
        distance_bounded: Some(bounded),
        ..AntiSpoofSignals::default()
    });
    ev
}

#[test]
fn require_distance_bounded_rejects_non_distance_bounded_evidence() {
    let engine = PolicyEngine::new();
    let mut p = policy(Rule::provider("uwb"));
    p.require_distance_bounded = true;
    // Evidence without `distance_bounded = Some(true)` is scored 0 → rejected.
    let non_bounded = {
        let mut map = HashMap::new();
        map.insert("uwb".to_string(), evidence("uwb", 0.9));
        map
    };
    let result = engine.evaluate(&p, &non_bounded, false);
    assert_eq!(result.confidence, 0.0);
    assert_eq!(result.decision, PresenceDecision::Rejected);
    // The contribution carries the "not distance-bounded" reason.
    let contribution = &result.contributions[0];
    assert_eq!(
        contribution.skipped_reason.as_deref(),
        Some("not distance-bounded")
    );

    // `distance_bounded = Some(false)` is equally rejected.
    let false_bounded = {
        let mut map = HashMap::new();
        map.insert(
            "uwb".to_string(),
            distance_bounded_evidence("uwb", 0.9, false),
        );
        map
    };
    let result = engine.evaluate(&p, &false_bounded, false);
    assert_eq!(result.confidence, 0.0);
    assert_eq!(result.decision, PresenceDecision::Rejected);
}

#[test]
fn require_distance_bounded_accepts_distance_bounded_evidence() {
    let engine = PolicyEngine::new();
    let mut p = policy(Rule::provider("uwb"));
    p.require_distance_bounded = true;
    let mut map = HashMap::new();
    map.insert(
        "uwb".to_string(),
        distance_bounded_evidence("uwb", 0.9, true),
    );
    let result = engine.evaluate(&p, &map, false);
    assert!((result.confidence - 0.9).abs() < 1e-9);
    assert_eq!(result.decision, PresenceDecision::Accepted);
}

#[test]
fn policy_without_flag_works_as_before() {
    let engine = PolicyEngine::new();
    // Default `require_distance_bounded = false`: non-distance-bounded evidence
    // still counts at its full confidence.
    let p = policy(Rule::provider("uwb"));
    let mut map = HashMap::new();
    map.insert("uwb".to_string(), evidence("uwb", 0.9));
    let result = engine.evaluate(&p, &map, false);
    assert!((result.confidence - 0.9).abs() < 1e-9);
    assert_eq!(result.decision, PresenceDecision::Accepted);
}
