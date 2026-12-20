//! Policy rule tree and the pure evaluation engine.

use std::collections::HashMap;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::privacy::PrivacyProfile;
use crate::types::{
    Contribution, EvaluationResult, PresenceDecision, PresenceEvidence, ProviderId,
};

/// A leaf rule referencing a single provider.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProviderRule {
    pub provider_id: ProviderId,
    pub weight: Option<f64>,
}

/// A weighted child inside a `Rule::Weighted` node.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WeightedEntry {
    pub rule: Rule,
    pub weight: Option<f64>,
}

/// Recursive rule tree that composes providers with logic operators.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum Rule {
    /// Leaf referencing a single provider.
    Provider(ProviderRule),
    /// Logical AND: confidence is the minimum of children (weakest link).
    All(Vec<Rule>),
    /// Logical OR: confidence is the maximum of children.
    Any(Vec<Rule>),
    /// Weighted average over children.
    Weighted(Vec<WeightedEntry>),
    /// Hard gate: child confidence is kept only when it reaches `threshold`.
    Threshold { threshold: f64, rule: Box<Rule> },
}

impl Rule {
    /// Shorthand for a provider leaf with an optional weight.
    pub fn provider(provider_id: impl Into<String>) -> Self {
        Rule::Provider(ProviderRule {
            provider_id: provider_id.into(),
            weight: None,
        })
    }
}

/// A named policy combining a rule tree with an accept threshold and fallbacks.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Policy {
    pub id: String,
    pub rule: Rule,
    pub threshold: Option<f64>,
    /// Ordered backup providers substituted for any unavailable primary.
    pub fallbacks: Vec<ProviderId>,
    pub min_contributors: Option<usize>,
    /// Privacy profile governing how evidence `raw` is redacted before signing.
    ///
    /// `None` resolves to [`PrivacyProfile::Minimal`]. It is **not** part of the
    /// signed payload, but **is** part of [`policy_hash`], so the profile is
    /// cryptographically bound to the issued challenge.
    pub privacy_profile: Option<PrivacyProfile>,
    /// When `true`, evidence only counts if its
    /// `anti_spoof.distance_bounded == Some(true)`; non-distance-bounded
    /// evidence is scored `0` with a `"not distance-bounded"` skipped reason.
    ///
    /// `distance_bounded` is a **client-asserted claim**, not a re-verifiable
    /// fact: trust it only when the payload is signed by an attested hardware
    /// key (see `docs/SECURE-RANGING.md` §3.3 / P0-2).
    pub require_distance_bounded: bool,
}

const DEFAULT_THRESHOLD: f64 = 0.5;

fn clamp01(value: f64) -> f64 {
    if value.is_nan() {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}

/// Pure policy evaluator.
///
/// Combines per-provider evidence into a single confidence score using a
/// recursive rule tree. The engine has no I/O and no knowledge of hardware:
/// it only sees the evidence map produced upstream, which keeps it fully
/// unit-testable.
#[derive(Debug, Default)]
pub struct PolicyEngine;

impl PolicyEngine {
    pub fn new() -> Self {
        Self
    }

    pub fn evaluate(
        &self,
        policy: &Policy,
        evidence: &HashMap<ProviderId, PresenceEvidence>,
        degraded: bool,
    ) -> EvaluationResult {
        self.evaluate_with_errors(policy, evidence, &HashMap::new(), degraded)
    }

    /// Like [`PolicyEngine::evaluate`], but substitutes concrete per-provider
    /// error messages into a contribution's `skipped_reason` when a provider is
    /// absent from `evidence`.
    pub fn evaluate_with_errors(
        &self,
        policy: &Policy,
        evidence: &HashMap<ProviderId, PresenceEvidence>,
        errors: &HashMap<ProviderId, String>,
        degraded: bool,
    ) -> EvaluationResult {
        let mut contributions = Vec::new();
        let confidence = clamp01(eval_rule(
            &policy.rule,
            evidence,
            errors,
            1.0,
            policy.require_distance_bounded,
            &mut contributions,
        ));
        // Clamp the threshold to [0, 1]; a NaN threshold intentionally stays NaN
        // so the `confidence >= threshold` comparison below rejects (NaN compares
        // false), which fails closed rather than accepting everything.
        let threshold = policy
            .threshold
            .unwrap_or(DEFAULT_THRESHOLD)
            .clamp(0.0, 1.0);
        let active = contributions
            .iter()
            .filter(|c| c.evidence.is_some() && c.confidence > 0.0)
            .count();
        let meets_minimum = policy.min_contributors.is_none_or(|m| active >= m);

        let decision = if !meets_minimum {
            PresenceDecision::Insufficient
        } else if confidence >= threshold {
            PresenceDecision::Accepted
        } else {
            PresenceDecision::Rejected
        };

        EvaluationResult {
            policy_id: policy.id.clone(),
            decision,
            confidence,
            threshold,
            contributions,
            degraded,
            reason: describe(
                decision,
                confidence,
                threshold,
                active,
                policy.min_contributors,
            ),
        }
    }
}

fn eval_rule(
    rule: &Rule,
    evidence: &HashMap<ProviderId, PresenceEvidence>,
    errors: &HashMap<ProviderId, String>,
    weight: f64,
    require_distance_bounded: bool,
    contributions: &mut Vec<Contribution>,
) -> f64 {
    match rule {
        Rule::Provider(ProviderRule {
            provider_id,
            weight: local,
        }) => {
            let local_weight = local.unwrap_or(1.0);
            match evidence.get(provider_id) {
                Some(ev) => {
                    if require_distance_bounded && !is_distance_bounded(ev) {
                        contributions.push(Contribution {
                            provider_id: provider_id.clone(),
                            weight: local_weight * weight,
                            confidence: 0.0,
                            evidence: Some(ev.clone()),
                            skipped_reason: Some("not distance-bounded".to_string()),
                        });
                        return 0.0;
                    }
                    let evidence_confidence = clamp01(ev.confidence);
                    contributions.push(Contribution {
                        provider_id: provider_id.clone(),
                        weight: local_weight * weight,
                        confidence: evidence_confidence,
                        evidence: Some(ev.clone()),
                        skipped_reason: None,
                    });
                    // Apply the provider's own weight to the score it returns.
                    clamp01(evidence_confidence * local_weight)
                }
                None => {
                    let skipped_reason = errors
                        .get(provider_id)
                        .cloned()
                        .unwrap_or_else(|| "no evidence available".to_string());
                    contributions.push(Contribution {
                        provider_id: provider_id.clone(),
                        weight: local_weight * weight,
                        confidence: 0.0,
                        evidence: None,
                        skipped_reason: Some(skipped_reason),
                    });
                    0.0
                }
            }
        }
        Rule::All(rules) => {
            let scores: Vec<f64> = rules
                .iter()
                .map(|r| {
                    eval_rule(
                        r,
                        evidence,
                        errors,
                        weight,
                        require_distance_bounded,
                        contributions,
                    )
                })
                .collect();
            if scores.is_empty() {
                0.0
            } else {
                scores.into_iter().fold(f64::INFINITY, f64::min)
            }
        }
        Rule::Any(rules) => {
            let scores: Vec<f64> = rules
                .iter()
                .map(|r| {
                    eval_rule(
                        r,
                        evidence,
                        errors,
                        weight,
                        require_distance_bounded,
                        contributions,
                    )
                })
                .collect();
            if scores.is_empty() {
                0.0
            } else {
                scores.into_iter().fold(f64::NEG_INFINITY, f64::max)
            }
        }
        Rule::Weighted(entries) => {
            let total: f64 = entries.iter().map(|e| e.weight.unwrap_or(1.0)).sum();
            if !total.is_finite() || total <= 0.0 {
                return 0.0;
            }
            let mut weighted = 0.0;
            for entry in entries {
                let entry_weight = entry.weight.unwrap_or(1.0);
                let score = eval_rule(
                    &entry.rule,
                    evidence,
                    errors,
                    (entry_weight / total) * weight,
                    require_distance_bounded,
                    contributions,
                );
                weighted += entry_weight * score;
            }
            // Clamp the intermediate weighted mean so a non-finite or negative
            // weight cannot poison an enclosing `All`/`Any` node.
            clamp01(weighted / total)
        }
        Rule::Threshold { threshold, rule } => {
            let score = eval_rule(
                rule,
                evidence,
                errors,
                weight,
                require_distance_bounded,
                contributions,
            );
            if score >= *threshold {
                score
            } else {
                0.0
            }
        }
    }
}

/// Whether evidence carries a `distance_bounded = Some(true)` anti-spoof signal.
fn is_distance_bounded(evidence: &PresenceEvidence) -> bool {
    evidence
        .anti_spoof
        .as_ref()
        .is_some_and(|signals| signals.distance_bounded == Some(true))
}

fn describe(
    decision: PresenceDecision,
    confidence: f64,
    threshold: f64,
    active: usize,
    min_contributors: Option<usize>,
) -> String {
    match decision {
        PresenceDecision::Accepted => format!(
            "accepted with confidence {confidence:.3} >= {threshold} using {active} provider(s)"
        ),
        PresenceDecision::Rejected => {
            format!("rejected: confidence {confidence:.3} < {threshold}")
        }
        PresenceDecision::Insufficient => format!(
            "insufficient: only {active} provider(s) contributed (minimum {})",
            min_contributors.unwrap_or(0)
        ),
    }
}

/// SHA-256 commitment to a policy's canonical serialization.
///
/// Used by the server to bind a challenge to the exact policy it will later
/// evaluate, so a policy cannot be silently swapped between issue and verify.
///
/// The serialization is RFC 8785 JCS (`serde_jcs`): object keys are sorted and
/// numbers use the ECMAScript shortest form, so the hash is reproducible by
/// non-Rust verifiers. `-0.0`/`+0.0` are normalized before serialization, and a
/// policy containing a non-finite `f64` is rejected (a NaN/infinite threshold or
/// weight must not hash identically to a `None`).
pub fn policy_hash(policy: &Policy) -> Result<[u8; 32]> {
    if !policy_has_finite_floats(policy) {
        return Err(Error::Serialization(
            "policy contains a non-finite float and cannot be hashed".to_string(),
        ));
    }
    let canonical = serde_jcs::to_string(&policy.normalized())
        .map_err(|e| Error::Serialization(format!("policy serialization failed: {e}")))?;
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    Ok(hasher.finalize().into())
}

/// Whether every `f64` in the policy (threshold and every rule weight) is finite.
fn policy_has_finite_floats(policy: &Policy) -> bool {
    policy.threshold.is_none_or(f64::is_finite) && rule_has_finite_floats(&policy.rule)
}

fn rule_has_finite_floats(rule: &Rule) -> bool {
    match rule {
        Rule::Provider(ProviderRule { weight, .. }) => weight.is_none_or(f64::is_finite),
        Rule::All(rules) | Rule::Any(rules) => rules.iter().all(rule_has_finite_floats),
        Rule::Weighted(entries) => entries.iter().all(|entry| {
            entry.weight.is_none_or(f64::is_finite) && rule_has_finite_floats(&entry.rule)
        }),
        Rule::Threshold { threshold, rule } => {
            threshold.is_finite() && rule_has_finite_floats(rule)
        }
    }
}

impl Policy {
    /// A copy with every `-0.0` float normalized to `+0.0` (used for hashing).
    fn normalized(&self) -> Self {
        Self {
            id: self.id.clone(),
            rule: self.rule.normalized(),
            threshold: self.threshold.map(normalize_signed_zero),
            fallbacks: self.fallbacks.clone(),
            min_contributors: self.min_contributors,
            privacy_profile: self.privacy_profile,
            require_distance_bounded: self.require_distance_bounded,
        }
    }
}

impl Rule {
    /// A copy with every `-0.0` weight/threshold normalized to `+0.0`.
    fn normalized(&self) -> Self {
        match self {
            Rule::Provider(ProviderRule {
                provider_id,
                weight,
            }) => Rule::Provider(ProviderRule {
                provider_id: provider_id.clone(),
                weight: weight.map(normalize_signed_zero),
            }),
            Rule::All(rules) => Rule::All(rules.iter().map(Rule::normalized).collect()),
            Rule::Any(rules) => Rule::Any(rules.iter().map(Rule::normalized).collect()),
            Rule::Weighted(entries) => Rule::Weighted(
                entries
                    .iter()
                    .map(|entry| WeightedEntry {
                        rule: entry.rule.normalized(),
                        weight: entry.weight.map(normalize_signed_zero),
                    })
                    .collect(),
            ),
            Rule::Threshold { threshold, rule } => Rule::Threshold {
                threshold: normalize_signed_zero(*threshold),
                rule: Box::new(rule.normalized()),
            },
        }
    }
}

/// Map `-0.0` to `+0.0` so IEEE-754 signed zero does not change the hash.
fn normalize_signed_zero(value: f64) -> f64 {
    if value == 0.0 {
        0.0
    } else {
        value
    }
}
