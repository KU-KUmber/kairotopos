//! High-level orchestration: run providers, degrade gracefully, evaluate policy.

use std::collections::HashMap;

use crate::challenge::validate_challenge;
use crate::error::{Error, Result};
use crate::policy::{Policy, PolicyEngine, Rule};
use crate::provider::ProviderRegistry;
use crate::types::{
    PresenceChallenge, PresenceEvidence, PresencePayload, ProviderId, PAYLOAD_SCHEMA,
};

/// Default lifetime of a produced attestation.
pub const DEFAULT_ATTESTATION_TTL_MS: u64 = 30_000;

/// Runs every provider referenced by a policy, degrades gracefully to fallback
/// providers when a sensor is unavailable or blocked by the OS, aggregates the
/// collected evidence through the [`PolicyEngine`], and returns a signable
/// [`PresencePayload`].
#[derive(Default)]
pub struct PresenceVerifier {
    registry: ProviderRegistry,
    engine: PolicyEngine,
}

impl PresenceVerifier {
    pub fn new(registry: ProviderRegistry) -> Self {
        Self {
            registry,
            engine: PolicyEngine::new(),
        }
    }

    pub fn verify(
        &self,
        policy: &Policy,
        challenge: &PresenceChallenge,
        now_ms: u64,
        attestation_ttl_ms: Option<u64>,
    ) -> Result<PresencePayload> {
        validate_challenge(challenge, now_ms)?;

        let referenced = collect_provider_ids(&policy.rule);
        let mut evidence = HashMap::new();
        let mut errors: HashMap<ProviderId, String> = HashMap::new();
        let mut substitutions: HashMap<ProviderId, ProviderId> = HashMap::new();
        let mut used: Vec<ProviderId> = Vec::new();
        let mut degraded = false;

        for provider_id in referenced {
            let Some(chosen) = select_provider(&self.registry, policy, &used, &provider_id) else {
                // The referenced provider could not be satisfied (missing or
                // unavailable with no usable fallback): mark the run degraded.
                degraded = true;
                errors.insert(
                    provider_id.clone(),
                    format!(
                        "provider '{provider_id}' is unavailable and no fallback could be selected"
                    ),
                );
                continue;
            };
            if chosen != provider_id {
                substitutions.insert(provider_id.clone(), chosen.clone());
                degraded = true;
            }
            used.push(chosen.clone());
            match run_provider(&self.registry, &chosen, challenge) {
                Ok(collected) => {
                    evidence.insert(chosen, collected);
                }
                Err(e) => {
                    errors.insert(chosen, e.to_string());
                }
            }
        }

        let effective_policy = if degraded {
            Policy {
                rule: substitute_rule(&policy.rule, &substitutions),
                ..policy.clone()
            }
        } else {
            policy.clone()
        };

        let mut result =
            self.engine
                .evaluate_with_errors(&effective_policy, &evidence, &errors, degraded);

        // Redact `raw` before the payload is signed: only `raw` is filtered, so
        // the decision and confidence (computed above from unredacted evidence)
        // are unaffected, while the signed payload carries no PII per profile.
        let profile = crate::privacy::resolve_profile(effective_policy.privacy_profile);
        crate::privacy::redact_contributions(&mut result, profile);

        let ttl_ms = attestation_ttl_ms.unwrap_or(DEFAULT_ATTESTATION_TTL_MS);
        Ok(PresencePayload {
            schema: PAYLOAD_SCHEMA.to_string(),
            challenge: challenge.clone(),
            result,
            issued_at: now_ms,
            expires_at: challenge.expires_at.min(now_ms.saturating_add(ttl_ms)),
        })
    }
}

fn select_provider(
    registry: &ProviderRegistry,
    policy: &Policy,
    used: &[ProviderId],
    provider_id: &ProviderId,
) -> Option<ProviderId> {
    if let Some(primary) = registry.get(provider_id) {
        if primary.check_availability().available {
            return Some(provider_id.clone());
        }
    }
    for fallback_id in &policy.fallbacks {
        if used.contains(fallback_id) {
            continue;
        }
        if let Some(fallback) = registry.get(fallback_id) {
            if fallback.check_availability().available {
                return Some(fallback_id.clone());
            }
        }
    }
    None
}

fn run_provider(
    registry: &ProviderRegistry,
    provider_id: &ProviderId,
    challenge: &PresenceChallenge,
) -> Result<PresenceEvidence> {
    let provider = registry
        .get(provider_id)
        .ok_or_else(|| Error::Provider(provider_id.clone(), "not registered".to_string()))?;
    provider.verify(challenge)
}

fn collect_provider_ids(rule: &Rule) -> Vec<ProviderId> {
    let mut ids = Vec::new();
    walk(rule, &mut |node| {
        if let Rule::Provider(leaf) = node {
            ids.push(leaf.provider_id.clone());
        }
    });
    ids
}

fn walk(rule: &Rule, visitor: &mut dyn FnMut(&Rule)) {
    visitor(rule);
    match rule {
        Rule::Provider(_) => {}
        Rule::All(rules) | Rule::Any(rules) => {
            for child in rules {
                walk(child, visitor);
            }
        }
        Rule::Weighted(entries) => {
            for entry in entries {
                walk(&entry.rule, visitor);
            }
        }
        Rule::Threshold { rule, .. } => walk(rule, visitor),
    }
}

fn substitute_rule(rule: &Rule, substitutions: &HashMap<ProviderId, ProviderId>) -> Rule {
    match rule {
        Rule::Provider(leaf) => {
            if let Some(replacement) = substitutions.get(&leaf.provider_id) {
                Rule::Provider(crate::policy::ProviderRule {
                    provider_id: replacement.clone(),
                    weight: leaf.weight,
                })
            } else {
                rule.clone()
            }
        }
        Rule::All(rules) => Rule::All(
            rules
                .iter()
                .map(|r| substitute_rule(r, substitutions))
                .collect(),
        ),
        Rule::Any(rules) => Rule::Any(
            rules
                .iter()
                .map(|r| substitute_rule(r, substitutions))
                .collect(),
        ),
        Rule::Weighted(entries) => Rule::Weighted(
            entries
                .iter()
                .map(|e| crate::policy::WeightedEntry {
                    rule: substitute_rule(&e.rule, substitutions),
                    weight: e.weight,
                })
                .collect(),
        ),
        Rule::Threshold { threshold, rule } => Rule::Threshold {
            threshold: *threshold,
            rule: Box::new(substitute_rule(rule, substitutions)),
        },
    }
}
