//! FFI-safe policy representation: typed fields plus a JSON-encoded rule tree.
//!
//! `kairotopos_core::policy::Rule` is a recursive tree. Instead of mirroring it
//! as recursive uniffi enums, the FFI [`Policy`] record carries the tree as a
//! JSON string in `rule_json`; the scalar policy fields (`id`, `threshold`,
//! `fallbacks`, `min_contributors`) stay typed. This is the simpler option and
//! keeps Swift/Kotlin bindings flat. The JSON is parsed and validated on the
//! Rust side by [`Policy::to_core`] before it reaches the policy engine.
//!
//! # Rule JSON schema
//!
//! Every rule node is an object with a `"type"` tag. Unknown fields and unknown
//! `"type"` values are rejected.
//!
//! ```json
//! { "type": "provider", "provider_id": "gnss" }
//! { "type": "provider", "provider_id": "gnss", "weight": 1.5 }
//! { "type": "all", "rules": [ /* rule, ... */ ] }
//! { "type": "any", "rules": [ /* rule, ... */ ] }
//! { "type": "weighted", "entries": [
//!     { "rule": { "type": "provider", "provider_id": "gnss" }, "weight": 0.7 },
//!     { "rule": { "type": "provider", "provider_id": "qr-dynamic" }, "weight": 0.3 }
//! ] }
//! { "type": "threshold", "threshold": 0.8, "rule": { "type": "provider", "provider_id": "gnss" } }
//! ```
//!
//! * `provider_id` must be non-empty.
//! * `weight` is optional (defaults to `1.0` when the core evaluates it) and
//!   must be finite and `>= 0`.
//! * `threshold` (on a `threshold` rule) must be finite and within `[0, 1]`.
//! * An empty `rules` list is accepted; the core evaluates `all`/`any` over an
//!   empty set to `0.0` (fail-closed).
//!
//! # Whole-policy JSON
//!
//! [`crate::policy_from_json`] / [`crate::policy_to_json`] (de)serialize a
//! complete policy document whose `"rule"` member is the tree above:
//!
//! ```json
//! {
//!   "id": "kiosk-entry",
//!   "rule": { "type": "all", "rules": [
//!     { "type": "provider", "provider_id": "gnss" },
//!     { "type": "any", "rules": [
//!       { "type": "provider", "provider_id": "qr-dynamic" },
//!       { "type": "provider", "provider_id": "ble" }
//!     ] }
//!   ] },
//!   "threshold": 0.6,
//!   "fallbacks": ["qr-dynamic"],
//!   "min_contributors": 1
//! }
//! ```
//!
//! `threshold`, `fallbacks`, and `min_contributors` are optional in input
//! (`threshold` defaults to the core's `0.5`, `fallbacks` to `[]`,
//! `min_contributors` to "no minimum") and are omitted from output when unset.

use kairotopos_core::policy::{
    Policy as CorePolicy, ProviderRule, Rule as CoreRule, WeightedEntry as CoreWeightedEntry,
};
use serde::{Deserialize, Serialize};

use crate::FfiError;

/// FFI-safe mirror of `kairotopos_core::policy::Policy`.
///
/// `rule_json` holds the JSON-encoded rule tree (schema in the module docs).
/// `min_contributors` is a `u32` because uniffi does not map `usize`.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Policy {
    pub id: String,
    /// JSON-encoded rule tree (see the module docs for the schema).
    pub rule_json: String,
    /// Accept threshold in `[0, 1]`; `None` means the core default (`0.5`).
    pub threshold: Option<f64>,
    /// Ordered backup providers substituted for unavailable primaries.
    pub fallbacks: Vec<String>,
    /// Minimum number of positive contributors required.
    pub min_contributors: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyJson {
    id: String,
    rule: RuleJson,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    threshold: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    fallbacks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_contributors: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RuleJson {
    Provider {
        provider_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        weight: Option<f64>,
    },
    All {
        rules: Vec<RuleJson>,
    },
    Any {
        rules: Vec<RuleJson>,
    },
    Weighted {
        entries: Vec<WeightedEntryJson>,
    },
    Threshold {
        threshold: f64,
        rule: Box<RuleJson>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WeightedEntryJson {
    rule: RuleJson,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    weight: Option<f64>,
}

fn validate_policy_fields(
    id: &str,
    threshold: Option<f64>,
    fallbacks: &[String],
) -> Result<(), String> {
    if id.trim().is_empty() {
        return Err("policy id must not be empty".to_string());
    }
    if let Some(threshold) = threshold {
        if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
            return Err(format!(
                "threshold must be finite and within [0, 1], got {threshold}"
            ));
        }
    }
    for (index, provider_id) in fallbacks.iter().enumerate() {
        if provider_id.trim().is_empty() {
            return Err(format!("fallbacks[{index}] must not be empty"));
        }
    }
    Ok(())
}

fn validate_weight(weight: Option<f64>, context: &str) -> Result<Option<f64>, String> {
    if let Some(weight) = weight {
        if !weight.is_finite() || weight < 0.0 {
            return Err(format!(
                "{context} weight must be finite and >= 0, got {weight}"
            ));
        }
    }
    Ok(weight)
}

fn validate_rule_threshold(threshold: f64) -> Result<(), String> {
    if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
        return Err(format!(
            "threshold rule threshold must be finite and within [0, 1], got {threshold}"
        ));
    }
    Ok(())
}

fn rule_from_json(rule: RuleJson) -> Result<CoreRule, String> {
    match rule {
        RuleJson::Provider {
            provider_id,
            weight,
        } => {
            if provider_id.trim().is_empty() {
                return Err("provider_id must not be empty".to_string());
            }
            let weight = validate_weight(weight, "provider")?;
            Ok(CoreRule::Provider(ProviderRule {
                provider_id,
                weight,
            }))
        }
        RuleJson::All { rules } => Ok(CoreRule::All(
            rules
                .into_iter()
                .map(rule_from_json)
                .collect::<Result<Vec<_>, _>>()?,
        )),
        RuleJson::Any { rules } => Ok(CoreRule::Any(
            rules
                .into_iter()
                .map(rule_from_json)
                .collect::<Result<Vec<_>, _>>()?,
        )),
        RuleJson::Weighted { entries } => {
            let mut converted = Vec::with_capacity(entries.len());
            for entry in entries {
                let weight = validate_weight(entry.weight, "weighted entry")?;
                converted.push(CoreWeightedEntry {
                    rule: rule_from_json(entry.rule)?,
                    weight,
                });
            }
            Ok(CoreRule::Weighted(converted))
        }
        RuleJson::Threshold { threshold, rule } => {
            validate_rule_threshold(threshold)?;
            Ok(CoreRule::Threshold {
                threshold,
                rule: Box::new(rule_from_json(*rule)?),
            })
        }
    }
}

fn rule_to_json(rule: &CoreRule) -> Result<RuleJson, String> {
    match rule {
        CoreRule::Provider(ProviderRule {
            provider_id,
            weight,
        }) => {
            if provider_id.trim().is_empty() {
                return Err("provider_id must not be empty".to_string());
            }
            let weight = validate_weight(*weight, "provider")?;
            Ok(RuleJson::Provider {
                provider_id: provider_id.clone(),
                weight,
            })
        }
        CoreRule::All(rules) => Ok(RuleJson::All {
            rules: rules
                .iter()
                .map(rule_to_json)
                .collect::<Result<Vec<_>, _>>()?,
        }),
        CoreRule::Any(rules) => Ok(RuleJson::Any {
            rules: rules
                .iter()
                .map(rule_to_json)
                .collect::<Result<Vec<_>, _>>()?,
        }),
        CoreRule::Weighted(entries) => {
            let mut converted = Vec::with_capacity(entries.len());
            for entry in entries {
                let weight = validate_weight(entry.weight, "weighted entry")?;
                converted.push(WeightedEntryJson {
                    rule: rule_to_json(&entry.rule)?,
                    weight,
                });
            }
            Ok(RuleJson::Weighted { entries: converted })
        }
        CoreRule::Threshold { threshold, rule } => {
            validate_rule_threshold(*threshold)?;
            Ok(RuleJson::Threshold {
                threshold: *threshold,
                rule: Box::new(rule_to_json(rule)?),
            })
        }
    }
}

impl Policy {
    /// Convert to the core policy, parsing and validating `rule_json` and the
    /// scalar fields. Returns [`FfiError::InvalidPolicy`] on any violation.
    pub fn to_core(&self) -> Result<CorePolicy, FfiError> {
        validate_policy_fields(&self.id, self.threshold, &self.fallbacks)
            .map_err(FfiError::InvalidPolicy)?;
        let rule_json: RuleJson = serde_json::from_str(&self.rule_json)
            .map_err(|error| FfiError::InvalidPolicy(format!("rule_json: {error}")))?;
        let rule = rule_from_json(rule_json)
            .map_err(|message| FfiError::InvalidPolicy(format!("rule_json: {message}")))?;
        let min_contributors = self
            .min_contributors
            .map(|value| {
                usize::try_from(value).map_err(|_| {
                    FfiError::InvalidPolicy(format!("min_contributors {value} is too large"))
                })
            })
            .transpose()?;
        Ok(CorePolicy {
            id: self.id.clone(),
            rule,
            threshold: self.threshold,
            fallbacks: self.fallbacks.clone(),
            min_contributors,
            // The FFI mirror does not yet expose a privacy profile; it always
            // resolves to the conservative `Minimal` default.
            privacy_profile: None,
            // The FFI mirror does not yet expose `require_distance_bounded`;
            // default `false` preserves the existing behavior.
            require_distance_bounded: false,
        })
    }

    /// Build an FFI policy from a core policy, serializing and validating the
    /// rule tree and scalar fields.
    pub fn from_core(policy: &CorePolicy) -> Result<Self, FfiError> {
        validate_policy_fields(&policy.id, policy.threshold, &policy.fallbacks)
            .map_err(FfiError::InvalidPolicy)?;
        let min_contributors = policy
            .min_contributors
            .map(|value| {
                u32::try_from(value).map_err(|_| {
                    FfiError::InvalidPolicy(format!("min_contributors {value} does not fit in u32"))
                })
            })
            .transpose()?;
        let rule = rule_to_json(&policy.rule).map_err(FfiError::InvalidPolicy)?;
        let rule_json = serde_json::to_string(&rule)
            .map_err(|error| FfiError::Serialization(error.to_string()))?;
        let mirror = Self {
            id: policy.id.clone(),
            rule_json,
            threshold: policy.threshold,
            fallbacks: policy.fallbacks.clone(),
            min_contributors,
        };
        mirror.to_core()?;
        Ok(mirror)
    }
}

/// Parse a whole-policy JSON document into a validated [`Policy`] mirror.
///
/// The stored `rule_json` is the compact, canonical serialization of the parsed
/// rule tree (independent of the whitespace/ordering in the input document).
pub(crate) fn parse_policy_document(input: &str) -> Result<Policy, FfiError> {
    let document: PolicyJson = serde_json::from_str(input)
        .map_err(|error| FfiError::InvalidPolicy(format!("invalid policy JSON: {error}")))?;
    validate_policy_fields(&document.id, document.threshold, &document.fallbacks)
        .map_err(FfiError::InvalidPolicy)?;
    // Validate the tree before re-encoding it so invalid weights/thresholds are
    // rejected even though the mirror itself only stores a string.
    let _ = rule_from_json(document.rule.clone())
        .map_err(|message| FfiError::InvalidPolicy(format!("rule: {message}")))?;
    let rule_json = serde_json::to_string(&document.rule)
        .map_err(|error| FfiError::Serialization(error.to_string()))?;
    let mirror = Policy {
        id: document.id,
        rule_json,
        threshold: document.threshold,
        fallbacks: document.fallbacks,
        min_contributors: document.min_contributors,
    };
    mirror.to_core()?;
    Ok(mirror)
}

/// Serialize a validated [`Policy`] mirror as a whole-policy JSON document.
pub(crate) fn format_policy_document(policy: &Policy) -> Result<String, FfiError> {
    let core = policy.to_core()?;
    let min_contributors = core
        .min_contributors
        .map(|value| {
            u32::try_from(value).map_err(|_| {
                FfiError::InvalidPolicy(format!("min_contributors {value} does not fit in u32"))
            })
        })
        .transpose()?;
    let document = PolicyJson {
        id: core.id.clone(),
        rule: rule_to_json(&core.rule).map_err(FfiError::InvalidPolicy)?,
        threshold: core.threshold,
        fallbacks: core.fallbacks.clone(),
        min_contributors,
    };
    serde_json::to_string(&document).map_err(|error| FfiError::Serialization(error.to_string()))
}
