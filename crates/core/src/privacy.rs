//! Privacy redaction of `PresenceEvidence.raw` before the payload is signed.
//!
//! The signed [`PresencePayload`] is a portable credential: a third-party
//! verifier that receives it can inspect every byte of `raw`. Privacy is a
//! property of **what goes into `raw` before signing**, so this module provides
//! a pure, policy-driven transform ([`redact_evidence`] / [`redact_contributions`])
//! keyed by `(provider_id, field)`.
//!
//! Redaction is **client-cooperative**: a modified client can re-insert PII and
//! sign it. A compliant client emits no PII in `Minimal`; hard enforcement
//! (server rejecting unknown `raw` keys) is a P2 follow-up.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::types::{EvaluationResult, PresenceEvidence};

/// Privacy profile attached to a [`crate::policy::Policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyProfile {
    /// Strip every field with no cryptographic purpose; keep only what a wired
    /// server re-verification hook needs + non-identifying summaries. DEFAULT.
    #[default]
    Minimal,
    /// Keep coarse/derived fields (ASN, distances, counters, scores) but still
    /// drop precise identifiers (IP, cell id, UID, peer id).
    Standard,
    /// Keep everything the provider emitted. Diagnostics only; never the default.
    Audit,
}

impl PrivacyProfile {
    fn rank(self) -> u8 {
        match self {
            PrivacyProfile::Minimal => 0,
            PrivacyProfile::Standard => 1,
            PrivacyProfile::Audit => 2,
        }
    }
}

/// Outcome of classifying a single `(provider_id, field)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldAction {
    Keep,
    Drop,
}

/// Resolve an `Option<PrivacyProfile>` to the effective profile (`None` →
/// [`PrivacyProfile::Minimal`]).
pub fn resolve_profile(profile: Option<PrivacyProfile>) -> PrivacyProfile {
    profile.unwrap_or(PrivacyProfile::Minimal)
}

/// Classify a single `(provider_id, field)` pair against a privacy profile.
///
/// This is the §2.1 redaction table as data: precise identifiers are dropped in
/// `Minimal`/`Standard`, coarse fields are dropped in `Minimal` only, and
/// hook-required cryptographic material is always kept.
pub fn field_action(provider_id: &str, field: &str, profile: PrivacyProfile) -> FieldAction {
    match (provider_id, field) {
        // Precise PII: kept only in Audit (the server sees the IP at the
        // transport layer anyway; cell/tag/peer ids have no hook).
        ("ip-net", "source_ip")
        | ("cellular", "serving_cell_id")
        | ("cellular", "serving_lac_tac")
        | ("nfc", "uid_hex")
        | ("uwb", "peer_id") => keep_from(profile, PrivacyProfile::Audit),

        // Coarse / biometric-adjacent: kept from Standard up.
        ("ip-net", "asn")
        | ("cv", "bbox")
        | ("cv", "liveness_score")
        | ("cv", "cosine_similarity")
        | ("cv", "vps_map_id") => keep_from(profile, PrivacyProfile::Standard),

        // Hook-required cryptographic material: always kept so the server can
        // re-verify (zk proof, attestation assertion/key, SDM MAC/counter).
        ("tee-attest", "key_id")
        | ("tee-attest", "assertion")
        | ("zk-location", "proof")
        | ("zk-location", "scheme")
        | ("zk-location", "vk_id")
        | ("zk-location", "nonce_hash")
        | ("zk-location", "polygon_hash")
        | ("nfc", "sdm_mac")
        | ("nfc", "read_counter")
        | ("nfc", "sdm_key_no") => FieldAction::Keep,

        // Non-identifying summaries (counts, booleans, distances, signal
        // levels, timing): always kept.
        _ => FieldAction::Keep,
    }
}

fn keep_from(profile: PrivacyProfile, minimum: PrivacyProfile) -> FieldAction {
    if profile.rank() >= minimum.rank() {
        FieldAction::Keep
    } else {
        FieldAction::Drop
    }
}

/// Clone `evidence` with `raw` filtered to the fields [`field_action`] keeps.
///
/// Only `raw` is touched; `confidence`, `kind`, `challenge_id`, `nonce`,
/// `collected_at` and `anti_spoof` are preserved, so the policy decision and
/// confidence are unaffected.
pub fn redact_evidence(evidence: &PresenceEvidence, profile: PrivacyProfile) -> PresenceEvidence {
    let mut redacted = evidence.clone();
    if let Some(raw) = &evidence.raw {
        let mut filtered = BTreeMap::new();
        for (field, value) in raw {
            if field_action(&evidence.provider_id, field, profile) == FieldAction::Keep {
                filtered.insert(field.clone(), value.clone());
            }
        }
        redacted.raw = Some(filtered);
    }
    redacted
}

/// Redact every contribution's evidence in place (see [`redact_evidence`]).
pub fn redact_contributions(result: &mut EvaluationResult, profile: PrivacyProfile) {
    for contribution in &mut result.contributions {
        if let Some(evidence) = &contribution.evidence {
            contribution.evidence = Some(redact_evidence(evidence, profile));
        }
    }
}
