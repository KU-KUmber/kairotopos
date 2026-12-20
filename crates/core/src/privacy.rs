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
    /// Strip every field with no cryptographic purpose. **Default-deny**: keeps
    /// only what a wired server re-verification hook needs (hook-required
    /// material) plus an explicitly allow-listed set of non-identifying
    /// summaries ([`SAFE_SUMMARY_FIELDS`]); every other field — including ones
    /// a future provider adds without updating the table — is dropped. DEFAULT.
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
/// This is the §2.1 redaction table as data. `Minimal` is **default-deny**: a
/// field is kept only if it is hook-required cryptographic material (so the
/// server can re-verify) or is an explicitly allow-listed non-identifying
/// summary ([`SAFE_SUMMARY_FIELDS`]). Anything else — including fields a future
/// provider adds without updating this table — is dropped. `Standard` drops the
/// precise identifiers and keeps everything else; `Audit` keeps everything.
pub fn field_action(provider_id: &str, field: &str, profile: PrivacyProfile) -> FieldAction {
    if is_hook_required(provider_id, field) {
        return FieldAction::Keep;
    }
    if is_precise_identifier(provider_id, field) {
        return keep_from(profile, PrivacyProfile::Audit);
    }
    if is_coarse_field(provider_id, field) {
        return keep_from(profile, PrivacyProfile::Standard);
    }
    if SAFE_SUMMARY_FIELDS.contains(&field) {
        return FieldAction::Keep;
    }
    // Unknown field: default-deny under Minimal (a future provider must
    // classify new fields explicitly), kept from Standard up.
    match profile {
        PrivacyProfile::Minimal => FieldAction::Drop,
        PrivacyProfile::Standard | PrivacyProfile::Audit => FieldAction::Keep,
    }
}

/// Precise identifiers: kept only in `Audit` (the server sees the IP at the
/// transport layer anyway; cell/tag/peer ids have no hook). Precise
/// coordinate field names are treated as identifiers **regardless of the
/// provider id**, so no provider that starts emitting them can leak them under
/// `Minimal`/`Standard` without being noticed here.
fn is_precise_identifier(provider_id: &str, field: &str) -> bool {
    if matches!(
        field,
        "latitude" | "longitude" | "altitude_m" | "lat" | "lon"
    ) {
        return true;
    }
    matches!(
        (provider_id, field),
        ("ip-net", "source_ip")
            | ("cellular", "serving_cell_id")
            | ("cellular", "serving_lac_tac")
            | ("nfc", "uid_hex")
            | ("uwb", "peer_id")
            | ("uwb", "uwb_peer_id")
    )
}

/// Coarse / biometric-adjacent fields: dropped in `Minimal`, kept from
/// `Standard` up.
fn is_coarse_field(provider_id: &str, field: &str) -> bool {
    matches!(
        (provider_id, field),
        ("ip-net", "asn")
            | ("cv", "bbox")
            | ("cv", "liveness_score")
            | ("cv", "cosine_similarity")
            | ("cv", "vps_map_id")
            | ("cv", "vps_confidence")
            | ("cv", "vps_distance_m")
            | ("cv", "vps_orientation_quat")
            | ("cv", "vps_position")
    )
}

/// Hook-required cryptographic material: always kept so the server can
/// re-verify (zk proof, attestation assertion/key, SDM MAC/counter, the scanned
/// QR payload, the counted p2p witness proofs).
fn is_hook_required(provider_id: &str, field: &str) -> bool {
    matches!(
        (provider_id, field),
        ("tee-attest", "key_id")
            | ("tee-attest", "assertion")
            | ("zk-location", "proof")
            | ("zk-location", "scheme")
            | ("zk-location", "vk_id")
            | ("zk-location", "nonce_hash")
            | ("zk-location", "polygon_hash")
            | ("nfc", "sdm_mac")
            | ("nfc", "read_counter")
            | ("nfc", "sdm_key_no")
            | ("qr-dynamic", "qr_totp")
            | ("qr-dynamic", "qr_issued_at")
            | ("qr-dynamic", "qr_issuer")
            | ("qr-dynamic", "qr_v")
            | ("qr-dynamic", "qr_challenge_id")
            | ("qr-dynamic", "qr_nonce")
            | ("p2p-witness", "proofs")
    )
}

/// Allowlist of non-identifying summary fields (counts, booleans, distances,
/// signal levels, timings, reason codes) that `Minimal` keeps. Everything not
/// listed here (and not hook-required) is dropped under `Minimal`.
///
/// **Match is by field name only** (provider-agnostic), because many summaries
/// (`reason`, `distance_m`, `t_ms`, `signal_dbm`, …) are shared across
/// providers. This is the complete set of `raw` keys emitted by the bundled
/// providers; when a new provider field is added, audit this list — and do not
/// reuse one of these names for identifying data (it would be kept).
const SAFE_SUMMARY_FIELDS: &[&str] = &[
    "age_ms",
    "allowed_azimuth_max_deg",
    "allowed_azimuth_min_deg",
    "amplifier_detected",
    "azimuth_deg",
    "band_power",
    "capture_age_ms",
    "captured_at_ms",
    "constellation_count",
    "crc_valid",
    "datacenter_asn_detected",
    "decoded_nonce",
    "distance_m",
    "distance_stddev_m",
    "duplicate_proofs",
    "elevation_deg",
    "embedding_len",
    "exchange_failures",
    "frame_offset_samples",
    "hmac_keyed_check",
    "hmac_message_present",
    "hmac_verified",
    "injection_detected",
    "insufficient_samples",
    "is_datacenter_asn",
    "malformed_proofs",
    "max_ta_distance_m",
    "mean_cn0_dbhz",
    "measured_at_ms",
    "min_cosine_similarity",
    "min_liveness_score",
    "min_signal_dbm",
    "missing_asn",
    "ndef_nonce_matched",
    "ndef_nonce_required",
    "ndef_payload_present",
    "osnma_authenticated",
    "peers_discovered",
    "platform",
    "preamble_locked",
    "read_age_ms",
    "read_at_ms",
    "reason",
    "regional_rtt_exceeded",
    "rejected_bad_signature",
    "rejected_empty_device_id",
    "rejected_future",
    "rejected_stale",
    "rejected_untrusted_key",
    "rejection_reason",
    "relay_detected",
    "responses_received",
    "rtt_mean_ms",
    "rtt_sample_count",
    "rtt_spread_ms",
    "rtt_variance_exceeded",
    "sample_count",
    "sample_rate_hz",
    "session_token_present",
    "signal_dbm",
    "snr_db",
    "symbol_duration_ms",
    "t_ms",
    "ta_distance_m",
    "threshold_k",
    "timing_advance",
    "tone_frequency_hz",
    "valid_proofs",
];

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
        // SDM hook input: when an NFC read carries an SDM MAC, the server's
        // `SdmVerifier` needs the UID as well (the MAC covers `UID ‖ counter`).
        // `uid_hex` is precise PII elsewhere, so it is kept only in this case.
        let sdm_hook_input = evidence.provider_id == "nfc" && raw.contains_key("sdm_mac");
        let mut filtered = BTreeMap::new();
        for (field, value) in raw {
            let keep = field_action(&evidence.provider_id, field, profile) == FieldAction::Keep
                || (sdm_hook_input && field == "uid_hex");
            if keep {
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
