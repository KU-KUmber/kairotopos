//! Core domain types for Kairotopos.
//!
//! These types are platform-agnostic: they describe the *semantics* of a
//! presence verification (challenges, evidence, decisions, payloads) without
//! referencing any hardware, OS, or runtime-specific API.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A single-use, unpredictable value binding a challenge to one verification.
pub type Nonce = String;
/// Stable identifier of a concrete challenge instance.
pub type ChallengeId = String;
/// Stable identifier of a presence provider plugin (e.g. `"qr-dynamic"`).
pub type ProviderId = String;
/// Monotonic Unix timestamp in milliseconds.
pub type TimestampMs = u64;

/// Semantic category of the evidence a provider produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Gnss,
    Ble,
    Wifi,
    Uwb,
    Nfc,
    Cellular,
    IpNet,
    Ultrasonic,
    Qr,
    Vlc,
    Cv,
    Imu,
    Baro,
    Ambient,
    P2pWitness,
    TeeAttest,
    Biometric,
    ZkLocation,
    /// Server-side network-location corroboration (e.g. CAMARA DLV). Produced
    /// by the server via a [`crate::evidence::CorroborationSource`], never by a
    /// client provider.
    NetworkLocation,
    Custom,
}

/// Final decision produced by the policy engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresenceDecision {
    Accepted,
    Rejected,
    Insufficient,
}

/// A geographic point using WGS84 coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GeoPoint {
    /// Latitude in decimal degrees (WGS84).
    pub latitude: f64,
    /// Longitude in decimal degrees (WGS84).
    pub longitude: f64,
}

/// Optional spatial hint attached to a challenge (e.g. a geofence).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GeoHint {
    /// Center point of the expected presence area.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub center: Option<GeoPoint>,
    /// Radius in meters around `center`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub radius_meters: Option<f64>,
    /// Optional polygon defining an irregular geofence (vertices in order).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub polygon: Option<Vec<GeoPoint>>,
}

/// A challenge issued by the verifier (backend) to the prover (client device).
///
/// The `nonce` and short time-to-live bind every verification to a specific,
/// fresh request and prevent replay of previously observed evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PresenceChallenge {
    pub id: ChallengeId,
    pub nonce: Nonce,
    pub issued_at: TimestampMs,
    pub expires_at: TimestampMs,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo: Option<GeoHint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, Value>>,
}

/// Anti-spoofing signals a provider MAY attach to its evidence.
///
/// These are **client hints**, computed by the untrusted device and carried for
/// audit. The authoritative server-side appraisal is performed by an
/// [`crate::EvidenceVerifier`] / the `ServerVerifier` (`kairotopos-verifier`),
/// which re-verifies the evidence and re-evaluates the policy; these flags are
/// never the basis of an accept on their own.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AntiSpoofSignals {
    /// OS-reported mock-location flag. A speed bump, not a control: root tooling
    /// can spoof this on Android and iOS has been reported unreliable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mock_location_detected: Option<bool>,
    /// A velocity/trajectory sanity check failed (teleportation). Not an
    /// anti-spoof signal by itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub velocity_anomaly: Option<bool>,
    /// A replayed or rebindable challenge-response was detected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay_detected: Option<bool>,
    /// A relay attack was detected/blocked (e.g. by secure ranging).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_detected: Option<bool>,
    /// Whether the measurement is cryptographically distance-bounded (e.g. a
    /// secure ranging session). `Some(false)` means the distance is a raw,
    /// relayable estimate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distance_bounded: Option<bool>,
    /// Whether the platform attestation was cryptographically verified. The
    /// client never verifies its own attestation, so this is `Some(false)`
    /// client-side; the server sets the authoritative verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_verified: Option<bool>,
    /// Whether the liveness / presentation-attack-detection (PAD) check passed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub liveness_passed: Option<bool>,
    /// Whether an injection attack (virtual camera / capture-pipeline tamper)
    /// was detected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub injection_detected: Option<bool>,
    /// Observed latency vs expected, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_delta_ms: Option<i64>,
}

/// A single provider's contribution to a verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PresenceEvidence {
    pub provider_id: ProviderId,
    pub kind: EvidenceKind,
    pub challenge_id: ChallengeId,
    pub nonce: Nonce,
    pub collected_at: TimestampMs,
    /// Provider-local confidence in `[0, 1]`.
    pub confidence: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<BTreeMap<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anti_spoof: Option<AntiSpoofSignals>,
}

/// A single weighted provider contribution inside an evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Contribution {
    pub provider_id: ProviderId,
    pub weight: f64,
    pub confidence: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<PresenceEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

/// Aggregated outcome of a policy evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluationResult {
    pub policy_id: String,
    pub decision: PresenceDecision,
    pub confidence: f64,
    pub threshold: f64,
    pub contributions: Vec<Contribution>,
    pub degraded: bool,
    pub reason: String,
}

/// Schema identifier for the current `PresencePayload` attestation format.
///
/// `v2` switched the signing-input canonicalization from `serde_json` field
/// order to RFC 8785 JCS (`serde_jcs`); signatures made under `v1` are not
/// valid under `v2` and vice versa.
pub const PAYLOAD_SCHEMA: &str = "kairotopos.attestation/v2";

/// The signable attestation produced by a verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PresencePayload {
    pub schema: String,
    pub challenge: PresenceChallenge,
    pub result: EvaluationResult,
    pub issued_at: TimestampMs,
    pub expires_at: TimestampMs,
}

/// A signed attestation, ready to transmit to a server verifier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedPresencePayload {
    pub payload: PresencePayload,
    pub algorithm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Signature over the canonical payload, base64url-encoded.
    pub signature: String,
}
