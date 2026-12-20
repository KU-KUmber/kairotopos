//! FFI-safe mirror types of the `kairotopos-core` domain and their conversions.
//!
//! Every record/enum in this module is a `uniffi::Record`/`uniffi::Enum`, so it
//! can cross the Swift/Kotlin boundary. The mirrors keep the core field names,
//! with two exceptions for values uniffi cannot map directly:
//!
//! * `PresenceChallenge::metadata` → [`PresenceChallenge::metadata_json`]
//!   (a JSON object string, or `None`).
//! * `PresenceEvidence::raw` → [`PresenceEvidence::raw_json`] (a JSON object
//!   string, or `None`).
//!
//! Each fallible mirror provides `to_core()` / `from_core()` conversions. The
//! conversions are the validation boundary for untrusted input: non-finite
//! floats, out-of-range coordinates, out-of-range confidences, invalid
//! polygons, and non-object JSON are rejected with an [`FfiError`] instead of
//! being handed to the core. `from_core()` runs the same validation before
//! returning, so a mirror can never smuggle a `NaN`/`inf` across the boundary.
//! The only exception is [`crate::GnssFix`], whose raw values are deliberately
//! passed through to `kairotopos-provider-gnss`; see that type's docs.

use std::collections::BTreeMap;

use kairotopos_core::types as core;
use serde_json::Value;

use crate::FfiError;

/// Minimum number of vertices we accept for a geofence polygon.
const MIN_POLYGON_VERTICES: usize = 3;

// ---------------------------------------------------------------------------
// Shared validation helpers
// ---------------------------------------------------------------------------

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Parse a JSON object string into a map, rejecting every other JSON shape.
///
/// `field` is used only in the error message. The map is a `BTreeMap`, so
/// re-serializing it yields deterministic, key-sorted JSON.
pub(crate) fn parse_json_object(
    input: &str,
    field: &str,
) -> Result<BTreeMap<String, Value>, String> {
    let value: Value = serde_json::from_str(input)
        .map_err(|error| format!("{field} must be a JSON object: {error}"))?;
    match value {
        Value::Object(map) => Ok(map.into_iter().collect()),
        other => Err(format!(
            "{field} must be a JSON object, got {}",
            json_type_name(&other)
        )),
    }
}

/// Parse the `metadata_json` string of a challenge into a core metadata map.
pub(crate) fn parse_metadata(input: &str) -> Result<BTreeMap<String, Value>, FfiError> {
    parse_json_object(input, "metadata").map_err(FfiError::InvalidMetadata)
}

fn serialize_json_map(map: &BTreeMap<String, Value>) -> Result<String, FfiError> {
    serde_json::to_string(map).map_err(|error| FfiError::Serialization(error.to_string()))
}

fn validate_unit_interval(field: &str, value: f64) -> Result<(), String> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(format!(
            "{field} must be finite and within [0, 1], got {value}"
        ));
    }
    Ok(())
}

/// Validate and convert a WGS84 point; error text is shared by several mirrors.
pub(crate) fn point_to_core(point: &GeoPoint) -> Result<core::GeoPoint, String> {
    if !point.latitude.is_finite() || !(-90.0..=90.0).contains(&point.latitude) {
        return Err(format!(
            "latitude must be finite and within [-90, 90], got {}",
            point.latitude
        ));
    }
    if !point.longitude.is_finite() || !(-180.0..=180.0).contains(&point.longitude) {
        return Err(format!(
            "longitude must be finite and within [-180, 180], got {}",
            point.longitude
        ));
    }
    Ok(core::GeoPoint {
        latitude: point.latitude,
        longitude: point.longitude,
    })
}

fn hint_to_core(hint: &GeoHint) -> Result<core::GeoHint, String> {
    let center = hint
        .center
        .as_ref()
        .map(|point| point_to_core(point).map_err(|message| format!("center: {message}")))
        .transpose()?;
    let radius_meters = match hint.radius_meters {
        Some(radius) if !radius.is_finite() || radius < 0.0 => {
            return Err(format!(
                "radius_meters must be finite and >= 0, got {radius}"
            ));
        }
        radius => radius,
    };
    let polygon = match &hint.polygon {
        Some(points) => {
            if points.len() < MIN_POLYGON_VERTICES {
                return Err(format!(
                    "polygon must have at least {MIN_POLYGON_VERTICES} vertices, got {}",
                    points.len()
                ));
            }
            let mut converted = Vec::with_capacity(points.len());
            for (index, point) in points.iter().enumerate() {
                converted.push(
                    point_to_core(point)
                        .map_err(|message| format!("polygon[{index}]: {message}"))?,
                );
            }
            Some(converted)
        }
        None => None,
    };
    Ok(core::GeoHint {
        center,
        radius_meters,
        polygon,
    })
}

// ---------------------------------------------------------------------------
// Geography
// ---------------------------------------------------------------------------

/// FFI mirror of `kairotopos_core::types::GeoPoint` (WGS84).
#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct GeoPoint {
    pub latitude: f64,
    pub longitude: f64,
}

impl GeoPoint {
    /// Convert to the core point, validating finiteness and WGS84 bounds.
    pub fn to_core(&self) -> Result<core::GeoPoint, FfiError> {
        point_to_core(self).map_err(FfiError::InvalidGeo)
    }

    /// Build an FFI point from a core point, validating the boundary invariant.
    pub fn from_core(point: &core::GeoPoint) -> Result<Self, FfiError> {
        let mirror = Self {
            latitude: point.latitude,
            longitude: point.longitude,
        };
        mirror.to_core()?;
        Ok(mirror)
    }
}

/// FFI mirror of `kairotopos_core::types::GeoHint` (optional geofence).
#[derive(Debug, Clone, Default, PartialEq, uniffi::Record)]
pub struct GeoHint {
    pub center: Option<GeoPoint>,
    pub radius_meters: Option<f64>,
    pub polygon: Option<Vec<GeoPoint>>,
}

impl GeoHint {
    /// Convert to the core hint, validating coordinates, radius, and polygon.
    pub fn to_core(&self) -> Result<core::GeoHint, FfiError> {
        hint_to_core(self).map_err(FfiError::InvalidGeo)
    }

    /// Build an FFI hint from a core hint, validating the boundary invariant.
    pub fn from_core(hint: &core::GeoHint) -> Result<Self, FfiError> {
        let center = hint.center.as_ref().map(GeoPoint::from_core).transpose()?;
        let mirror = Self {
            center,
            radius_meters: hint.radius_meters,
            polygon: hint
                .polygon
                .as_ref()
                .map(|points| points.iter().map(GeoPoint::from_core).collect())
                .transpose()?,
        };
        mirror.to_core()?;
        Ok(mirror)
    }
}

// ---------------------------------------------------------------------------
// Challenge
// ---------------------------------------------------------------------------

/// FFI mirror of `kairotopos_core::types::PresenceChallenge`.
///
/// `metadata_json` is the JSON object string for the core's
/// `BTreeMap<String, Value>` metadata (`None` when absent). `geo` is optional.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct PresenceChallenge {
    pub id: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub audience: Option<String>,
    pub geo: Option<GeoHint>,
    /// JSON object string, e.g. `{"kiosk":"A-12","attempt":2}`.
    pub metadata_json: Option<String>,
}

impl PresenceChallenge {
    /// Convert to the core challenge.
    ///
    /// Validates structural invariants (non-empty id/nonce, geo bounds, JSON
    /// metadata shape). Freshness/nonce-length/expiry rules are applied by
    /// [`crate::validate_challenge`] and [`crate::create_payload`], mirroring
    /// `kairotopos_core::validate_challenge`.
    pub fn to_core(&self) -> Result<core::PresenceChallenge, FfiError> {
        if self.id.is_empty() {
            return Err(FfiError::InvalidChallenge(
                "id must not be empty".to_string(),
            ));
        }
        if self.nonce.is_empty() {
            return Err(FfiError::InvalidChallenge(
                "nonce must not be empty".to_string(),
            ));
        }
        let geo = self
            .geo
            .as_ref()
            .map(|hint| {
                hint_to_core(hint)
                    .map_err(|message| FfiError::InvalidGeo(format!("challenge.geo: {message}")))
            })
            .transpose()?;
        let metadata = self
            .metadata_json
            .as_deref()
            .map(parse_metadata)
            .transpose()?;
        Ok(core::PresenceChallenge {
            id: self.id.clone(),
            nonce: self.nonce.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            audience: self.audience.clone(),
            geo,
            metadata,
        })
    }

    /// Build an FFI challenge from a core challenge, validating the boundary.
    pub fn from_core(challenge: &core::PresenceChallenge) -> Result<Self, FfiError> {
        let geo = challenge.geo.as_ref().map(GeoHint::from_core).transpose()?;
        let metadata_json = challenge
            .metadata
            .as_ref()
            .map(serialize_json_map)
            .transpose()?;
        let mirror = Self {
            id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            issued_at: challenge.issued_at,
            expires_at: challenge.expires_at,
            audience: challenge.audience.clone(),
            geo,
            metadata_json,
        };
        mirror.to_core()?;
        Ok(mirror)
    }
}

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

/// FFI mirror of `kairotopos_core::types::EvidenceKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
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
    NetworkLocation,
    Custom,
}

impl From<EvidenceKind> for core::EvidenceKind {
    fn from(kind: EvidenceKind) -> Self {
        match kind {
            EvidenceKind::Gnss => Self::Gnss,
            EvidenceKind::Ble => Self::Ble,
            EvidenceKind::Wifi => Self::Wifi,
            EvidenceKind::Uwb => Self::Uwb,
            EvidenceKind::Nfc => Self::Nfc,
            EvidenceKind::Cellular => Self::Cellular,
            EvidenceKind::IpNet => Self::IpNet,
            EvidenceKind::Ultrasonic => Self::Ultrasonic,
            EvidenceKind::Qr => Self::Qr,
            EvidenceKind::Vlc => Self::Vlc,
            EvidenceKind::Cv => Self::Cv,
            EvidenceKind::Imu => Self::Imu,
            EvidenceKind::Baro => Self::Baro,
            EvidenceKind::Ambient => Self::Ambient,
            EvidenceKind::P2pWitness => Self::P2pWitness,
            EvidenceKind::TeeAttest => Self::TeeAttest,
            EvidenceKind::Biometric => Self::Biometric,
            EvidenceKind::ZkLocation => Self::ZkLocation,
            EvidenceKind::NetworkLocation => Self::NetworkLocation,
            EvidenceKind::Custom => Self::Custom,
        }
    }
}

impl From<core::EvidenceKind> for EvidenceKind {
    fn from(kind: core::EvidenceKind) -> Self {
        match kind {
            core::EvidenceKind::Gnss => Self::Gnss,
            core::EvidenceKind::Ble => Self::Ble,
            core::EvidenceKind::Wifi => Self::Wifi,
            core::EvidenceKind::Uwb => Self::Uwb,
            core::EvidenceKind::Nfc => Self::Nfc,
            core::EvidenceKind::Cellular => Self::Cellular,
            core::EvidenceKind::IpNet => Self::IpNet,
            core::EvidenceKind::Ultrasonic => Self::Ultrasonic,
            core::EvidenceKind::Qr => Self::Qr,
            core::EvidenceKind::Vlc => Self::Vlc,
            core::EvidenceKind::Cv => Self::Cv,
            core::EvidenceKind::Imu => Self::Imu,
            core::EvidenceKind::Baro => Self::Baro,
            core::EvidenceKind::Ambient => Self::Ambient,
            core::EvidenceKind::P2pWitness => Self::P2pWitness,
            core::EvidenceKind::TeeAttest => Self::TeeAttest,
            core::EvidenceKind::Biometric => Self::Biometric,
            core::EvidenceKind::ZkLocation => Self::ZkLocation,
            core::EvidenceKind::NetworkLocation => Self::NetworkLocation,
            core::EvidenceKind::Custom => Self::Custom,
        }
    }
}

/// FFI mirror of `kairotopos_core::types::PresenceDecision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum PresenceDecision {
    Accepted,
    Rejected,
    Insufficient,
}

impl From<PresenceDecision> for core::PresenceDecision {
    fn from(decision: PresenceDecision) -> Self {
        match decision {
            PresenceDecision::Accepted => Self::Accepted,
            PresenceDecision::Rejected => Self::Rejected,
            PresenceDecision::Insufficient => Self::Insufficient,
        }
    }
}

impl From<core::PresenceDecision> for PresenceDecision {
    fn from(decision: core::PresenceDecision) -> Self {
        match decision {
            core::PresenceDecision::Accepted => Self::Accepted,
            core::PresenceDecision::Rejected => Self::Rejected,
            core::PresenceDecision::Insufficient => Self::Insufficient,
        }
    }
}

// ---------------------------------------------------------------------------
// Evidence
// ---------------------------------------------------------------------------

/// FFI mirror of `kairotopos_core::types::AntiSpoofSignals`.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct AntiSpoofSignals {
    pub mock_location_detected: Option<bool>,
    pub velocity_anomaly: Option<bool>,
    pub replay_detected: Option<bool>,
    pub relay_detected: Option<bool>,
    pub distance_bounded: Option<bool>,
    pub attestation_verified: Option<bool>,
    pub liveness_passed: Option<bool>,
    pub injection_detected: Option<bool>,
    pub timestamp_delta_ms: Option<i64>,
}

impl AntiSpoofSignals {
    /// Convert to the core signals (lossless, all fields are plain scalars).
    pub fn to_core(&self) -> core::AntiSpoofSignals {
        core::AntiSpoofSignals {
            mock_location_detected: self.mock_location_detected,
            velocity_anomaly: self.velocity_anomaly,
            replay_detected: self.replay_detected,
            relay_detected: self.relay_detected,
            distance_bounded: self.distance_bounded,
            attestation_verified: self.attestation_verified,
            liveness_passed: self.liveness_passed,
            injection_detected: self.injection_detected,
            timestamp_delta_ms: self.timestamp_delta_ms,
        }
    }

    /// Build FFI signals from core signals (lossless).
    pub fn from_core(signals: &core::AntiSpoofSignals) -> Self {
        Self {
            mock_location_detected: signals.mock_location_detected,
            velocity_anomaly: signals.velocity_anomaly,
            replay_detected: signals.replay_detected,
            relay_detected: signals.relay_detected,
            distance_bounded: signals.distance_bounded,
            attestation_verified: signals.attestation_verified,
            liveness_passed: signals.liveness_passed,
            injection_detected: signals.injection_detected,
            timestamp_delta_ms: signals.timestamp_delta_ms,
        }
    }
}

impl From<AntiSpoofSignals> for core::AntiSpoofSignals {
    fn from(signals: AntiSpoofSignals) -> Self {
        signals.to_core()
    }
}

impl From<core::AntiSpoofSignals> for AntiSpoofSignals {
    fn from(signals: core::AntiSpoofSignals) -> Self {
        Self::from_core(&signals)
    }
}

/// FFI mirror of `kairotopos_core::types::PresenceEvidence`.
///
/// `raw_json` is the JSON object string for the core's extensible raw map.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct PresenceEvidence {
    pub provider_id: String,
    pub kind: EvidenceKind,
    pub challenge_id: String,
    pub nonce: String,
    pub collected_at: u64,
    /// Provider-local confidence in `[0, 1]`.
    pub confidence: f64,
    /// JSON object string with provider-specific raw data.
    pub raw_json: Option<String>,
    pub anti_spoof: Option<AntiSpoofSignals>,
}

impl PresenceEvidence {
    /// Convert to the core evidence, validating ids, confidence, and raw JSON.
    ///
    /// `confidence` must be finite and within `[0, 1]`; out-of-range values are
    /// rejected rather than clamped so a caller cannot silently emit a
    /// malformed attestation. (The policy engine still clamps defensively.)
    pub fn to_core(&self) -> Result<core::PresenceEvidence, FfiError> {
        if self.provider_id.is_empty() {
            return Err(FfiError::InvalidEvidence(
                "provider_id must not be empty".to_string(),
            ));
        }
        if self.challenge_id.is_empty() {
            return Err(FfiError::InvalidEvidence(
                "challenge_id must not be empty".to_string(),
            ));
        }
        if self.nonce.is_empty() {
            return Err(FfiError::InvalidEvidence(
                "nonce must not be empty".to_string(),
            ));
        }
        validate_unit_interval("confidence", self.confidence).map_err(FfiError::InvalidEvidence)?;
        let raw = self
            .raw_json
            .as_deref()
            .map(|json| parse_json_object(json, "raw_json").map_err(FfiError::InvalidEvidence))
            .transpose()?;
        Ok(core::PresenceEvidence {
            provider_id: self.provider_id.clone(),
            kind: self.kind.into(),
            challenge_id: self.challenge_id.clone(),
            nonce: self.nonce.clone(),
            collected_at: self.collected_at,
            confidence: self.confidence,
            raw,
            anti_spoof: self.anti_spoof.as_ref().map(AntiSpoofSignals::to_core),
        })
    }

    /// Build an FFI evidence record from core evidence, validating the boundary.
    pub fn from_core(evidence: &core::PresenceEvidence) -> Result<Self, FfiError> {
        let raw_json = evidence.raw.as_ref().map(serialize_json_map).transpose()?;
        let mirror = Self {
            provider_id: evidence.provider_id.clone(),
            kind: evidence.kind.into(),
            challenge_id: evidence.challenge_id.clone(),
            nonce: evidence.nonce.clone(),
            collected_at: evidence.collected_at,
            confidence: evidence.confidence,
            raw_json,
            anti_spoof: evidence
                .anti_spoof
                .as_ref()
                .map(AntiSpoofSignals::from_core),
        };
        mirror.to_core()?;
        Ok(mirror)
    }
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

/// FFI mirror of `kairotopos_core::types::Contribution`.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Contribution {
    pub provider_id: String,
    pub weight: f64,
    pub confidence: f64,
    pub evidence: Option<PresenceEvidence>,
    pub skipped_reason: Option<String>,
}

impl Contribution {
    /// Convert to the core contribution, validating weight, confidence, and evidence.
    pub fn to_core(&self) -> Result<core::Contribution, FfiError> {
        if self.provider_id.is_empty() {
            return Err(FfiError::InvalidEvaluation(
                "contribution provider_id must not be empty".to_string(),
            ));
        }
        if !self.weight.is_finite() || self.weight < 0.0 {
            return Err(FfiError::InvalidEvaluation(format!(
                "contribution weight must be finite and >= 0, got {}",
                self.weight
            )));
        }
        validate_unit_interval("contribution confidence", self.confidence)
            .map_err(FfiError::InvalidEvaluation)?;
        let evidence = self
            .evidence
            .as_ref()
            .map(PresenceEvidence::to_core)
            .transpose()?;
        Ok(core::Contribution {
            provider_id: self.provider_id.clone(),
            weight: self.weight,
            confidence: self.confidence,
            evidence,
            skipped_reason: self.skipped_reason.clone(),
        })
    }

    /// Build an FFI contribution from a core contribution, validating the boundary.
    pub fn from_core(contribution: &core::Contribution) -> Result<Self, FfiError> {
        let evidence = contribution
            .evidence
            .as_ref()
            .map(PresenceEvidence::from_core)
            .transpose()?;
        let mirror = Self {
            provider_id: contribution.provider_id.clone(),
            weight: contribution.weight,
            confidence: contribution.confidence,
            evidence,
            skipped_reason: contribution.skipped_reason.clone(),
        };
        mirror.to_core()?;
        Ok(mirror)
    }
}

/// FFI mirror of `kairotopos_core::types::EvaluationResult`.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct EvaluationResult {
    pub policy_id: String,
    pub decision: PresenceDecision,
    pub confidence: f64,
    pub threshold: f64,
    pub contributions: Vec<Contribution>,
    pub degraded: bool,
    pub reason: String,
}

impl EvaluationResult {
    /// Convert to the core result, validating confidence, threshold, and contributions.
    pub fn to_core(&self) -> Result<core::EvaluationResult, FfiError> {
        if self.policy_id.is_empty() {
            return Err(FfiError::InvalidEvaluation(
                "policy_id must not be empty".to_string(),
            ));
        }
        validate_unit_interval("confidence", self.confidence)
            .map_err(FfiError::InvalidEvaluation)?;
        validate_unit_interval("threshold", self.threshold).map_err(FfiError::InvalidEvaluation)?;
        let contributions = self
            .contributions
            .iter()
            .map(Contribution::to_core)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(core::EvaluationResult {
            policy_id: self.policy_id.clone(),
            decision: self.decision.into(),
            confidence: self.confidence,
            threshold: self.threshold,
            contributions,
            degraded: self.degraded,
            reason: self.reason.clone(),
        })
    }

    /// Build an FFI result from a core result, validating the boundary.
    pub fn from_core(result: &core::EvaluationResult) -> Result<Self, FfiError> {
        let contributions = result
            .contributions
            .iter()
            .map(Contribution::from_core)
            .collect::<Result<Vec<_>, _>>()?;
        let mirror = Self {
            policy_id: result.policy_id.clone(),
            decision: result.decision.into(),
            confidence: result.confidence,
            threshold: result.threshold,
            contributions,
            degraded: result.degraded,
            reason: result.reason.clone(),
        };
        mirror.to_core()?;
        Ok(mirror)
    }
}

// ---------------------------------------------------------------------------
// Payloads
// ---------------------------------------------------------------------------

/// FFI mirror of `kairotopos_core::types::PresencePayload`.
///
/// Produced by [`crate::create_payload`] (or built manually and passed to
/// [`crate::sign_payload`]).
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct PresencePayload {
    pub schema: String,
    pub challenge: PresenceChallenge,
    pub result: EvaluationResult,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl PresencePayload {
    /// Convert to the core payload, validating the schema and nested values.
    pub fn to_core(&self) -> Result<core::PresencePayload, FfiError> {
        if self.schema.is_empty() {
            return Err(FfiError::InvalidPayload(
                "schema must not be empty".to_string(),
            ));
        }
        Ok(core::PresencePayload {
            schema: self.schema.clone(),
            challenge: self.challenge.to_core()?,
            result: self.result.to_core()?,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        })
    }

    /// Build an FFI payload from a core payload, validating the boundary.
    pub fn from_core(payload: &core::PresencePayload) -> Result<Self, FfiError> {
        let mirror = Self {
            schema: payload.schema.clone(),
            challenge: PresenceChallenge::from_core(&payload.challenge)?,
            result: EvaluationResult::from_core(&payload.result)?,
            issued_at: payload.issued_at,
            expires_at: payload.expires_at,
        };
        mirror.to_core()?;
        Ok(mirror)
    }
}

/// FFI mirror of `kairotopos_core::types::SignedPresencePayload`.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct SignedPresencePayload {
    pub payload: PresencePayload,
    pub algorithm: String,
    pub key_id: Option<String>,
    /// Signature over the canonical payload, base64url-encoded (no padding).
    pub signature: String,
}

impl SignedPresencePayload {
    /// Convert to the core envelope, validating the nested payload and envelope fields.
    pub fn to_core(&self) -> Result<core::SignedPresencePayload, FfiError> {
        if self.algorithm.is_empty() {
            return Err(FfiError::InvalidPayload(
                "algorithm must not be empty".to_string(),
            ));
        }
        if self.signature.is_empty() {
            return Err(FfiError::InvalidPayload(
                "signature must not be empty".to_string(),
            ));
        }
        Ok(core::SignedPresencePayload {
            payload: self.payload.to_core()?,
            algorithm: self.algorithm.clone(),
            key_id: self.key_id.clone(),
            signature: self.signature.clone(),
        })
    }

    /// Build an FFI envelope from a core envelope, validating the boundary.
    pub fn from_core(envelope: &core::SignedPresencePayload) -> Result<Self, FfiError> {
        let mirror = Self {
            payload: PresencePayload::from_core(&envelope.payload)?,
            algorithm: envelope.algorithm.clone(),
            key_id: envelope.key_id.clone(),
            signature: envelope.signature.clone(),
        };
        mirror.to_core()?;
        Ok(mirror)
    }
}

// ---------------------------------------------------------------------------
// Signing keys
// ---------------------------------------------------------------------------

/// A fresh Ed25519 keypair returned by [`crate::generate_signing_keypair`].
///
/// `secret_key` is a 32-byte seed and must be stored in platform secure
/// storage; `public_key` is the 32-byte verifying key to hand to the server.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SigningKeypair {
    pub secret_key: Vec<u8>,
    pub public_key: Vec<u8>,
}
