//! The presence provider, its witness source and its configuration.
//!
//! Follows the canonical `*Source` pattern of `provider-gnss`:
//!
//! - [`ZkLocationSource`] is the seam implemented by the native/FFI layer; it
//!   returns the device's claimed location (the **private witness**) plus
//!   availability/permission reports.
//! - [`ZkLocationPresenceProvider`] validates the challenge polygon, applies the
//!   GNSS-style honesty pre-filter (mock flag, horizontal accuracy), proves
//!   membership and emits `PresenceEvidence` with the proof in `raw`.
//!
//! # Confidence cap
//!
//! A ZK proof hides the coordinate but does **not** make it honest: the prover
//! can invent any point inside the polygon. The witness is self-asserted, so
//! `base_confidence` is capped at [`MAX_BASE_CONFIDENCE`] (`0.45`) — below the
//! policy engine's default `0.5` threshold — and zk-location must be fused
//! with a challenge-response modality in a `Policy`.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, GeoPoint, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;

use crate::binding::challenge_binding_hash;
use crate::polygon::{quantize_polygon, MAX_COORDINATE_SCALE, MAX_POLYGON_VERTICES};
use crate::proof::{validate_vk_id, ZkCircuitParams, ZkProver};

/// Stable provider id, referenced by `Rule::provider("zk-location")`.
pub const PROVIDER_ID: &str = "zk-location";

/// Default circuit / verifying-key version.
pub const DEFAULT_VK_ID: &str = "zk-loc-v1";

/// Hard ceiling on the configured `base_confidence`.
///
/// The witness location is still self-declared (a prover may fabricate any
/// point inside the geofence), so a zk-location proof must never reach the
/// policy engine's default `0.5` threshold on its own. This follows the
/// wave-2 hardening rule for self-asserted factors.
pub const MAX_BASE_CONFIDENCE: f64 = 0.45;

/// Default horizontal-accuracy bound for the witness pre-filter (metres).
pub const DEFAULT_MAX_HORIZONTAL_ACCURACY_M: f64 = 50.0;

/// The prover's private witness: the claimed point plus anti-spoof metadata
/// from the underlying location source.
///
/// FFI-mappable field types only.
#[derive(Debug, Clone, PartialEq)]
pub struct ZkLocationWitness {
    /// The claimed location (secret witness; never leaves the device).
    pub point: GeoPoint,
    /// OS-reported mock-location flag. A mocked witness is never proved.
    pub is_mocked: bool,
    /// Optional horizontal accuracy (68% CEP) in metres; must be finite and
    /// ≥ 0. When present it must not exceed the configured bound.
    pub horizontal_accuracy_m: Option<f64>,
}

/// The location abstraction the native/FFI layer implements.
///
/// Typically a thin adapter over the existing GNSS source: `honest_location`
/// delegates to the GNSS fix and `witness` also forwards its `is_mocked` flag
/// and `horizontal_accuracy_m`.
pub trait ZkLocationSource: Send + Sync {
    /// Whether the underlying location sensor is usable right now.
    fn check_availability(&self) -> AvailabilityReport;
    /// Request the OS permissions needed for the location sensor.
    fn request_permissions(&self) -> PermissionReport;
    /// The claimed point (private witness). Typically delegated to a GNSS source.
    fn honest_location(&self) -> Result<GeoPoint>;
    /// Full witness including anti-spoof metadata.
    ///
    /// The default implementation wraps [`ZkLocationSource::honest_location`]
    /// with `is_mocked: false` and no accuracy bound; adapters that can report
    /// a mock flag or accuracy **should** override it so the provider's
    /// pre-filter can reject mocked witnesses.
    fn witness(&self) -> Result<ZkLocationWitness> {
        Ok(ZkLocationWitness {
            point: self.honest_location()?,
            is_mocked: false,
            horizontal_accuracy_m: None,
        })
    }
}

/// Tunable settings for [`ZkLocationPresenceProvider`].
#[derive(Debug, Clone)]
pub struct ZkLocationProviderConfig {
    /// Fixed-point grid resolution in grid units per metre (`100` = cm).
    /// Must be within `1..=1_000_000` and match the proving key's circuit.
    pub coordinate_scale: u32,
    /// Circuit size cap: polygons with more vertices are rejected fail-closed.
    /// Must be within `3..=64`; the fixed circuit always has 64 table slots.
    pub max_polygon_vertices: usize,
    /// Confidence emitted for a valid proof. Must be finite and within
    /// `[0.0, 0.45]` (the witness is self-asserted; see [`MAX_BASE_CONFIDENCE`]).
    /// Default: `0.45`.
    pub base_confidence: f64,
    /// Circuit version → verifying key, e.g. `"zk-loc-v1"`.
    pub vk_id: String,
    /// Reserved hint for MSM parallelism (mobile = 1). Must be ≥ 1.
    ///
    /// Currently informational only: the default `ark-groth16` `parallel`
    /// feature parallelises multi-scalar multiplications with rayon's global
    /// pool, which sizes itself from the available CPUs.
    pub prover_threads: usize,
    /// Reject witnesses whose reported horizontal accuracy exceeds this (m).
    /// Must be finite and > 0. Default: 50 m.
    pub max_horizontal_accuracy_m: f64,
}

impl Default for ZkLocationProviderConfig {
    fn default() -> Self {
        Self {
            coordinate_scale: 100,
            max_polygon_vertices: MAX_POLYGON_VERTICES,
            base_confidence: MAX_BASE_CONFIDENCE,
            vk_id: DEFAULT_VK_ID.to_string(),
            prover_threads: 1,
            max_horizontal_accuracy_m: DEFAULT_MAX_HORIZONTAL_ACCURACY_M,
        }
    }
}

impl ZkLocationProviderConfig {
    /// Validate every field.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs. Note that
    /// `base_confidence` above [`MAX_BASE_CONFIDENCE`] is rejected: a
    /// self-asserted witness must not alone cross the default 0.5 threshold.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.coordinate_scale == 0 || self.coordinate_scale > MAX_COORDINATE_SCALE {
            return Err(format!(
                "coordinate_scale must be within 1..={MAX_COORDINATE_SCALE}, got {}",
                self.coordinate_scale
            ));
        }
        if !(3..=MAX_POLYGON_VERTICES).contains(&self.max_polygon_vertices) {
            return Err(format!(
                "max_polygon_vertices must be within 3..={MAX_POLYGON_VERTICES}, got {}",
                self.max_polygon_vertices
            ));
        }
        if !self.base_confidence.is_finite()
            || !(0.0..=MAX_BASE_CONFIDENCE).contains(&self.base_confidence)
        {
            return Err(format!(
                "base_confidence must be finite and within [0.0, {MAX_BASE_CONFIDENCE}], got {}",
                self.base_confidence
            ));
        }
        validate_vk_id(&self.vk_id)?;
        if self.prover_threads == 0 {
            return Err("prover_threads must be at least 1".to_string());
        }
        if !self.max_horizontal_accuracy_m.is_finite() || self.max_horizontal_accuracy_m <= 0.0 {
            return Err(format!(
                "max_horizontal_accuracy_m must be finite and > 0, got {}",
                self.max_horizontal_accuracy_m
            ));
        }
        Ok(())
    }

    /// Return a copy with any invalid field replaced by its default (or
    /// clamped to the safe range for `base_confidence`).
    ///
    /// This guarantees the provider can never emit a confidence above
    /// [`MAX_BASE_CONFIDENCE`] or use a degenerate scale/cap even when a
    /// caller builds a config by hand and skips [`validate`](Self::validate).
    pub fn sanitized(&self) -> Self {
        let defaults = Self::default();
        Self {
            coordinate_scale: if (1..=MAX_COORDINATE_SCALE).contains(&self.coordinate_scale) {
                self.coordinate_scale
            } else {
                defaults.coordinate_scale
            },
            max_polygon_vertices: if (3..=MAX_POLYGON_VERTICES).contains(&self.max_polygon_vertices)
            {
                self.max_polygon_vertices
            } else {
                defaults.max_polygon_vertices
            },
            base_confidence: if self.base_confidence.is_finite() {
                self.base_confidence.clamp(0.0, MAX_BASE_CONFIDENCE)
            } else {
                defaults.base_confidence
            },
            vk_id: if validate_vk_id(&self.vk_id).is_ok() {
                self.vk_id.clone()
            } else {
                defaults.vk_id
            },
            prover_threads: if self.prover_threads >= 1 {
                self.prover_threads
            } else {
                defaults.prover_threads
            },
            max_horizontal_accuracy_m: if self.max_horizontal_accuracy_m.is_finite()
                && self.max_horizontal_accuracy_m > 0.0
            {
                self.max_horizontal_accuracy_m
            } else {
                defaults.max_horizontal_accuracy_m
            },
        }
    }
}

/// zk-location presence provider (prover side).
pub struct ZkLocationPresenceProvider {
    source: Arc<dyn ZkLocationSource>,
    prover: ZkProver,
    config: ZkLocationProviderConfig,
    now_ms: Option<u64>,
}

impl ZkLocationPresenceProvider {
    /// Create a provider from a witness source and a proving key.
    ///
    /// The config starts from [`ZkLocationProviderConfig::default`] and is
    /// aligned with the prover's circuit parameters (the key pins the circuit).
    pub fn new(source: Arc<dyn ZkLocationSource>, prover: ZkProver) -> Self {
        let mut provider = Self {
            source,
            prover,
            config: ZkLocationProviderConfig::default(),
            now_ms: None,
        };
        provider.align_config();
        provider
    }

    /// Replace the configuration.
    ///
    /// Invalid fields are replaced by defaults (see
    /// [`ZkLocationProviderConfig::sanitized`]); the circuit-shaping fields
    /// (`coordinate_scale`, `vk_id`, and the vertex cap beyond the prover's
    /// own cap) are aligned to the proving key, because a proof is only valid
    /// for the circuit it was set up for. Use
    /// [`ZkLocationProviderConfig::validate`] first to reject a bad config
    /// explicitly.
    pub fn with_config(mut self, config: ZkLocationProviderConfig) -> Self {
        self.config = config.sanitized();
        self.align_config();
        self
    }

    /// Override the current time for deterministic tests.
    pub fn with_now_ms(mut self, now_ms: u64) -> Self {
        self.now_ms = Some(now_ms);
        self
    }

    /// The effective (sanitized, circuit-aligned) configuration.
    pub fn config(&self) -> &ZkLocationProviderConfig {
        &self.config
    }

    /// The proving key used by this provider.
    pub fn prover(&self) -> &ZkProver {
        &self.prover
    }

    /// The circuit parameters pinned by the proving key.
    pub fn circuit_params(&self) -> ZkCircuitParams {
        self.prover.params().clone()
    }

    /// Align the circuit-shaping config fields with the proving key.
    fn align_config(&mut self) {
        let params = self.prover.params();
        self.config.coordinate_scale = params.coordinate_scale;
        self.config.vk_id = self.prover.vk_id().to_string();
        // A configured vertex cap may be stricter than the circuit cap, never looser.
        self.config.max_polygon_vertices = self
            .config
            .max_polygon_vertices
            .min(params.max_polygon_vertices);
    }

    fn now(&self) -> Result<u64> {
        match self.now_ms {
            Some(ms) => Ok(ms),
            None => system_time_ms(),
        }
    }

    fn evidence(
        &self,
        challenge: &PresenceChallenge,
        collected_at: u64,
        confidence: f64,
        raw: Option<BTreeMap<String, Value>>,
        anti_spoof: Option<AntiSpoofSignals>,
    ) -> PresenceEvidence {
        PresenceEvidence {
            provider_id: self.id(),
            kind: EvidenceKind::ZkLocation,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            // Defense in depth: never emit more than the self-asserted cap.
            confidence: confidence.clamp(0.0, MAX_BASE_CONFIDENCE),
            raw,
            anti_spoof,
        }
    }
}

/// Whether a claimed point is a structurally valid WGS84 coordinate.
fn coordinates_valid(point: &GeoPoint) -> bool {
    point.latitude.is_finite()
        && point.longitude.is_finite()
        && (-90.0..=90.0).contains(&point.latitude)
        && (-180.0..=180.0).contains(&point.longitude)
}

impl PresenceProvider for ZkLocationPresenceProvider {
    fn id(&self) -> ProviderId {
        PROVIDER_ID.to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    /// Produce zk-location evidence for `challenge`.
    ///
    /// Fixed check order (structural → polygon → witness → mock flag →
    /// accuracy → membership → prove). A **legitimate** rejection (invalid
    /// polygon, witness outside the polygon / grid) is `Ok(evidence {
    /// confidence: 0.0, raw: Some({ "rejection_reason": .. }) })`. `Err` is
    /// reserved for an operational failure: the source's own read, or a
    /// proving/serialization failure inside [`ZkProver::prove`].
    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;

        // 1. A polygon is mandatory for the statement. Missing polygon ⇒ fail closed.
        let Some(polygon) = challenge
            .geo
            .as_ref()
            .and_then(|geo| geo.polygon.as_deref())
            .filter(|polygon| !polygon.is_empty())
        else {
            return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
        };

        // 2. Configured vertex cap (the prover re-validates with the same cap).
        if polygon.len() > self.config.max_polygon_vertices {
            return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
        }

        // 3. Read the private witness. A source error is operational and propagates.
        let witness = self.source.witness()?;
        let point = witness.point;

        // 4. Structural sanity.
        if !coordinates_valid(&point) {
            return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
        }

        // 5. OS-reported mock location — reject before any proving work.
        if witness.is_mocked {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                None,
                Some(AntiSpoofSignals {
                    mock_location_detected: Some(true),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }

        // 6. Optional horizontal-accuracy bound (GNSS-style quality pre-filter).
        if let Some(accuracy) = witness.horizontal_accuracy_m {
            if !accuracy.is_finite()
                || accuracy < 0.0
                || accuracy > self.config.max_horizontal_accuracy_m
            {
                return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
            }
        }

        // 7. Membership pre-flight: validate/quantize the polygon and check the
        //    witness is inside. These are legitimate rejections, reported as
        //    `Ok(0.0)` with a `rejection_reason` — distinct from an operational
        //    proving failure (step 8), which propagates as `Err`.
        let quantized = match quantize_polygon(
            polygon,
            self.config.coordinate_scale,
            self.config.max_polygon_vertices,
        ) {
            Ok(quantized) => quantized,
            Err(_) => {
                return Ok(self.evidence(
                    challenge,
                    now_ms,
                    0.0,
                    Some(rejection_raw("invalid_polygon")),
                    None,
                ));
            }
        };
        let Some(grid) = quantized.quantize(&point) else {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejection_raw("witness_not_finite")),
                None,
            ));
        };
        if !grid.in_circuit_range() {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejection_raw("witness_outside_grid_range")),
                None,
            ));
        }
        if !quantized.contains_grid(grid) {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejection_raw("witness_outside_polygon")),
                None,
            ));
        }

        // 8. Prove membership bound to this exact challenge. The membership and
        //    polygon checks above already passed, so any `prove` error here is
        //    an operational failure (proving/serialization) and propagates.
        let nonce_hash = challenge_binding_hash(challenge);
        let proof = self.prover.prove(&point, polygon, &nonce_hash)?;
        Ok(self.evidence(
            challenge,
            now_ms,
            self.config.base_confidence,
            Some(proof.to_raw()),
            None,
        ))
    }
}

/// Build the `raw` map for a legitimate membership rejection.
fn rejection_raw(reason: &str) -> BTreeMap<String, Value> {
    let mut raw = BTreeMap::new();
    raw.insert(
        "rejection_reason".to_string(),
        Value::String(reason.to_string()),
    );
    raw
}
