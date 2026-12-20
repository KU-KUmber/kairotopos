//! # kairotopos-provider-cv
//!
//! Computer-vision **local-match** presence provider: matches a face embedding
//! against an enrolled reference, applies a client-side liveness /
//! presentation-attack-detection (PAD) threshold gate, consumes a capture-layer
//! injection-attack verdict, and optionally checks a visual-localization (VPS)
//! fix against an allowed position.
//!
//! The provider is **pure logic**: camera frames, face embeddings, liveness
//! scores, injection verdicts, and VPS fixes are produced on device by the
//! native models and arrive through the [`CvSource`] trait, which the native/FFI
//! layer implements. Nothing in this crate touches a camera, a model runtime, or
//! the OS, so it cannot itself detect a virtual camera or a synthetic stream.
//!
//! ## What this proves — and what it does not
//!
//! **CV is local-match only.** An accepted observation is a *client-asserted*
//! statement that the local capture matched locally: the server cannot
//! re-compute the embedding match, the liveness score, or the injection
//! verdict. It is corroboration for a policy that has an independent factor,
//! never proof on its own. For "the device owner is present", prefer platform
//! biometrics (`provider-biometric`: Face ID / Android `BiometricPrompt` with
//! `BIOMETRIC_STRONG`), which carry hardware-backed OS assurance; CV is not a
//! substitute for them.
//!
//! - A **face match** (`cosine_similarity(embedding, reference_embedding) >=
//!   min_cosine_similarity`) shows that the enrolled person's embedding is
//!   present in the capture, provided the capture is live and untampered. It is
//!   a local biometric identity hint, not by itself a location factor.
//! - A **liveness gate** (`liveness_score >= min_liveness_score`) is a
//!   client-chosen threshold over a client-computed score. It rejects low
//!   scores fail-closed (a printed photo, a screen replay, a mask), but it is
//!   **not a certified PAD verdict** — see the next section.
//! - **Injection detection** is a *capture-pipeline* check: if the native
//!   source's detector flagged a virtual camera / synthetic stream, the
//!   observation is rejected fail-closed. Absence of a verdict is not a clean
//!   verdict; see [`FaceObservation::injection_detected`] and
//!   [`CvProviderConfig::require_injection_check`].
//! - **Visual localization (VPS)** is *optional*. When
//!   [`CvProviderConfig::allowed_position`] / [`CvProviderConfig::position_radius_m`]
//!   are configured, the provider calls [`CvSource::localize_scene`] and requires
//!   the reported 3-D position to lie within `position_radius_m` of the allowed
//!   position. When VPS is not configured, [`CvSource::localize_scene`] is never
//!   called and only face + liveness are evaluated.
//!
//! ## PAD vocabulary and certification posture (ISO/IEC 30107-1/-3)
//!
//! The provider uses the vocabulary of ISO/IEC 30107 so that a local score is
//! not mistaken for a tested PAD mechanism:
//!
//! - A **presentation attack** is an interaction with the biometric capture
//!   subsystem intended to interfere with its operation, typically carried out
//!   with a **presentation attack instrument (PAI)** species — a printed photo,
//!   a screen replay, a mask, and so on. **PAD** (presentation attack detection)
//!   is the automated discrimination between bona fide presentations and
//!   presentation attacks.
//! - **APCER** (attack presentation classification error rate) is the
//!   proportion of attack presentations using one PAI species that are wrongly
//!   classified as bona fide; **BPCER** (bona fide presentation classification
//!   error rate) is the proportion of bona fide presentations wrongly rejected.
//!   ISO/IEC 30107-3:2023 governs how a PAD evaluation is performed and
//!   reported: error rates are reported per PAI species at a stated decision
//!   threshold, together with the test scope and effort level. Testing
//!   "levels" (e.g. iBeta Level 1/2) are defined by the evaluating laboratory
//!   in terms of attacker time and materials, not by the standard itself.
//! - **This crate reports no APCER, no BPCER, and no PAD testing level.** No
//!   ISO/IEC 30107-3 evaluation has been performed on this gate.
//!   `liveness_score` is a client-computed score compared against the
//!   client-chosen [`CvProviderConfig::min_liveness_score`]; passing it means
//!   "the local model scored this capture at or above the configured
//!   threshold", not "PAD level N / APCER x %". A deployment that needs a PAD
//!   claim must have the real capture + model stack independently evaluated
//!   under ISO/IEC 30107-3 (or carry the vendor's attestation of that
//!   evaluation) and must name the level, PAI species, and error rates.
//! - **Digital injection attacks** are a separate class from presentation
//!   attacks: a virtual camera, deepfake, or synthetic stream injected into the
//!   capture pipeline never presents anything to the sensor, so a PAD mechanism
//!   (and this `liveness_score`) cannot see it. Injection requires
//!   capture-pipeline integrity at the source (secure camera, SDK attestation,
//!   virtual-camera detection). This provider only *consumes* that verdict via
//!   [`FaceObservation::injection_detected`]: `Some(true)` rejects fail-closed,
//!   `Some(false)` is passed through as a clean verdict, and `None` means **no
//!   detector reported** — never "clean". Set
//!   [`CvProviderConfig::require_injection_check`] to reject `None` too.
//!
//! ## What CV reveals
//!
//! Every outcome carries a `raw` audit map: `liveness_score`,
//! `injection_detected` (the source's verdict, or `null` when not reported),
//! `captured_at_ms`, `bbox`, `embedding_len`, and — when the match ran —
//! `cosine_similarity` with both thresholds. The face embedding itself is never
//! copied into `raw` or `anti_spoof`. When VPS is configured, `raw` also
//! carries `vps_map_id`, `vps_position`, `vps_orientation_quat`,
//! `vps_confidence`, and `vps_distance_m` — i.e. the localized position leaves
//! the device with the signed evidence. `anti_spoof` carries `liveness_passed`,
//! `injection_detected` (only when the source reported it), and
//! `replay_detected` on freshness/liveness failures. All of it is client-asserted:
//! the server can audit the values but cannot re-derive them.
//!
//! ## Confidence
//!
//! An accepted observation is reported at [`CvProviderConfig::base_confidence`]
//! (default `0.45`) — a conservative ceiling below `1.0`, because a face match is
//! a self-asserted biometric claim that policy should fuse with another
//! modality. The value is never above `base_confidence`, and `base_confidence`
//! is sanitized to `[0.0, 1.0]` at construction.
//!
//! ## Anti-spoof posture and rejection observability
//!
//! Checks run in a fixed, deterministic order so the rejection reason is
//! observable in the evidence rather than collapsing to "rejected":
//!
//! 1. **Capture integrity (digital injection)** — a capture the native layer
//!    flagged as injected (`injection_detected == Some(true)`) is rejected as
//!    `injection_detected` before any other check, because a tampered capture
//!    makes the rest meaningless. The evidence carries
//!    [`AntiSpoofSignals::injection_detected`] `Some(true)` and
//!    `liveness_passed: Some(false)`. If
//!    [`CvProviderConfig::require_injection_check`] is set and the source
//!    reported no verdict (`None`), the capture is rejected as
//!    `injection_check_missing`.
//! 2. **Enrollment / structural sanity** — the reference must be enrolled
//!    (non-empty, finite); the captured embedding must be non-empty, the same
//!    length as the reference, and finite. Non-finite liveness is rejected too.
//! 3. **Capture freshness** — a capture timestamped more than
//!    [`CvProviderConfig::max_capture_age_ms`] in the past, or timestamped in
//!    the future, is rejected as a replay.
//! 4. **Liveness (PAD) gate** — `liveness_score < min_liveness_score` is rejected and
//!    flagged with [`AntiSpoofSignals::replay_detected`] (`Some(true)`): a
//!    photo/screen/mask presentation is a replay of a captured face. The
//!    observed score and threshold are kept in `raw`.
//! 5. **Face match** — cosine similarity must be `>= min_cosine_similarity`
//!    (the bound is inclusive). A zero-norm or otherwise incomparable embedding
//!    is rejected rather than treated as a match.
//! 6. **Optional VPS geofence** — when configured, the localized position must
//!    be a finite 3-D `[x, y, z]` point at Euclidean distance
//!    `<= position_radius_m` from `allowed_position` (inclusive).
//! 7. **Accept** — confidence is set to `base_confidence`; `anti_spoof` carries
//!    `liveness_passed: Some(true)` and `injection_detected` exactly as the
//!    source reported it (`Some(false)` for a clean verdict, `None` when no
//!    detector ran and the check was not required).
//!
//! Every [`PresenceEvidence`] carries a `raw` map for audit: `liveness_score`,
//! `injection_detected` (bool, or `null` when not reported), `bbox`,
//! `captured_at_ms`, `embedding_len`, `cosine_similarity` (once the match ran),
//! and — when VPS ran — `vps_map_id`, `vps_position`, `vps_orientation_quat`,
//! `vps_confidence`, and `vps_distance_m`. Rejections also carry `reason`: one
//! of `injection_detected`, `injection_check_missing`,
//! `reference_embedding_unconfigured`, `empty_embedding`,
//! `embedding_length_mismatch`, `non_finite_embedding`, `non_finite_liveness`,
//! `liveness_below_threshold`, `embedding_not_comparable`,
//! `cosine_below_threshold`, `vps_misconfigured`, `vps_position_invalid`, or
//! `vps_position_out_of_bounds`. Embeddings themselves are never copied into
//! `raw`.
//!
//! ## Fail-closed contract
//!
//! Verification rejections (injection detected, missing required injection
//! verdict, unconfigured reference, malformed embedding, liveness failure,
//! similarity below threshold, VPS out of bounds) return `Ok(PresenceEvidence
//! { confidence: 0.0, .. })`. `Err` is reserved for operational failures: the
//! system clock is unavailable, or [`CvSource::capture_face`] /
//! [`CvSource::localize_scene`] failed. A failed VPS read when VPS is configured
//! is an operational failure, never a silent skip.
//!
//! A malformed VPS configuration (only one of `allowed_position` /
//! `position_radius_m`, or non-finite values) is kept *enabled* by
//! [`CvProviderConfig::sanitized`] and rejected at verification time, so a bad
//! config can never silently disable the spatial constraint.
//!
//! ## VPS map selection
//!
//! [`CvSource::localize_scene`] receives, in order of precedence: the map id
//! pinned with [`CvPresenceProvider::with_map_id`]; the challenge metadata key
//! [`MAP_ID_METADATA_KEY`] (`"map_id"`) when it is a non-empty string; or
//! [`DEFAULT_MAP_ID`] (`"default"`).
//!
//! ## Known limits
//!
//! - **No certified PAD.** The liveness gate is a local threshold over a
//!   client-computed score; this crate has no ISO/IEC 30107-3 evaluation and
//!   reports no APCER/BPCER or PAD testing level. Do not represent a passing
//!   observation as a certified PAD result.
//! - **Injection detection is only as good as the capture layer.** The
//!   provider cannot inspect the camera pipeline; it trusts (and audits)
//!   [`FaceObservation::injection_detected`], which a compromised app can
//!   simply clear. `None` is "not reported", not "clean".
//! - **Local-match only.** The embedding match, liveness score, and injection
//!   verdict are all computed on the untrusted device and are not
//!   server-re-verifiable. The server sees a client hint, never a proof.
//! - `captured_at_ms` is echoed in `raw` for auditing and also enforced: a
//!   capture older than [`CvProviderConfig::max_capture_age_ms`] or stamped in
//!   the future is rejected as a replay. The liveness gate additionally makes a
//!   replayed capture fail; a source that attaches a live PAD score to a stale
//!   embedding is still bounded by the freshness gate here.
//! - The VPS `confidence` and `orientation_quat` are recorded in `raw` as
//!   informational values; the positional bound is the authoritative check, and
//!   the reported confidence stays at `base_confidence`.
//! - The provider does not read [`PresenceChallenge::geo`]: VPS bounds are
//!   expressed in the map's local `(x, y, z)` frame, not WGS84.

use std::collections::BTreeMap;
use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;
use serde_json::Value;

/// Challenge metadata key that selects the visual map for VPS localization.
pub const MAP_ID_METADATA_KEY: &str = "map_id";
/// Map id passed to [`CvSource::localize_scene`] when the challenge carries no
/// usable `map_id` metadata.
pub const DEFAULT_MAP_ID: &str = "default";

/// Default minimum cosine similarity for a face match. Must be within
/// `[-1.0, 1.0]`; a value at or above this bound is accepted.
pub const DEFAULT_MIN_COSINE_SIMILARITY: f64 = 0.8;
/// Default minimum liveness (PAD) score. Must be within `[0.0, 1.0]`; a value
/// at or above this bound is accepted.
pub const DEFAULT_MIN_LIVENESS_SCORE: f32 = 0.8;
/// Default upper confidence bound for an accepted observation.
pub const DEFAULT_BASE_CONFIDENCE: f64 = 0.45;

// Rejection reasons recorded in `PresenceEvidence::raw["reason"]`. Kept as
// constants so the strings stay in sync between the provider and its tests.
const REASON_INJECTION_DETECTED: &str = "injection_detected";
const REASON_INJECTION_CHECK_MISSING: &str = "injection_check_missing";
const REASON_REFERENCE_UNCONFIGURED: &str = "reference_embedding_unconfigured";
const REASON_EMPTY_EMBEDDING: &str = "empty_embedding";
const REASON_EMBEDDING_LENGTH_MISMATCH: &str = "embedding_length_mismatch";
const REASON_NON_FINITE_EMBEDDING: &str = "non_finite_embedding";
const REASON_NON_FINITE_LIVENESS: &str = "non_finite_liveness";
const REASON_STALE_CAPTURE: &str = "stale_capture";
const REASON_FUTURE_CAPTURE: &str = "capture_from_future";
const REASON_LIVENESS_BELOW_THRESHOLD: &str = "liveness_below_threshold";
const REASON_EMBEDDING_NOT_COMPARABLE: &str = "embedding_not_comparable";
const REASON_COSINE_BELOW_THRESHOLD: &str = "cosine_below_threshold";
const REASON_VPS_MISCONFIGURED: &str = "vps_misconfigured";
const REASON_VPS_POSITION_INVALID: &str = "vps_position_invalid";
const REASON_VPS_POSITION_OUT_OF_BOUNDS: &str = "vps_position_out_of_bounds";

/// A single camera face capture. Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct FaceObservation {
    /// Face embedding produced by the on-device model. Must be non-empty, all
    /// finite, and exactly the same length as the enrolled
    /// [`CvProviderConfig::reference_embedding`].
    pub embedding: Vec<f32>,
    /// Liveness / presentation-attack-detection score in `[0.0, 1.0]`. A
    /// non-finite score is rejected.
    pub liveness_score: f32,
    /// Face bounding box in the captured frame (informational, e.g.
    /// `[x, y, w, h]`). Echoed in `raw`; not validated.
    pub bbox: Vec<f32>,
    /// Capture time in Unix milliseconds. Echoed in `raw`; freshness is bounded
    /// by the challenge TTL and the native source's live capture.
    pub captured_at_ms: u64,
    /// Optional verdict from the capture layer's digital-injection detector
    /// (virtual camera, synthetic stream, or tampered capture pipeline).
    ///
    /// Injection is not a presentation attack and is invisible to
    /// [`Self::liveness_score`]; only the native capture layer can judge it:
    ///
    /// - `Some(true)` — injection was flagged. The provider rejects
    ///   fail-closed with `raw["reason"] = "injection_detected"` before any
    ///   other check.
    /// - `Some(false)` — a detector ran and reported no injection. The
    ///   provider passes the verdict through to
    ///   [`AntiSpoofSignals::injection_detected`].
    /// - `None` — no detector reported. This is **not** "clean": accepted
    ///   evidence keeps `anti_spoof.injection_detected = None` and
    ///   `raw["injection_detected"] = null`. A deployment that requires
    ///   injection coverage sets
    ///   [`CvProviderConfig::require_injection_check`], which rejects `None`.
    pub injection_detected: Option<bool>,
}

/// A visual-localization (VPS) fix in a map's local coordinate frame.
/// Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct VisualLocalization {
    /// Position `[x, y, z]` in meters in the map frame. Must be finite for the
    /// position to be usable; any other shape is rejected.
    pub position: Vec<f64>,
    /// Orientation quaternion (`[x, y, z, w]`). Informational; echoed in `raw`.
    pub orientation_quat: Vec<f64>,
    /// Localization confidence in `[0.0, 1.0]`. Informational; echoed in `raw`.
    /// The positional bound is the authoritative VPS check.
    pub confidence: f32,
}

/// The camera / VPS abstraction the native/FFI layer implements.
///
/// `capture_face` and `localize_scene` return `Err` only for operational
/// failures (camera unavailable, model failed, VPS request failed); a
/// *verification* rejection is expressed by the provider as evidence with
/// `confidence: 0.0`.
pub trait CvSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;

    /// Capture the current face and run the on-device embedding + PAD models.
    fn capture_face(&self) -> Result<FaceObservation>;

    /// Localize the current camera view in the given visual map.
    ///
    /// Called only when VPS is configured; see [`MAP_ID_METADATA_KEY`].
    fn localize_scene(&self, map_id: String) -> Result<VisualLocalization>;
}

/// Tunable thresholds and enrollment data for the CV provider.
///
/// The sensor thresholds have defaults, but the **enrollment reference does
/// not**: [`Default`] leaves `reference_embedding` empty, which
/// [`validate`](Self::validate) rejects and which makes the provider reject
/// every observation. Callers must set `reference_embedding` from the enrolled
/// face template before running the provider.
#[derive(Debug, Clone, PartialEq)]
pub struct CvProviderConfig {
    /// Enrolled reference embedding produced by the same model that produces
    /// [`FaceObservation::embedding`]. Must be non-empty, finite, and have a
    /// non-zero norm.
    pub reference_embedding: Vec<f32>,
    /// Minimum cosine similarity accepted as a face match. Must be finite and
    /// within `[-1.0, 1.0]`; equality is accepted. Default `0.8`.
    pub min_cosine_similarity: f64,
    /// Minimum liveness (PAD) score accepted as a live face. Must be finite and
    /// within `[0.0, 1.0]`; equality is accepted. Default `0.8`.
    pub min_liveness_score: f32,
    /// Optional allowed VPS position `(x, y, z)` in meters in the map frame.
    /// Must be configured together with [`position_radius_m`](Self::position_radius_m)
    /// and contain only finite components. `None` disables VPS.
    pub allowed_position: Option<(f64, f64, f64)>,
    /// Optional VPS radius in meters around [`allowed_position`](Self::allowed_position).
    /// Must be finite and `> 0.0`, and configured together with
    /// `allowed_position`. `None` disables VPS.
    pub position_radius_m: Option<f64>,
    /// Reject captures older than this many milliseconds (or timestamped in the
    /// future). Must be `> 0`. Default `5_000`.
    pub max_capture_age_ms: u64,
    /// Confidence awarded to an accepted observation. Must be finite and within
    /// `[0.0, 1.0]`. Default `0.45` (a conservative ceiling, below full proof).
    pub base_confidence: f64,
    /// Require the capture layer to report an injection verdict
    /// ([`FaceObservation::injection_detected`] is `Some(_)`); a `None` verdict
    /// is rejected as `injection_check_missing`. Default `false`, so sources
    /// without an injection detector keep working — accepted evidence then
    /// carries `injection_detected: None`, never a fabricated "clean".
    ///
    /// Set `true` in any deployment that relies on CV against digital
    /// injection. A reported `Some(true)` is rejected regardless of this flag.
    pub require_injection_check: bool,
}

impl Default for CvProviderConfig {
    fn default() -> Self {
        Self {
            // No enrollment: the default config is *not* runnable and fails
            // `validate`. A reference embedding cannot be defaulted safely.
            reference_embedding: Vec::new(),
            min_cosine_similarity: DEFAULT_MIN_COSINE_SIMILARITY,
            min_liveness_score: DEFAULT_MIN_LIVENESS_SCORE,
            allowed_position: None,
            position_radius_m: None,
            max_capture_age_ms: 5_000,
            base_confidence: DEFAULT_BASE_CONFIDENCE,
            require_injection_check: false,
        }
    }
}

impl CvProviderConfig {
    /// Validate that the enrollment data, thresholds, and optional VPS bounds
    /// are sane before the provider runs.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider explicitly.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.reference_embedding.is_empty() {
            return Err(
                "reference_embedding must contain an enrolled face embedding (it is empty)"
                    .to_string(),
            );
        }
        if self.reference_embedding.iter().any(|v| !v.is_finite()) {
            return Err("reference_embedding must contain only finite values".to_string());
        }
        if vector_norm_sq_f64(&self.reference_embedding) == 0.0 {
            return Err(
                "reference_embedding must have a non-zero norm (cosine similarity is undefined)"
                    .to_string(),
            );
        }
        if !self.min_cosine_similarity.is_finite()
            || !(-1.0..=1.0).contains(&self.min_cosine_similarity)
        {
            return Err(format!(
                "min_cosine_similarity must be finite and within [-1.0, 1.0], got {}",
                self.min_cosine_similarity
            ));
        }
        if !self.min_liveness_score.is_finite() || !(0.0..=1.0).contains(&self.min_liveness_score) {
            return Err(format!(
                "min_liveness_score must be finite and within [0.0, 1.0], got {}",
                self.min_liveness_score
            ));
        }
        match (self.allowed_position, self.position_radius_m) {
            (Some((x, y, z)), Some(radius)) => {
                if !x.is_finite() || !y.is_finite() || !z.is_finite() {
                    return Err(format!(
                        "allowed_position must contain only finite values, got ({x}, {y}, {z})"
                    ));
                }
                if !radius.is_finite() || radius <= 0.0 {
                    return Err(format!(
                        "position_radius_m must be finite and > 0, got {radius}"
                    ));
                }
            }
            (Some(_), None) => {
                return Err(
                    "position_radius_m must be set when allowed_position is set".to_string()
                );
            }
            (None, Some(_)) => {
                return Err(
                    "allowed_position must be set when position_radius_m is set".to_string()
                );
            }
            (None, None) => {}
        }
        if self.max_capture_age_ms == 0 {
            return Err("max_capture_age_ms must be > 0".to_string());
        }
        if !self.base_confidence.is_finite() || !(0.0..=1.0).contains(&self.base_confidence) {
            return Err(format!(
                "base_confidence must be finite and within [0.0, 1.0], got {}",
                self.base_confidence
            ));
        }
        Ok(())
    }

    /// Return a copy where every invalid field is replaced by a safe default.
    ///
    /// This guarantees the provider's downstream math stays finite even when a
    /// caller builds a config by hand and skips [`validate`](Self::validate):
    ///
    /// - An empty, non-finite, or zero-norm `reference_embedding` cannot be
    ///   "defaulted" into a real enrollment, so it is cleared. Every observation
    ///   is then rejected fail-closed.
    /// - Invalid `min_cosine_similarity`, `min_liveness_score`, and
    ///   `base_confidence` fall back to their defaults (they are never clamped,
    ///   so a typo cannot silently loosen a threshold or raise the confidence
    ///   ceiling).
    /// - VPS stays **enabled** whenever the caller supplied either half. An
    ///   invalid or missing half is kept malformed so [`verify`](PresenceProvider::verify)
    ///   rejects fail-closed instead of silently dropping the spatial check.
    ///   Only a caller that supplies neither field has VPS disabled.
    pub fn sanitized(&self) -> Self {
        let defaults = Self::default();

        let reference_valid = !self.reference_embedding.is_empty()
            && self.reference_embedding.iter().all(|v| v.is_finite())
            && vector_norm_sq_f64(&self.reference_embedding) > 0.0;
        let reference_embedding = if reference_valid {
            self.reference_embedding.clone()
        } else {
            Vec::new()
        };

        let min_cosine_similarity = if self.min_cosine_similarity.is_finite()
            && (-1.0..=1.0).contains(&self.min_cosine_similarity)
        {
            self.min_cosine_similarity
        } else {
            defaults.min_cosine_similarity
        };
        let min_liveness_score = if self.min_liveness_score.is_finite()
            && (0.0..=1.0).contains(&self.min_liveness_score)
        {
            self.min_liveness_score
        } else {
            defaults.min_liveness_score
        };
        let base_confidence =
            if self.base_confidence.is_finite() && (0.0..=1.0).contains(&self.base_confidence) {
                self.base_confidence
            } else {
                defaults.base_confidence
            };

        let vps_requested = self.allowed_position.is_some() || self.position_radius_m.is_some();
        let allowed_position = self
            .allowed_position
            .filter(|(x, y, z)| x.is_finite() && y.is_finite() && z.is_finite());
        let position_radius_m = self
            .position_radius_m
            .filter(|radius| radius.is_finite() && *radius > 0.0);
        let (allowed_position, position_radius_m) = if vps_requested {
            (
                // Keep VPS enabled even if both halves were invalid: a NaN
                // sentinel is detected by `verify`, which then rejects
                // fail-closed rather than silently skipping localization.
                Some(allowed_position.unwrap_or((f64::NAN, f64::NAN, f64::NAN))),
                position_radius_m,
            )
        } else {
            (None, None)
        };

        Self {
            reference_embedding,
            min_cosine_similarity,
            min_liveness_score,
            allowed_position,
            position_radius_m,
            max_capture_age_ms: if self.max_capture_age_ms > 0 {
                self.max_capture_age_ms
            } else {
                defaults.max_capture_age_ms
            },
            base_confidence,
            require_injection_check: self.require_injection_check,
        }
    }
}

/// CV presence provider.
pub struct CvPresenceProvider {
    source: Arc<dyn CvSource>,
    config: CvProviderConfig,
    now_ms: Option<u64>,
    map_id: Option<String>,
}

impl CvPresenceProvider {
    /// Create a provider with the default config (no enrolled reference, so
    /// every observation is rejected until [`with_config`](Self::with_config)
    /// supplies one) and the system clock.
    pub fn new(source: Arc<dyn CvSource>) -> Self {
        Self {
            source,
            config: CvProviderConfig::default(),
            now_ms: None,
            map_id: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields so the provider can
    /// never emit non-finite confidence and a malformed VPS config fails closed.
    /// Use [`CvProviderConfig::validate`] first to reject a bad config explicitly.
    pub fn with_config(mut self, config: CvProviderConfig) -> Self {
        self.config = config.sanitized();
        self
    }

    /// Override the current time for deterministic tests.
    pub fn with_now_ms(mut self, now_ms: u64) -> Self {
        self.now_ms = Some(now_ms);
        self
    }

    /// Pin the VPS map id used when VPS is configured.
    ///
    /// Takes precedence over the challenge metadata key
    /// [`MAP_ID_METADATA_KEY`]. A blank value clears the override, restoring
    /// the metadata / [`DEFAULT_MAP_ID`] fallback.
    pub fn with_map_id(mut self, map_id: impl Into<String>) -> Self {
        let map_id = map_id.into();
        let map_id = map_id.trim();
        self.map_id = (!map_id.is_empty()).then(|| map_id.to_owned());
        self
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
            kind: EvidenceKind::Cv,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw,
            anti_spoof,
        }
    }

    /// Build a fail-closed rejection: confidence `0.0`, `raw["reason"]` set, and
    /// optional anti-spoof signals. Never returns `Err`.
    fn rejected(
        &self,
        challenge: &PresenceChallenge,
        collected_at: u64,
        mut raw: BTreeMap<String, Value>,
        reason: &str,
        anti_spoof: Option<AntiSpoofSignals>,
    ) -> PresenceEvidence {
        raw.insert("reason".to_string(), Value::String(reason.to_string()));
        self.evidence(challenge, collected_at, 0.0, Some(raw), anti_spoof)
    }

    fn accepted(
        &self,
        challenge: &PresenceChallenge,
        collected_at: u64,
        raw: BTreeMap<String, Value>,
        injection_detected: Option<bool>,
    ) -> PresenceEvidence {
        self.evidence(
            challenge,
            collected_at,
            self.config.base_confidence,
            Some(raw),
            Some(AntiSpoofSignals {
                // The liveness gate passed; this is still a client-computed
                // PAD score, not a certified verdict.
                liveness_passed: Some(true),
                // Echo the capture layer's verdict verbatim: `Some(false)` only
                // when a detector actually reported, `None` stays "unknown".
                injection_detected,
                ..AntiSpoofSignals::default()
            }),
        )
    }
}

impl PresenceProvider for CvPresenceProvider {
    fn id(&self) -> ProviderId {
        "cv".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        // `Err` here means the camera / embedding / PAD pipeline failed
        // operationally. It is propagated, never converted into evidence.
        let face = self.source.capture_face()?;

        let mut raw = face_raw(&face);

        // 1. Capture integrity (digital injection). A flagged injection makes
        //    every later check meaningless, so it is rejected first. A missing
        //    verdict is not a clean verdict: when the config requires injection
        //    coverage, `None` is rejected fail-closed too.
        if face.injection_detected == Some(true) {
            return Ok(self.rejected(
                challenge,
                now_ms,
                raw,
                REASON_INJECTION_DETECTED,
                Some(injection_signal()),
            ));
        }
        if self.config.require_injection_check && face.injection_detected.is_none() {
            return Ok(self.rejected(
                challenge,
                now_ms,
                raw,
                REASON_INJECTION_CHECK_MISSING,
                Some(injection_unreported_signal()),
            ));
        }

        // 2. Enrollment / structural sanity. A missing or unusable reference
        //    cannot match anything; an empty, mis-sized, or non-finite probe
        //    embedding is not comparable and must not be coerced into a match.
        if self.config.reference_embedding.is_empty() {
            return Ok(self.rejected(challenge, now_ms, raw, REASON_REFERENCE_UNCONFIGURED, None));
        }
        if face.embedding.is_empty() {
            return Ok(self.rejected(challenge, now_ms, raw, REASON_EMPTY_EMBEDDING, None));
        }
        if face.embedding.len() != self.config.reference_embedding.len() {
            return Ok(self.rejected(
                challenge,
                now_ms,
                raw,
                REASON_EMBEDDING_LENGTH_MISMATCH,
                None,
            ));
        }
        if face.embedding.iter().any(|v| !v.is_finite()) {
            return Ok(self.rejected(challenge, now_ms, raw, REASON_NON_FINITE_EMBEDDING, None));
        }
        if !face.liveness_score.is_finite() {
            return Ok(self.rejected(challenge, now_ms, raw, REASON_NON_FINITE_LIVENESS, None));
        }

        // 3. Capture freshness: a capture timestamped in the future, or older
        //    than the allowed age, is a replay of an earlier face capture.
        if face.captured_at_ms > now_ms {
            return Ok(self.rejected(
                challenge,
                now_ms,
                raw,
                REASON_FUTURE_CAPTURE,
                Some(replay_signal()),
            ));
        }
        if now_ms - face.captured_at_ms > self.config.max_capture_age_ms {
            return Ok(self.rejected(
                challenge,
                now_ms,
                raw,
                REASON_STALE_CAPTURE,
                Some(replay_signal()),
            ));
        }

        // 4. Liveness / PAD gate. A printed photo, a screen replay, or a mask
        //    scores low; reject and flag the presentation attack. The closest
        //    structured signal in the core taxonomy is `replay_detected` (a
        //    captured face is replayed at the sensor); the observed score and
        //    threshold stay in `raw` for audit.
        if face.liveness_score < self.config.min_liveness_score {
            raw.insert(
                "min_liveness_score".to_string(),
                Value::from(self.config.min_liveness_score),
            );
            return Ok(self.rejected(
                challenge,
                now_ms,
                raw,
                REASON_LIVENESS_BELOW_THRESHOLD,
                Some(AntiSpoofSignals {
                    replay_detected: Some(true),
                    liveness_passed: Some(false),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }

        // 5. Face match: cosine similarity against the enrolled reference.
        //    `cosine_similarity` returns `None` for an empty/mismatched/
        //    non-finite embedding or a zero-norm vector; such an embedding is
        //    never comparable, so it cannot be a match regardless of threshold.
        let Some(similarity) = cosine_similarity(&face.embedding, &self.config.reference_embedding)
        else {
            return Ok(self.rejected(
                challenge,
                now_ms,
                raw,
                REASON_EMBEDDING_NOT_COMPARABLE,
                None,
            ));
        };
        raw.insert("cosine_similarity".to_string(), Value::from(similarity));
        raw.insert(
            "min_cosine_similarity".to_string(),
            Value::from(self.config.min_cosine_similarity),
        );
        if similarity < self.config.min_cosine_similarity {
            return Ok(self.rejected(challenge, now_ms, raw, REASON_COSINE_BELOW_THRESHOLD, None));
        }

        // 6. Optional VPS geofence: enabled as soon as either VPS field is set.
        //    `sanitized` guarantees that a malformed pair stays enabled, so an
        //    invalid config rejects here instead of silently skipping the
        //    spatial constraint. A sensor `Err` from `localize_scene` is an
        //    operational failure and propagates (`?`).
        let vps_enabled =
            self.config.allowed_position.is_some() || self.config.position_radius_m.is_some();
        if vps_enabled {
            let (Some(allowed), Some(radius)) =
                (self.config.allowed_position, self.config.position_radius_m)
            else {
                return Ok(self.rejected(challenge, now_ms, raw, REASON_VPS_MISCONFIGURED, None));
            };
            if !position_is_finite(allowed) || !radius.is_finite() || radius <= 0.0 {
                return Ok(self.rejected(challenge, now_ms, raw, REASON_VPS_MISCONFIGURED, None));
            }

            let map_id = self.map_id_for(challenge);
            let localization = self.source.localize_scene(map_id.clone())?;

            raw.insert("vps_map_id".to_string(), Value::String(map_id));
            raw.insert(
                "vps_position".to_string(),
                Value::from(localization.position.clone()),
            );
            raw.insert(
                "vps_orientation_quat".to_string(),
                Value::from(localization.orientation_quat.clone()),
            );
            raw.insert(
                "vps_confidence".to_string(),
                Value::from(localization.confidence),
            );

            let distance = position_distance_m(&localization.position, allowed);
            raw.insert(
                "vps_distance_m".to_string(),
                distance.map_or(Value::Null, Value::from),
            );
            match distance {
                Some(distance) if distance <= radius => {}
                Some(_) => {
                    return Ok(self.rejected(
                        challenge,
                        now_ms,
                        raw,
                        REASON_VPS_POSITION_OUT_OF_BOUNDS,
                        None,
                    ));
                }
                None => {
                    return Ok(self.rejected(
                        challenge,
                        now_ms,
                        raw,
                        REASON_VPS_POSITION_INVALID,
                        None,
                    ));
                }
            }
        }

        // 7. Accepted at the configured ceiling (never above it, never 1.0 by
        //    default). `base_confidence` was sanitized to [0.0, 1.0]. The
        //    source's injection verdict is echoed verbatim (`Some(false)` only
        //    if it was actually reported).
        Ok(self.accepted(challenge, now_ms, raw, face.injection_detected))
    }
}

impl CvPresenceProvider {
    /// Map id for `localize_scene`: the explicit [`with_map_id`](Self::with_map_id)
    /// override when set, then `challenge.metadata["map_id"]` when it is a
    /// non-empty string, then [`DEFAULT_MAP_ID`].
    fn map_id_for(&self, challenge: &PresenceChallenge) -> String {
        if let Some(map_id) = &self.map_id {
            return map_id.clone();
        }
        challenge
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get(MAP_ID_METADATA_KEY))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|map_id| !map_id.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| DEFAULT_MAP_ID.to_string())
    }
}

/// Cosine similarity between two embeddings.
///
/// Returns `None` when the vectors are empty, have different lengths, contain a
/// non-finite value, or have zero norm (the cosine is undefined). Both vectors
/// are accumulated in `f64` to avoid `f32` rounding drift; the result is clamped
/// to `[-1.0, 1.0]`. The comparison against a threshold is inclusive: a
/// similarity equal to `min_cosine_similarity` is a match.
///
/// Identical vectors return exactly `1.0` and exact negations exactly `-1.0`,
/// even when `sqrt(norm_a) * sqrt(norm_b)` would round to a value one ulp off
/// the norm (e.g. `[1.0, 1.0]`). Results within `1e-12` of `+/-1.0` are snapped
/// to `+/-1.0`; without that, a `min_cosine_similarity` of `1.0` could reject
/// an identical or scalar-multiple embedding.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> Option<f64> {
    if a.is_empty() || a.len() != b.len() {
        return None;
    }
    if a.iter().chain(b.iter()).any(|v| !v.is_finite()) {
        return None;
    }
    let mut dot = 0.0_f64;
    let mut norm_a = 0.0_f64;
    let mut norm_b = 0.0_f64;
    for (x, y) in a.iter().zip(b.iter()) {
        let x = f64::from(*x);
        let y = f64::from(*y);
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    if norm_a == 0.0 || norm_b == 0.0 {
        return None;
    }
    // Exact collinearity shortcuts: compare the raw vectors before any rounding.
    if a == b {
        return Some(1.0);
    }
    if a.iter().zip(b.iter()).all(|(x, y)| *x == -*y) {
        return Some(-1.0);
    }
    let product = norm_a * norm_b;
    let denominator = if product.is_finite() {
        product.sqrt()
    } else {
        // Extremely large embeddings: `norm_a * norm_b` overflows `f64`, but the
        // two square roots individually do not; the product below stays finite.
        norm_a.sqrt() * norm_b.sqrt()
    };
    if denominator == 0.0 || !denominator.is_finite() {
        return None;
    }
    let cosine = (dot / denominator).clamp(-1.0, 1.0);
    // `f32` components cannot resolve directions closer than ~1e-7, so a
    // cosine within 1e-12 of +/-1 (e.g. an exact positive scalar multiple of
    // the reference) is collinear for every practical purpose. Snap it so a
    // `min_cosine_similarity` of 1.0 behaves as documented ("equal is a match").
    if cosine > 1.0 - 1e-12 {
        Some(1.0)
    } else if cosine < -1.0 + 1e-12 {
        Some(-1.0)
    } else {
        Some(cosine)
    }
}

/// Squared L2 norm of an `f32` embedding, accumulated in `f64`.
fn vector_norm_sq_f64(values: &[f32]) -> f64 {
    values
        .iter()
        .map(|v| {
            let v = f64::from(*v);
            v * v
        })
        .sum()
}

/// Whether every component of an allowed VPS position is finite.
fn position_is_finite(position: (f64, f64, f64)) -> bool {
    position.0.is_finite() && position.1.is_finite() && position.2.is_finite()
}

/// Euclidean distance in meters between a localized `[x, y, z]` position and the
/// allowed position, or `None` when the position is not a finite 3-D point.
fn position_distance_m(position: &[f64], allowed: (f64, f64, f64)) -> Option<f64> {
    let [x, y, z] = position else {
        return None;
    };
    if !x.is_finite() || !y.is_finite() || !z.is_finite() {
        return None;
    }
    let dx = x - allowed.0;
    let dy = y - allowed.1;
    let dz = z - allowed.2;
    let distance = (dx * dx + dy * dy + dz * dz).sqrt();
    // Overflowing coordinate differences yield an infinite distance: reject it
    // as unusable rather than letting it compare against the radius.
    distance.is_finite().then_some(distance)
}

/// Anti-spoof signal for a replayed (stale or future-dated) face capture.
fn replay_signal() -> AntiSpoofSignals {
    AntiSpoofSignals {
        replay_detected: Some(true),
        ..AntiSpoofSignals::default()
    }
}

/// Anti-spoof signal for a capture the native layer flagged as digitally
/// injected (virtual camera / synthetic stream).
///
/// Injection is a capture-pipeline attack, not a presentation attack, so
/// `replay_detected` stays unset; the overall PAD/liveness gate did not pass,
/// so `liveness_passed` is `Some(false)`.
fn injection_signal() -> AntiSpoofSignals {
    AntiSpoofSignals {
        injection_detected: Some(true),
        liveness_passed: Some(false),
        ..AntiSpoofSignals::default()
    }
}

/// Anti-spoof signal for a capture with no injection verdict when the config
/// requires one: `None` is not evidence of a clean pipeline, so the
/// PAD/liveness gate is not treated as passed and `injection_detected` stays
/// `None` (no detector reported).
fn injection_unreported_signal() -> AntiSpoofSignals {
    AntiSpoofSignals {
        liveness_passed: Some(false),
        ..AntiSpoofSignals::default()
    }
}

/// Build the audit `raw` map shared by every outcome of a face capture.
///
/// The embedding itself is intentionally not copied into `raw`.
fn face_raw(face: &FaceObservation) -> BTreeMap<String, Value> {
    let mut raw = BTreeMap::new();
    raw.insert(
        "liveness_score".to_string(),
        Value::from(face.liveness_score),
    );
    raw.insert(
        "captured_at_ms".to_string(),
        Value::from(face.captured_at_ms),
    );
    raw.insert("bbox".to_string(), Value::from(face.bbox.clone()));
    raw.insert(
        "embedding_len".to_string(),
        Value::from(face.embedding.len()),
    );
    // `null` records "no detector reported"; it is never a clean verdict.
    raw.insert(
        "injection_detected".to_string(),
        face.injection_detected.map_or(Value::Null, Value::from),
    );
    raw
}
