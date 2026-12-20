//! # kairotopos-provider-cv
//!
//! Computer-vision presence provider: matches a face embedding against an
//! enrolled reference, enforces a liveness / presentation-attack-detection (PAD)
//! threshold, and optionally checks a visual-localization (VPS) fix against an
//! allowed position.
//!
//! The provider is **pure logic**: camera frames, face embeddings, liveness
//! scores, and VPS fixes are produced on device by the native models and arrive
//! through the [`CvSource`] trait, which the native/FFI layer implements. Nothing
//! in this crate touches a camera, a model runtime, or the OS.
//!
//! ## What this proves — and what it does not
//!
//! - A **face match** (`cosine_similarity(embedding, reference_embedding) >=
//!   min_cosine_similarity`) shows that the enrolled person is in front of the
//!   camera *now*, provided the capture is live. It is a biometric identity
//!   factor, not by itself a location factor.
//! - A **liveness score** (`liveness_score >= min_liveness_score`) is the PAD
//!   gate that rejects presentation attacks (a printed photo, a screen replay,
//!   or a mask). The score is computed by the native PAD model; this crate only
//!   enforces the threshold and fails closed on non-finite or low scores.
//! - **Visual localization (VPS)** is *optional*. When
//!   [`CvProviderConfig::allowed_position`] / [`CvProviderConfig::position_radius_m`]
//!   are configured, the provider calls [`CvSource::localize_scene`] and requires
//!   the reported 3-D position to lie within `position_radius_m` of the allowed
//!   position. When VPS is not configured, [`CvSource::localize_scene`] is never
//!   called and only face + liveness are evaluated.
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
//! 1. **Enrollment / structural sanity** — the reference must be enrolled
//!    (non-empty, finite); the captured embedding must be non-empty, the same
//!    length as the reference, and finite. Non-finite liveness is rejected too.
//! 2. **Capture freshness** — a capture timestamped more than
//!    [`CvProviderConfig::max_capture_age_ms`] in the past, or timestamped in
//!    the future, is rejected as a replay.
//! 3. **Liveness (PAD)** — `liveness_score < min_liveness_score` is rejected and
//!    flagged with [`AntiSpoofSignals::replay_detected`] (`Some(true)`): a
//!    photo/screen/mask presentation is a replay of a captured face. The
//!    observed score and threshold are kept in `raw`.
//! 4. **Face match** — cosine similarity must be `>= min_cosine_similarity`
//!    (the bound is inclusive). A zero-norm or otherwise incomparable embedding
//!    is rejected rather than treated as a match.
//! 5. **Optional VPS geofence** — when configured, the localized position must
//!    be a finite 3-D `[x, y, z]` point at Euclidean distance
//!    `<= position_radius_m` from `allowed_position` (inclusive).
//! 6. **Accept** — confidence is set to `base_confidence`.
//!
//! Every [`PresenceEvidence`] carries a `raw` map for audit: `cosine_similarity`,
//! `liveness_score`, `bbox`, `captured_at_ms`, `embedding_len`, and — when VPS
//! ran — `vps_map_id`, `vps_position`, `vps_orientation_quat`, `vps_confidence`,
//! and `vps_distance_m`. Rejections also carry `reason`: one of
//! `reference_embedding_unconfigured`, `empty_embedding`,
//! `embedding_length_mismatch`, `non_finite_embedding`, `non_finite_liveness`,
//! `liveness_below_threshold`, `embedding_not_comparable`,
//! `cosine_below_threshold`, `vps_misconfigured`, `vps_position_invalid`, or
//! `vps_position_out_of_bounds`. Embeddings themselves are never copied into
//! `raw`.
//!
//! ## Fail-closed contract
//!
//! Verification rejections (unconfigured reference, malformed embedding,
//! liveness failure, similarity below threshold, VPS out of bounds) return
//! `Ok(PresenceEvidence { confidence: 0.0, .. })`. `Err` is reserved for
//! operational failures: the system clock is unavailable, or
//! [`CvSource::capture_face`] / [`CvSource::localize_scene`] failed. A failed VPS
//! read when VPS is configured is an operational failure, never a silent skip.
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

        // 1. Enrollment / structural sanity. A missing or unusable reference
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

        // 2. Capture freshness: a capture timestamped in the future, or older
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

        // 2. Liveness / PAD gate. A printed photo, a screen replay, or a mask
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

        // 3. Face match: cosine similarity against the enrolled reference.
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

        // 4. Optional VPS geofence: enabled as soon as either VPS field is set.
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

        // 5. Accepted at the configured ceiling (never above it, never 1.0 by
        //    default). `base_confidence` was sanitized to [0.0, 1.0].
        Ok(self.accepted(challenge, now_ms, raw))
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
    raw
}
