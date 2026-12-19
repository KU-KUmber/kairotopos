//! # kairotopos-provider-imu
//!
//! Inertial-measurement-unit presence provider: verifies a motion claim by
//! counting steps from the accelerometer magnitude and applying anti-spoof
//! checks (non-finite rejection, a static-vs-motion variance gate, and a
//! step-count match against the expected target).
//!
//! The provider is **pure logic**: it consumes samples through the
//! [`ImuSource`] trait, which the native/FFI layer implements. A step count is
//! a self-asserted motion *claim*, not a challenge-response proof, so this
//! provider defaults to a confidence ceiling (`base_confidence = 0.45`) below
//! 1.0 and must be fused with a stronger modality to reach a high-assurance
//! decision.

use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;

/// Standard gravity in m/s². Used to express accelerometer magnitude in g and
/// to strip the ~1 g resting bias from that magnitude.
const GRAVITY_MPS2: f64 = 9.80665;

/// Minimum interval between two detected steps (ms). Caps the detectable cadence
/// at ~5 Hz (300 steps/min) — beyond a human walk — and stops a single noisy
/// excursion from being counted more than once.
const MIN_STEP_INTERVAL_MS: u64 = 200;

/// A single IMU sample. Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct ImuSample {
    /// Linear acceleration along the device x-axis (m/s²).
    pub ax: f64,
    /// Linear acceleration along the device y-axis (m/s²).
    pub ay: f64,
    /// Linear acceleration along the device z-axis (m/s²).
    pub az: f64,
    /// Angular velocity about the device x-axis (rad/s).
    pub gx: f64,
    /// Angular velocity about the device y-axis (rad/s).
    pub gy: f64,
    /// Angular velocity about the device z-axis (rad/s).
    pub gz: f64,
    /// Magnetic field along the device x-axis (µT).
    pub mx: f64,
    /// Magnetic field along the device y-axis (µT).
    pub my: f64,
    /// Magnetic field along the device z-axis (µT).
    pub mz: f64,
    /// Sample time in Unix milliseconds.
    pub t_ms: u64,
}

impl ImuSample {
    /// Whether every numeric field is finite — a precondition for any math.
    pub fn is_finite(&self) -> bool {
        self.ax.is_finite()
            && self.ay.is_finite()
            && self.az.is_finite()
            && self.gx.is_finite()
            && self.gy.is_finite()
            && self.gz.is_finite()
            && self.mx.is_finite()
            && self.my.is_finite()
            && self.mz.is_finite()
    }
}

/// The hardware abstraction the native/FFI layer implements.
pub trait ImuSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// Collect raw IMU samples for `duration_ms` at `rate_hz`.
    fn sample(&self, duration_ms: u64, rate_hz: u32) -> Result<Vec<ImuSample>>;
}

/// Tunable thresholds for the IMU provider.
#[derive(Debug, Clone)]
pub struct ImuProviderConfig {
    /// Expected number of steps the challenge requires the user to take.
    /// `0` asserts the device is stationary.
    pub step_count_target: u32,
    /// Accelerometer magnitude threshold (in g) above which a step is counted.
    /// Must exceed 1.0 (gravity) so resting noise is never mistaken for motion.
    pub step_detection_threshold_g: f64,
    /// Minimum variance (g²) of the gravity-removed magnitude for the stream to
    /// be treated as "in motion"; below this it is considered static.
    pub min_motion_variance: f64,
    /// Relative tolerance for the step-count match, as a fraction of the target.
    /// Must be in (0, 1].
    pub step_count_tolerance: f64,
    /// How long to sample for (ms). Must be > 0.
    pub sample_duration_ms: u64,
    /// Sampling rate (Hz). Must be > 0.
    pub sample_rate_hz: u32,
    /// Upper confidence bound for a matching step count (IMU is never full
    /// proof). Must be within [0, 1].
    pub base_confidence: f64,
}

impl Default for ImuProviderConfig {
    fn default() -> Self {
        Self {
            step_count_target: 0,
            step_detection_threshold_g: 1.2,
            min_motion_variance: 0.001,
            step_count_tolerance: 0.25,
            sample_duration_ms: 10_000,
            sample_rate_hz: 50,
            base_confidence: 0.45,
        }
    }
}

impl ImuProviderConfig {
    /// Validate that every threshold is physically sane.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !self.step_detection_threshold_g.is_finite() || self.step_detection_threshold_g <= 1.0 {
            return Err(format!(
                "step_detection_threshold_g must be finite and > 1.0, got {}",
                self.step_detection_threshold_g
            ));
        }
        if !self.min_motion_variance.is_finite() || self.min_motion_variance < 0.0 {
            return Err(format!(
                "min_motion_variance must be finite and >= 0.0, got {}",
                self.min_motion_variance
            ));
        }
        if !self.step_count_tolerance.is_finite()
            || self.step_count_tolerance <= 0.0
            || self.step_count_tolerance > 1.0
        {
            return Err(format!(
                "step_count_tolerance must be within (0.0, 1.0], got {}",
                self.step_count_tolerance
            ));
        }
        if self.sample_duration_ms == 0 {
            return Err("sample_duration_ms must be > 0".to_string());
        }
        if self.sample_rate_hz == 0 {
            return Err("sample_rate_hz must be > 0".to_string());
        }
        if !(0.0..=1.0).contains(&self.base_confidence) {
            return Err(format!(
                "base_confidence must be within [0.0, 1.0], got {}",
                self.base_confidence
            ));
        }
        Ok(())
    }

    /// Return a copy with any invalid field replaced by its default value.
    ///
    /// This guarantees the provider's downstream `f64` math stays finite even
    /// when a caller builds a config by hand and skips [`validate`](Self::validate).
    fn sanitized(&self) -> Self {
        let defaults = Self::default();
        Self {
            step_count_target: self.step_count_target,
            step_detection_threshold_g: if self.step_detection_threshold_g.is_finite()
                && self.step_detection_threshold_g > 1.0
            {
                self.step_detection_threshold_g
            } else {
                defaults.step_detection_threshold_g
            },
            min_motion_variance: if self.min_motion_variance.is_finite()
                && self.min_motion_variance >= 0.0
            {
                self.min_motion_variance
            } else {
                defaults.min_motion_variance
            },
            step_count_tolerance: if self.step_count_tolerance.is_finite()
                && self.step_count_tolerance > 0.0
                && self.step_count_tolerance <= 1.0
            {
                self.step_count_tolerance
            } else {
                defaults.step_count_tolerance
            },
            sample_duration_ms: if self.sample_duration_ms > 0 {
                self.sample_duration_ms
            } else {
                defaults.sample_duration_ms
            },
            sample_rate_hz: if self.sample_rate_hz > 0 {
                self.sample_rate_hz
            } else {
                defaults.sample_rate_hz
            },
            base_confidence: if self.base_confidence.is_finite() {
                self.base_confidence.clamp(0.0, 1.0)
            } else {
                defaults.base_confidence
            },
        }
    }
}

/// IMU presence provider.
pub struct ImuPresenceProvider {
    source: Arc<dyn ImuSource>,
    config: ImuProviderConfig,
    now_ms: Option<u64>,
}

impl ImuPresenceProvider {
    pub fn new(source: Arc<dyn ImuSource>) -> Self {
        Self {
            source,
            config: ImuProviderConfig::default(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields to their defaults
    /// so that the provider can never emit non-finite confidence. Use
    /// [`ImuProviderConfig::validate`] first to reject a bad config explicitly.
    pub fn with_config(mut self, config: ImuProviderConfig) -> Self {
        self.config = config.sanitized();
        self
    }

    /// Override the current time for deterministic tests.
    pub fn with_now_ms(mut self, now_ms: u64) -> Self {
        self.now_ms = Some(now_ms);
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
        anti_spoof: Option<AntiSpoofSignals>,
    ) -> PresenceEvidence {
        PresenceEvidence {
            provider_id: self.id(),
            kind: EvidenceKind::Imu,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw: None,
            anti_spoof,
        }
    }
}

impl PresenceProvider for ImuPresenceProvider {
    fn id(&self) -> ProviderId {
        "imu".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let mut samples = self
            .source
            .sample(self.config.sample_duration_ms, self.config.sample_rate_hz)?;

        // Structural sanity: non-empty, all-finite samples before any math.
        if samples.is_empty() || samples.iter().any(|s| !s.is_finite()) {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }

        // Deterministic analysis: order samples by timestamp.
        samples.sort_by_key(|s| s.t_ms);

        let mags: Vec<f64> = samples.iter().map(magnitude_g).collect();

        // A finite sample can still produce a non-finite magnitude when its
        // squared acceleration overflows to infinity; reject before variance.
        if mags.iter().any(|m| !m.is_finite()) {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }

        let variance = gravity_removed_variance(&mags);
        let detected_steps = count_steps(&samples, &mags, self.config.step_detection_threshold_g);
        let target = self.config.step_count_target;

        // Motion-vs-static variance gate (anti-spoof).
        let is_static = variance < self.config.min_motion_variance;
        if is_static && target > 0 {
            // A static stream claiming motion.
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(velocity_anomaly())));
        }
        if !is_static && target == 0 {
            // A motion stream claiming to be stationary.
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(velocity_anomaly())));
        }

        // Step-count match: reject a detected count that strays from the target.
        let rel_error = f64::from(detected_steps.abs_diff(target)) / f64::from(target.max(1));
        if rel_error >= self.config.step_count_tolerance {
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(velocity_anomaly())));
        }

        // Confidence: base (≤ 1.0) scaled down as the match degrades. A perfect
        // match yields exactly `base_confidence`; the final clamp guarantees the
        // result stays within (0, 1].
        let match_factor = (1.0 - rel_error / self.config.step_count_tolerance).clamp(0.0, 1.0);
        let confidence = (self.config.base_confidence * match_factor).clamp(0.0, 1.0);

        Ok(self.evidence(challenge, now_ms, confidence, None))
    }
}

/// Total accelerometer magnitude in g (≈ 1.0 at rest).
fn magnitude_g(sample: &ImuSample) -> f64 {
    (sample.ax * sample.ax + sample.ay * sample.ay + sample.az * sample.az).sqrt() / GRAVITY_MPS2
}

/// Variance of the gravity-removed magnitude (`mag_g - 1.0`) in g².
fn gravity_removed_variance(mags: &[f64]) -> f64 {
    if mags.is_empty() {
        return 0.0;
    }
    let n = mags.len() as f64;
    let mean = mags.iter().map(|m| m - 1.0).sum::<f64>() / n;
    mags.iter()
        .map(|m| {
            let d = m - 1.0 - mean;
            d * d
        })
        .sum::<f64>()
        / n
}

/// Count steps as rising threshold crossings of the accelerometer magnitude,
/// with a refractory period so one step cannot be double-counted.
fn count_steps(samples: &[ImuSample], mags: &[f64], threshold_g: f64) -> u32 {
    let mut count = 0u32;
    let mut was_above = false;
    let mut last_step_ms: Option<u64> = None;

    for (sample, &mag) in samples.iter().zip(mags) {
        let above = mag >= threshold_g;
        if above && !was_above {
            let allowed = match last_step_ms {
                None => true,
                Some(previous) => sample.t_ms >= previous.saturating_add(MIN_STEP_INTERVAL_MS),
            };
            if allowed {
                count += 1;
                last_step_ms = Some(sample.t_ms);
            }
        }
        was_above = above;
    }

    count
}

fn velocity_anomaly() -> AntiSpoofSignals {
    AntiSpoofSignals {
        velocity_anomaly: Some(true),
        ..AntiSpoofSignals::default()
    }
}
