//! # kairotopos-provider-baro
//!
//! Barometric-altitude presence provider: converts atmospheric pressure into an
//! altitude claim via the hypsometric formula and applies anti-spoofing checks
//! (an expected-altitude band and implausible altitude-jump detection).
//!
//! The provider is **pure logic**: it consumes readings through the
//! [`BaroSource`] trait, which the native/FFI layer implements. A pressure
//! reading is a self-asserted altitude *claim*, not a challenge-response proof,
//! so this provider defaults to a low confidence ceiling (`base_confidence =
//! 0.45`) and is intended to corroborate a stronger modality (QR, BLE-GATT, NFC).

use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;
use kairotopos_geo::altitude_from_pressure_m;

/// A single barometric pressure reading. Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct BaroReading {
    /// Atmospheric pressure in hectopascals (hPa). Must be finite and > 0.
    pub pressure_hpa: f64,
    /// Reading time in Unix milliseconds.
    pub t_ms: u64,
}

impl BaroReading {
    /// Whether the pressure is finite and physically positive.
    pub fn pressure_valid(&self) -> bool {
        self.pressure_hpa.is_finite() && self.pressure_hpa > 0.0
    }
}

/// The hardware abstraction the native/FFI layer implements.
pub trait BaroSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    fn read_pressure(&self) -> Result<BaroReading>;
    /// Readings observed within the given trailing window (for jump analysis).
    fn read_pressure_history(&self, window_ms: u64) -> Result<Vec<BaroReading>>;
}

/// Tunable thresholds for the barometric-altitude provider.
#[derive(Debug, Clone)]
pub struct BaroProviderConfig {
    /// Reference sea-level pressure used by the hypsometric formula (hPa). Must be finite and > 0.
    pub sea_level_hpa: f64,
    /// Lower bound of the expected altitude band (m). Must be finite.
    pub expected_altitude_min_m: f64,
    /// Upper bound of the expected altitude band (m). Must be finite and >= the lower bound.
    pub expected_altitude_max_m: f64,
    /// Reject an altitude change larger than this over the history window (m). Must be finite and > 0.
    pub max_altitude_jump_m: f64,
    /// Trailing window used for jump analysis (ms). Must be > 0.
    pub history_window_ms: u64,
    /// Upper confidence bound for an accepted reading (baro is a weak corroborating signal). Must be within [0, 1].
    pub base_confidence: f64,
}

impl Default for BaroProviderConfig {
    fn default() -> Self {
        Self {
            sea_level_hpa: 1013.25,
            // Covers essentially every inhabited elevation on Earth, from
            // below sea level (Dead Sea, ~-430 m) to the highest peaks (~8850 m).
            expected_altitude_min_m: -500.0,
            expected_altitude_max_m: 9_000.0,
            max_altitude_jump_m: 100.0,
            history_window_ms: 10_000,
            base_confidence: 0.45,
        }
    }
}

impl BaroProviderConfig {
    /// Validate that every threshold is physically sane.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !self.sea_level_hpa.is_finite() || self.sea_level_hpa <= 0.0 {
            return Err(format!(
                "sea_level_hpa must be finite and > 0, got {}",
                self.sea_level_hpa
            ));
        }
        if !self.expected_altitude_min_m.is_finite() {
            return Err(format!(
                "expected_altitude_min_m must be finite, got {}",
                self.expected_altitude_min_m
            ));
        }
        if !self.expected_altitude_max_m.is_finite() {
            return Err(format!(
                "expected_altitude_max_m must be finite, got {}",
                self.expected_altitude_max_m
            ));
        }
        if self.expected_altitude_min_m > self.expected_altitude_max_m {
            return Err(format!(
                "expected_altitude_min_m ({}) must be <= expected_altitude_max_m ({})",
                self.expected_altitude_min_m, self.expected_altitude_max_m
            ));
        }
        if !self.max_altitude_jump_m.is_finite() || self.max_altitude_jump_m <= 0.0 {
            return Err(format!(
                "max_altitude_jump_m must be finite and > 0, got {}",
                self.max_altitude_jump_m
            ));
        }
        if self.history_window_ms == 0 {
            return Err("history_window_ms must be > 0".to_string());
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
            sea_level_hpa: if self.sea_level_hpa.is_finite() && self.sea_level_hpa > 0.0 {
                self.sea_level_hpa
            } else {
                defaults.sea_level_hpa
            },
            expected_altitude_min_m: if self.expected_altitude_min_m.is_finite() {
                self.expected_altitude_min_m
            } else {
                defaults.expected_altitude_min_m
            },
            expected_altitude_max_m: if self.expected_altitude_max_m.is_finite() {
                self.expected_altitude_max_m
            } else {
                defaults.expected_altitude_max_m
            },
            max_altitude_jump_m: if self.max_altitude_jump_m.is_finite()
                && self.max_altitude_jump_m > 0.0
            {
                self.max_altitude_jump_m
            } else {
                defaults.max_altitude_jump_m
            },
            history_window_ms: if self.history_window_ms > 0 {
                self.history_window_ms
            } else {
                defaults.history_window_ms
            },
            base_confidence: if self.base_confidence.is_finite() {
                self.base_confidence.clamp(0.0, 1.0)
            } else {
                defaults.base_confidence
            },
        }
    }
}

/// Barometric-altitude presence provider.
pub struct BaroPresenceProvider {
    source: Arc<dyn BaroSource>,
    config: BaroProviderConfig,
    now_ms: Option<u64>,
}

impl BaroPresenceProvider {
    pub fn new(source: Arc<dyn BaroSource>) -> Self {
        Self {
            source,
            config: BaroProviderConfig::default(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields to their defaults
    /// so that the provider can never emit non-finite confidence. Use
    /// [`BaroProviderConfig::validate`] first to reject a bad config explicitly.
    pub fn with_config(mut self, config: BaroProviderConfig) -> Self {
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
            kind: EvidenceKind::Baro,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw: None,
            anti_spoof,
        }
    }
}

impl PresenceProvider for BaroPresenceProvider {
    fn id(&self) -> ProviderId {
        "baro".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let reading = self.source.read_pressure()?;

        // Structural sanity: non-finite or non-positive pressure is non-physical.
        if !reading.pressure_valid() {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }

        // `sea_level_hpa` is sanitized to be > 0 at construction, so the
        // altitude is finite whenever the pressure is valid.
        let altitude = altitude_from_pressure_m(reading.pressure_hpa, self.config.sea_level_hpa);

        // Expected-altitude band constraint.
        if altitude < self.config.expected_altitude_min_m
            || altitude > self.config.expected_altitude_max_m
        {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }

        // Implausible altitude jump over the trailing window (velocity-anomaly
        // analog for the vertical axis).
        let mut history = self
            .source
            .read_pressure_history(self.config.history_window_ms)?;
        if has_altitude_jump(
            &mut history,
            &reading,
            self.config.sea_level_hpa,
            self.config.max_altitude_jump_m,
        ) {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(AntiSpoofSignals {
                    velocity_anomaly: Some(true),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }

        // Confidence: capped at `base_confidence` (sanitized to [0, 1] at
        // construction). Barometric altitude is a weak corroborating signal, so
        // an accepted reading is reported at the configured ceiling, never more.
        Ok(self.evidence(challenge, now_ms, self.config.base_confidence, None))
    }
}

/// Whether any consecutive pair of readings (ordered by time) implies an
/// altitude change larger than `max_altitude_jump_m`.
///
/// The current `reading` is also compared against the most recent history
/// sample, so a jump between the trailing window and "now" is detected even when
/// the history is internally flat.
///
/// Non-physical history readings are ignored, matching how the current reading's
/// structural-sanity check treats them.
fn has_altitude_jump(
    readings: &mut [BaroReading],
    current: &BaroReading,
    sea_level_hpa: f64,
    max_altitude_jump_m: f64,
) -> bool {
    readings.sort_by_key(|r| r.t_ms);
    for pair in readings.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        if !a.pressure_valid() || !b.pressure_valid() {
            continue;
        }
        if altitude_delta(a, b, sea_level_hpa) > max_altitude_jump_m {
            return true;
        }
    }
    // Compare the latest valid history sample with the current reading.
    if current.pressure_valid() {
        if let Some(last) = readings.iter().rev().find(|r| r.pressure_valid()) {
            if altitude_delta(last, current, sea_level_hpa) > max_altitude_jump_m {
                return true;
            }
        }
    }
    false
}

/// Absolute altitude difference between two valid readings.
fn altitude_delta(a: &BaroReading, b: &BaroReading, sea_level_hpa: f64) -> f64 {
    let alt_a = altitude_from_pressure_m(a.pressure_hpa, sea_level_hpa);
    let alt_b = altitude_from_pressure_m(b.pressure_hpa, sea_level_hpa);
    (alt_b - alt_a).abs()
}
