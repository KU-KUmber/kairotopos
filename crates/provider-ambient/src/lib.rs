//! # kairotopos-provider-ambient
//!
//! Ambient environment presence provider: cross-checks a device's self-reported
//! ambient reading (noise, light, temperature) against configured expected
//! ranges. Because ambient sensors are trivially spoofable (a speaker, a lamp, a
//! heater), this provider contributes only a very weak, corroboration-only
//! confidence and must be fused with a stronger modality to reach a
//! high-assurance decision.
//!
//! The provider is **pure logic**: it consumes readings through the
//! [`AmbientSource`] trait, which the native/FFI layer implements.

use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId};
use kairotopos_core::Result;

/// A single ambient environment reading. Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct AmbientReading {
    /// Sound pressure level in decibels (dBA), when a microphone is present.
    pub noise_db: Option<f64>,
    /// Illuminance in lux, when a light sensor is present.
    pub light_lux: Option<f64>,
    /// Ambient temperature in degrees Celsius, when a temperature sensor is present.
    pub temperature_c: Option<f64>,
    /// Reading time in Unix milliseconds.
    pub t_ms: u64,
}

impl AmbientReading {
    /// Whether every present sensor value is finite.
    ///
    /// A missing (`None`) channel is ignored; it does not make the reading
    /// non-finite.
    pub fn finite(&self) -> bool {
        self.noise_db.is_none_or(f64::is_finite)
            && self.light_lux.is_none_or(f64::is_finite)
            && self.temperature_c.is_none_or(f64::is_finite)
    }

    /// Whether at least one sensor channel is present.
    ///
    /// A reading with all three channels `None` carries no evidence and is
    /// rejected by the provider.
    pub fn has_evidence(&self) -> bool {
        self.noise_db.is_some() || self.light_lux.is_some() || self.temperature_c.is_some()
    }
}

/// The hardware abstraction the native/FFI layer implements.
pub trait AmbientSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// Take the current ambient reading.
    fn read(&self) -> Result<AmbientReading>;
    /// Readings observed within the given trailing window (for cross-checking).
    fn read_history(&self, window_ms: u64) -> Result<Vec<AmbientReading>>;
}

/// Tunable thresholds for the ambient provider.
#[derive(Debug, Clone)]
pub struct AmbientProviderConfig {
    /// Minimum acceptable sound level (dBA). `None` disables the lower bound.
    pub noise_db_min: Option<f64>,
    /// Maximum acceptable sound level (dBA). `None` disables the upper bound.
    pub noise_db_max: Option<f64>,
    /// Minimum acceptable illuminance (lux). `None` disables the lower bound.
    pub light_lux_min: Option<f64>,
    /// Maximum acceptable illuminance (lux). `None` disables the upper bound.
    pub light_lux_max: Option<f64>,
    /// Minimum acceptable temperature (°C). `None` disables the lower bound.
    pub temperature_c_min: Option<f64>,
    /// Maximum acceptable temperature (°C). `None` disables the upper bound.
    pub temperature_c_max: Option<f64>,
    /// Upper confidence bound; ambient is corroboration only. Must be within (0, 1].
    pub base_confidence: f64,
}

impl Default for AmbientProviderConfig {
    fn default() -> Self {
        Self {
            noise_db_min: None,
            noise_db_max: None,
            light_lux_min: None,
            light_lux_max: None,
            temperature_c_min: None,
            temperature_c_max: None,
            base_confidence: 0.4,
        }
    }
}

impl AmbientProviderConfig {
    /// Validate that every threshold is physically sane.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        validate_bound("noise_db_min", self.noise_db_min)?;
        validate_bound("noise_db_max", self.noise_db_max)?;
        validate_bound("light_lux_min", self.light_lux_min)?;
        validate_bound("light_lux_max", self.light_lux_max)?;
        validate_bound("temperature_c_min", self.temperature_c_min)?;
        validate_bound("temperature_c_max", self.temperature_c_max)?;

        validate_range("noise_db", self.noise_db_min, self.noise_db_max)?;
        validate_range("light_lux", self.light_lux_min, self.light_lux_max)?;
        validate_range(
            "temperature_c",
            self.temperature_c_min,
            self.temperature_c_max,
        )?;

        if !self.base_confidence.is_finite()
            || self.base_confidence <= 0.0
            || self.base_confidence > 1.0
        {
            return Err(format!(
                "base_confidence must be within (0.0, 1.0], got {}",
                self.base_confidence
            ));
        }
        Ok(())
    }

    /// Return a copy with any invalid field replaced by its default value.
    ///
    /// Non-finite bounds are dropped (treated as unconfigured) and an invalid
    /// `base_confidence` reverts to the default, so the provider's downstream
    /// math can never emit a non-finite confidence.
    fn sanitized(&self) -> Self {
        let defaults = Self::default();
        Self {
            noise_db_min: finite_only(self.noise_db_min),
            noise_db_max: finite_only(self.noise_db_max),
            light_lux_min: finite_only(self.light_lux_min),
            light_lux_max: finite_only(self.light_lux_max),
            temperature_c_min: finite_only(self.temperature_c_min),
            temperature_c_max: finite_only(self.temperature_c_max),
            base_confidence: if self.base_confidence.is_finite() && self.base_confidence > 0.0 {
                self.base_confidence.min(1.0)
            } else {
                defaults.base_confidence
            },
        }
    }
}

/// Ambient presence provider.
pub struct AmbientPresenceProvider {
    source: Arc<dyn AmbientSource>,
    config: AmbientProviderConfig,
    now_ms: Option<u64>,
}

impl AmbientPresenceProvider {
    pub fn new(source: Arc<dyn AmbientSource>) -> Self {
        Self {
            source,
            config: AmbientProviderConfig::default(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields to their defaults
    /// so that the provider can never emit non-finite confidence. Use
    /// [`AmbientProviderConfig::validate`] first to reject a bad config explicitly.
    pub fn with_config(mut self, config: AmbientProviderConfig) -> Self {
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
    ) -> PresenceEvidence {
        PresenceEvidence {
            provider_id: self.id(),
            kind: EvidenceKind::Ambient,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw: None,
            anti_spoof: None,
        }
    }
}

impl PresenceProvider for AmbientPresenceProvider {
    fn id(&self) -> ProviderId {
        "ambient".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let reading = self.source.read()?;

        // Structural sanity: a reading with no sensor fields is no evidence.
        if !reading.has_evidence() {
            return Ok(self.evidence(challenge, now_ms, 0.0));
        }

        // Non-finite values are rejected outright.
        if !reading.finite() {
            return Ok(self.evidence(challenge, now_ms, 0.0));
        }

        // Every present reading must fall within its configured range.
        if let Some(noise) = reading.noise_db {
            if !within_range(noise, self.config.noise_db_min, self.config.noise_db_max) {
                return Ok(self.evidence(challenge, now_ms, 0.0));
            }
        }
        if let Some(light) = reading.light_lux {
            if !within_range(light, self.config.light_lux_min, self.config.light_lux_max) {
                return Ok(self.evidence(challenge, now_ms, 0.0));
            }
        }
        if let Some(temp) = reading.temperature_c {
            if !within_range(
                temp,
                self.config.temperature_c_min,
                self.config.temperature_c_max,
            ) {
                return Ok(self.evidence(challenge, now_ms, 0.0));
            }
        }

        // Ambient is corroboration only: accept at the (sanitized) base confidence.
        let confidence = self.config.base_confidence.clamp(0.0, 1.0);
        Ok(self.evidence(challenge, now_ms, confidence))
    }
}

/// Drop a non-finite bound (treat it as unconfigured).
fn finite_only(value: Option<f64>) -> Option<f64> {
    match value {
        Some(v) if v.is_finite() => Some(v),
        _ => None,
    }
}

fn validate_bound(name: &str, value: Option<f64>) -> std::result::Result<(), String> {
    if let Some(v) = value {
        if !v.is_finite() {
            return Err(format!("{} must be finite, got {}", name, v));
        }
    }
    Ok(())
}

fn validate_range(
    name: &str,
    min: Option<f64>,
    max: Option<f64>,
) -> std::result::Result<(), String> {
    if let (Some(min), Some(max)) = (min, max) {
        if min > max {
            return Err(format!(
                "{} min must be <= max, got min={} max={}",
                name, min, max
            ));
        }
    }
    Ok(())
}

/// Whether `value` falls inside `[min, max]`, with `None` bounds ignored.
fn within_range(value: f64, min: Option<f64>, max: Option<f64>) -> bool {
    if let Some(min) = min {
        if value < min {
            return false;
        }
    }
    if let Some(max) = max {
        if value > max {
            return false;
        }
    }
    true
}
