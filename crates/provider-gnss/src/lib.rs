//! # kairotopos-provider-gnss
//!
//! GNSS presence provider: proves (weakly) that the device is inside a
//! geofence and applies anti-spoofing checks (OS mock-location flag and
//! velocity anomaly detection).
//!
//! The provider is **pure logic**: it consumes fixes through the
//! [`GnssSource`] trait, which the native/FFI layer implements. A GNSS fix is a
//! self-asserted location *claim*, not a challenge-response proof, so this
//! provider defaults to a confidence ceiling below 1.0 and must be fused with a
//! stronger modality (QR/BLE-GATT/NFC) to reach a high-assurance decision.
//!
//! OSNMA status, constellation count and mean C/N0 are **client-provided hints**
//! surfaced in [`GnssFix`] and echoed into `evidence.raw`: they downgrade weak
//! or explicitly-unauthenticated fixes but never raise the ceiling, and are
//! re-verified server-side.

use std::collections::BTreeMap;
use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, GeoPoint, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;
use kairotopos_geo::{point_in_polygon, point_in_radius, speed_mps};
use serde_json::Value;

/// Satellite count at which the quality factor saturates at 1.0.
const FULL_QUALITY_SATELLITES: f64 = 8.0;

/// Number of distinct constellations at which the multi-constellation factor
/// saturates at 1.0.
const FULL_QUALITY_CONSTELLATIONS: f64 = 3.0;
/// Mean C/N0 (dB-Hz) at which the signal-strength factor saturates at 1.0.
const FULL_QUALITY_CN0_DBHZ: f64 = 40.0;
/// Floor for the constellation / C/N0 quality factors, so a single weak signal
/// cannot zero a fix that already passed the hard thresholds.
const MIN_QUALITY_FACTOR: f64 = 0.5;
/// Confidence factor applied to an explicitly OSNMA-unauthenticated fix.
const OSNMA_UNAUTHENTICATED_FACTOR: f64 = 0.5;

/// A single GNSS fix. Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct GnssFix {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_m: Option<f64>,
    /// Horizontal accuracy (68% CEP) in meters. Must be finite and ≥ 0.
    pub horizontal_accuracy_m: f64,
    /// Device-reported speed in m/s (informational).
    pub speed_mps: Option<f64>,
    /// Device-reported bearing in degrees (informational).
    pub bearing_deg: Option<f64>,
    /// Fix time in Unix milliseconds.
    pub utc_time_ms: u64,
    pub satellites_used: u8,
    /// OS-reported mock-location flag.
    pub is_mocked: bool,
    /// OSNMA (Galileo Open Service Navigation Message Authentication) status as
    /// reported by the platform.
    ///
    /// **Client-provided hint** (not a certified verdict): `Some(false)` means
    /// the platform reported the fix as unauthenticated and downgrades
    /// confidence; `Some(true)` is recorded as a positive signal but does not,
    /// on its own, raise the ceiling. `None` means the platform did not report
    /// it. Server-side re-verification is authoritative.
    pub osnma_authenticated: Option<bool>,
    /// Number of distinct GNSS constellations contributing to the fix.
    ///
    /// **Client-provided hint**: a higher count is a weak multi-constellation
    /// consistency signal and raises the quality factor up to a saturation
    /// point. `None` means not reported.
    pub constellation_count: Option<u8>,
    /// Mean carrier-to-noise density (C/N0) across satellites, in dB-Hz.
    ///
    /// **Client-provided hint**: a weak C/N0 is a spoofing/resilience signal and
    /// lowers the quality factor. `None` means not reported.
    pub mean_cn0_dbhz: Option<f64>,
}

impl GnssFix {
    /// Whether latitude/longitude are finite and within WGS84 bounds.
    pub fn coordinates_valid(&self) -> bool {
        self.latitude.is_finite()
            && self.longitude.is_finite()
            && (-90.0..=90.0).contains(&self.latitude)
            && (-180.0..=180.0).contains(&self.longitude)
    }

    fn position(&self) -> GeoPoint {
        GeoPoint {
            latitude: self.latitude,
            longitude: self.longitude,
        }
    }
}

/// The hardware abstraction the native/FFI layer implements.
pub trait GnssSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    fn current_fix(&self) -> Result<GnssFix>;
    /// Fixes observed within the given trailing window (for velocity analysis).
    fn recent_fixes(&self, window_ms: u64) -> Vec<GnssFix>;
}

/// Tunable thresholds for the GNSS provider.
#[derive(Debug, Clone)]
pub struct GnssProviderConfig {
    /// Reject an implied speed above this bound (m/s). Must be finite and > 0.
    pub max_velocity_mps: f64,
    /// Minimum satellites for a usable fix. Must be at least 1.
    pub min_satellites: u8,
    /// Reject fixes with horizontal accuracy above this (m). Must be finite and > 0.
    pub max_horizontal_accuracy_m: f64,
    /// Reject fixes older than this (ms).
    pub max_fix_age_ms: u64,
    /// Trailing window used for velocity analysis (ms). Must be > 0.
    pub velocity_window_ms: u64,
    /// Upper confidence bound for a clean fix. Default `0.45`: a GNSS fix is a
    /// self-asserted, trivially spoofable coordinate (the OS mock flag is a
    /// speed bump), so it must not reach the default `0.5` policy threshold on
    /// its own. Must be within [0, 1].
    pub base_confidence: f64,
}

impl Default for GnssProviderConfig {
    fn default() -> Self {
        Self {
            max_velocity_mps: 250.0,
            min_satellites: 4,
            max_horizontal_accuracy_m: 50.0,
            max_fix_age_ms: 30_000,
            velocity_window_ms: 10_000,
            base_confidence: 0.45,
        }
    }
}

impl GnssProviderConfig {
    /// Validate that every threshold is physically sane.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !self.max_velocity_mps.is_finite() || self.max_velocity_mps <= 0.0 {
            return Err(format!(
                "max_velocity_mps must be finite and > 0, got {}",
                self.max_velocity_mps
            ));
        }
        if self.min_satellites == 0 {
            return Err(format!(
                "min_satellites must be at least 1, got {}",
                self.min_satellites
            ));
        }
        if !self.max_horizontal_accuracy_m.is_finite() || self.max_horizontal_accuracy_m <= 0.0 {
            return Err(format!(
                "max_horizontal_accuracy_m must be finite and > 0, got {}",
                self.max_horizontal_accuracy_m
            ));
        }
        if self.velocity_window_ms == 0 {
            return Err("velocity_window_ms must be > 0".to_string());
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
            max_velocity_mps: if self.max_velocity_mps.is_finite() && self.max_velocity_mps > 0.0 {
                self.max_velocity_mps
            } else {
                defaults.max_velocity_mps
            },
            min_satellites: if self.min_satellites > 0 {
                self.min_satellites
            } else {
                defaults.min_satellites
            },
            max_horizontal_accuracy_m: if self.max_horizontal_accuracy_m.is_finite()
                && self.max_horizontal_accuracy_m > 0.0
            {
                self.max_horizontal_accuracy_m
            } else {
                defaults.max_horizontal_accuracy_m
            },
            max_fix_age_ms: self.max_fix_age_ms,
            velocity_window_ms: if self.velocity_window_ms > 0 {
                self.velocity_window_ms
            } else {
                defaults.velocity_window_ms
            },
            base_confidence: if self.base_confidence.is_finite() {
                self.base_confidence.clamp(0.0, 1.0)
            } else {
                defaults.base_confidence
            },
        }
    }
}

/// GNSS presence provider.
pub struct GnssPresenceProvider {
    source: Arc<dyn GnssSource>,
    config: GnssProviderConfig,
    now_ms: Option<u64>,
}

impl GnssPresenceProvider {
    pub fn new(source: Arc<dyn GnssSource>) -> Self {
        Self {
            source,
            config: GnssProviderConfig::default(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields to their defaults
    /// so that the provider can never emit non-finite confidence. Use
    /// [`GnssProviderConfig::validate`] first to reject a bad config explicitly.
    pub fn with_config(mut self, config: GnssProviderConfig) -> Self {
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
        raw: Option<BTreeMap<String, Value>>,
        anti_spoof: Option<AntiSpoofSignals>,
    ) -> PresenceEvidence {
        PresenceEvidence {
            provider_id: self.id(),
            kind: EvidenceKind::Gnss,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw,
            anti_spoof,
        }
    }
}

impl PresenceProvider for GnssPresenceProvider {
    fn id(&self) -> ProviderId {
        "gnss".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let fix = self.source.current_fix()?;

        // Structural sanity before anything else.
        if !fix.coordinates_valid() {
            return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
        }
        if !fix.horizontal_accuracy_m.is_finite() || fix.horizontal_accuracy_m < 0.0 {
            return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
        }

        // OS-reported mock location.
        if fix.is_mocked {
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

        // Geofence constraints (all present constraints must hold).
        if let Some(geo) = &challenge.geo {
            let position = fix.position();
            if let (Some(center), Some(radius_m)) = (&geo.center, geo.radius_meters) {
                if !point_in_radius(&position, center, radius_m) {
                    return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
                }
            }
            if let Some(polygon) = &geo.polygon {
                if !point_in_polygon(&position, polygon) {
                    return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
                }
            }
        }

        // Fix quality thresholds.
        if fix.satellites_used < self.config.min_satellites {
            return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
        }
        if fix.horizontal_accuracy_m > self.config.max_horizontal_accuracy_m {
            return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
        }
        if now_ms.saturating_sub(fix.utc_time_ms) > self.config.max_fix_age_ms {
            return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
        }

        // Velocity anomaly over the trailing window.
        let mut recent = self.source.recent_fixes(self.config.velocity_window_ms);
        if has_velocity_anomaly(&mut recent, self.config.max_velocity_mps) {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                None,
                Some(AntiSpoofSignals {
                    velocity_anomaly: Some(true),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }

        // Confidence: base (≤1.0) scaled by accuracy quality, satellite count,
        // and — when the native layer reports them — multi-constellation count,
        // mean C/N0, and OSNMA status. The last three are client-provided hints
        // (recorded in `raw` for server-side re-verification) and never raise the
        // ceiling; they only downgrade weak or explicitly-unauthenticated fixes.
        //
        // `max_horizontal_accuracy_m` and `base_confidence` are sanitized at
        // construction, so the divisions stay finite; the final clamp guarantees
        // the result is always within [0, 1].
        let accuracy_factor = 1.0
            - (fix.horizontal_accuracy_m / self.config.max_horizontal_accuracy_m).clamp(0.0, 1.0);
        let satellite_factor =
            (f64::from(fix.satellites_used) / FULL_QUALITY_SATELLITES).clamp(0.0, 1.0);
        let constellation_factor = fix
            .constellation_count
            .map(|count| {
                (f64::from(count) / FULL_QUALITY_CONSTELLATIONS).clamp(MIN_QUALITY_FACTOR, 1.0)
            })
            .unwrap_or(1.0);
        let cn0_factor = fix
            .mean_cn0_dbhz
            .map(|cn0| (cn0 / FULL_QUALITY_CN0_DBHZ).clamp(MIN_QUALITY_FACTOR, 1.0))
            .unwrap_or(1.0);
        let osnma_factor = match fix.osnma_authenticated {
            Some(false) => OSNMA_UNAUTHENTICATED_FACTOR,
            _ => 1.0,
        };
        let confidence = (self.config.base_confidence
            * accuracy_factor
            * satellite_factor
            * constellation_factor
            * cn0_factor
            * osnma_factor)
            .clamp(0.0, 1.0);

        // Record the client-provided hints for audit / server re-verification.
        let mut raw = BTreeMap::new();
        if let Some(osnma) = fix.osnma_authenticated {
            raw.insert("osnma_authenticated".to_string(), Value::Bool(osnma));
        }
        if let Some(count) = fix.constellation_count {
            raw.insert("constellation_count".to_string(), Value::from(count));
        }
        if let Some(cn0) = fix.mean_cn0_dbhz {
            raw.insert("mean_cn0_dbhz".to_string(), Value::from(cn0));
        }
        let raw = if raw.is_empty() { None } else { Some(raw) };

        Ok(self.evidence(challenge, now_ms, confidence, raw, None))
    }
}

fn has_velocity_anomaly(fixes: &mut [GnssFix], max_velocity_mps: f64) -> bool {
    if fixes.len() < 2 {
        return false;
    }
    fixes.sort_by_key(|f| f.utc_time_ms);
    for pair in fixes.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        if let Some(speed) = speed_mps(&a.position(), a.utc_time_ms, &b.position(), b.utc_time_ms) {
            if speed > max_velocity_mps {
                return true;
            }
        }
    }
    false
}
