//! # kairotopos-provider-gnss
//!
//! GNSS presence provider: proves (weakly) that the device is inside a
//! geofence and applies anti-spoofing checks (OS mock-location flag and
//! velocity anomaly detection).
//!
//! The provider is **pure logic**: it consumes fixes through the
//! [`GnssSource`] trait, which the native/FFI layer implements. A GNSS fix is a
//! self-asserted location *claim*, not a challenge-response proof, so this
//! provider caps its confidence below 1.0 and must be fused with a stronger
//! modality (QR/BLE-GATT/NFC) to reach a high-assurance decision.

use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, GeoPoint, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;
use kairotopos_geo::{point_in_polygon, point_in_radius, speed_mps};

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
    /// Reject an implied speed above this bound (m/s).
    pub max_velocity_mps: f64,
    /// Minimum satellites for a usable fix.
    pub min_satellites: u8,
    /// Reject fixes with horizontal accuracy above this (m).
    pub max_horizontal_accuracy_m: f64,
    /// Reject fixes older than this (ms).
    pub max_fix_age_ms: u64,
    /// Trailing window used for velocity analysis (ms).
    pub velocity_window_ms: u64,
    /// Upper confidence bound for a clean fix (GNSS is never full proof).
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
            base_confidence: 0.9,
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

    pub fn with_config(mut self, config: GnssProviderConfig) -> Self {
        self.config = config;
        self
    }

    /// Override the current time for deterministic tests.
    pub fn with_now_ms(mut self, now_ms: u64) -> Self {
        self.now_ms = Some(now_ms);
        self
    }

    fn now(&self) -> u64 {
        self.now_ms.unwrap_or_else(system_time_ms)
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
            kind: EvidenceKind::Gnss,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw: None,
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
        let now_ms = self.now();
        let fix = self.source.current_fix()?;

        // Structural sanity before anything else.
        if !fix.coordinates_valid() {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }
        if !fix.horizontal_accuracy_m.is_finite() || fix.horizontal_accuracy_m < 0.0 {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }

        // OS-reported mock location.
        if fix.is_mocked {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(AntiSpoofSignals {
                    mock_location_detected: Some(true),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }

        // Geofence constraints (all present constraints must hold).
        if let Some(geo) = &challenge.geo {
            if let (Some(center), Some(radius_m)) = (&geo.center, geo.radius_meters) {
                if !point_in_radius(&fix.position(), center, radius_m) {
                    return Ok(self.evidence(challenge, now_ms, 0.0, None));
                }
            }
            if let Some(polygon) = &geo.polygon {
                if !point_in_polygon(&fix.position(), polygon) {
                    return Ok(self.evidence(challenge, now_ms, 0.0, None));
                }
            }
        }

        // Fix quality thresholds.
        if fix.satellites_used < self.config.min_satellites {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }
        if fix.horizontal_accuracy_m > self.config.max_horizontal_accuracy_m {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }
        if now_ms.saturating_sub(fix.utc_time_ms) > self.config.max_fix_age_ms {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }

        // Velocity anomaly over the trailing window.
        if has_velocity_anomaly(
            &self.source.recent_fixes(self.config.velocity_window_ms),
            self.config.max_velocity_mps,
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

        // Confidence: base (≤0.9) scaled by accuracy quality and satellite count.
        let accuracy_factor = 1.0
            - (fix.horizontal_accuracy_m / self.config.max_horizontal_accuracy_m).clamp(0.0, 1.0);
        let satellite_factor = (f64::from(fix.satellites_used) / 8.0).clamp(0.0, 1.0);
        let confidence =
            (self.config.base_confidence * accuracy_factor * satellite_factor).clamp(0.0, 1.0);

        Ok(self.evidence(challenge, now_ms, confidence, None))
    }
}

fn has_velocity_anomaly(fixes: &[GnssFix], max_velocity_mps: f64) -> bool {
    if fixes.len() < 2 {
        return false;
    }
    let mut sorted: Vec<&GnssFix> = fixes.iter().collect();
    sorted.sort_by_key(|f| f.utc_time_ms);
    for pair in sorted.windows(2) {
        let a = pair[0];
        let b = pair[1];
        if let Some(speed) = speed_mps(&a.position(), a.utc_time_ms, &b.position(), b.utc_time_ms) {
            if speed > max_velocity_mps {
                return true;
            }
        }
    }
    false
}
