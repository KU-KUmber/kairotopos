//! GNSS `*Source` callback bridge: the reference proof of how native Swift/Kotlin
//! code can implement a provider's sensor trait.
//!
//! `kairotopos-provider-gnss` consumes sensor reads through its `GnssSource`
//! trait ([`kairotopos_provider_gnss::GnssSource`]). uniffi cannot export Rust
//! traits directly, so this module declares [`GnssSourceCallback`] — a
//! `#[uniffi::export(callback_interface)]` trait with the same shape, using
//! FFI-safe mirrors for its reading types — and [`CallbackGnssSource`], a thin
//! Rust adapter that wraps any foreign implementation of the callback and
//! implements the provider's real `GnssSource` trait. The exported
//! [`gnss_verify`], [`gnss_check_availability`], and [`gnss_request_permissions`]
//! functions then run the unmodified provider over the callback.
//!
//! ```text
//! Swift/Kotlin (CLLocationManager / FusedLocationProvider)
//!     implements GnssSourceCallback
//!            │  uniffi callback vtable
//!            ▼
//! CallbackGnssSource : kairotopos_provider_gnss::GnssSource
//!            │
//!            ▼
//! GnssPresenceProvider (pure logic: geofence, mock/velocity/quality checks)
//! ```
//!
//! The callback's `current_fix()` should return `Err` only for an *operational*
//! failure (sensor unavailable, permission revoked, I/O error). A fix that is
//! merely invalid (bad coordinates, mocked, stale) must be returned as a
//! `GnssFix`; the provider turns that into `Ok(evidence { confidence: 0.0 })`
//! with the relevant anti-spoof signal, keeping verification rejections
//! distinct from broken sensors.

use std::sync::Arc;

use kairotopos_core::provider::{
    AvailabilityReport as CoreAvailabilityReport, PermissionReport as CorePermissionReport,
    PresenceProvider,
};
use kairotopos_provider_gnss::{GnssFix as CoreGnssFix, GnssPresenceProvider, GnssSource};

use crate::{FfiError, PresenceChallenge, PresenceEvidence};

/// FFI mirror of `kairotopos_core::provider::AvailabilityReport`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AvailabilityReport {
    pub available: bool,
    pub reason: Option<String>,
    pub requires_permissions: bool,
}

impl AvailabilityReport {
    /// Convert to the core availability report (lossless).
    pub fn to_core(&self) -> CoreAvailabilityReport {
        CoreAvailabilityReport {
            available: self.available,
            reason: self.reason.clone(),
            requires_permissions: self.requires_permissions,
        }
    }

    /// Build an FFI availability report from the core type (lossless).
    pub fn from_core(report: &CoreAvailabilityReport) -> Self {
        Self {
            available: report.available,
            reason: report.reason.clone(),
            requires_permissions: report.requires_permissions,
        }
    }
}

impl From<AvailabilityReport> for CoreAvailabilityReport {
    fn from(report: AvailabilityReport) -> Self {
        report.to_core()
    }
}

impl From<&CoreAvailabilityReport> for AvailabilityReport {
    fn from(report: &CoreAvailabilityReport) -> Self {
        Self::from_core(report)
    }
}

/// FFI mirror of `kairotopos_core::provider::PermissionReport`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PermissionReport {
    pub granted: bool,
    pub missing: Vec<String>,
    pub permanently_denied: bool,
}

impl PermissionReport {
    /// Convert to the core permission report (lossless).
    pub fn to_core(&self) -> CorePermissionReport {
        CorePermissionReport {
            granted: self.granted,
            missing: self.missing.clone(),
            permanently_denied: self.permanently_denied,
        }
    }

    /// Build an FFI permission report from the core type (lossless).
    pub fn from_core(report: &CorePermissionReport) -> Self {
        Self {
            granted: report.granted,
            missing: report.missing.clone(),
            permanently_denied: report.permanently_denied,
        }
    }
}

impl From<PermissionReport> for CorePermissionReport {
    fn from(report: PermissionReport) -> Self {
        report.to_core()
    }
}

impl From<&CorePermissionReport> for PermissionReport {
    fn from(report: &CorePermissionReport) -> Self {
        Self::from_core(report)
    }
}

/// FFI mirror of `kairotopos_provider_gnss::GnssFix`.
///
/// The conversion is deliberately lossless and infallible: the GNSS provider
/// owns the validation/fail-closed policy. In particular, non-finite or
/// out-of-range coordinates and a non-finite/negative horizontal accuracy make
/// the provider return `Ok(evidence { confidence: 0.0 })` (a verification
/// rejection), not an error. A `is_mocked` fix yields zero confidence plus
/// `anti_spoof.mock_location_detected = Some(true)`.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct GnssFix {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_m: Option<f64>,
    /// Horizontal accuracy (68% CEP) in meters; finite and `>= 0` for a usable fix.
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
    /// Lossless conversion to the provider's fix type.
    pub fn to_core(&self) -> CoreGnssFix {
        CoreGnssFix {
            latitude: self.latitude,
            longitude: self.longitude,
            altitude_m: self.altitude_m,
            horizontal_accuracy_m: self.horizontal_accuracy_m,
            speed_mps: self.speed_mps,
            bearing_deg: self.bearing_deg,
            utc_time_ms: self.utc_time_ms,
            satellites_used: self.satellites_used,
            is_mocked: self.is_mocked,
        }
    }

    /// Build an FFI fix from the provider's fix type (lossless).
    pub fn from_core(fix: &CoreGnssFix) -> Self {
        Self {
            latitude: fix.latitude,
            longitude: fix.longitude,
            altitude_m: fix.altitude_m,
            horizontal_accuracy_m: fix.horizontal_accuracy_m,
            speed_mps: fix.speed_mps,
            bearing_deg: fix.bearing_deg,
            utc_time_ms: fix.utc_time_ms,
            satellites_used: fix.satellites_used,
            is_mocked: fix.is_mocked,
        }
    }
}

impl From<GnssFix> for CoreGnssFix {
    fn from(fix: GnssFix) -> Self {
        fix.to_core()
    }
}

impl From<&CoreGnssFix> for GnssFix {
    fn from(fix: &CoreGnssFix) -> Self {
        Self::from_core(fix)
    }
}

/// Callback interface the native layer implements to provide GNSS readings.
///
/// It mirrors [`kairotopos_provider_gnss::GnssSource`] method-for-method, with
/// FFI-safe types. Swift/Kotlin implement this over the platform location APIs
/// and hand an instance to [`gnss_verify`] (or the other bridge exports).
#[uniffi::export(callback_interface)]
pub trait GnssSourceCallback: Send + Sync {
    /// Whether GNSS is currently usable on this device.
    fn check_availability(&self) -> AvailabilityReport;
    /// Request (or report) the OS location-permission state.
    fn request_permissions(&self) -> PermissionReport;
    /// Latest fix; return `Err` only for an operational sensor failure.
    fn current_fix(&self) -> Result<GnssFix, FfiError>;
    /// Fixes observed within the trailing `window_ms` (for velocity analysis).
    fn recent_fixes(&self, window_ms: u64) -> Vec<GnssFix>;
}

/// Adapter implementing the provider crate's `GnssSource` trait by forwarding
/// every call to a foreign [`GnssSourceCallback`] implementation.
pub struct CallbackGnssSource {
    callback: Box<dyn GnssSourceCallback>,
}

impl CallbackGnssSource {
    /// Wrap a foreign callback in the Rust adapter.
    pub fn new(callback: Box<dyn GnssSourceCallback>) -> Self {
        Self { callback }
    }
}

fn provider_error(error: FfiError) -> kairotopos_core::Error {
    kairotopos_core::Error::Provider("gnss".to_string(), error.to_string())
}

impl GnssSource for CallbackGnssSource {
    fn check_availability(&self) -> CoreAvailabilityReport {
        self.callback.check_availability().to_core()
    }

    fn request_permissions(&self) -> CorePermissionReport {
        self.callback.request_permissions().to_core()
    }

    fn current_fix(&self) -> kairotopos_core::Result<CoreGnssFix> {
        let fix = self.callback.current_fix().map_err(provider_error)?;
        Ok(fix.to_core())
    }

    fn recent_fixes(&self, window_ms: u64) -> Vec<CoreGnssFix> {
        self.callback
            .recent_fixes(window_ms)
            .into_iter()
            .map(|fix| fix.to_core())
            .collect()
    }
}

/// Report whether the native GNSS source is currently available.
#[uniffi::export]
pub fn gnss_check_availability(callback: Box<dyn GnssSourceCallback>) -> AvailabilityReport {
    let source = CallbackGnssSource::new(callback);
    AvailabilityReport::from_core(&source.check_availability())
}

/// Ask the native GNSS source to request/report OS permissions.
#[uniffi::export]
pub fn gnss_request_permissions(callback: Box<dyn GnssSourceCallback>) -> PermissionReport {
    let source = CallbackGnssSource::new(callback);
    PermissionReport::from_core(&source.request_permissions())
}

/// Run the GNSS presence provider over a native [`GnssSourceCallback`].
///
/// This is the callback-bridge equivalent of running `GnssPresenceProvider`
/// with its default configuration: the challenge is validated at `now_ms`
/// (system time when `None`), then the provider applies its anti-spoof checks
/// in order (structural sanity → mock location → geofence → fix quality →
/// velocity anomaly) and returns FFI evidence.
///
/// Returns `Err` only for operational failures (invalid challenge, system
/// clock error, or a `current_fix()` callback error). A rejected claim is
/// `Ok(PresenceEvidence)` with `confidence == 0.0`, per the core fail-closed
/// contract.
#[uniffi::export]
pub fn gnss_verify(
    callback: Box<dyn GnssSourceCallback>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let core_challenge = challenge.to_core()?;
    let now = match now_ms {
        Some(now_ms) => now_ms,
        None => kairotopos_core::challenge::system_time_ms()?,
    };
    kairotopos_core::validate_challenge(&core_challenge, now)?;
    let source: Arc<dyn GnssSource> = Arc::new(CallbackGnssSource::new(callback));
    let provider = GnssPresenceProvider::new(source).with_now_ms(now);
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}
