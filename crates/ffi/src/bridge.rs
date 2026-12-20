//! Shared FFI types and helpers for the native `*Source` callback bridges.
//!
//! Every bridge module (`ble`, `wifi`, `uwb`, `nfc`, `tee_attest`, `ultrasonic`,
//! `biometric`) follows the same shape as the reference GNSS bridge:
//!
//! 1. a `#[uniffi::export(callback_interface)] trait *SourceCallback` with the
//!    same methods as the provider crate's `*Source` trait, using FFI-safe
//!    mirrors for its reading types;
//! 2. a `Callback*Source` adapter implementing the provider's real `*Source`
//!    trait by forwarding to the foreign callback;
//! 3. exported `*_verify(callback, challenge, now_ms)` functions that validate
//!    the challenge, run the unmodified provider over the adapter, and map the
//!    resulting evidence back across the boundary.
//!
//! The helpers here centralise the parts that must behave identically for every
//! bridge: the availability/permission mirrors, challenge validation before the
//! callback is consulted, the optional system-clock fallback, and the mapping
//! of a callback's operational error to a core provider error.

use kairotopos_core::provider::{
    AvailabilityReport as CoreAvailabilityReport, PermissionReport as CorePermissionReport,
};
use kairotopos_core::types::PresenceChallenge as CorePresenceChallenge;

use crate::{FfiError, PresenceChallenge};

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

/// Resolve the verification clock: an explicit `now_ms` or the system clock.
///
/// Shared by every bridge so that `now_ms = None` behaves identically across
/// providers (and a pre-epoch/unsupported system clock surfaces as
/// [`FfiError::Core`] rather than a panic).
pub(crate) fn resolve_now_ms(now_ms: Option<u64>) -> Result<u64, FfiError> {
    match now_ms {
        Some(now_ms) => Ok(now_ms),
        None => Ok(kairotopos_core::challenge::system_time_ms()?),
    }
}

/// Convert and validate an FFI challenge before any callback is consulted.
///
/// The mirror conversion re-validates geo/metadata; `validate_challenge`
/// enforces the core structural and freshness rules (nonce length, expiry,
/// future skew) at the resolved `now_ms`. Every bridge calls this first, so an
/// invalid or expired challenge is an `Err` even if the native source would
/// have returned data.
pub(crate) fn prepare_challenge(
    challenge: &PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<(CorePresenceChallenge, u64), FfiError> {
    let core_challenge = challenge.to_core()?;
    let now = resolve_now_ms(now_ms)?;
    kairotopos_core::validate_challenge(&core_challenge, now)?;
    Ok((core_challenge, now))
}

/// Map a callback's operational error into a core provider error for `provider`.
///
/// Verification rejections never travel through this path: a callback returns
/// invalid or mocked readings as data (an `Ok` value), and the provider turns
/// them into `Ok(evidence { confidence: 0.0 })`. Only a genuine operational
/// failure (sensor unavailable, permission revoked, I/O error) is an `Err` in
/// the callback and becomes `Error::Provider` here.
pub(crate) fn provider_error(provider: &'static str, error: FfiError) -> kairotopos_core::Error {
    kairotopos_core::Error::Provider(provider.to_string(), error.to_string())
}
