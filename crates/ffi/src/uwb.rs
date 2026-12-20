//! UWB `*Source` callback bridge.
//!
//! `kairotopos-provider-uwb` consumes ranging results through its
//! [`kairotopos_provider_uwb::UwbSource`] trait. This module exposes that seam
//! to Swift/Kotlin: [`UwbSourceCallback`] mirrors the trait with FFI-safe
//! reading mirrors, [`CallbackUwbSource`] adapts a foreign implementation to
//! the real `UwbSource` trait, and the exported functions run the unmodified
//! [`kairotopos_provider_uwb::UwbPresenceProvider`].
//!
//! ```text
//! Swift/Kotlin (AndroidX UWB P-STS / Apple NearbyInteraction)
//!     implements UwbSourceCallback
//!            │  uniffi callback vtable
//!            ▼
//! CallbackUwbSource : kairotopos_provider_uwb::UwbSource
//!            │
//!            ▼
//! UwbPresenceProvider (pure logic: freshness, secure-session token, peer
//!                      identity, distance/stddev bounds, azimuth sector)
//! ```
//!
//! ## Callback contract
//!
//! * `range_once(peer_id)` performs a plain (unauthenticated) range.
//! * `start_secure_session(peer_id, nonce)` opens a secure ranging session
//!   bound to the challenge nonce bytes and returns the authenticated range;
//!   the returned [`UwbRange::session_token`] must be non-empty.
//! * `Err` from either method is an operational failure (radio unavailable,
//!   session setup failed, I/O error) and is propagated. Invalid, stale, or
//!   token-less ranges are data: the provider rejects them fail-closed with
//!   `Ok(evidence { confidence: 0.0 })` and the relevant anti-spoof / `raw`
//!   markers.
//!
//! ## Security mode
//!
//! Only [`UwbSecurityMode::ProvisionedSts`] (FiRa 4.1 / AndroidX UWB P-STS
//! with per-session keys) provides PHY-level distance bounding. The provider's
//! default mode is the conservative [`UwbSecurityMode::ApplicationToken`],
//! which caps a securely-sessioned range at `0.45` and reports
//! `anti_spoof.distance_bounded = Some(false)`. A native layer that can assert
//! provisioned STS must opt in through [`uwb_verify_with_config`].
//!
//! ## Peer selection
//!
//! The peer ranged against is, in order: the `peer_id` argument of
//! [`uwb_verify_with_config`] when non-empty, else the challenge metadata entry
//! `uwb_peer_id` (or `peer_id`), else the empty string (which lets the native
//! layer pick its default/bonded peer). [`uwb_verify`] uses the default
//! configuration (peer from metadata, or empty) and the default secure-session
//! requirement.

use std::sync::Arc;

use kairotopos_core::provider::PresenceProvider;
use kairotopos_provider_uwb::{
    UwbPresenceProvider, UwbProviderConfig as CoreUwbProviderConfig, UwbRange as CoreUwbRange,
    UwbSecurityMode as CoreUwbSecurityMode, UwbSource,
};

use crate::bridge::{prepare_challenge, provider_error, AvailabilityReport, PermissionReport};
use crate::{FfiError, PresenceChallenge, PresenceEvidence};

/// FFI mirror of `kairotopos_provider_uwb::UwbSecurityMode`.
///
/// What `start_secure_session`'s returned token actually proves:
///
/// * [`UwbSecurityMode::ApplicationToken`] (default) — opaque app-level token,
///   relay-vulnerable; confidence capped at `0.45`, not distance-bounded.
/// * [`UwbSecurityMode::StaticSts`] — legacy static STS, relay-vulnerable;
///   confidence capped at `0.45`, not distance-bounded.
/// * [`UwbSecurityMode::ProvisionedSts`] — per-session keys (FiRa 4.1 /
///   AndroidX UWB P-STS); the only mode that may reach `base_confidence` and
///   report `distance_bounded = Some(true)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UwbSecurityMode {
    ApplicationToken,
    StaticSts,
    ProvisionedSts,
}

impl UwbSecurityMode {
    /// Convert to the provider's security mode (lossless).
    pub fn to_core(self) -> CoreUwbSecurityMode {
        match self {
            Self::ApplicationToken => CoreUwbSecurityMode::ApplicationToken,
            Self::StaticSts => CoreUwbSecurityMode::StaticSts,
            Self::ProvisionedSts => CoreUwbSecurityMode::ProvisionedSts,
        }
    }

    /// Build an FFI security mode from the provider's type (lossless).
    pub fn from_core(mode: CoreUwbSecurityMode) -> Self {
        match mode {
            CoreUwbSecurityMode::ApplicationToken => Self::ApplicationToken,
            CoreUwbSecurityMode::StaticSts => Self::StaticSts,
            CoreUwbSecurityMode::ProvisionedSts => Self::ProvisionedSts,
        }
    }
}

impl From<UwbSecurityMode> for CoreUwbSecurityMode {
    fn from(mode: UwbSecurityMode) -> Self {
        mode.to_core()
    }
}

impl From<&CoreUwbSecurityMode> for UwbSecurityMode {
    fn from(mode: &CoreUwbSecurityMode) -> Self {
        Self::from_core(*mode)
    }
}

/// Inclusive azimuth sector `(min_deg, max_deg)` in degrees.
///
/// Mirrors the tuple in `UwbProviderConfig::allowed_azimuth_deg`, which uniffi
/// cannot map directly. Bounds are interpreted modulo 360°; the sector runs
/// clockwise from `min_deg` to `max_deg` and wraps through ±180° when
/// `min_deg > max_deg`.
#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct UwbAzimuthSector {
    /// Inclusive lower bound in degrees (finite).
    pub min_deg: f64,
    /// Inclusive upper bound in degrees (finite).
    pub max_deg: f64,
}

impl UwbAzimuthSector {
    /// Convert to the provider's `(min_deg, max_deg)` tuple (lossless).
    pub fn to_core(self) -> (f64, f64) {
        (self.min_deg, self.max_deg)
    }

    /// Build an FFI sector from the provider's tuple (lossless).
    pub fn from_core((min_deg, max_deg): (f64, f64)) -> Self {
        Self { min_deg, max_deg }
    }
}

impl From<UwbAzimuthSector> for (f64, f64) {
    fn from(sector: UwbAzimuthSector) -> Self {
        sector.to_core()
    }
}

impl From<(f64, f64)> for UwbAzimuthSector {
    fn from(sector: (f64, f64)) -> Self {
        Self::from_core(sector)
    }
}

/// FFI mirror of `kairotopos_provider_uwb::UwbRange`.
///
/// The conversion is lossless and infallible: the UWB provider owns the
/// structural, freshness, secure-session, peer, distance and azimuth checks and
/// fails closed with zero confidence for a range it rejects.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct UwbRange {
    /// Identifier of the peer (UWB tag/device) that was ranged.
    pub peer_id: String,
    /// Time-of-flight distance in meters (must be finite and >= 0).
    pub distance_m: f64,
    /// Direction-of-arrival azimuth in degrees, when the radio reports it.
    pub azimuth_deg: Option<f64>,
    /// Elevation angle in degrees, when the radio reports it.
    pub elevation_deg: Option<f64>,
    /// Standard deviation of the distance estimate in meters (finite, >= 0).
    pub distance_stddev_m: f64,
    /// Opaque token produced by a secure ranging session. Empty means the
    /// range was *not* authenticated by a secure session.
    pub session_token: Vec<u8>,
    /// Range measurement time in Unix milliseconds.
    pub measured_at_ms: u64,
}

impl UwbRange {
    /// Lossless conversion to the provider's range type.
    pub fn to_core(&self) -> CoreUwbRange {
        CoreUwbRange {
            peer_id: self.peer_id.clone(),
            distance_m: self.distance_m,
            azimuth_deg: self.azimuth_deg,
            elevation_deg: self.elevation_deg,
            distance_stddev_m: self.distance_stddev_m,
            session_token: self.session_token.clone(),
            measured_at_ms: self.measured_at_ms,
        }
    }

    /// Build an FFI range from the provider's type (lossless).
    pub fn from_core(range: &CoreUwbRange) -> Self {
        Self {
            peer_id: range.peer_id.clone(),
            distance_m: range.distance_m,
            azimuth_deg: range.azimuth_deg,
            elevation_deg: range.elevation_deg,
            distance_stddev_m: range.distance_stddev_m,
            session_token: range.session_token.clone(),
            measured_at_ms: range.measured_at_ms,
        }
    }
}

impl From<UwbRange> for CoreUwbRange {
    fn from(range: UwbRange) -> Self {
        range.to_core()
    }
}

impl From<&CoreUwbRange> for UwbRange {
    fn from(range: &CoreUwbRange) -> Self {
        Self::from_core(range)
    }
}

/// FFI mirror of `kairotopos_provider_uwb::UwbProviderConfig`.
///
/// A lossless mirror; the provider's `with_config` sanitizes invalid values to
/// their defaults. The default `security_mode` is [`UwbSecurityMode::ApplicationToken`]
/// (conservative: capped at `0.45`); set [`UwbSecurityMode::ProvisionedSts`]
/// only when the native layer really uses per-session-key secure ranging.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct UwbProviderConfig {
    /// Reject a range whose distance exceeds this (m).
    pub max_distance_m: f64,
    /// Reject a range whose distance standard deviation exceeds this (m).
    pub max_stddev_m: f64,
    /// Require a non-empty secure-session token (relay protection).
    pub require_secure_session: bool,
    /// Optional inclusive azimuth sector; when set, a range without an azimuth
    /// is rejected.
    pub allowed_azimuth_deg: Option<UwbAzimuthSector>,
    /// Reject a range older than this many milliseconds, or timestamped too far
    /// in the future.
    pub max_range_age_ms: u64,
    /// What `start_secure_session`'s returned token actually proves.
    pub security_mode: UwbSecurityMode,
    /// Upper confidence bound for a clean, securely ranged result.
    pub base_confidence: f64,
}

impl Default for UwbProviderConfig {
    fn default() -> Self {
        Self::from_core(&CoreUwbProviderConfig::default())
    }
}

impl UwbProviderConfig {
    /// Lossless conversion to the provider's configuration type.
    pub fn to_core(&self) -> CoreUwbProviderConfig {
        CoreUwbProviderConfig {
            max_distance_m: self.max_distance_m,
            max_stddev_m: self.max_stddev_m,
            require_secure_session: self.require_secure_session,
            allowed_azimuth_deg: self.allowed_azimuth_deg.map(UwbAzimuthSector::to_core),
            max_range_age_ms: self.max_range_age_ms,
            security_mode: self.security_mode.to_core(),
            base_confidence: self.base_confidence,
        }
    }

    /// Build an FFI configuration from the provider's type (lossless).
    pub fn from_core(config: &CoreUwbProviderConfig) -> Self {
        Self {
            max_distance_m: config.max_distance_m,
            max_stddev_m: config.max_stddev_m,
            require_secure_session: config.require_secure_session,
            allowed_azimuth_deg: config.allowed_azimuth_deg.map(UwbAzimuthSector::from_core),
            max_range_age_ms: config.max_range_age_ms,
            security_mode: UwbSecurityMode::from_core(config.security_mode),
            base_confidence: config.base_confidence,
        }
    }
}

impl From<UwbProviderConfig> for CoreUwbProviderConfig {
    fn from(config: UwbProviderConfig) -> Self {
        config.to_core()
    }
}

impl From<&CoreUwbProviderConfig> for UwbProviderConfig {
    fn from(config: &CoreUwbProviderConfig) -> Self {
        Self::from_core(config)
    }
}

/// Callback interface the native layer implements to provide UWB ranging.
///
/// Mirrors [`kairotopos_provider_uwb::UwbSource`] method-for-method, with
/// FFI-safe types. Swift/Kotlin implement this over AndroidX UWB / Apple
/// NearbyInteraction and hand an instance to [`uwb_verify`] or
/// [`uwb_verify_with_config`].
#[uniffi::export(callback_interface)]
pub trait UwbSourceCallback: Send + Sync {
    /// Whether UWB ranging is currently usable on this device.
    fn check_availability(&self) -> AvailabilityReport;
    /// Request (or report) the OS UWB/nearby permission state.
    fn request_permissions(&self) -> PermissionReport;
    /// Perform a plain (unauthenticated) range request against `peer_id`.
    fn range_once(&self, peer_id: String) -> Result<UwbRange, FfiError>;
    /// Open a secure ranging session against `peer_id`, binding it to `nonce`
    /// (the challenge nonce bytes), and return the authenticated range. The
    /// returned range must carry a non-empty `session_token`.
    fn start_secure_session(&self, peer_id: String, nonce: Vec<u8>) -> Result<UwbRange, FfiError>;
}

/// Adapter implementing the provider crate's `UwbSource` trait by forwarding
/// every call to a foreign [`UwbSourceCallback`] implementation.
pub struct CallbackUwbSource {
    callback: Box<dyn UwbSourceCallback>,
}

impl CallbackUwbSource {
    /// Wrap a foreign callback in the Rust adapter.
    pub fn new(callback: Box<dyn UwbSourceCallback>) -> Self {
        Self { callback }
    }
}

impl UwbSource for CallbackUwbSource {
    fn check_availability(&self) -> kairotopos_core::provider::AvailabilityReport {
        self.callback.check_availability().to_core()
    }

    fn request_permissions(&self) -> kairotopos_core::provider::PermissionReport {
        self.callback.request_permissions().to_core()
    }

    fn range_once(&self, peer_id: String) -> kairotopos_core::Result<CoreUwbRange> {
        self.callback
            .range_once(peer_id)
            .map_err(|error| provider_error("uwb", error))
            .map(|range| range.to_core())
    }

    fn start_secure_session(
        &self,
        peer_id: String,
        nonce: Vec<u8>,
    ) -> kairotopos_core::Result<CoreUwbRange> {
        self.callback
            .start_secure_session(peer_id, nonce)
            .map_err(|error| provider_error("uwb", error))
            .map(|range| range.to_core())
    }
}

/// Report whether the native UWB source is currently available.
#[uniffi::export]
pub fn uwb_check_availability(callback: Box<dyn UwbSourceCallback>) -> AvailabilityReport {
    let source = CallbackUwbSource::new(callback);
    AvailabilityReport::from_core(&source.check_availability())
}

/// Ask the native UWB source to request/report OS permissions.
#[uniffi::export]
pub fn uwb_request_permissions(callback: Box<dyn UwbSourceCallback>) -> PermissionReport {
    let source = CallbackUwbSource::new(callback);
    PermissionReport::from_core(&source.request_permissions())
}

/// Run the UWB presence provider over a native [`UwbSourceCallback`] with the
/// provider's **default** configuration.
///
/// The default configuration requires a secure session (calls
/// `start_secure_session`), resolves the peer from challenge metadata, and
/// uses the conservative [`UwbSecurityMode::ApplicationToken`] mode: a clean
/// range therefore tops out at `0.45` and reports
/// `anti_spoof.distance_bounded = Some(false)`. Use
/// [`uwb_verify_with_config`] to choose peer and security mode explicitly.
///
/// Returns `Err` only for operational failures (invalid challenge, system
/// clock error, or a `range_once`/`start_secure_session` callback error). A
/// rejected claim is `Ok(PresenceEvidence)` with `confidence == 0.0`.
#[uniffi::export]
pub fn uwb_verify(
    callback: Box<dyn UwbSourceCallback>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn UwbSource> = Arc::new(CallbackUwbSource::new(callback));
    let provider = UwbPresenceProvider::new(source).with_now_ms(now);
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}

/// Run the UWB presence provider over a native [`UwbSourceCallback`] with an
/// explicit configuration and optional peer override.
///
/// * `config` — thresholds, azimuth sector and security mode (mirrors
///   `UwbProviderConfig`; invalid values are sanitized to defaults by the
///   provider's `with_config`).
/// * `peer_id` — explicit peer to range against; `None` (or empty) falls back
///   to challenge metadata (`uwb_peer_id`, then `peer_id`), else the empty
///   peer id, which lets the native source pick its default/bonded peer.
///
/// Rejection and error semantics match [`uwb_verify`].
#[uniffi::export]
pub fn uwb_verify_with_config(
    callback: Box<dyn UwbSourceCallback>,
    config: UwbProviderConfig,
    peer_id: Option<String>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn UwbSource> = Arc::new(CallbackUwbSource::new(callback));
    let mut provider = UwbPresenceProvider::new(source)
        .with_config(config.to_core())
        .with_now_ms(now);
    if let Some(peer_id) = peer_id {
        provider = provider.with_peer_id(peer_id);
    }
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}
