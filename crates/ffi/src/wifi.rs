//! Wi-Fi `*Source` callback bridge.
//!
//! `kairotopos-provider-wifi` consumes access-point observations through its
//! [`kairotopos_provider_wifi::WifiSource`] trait. This module exposes that
//! seam to Swift/Kotlin: [`WifiSourceCallback`] mirrors the trait with
//! FFI-safe reading mirrors, [`CallbackWifiSource`] adapts a foreign
//! implementation to the real `WifiSource` trait, and the exported functions
//! run the unmodified [`kairotopos_provider_wifi::WifiPresenceProvider`].
//!
//! ```text
//! Swift/Kotlin (NEARBY_WIFI_DEVICES scan + 802.11mc RTT / FTM)
//!     implements WifiSourceCallback
//!            │  uniffi callback vtable
//!            ▼
//! CallbackWifiSource : kairotopos_provider_wifi::WifiSource
//!            │
//!            ▼
//! WifiPresenceProvider (pure logic: amplifier heuristic, trust anchors,
//!                       RSSI/RTT proximity, relay detection)
//! ```
//!
//! ## Callback contract
//!
//! * `scan()` returns the currently visible access points. An empty list is
//!   data (the provider fails closed with `confidence: 0.0`); return `Err` only
//!   for an operational failure (Wi-Fi off, permission revoked, scan error).
//! * `range(bssid)` actively ranges one BSSID with 802.11mc fine-time
//!   measurement, returning its distance in meters, or `Ok(None)` when ranging
//!   is unsupported or did not resolve. It is called only for a trusted AP that
//!   carried no in-scan `rtt_distance_m`. `Err` is an operational failure.
//! * Readings are passed through losslessly. Untrusted, implausible, relayed,
//!   or amplifier-inflated observations are rejected by the provider as
//!   `Ok(evidence { confidence: 0.0 })` (with a `raw` marker where applicable).
//!
//! ## Default configuration
//!
//! [`wifi_verify`] runs the provider with its default configuration, which
//! enrolls **no trusted BSSIDs**, so every observation is ignored and the
//! result is zero-confidence evidence. Use [`wifi_verify_with_config`] with
//! enrolled `trusted_bssids` (at least `min_independent_aps` of them) to obtain
//! positive confidence.

use std::sync::Arc;

use kairotopos_core::provider::PresenceProvider;
use kairotopos_provider_wifi::{
    WifiAp as CoreWifiAp, WifiPresenceProvider, WifiProviderConfig as CoreWifiProviderConfig,
    WifiRange as CoreWifiRange, WifiRangingSecurity as CoreWifiRangingSecurity, WifiSource,
};

use crate::bridge::{prepare_challenge, provider_error, AvailabilityReport, PermissionReport};
use crate::{FfiError, PresenceChallenge, PresenceEvidence};

/// FFI mirror of `kairotopos_provider_wifi::WifiAp`.
///
/// The conversion is lossless and infallible: the Wi-Fi provider owns the
/// plausibility/trust/relay checks and fails closed with zero confidence for an
/// access point it rejects.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct WifiAp {
    /// BSSID (MAC address), typically 6 bytes. An empty BSSID is dropped by the
    /// provider before any heuristic runs.
    pub bssid: Vec<u8>,
    /// Human-readable network name, when broadcast.
    pub ssid: Option<String>,
    /// Received signal strength in dBm (negative; 0 is the theoretical ceiling).
    pub rssi_dbm: i32,
    /// Center frequency of the channel in MHz.
    pub frequency_mhz: u32,
    /// 802.11mc FTM round-trip-time distance in meters, when the platform
    /// ranged this AP during the scan. When absent, the provider calls
    /// `range(bssid)`.
    pub rtt_distance_m: Option<f64>,
    /// Standard deviation of the RTT distance in meters, when reported.
    pub rtt_stddev_m: Option<f64>,
    /// The security mode of the in-scan RTT measurement, when reported.
    pub rtt_security: Option<WifiRangingSecurity>,
}

/// FFI mirror of `kairotopos_provider_wifi::WifiRange`.
#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct WifiRange {
    pub distance_m: f64,
    pub security: WifiRangingSecurity,
}

impl WifiAp {
    /// Lossless conversion to the provider's access-point type.
    pub fn to_core(&self) -> CoreWifiAp {
        CoreWifiAp {
            bssid: self.bssid.clone(),
            ssid: self.ssid.clone(),
            rssi_dbm: self.rssi_dbm,
            frequency_mhz: self.frequency_mhz,
            rtt_distance_m: self.rtt_distance_m,
            rtt_stddev_m: self.rtt_stddev_m,
            rtt_security: self.rtt_security.map(WifiRangingSecurity::to_core),
        }
    }

    /// Build an FFI access point from the provider's type (lossless).
    pub fn from_core(ap: &CoreWifiAp) -> Self {
        Self {
            bssid: ap.bssid.clone(),
            ssid: ap.ssid.clone(),
            rssi_dbm: ap.rssi_dbm,
            frequency_mhz: ap.frequency_mhz,
            rtt_distance_m: ap.rtt_distance_m,
            rtt_stddev_m: ap.rtt_stddev_m,
            rtt_security: ap.rtt_security.map(WifiRangingSecurity::from_core),
        }
    }
}

impl From<WifiAp> for CoreWifiAp {
    fn from(ap: WifiAp) -> Self {
        ap.to_core()
    }
}

impl From<&CoreWifiAp> for WifiAp {
    fn from(ap: &CoreWifiAp) -> Self {
        Self::from_core(ap)
    }
}

/// FFI mirror of `kairotopos_provider_wifi::WifiRangingSecurity`.
///
/// Only [`WifiRangingSecurity::SecureFtm80211az`] and [`WifiRangingSecurity::WifiPd`]
/// are distance-bounded and may reach the full `base_confidence`; the other
/// modes are relayable and capped at `0.45`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum WifiRangingSecurity {
    /// 802.11mc FTM without authentication (relayable, demoted).
    FtmUnauthenticated,
    /// Passive RSSI-only proximity estimate.
    RssiOnly,
    /// Authenticated 802.11az FTM (distance-bounded).
    SecureFtm80211az,
    /// Wi-Fi Proximity Detection (high-integrity).
    WifiPd,
    /// Wi-Fi NAN RTT (relayable without attestation).
    NanRtt,
}

impl WifiRangingSecurity {
    pub fn to_core(self) -> CoreWifiRangingSecurity {
        match self {
            Self::FtmUnauthenticated => CoreWifiRangingSecurity::FtmUnauthenticated,
            Self::RssiOnly => CoreWifiRangingSecurity::RssiOnly,
            Self::SecureFtm80211az => CoreWifiRangingSecurity::SecureFtm80211az,
            Self::WifiPd => CoreWifiRangingSecurity::WifiPd,
            Self::NanRtt => CoreWifiRangingSecurity::NanRtt,
        }
    }

    pub fn from_core(mode: CoreWifiRangingSecurity) -> Self {
        match mode {
            CoreWifiRangingSecurity::FtmUnauthenticated => Self::FtmUnauthenticated,
            CoreWifiRangingSecurity::RssiOnly => Self::RssiOnly,
            CoreWifiRangingSecurity::SecureFtm80211az => Self::SecureFtm80211az,
            CoreWifiRangingSecurity::WifiPd => Self::WifiPd,
            CoreWifiRangingSecurity::NanRtt => Self::NanRtt,
        }
    }
}

impl From<WifiRangingSecurity> for CoreWifiRangingSecurity {
    fn from(mode: WifiRangingSecurity) -> Self {
        mode.to_core()
    }
}

impl From<&CoreWifiRangingSecurity> for WifiRangingSecurity {
    fn from(mode: &CoreWifiRangingSecurity) -> Self {
        Self::from_core(*mode)
    }
}

/// FFI mirror of `kairotopos_provider_wifi::WifiProviderConfig`.
///
/// A lossless mirror; the provider's `with_config` sanitizes invalid values to
/// their defaults. Enroll trust anchors here: the default configuration trusts
/// no BSSID. `min_independent_aps` is a `u32` on the wire (a count) and is
/// widened to `usize` for the provider.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct WifiProviderConfig {
    /// BSSIDs that count as known, trusted anchors. APs outside this set are ignored.
    pub trusted_bssids: Vec<Vec<u8>>,
    /// Reject an RSSI-derived distance above this (m).
    pub proximity_threshold_m: f64,
    /// Log-distance path-loss exponent.
    pub path_loss_exponent: f64,
    /// Minimum number of distinct trusted BSSIDs that must be observed (>= 1).
    pub min_independent_aps: u32,
    /// Reject an 802.11mc RTT distance above this (m).
    pub max_rtt_distance_m: f64,
    /// Reject when RSSI-derived and RTT-derived distances disagree by more than
    /// this (m) — a relay signature.
    pub rssi_rtt_disagreement_m: f64,
    /// How Wi-Fi ranging is performed (see [`WifiRangingSecurity`]).
    pub ranging_security: WifiRangingSecurity,
    /// Upper confidence bound for a distance-bounded range.
    pub base_confidence: f64,
}

impl Default for WifiProviderConfig {
    fn default() -> Self {
        Self::from_core(&CoreWifiProviderConfig::default())
    }
}

impl WifiProviderConfig {
    /// Lossless conversion to the provider's configuration type.
    pub fn to_core(&self) -> CoreWifiProviderConfig {
        CoreWifiProviderConfig {
            trusted_bssids: self.trusted_bssids.clone(),
            proximity_threshold_m: self.proximity_threshold_m,
            path_loss_exponent: self.path_loss_exponent,
            min_independent_aps: self.min_independent_aps as usize,
            max_rtt_distance_m: self.max_rtt_distance_m,
            rssi_rtt_disagreement_m: self.rssi_rtt_disagreement_m,
            ranging_security: self.ranging_security.to_core(),
            base_confidence: self.base_confidence,
        }
    }

    /// Build an FFI configuration from the provider's type (lossless).
    pub fn from_core(config: &CoreWifiProviderConfig) -> Self {
        Self {
            trusted_bssids: config.trusted_bssids.clone(),
            proximity_threshold_m: config.proximity_threshold_m,
            path_loss_exponent: config.path_loss_exponent,
            min_independent_aps: u32::try_from(config.min_independent_aps).unwrap_or(u32::MAX),
            max_rtt_distance_m: config.max_rtt_distance_m,
            rssi_rtt_disagreement_m: config.rssi_rtt_disagreement_m,
            ranging_security: WifiRangingSecurity::from_core(config.ranging_security),
            base_confidence: config.base_confidence,
        }
    }
}

impl From<WifiProviderConfig> for CoreWifiProviderConfig {
    fn from(config: WifiProviderConfig) -> Self {
        config.to_core()
    }
}

impl From<&CoreWifiProviderConfig> for WifiProviderConfig {
    fn from(config: &CoreWifiProviderConfig) -> Self {
        Self::from_core(config)
    }
}

/// Callback interface the native layer implements to provide Wi-Fi readings.
///
/// Mirrors [`kairotopos_provider_wifi::WifiSource`] method-for-method, with
/// FFI-safe types. Swift/Kotlin implement this over the platform Wi-Fi scan and
/// 802.11mc RTT APIs and hand an instance to [`wifi_verify`] or
/// [`wifi_verify_with_config`].
#[uniffi::export(callback_interface)]
pub trait WifiSourceCallback: Send + Sync {
    /// Whether Wi-Fi scanning/ranging is currently usable on this device.
    fn check_availability(&self) -> AvailabilityReport;
    /// Request (or report) the OS Wi-Fi/location permission state.
    fn request_permissions(&self) -> PermissionReport;
    /// Observe the currently visible access points; `Err` only for an
    /// operational sensor failure.
    fn scan(&self) -> Result<Vec<WifiAp>, FfiError>;
    /// Actively range one BSSID, returning the distance **and the security mode
    /// that produced it**.
    ///
    /// `Ok(None)` = ranging unsupported or did not resolve; `Ok(Some(range))` =
    /// measured distance + mode; `Err` = operational failure.
    fn range(&self, bssid: Vec<u8>) -> Result<Option<WifiRange>, FfiError>;
}

/// Adapter implementing the provider crate's `WifiSource` trait by forwarding
/// every call to a foreign [`WifiSourceCallback`] implementation.
pub struct CallbackWifiSource {
    callback: Box<dyn WifiSourceCallback>,
}

impl CallbackWifiSource {
    /// Wrap a foreign callback in the Rust adapter.
    pub fn new(callback: Box<dyn WifiSourceCallback>) -> Self {
        Self { callback }
    }
}

impl WifiSource for CallbackWifiSource {
    fn check_availability(&self) -> kairotopos_core::provider::AvailabilityReport {
        self.callback.check_availability().to_core()
    }

    fn request_permissions(&self) -> kairotopos_core::provider::PermissionReport {
        self.callback.request_permissions().to_core()
    }

    fn scan(&self) -> kairotopos_core::Result<Vec<CoreWifiAp>> {
        let aps = self
            .callback
            .scan()
            .map_err(|error| provider_error("wifi", error))?;
        Ok(aps.into_iter().map(|ap| ap.to_core()).collect())
    }

    fn range(&self, bssid: Vec<u8>) -> kairotopos_core::Result<Option<CoreWifiRange>> {
        let range = self
            .callback
            .range(bssid)
            .map_err(|error| provider_error("wifi", error))?;
        Ok(range.map(|range| CoreWifiRange {
            distance_m: range.distance_m,
            security: range.security.to_core(),
        }))
    }
}

/// Report whether the native Wi-Fi source is currently available.
#[uniffi::export]
pub fn wifi_check_availability(callback: Box<dyn WifiSourceCallback>) -> AvailabilityReport {
    let source = CallbackWifiSource::new(callback);
    AvailabilityReport::from_core(&source.check_availability())
}

/// Ask the native Wi-Fi source to request/report OS permissions.
#[uniffi::export]
pub fn wifi_request_permissions(callback: Box<dyn WifiSourceCallback>) -> PermissionReport {
    let source = CallbackWifiSource::new(callback);
    PermissionReport::from_core(&source.request_permissions())
}

/// Run the Wi-Fi presence provider over a native [`WifiSourceCallback`] with
/// its **default** configuration.
///
/// The default configuration enrolls no trusted BSSIDs, so every observation
/// is ignored and the result is `Ok(evidence { confidence: 0.0 })`; use
/// [`wifi_verify_with_config`] to enroll trusted access points.
///
/// Returns `Err` only for operational failures (invalid challenge, system
/// clock error, or a `scan`/`range` callback error). A rejected claim is
/// `Ok(PresenceEvidence)` with `confidence == 0.0`, per the core fail-closed
/// contract.
#[uniffi::export]
pub fn wifi_verify(
    callback: Box<dyn WifiSourceCallback>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn WifiSource> = Arc::new(CallbackWifiSource::new(callback));
    let provider = WifiPresenceProvider::new(source).with_now_ms(now);
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}

/// Run the Wi-Fi presence provider over a native [`WifiSourceCallback`] with
/// an explicit configuration.
///
/// `config` carries the trusted BSSIDs and thresholds (mirrors
/// `WifiProviderConfig`; invalid values are sanitized to defaults by the
/// provider's `with_config`). Rejection and error semantics match
/// [`wifi_verify`].
#[uniffi::export]
pub fn wifi_verify_with_config(
    callback: Box<dyn WifiSourceCallback>,
    config: WifiProviderConfig,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn WifiSource> = Arc::new(CallbackWifiSource::new(callback));
    let provider = WifiPresenceProvider::new(source)
        .with_config(config.to_core())
        .with_now_ms(now);
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}
