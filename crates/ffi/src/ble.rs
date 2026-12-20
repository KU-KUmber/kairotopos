//! BLE `*Source` callback bridge.
//!
//! `kairotopos-provider-ble` consumes advertisements, GATT responses, and
//! Channel Sounding measurements through its
//! [`kairotopos_provider_ble::BleSource`] trait. This module exposes that seam
//! to Swift/Kotlin: [`BleSourceCallback`] mirrors the trait with FFI-safe
//! reading mirrors, [`CallbackBleSource`] adapts a foreign implementation to
//! the real `BleSource` trait, and the exported functions run the unmodified
//! [`kairotopos_provider_ble::BlePresenceProvider`] over it.
//!
//! **Channel Sounding is native-Rust only for now.** The callback interface
//! exposes scanning and GATT challenge-response only; it has no method that can
//! return a Channel Sounding measurement, so [`BleRangingSecurity`] has no
//! `ChannelSounding` variant here. A native Rust [`BleSource`] can implement
//! [`kairotopos_provider_ble::BleSource::channel_sounding`] and select
//! `ChannelSounding`; over FFI that selection always falls back fail-closed to
//! the GATT/passive path. Exposing CS to Swift/Kotlin requires extending
//! [`BleSourceCallback`] with a measurement callback.
//!
//! ```text
//! Swift/Kotlin (CoreBluetooth / Android BluetoothLeScanner + GATT)
//!     implements BleSourceCallback
//!            │  uniffi callback vtable
//!            ▼
//! CallbackBleSource : kairotopos_provider_ble::BleSource
//!            │
//!            ▼
//! BlePresenceProvider (pure logic: trust anchor, freshness, RSSI distance,
//!                      GATT challenge-response, latency bound)
//! ```
//!
//! ## Callback contract
//!
//! * `scan(timeout_ms)` returns the advertisements observed while scanning; an
//!   empty list is data (the provider fails closed with `confidence: 0.0`).
//!   Return `Err` only for an operational failure (Bluetooth off, permission
//!   revoked, scan I/O error).
//! * `gatt_challenge(address, challenge)` sends `challenge` (the challenge
//!   nonce bytes) to the beacon over GATT. `Ok(None)` means the beacon has no
//!   GATT challenge-response service and the provider falls back to the
//!   passive (RSSI-only) path; `Ok(Some(bytes))` is the response, which must
//!   equal `gatt_challenge_response(secret, challenge, address)`; `Err` is an
//!   operational failure that is propagated, never silently downgraded.
//! * Advertisement values are passed through losslessly. Untrusted, stale,
//!   far, or malformed readings are rejected by the provider as
//!   `Ok(evidence { confidence: 0.0 })`.
//!
//! ## Default configuration
//!
//! [`ble_verify`] runs the provider with its default configuration, which
//! enrolls **no trust anchors** and no GATT secret: every advertisement is
//! untrusted, so it can only produce zero-confidence evidence. That is the
//! provider's secure default, not a bridge failure. Use
//! [`ble_verify_with_config`] with enrolled `trusted_uuids` /
//! `trusted_addresses` (and, for GATT challenge-response, a shared
//! `challenge_secret`) to obtain positive confidence.

use std::sync::Arc;

use kairotopos_core::provider::PresenceProvider;
use kairotopos_provider_ble::{
    BleAdvertisement as CoreBleAdvertisement, BlePresenceProvider,
    BleProviderConfig as CoreBleProviderConfig, BleRangingSecurity as CoreBleRangingSecurity,
    BleSource, EddystoneUid as CoreEddystoneUid, Ibeacon as CoreIbeacon,
};

use crate::bridge::{prepare_challenge, provider_error, AvailabilityReport, PermissionReport};
use crate::{FfiError, PresenceChallenge, PresenceEvidence};

/// FFI mirror of `kairotopos_provider_ble::Ibeacon`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Ibeacon {
    /// Proximity UUID bytes.
    pub uuid: Vec<u8>,
    pub major: u16,
    pub minor: u16,
}

impl Ibeacon {
    /// Lossless conversion to the provider's iBeacon type.
    pub fn to_core(&self) -> CoreIbeacon {
        CoreIbeacon {
            uuid: self.uuid.clone(),
            major: self.major,
            minor: self.minor,
        }
    }

    /// Build an FFI iBeacon from the provider's type (lossless).
    pub fn from_core(beacon: &CoreIbeacon) -> Self {
        Self {
            uuid: beacon.uuid.clone(),
            major: beacon.major,
            minor: beacon.minor,
        }
    }
}

impl From<Ibeacon> for CoreIbeacon {
    fn from(beacon: Ibeacon) -> Self {
        beacon.to_core()
    }
}

impl From<&CoreIbeacon> for Ibeacon {
    fn from(beacon: &CoreIbeacon) -> Self {
        Self::from_core(beacon)
    }
}

/// FFI mirror of `kairotopos_provider_ble::EddystoneUid`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EddystoneUid {
    /// Eddystone namespace bytes (10 bytes on air).
    pub namespace: Vec<u8>,
    /// Eddystone instance bytes (6 bytes on air).
    pub instance: Vec<u8>,
}

impl EddystoneUid {
    /// Lossless conversion to the provider's Eddystone-UID type.
    pub fn to_core(&self) -> CoreEddystoneUid {
        CoreEddystoneUid {
            namespace: self.namespace.clone(),
            instance: self.instance.clone(),
        }
    }

    /// Build an FFI Eddystone-UID from the provider's type (lossless).
    pub fn from_core(uid: &CoreEddystoneUid) -> Self {
        Self {
            namespace: uid.namespace.clone(),
            instance: uid.instance.clone(),
        }
    }
}

impl From<EddystoneUid> for CoreEddystoneUid {
    fn from(uid: EddystoneUid) -> Self {
        uid.to_core()
    }
}

impl From<&CoreEddystoneUid> for EddystoneUid {
    fn from(uid: &CoreEddystoneUid) -> Self {
        Self::from_core(uid)
    }
}

/// FFI mirror of `kairotopos_provider_ble::BleAdvertisement`.
///
/// The conversion is lossless and infallible: the BLE provider owns the
/// trust/freshness/range checks and fails closed with zero confidence (never
/// an error) for an advertisement it rejects.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct BleAdvertisement {
    /// Beacon MAC address.
    pub address: Vec<u8>,
    /// Received signal strength in dBm.
    pub rssi_dbm: i32,
    /// Advertised transmit power in dBm (at 1 m), if present. Required by the
    /// provider for any distance estimate; an advertisement without it is
    /// skipped.
    pub tx_power_dbm: Option<i32>,
    /// Advertised service UUIDs, hex-encoded.
    pub service_uuids: Vec<String>,
    pub manufacturer_data: Option<Vec<u8>>,
    pub ibeacon: Option<Ibeacon>,
    pub eddystone_uid: Option<EddystoneUid>,
    /// Scan time in Unix milliseconds.
    pub scanned_at_ms: u64,
}

impl BleAdvertisement {
    /// Lossless conversion to the provider's advertisement type.
    pub fn to_core(&self) -> CoreBleAdvertisement {
        CoreBleAdvertisement {
            address: self.address.clone(),
            rssi_dbm: self.rssi_dbm,
            tx_power_dbm: self.tx_power_dbm,
            service_uuids: self.service_uuids.clone(),
            manufacturer_data: self.manufacturer_data.clone(),
            ibeacon: self.ibeacon.as_ref().map(Ibeacon::to_core),
            eddystone_uid: self.eddystone_uid.as_ref().map(EddystoneUid::to_core),
            scanned_at_ms: self.scanned_at_ms,
        }
    }

    /// Build an FFI advertisement from the provider's type (lossless).
    pub fn from_core(advertisement: &CoreBleAdvertisement) -> Self {
        Self {
            address: advertisement.address.clone(),
            rssi_dbm: advertisement.rssi_dbm,
            tx_power_dbm: advertisement.tx_power_dbm,
            service_uuids: advertisement.service_uuids.clone(),
            manufacturer_data: advertisement.manufacturer_data.clone(),
            ibeacon: advertisement.ibeacon.as_ref().map(Ibeacon::from_core),
            eddystone_uid: advertisement
                .eddystone_uid
                .as_ref()
                .map(EddystoneUid::from_core),
            scanned_at_ms: advertisement.scanned_at_ms,
        }
    }
}

impl From<BleAdvertisement> for CoreBleAdvertisement {
    fn from(advertisement: BleAdvertisement) -> Self {
        advertisement.to_core()
    }
}

impl From<&CoreBleAdvertisement> for BleAdvertisement {
    fn from(advertisement: &CoreBleAdvertisement) -> Self {
        Self::from_core(advertisement)
    }
}

/// FFI mirror of `kairotopos_provider_ble::BleRangingSecurity`.
///
/// Both variants are relayable and capped at `0.45`. BLE Channel Sounding is
/// **not** exposed over FFI yet: [`BleSourceCallback`] cannot return a Channel
/// Sounding measurement, so there is no `ChannelSounding` variant here. It is
/// available to native Rust sources only; see
/// [`kairotopos_provider_ble::BleRangingSecurity::ChannelSounding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BleRangingSecurity {
    /// Passive RSSI proximity hint.
    Passive,
    /// GATT challenge-response (secret possession, not a distance bound).
    GattChallengeResponse,
}

impl BleRangingSecurity {
    pub fn to_core(self) -> CoreBleRangingSecurity {
        match self {
            Self::Passive => CoreBleRangingSecurity::Passive,
            Self::GattChallengeResponse => CoreBleRangingSecurity::GattChallengeResponse,
        }
    }

    /// Convert from the provider's ranging mode.
    ///
    /// Channel Sounding is native-Rust only (the callback interface cannot
    /// supply a measurement), so it maps fail-closed to
    /// [`Self::GattChallengeResponse`]: the provider is capped at `0.45` and
    /// never reports `distance_bounded = Some(true)`.
    pub fn from_core(mode: CoreBleRangingSecurity) -> Self {
        match mode {
            CoreBleRangingSecurity::Passive => Self::Passive,
            CoreBleRangingSecurity::GattChallengeResponse => Self::GattChallengeResponse,
            CoreBleRangingSecurity::ChannelSounding => Self::GattChallengeResponse,
        }
    }
}

impl From<BleRangingSecurity> for CoreBleRangingSecurity {
    fn from(mode: BleRangingSecurity) -> Self {
        mode.to_core()
    }
}

impl From<&CoreBleRangingSecurity> for BleRangingSecurity {
    fn from(mode: &CoreBleRangingSecurity) -> Self {
        Self::from_core(*mode)
    }
}

/// FFI mirror of `kairotopos_provider_ble::BleProviderConfig`.
///
/// A lossless mirror; the provider's `with_config` sanitizes invalid values
/// (for example a non-finite or non-positive threshold falls back to the
/// default) rather than rejecting them. Enroll trust anchors here: the default
/// configuration trusts no beacon.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct BleProviderConfig {
    /// Reject a beacon whose RSSI-derived distance reaches this many meters.
    pub proximity_threshold_m: f64,
    /// Log-distance path-loss exponent.
    pub path_loss_exponent: f64,
    /// Trusted beacon UUIDs (iBeacon UUID, Eddystone namespace, or service UUID bytes).
    pub trusted_uuids: Vec<Vec<u8>>,
    /// Trusted beacon MAC addresses.
    pub trusted_addresses: Vec<Vec<u8>>,
    /// Reject advertisements older than this (ms).
    pub max_scan_age_ms: u64,
    /// Maximum acceptable GATT challenge-response latency (ms).
    pub gatt_latency_ms: u64,
    /// Upper confidence bound for a passive (no GATT) beacon.
    pub passive_confidence_cap: f64,
    /// How BLE ranging is performed (see [`BleRangingSecurity`]).
    pub ranging_security: BleRangingSecurity,
    /// Upper confidence bound for a distance-bounded range.
    pub base_confidence: f64,
}

impl Default for BleProviderConfig {
    fn default() -> Self {
        Self::from_core(&CoreBleProviderConfig::default())
    }
}

impl BleProviderConfig {
    /// Lossless conversion to the provider's configuration type.
    pub fn to_core(&self) -> CoreBleProviderConfig {
        CoreBleProviderConfig {
            proximity_threshold_m: self.proximity_threshold_m,
            path_loss_exponent: self.path_loss_exponent,
            trusted_uuids: self.trusted_uuids.clone(),
            trusted_addresses: self.trusted_addresses.clone(),
            max_scan_age_ms: self.max_scan_age_ms,
            gatt_latency_ms: self.gatt_latency_ms,
            passive_confidence_cap: self.passive_confidence_cap,
            ranging_security: self.ranging_security.to_core(),
            base_confidence: self.base_confidence,
        }
    }

    /// Build an FFI configuration from the provider's type (lossless).
    pub fn from_core(config: &CoreBleProviderConfig) -> Self {
        Self {
            proximity_threshold_m: config.proximity_threshold_m,
            path_loss_exponent: config.path_loss_exponent,
            trusted_uuids: config.trusted_uuids.clone(),
            trusted_addresses: config.trusted_addresses.clone(),
            max_scan_age_ms: config.max_scan_age_ms,
            gatt_latency_ms: config.gatt_latency_ms,
            passive_confidence_cap: config.passive_confidence_cap,
            ranging_security: BleRangingSecurity::from_core(config.ranging_security),
            base_confidence: config.base_confidence,
        }
    }
}

impl From<BleProviderConfig> for CoreBleProviderConfig {
    fn from(config: BleProviderConfig) -> Self {
        config.to_core()
    }
}

impl From<&CoreBleProviderConfig> for BleProviderConfig {
    fn from(config: &CoreBleProviderConfig) -> Self {
        Self::from_core(config)
    }
}

/// Callback interface the native layer implements to provide BLE readings.
///
/// Mirrors [`kairotopos_provider_ble::BleSource`] method-for-method, with
/// FFI-safe types. Swift/Kotlin implement this over CoreBluetooth / Android
/// BLE and hand an instance to [`ble_verify`] or [`ble_verify_with_config`].
/// Channel Sounding is not part of this callback interface yet; a native Rust
/// `BleSource` can provide it through `BleSource::channel_sounding`.
#[uniffi::export(callback_interface)]
pub trait BleSourceCallback: Send + Sync {
    /// Whether BLE scanning/GATT is currently usable on this device.
    fn check_availability(&self) -> AvailabilityReport;
    /// Request (or report) the OS Bluetooth/location permission state.
    fn request_permissions(&self) -> PermissionReport;
    /// Scan for advertisements for up to `timeout_ms`; `Err` only for an
    /// operational sensor failure.
    fn scan(&self, timeout_ms: u64) -> Result<Vec<BleAdvertisement>, FfiError>;
    /// Send `challenge` to the beacon at `address` over GATT.
    ///
    /// `Ok(None)` = no GATT challenge-response service (passive fallback);
    /// `Ok(Some(response))` = the beacon's response; `Err` = operational failure.
    fn gatt_challenge(
        &self,
        address: Vec<u8>,
        challenge: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, FfiError>;
}

/// Adapter implementing the provider crate's `BleSource` trait by forwarding
/// every call to a foreign [`BleSourceCallback`] implementation.
pub struct CallbackBleSource {
    callback: Box<dyn BleSourceCallback>,
}

impl CallbackBleSource {
    /// Wrap a foreign callback in the Rust adapter.
    pub fn new(callback: Box<dyn BleSourceCallback>) -> Self {
        Self { callback }
    }
}

impl BleSource for CallbackBleSource {
    fn check_availability(&self) -> kairotopos_core::provider::AvailabilityReport {
        self.callback.check_availability().to_core()
    }

    fn request_permissions(&self) -> kairotopos_core::provider::PermissionReport {
        self.callback.request_permissions().to_core()
    }

    fn scan(&self, timeout_ms: u64) -> kairotopos_core::Result<Vec<CoreBleAdvertisement>> {
        let advertisements = self
            .callback
            .scan(timeout_ms)
            .map_err(|error| provider_error("ble", error))?;
        Ok(advertisements
            .into_iter()
            .map(|advertisement| advertisement.to_core())
            .collect())
    }

    fn gatt_challenge(
        &self,
        address: Vec<u8>,
        challenge: Vec<u8>,
    ) -> kairotopos_core::Result<Option<Vec<u8>>> {
        self.callback
            .gatt_challenge(address, challenge)
            .map_err(|error| provider_error("ble", error))
    }
}

/// Report whether the native BLE source is currently available.
#[uniffi::export]
pub fn ble_check_availability(callback: Box<dyn BleSourceCallback>) -> AvailabilityReport {
    let source = CallbackBleSource::new(callback);
    AvailabilityReport::from_core(&source.check_availability())
}

/// Ask the native BLE source to request/report OS permissions.
#[uniffi::export]
pub fn ble_request_permissions(callback: Box<dyn BleSourceCallback>) -> PermissionReport {
    let source = CallbackBleSource::new(callback);
    PermissionReport::from_core(&source.request_permissions())
}

/// Run the BLE presence provider over a native [`BleSourceCallback`] with its
/// **default** configuration.
///
/// The default configuration enrolls no trust anchors, so every advertisement
/// is untrusted and the result is `Ok(evidence { confidence: 0.0 })`; use
/// [`ble_verify_with_config`] to enroll trusted UUIDs/addresses.
///
/// Returns `Err` only for operational failures (invalid challenge, system
/// clock error, or a `scan`/`gatt_challenge` callback error). A rejected claim
/// is `Ok(PresenceEvidence)` with `confidence == 0.0`, per the core
/// fail-closed contract.
#[uniffi::export]
pub fn ble_verify(
    callback: Box<dyn BleSourceCallback>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn BleSource> = Arc::new(CallbackBleSource::new(callback));
    let provider = BlePresenceProvider::new(source).with_now_ms(now);
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}

/// Run the BLE presence provider over a native [`BleSourceCallback`] with an
/// explicit configuration and optional GATT shared secret.
///
/// * `config` — trust anchors and thresholds (mirrors `BleProviderConfig`;
///   invalid values are sanitized to defaults by the provider's `with_config`).
///   Channel Sounding cannot be selected over FFI: the mirror has no such
///   variant, and a core `ChannelSounding` mode maps fail-closed to
///   `GattChallengeResponse`.
/// * `challenge_secret` — shared secret for the GATT challenge-response path.
///   `None` (or an empty secret) keeps the provider passive: every trusted
///   beacon is capped at `passive_confidence_cap`, and `gatt_challenge` is
///   never called. With a non-empty secret, trusted beacons are challenged
///   over GATT; a beacon without the service falls back to passive.
///
/// Semantics of rejection and errors match [`ble_verify`].
#[uniffi::export]
pub fn ble_verify_with_config(
    callback: Box<dyn BleSourceCallback>,
    config: BleProviderConfig,
    challenge_secret: Option<Vec<u8>>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn BleSource> = Arc::new(CallbackBleSource::new(callback));
    let mut provider = BlePresenceProvider::new(source)
        .with_config(config.to_core())
        .with_now_ms(now);
    if let Some(secret) = challenge_secret {
        provider = provider.with_challenge_secret(secret);
    }
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}
