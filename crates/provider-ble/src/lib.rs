//! # kairotopos-provider-ble
//!
//! BLE presence provider: proves a trusted beacon is physically nearby, either
//! passively (advertisement RSSI → distance) or via a GATT challenge-response
//! (possession of a shared secret — **not** a distance bound).
//!
//! The provider is **pure logic**: it consumes advertisements through the
//! [`BleSource`] trait, which the native/FFI layer implements. A passive
//! advertisement is only a proximity *claim* and is capped at
//! [`BleProviderConfig::passive_confidence_cap`]. A beacon that answers a GATT
//! challenge-response proves possession of a shared secret, but a relay adds
//! well under the latency budget, so GATT is capped at
//! [`RELAY_VULNERABLE_CONFIDENCE_CAP`] and is **not** relay-resistant. No BLE
//! mode currently reports `distance_bounded = Some(true)`; BLE Channel Sounding
//! is a future path that requires a real native source.

use std::sync::Arc;
use std::time::Instant;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;
use kairotopos_geo::rssi_to_distance_m;

/// How long the native layer scans for advertisements, in milliseconds.
const SCAN_TIMEOUT_MS: u64 = 5_000;

/// Confidence ceiling for ranging modes that are **not** PHY-level distance
/// bounded (passive RSSI, GATT challenge-response): relayable and self-asserted.
const RELAY_VULNERABLE_CONFIDENCE_CAP: f64 = 0.45;

type HmacSha256 = Hmac<Sha256>;

/// How BLE ranging is performed, and therefore how much it proves.
///
/// **No BLE mode is currently distance-bounded**: passive RSSI and GATT
/// challenge-response are both relayable and capped at
/// [`RELAY_VULNERABLE_CONFIDENCE_CAP`]. BLE 6.x Channel Sounding is not yet
/// wired to a native source, so there is no `ChannelSounding` variant here —
/// adding one before the source can actually measure a channel-sounding
/// distance would fabricate a `distance_bounded = true` claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BleRangingSecurity {
    /// Passive RSSI proximity hint (spoofable/amplifiable).
    Passive,
    /// GATT challenge-response: proves possession of a shared secret, **not** a
    /// distance bound (a relay adds well under the latency budget).
    #[default]
    GattChallengeResponse,
}

impl BleRangingSecurity {
    /// Whether this mode provides PHY-level distance bounding. Always `false`
    /// until a real channel-sounding source lands.
    pub fn is_distance_bounded(self) -> bool {
        false
    }

    /// The confidence ceiling for this mode. Always capped at
    /// [`RELAY_VULNERABLE_CONFIDENCE_CAP`] until a distance-bounded mode exists.
    fn confidence_ceiling(self, base_confidence: f64) -> f64 {
        let _ = self;
        base_confidence.min(RELAY_VULNERABLE_CONFIDENCE_CAP)
    }
}

/// An Apple iBeacon payload (proximity UUID + major/minor).
#[derive(Debug, Clone, PartialEq)]
pub struct Ibeacon {
    pub uuid: Vec<u8>,
    pub major: u16,
    pub minor: u16,
}

/// A Google Eddystone-UID payload (namespace + instance).
///
/// **Deprecated / discontinued**: Eddystone was shut down by Google and is kept
/// only for legacy compatibility, **not** as a forward-looking format (use
/// iBeacon or service UUIDs instead).
#[derive(Debug, Clone, PartialEq)]
pub struct EddystoneUid {
    pub namespace: Vec<u8>,
    pub instance: Vec<u8>,
}

/// A single BLE advertisement. Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct BleAdvertisement {
    /// Beacon MAC address.
    pub address: Vec<u8>,
    /// Received signal strength in dBm.
    pub rssi_dbm: i32,
    /// Advertised transmit power in dBm (at 1 m), if present.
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
    /// Whether the address matches an entry in `trusted_addresses`.
    fn address_trusted(&self, trusted_addresses: &[Vec<u8>]) -> bool {
        trusted_addresses.iter().any(|t| t == &self.address)
    }

    /// Whether any UUID carried by this advertisement matches `trusted_uuids`.
    ///
    /// Matches the iBeacon UUID, the Eddystone-UID namespace, and any
    /// hex-encoded service UUID (decoded to bytes).
    fn uuid_trusted(&self, trusted_uuids: &[Vec<u8>]) -> bool {
        if trusted_uuids.is_empty() {
            return false;
        }
        if let Some(ibeacon) = &self.ibeacon {
            if trusted_uuids.iter().any(|t| t == &ibeacon.uuid) {
                return true;
            }
        }
        if let Some(eddystone) = &self.eddystone_uid {
            if trusted_uuids.iter().any(|t| t == &eddystone.namespace) {
                return true;
            }
        }
        for raw in &self.service_uuids {
            if let Some(bytes) = parse_uuid(raw) {
                if trusted_uuids.iter().any(|t| t == &bytes) {
                    return true;
                }
            }
        }
        false
    }

    /// Whether the advertisement matches any trust anchor (address or UUID).
    fn trusted(&self, config: &BleProviderConfig) -> bool {
        self.address_trusted(&config.trusted_addresses) || self.uuid_trusted(&config.trusted_uuids)
    }
}

/// The hardware abstraction the native/FFI layer implements.
pub trait BleSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// Scan for BLE advertisements for up to `timeout_ms`.
    fn scan(&self, timeout_ms: u64) -> Result<Vec<BleAdvertisement>>;
    /// Send `challenge` to a beacon over GATT and return its response.
    ///
    /// `Ok(None)` means the beacon offers no GATT challenge-response service
    /// (the caller falls back to the passive path); `Ok(Some(bytes))` is the
    /// response; `Err` is an operational failure that must be propagated, not
    /// silently downgraded.
    fn gatt_challenge(&self, address: Vec<u8>, challenge: Vec<u8>) -> Result<Option<Vec<u8>>>;
}

/// Tunable thresholds for the BLE provider.
#[derive(Debug, Clone)]
pub struct BleProviderConfig {
    /// Reject a beacon whose RSSI-derived distance reaches this many meters.
    pub proximity_threshold_m: f64,
    /// Log-distance path-loss exponent used by [`rssi_to_distance_m`].
    pub path_loss_exponent: f64,
    /// Trusted beacon UUIDs (iBeacon UUID, Eddystone namespace, or service UUID bytes).
    pub trusted_uuids: Vec<Vec<u8>>,
    /// Trusted beacon MAC addresses.
    pub trusted_addresses: Vec<Vec<u8>>,
    /// Reject advertisements older than this (ms).
    pub max_scan_age_ms: u64,
    /// Maximum acceptable GATT challenge-response latency (ms).
    ///
    /// This proves **freshness**, not distance: a network relay adds well under
    /// this budget, so latency is not an anti-relay signal.
    pub gatt_latency_ms: u64,
    /// Upper confidence bound for a passive (no GATT) beacon.
    pub passive_confidence_cap: f64,
    /// How BLE ranging is performed. Only [`BleRangingSecurity::ChannelSounding`]
    /// may reach the full `base_confidence`; passive RSSI and GATT
    /// challenge-response are capped at [`RELAY_VULNERABLE_CONFIDENCE_CAP`].
    /// Defaults to [`BleRangingSecurity::GattChallengeResponse`].
    pub ranging_security: BleRangingSecurity,
    /// Upper confidence bound for a distance-bounded range. GATT / passive are
    /// capped at [`RELAY_VULNERABLE_CONFIDENCE_CAP`] regardless of this value.
    /// Must be within [0, 1].
    pub base_confidence: f64,
}

impl Default for BleProviderConfig {
    fn default() -> Self {
        Self {
            proximity_threshold_m: 5.0,
            path_loss_exponent: 2.0,
            trusted_uuids: Vec::new(),
            trusted_addresses: Vec::new(),
            max_scan_age_ms: 10_000,
            gatt_latency_ms: 1_000,
            passive_confidence_cap: 0.45,
            ranging_security: BleRangingSecurity::default(),
            base_confidence: 0.9,
        }
    }
}

impl BleProviderConfig {
    /// Validate that every threshold is physically sane.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !self.proximity_threshold_m.is_finite() || self.proximity_threshold_m <= 0.0 {
            return Err(format!(
                "proximity_threshold_m must be finite and > 0, got {}",
                self.proximity_threshold_m
            ));
        }
        if !self.path_loss_exponent.is_finite() || self.path_loss_exponent <= 0.0 {
            return Err(format!(
                "path_loss_exponent must be finite and > 0, got {}",
                self.path_loss_exponent
            ));
        }
        if self.gatt_latency_ms == 0 {
            return Err("gatt_latency_ms must be > 0".to_string());
        }
        if !(0.0..=1.0).contains(&self.passive_confidence_cap) {
            return Err(format!(
                "passive_confidence_cap must be within [0.0, 1.0], got {}",
                self.passive_confidence_cap
            ));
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
            proximity_threshold_m: if self.proximity_threshold_m.is_finite()
                && self.proximity_threshold_m > 0.0
            {
                self.proximity_threshold_m
            } else {
                defaults.proximity_threshold_m
            },
            path_loss_exponent: if self.path_loss_exponent.is_finite()
                && self.path_loss_exponent > 0.0
            {
                self.path_loss_exponent
            } else {
                defaults.path_loss_exponent
            },
            trusted_uuids: self.trusted_uuids.clone(),
            trusted_addresses: self.trusted_addresses.clone(),
            max_scan_age_ms: self.max_scan_age_ms,
            gatt_latency_ms: if self.gatt_latency_ms > 0 {
                self.gatt_latency_ms
            } else {
                defaults.gatt_latency_ms
            },
            passive_confidence_cap: if self.passive_confidence_cap.is_finite() {
                self.passive_confidence_cap.clamp(0.0, 1.0)
            } else {
                defaults.passive_confidence_cap
            },
            ranging_security: self.ranging_security,
            base_confidence: if self.base_confidence.is_finite() {
                self.base_confidence.clamp(0.0, 1.0)
            } else {
                defaults.base_confidence
            },
        }
    }
}

/// BLE presence provider.
pub struct BlePresenceProvider {
    source: Arc<dyn BleSource>,
    config: BleProviderConfig,
    challenge_secret: Vec<u8>,
    now_ms: Option<u64>,
}

impl BlePresenceProvider {
    pub fn new(source: Arc<dyn BleSource>) -> Self {
        Self {
            source,
            config: BleProviderConfig::default(),
            challenge_secret: Vec::new(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields to their defaults.
    pub fn with_config(mut self, config: BleProviderConfig) -> Self {
        self.config = config.sanitized();
        self
    }

    /// Set the shared secret used to verify GATT challenge-responses.
    ///
    /// Without a secret (the default), every beacon is treated as passive and
    /// confidence is capped at `passive_confidence_cap`.
    pub fn with_challenge_secret(mut self, secret: Vec<u8>) -> Self {
        self.challenge_secret = secret;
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
            kind: EvidenceKind::Ble,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw: None,
            anti_spoof,
        }
    }

    /// Evaluate a trusted, fresh, in-range beacon: GATT challenge-response when
    /// possible, otherwise passive.
    fn evaluate(
        &self,
        challenge: &PresenceChallenge,
        ad: &BleAdvertisement,
        now_ms: u64,
        distance_m: f64,
    ) -> Result<PresenceEvidence> {
        let proximity = proximity_factor(distance_m, self.config.proximity_threshold_m);
        let distance_bounded = self.config.ranging_security.is_distance_bounded();

        // Without a secret (or in explicit passive mode) there is nothing to
        // verify, so the observation stays passive.
        if self.challenge_secret.is_empty()
            || self.config.ranging_security == BleRangingSecurity::Passive
        {
            let confidence = (self.config.passive_confidence_cap * proximity).clamp(0.0, 1.0);
            return Ok(self.evidence(
                challenge,
                now_ms,
                confidence,
                Some(AntiSpoofSignals {
                    distance_bounded: Some(false),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }

        let challenge_bytes = challenge.nonce.as_bytes().to_vec();
        let started = Instant::now();
        let response = match self
            .source
            .gatt_challenge(ad.address.clone(), challenge_bytes.clone())?
        {
            Some(bytes) => bytes,
            // The beacon offers no GATT challenge-response: passive.
            None => {
                let confidence = (self.config.passive_confidence_cap * proximity).clamp(0.0, 1.0);
                return Ok(self.evidence(
                    challenge,
                    now_ms,
                    confidence,
                    Some(AntiSpoofSignals {
                        distance_bounded: Some(false),
                        ..AntiSpoofSignals::default()
                    }),
                ));
            }
        };
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        // A response slower than the budget fails closed. This is a *freshness*
        // bound, not a distance bound: a relay adds well under this budget.
        if latency_ms > self.config.gatt_latency_ms {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(AntiSpoofSignals {
                    timestamp_delta_ms: Some(i64::try_from(latency_ms).unwrap_or(i64::MAX)),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }

        let expected =
            gatt_challenge_response(&self.challenge_secret, &challenge_bytes, &ad.address);
        if !constant_time_eq(&response, &expected) {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(AntiSpoofSignals {
                    replay_detected: Some(true),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }

        let ceiling = self
            .config
            .ranging_security
            .confidence_ceiling(self.config.base_confidence);
        let confidence = (ceiling * proximity).clamp(0.0, 1.0);
        Ok(self.evidence(
            challenge,
            now_ms,
            confidence,
            Some(AntiSpoofSignals {
                distance_bounded: Some(distance_bounded),
                ..AntiSpoofSignals::default()
            }),
        ))
    }
}

impl PresenceProvider for BlePresenceProvider {
    fn id(&self) -> ProviderId {
        "ble".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let ads = self.source.scan(SCAN_TIMEOUT_MS)?;

        for ad in &ads {
            // Trust anchor.
            if !ad.trusted(&self.config) {
                continue;
            }
            // Freshness: reject an advertisement timestamped in the future, then
            // reject one older than the allowed age.
            if ad.scanned_at_ms > now_ms {
                continue;
            }
            if now_ms - ad.scanned_at_ms > self.config.max_scan_age_ms {
                continue;
            }
            // Distance requires a known transmit power.
            let tx_power = match ad.tx_power_dbm {
                Some(p) => p,
                None => continue,
            };
            let distance =
                rssi_to_distance_m(ad.rssi_dbm, tx_power, self.config.path_loss_exponent);
            // Fail closed at the boundary so an accepted beacon always yields a
            // strictly positive proximity factor.
            if !distance.is_finite() || distance >= self.config.proximity_threshold_m {
                continue;
            }

            return self.evaluate(challenge, ad, now_ms, distance);
        }

        // No trusted, fresh, in-range beacon.
        Ok(self.evidence(challenge, now_ms, 0.0, None))
    }
}

/// Proximity factor in `(0, 1]`: how close `distance_m` is to zero relative to
/// `threshold_m`. The caller guarantees `distance_m < threshold_m`, so the
/// result is strictly positive.
fn proximity_factor(distance_m: f64, threshold_m: f64) -> f64 {
    (1.0 - distance_m / threshold_m).clamp(0.0, 1.0)
}

/// Compute the expected GATT challenge-response:
/// `HMAC-SHA256(secret, challenge_bytes || address)`.
pub fn gatt_challenge_response(secret: &[u8], challenge_bytes: &[u8], address: &[u8]) -> Vec<u8> {
    match HmacSha256::new_from_slice(secret) {
        Ok(mut mac) => {
            mac.update(challenge_bytes);
            mac.update(address);
            mac.finalize().into_bytes().to_vec()
        }
        // HMAC-SHA256 accepts keys of any length, so this branch is unreachable.
        Err(_) => Vec::new(),
    }
}

/// Constant-time byte-slice equality, used to compare a GATT response against
/// its expected HMAC without leaking timing information.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Decode a hex-encoded UUID string (ignoring separators and an optional `0x`).
fn parse_uuid(s: &str) -> Option<Vec<u8>> {
    let compact: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != ':')
        .collect();
    let hex = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    if !bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_value(bytes[i])?;
        let lo = hex_value(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
