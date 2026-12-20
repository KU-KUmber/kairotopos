//! # kairotopos-provider-wifi
//!
//! Wi-Fi presence provider: proves (weakly) that the device is near a set of
//! trusted access points (BSSIDs) using RSSI path-loss distance and, when
//! available, 802.11mc fine-time-measurement (FTM) round-trip-time distance.
//!
//! The provider is **pure logic**: it consumes access-point observations
//! through the [`WifiSource`] trait, which the native/FFI layer implements. A
//! Wi-Fi BSSID + RSSI observation is a self-asserted *proximity* claim, not a
//! challenge-response proof, so this provider caps passive RSSI-only confidence
//! well below 1.0 and applies anti-spoofing checks in a fixed order: amplifier
//! heuristic → trusted-BSSID filtering → RSSI proximity → 802.11mc RTT
//! proximity → RSSI/RTT relay detection.
//!
//! # Ranging security (honest calibration)
//!
//! [`WifiRangingSecurity`] describes *how* a distance was measured.
//! Unauthenticated FTM (802.11mc) is relayable and its ceiling is demoted to
//! `0.45` ([`RELAY_VULNERABLE_CONFIDENCE_CAP`]); only authenticated
//! distance-bounded modes ([`WifiRangingSecurity::SecureFtm80211az`],
//! [`WifiRangingSecurity::WifiPd`]) report `distance_bounded = Some(true)` and
//! may reach `base_confidence`. Apple exposes no Wi-Fi RTT to apps.
//!
//! Relay and amplifier rejections are expressed as `confidence: 0.0` with a
//! flag in [`PresenceEvidence::raw`] (`"relay_detected"` /
//! `"amplifier_detected"`), because the centralized
//! [`AntiSpoofSignals`](kairotopos_core::types::AntiSpoofSignals) taxonomy does
//! not yet define those structured flags.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;
use kairotopos_geo::rssi_to_distance_m;
use serde_json::Value;

/// Reference RSSI at 1 m (dBm) used as `tx_power` by the log-distance model.
const RSSI_AT_1M_DBM: i32 = -40;

/// Upper confidence bound for passive (RSSI-only) evidence.
const RSSI_ONLY_CONFIDENCE_CAP: f64 = 0.45;

/// Confidence ceiling for ranging modes that are **not** PHY-level distance
/// bounded (unauthenticated FTM, NAN RTT, passive RSSI): relayable and
/// self-asserted.
const RELAY_VULNERABLE_CONFIDENCE_CAP: f64 = 0.45;

/// How Wi-Fi ranging is performed, and therefore how much it proves.
///
/// Only authenticated, distance-bounded modes ([`WifiRangingSecurity::SecureFtm80211az`]
/// and [`WifiRangingSecurity::WifiPd`]) may reach the full `base_confidence`;
/// every other mode is relayable and capped at
/// [`RELAY_VULNERABLE_CONFIDENCE_CAP`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WifiRangingSecurity {
    /// 802.11mc FTM without authentication: relayable, demoted (the historical
    /// default path). `distance_bounded = Some(false)`.
    #[default]
    FtmUnauthenticated,
    /// Passive RSSI-only proximity estimate (no ranging).
    RssiOnly,
    /// Authenticated 802.11az FTM (infrastructure-dependent): distance-bounded.
    SecureFtm80211az,
    /// Wi-Fi Proximity Detection (Android 17 `RangingManager`): high-integrity.
    WifiPd,
    /// Wi-Fi NAN RTT (P2P): depends on pairing, relayable without attestation.
    NanRtt,
}

impl WifiRangingSecurity {
    /// Whether this mode provides PHY-level distance bounding.
    pub fn is_distance_bounded(self) -> bool {
        matches!(
            self,
            WifiRangingSecurity::SecureFtm80211az | WifiRangingSecurity::WifiPd
        )
    }

    /// The confidence ceiling for this mode.
    fn confidence_ceiling(self, base_confidence: f64) -> f64 {
        if self.is_distance_bounded() {
            base_confidence
        } else {
            base_confidence.min(RELAY_VULNERABLE_CONFIDENCE_CAP)
        }
    }
}

/// RSSI at/above which *every* observed AP is treated as amplifier-inflated.
const AMPLIFIER_RSSI_DBM: i32 = -30;

/// Physically plausible lower bound for a received Wi-Fi RSSI (dBm).
const MIN_PLAUSIBLE_RSSI_DBM: i32 = -127;

/// `raw` map key marking RSSI/RTT relay disagreement.
const RAW_RELAY_DETECTED: &str = "relay_detected";

/// `raw` map key marking the amplifier heuristic.
const RAW_AMPLIFIER_DETECTED: &str = "amplifier_detected";

/// A single Wi-Fi access-point observation. Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct WifiAp {
    /// BSSID (MAC address), typically 6 bytes.
    pub bssid: Vec<u8>,
    /// Human-readable network name, when broadcast.
    pub ssid: Option<String>,
    /// Received signal strength in dBm (negative; 0 is the theoretical ceiling).
    pub rssi_dbm: i32,
    /// Center frequency of the channel in MHz.
    pub frequency_mhz: u32,
    /// 802.11mc FTM round-trip-time distance in meters, when the platform
    /// ranged this AP during the scan.
    pub rtt_distance_m: Option<f64>,
    /// Standard deviation of the RTT distance in meters, when reported.
    pub rtt_stddev_m: Option<f64>,
    /// The security mode of the in-scan RTT measurement, when the platform
    /// reports one. Absent ⇒ treated as unauthenticated FTM (fail-closed).
    pub rtt_security: Option<WifiRangingSecurity>,
}

/// An actively-ranged distance together with the security mode that produced it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WifiRange {
    pub distance_m: f64,
    pub security: WifiRangingSecurity,
}

impl WifiAp {
    /// Whether the RSSI is within a physically plausible received-power range.
    pub fn rssi_plausible(&self) -> bool {
        (MIN_PLAUSIBLE_RSSI_DBM..=0).contains(&self.rssi_dbm)
    }

    /// Whether both optional RTT fields are structurally valid.
    pub fn rtt_valid(&self) -> bool {
        distance_valid(self.rtt_distance_m) && distance_valid(self.rtt_stddev_m)
    }
}

/// Whether an optional distance is structurally valid (absent, or finite and
/// non-negative).
fn distance_valid(distance: Option<f64>) -> bool {
    match distance {
        Some(value) => value.is_finite() && value >= 0.0,
        None => true,
    }
}

/// The hardware abstraction the native/FFI layer implements.
pub trait WifiSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// Observe the currently visible access points.
    fn scan(&self) -> Result<Vec<WifiAp>>;
    /// Actively range one BSSID, returning its distance in meters **and the
    /// security mode that produced it**, or `Ok(None)` when ranging is
    /// unsupported or fails to resolve. The reported mode is the *actual* mode
    /// the native layer used — the provider must not infer it from config.
    fn range(&self, bssid: Vec<u8>) -> Result<Option<WifiRange>>;
}

/// Tunable thresholds for the Wi-Fi provider.
#[derive(Debug, Clone)]
pub struct WifiProviderConfig {
    /// BSSIDs that count as known, trusted anchors. APs outside this set are ignored.
    pub trusted_bssids: Vec<Vec<u8>>,
    /// Reject an RSSI-derived distance above this (m). Must be finite and > 0.
    pub proximity_threshold_m: f64,
    /// Log-distance path-loss exponent. Must be finite and > 0.
    pub path_loss_exponent: f64,
    /// Minimum number of distinct trusted BSSIDs that must be observed. Must be ≥ 1.
    pub min_independent_aps: usize,
    /// Reject an 802.11mc RTT distance above this (m). Must be finite and > 0.
    pub max_rtt_distance_m: f64,
    /// Reject when RSSI-derived and RTT-derived distances disagree by more than
    /// this (m) — a relay signature. Must be finite and ≥ 0.
    pub rssi_rtt_disagreement_m: f64,
    /// How Wi-Fi ranging is performed. Only a distance-bounded mode
    /// ([`WifiRangingSecurity::SecureFtm80211az`] / [`WifiRangingSecurity::WifiPd`])
    /// may reach the full `base_confidence`; every other mode is capped at
    /// [`RELAY_VULNERABLE_CONFIDENCE_CAP`]. Defaults to the relayable
    /// [`WifiRangingSecurity::FtmUnauthenticated`].
    pub ranging_security: WifiRangingSecurity,
    /// Upper confidence bound for a distance-bounded range. Unauthenticated FTM
    /// / passive RSSI are capped at [`RELAY_VULNERABLE_CONFIDENCE_CAP`] regardless
    /// of this value. Must be within [0, 1]; defaults to `0.45` (demoted from
    /// `0.85` because FTM is manipulable).
    pub base_confidence: f64,
}

impl Default for WifiProviderConfig {
    fn default() -> Self {
        Self {
            trusted_bssids: Vec::new(),
            proximity_threshold_m: 50.0,
            path_loss_exponent: 3.0,
            min_independent_aps: 3,
            max_rtt_distance_m: 50.0,
            rssi_rtt_disagreement_m: 15.0,
            ranging_security: WifiRangingSecurity::default(),
            base_confidence: 0.45,
        }
    }
}

impl WifiProviderConfig {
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
        if self.min_independent_aps == 0 {
            return Err(format!(
                "min_independent_aps must be at least 1, got {}",
                self.min_independent_aps
            ));
        }
        if !self.max_rtt_distance_m.is_finite() || self.max_rtt_distance_m <= 0.0 {
            return Err(format!(
                "max_rtt_distance_m must be finite and > 0, got {}",
                self.max_rtt_distance_m
            ));
        }
        if !self.rssi_rtt_disagreement_m.is_finite() || self.rssi_rtt_disagreement_m < 0.0 {
            return Err(format!(
                "rssi_rtt_disagreement_m must be finite and >= 0, got {}",
                self.rssi_rtt_disagreement_m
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
        let finite_pos = |value: f64| value.is_finite() && value > 0.0;
        let finite_nonneg = |value: f64| value.is_finite() && value >= 0.0;
        Self {
            trusted_bssids: self.trusted_bssids.clone(),
            proximity_threshold_m: if finite_pos(self.proximity_threshold_m) {
                self.proximity_threshold_m
            } else {
                defaults.proximity_threshold_m
            },
            path_loss_exponent: if finite_pos(self.path_loss_exponent) {
                self.path_loss_exponent
            } else {
                defaults.path_loss_exponent
            },
            min_independent_aps: if self.min_independent_aps > 0 {
                self.min_independent_aps
            } else {
                defaults.min_independent_aps
            },
            max_rtt_distance_m: if finite_pos(self.max_rtt_distance_m) {
                self.max_rtt_distance_m
            } else {
                defaults.max_rtt_distance_m
            },
            rssi_rtt_disagreement_m: if finite_nonneg(self.rssi_rtt_disagreement_m) {
                self.rssi_rtt_disagreement_m
            } else {
                defaults.rssi_rtt_disagreement_m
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

/// Wi-Fi presence provider.
pub struct WifiPresenceProvider {
    source: Arc<dyn WifiSource>,
    config: WifiProviderConfig,
    now_ms: Option<u64>,
}

impl WifiPresenceProvider {
    pub fn new(source: Arc<dyn WifiSource>) -> Self {
        Self {
            source,
            config: WifiProviderConfig::default(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields to their defaults
    /// so that the provider can never emit non-finite confidence. Use
    /// [`WifiProviderConfig::validate`] first to reject a bad config explicitly.
    pub fn with_config(mut self, config: WifiProviderConfig) -> Self {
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
            kind: EvidenceKind::Wifi,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw,
            anti_spoof,
        }
    }
}

impl PresenceProvider for WifiPresenceProvider {
    fn id(&self) -> ProviderId {
        "wifi".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let aps = self.source.scan()?;

        // Drop malformed frames without a BSSID before any heuristic.
        let aps: Vec<&WifiAp> = aps.iter().filter(|ap| !ap.bssid.is_empty()).collect();

        // Amplifier heuristic: every observed AP reporting a suspiciously strong
        // RSSI suggests an inline amplifier inflating all readings uniformly.
        if !aps.is_empty() && aps.iter().all(|ap| ap.rssi_dbm >= AMPLIFIER_RSSI_DBM) {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(signal(RAW_AMPLIFIER_DETECTED)),
                None,
            ));
        }

        // Distinct trusted BSSIDs observed in this scan.
        let trusted_set: HashSet<&[u8]> = self
            .config
            .trusted_bssids
            .iter()
            .map(|bssid| bssid.as_slice())
            .collect();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut trusted: Vec<&WifiAp> = Vec::new();
        for ap in &aps {
            if trusted_set.contains(ap.bssid.as_slice()) && seen.insert(ap.bssid.clone()) {
                trusted.push(ap);
            }
        }

        // Anti-spoof: require enough independent trusted anchors.
        if trusted.len() < self.config.min_independent_aps {
            return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
        }

        let mut ranged_security: Option<WifiRangingSecurity> = None;
        for ap in trusted {
            // Structural sanity of a trusted AP.
            if !ap.rssi_plausible() || !ap.rtt_valid() {
                return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
            }

            let rssi_distance =
                rssi_to_distance_m(ap.rssi_dbm, RSSI_AT_1M_DBM, self.config.path_loss_exponent);
            if !rssi_distance.is_finite() || rssi_distance > self.config.proximity_threshold_m {
                return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
            }

            // RTT: prefer an in-scan measurement (with its reported mode, or
            // unauthenticated FTM when the mode is absent), else actively range.
            let measurement: Option<WifiRange> = match ap.rtt_distance_m {
                Some(distance) => Some(WifiRange {
                    distance_m: distance,
                    security: ap
                        .rtt_security
                        .unwrap_or(WifiRangingSecurity::FtmUnauthenticated),
                }),
                None => self.source.range(ap.bssid.clone())?,
            };

            if let Some(measurement) = measurement {
                let rtt_distance = measurement.distance_m;
                if !rtt_distance.is_finite() || rtt_distance < 0.0 {
                    return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
                }
                if rtt_distance > self.config.max_rtt_distance_m {
                    return Ok(self.evidence(challenge, now_ms, 0.0, None, None));
                }
                // Relay detection: RSSI and RTT measure the same physical
                // distance, so a large disagreement betrays a relayed signal.
                if (rssi_distance - rtt_distance).abs() > self.config.rssi_rtt_disagreement_m {
                    return Ok(self.evidence(
                        challenge,
                        now_ms,
                        0.0,
                        Some(signal(RAW_RELAY_DETECTED)),
                        None,
                    ));
                }
                ranged_security = Some(measurement.security);
            }
        }

        // Confidence: passive RSSI-only evidence is capped at the RSSI cap; an
        // RTT measurement raises it up to the **actual** mode's ceiling (not the
        // config's declared mode). `distance_bounded` reflects the actual mode.
        let confidence = match ranged_security {
            Some(security) => security.confidence_ceiling(self.config.base_confidence),
            None => RSSI_ONLY_CONFIDENCE_CAP.min(self.config.base_confidence),
        };
        let distance_bounded =
            ranged_security.is_some_and(|security| security.is_distance_bounded());
        Ok(self.evidence(
            challenge,
            now_ms,
            confidence,
            None,
            Some(AntiSpoofSignals {
                distance_bounded: Some(distance_bounded),
                ..AntiSpoofSignals::default()
            }),
        ))
    }
}

/// Build a one-entry `raw` signal map for a rejection reason.
fn signal(key: &str) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    map.insert(key.to_string(), Value::Bool(true));
    map
}
