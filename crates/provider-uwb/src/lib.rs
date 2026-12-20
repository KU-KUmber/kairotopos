//! # kairotopos-provider-uwb
//!
//! Ultra-Wideband (UWB) presence provider: proves proximity with time-of-flight
//! distance (±10 cm) and direction-of-arrival azimuth, and protects against
//! relay attacks by requiring a secure ranging session bound to the challenge
//! nonce.
//!
//! The provider is **pure logic**: it consumes ranging results through the
//! [`UwbSource`] trait, which the native/FFI layer implements.
//!
//! # Security model — what "secure" actually means
//!
//! A non-empty `session_token` returned by
//! [`UwbSource::start_secure_session`] is **not** proof of PHY-level distance
//! bounding. The meaning of the token is configured via
//! [`UwbProviderConfig::security_mode`]:
//!
//! - [`UwbSecurityMode::ProvisionedSts`] — FiRa 4.1 / AndroidX UWB P-STS with
//!   per-session keys: a real distance bound that defeats relay. This is the
//!   only mode that may reach the full `base_confidence` (0.95) and report
//!   `distance_bounded = Some(true)`.
//! - [`UwbSecurityMode::ApplicationToken`] / [`UwbSecurityMode::StaticSts`] —
//!   an app-level token or legacy static STS: relay-vulnerable and
//!   self-asserted, so confidence is capped at 0.45 and `distance_bounded =
//!   Some(false)`.
//!
//! Apple NearbyInteraction does not expose a raw, authenticated distance
//! cleanly (and STS specifics are opaque); FiRa 4.1 and AndroidX UWB's
//! provisioned STS (`CONFIG_PROVISIONED_*`) are where a real STS lives. Until
//! the native layer can assert `ProvisionedSts`, the default is the
//! conservative [`UwbSecurityMode::ApplicationToken`].
//!
//! Verification rejects in a fixed, deterministic order:
//! structural sanity → secure-session token (relay/replay) → peer identity →
//! distance bound → standard-deviation bound → azimuth sector → confidence.
//!
//! Rejections are expressed as `confidence: 0.0` with a structured signal in
//! [`PresenceEvidence::anti_spoof`] (`replay_detected` for a missing secure
//! session token) and a `raw["rejection_reason"]` entry; `Err` is reserved for
//! operational source failures.

use std::collections::BTreeMap;
use std::sync::Arc;

use kairotopos_core::challenge::{system_time_ms, ALLOWED_CLOCK_SKEW_MS};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;
use serde_json::Value;

/// Confidence multiplier applied when insecure ranging is explicitly allowed
/// (`require_secure_session = false`) and the range carries no session token.
///
/// `base_confidence * INSECURE_CONFIDENCE_FACTOR` is `0.95 * 0.4 = 0.38`, which
/// stays below the default `0.5` policy threshold so an unauthenticated range
/// cannot satisfy a default single-factor policy on its own.
const INSECURE_CONFIDENCE_FACTOR: f64 = 0.4;

/// Confidence ceiling for security modes that are **not** PHY-level distance
/// bounded (app-level token / static STS): relay-vulnerable and self-asserted.
const RELAY_VULNERABLE_CONFIDENCE_CAP: f64 = 0.45;

/// What `UwbSource::start_secure_session`'s returned token actually proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UwbSecurityMode {
    /// The native layer returns an opaque app-level token, but there is no
    /// PHY-level secure ranging: the measurement is relayable and self-asserted.
    #[default]
    ApplicationToken,
    /// Legacy static STS (IEEE 802.15.4z): no per-session key derivation, so
    /// replay/relay attacks remain possible.
    StaticSts,
    /// Provisioned STS (FiRa 4.1 / AndroidX UWB P-STS): per-session keys give a
    /// real, PHY-level distance bound that defeats relay.
    ProvisionedSts,
}

impl UwbSecurityMode {
    /// Whether this mode provides PHY-level distance bounding (anti-relay).
    pub fn is_distance_bounded(self) -> bool {
        matches!(self, UwbSecurityMode::ProvisionedSts)
    }

    /// The confidence ceiling for a securely-sessioned range in this mode.
    fn confidence_ceiling(self, base_confidence: f64) -> f64 {
        if self.is_distance_bounded() {
            base_confidence
        } else {
            base_confidence.min(RELAY_VULNERABLE_CONFIDENCE_CAP)
        }
    }
}

/// `raw` map key marking a relay/replay rejection for observability.
const RAW_RELAY_DETECTED: &str = "relay_detected";

/// `raw` map key naming the rejection reason on a fail-closed result.
const RAW_REJECTION_REASON: &str = "rejection_reason";

/// A single UWB ranging result. Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct UwbRange {
    /// Identifier of the peer (UWB tag/device) that was ranged.
    pub peer_id: String,
    /// Time-of-flight distance in meters. Must be finite and ≥ 0.
    pub distance_m: f64,
    /// Direction-of-arrival azimuth in degrees, when the radio reports it.
    pub azimuth_deg: Option<f64>,
    /// Elevation angle in degrees, when the radio reports it.
    pub elevation_deg: Option<f64>,
    /// Standard deviation of the distance estimate in meters. Must be finite and ≥ 0.
    pub distance_stddev_m: f64,
    /// Opaque token produced by a secure ranging session. Empty means the
    /// range was *not* authenticated by a secure session.
    ///
    /// The token is deliberately opaque to this crate: its cryptographic
    /// validity is guaranteed by the native secure-ranging layer (IEEE
    /// 802.15.4z / FiRa), which binds the session to the challenge nonce. The
    /// provider only checks non-emptiness ([`UwbRange::has_secure_session`]) as
    /// the relay/replay gate; it never interprets the token bytes.
    pub session_token: Vec<u8>,
    /// Range measurement time in Unix milliseconds.
    pub measured_at_ms: u64,
}

impl UwbRange {
    /// Whether the range carries a non-empty secure-session token.
    pub fn has_secure_session(&self) -> bool {
        !self.session_token.is_empty()
    }

    /// Whether every numeric reading is finite and both distances are
    /// non-negative. Negative distances are physically meaningless and are
    /// treated as malformed rather than as a valid close range.
    pub fn is_well_formed(&self) -> bool {
        self.distance_m.is_finite()
            && self.distance_m >= 0.0
            && self.distance_stddev_m.is_finite()
            && self.distance_stddev_m >= 0.0
            && self.azimuth_deg.is_none_or(f64::is_finite)
            && self.elevation_deg.is_none_or(f64::is_finite)
    }
}

/// The hardware abstraction the native/FFI layer implements.
pub trait UwbSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// Perform a plain (unauthenticated) range request against `peer_id`.
    fn range_once(&self, peer_id: String) -> Result<UwbRange>;
    /// Open a secure ranging session against `peer_id`, binding it to `nonce`
    /// (the challenge nonce), and return the authenticated range. The returned
    /// range must carry a non-empty `session_token`.
    fn start_secure_session(&self, peer_id: String, nonce: Vec<u8>) -> Result<UwbRange>;
}

/// Tunable thresholds for the UWB provider.
#[derive(Debug, Clone)]
pub struct UwbProviderConfig {
    /// Reject a range whose distance exceeds this (m). Must be finite and > 0.
    pub max_distance_m: f64,
    /// Reject a range whose distance standard deviation exceeds this (m).
    /// Must be finite and > 0.
    pub max_stddev_m: f64,
    /// Require a non-empty secure-session token (relay protection). Defaults
    /// to `true`; only disable for ranging hardware without secure ranging.
    pub require_secure_session: bool,
    /// Optional inclusive azimuth sector `(min_deg, max_deg)` in degrees.
    ///
    /// Both bounds must be finite. Azimuths are interpreted modulo 360°, so
    /// bounds may be given in `[-180, 180]` or `[0, 360)`; the sector runs
    /// clockwise from `min_deg` to `max_deg`. When `min > max` it wraps through
    /// ±180° (e.g. `(170.0, -170.0)` is the 20° arc centred on 180°). When
    /// configured, a range without an azimuth reading is rejected because it
    /// cannot prove the device is inside the sector.
    pub allowed_azimuth_deg: Option<(f64, f64)>,
    /// Reject a range whose `measured_at_ms` is older than this many
    /// milliseconds, or timestamped more than `ALLOWED_CLOCK_SKEW_MS` in the
    /// future. Must be `> 0`. Default `5_000`.
    pub max_range_age_ms: u64,
    /// What `start_secure_session`'s returned token actually proves. Only
    /// [`UwbSecurityMode::ProvisionedSts`] provides PHY-level distance bounding;
    /// the other modes are relay-vulnerable and capped at
    /// [`RELAY_VULNERABLE_CONFIDENCE_CAP`]. Defaults to the conservative
    /// [`UwbSecurityMode::ApplicationToken`].
    pub security_mode: UwbSecurityMode,
    /// Upper confidence bound for a clean, securely ranged result. Applied at
    /// full strength only when `security_mode` is
    /// [`UwbSecurityMode::ProvisionedSts`]; relay-vulnerable modes are capped at
    /// [`RELAY_VULNERABLE_CONFIDENCE_CAP`]. Must be within `[0, 1]`; defaults to
    /// `0.95`.
    pub base_confidence: f64,
}

impl Default for UwbProviderConfig {
    fn default() -> Self {
        Self {
            max_distance_m: 5.0,
            max_stddev_m: 0.25,
            require_secure_session: true,
            allowed_azimuth_deg: None,
            max_range_age_ms: 5_000,
            security_mode: UwbSecurityMode::default(),
            base_confidence: 0.95,
        }
    }
}

impl UwbProviderConfig {
    /// Validate that every threshold is physically sane.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !self.max_distance_m.is_finite() || self.max_distance_m <= 0.0 {
            return Err(format!(
                "max_distance_m must be finite and > 0, got {}",
                self.max_distance_m
            ));
        }
        if !self.max_stddev_m.is_finite() || self.max_stddev_m <= 0.0 {
            return Err(format!(
                "max_stddev_m must be finite and > 0, got {}",
                self.max_stddev_m
            ));
        }
        if let Some((min_deg, max_deg)) = self.allowed_azimuth_deg {
            if !min_deg.is_finite() || !max_deg.is_finite() {
                return Err(format!(
                    "allowed_azimuth_deg bounds must be finite, got ({min_deg}, {max_deg})"
                ));
            }
        }
        if self.max_range_age_ms == 0 {
            return Err("max_range_age_ms must be > 0".to_string());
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
    pub fn sanitized(&self) -> Self {
        let defaults = Self::default();
        let allowed_azimuth_deg = match self.allowed_azimuth_deg {
            Some((min_deg, max_deg)) if min_deg.is_finite() && max_deg.is_finite() => {
                Some((min_deg, max_deg))
            }
            _ => defaults.allowed_azimuth_deg,
        };
        Self {
            max_distance_m: if self.max_distance_m.is_finite() && self.max_distance_m > 0.0 {
                self.max_distance_m
            } else {
                defaults.max_distance_m
            },
            max_stddev_m: if self.max_stddev_m.is_finite() && self.max_stddev_m > 0.0 {
                self.max_stddev_m
            } else {
                defaults.max_stddev_m
            },
            require_secure_session: self.require_secure_session,
            allowed_azimuth_deg,
            max_range_age_ms: if self.max_range_age_ms > 0 {
                self.max_range_age_ms
            } else {
                defaults.max_range_age_ms
            },
            security_mode: self.security_mode,
            base_confidence: if self.base_confidence.is_finite() {
                self.base_confidence.clamp(0.0, 1.0)
            } else {
                defaults.base_confidence
            },
        }
    }
}

/// UWB presence provider.
pub struct UwbPresenceProvider {
    source: Arc<dyn UwbSource>,
    config: UwbProviderConfig,
    peer_id: String,
    now_ms: Option<u64>,
}

impl UwbPresenceProvider {
    pub fn new(source: Arc<dyn UwbSource>) -> Self {
        Self {
            source,
            config: UwbProviderConfig::default(),
            peer_id: String::new(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields to their defaults
    /// so that the provider can never emit non-finite confidence. Use
    /// [`UwbProviderConfig::validate`] first to reject a bad config explicitly.
    pub fn with_config(mut self, config: UwbProviderConfig) -> Self {
        self.config = config.sanitized();
        self
    }

    /// Set the peer (UWB tag/device identifier) to range against.
    ///
    /// When unset, the provider falls back to a tenant-supplied
    /// `challenge.metadata["uwb_peer_id"]` (or `["peer_id"]`) string, and
    /// finally to the empty peer id, which lets the native layer pick its
    /// default/bonded peer.
    pub fn with_peer_id(mut self, peer_id: impl Into<String>) -> Self {
        self.peer_id = peer_id.into();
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

    /// Resolve the peer to range against: configured peer first, then the
    /// challenge metadata, then the empty peer id.
    fn target_peer(&self, challenge: &PresenceChallenge) -> String {
        if !self.peer_id.is_empty() {
            return self.peer_id.clone();
        }
        if let Some(metadata) = &challenge.metadata {
            for key in ["uwb_peer_id", "peer_id"] {
                if let Some(Value::String(peer)) = metadata.get(key) {
                    if !peer.is_empty() {
                        return peer.clone();
                    }
                }
            }
        }
        String::new()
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
            kind: EvidenceKind::Uwb,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw,
            anti_spoof,
        }
    }

    /// Apply the rejection checks and, when they all pass, compute confidence.
    ///
    /// Order: structural sanity → freshness → secure-session token → peer
    /// identity → distance bound → standard-deviation bound → azimuth sector →
    /// confidence.
    fn evaluate(
        &self,
        challenge: &PresenceChallenge,
        now_ms: u64,
        peer_id: &str,
        range: &UwbRange,
    ) -> PresenceEvidence {
        // Structural sanity before anything else: NaN/infinite/negative
        // readings cannot be interpreted as a distance or an angle.
        if !range.is_well_formed() {
            return self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejection_raw(None, "malformed_range")),
                None,
            );
        }

        // Freshness: a range timestamped in the future, or older than the
        // allowed age, is a replay. A small forward skew is tolerated because
        // the range may complete after `now_ms` was sampled.
        if range.measured_at_ms > now_ms.saturating_add(ALLOWED_CLOCK_SKEW_MS) {
            let mut raw = rejection_raw(Some(range), "range_in_future");
            raw.insert(RAW_RELAY_DETECTED.to_string(), Value::Bool(true));
            return self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(raw),
                Some(AntiSpoofSignals {
                    replay_detected: Some(true),
                    ..AntiSpoofSignals::default()
                }),
            );
        }
        if now_ms.saturating_sub(range.measured_at_ms) > self.config.max_range_age_ms {
            let mut raw = rejection_raw(Some(range), "stale_range");
            raw.insert(RAW_RELAY_DETECTED.to_string(), Value::Bool(true));
            return self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(raw),
                Some(AntiSpoofSignals {
                    replay_detected: Some(true),
                    ..AntiSpoofSignals::default()
                }),
            );
        }

        // Relay / replay protection: a secure ranging session must prove itself
        // with a non-empty session token. A missing token means the measurement
        // was not authenticated by the secure ranging exchange.
        if self.config.require_secure_session && !range.has_secure_session() {
            let mut raw = rejection_raw(Some(range), "insecure_session");
            raw.insert(RAW_RELAY_DETECTED.to_string(), Value::Bool(true));
            return self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(raw),
                Some(AntiSpoofSignals {
                    replay_detected: Some(true),
                    ..AntiSpoofSignals::default()
                }),
            );
        }

        // Peer confusion: a source asked for `peer_id` must not return a range
        // for a different, non-empty peer. An empty returned peer is tolerated
        // because some sources do not echo the identifier.
        if !peer_id.is_empty() && !range.peer_id.is_empty() && range.peer_id != peer_id {
            return self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejection_raw(Some(range), "peer_mismatch")),
                None,
            );
        }

        // Distance bound (inclusive: a range exactly at the threshold passes).
        if range.distance_m > self.config.max_distance_m {
            return self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejection_raw(Some(range), "distance_exceeded")),
                None,
            );
        }

        // Quality bound: the reported standard deviation must be tight.
        if range.distance_stddev_m > self.config.max_stddev_m {
            return self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejection_raw(Some(range), "stddev_exceeded")),
                None,
            );
        }

        // Azimuth sector, when configured. A missing azimuth cannot prove the
        // device is inside the sector, so it fails closed.
        if let Some((min_deg, max_deg)) = self.config.allowed_azimuth_deg {
            let inside = range
                .azimuth_deg
                .is_some_and(|azimuth_deg| azimuth_in_sector(azimuth_deg, min_deg, max_deg));
            if !inside {
                let mut raw = rejection_raw(Some(range), "azimuth_outside_sector");
                raw.insert("allowed_azimuth_min_deg".to_string(), Value::from(min_deg));
                raw.insert("allowed_azimuth_max_deg".to_string(), Value::from(max_deg));
                return self.evidence(challenge, now_ms, 0.0, Some(raw), None);
            }
        }

        // Confidence: only a ProvisionedSts secure session is a strong,
        // distance-bounded factor (base 0.95). App-token / static-STS sessions
        // are relay-vulnerable and capped at 0.45, and an explicitly allowed
        // insecure (no token) range is discounted further. `base_confidence` is
        // sanitized at construction, so the products stay finite.
        let confidence = if range.has_secure_session() {
            self.config
                .security_mode
                .confidence_ceiling(self.config.base_confidence)
        } else {
            self.config.base_confidence * INSECURE_CONFIDENCE_FACTOR
        };
        let mut raw = range_snapshot(range);
        raw.insert(
            "age_ms".to_string(),
            Value::from(now_ms.saturating_sub(range.measured_at_ms)),
        );
        self.evidence(
            challenge,
            now_ms,
            confidence.clamp(0.0, 1.0),
            Some(raw),
            Some(AntiSpoofSignals {
                // Only a ProvisionedSts session proves a PHY-level distance
                // bound; an app-token / static-STS / token-less range is a raw,
                // relayable estimate.
                distance_bounded: Some(
                    self.config.security_mode.is_distance_bounded() && range.has_secure_session(),
                ),
                relay_detected: Some(false),
                ..AntiSpoofSignals::default()
            }),
        )
    }
}

impl PresenceProvider for UwbPresenceProvider {
    fn id(&self) -> ProviderId {
        "uwb".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let peer_id = self.target_peer(challenge);

        // A secure session binds the measurement to the fresh challenge nonce,
        // so a relayed or replayed range cannot carry a valid session token.
        let range = if self.config.require_secure_session {
            self.source
                .start_secure_session(peer_id.clone(), challenge.nonce.as_bytes().to_vec())?
        } else {
            self.source.range_once(peer_id.clone())?
        };

        Ok(self.evaluate(challenge, now_ms, &peer_id, &range))
    }
}

/// Whether `azimuth_deg` falls inside the inclusive sector `[min_deg, max_deg]`.
///
/// The sector wraps through ±180° when `min_deg > max_deg`. Azimuths are
/// normalised modulo 360° so that radios reporting `[0, 360)` and `[-180, 180]`
/// are both handled, and `+180°` / `-180°` are treated as the same direction.
fn azimuth_in_sector(azimuth_deg: f64, min_deg: f64, max_deg: f64) -> bool {
    // Normalise the reading into [-180, 180).
    let azimuth = (azimuth_deg + 180.0).rem_euclid(360.0) - 180.0;
    // Angular width of the sector, measured clockwise from `min_deg`.
    let span = if min_deg <= max_deg {
        max_deg - min_deg
    } else {
        360.0 - (min_deg - max_deg)
    };
    // Clockwise offset of the reading from the start of the sector.
    let offset = (azimuth - min_deg).rem_euclid(360.0);
    offset <= span
}

/// Build the observability snapshot attached to evidence for a range.
fn range_snapshot(range: &UwbRange) -> BTreeMap<String, Value> {
    let mut raw = BTreeMap::new();
    raw.insert("peer_id".to_string(), Value::String(range.peer_id.clone()));
    raw.insert("distance_m".to_string(), Value::from(range.distance_m));
    raw.insert(
        "distance_stddev_m".to_string(),
        Value::from(range.distance_stddev_m),
    );
    if let Some(azimuth_deg) = range.azimuth_deg {
        raw.insert("azimuth_deg".to_string(), Value::from(azimuth_deg));
    }
    if let Some(elevation_deg) = range.elevation_deg {
        raw.insert("elevation_deg".to_string(), Value::from(elevation_deg));
    }
    raw.insert(
        "measured_at_ms".to_string(),
        Value::from(range.measured_at_ms),
    );
    raw.insert(
        "session_token_present".to_string(),
        Value::Bool(range.has_secure_session()),
    );
    raw
}

/// Build a fail-closed `raw` map: optional range snapshot plus the reason.
fn rejection_raw(range: Option<&UwbRange>, reason: &str) -> BTreeMap<String, Value> {
    let mut raw = range.map(range_snapshot).unwrap_or_default();
    raw.insert(
        RAW_REJECTION_REASON.to_string(),
        Value::String(reason.to_string()),
    );
    raw
}
