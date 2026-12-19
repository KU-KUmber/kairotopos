//! # kairotopos-provider-cellular
//!
//! Cellular presence provider: proves (weakly) that the device is camped on an
//! expected cell tower and within the timing-advance range, while rejecting
//! untrusted cell identities, implausible timing-advance distances, and weak
//! signal.
//!
//! The provider is **pure logic**: it consumes cell readings through the
//! [`CellularSource`] trait, which the native/FFI layer implements. Cell
//! identity is a self-asserted *claim* (not a challenge-response proof), so
//! this provider defaults to a low confidence ceiling (`base_confidence =
//! 0.45`) and must be fused with a stronger modality (QR/BLE-GATT/NFC) to reach
//! a high-assurance decision.

use std::collections::BTreeMap;
use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId};
use kairotopos_core::Result;
use serde_json::Value;

/// Confidence ceiling for a cell reading with no timing-advance (TA) value:
/// without a TA the distance bound cannot be checked, so the claim is even
/// weaker than a TA-corroborated reading.
const NO_TIMING_ADVANCE_CONFIDENCE: f64 = 0.2;

/// A single observed cell tower. Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct CellTower {
    /// Mobile country code (ITU-T E.212).
    pub mcc: u16,
    /// Mobile network code.
    pub mnc: u16,
    /// Location area code (GSM/UMTS) or tracking area code (LTE/NR).
    pub lac_tac: u32,
    /// Cell identity (CI / ECI). The `(lac_tac, cell_id)` pair must match a
    /// trusted entry for the reading to be accepted.
    pub cell_id: u64,
    /// Received signal strength in dBm (RSRP/RSSI). Lower (more negative) is
    /// weaker.
    pub signal_dbm: i32,
    /// Timing advance in TA steps, when the network reports it.
    pub timing_advance: Option<u32>,
}

/// The hardware abstraction the native/FFI layer implements.
pub trait CellularSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// The cell the device is currently camped on.
    fn serving_cell(&self) -> Result<CellTower>;
    /// Neighbor cells observed by the radio. Not used by the current
    /// verification path; reserved for future corroboration.
    fn neighbor_cells(&self) -> Result<Vec<CellTower>>;
}

/// Tunable thresholds for the cellular provider.
#[derive(Debug, Clone)]
pub struct CellularProviderConfig {
    /// Serving cells trusted to prove presence. Each entry is a
    /// `(lac_tac, cell_id)` pair; a serving cell not in this list is rejected.
    pub trusted_cells: Vec<(u32, u64)>,
    /// Meters per timing-advance step (LTE approximation). Must be finite and > 0.
    pub timing_advance_distance_factor_m: f64,
    /// Maximum accepted timing-advance distance in meters. Must be finite and > 0.
    pub max_ta_distance_m: f64,
    /// Reject a serving cell whose signal is below this (dBm).
    pub min_signal_dbm: i32,
    /// Upper confidence bound (quasi-static, corroboration only). Must be within [0, 1].
    pub base_confidence: f64,
}

impl Default for CellularProviderConfig {
    fn default() -> Self {
        Self {
            // Empty by default: fail closed until the operator enrolls the
            // trusted serving cells for the expected presence area.
            trusted_cells: Vec::new(),
            timing_advance_distance_factor_m: 550.0,
            max_ta_distance_m: 35_000.0,
            min_signal_dbm: -100,
            base_confidence: 0.45,
        }
    }
}

impl CellularProviderConfig {
    /// Validate that every threshold is physically sane.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !self.timing_advance_distance_factor_m.is_finite()
            || self.timing_advance_distance_factor_m <= 0.0
        {
            return Err(format!(
                "timing_advance_distance_factor_m must be finite and > 0, got {}",
                self.timing_advance_distance_factor_m
            ));
        }
        if !self.max_ta_distance_m.is_finite() || self.max_ta_distance_m <= 0.0 {
            return Err(format!(
                "max_ta_distance_m must be finite and > 0, got {}",
                self.max_ta_distance_m
            ));
        }
        if self.min_signal_dbm >= 0 {
            return Err(format!(
                "min_signal_dbm must be negative, got {}",
                self.min_signal_dbm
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
            trusted_cells: self.trusted_cells.clone(),
            timing_advance_distance_factor_m: if self.timing_advance_distance_factor_m.is_finite()
                && self.timing_advance_distance_factor_m > 0.0
            {
                self.timing_advance_distance_factor_m
            } else {
                defaults.timing_advance_distance_factor_m
            },
            max_ta_distance_m: if self.max_ta_distance_m.is_finite() && self.max_ta_distance_m > 0.0
            {
                self.max_ta_distance_m
            } else {
                defaults.max_ta_distance_m
            },
            min_signal_dbm: self.min_signal_dbm,
            base_confidence: if self.base_confidence.is_finite() {
                self.base_confidence.clamp(0.0, 1.0)
            } else {
                defaults.base_confidence
            },
        }
    }
}

/// Cellular presence provider.
pub struct CellularPresenceProvider {
    source: Arc<dyn CellularSource>,
    config: CellularProviderConfig,
    now_ms: Option<u64>,
}

impl CellularPresenceProvider {
    pub fn new(source: Arc<dyn CellularSource>) -> Self {
        Self {
            source,
            config: CellularProviderConfig::default(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields to their defaults
    /// so that the provider can never emit non-finite confidence. Use
    /// [`CellularProviderConfig::validate`] first to reject a bad config
    /// explicitly.
    pub fn with_config(mut self, config: CellularProviderConfig) -> Self {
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
    ) -> PresenceEvidence {
        PresenceEvidence {
            provider_id: self.id(),
            kind: EvidenceKind::Cellular,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw,
            anti_spoof: None,
        }
    }
}

impl PresenceProvider for CellularPresenceProvider {
    fn id(&self) -> ProviderId {
        "cellular".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let serving = self.source.serving_cell()?;

        // Anti-spoof: the serving cell must be on the trusted list.
        if !self
            .config
            .trusted_cells
            .contains(&(serving.lac_tac, serving.cell_id))
        {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(untrusted_cell_raw(serving.lac_tac, serving.cell_id)),
            ));
        }

        // Timing-advance distance bound. `timing_advance_distance_factor_m` is
        // sanitized at construction, so the product stays finite.
        if let Some(ta) = serving.timing_advance {
            let distance_m = f64::from(ta) * self.config.timing_advance_distance_factor_m;
            if distance_m > self.config.max_ta_distance_m {
                return Ok(self.evidence(
                    challenge,
                    now_ms,
                    0.0,
                    Some(ta_distance_raw(
                        ta,
                        distance_m,
                        self.config.max_ta_distance_m,
                    )),
                ));
            }
        }

        // Signal quality threshold.
        if serving.signal_dbm < self.config.min_signal_dbm {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(weak_signal_raw(
                    serving.signal_dbm,
                    self.config.min_signal_dbm,
                )),
            ));
        }

        // Confidence: a reading without a timing-advance value cannot be
        // distance-bounded, so it is reported at a lower ceiling than a
        // TA-corroborated reading. `base_confidence` is sanitized to [0, 1] at
        // construction.
        let confidence = if serving.timing_advance.is_some() {
            self.config.base_confidence
        } else {
            NO_TIMING_ADVANCE_CONFIDENCE
        };
        Ok(self.evidence(challenge, now_ms, confidence, None))
    }
}

fn untrusted_cell_raw(lac_tac: u32, cell_id: u64) -> BTreeMap<String, Value> {
    let mut raw = BTreeMap::new();
    raw.insert(
        "rejection_reason".to_string(),
        Value::from("untrusted_cell"),
    );
    raw.insert("serving_lac_tac".to_string(), Value::from(lac_tac));
    raw.insert("serving_cell_id".to_string(), Value::from(cell_id));
    raw
}

fn ta_distance_raw(ta: u32, distance_m: f64, max_ta_distance_m: f64) -> BTreeMap<String, Value> {
    let mut raw = BTreeMap::new();
    raw.insert(
        "rejection_reason".to_string(),
        Value::from("ta_distance_exceeded"),
    );
    raw.insert("timing_advance".to_string(), Value::from(ta));
    raw.insert("ta_distance_m".to_string(), Value::from(distance_m));
    raw.insert(
        "max_ta_distance_m".to_string(),
        Value::from(max_ta_distance_m),
    );
    raw
}

fn weak_signal_raw(signal_dbm: i32, min_signal_dbm: i32) -> BTreeMap<String, Value> {
    let mut raw = BTreeMap::new();
    raw.insert("rejection_reason".to_string(), Value::from("weak_signal"));
    raw.insert("signal_dbm".to_string(), Value::from(signal_dbm));
    raw.insert("min_signal_dbm".to_string(), Value::from(min_signal_dbm));
    raw
}
