//! # kairotopos-provider-ip-net
//!
//! IP/network egress presence provider: a *weak* heuristic that infers the
//! device's network context from its source (egress) IP, its ASN, and the
//! round-trip times (RTT) to a set of regional nodes, then flags common
//! spoofing patterns (datacenter/hosting egress, anomalous latency, unstable
//! tunnels).
//!
//! The provider is **pure logic**: it consumes a [`NetProbe`] through the
//! [`IpNetSource`] trait, which the native/FFI layer implements. IP egress is a
//! self-asserted network claim, not a challenge-response proof, so this
//! provider caps confidence at [`IpNetProviderConfig::base_confidence`] (0.45 by
//! default) and must be fused with stronger modalities (QR/BLE-GATT/NFC) to
//! reach a high-assurance decision.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId};
use kairotopos_core::Result;
use serde_json::Value;

/// A single round-trip time sample to one regional node. Field types are
/// FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct RttSample {
    /// Identifier of the probed regional node (e.g. `"eu-west-1"`).
    pub node: String,
    /// Round-trip time in milliseconds.
    pub rtt_ms: u64,
    /// Sample time in Unix milliseconds.
    pub t_ms: u64,
}

/// The result of one network egress probe. Field types are FFI-mappable.
#[derive(Debug, Clone, PartialEq)]
pub struct NetProbe {
    /// The device's observed source (egress) IP address.
    pub source_ip: String,
    /// Autonomous System Number of `source_ip`, when resolvable.
    pub asn: Option<u32>,
    /// Whether `source_ip` belongs to a datacenter/hosting ASN.
    pub is_datacenter_asn: bool,
    /// RTT samples to the requested regional nodes.
    pub rtt_samples: Vec<RttSample>,
}

/// The network abstraction the native/FFI layer implements.
pub trait IpNetSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// Perform an egress probe against the requested regional nodes.
    fn probe(&self, regional_nodes: Vec<String>) -> Result<NetProbe>;
}

/// Tunable thresholds for the IP/network provider.
#[derive(Debug, Clone)]
pub struct IpNetProviderConfig {
    /// Reject when any regional RTT exceeds this (ms). Must be > 0.
    pub max_regional_rtt_ms: u64,
    /// Reject when the RTT spread (mean absolute deviation) exceeds this (ms).
    /// Must be finite and > 0.
    pub max_rtt_variance_ms: f64,
    /// Whether a datacenter/hosting ASN is treated as a spoof signal.
    pub flag_datacenter_asn: bool,
    /// Minimum RTT samples required for the probe to be sufficient. Must be >= 1.
    pub min_rtt_samples: usize,
    /// Upper confidence bound for a clean probe (IP egress is a weak heuristic).
    /// Must be within [0, 1].
    pub base_confidence: f64,
}

impl Default for IpNetProviderConfig {
    fn default() -> Self {
        Self {
            max_regional_rtt_ms: 150,
            max_rtt_variance_ms: 50.0,
            flag_datacenter_asn: true,
            min_rtt_samples: 3,
            base_confidence: 0.45,
        }
    }
}

impl IpNetProviderConfig {
    /// Validate that every threshold is sane.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.max_regional_rtt_ms == 0 {
            return Err(format!(
                "max_regional_rtt_ms must be > 0, got {}",
                self.max_regional_rtt_ms
            ));
        }
        if !self.max_rtt_variance_ms.is_finite() || self.max_rtt_variance_ms <= 0.0 {
            return Err(format!(
                "max_rtt_variance_ms must be finite and > 0, got {}",
                self.max_rtt_variance_ms
            ));
        }
        if self.min_rtt_samples == 0 {
            return Err(format!(
                "min_rtt_samples must be at least 1, got {}",
                self.min_rtt_samples
            ));
        }
        if !self.base_confidence.is_finite() || !(0.0..=1.0).contains(&self.base_confidence) {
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
            max_regional_rtt_ms: if self.max_regional_rtt_ms > 0 {
                self.max_regional_rtt_ms
            } else {
                defaults.max_regional_rtt_ms
            },
            max_rtt_variance_ms: if self.max_rtt_variance_ms.is_finite()
                && self.max_rtt_variance_ms > 0.0
            {
                self.max_rtt_variance_ms
            } else {
                defaults.max_rtt_variance_ms
            },
            flag_datacenter_asn: self.flag_datacenter_asn,
            min_rtt_samples: if self.min_rtt_samples > 0 {
                self.min_rtt_samples
            } else {
                defaults.min_rtt_samples
            },
            base_confidence: if self.base_confidence.is_finite() {
                self.base_confidence.clamp(0.0, 1.0)
            } else {
                defaults.base_confidence
            },
        }
    }
}

/// IP/network egress presence provider.
pub struct IpNetPresenceProvider {
    source: Arc<dyn IpNetSource>,
    config: IpNetProviderConfig,
    regional_nodes: Vec<String>,
    now_ms: Option<u64>,
}

impl IpNetPresenceProvider {
    pub fn new(source: Arc<dyn IpNetSource>) -> Self {
        Self {
            source,
            config: IpNetProviderConfig::default(),
            regional_nodes: Vec::new(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields to their defaults
    /// so that the provider can never emit non-finite confidence. Use
    /// [`IpNetProviderConfig::validate`] first to reject a bad config explicitly.
    pub fn with_config(mut self, config: IpNetProviderConfig) -> Self {
        self.config = config.sanitized();
        self
    }

    /// Set the regional nodes to probe on [`verify`](PresenceProvider::verify).
    pub fn with_regional_nodes(mut self, nodes: Vec<String>) -> Self {
        self.regional_nodes = nodes;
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
            kind: EvidenceKind::IpNet,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw,
            anti_spoof: None,
        }
    }
}

impl PresenceProvider for IpNetPresenceProvider {
    fn id(&self) -> ProviderId {
        "ip-net".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let probe = self.source.probe(self.regional_nodes.clone())?;

        let mean_ms = rtt_mean_ms(&probe.rtt_samples);
        let spread_ms = rtt_spread_ms(&probe.rtt_samples);

        // Structural sanity: not enough distinct regional nodes to trust the
        // probe. `min_rtt_samples` counts *unique nodes*, so several samples
        // from the same node do not satisfy the requirement.
        if distinct_rtt_nodes(&probe.rtt_samples) < self.config.min_rtt_samples {
            let mut raw = net_probe_raw(&probe, mean_ms, spread_ms);
            raw.insert("insufficient_samples".to_string(), Value::Bool(true));
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw)));
        }

        // Spoof flag: datacenter/hosting egress.
        if self.config.flag_datacenter_asn && probe.is_datacenter_asn {
            let mut raw = net_probe_raw(&probe, mean_ms, spread_ms);
            raw.insert("datacenter_asn_detected".to_string(), Value::Bool(true));
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw)));
        }

        // Without a resolvable ASN we cannot trust `is_datacenter_asn == false`
        // (the egress could be anything); fail closed.
        if probe.asn.is_none() {
            let mut raw = net_probe_raw(&probe, mean_ms, spread_ms);
            raw.insert("missing_asn".to_string(), Value::Bool(true));
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw)));
        }

        // Quality: any regional RTT above the bound.
        if probe
            .rtt_samples
            .iter()
            .any(|s| s.rtt_ms > self.config.max_regional_rtt_ms)
        {
            let mut raw = net_probe_raw(&probe, mean_ms, spread_ms);
            raw.insert("regional_rtt_exceeded".to_string(), Value::Bool(true));
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw)));
        }

        // Anomaly: unstable tunnel (RTT spread too high).
        if spread_ms > self.config.max_rtt_variance_ms {
            let mut raw = net_probe_raw(&probe, mean_ms, spread_ms);
            raw.insert("rtt_variance_exceeded".to_string(), Value::Bool(true));
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw)));
        }

        // Confidence: base (≤ base_confidence) scaled by latency and spread
        // consistency. `max_regional_rtt_ms`, `max_rtt_variance_ms`, and
        // `base_confidence` are sanitized at construction, so the divisions stay
        // finite and the result is always within [0, base_confidence].
        let latency_factor =
            1.0 - (mean_ms / self.config.max_regional_rtt_ms as f64).clamp(0.0, 1.0);
        let spread_factor = 1.0 - (spread_ms / self.config.max_rtt_variance_ms).clamp(0.0, 1.0);
        let consistency = latency_factor * spread_factor;
        let confidence = (self.config.base_confidence * consistency).clamp(0.0, 1.0);

        Ok(self.evidence(
            challenge,
            now_ms,
            confidence,
            Some(net_probe_raw(&probe, mean_ms, spread_ms)),
        ))
    }
}

/// Number of distinct regional nodes represented by the RTT samples.
fn distinct_rtt_nodes(samples: &[RttSample]) -> usize {
    samples
        .iter()
        .map(|s| s.node.as_str())
        .collect::<HashSet<_>>()
        .len()
}

/// Arithmetic mean of the RTT samples, in milliseconds.
fn rtt_mean_ms(samples: &[RttSample]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let n = samples.len() as f64;
    samples.iter().map(|s| s.rtt_ms as f64).sum::<f64>() / n
}

/// Mean absolute deviation of the RTT samples, in milliseconds.
///
/// This is the "RTT variance" the config threshold refers to: the average
/// distance of each sample from the mean, so a single unstable tunnel (samples
/// bouncing between far-apart latencies) yields a large value while a stable
/// path yields a small one.
fn rtt_spread_ms(samples: &[RttSample]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mean = rtt_mean_ms(samples);
    let n = samples.len() as f64;
    samples
        .iter()
        .map(|s| (s.rtt_ms as f64 - mean).abs())
        .sum::<f64>()
        / n
}

/// Build the raw observability map attached to the evidence.
fn net_probe_raw(probe: &NetProbe, mean_ms: f64, spread_ms: f64) -> BTreeMap<String, Value> {
    let mut raw = BTreeMap::new();
    raw.insert(
        "source_ip".to_string(),
        Value::String(probe.source_ip.clone()),
    );
    raw.insert(
        "asn".to_string(),
        match probe.asn {
            Some(asn) => Value::from(asn),
            None => Value::Null,
        },
    );
    raw.insert(
        "is_datacenter_asn".to_string(),
        Value::Bool(probe.is_datacenter_asn),
    );
    raw.insert(
        "rtt_sample_count".to_string(),
        Value::from(probe.rtt_samples.len()),
    );
    raw.insert("rtt_mean_ms".to_string(), Value::from(mean_ms));
    raw.insert("rtt_spread_ms".to_string(), Value::from(spread_ms));
    raw
}
