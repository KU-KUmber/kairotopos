use std::sync::Arc;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge};
use kairotopos_core::Result;
use kairotopos_provider_ip_net::{
    IpNetPresenceProvider, IpNetProviderConfig, IpNetSource, NetProbe, RttSample,
};
use serde_json::Value;

struct MockIpNetSource {
    probe: NetProbe,
}

impl IpNetSource for MockIpNetSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn probe(&self, _regional_nodes: Vec<String>) -> Result<NetProbe> {
        Ok(self.probe.clone())
    }
}

fn sample(node: &str, rtt_ms: u64, t_ms: u64) -> RttSample {
    RttSample {
        node: node.to_string(),
        rtt_ms,
        t_ms,
    }
}

fn probe(asn: Option<u32>, is_datacenter_asn: bool, rtt_samples: Vec<RttSample>) -> NetProbe {
    NetProbe {
        source_ip: "198.51.100.10".to_string(),
        asn,
        is_datacenter_asn,
        rtt_samples,
    }
}

/// Three consistent, low-latency samples representing a residential egress.
fn residential_probe() -> NetProbe {
    probe(
        Some(12_345),
        false,
        vec![
            sample("eu-1", 20, 999_000),
            sample("eu-2", 20, 999_010),
            sample("eu-3", 20, 999_020),
        ],
    )
}

fn provider(probe: NetProbe, now_ms: u64) -> IpNetPresenceProvider {
    IpNetPresenceProvider::new(Arc::new(MockIpNetSource { probe })).with_now_ms(now_ms)
}

fn challenge() -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(1_000_000).build().unwrap()
}

#[test]
fn accepts_residential_asn_with_low_consistent_rtt() {
    let p = provider(residential_probe(), 1_000_000);
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.kind, EvidenceKind::IpNet);
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence <= 0.45);
    assert!(evidence.confidence < 1.0);
    assert!(evidence.raw.is_some());
}

#[test]
fn rejects_datacenter_asn_with_flag() {
    let p = provider(
        probe(
            Some(15_151),
            true,
            vec![
                sample("eu-1", 20, 999_000),
                sample("eu-2", 20, 999_010),
                sample("eu-3", 20, 999_020),
            ],
        ),
        1_000_000,
    );
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(raw.get("datacenter_asn_detected"), Some(&Value::Bool(true)));
}

#[test]
fn rejects_high_regional_rtt_with_flag() {
    let p = provider(
        probe(
            Some(12_345),
            false,
            vec![
                sample("eu-1", 200, 999_000),
                sample("eu-2", 200, 999_010),
                sample("eu-3", 200, 999_020),
            ],
        ),
        1_000_000,
    );
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(raw.get("regional_rtt_exceeded"), Some(&Value::Bool(true)));
}

#[test]
fn rejects_high_rtt_variance_with_flag() {
    // All samples are within the RTT bound (≤150), but their spread (74 ms)
    // exceeds the default variance bound (50 ms): an unstable tunnel.
    let p = provider(
        probe(
            Some(12_345),
            false,
            vec![
                sample("eu-1", 1, 999_000),
                sample("eu-2", 1, 999_010),
                sample("eu-3", 149, 999_020),
                sample("eu-4", 149, 999_030),
            ],
        ),
        1_000_000,
    );
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(raw.get("rtt_variance_exceeded"), Some(&Value::Bool(true)));
}

#[test]
fn rejects_insufficient_samples_with_flag() {
    let p = provider(
        probe(
            Some(12_345),
            false,
            vec![sample("eu-1", 20, 999_000), sample("eu-2", 20, 999_010)],
        ),
        1_000_000,
    );
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(raw.get("insufficient_samples"), Some(&Value::Bool(true)));
}

#[test]
fn confidence_is_capped_at_base_confidence() {
    // Perfectly consistent zero-latency samples: every consistency factor is
    // 1.0, so confidence equals base_confidence (never above it, never 1.0).
    let p = provider(
        probe(
            Some(12_345),
            false,
            vec![
                sample("eu-1", 0, 1),
                sample("eu-2", 0, 1),
                sample("eu-3", 0, 1),
            ],
        ),
        1_000_000,
    );
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.45);
}

#[test]
fn min_rtt_samples_counts_distinct_nodes() {
    // Three samples, but all from the same node: only 1 distinct node is
    // observed, below the default `min_rtt_samples` of 3.
    let p = provider(
        probe(
            Some(12_345),
            false,
            vec![
                sample("eu-1", 20, 999_000),
                sample("eu-1", 21, 999_010),
                sample("eu-1", 22, 999_020),
            ],
        ),
        1_000_000,
    );
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(raw.get("insufficient_samples"), Some(&Value::Bool(true)));
}

#[test]
fn rejects_missing_asn() {
    // A resolvable ASN is required before a `is_datacenter_asn == false` claim
    // can be trusted.
    let p = provider(
        probe(
            None,
            false,
            vec![
                sample("eu-1", 20, 999_000),
                sample("eu-2", 20, 999_010),
                sample("eu-3", 20, 999_020),
            ],
        ),
        1_000_000,
    );
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(raw.get("missing_asn"), Some(&Value::Bool(true)));
}

#[test]
fn datacenter_flag_can_be_disabled() {
    let config = IpNetProviderConfig {
        flag_datacenter_asn: false,
        ..IpNetProviderConfig::default()
    };
    let p = IpNetPresenceProvider::new(Arc::new(MockIpNetSource {
        probe: probe(
            Some(15_151),
            true,
            vec![
                sample("eu-1", 20, 999_000),
                sample("eu-2", 20, 999_010),
                sample("eu-3", 20, 999_020),
            ],
        ),
    }))
    .with_config(config)
    .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge()).unwrap();
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence <= 0.45);
}

#[test]
fn default_config_is_valid() {
    assert!(IpNetProviderConfig::default().validate().is_ok());
}

#[test]
fn validate_rejects_invalid_config() {
    let base = IpNetProviderConfig::default();

    let mut c = base.clone();
    c.max_regional_rtt_ms = 0;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.max_rtt_variance_ms = 0.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.max_rtt_variance_ms = f64::NAN;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.min_rtt_samples = 0;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.base_confidence = 1.5;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.base_confidence = f64::NAN;
    assert!(c.validate().is_err());
}

#[test]
fn invalid_config_sanitized_keeps_confidence_finite() {
    // `max_rtt_variance_ms = 0` and `base_confidence = NaN` would poison the
    // confidence math with NaN unless sanitized at construction.
    let config = IpNetProviderConfig {
        max_rtt_variance_ms: 0.0,
        base_confidence: f64::NAN,
        ..IpNetProviderConfig::default()
    };

    let p = IpNetPresenceProvider::new(Arc::new(MockIpNetSource {
        probe: residential_probe(),
    }))
    .with_config(config)
    .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge()).unwrap();
    assert!(evidence.confidence.is_finite());
    assert!((0.0..=0.45).contains(&evidence.confidence));
}
