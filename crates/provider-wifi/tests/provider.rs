use std::collections::HashMap;
use std::sync::Arc;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::PresenceChallenge;
use kairotopos_core::Result;
use kairotopos_provider_wifi::{
    WifiAp, WifiPresenceProvider, WifiProviderConfig, WifiRange, WifiRangingSecurity, WifiSource,
};
use serde_json::Value;

struct MockWifiSource {
    aps: Vec<WifiAp>,
    ranges: HashMap<Vec<u8>, WifiRange>,
}

impl WifiSource for MockWifiSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn scan(&self) -> Result<Vec<WifiAp>> {
        Ok(self.aps.clone())
    }

    fn range(&self, bssid: Vec<u8>) -> Result<Option<WifiRange>> {
        Ok(self.ranges.get(&bssid).copied())
    }
}

const B1: [u8; 6] = [0xAA, 0x00, 0x00, 0x00, 0x00, 0x01];
const B2: [u8; 6] = [0xAA, 0x00, 0x00, 0x00, 0x00, 0x02];
const B3: [u8; 6] = [0xAA, 0x00, 0x00, 0x00, 0x00, 0x03];

fn ap(bssid: [u8; 6], rssi_dbm: i32) -> WifiAp {
    WifiAp {
        bssid: bssid.to_vec(),
        ssid: None,
        rssi_dbm,
        frequency_mhz: 2412,
        rtt_distance_m: None,
        rtt_stddev_m: None,
        rtt_security: None,
    }
}

fn trusted() -> Vec<Vec<u8>> {
    vec![B1.to_vec(), B2.to_vec(), B3.to_vec()]
}

fn config(trusted_bssids: Vec<Vec<u8>>) -> WifiProviderConfig {
    WifiProviderConfig {
        trusted_bssids,
        ..WifiProviderConfig::default()
    }
}

fn provider_with(
    aps: Vec<WifiAp>,
    ranges: HashMap<Vec<u8>, WifiRange>,
    config: WifiProviderConfig,
) -> WifiPresenceProvider {
    WifiPresenceProvider::new(Arc::new(MockWifiSource { aps, ranges }))
        .with_config(config)
        .with_now_ms(1_000_000)
}

fn challenge() -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(1_000_000).build().unwrap()
}

#[test]
fn accepts_trusted_bssid_within_rtt_threshold() {
    let mut aps = vec![ap(B1, -60), ap(B2, -60), ap(B3, -60)];
    for a in &mut aps {
        a.rtt_distance_m = Some(5.0);
        a.rtt_stddev_m = Some(0.5);
    }
    let p = provider_with(aps, HashMap::new(), config(trusted()));
    let evidence = p.verify(&challenge()).unwrap();
    // Unauthenticated FTM is demoted to the 0.45 ceiling (relayable).
    assert_eq!(evidence.confidence, 0.45);
}

#[test]
fn rejects_unknown_bssid() {
    let unknown = [
        ap([0xBB, 0, 0, 0, 0, 0x01], -60),
        ap([0xBB, 0, 0, 0, 0, 0x02], -60),
        ap([0xBB, 0, 0, 0, 0, 0x03], -60),
    ];
    let p = provider_with(unknown.to_vec(), HashMap::new(), config(trusted()));
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rssi_distance_math_governs_proximity() {
    // n = 2.0, tx power = -40 dBm:
    //   -70 dBm → 10^((40 - 70) / 20) = 10^1.5 ≈ 31.6 m (< 50) → accepted.
    //   -80 dBm → 10^((40 - 80) / 20) = 10^2.0 = 100 m (> 50) → rejected.
    let mut c = config(trusted());
    c.path_loss_exponent = 2.0;
    c.proximity_threshold_m = 50.0;

    let near = vec![ap(B1, -70), ap(B2, -70), ap(B3, -70)];
    let p = provider_with(near, HashMap::new(), c.clone());
    assert!(p.verify(&challenge()).unwrap().confidence > 0.0);

    let far = vec![ap(B1, -80), ap(B2, -80), ap(B3, -80)];
    let p = provider_with(far, HashMap::new(), c);
    assert_eq!(p.verify(&challenge()).unwrap().confidence, 0.0);
}

#[test]
fn rejects_rtt_above_threshold() {
    let mut aps = vec![ap(B1, -60), ap(B2, -60), ap(B3, -60)];
    for a in &mut aps {
        a.rtt_distance_m = Some(80.0); // > default max_rtt_distance_m (50)
    }
    let p = provider_with(aps, HashMap::new(), config(trusted()));
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rssi_rtt_disagreement_flags_relay() {
    // n = 3.0, tx = -40 dBm, rssi = -40 dBm → RSSI distance = 1.0 m.
    // RTT = 20 m disagrees by 19 m > rssi_rtt_disagreement_m (15) → relay.
    let mut aps = vec![ap(B1, -40), ap(B2, -40), ap(B3, -40)];
    for a in &mut aps {
        a.rtt_distance_m = Some(20.0);
    }
    let p = provider_with(aps, HashMap::new(), config(trusted()));
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(raw.get("relay_detected"), Some(&Value::Bool(true)));
}

#[test]
fn rejects_all_strong_rssi_amplifier() {
    let aps = vec![ap(B1, -30), ap(B2, -30), ap(B3, -30)];
    let p = provider_with(aps, HashMap::new(), config(trusted()));
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(raw.get("amplifier_detected"), Some(&Value::Bool(true)));
}

#[test]
fn rejects_fewer_than_min_independent_aps() {
    // Only two distinct trusted BSSIDs observed, below the default of 3.
    let aps = vec![ap(B1, -60), ap(B2, -60)];
    let p = provider_with(aps, HashMap::new(), config(trusted()));
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn passive_rssi_only_caps_confidence() {
    // No RTT anywhere → passive RSSI-only evidence is capped below base_confidence.
    let aps = vec![ap(B1, -60), ap(B2, -60), ap(B3, -60)];
    let p = provider_with(aps, HashMap::new(), config(trusted()));
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.45);
}

#[test]
fn active_range_is_measured_but_capped_for_unauthenticated_ftm() {
    // No in-scan RTT, but the source actively ranges B1 at 6 m (corroborating).
    // Unauthenticated FTM is still relayable, so confidence is capped at 0.45.
    let aps = vec![ap(B1, -60), ap(B2, -60), ap(B3, -60)];
    let mut ranges = HashMap::new();
    ranges.insert(
        B1.to_vec(),
        WifiRange {
            distance_m: 6.0,
            security: WifiRangingSecurity::FtmUnauthenticated,
        },
    );
    let p = provider_with(aps, ranges, config(trusted()));
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.45);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );
}

#[test]
fn secure_ftm_reaches_base_confidence_and_is_distance_bounded() {
    let mut c = config(trusted());
    c.base_confidence = 0.85;
    let mut aps = vec![ap(B1, -60), ap(B2, -60), ap(B3, -60)];
    for a in &mut aps {
        a.rtt_distance_m = Some(5.0);
        a.rtt_stddev_m = Some(0.5);
        // The actual measurement mode is reported by the source (secure FTM).
        a.rtt_security = Some(WifiRangingSecurity::SecureFtm80211az);
    }
    let p = provider_with(aps, HashMap::new(), c);
    let evidence = p.verify(&challenge()).unwrap();
    assert!(evidence.confidence > 0.5);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(true)
    );
}

#[test]
fn unauthenticated_ftm_caps_at_0_45_even_with_high_base_confidence() {
    // Even when the operator raises `base_confidence`, an unauthenticated mode is
    // hard-capped at 0.45 (the in-scan RTT reports no secure mode).
    let mut c = config(trusted());
    c.base_confidence = 0.85;
    let mut aps = vec![ap(B1, -60), ap(B2, -60), ap(B3, -60)];
    for a in &mut aps {
        a.rtt_distance_m = Some(5.0);
        a.rtt_stddev_m = Some(0.5);
    }
    let p = provider_with(aps, HashMap::new(), c);
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.45);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );
}

#[test]
fn default_config_is_valid() {
    assert!(WifiProviderConfig::default().validate().is_ok());
}

#[test]
fn validate_rejects_invalid_config() {
    let base = WifiProviderConfig::default();

    let mut c = base.clone();
    c.proximity_threshold_m = 0.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.proximity_threshold_m = f64::NAN;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.path_loss_exponent = 0.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.path_loss_exponent = f64::INFINITY;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.min_independent_aps = 0;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.max_rtt_distance_m = 0.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.max_rtt_distance_m = f64::INFINITY;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.rssi_rtt_disagreement_m = -1.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.rssi_rtt_disagreement_m = f64::NAN;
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
    let config = WifiProviderConfig {
        path_loss_exponent: 0.0,
        base_confidence: f64::NAN,
        ..WifiProviderConfig::default()
    };

    let aps = vec![ap(B1, -60), ap(B2, -60), ap(B3, -60)];
    let p = WifiPresenceProvider::new(Arc::new(MockWifiSource {
        aps,
        ranges: HashMap::new(),
    }))
    .with_config(config)
    .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge()).unwrap();
    assert!(evidence.confidence.is_finite());
    assert!((0.0..=1.0).contains(&evidence.confidence));
}
