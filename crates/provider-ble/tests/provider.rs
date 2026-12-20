use std::sync::Arc;
use std::time::Duration;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::PresenceChallenge;
use kairotopos_core::{Error, Result};
use kairotopos_geo::rssi_to_distance_m;
use kairotopos_provider_ble::{
    gatt_challenge_response, BleAdvertisement, BlePresenceProvider, BleProviderConfig,
    BleRangingSecurity, BleSource, ChannelSoundingMeasurement, Ibeacon,
    CHANNEL_SOUNDING_MAX_DISTANCE_M,
};

const ADDR: [u8; 6] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];

#[derive(Clone)]
struct MockBleSource {
    ads: Vec<BleAdvertisement>,
    secret: Option<Vec<u8>>,
    gatt_none: bool,
    gatt_err: bool,
    wrong_response: bool,
    delay_ms: u64,
    cs_measurement: Option<ChannelSoundingMeasurement>,
    cs_err: bool,
}

impl BleSource for MockBleSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn scan(&self, _timeout_ms: u64) -> Result<Vec<BleAdvertisement>> {
        Ok(self.ads.clone())
    }

    fn gatt_challenge(&self, address: Vec<u8>, challenge: Vec<u8>) -> Result<Option<Vec<u8>>> {
        if self.gatt_none {
            return Ok(None);
        }
        if self.gatt_err {
            return Err(Error::Provider(
                "ble".to_string(),
                "gatt transport failed".to_string(),
            ));
        }
        if self.delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.delay_ms));
        }
        let secret = self.secret.clone().unwrap_or_default();
        if self.wrong_response {
            Ok(Some(b"wrong".to_vec()))
        } else {
            Ok(Some(gatt_challenge_response(&secret, &challenge, &address)))
        }
    }

    fn channel_sounding(
        &self,
        _address: Vec<u8>,
        _challenge: Vec<u8>,
    ) -> Result<Option<ChannelSoundingMeasurement>> {
        if self.cs_err {
            return Err(Error::Provider(
                "ble".to_string(),
                "channel sounding failed".to_string(),
            ));
        }
        Ok(self.cs_measurement)
    }
}

fn ad() -> BleAdvertisement {
    BleAdvertisement {
        address: ADDR.to_vec(),
        rssi_dbm: -59,
        tx_power_dbm: Some(-59),
        service_uuids: Vec::new(),
        manufacturer_data: None,
        ibeacon: None,
        eddystone_uid: None,
        scanned_at_ms: 1_000_000,
    }
}

fn trusted_config() -> BleProviderConfig {
    BleProviderConfig {
        trusted_addresses: vec![ADDR.to_vec()],
        ..BleProviderConfig::default()
    }
}

fn challenge(now_ms: u64) -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(now_ms).build().unwrap()
}

fn passive_source(ads: Vec<BleAdvertisement>) -> MockBleSource {
    MockBleSource {
        ads,
        secret: None,
        gatt_none: true,
        gatt_err: false,
        wrong_response: false,
        delay_ms: 0,
        cs_measurement: None,
        cs_err: false,
    }
}

fn passive_provider(ads: Vec<BleAdvertisement>, now_ms: u64) -> BlePresenceProvider {
    BlePresenceProvider::new(Arc::new(passive_source(ads))).with_now_ms(now_ms)
}

/// A source that offers a Channel Sounding measurement (or none) and no GATT
/// fallback, plus a config that selects Channel Sounding with `base_confidence
/// = 0.9`.
fn cs_source(measurement: Option<ChannelSoundingMeasurement>) -> MockBleSource {
    MockBleSource {
        ads: vec![ad()],
        secret: None,
        gatt_none: true,
        gatt_err: false,
        wrong_response: false,
        delay_ms: 0,
        cs_measurement: measurement,
        cs_err: false,
    }
}

fn cs_config() -> BleProviderConfig {
    BleProviderConfig {
        ranging_security: BleRangingSecurity::ChannelSounding,
        base_confidence: 0.9,
        ..trusted_config()
    }
}

fn authenticated_measurement(distance_m: f64) -> Option<ChannelSoundingMeasurement> {
    Some(ChannelSoundingMeasurement {
        distance_m,
        authenticated: true,
    })
}

#[test]
fn accepts_trusted_beacon_within_distance() {
    let p = passive_provider(vec![ad()], 1_000_000).with_config(trusted_config());
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence <= 0.45);
}

#[test]
fn accepts_trusted_ibeacon_uuid() {
    let trusted_uuid = vec![0x01, 0x02, 0x03, 0x04];
    let mut beacon = ad();
    beacon.address = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    beacon.ibeacon = Some(Ibeacon {
        uuid: trusted_uuid.clone(),
        major: 1,
        minor: 2,
    });
    let config = BleProviderConfig {
        trusted_uuids: vec![trusted_uuid],
        ..BleProviderConfig::default()
    };
    let p = passive_provider(vec![beacon], 1_000_000).with_config(config);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence > 0.0);
}

#[test]
fn rejects_untrusted_uuid() {
    let mut beacon = ad();
    beacon.address = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    beacon.ibeacon = Some(Ibeacon {
        uuid: vec![0x99, 0x99, 0x99, 0x99],
        major: 1,
        minor: 2,
    });
    let config = BleProviderConfig {
        trusted_uuids: vec![vec![0x01, 0x02, 0x03, 0x04]],
        ..BleProviderConfig::default()
    };
    let p = passive_provider(vec![beacon], 1_000_000).with_config(config);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_out_of_range_rssi() {
    let mut beacon = ad();
    beacon.rssi_dbm = -100; // distance ~112 m, far beyond the 5 m threshold
    let p = passive_provider(vec![beacon], 1_000_000).with_config(trusted_config());
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rssi_distance_math() {
    // rssi == tx_power => 1 m.
    assert!((rssi_to_distance_m(-59, -59, 2.0) - 1.0).abs() < 1e-9);
    // 20 dB of path loss over a free-space exponent of 2 => 10 m.
    assert!((rssi_to_distance_m(-79, -59, 2.0) - 10.0).abs() < 1e-9);
    // A higher path-loss exponent implies a shorter distance for the same drop.
    assert!(rssi_to_distance_m(-79, -59, 4.0) < rssi_to_distance_m(-79, -59, 2.0));
}

#[test]
fn accepts_valid_gatt_response_capped_at_relay_vulnerable_ceiling() {
    let secret = b"super-secret-key".to_vec();
    let src = MockBleSource {
        ads: vec![ad()],
        secret: Some(secret.clone()),
        gatt_none: false,
        gatt_err: false,
        wrong_response: false,
        delay_ms: 0,
        cs_measurement: None,
        cs_err: false,
    };
    let p = BlePresenceProvider::new(Arc::new(src))
        .with_config(trusted_config())
        .with_challenge_secret(secret)
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    // GATT challenge-response proves secret possession, NOT a distance bound, so
    // it is capped at the relay-vulnerable ceiling (0.45) despite base_confidence.
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence <= 0.45);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );
}

#[test]
fn gatt_and_passive_modes_never_report_distance_bounded_even_with_a_cs_measurement_available() {
    // A source that can measure Channel Sounding must not lift GATT or passive
    // evidence to a distance bound: only `ChannelSounding` mode may use that
    // measurement. `cs_err` makes an unexpected `channel_sounding` call fail
    // loudly.
    let secret = b"super-secret-key".to_vec();
    let src = MockBleSource {
        ads: vec![ad()],
        secret: Some(secret.clone()),
        gatt_none: false,
        gatt_err: false,
        wrong_response: false,
        delay_ms: 0,
        cs_measurement: authenticated_measurement(0.1),
        cs_err: true,
    };
    let mut config = trusted_config();
    config.base_confidence = 0.9;

    // GATT mode (the default): a valid secret response stays relay-vulnerable.
    let p = BlePresenceProvider::new(Arc::new(src.clone()))
        .with_config(config.clone())
        .with_challenge_secret(secret.clone())
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence <= 0.45);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );

    // Explicit passive mode: capped at the passive ceiling.
    let config = BleProviderConfig {
        ranging_security: BleRangingSecurity::Passive,
        ..config
    };
    let p = BlePresenceProvider::new(Arc::new(src))
        .with_config(config)
        .with_challenge_secret(secret)
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence <= 0.45);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );
}

#[test]
fn ranging_security_reports_only_channel_sounding_as_distance_bounded() {
    assert!(!BleRangingSecurity::Passive.is_distance_bounded());
    assert!(!BleRangingSecurity::GattChallengeResponse.is_distance_bounded());
    assert!(BleRangingSecurity::ChannelSounding.is_distance_bounded());
}

#[test]
fn channel_sounding_valid_measurement_is_distance_bounded_and_high_confidence() {
    // 1 m of a 5 m threshold => proximity 0.8 => 0.9 * 0.8 = 0.72, well above
    // the 0.45 relay-vulnerable cap. No GATT secret is configured: Channel
    // Sounding is not a GATT challenge-response path.
    let p = BlePresenceProvider::new(Arc::new(cs_source(authenticated_measurement(1.0))))
        .with_config(cs_config())
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    let expected = 0.9 * (1.0 - 1.0 / 5.0);
    assert!((evidence.confidence - expected).abs() < 1e-9);
    assert!(evidence.confidence > 0.45);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(true)
    );
}

#[test]
fn channel_sounding_zero_distance_reaches_full_base_confidence() {
    let p = BlePresenceProvider::new(Arc::new(cs_source(authenticated_measurement(0.0))))
        .with_config(cs_config())
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!((evidence.confidence - 0.9).abs() < 1e-9);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(true)
    );
}

#[test]
fn channel_sounding_does_not_require_rssi_or_transmit_power() {
    // Channel Sounding measures its own distance, so it is attempted even for
    // a trusted, fresh advertisement with no RSSI-derived distance available.
    let mut beacon = ad();
    beacon.tx_power_dbm = None;
    let mut src = cs_source(authenticated_measurement(0.5));
    src.ads = vec![beacon];
    let p = BlePresenceProvider::new(Arc::new(src))
        .with_config(cs_config())
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence > 0.45);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(true)
    );
}

#[test]
fn channel_sounding_without_measurement_falls_back_to_passive_cap() {
    let p = BlePresenceProvider::new(Arc::new(cs_source(None)))
        .with_config(cs_config())
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    let expected = 0.45 * (1.0 - 1.0 / 5.0);
    assert!((evidence.confidence - expected).abs() < 1e-9);
    assert!(evidence.confidence <= 0.45);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );
}

#[test]
fn channel_sounding_without_measurement_falls_back_to_gatt_capped() {
    // With a secret configured, a failed Channel Sounding attempt may still use
    // GATT, but must stay capped at 0.45 and never inherit the CS ceiling.
    let secret = b"super-secret-key".to_vec();
    let src = MockBleSource {
        ads: vec![ad()],
        secret: Some(secret.clone()),
        gatt_none: false,
        gatt_err: false,
        wrong_response: false,
        delay_ms: 0,
        cs_measurement: None,
        cs_err: false,
    };
    let p = BlePresenceProvider::new(Arc::new(src))
        .with_config(cs_config())
        .with_challenge_secret(secret)
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    let expected = 0.45 * (1.0 - 1.0 / 5.0);
    assert!((evidence.confidence - expected).abs() < 1e-9);
    assert!(evidence.confidence <= 0.45);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );
}

#[test]
fn channel_sounding_unauthenticated_measurement_fails_closed() {
    let p = BlePresenceProvider::new(Arc::new(cs_source(Some(ChannelSoundingMeasurement {
        distance_m: 0.1,
        authenticated: false,
    }))))
    .with_config(cs_config())
    .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence <= 0.45);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );
}

#[test]
fn channel_sounding_invalid_measurement_fails_closed() {
    let invalid = [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.5,
        CHANNEL_SOUNDING_MAX_DISTANCE_M + 0.001,
        f64::MAX,
    ];
    for distance_m in invalid {
        let p = BlePresenceProvider::new(Arc::new(cs_source(Some(ChannelSoundingMeasurement {
            distance_m,
            authenticated: true,
        }))))
        .with_config(cs_config())
        .with_now_ms(1_000_000);
        let evidence = p.verify(&challenge(1_000_000)).unwrap();
        assert!(
            evidence.confidence > 0.0 && evidence.confidence <= 0.45,
            "distance {distance_m} should fall back to the passive cap"
        );
        assert_eq!(
            evidence.anti_spoof.as_ref().unwrap().distance_bounded,
            Some(false),
            "distance {distance_m} must not be reported as distance-bounded"
        );
    }
}

#[test]
fn channel_sounding_valid_but_out_of_range_measurement_is_rejected() {
    // 10 m is a plausible, authenticated CS measurement (so it is still
    // distance-bounded), but it is beyond the 5 m proximity threshold and must
    // yield zero confidence rather than fall back to weaker RSSI evidence.
    let p = BlePresenceProvider::new(Arc::new(cs_source(authenticated_measurement(10.0))))
        .with_config(cs_config())
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(true)
    );
}

#[test]
fn channel_sounding_operational_error_is_propagated_not_degraded() {
    let mut src = cs_source(authenticated_measurement(0.5));
    src.cs_err = true;
    let p = BlePresenceProvider::new(Arc::new(src))
        .with_config(cs_config())
        .with_now_ms(1_000_000);
    assert!(p.verify(&challenge(1_000_000)).is_err());
}

#[test]
fn channel_sounding_measurement_validity_boundaries() {
    let valid = ChannelSoundingMeasurement {
        distance_m: CHANNEL_SOUNDING_MAX_DISTANCE_M,
        authenticated: true,
    };
    assert!(valid.is_valid());
    assert!(ChannelSoundingMeasurement {
        distance_m: 0.0,
        authenticated: true,
    }
    .is_valid());
    assert!(!ChannelSoundingMeasurement {
        distance_m: CHANNEL_SOUNDING_MAX_DISTANCE_M + 0.001,
        authenticated: true,
    }
    .is_valid());
    assert!(!ChannelSoundingMeasurement {
        distance_m: f64::NAN,
        authenticated: true,
    }
    .is_valid());
    assert!(!ChannelSoundingMeasurement {
        distance_m: 1.0,
        authenticated: false,
    }
    .is_valid());
}

#[test]
fn rejects_wrong_gatt_response_as_replay() {
    let secret = b"super-secret-key".to_vec();
    let src = MockBleSource {
        ads: vec![ad()],
        secret: Some(secret.clone()),
        gatt_none: false,
        gatt_err: false,
        wrong_response: true,
        delay_ms: 0,
        cs_measurement: None,
        cs_err: false,
    };
    let p = BlePresenceProvider::new(Arc::new(src))
        .with_config(trusted_config())
        .with_challenge_secret(secret)
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let signals = evidence.anti_spoof.unwrap();
    assert_eq!(signals.replay_detected, Some(true));
}

#[test]
fn rejects_slow_gatt_response() {
    let secret = b"super-secret-key".to_vec();
    let src = MockBleSource {
        ads: vec![ad()],
        secret: Some(secret.clone()),
        gatt_none: false,
        gatt_err: false,
        wrong_response: false,
        delay_ms: 50,
        cs_measurement: None,
        cs_err: false,
    };
    let config = BleProviderConfig {
        trusted_addresses: vec![ADDR.to_vec()],
        gatt_latency_ms: 10,
        ..BleProviderConfig::default()
    };
    let p = BlePresenceProvider::new(Arc::new(src))
        .with_config(config)
        .with_challenge_secret(secret)
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let signals = evidence.anti_spoof.unwrap();
    assert!(signals.timestamp_delta_ms.unwrap() > 0);
}

#[test]
fn passive_beacon_confidence_below_one() {
    // The beacon has no GATT service, so even with a configured secret the
    // provider falls back to the passive confidence cap.
    let secret = b"super-secret-key".to_vec();
    let src = MockBleSource {
        ads: vec![ad()],
        secret: Some(secret.clone()),
        gatt_none: true,
        gatt_err: false,
        wrong_response: false,
        delay_ms: 0,
        cs_measurement: None,
        cs_err: false,
    };
    let p = BlePresenceProvider::new(Arc::new(src))
        .with_config(trusted_config())
        .with_challenge_secret(secret)
        .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence < 1.0);
    assert!(evidence.confidence <= 0.45);
}

#[test]
fn gatt_operational_error_is_propagated_not_degraded() {
    // An operational GATT failure (Err) must fail closed rather than silently
    // degrading to the passive path.
    let secret = b"super-secret-key".to_vec();
    let src = MockBleSource {
        ads: vec![ad()],
        secret: Some(secret.clone()),
        gatt_none: false,
        gatt_err: true,
        wrong_response: false,
        delay_ms: 0,
        cs_measurement: None,
        cs_err: false,
    };
    let p = BlePresenceProvider::new(Arc::new(src))
        .with_config(trusted_config())
        .with_challenge_secret(secret)
        .with_now_ms(1_000_000);
    assert!(p.verify(&challenge(1_000_000)).is_err());
}

#[test]
fn rejects_future_timestamped_advertisement() {
    // A scan timestamp in the future must be rejected, not treated as "fresh".
    let mut beacon = ad();
    beacon.scanned_at_ms = 1_030_000;
    let p = passive_provider(vec![beacon], 1_000_000).with_config(trusted_config());
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_stale_advertisement() {
    let p = passive_provider(vec![ad()], 2_000_000).with_config(trusted_config());
    // Advertisement is 1_000_000 ms old, beyond the default 10_000 ms max age.
    let evidence = p.verify(&challenge(2_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn default_config_is_valid() {
    assert!(BleProviderConfig::default().validate().is_ok());
}

#[test]
fn validate_rejects_invalid_config() {
    let base = BleProviderConfig::default();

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
    c.gatt_latency_ms = 0;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.passive_confidence_cap = 1.5;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.base_confidence = f64::NAN;
    assert!(c.validate().is_err());
}

#[test]
fn invalid_config_sanitized_keeps_confidence_finite() {
    let config = BleProviderConfig {
        proximity_threshold_m: 0.0,
        path_loss_exponent: f64::NAN,
        trusted_addresses: vec![ADDR.to_vec()],
        gatt_latency_ms: 0,
        passive_confidence_cap: f64::NAN,
        base_confidence: f64::NAN,
        ..BleProviderConfig::default()
    };
    let p = passive_provider(vec![ad()], 1_000_000).with_config(config);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence.is_finite());
    assert!((0.0..=1.0).contains(&evidence.confidence));
}
