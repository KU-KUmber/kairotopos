use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use kairotopos_core::challenge::{ChallengeBuilder, ALLOWED_CLOCK_SKEW_MS};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence};
use kairotopos_core::{Error, Result};
use kairotopos_provider_uwb::{
    UwbPresenceProvider, UwbProviderConfig, UwbRange, UwbSecurityMode, UwbSource,
};
use serde_json::Value;

const NOW_MS: u64 = 1_700_000_000_000;

#[derive(Debug, Default)]
struct Calls {
    range_once: Vec<String>,
    secure_sessions: Vec<(String, Vec<u8>)>,
}

struct MockUwbSource {
    range: UwbRange,
    fail: bool,
    available: bool,
    calls: Arc<Mutex<Calls>>,
}

impl MockUwbSource {
    fn new(range: UwbRange) -> Self {
        Self {
            range,
            fail: false,
            available: true,
            calls: Arc::new(Mutex::new(Calls::default())),
        }
    }

    fn failing(mut self) -> Self {
        self.fail = true;
        self
    }

    fn unavailable(mut self) -> Self {
        self.available = false;
        self
    }
}

impl UwbSource for MockUwbSource {
    fn check_availability(&self) -> AvailabilityReport {
        if self.available {
            AvailabilityReport::available()
        } else {
            AvailabilityReport::unavailable("uwb radio is off")
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn range_once(&self, peer_id: String) -> Result<UwbRange> {
        self.calls.lock().unwrap().range_once.push(peer_id);
        if self.fail {
            return Err(Error::Provider(
                "uwb".to_string(),
                "ranging failed".to_string(),
            ));
        }
        Ok(self.range.clone())
    }

    fn start_secure_session(&self, peer_id: String, nonce: Vec<u8>) -> Result<UwbRange> {
        self.calls
            .lock()
            .unwrap()
            .secure_sessions
            .push((peer_id, nonce));
        if self.fail {
            return Err(Error::Provider(
                "uwb".to_string(),
                "secure session failed".to_string(),
            ));
        }
        Ok(self.range.clone())
    }
}

/// A clean, in-range, securely ranged result.
fn range() -> UwbRange {
    UwbRange {
        peer_id: "tag-1".to_string(),
        distance_m: 1.2,
        azimuth_deg: Some(10.0),
        elevation_deg: Some(5.0),
        distance_stddev_m: 0.08,
        session_token: vec![0xAA, 0xBB, 0xCC, 0xDD],
        measured_at_ms: NOW_MS - 50,
    }
}

fn challenge() -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(NOW_MS).build().unwrap()
}

fn challenge_with_peer(peer_id: &str) -> PresenceChallenge {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "uwb_peer_id".to_string(),
        Value::String(peer_id.to_string()),
    );
    ChallengeBuilder::new()
        .now_ms(NOW_MS)
        .metadata(metadata)
        .build()
        .unwrap()
}

fn provider_with(
    range: UwbRange,
    config: Option<UwbProviderConfig>,
) -> (UwbPresenceProvider, Arc<MockUwbSource>) {
    let mock = Arc::new(MockUwbSource::new(range));
    let mut provider = UwbPresenceProvider::new(mock.clone()).with_now_ms(NOW_MS);
    if let Some(config) = config {
        provider = provider.with_config(config);
    }
    (provider, mock)
}

fn provider(range: UwbRange) -> (UwbPresenceProvider, Arc<MockUwbSource>) {
    provider_with(range, None)
}

/// A config declaring real PHY-level STS — the only mode that may reach the
/// full 0.95 ceiling and report `distance_bounded = Some(true)`.
fn provisioned_sts_config() -> UwbProviderConfig {
    UwbProviderConfig {
        security_mode: UwbSecurityMode::ProvisionedSts,
        ..UwbProviderConfig::default()
    }
}

fn raw(evidence: &PresenceEvidence) -> &BTreeMap<String, Value> {
    evidence
        .raw
        .as_ref()
        .expect("every result should carry raw diagnostics")
}

// ---------------------------------------------------------------------------
// Happy path
// ---------------------------------------------------------------------------

#[test]
fn accepts_secure_range_within_threshold_with_high_confidence() {
    let (p, mock) = provider_with(range(), Some(provisioned_sts_config()));
    let challenge = challenge();
    let evidence = p.verify(&challenge).unwrap();

    assert_eq!(evidence.provider_id, "uwb");
    assert_eq!(evidence.kind, EvidenceKind::Uwb);
    assert_eq!(evidence.challenge_id, challenge.id);
    assert_eq!(evidence.nonce, challenge.nonce);
    assert_eq!(evidence.collected_at, NOW_MS);
    assert!((evidence.confidence - 0.95).abs() < 1e-9);
    assert!(evidence.confidence > 0.9);
    let signals = evidence.anti_spoof.as_ref().expect("distance-bound signal");
    assert_eq!(signals.distance_bounded, Some(true));
    assert_eq!(signals.relay_detected, Some(false));

    let raw = raw(&evidence);
    assert_eq!(raw["peer_id"], Value::String("tag-1".to_string()));
    assert_eq!(raw["distance_m"], Value::from(1.2));
    assert_eq!(raw["distance_stddev_m"], Value::from(0.08));
    assert_eq!(raw["azimuth_deg"], Value::from(10.0));
    assert_eq!(raw["elevation_deg"], Value::from(5.0));
    assert_eq!(raw["session_token_present"], Value::Bool(true));
    assert_eq!(raw["age_ms"], Value::from(50));

    // The secure session was used and bound to the challenge nonce; the
    // unauthenticated path was not touched.
    let calls = mock.calls.lock().unwrap();
    assert!(calls.range_once.is_empty());
    assert_eq!(calls.secure_sessions.len(), 1);
    assert_eq!(calls.secure_sessions[0].0, "");
    assert_eq!(
        calls.secure_sessions[0].1.as_slice(),
        challenge.nonce.as_bytes()
    );
}

#[test]
fn accepts_range_exactly_at_distance_and_stddev_thresholds() {
    let config = UwbProviderConfig {
        max_distance_m: 2.0,
        max_stddev_m: 0.1,
        security_mode: UwbSecurityMode::ProvisionedSts,
        ..UwbProviderConfig::default()
    };
    let at_limit = UwbRange {
        distance_m: 2.0,
        distance_stddev_m: 0.1,
        ..range()
    };
    let (p, _) = provider_with(at_limit, Some(config.clone()));
    let evidence = p.verify(&challenge()).unwrap();
    assert!(evidence.confidence > 0.9);

    // Just over the limits fails closed.
    let over_distance = UwbRange {
        distance_m: 2.000_001,
        distance_stddev_m: 0.1,
        ..range()
    };
    let (p, _) = provider_with(over_distance, Some(config.clone()));
    assert_eq!(p.verify(&challenge()).unwrap().confidence, 0.0);

    let over_stddev = UwbRange {
        distance_m: 2.0,
        distance_stddev_m: 0.100_001,
        ..range()
    };
    let (p, _) = provider_with(over_stddev, Some(config));
    assert_eq!(p.verify(&challenge()).unwrap().confidence, 0.0);
}

#[test]
fn accepts_zero_distance_with_zero_stddev() {
    let ideal = UwbRange {
        distance_m: 0.0,
        distance_stddev_m: 0.0,
        ..range()
    };
    let (p, _) = provider_with(ideal, Some(provisioned_sts_config()));
    let evidence = p.verify(&challenge()).unwrap();
    assert!((evidence.confidence - 0.95).abs() < 1e-9);
}

#[test]
fn azimuth_is_ignored_when_no_sector_is_configured() {
    let any_direction = UwbRange {
        azimuth_deg: Some(179.0),
        ..range()
    };
    let (p, _) = provider_with(any_direction, Some(provisioned_sts_config()));
    assert!(p.verify(&challenge()).unwrap().confidence > 0.9);

    let no_azimuth = UwbRange {
        azimuth_deg: None,
        ..range()
    };
    let (p, _) = provider_with(no_azimuth, Some(provisioned_sts_config()));
    assert!(p.verify(&challenge()).unwrap().confidence > 0.9);
}

// ---------------------------------------------------------------------------
// Distance and quality thresholds
// ---------------------------------------------------------------------------

#[test]
fn rejects_distance_above_threshold() {
    let far = UwbRange {
        distance_m: 5.01,
        ..range()
    };
    let (p, _) = provider(far);
    let evidence = p.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
    assert_eq!(
        raw(&evidence)["rejection_reason"],
        Value::String("distance_exceeded".to_string())
    );
}

#[test]
fn rejects_high_distance_stddev() {
    let noisy = UwbRange {
        distance_stddev_m: 0.26,
        ..range()
    };
    let (p, _) = provider(noisy);
    let evidence = p.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
    assert_eq!(
        raw(&evidence)["rejection_reason"],
        Value::String("stddev_exceeded".to_string())
    );
}

#[test]
fn rejects_negative_distance_or_stddev() {
    let negative_distance = UwbRange {
        distance_m: -1.0,
        ..range()
    };
    let (p, _) = provider(negative_distance);
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw(&evidence)["rejection_reason"],
        Value::String("malformed_range".to_string())
    );

    let negative_stddev = UwbRange {
        distance_stddev_m: -0.01,
        ..range()
    };
    let (p, _) = provider(negative_stddev);
    assert_eq!(p.verify(&challenge()).unwrap().confidence, 0.0);
}

#[test]
fn rejects_non_finite_readings() {
    let malformed = [
        UwbRange {
            distance_m: f64::NAN,
            ..range()
        },
        UwbRange {
            distance_m: f64::INFINITY,
            ..range()
        },
        UwbRange {
            distance_stddev_m: f64::NAN,
            ..range()
        },
        UwbRange {
            distance_stddev_m: f64::INFINITY,
            ..range()
        },
        UwbRange {
            azimuth_deg: Some(f64::NAN),
            ..range()
        },
        UwbRange {
            elevation_deg: Some(f64::NEG_INFINITY),
            ..range()
        },
    ];

    for malformed_range in malformed {
        let (p, _) = provider(malformed_range);
        let evidence = p.verify(&challenge()).unwrap();
        assert_eq!(evidence.confidence, 0.0);
        assert!(
            evidence.confidence.is_finite(),
            "confidence must stay finite for malformed ranges"
        );
        assert_eq!(
            raw(&evidence)["rejection_reason"],
            Value::String("malformed_range".to_string())
        );
    }
}

// ---------------------------------------------------------------------------
// Relay / replay protection (secure session token)
// ---------------------------------------------------------------------------

#[test]
fn rejects_stale_range_as_replay() {
    let max_age = UwbProviderConfig::default().max_range_age_ms;
    let stale = UwbRange {
        measured_at_ms: NOW_MS - max_age - 1,
        ..range()
    };
    let (p, _) = provider(stale);
    let evidence = p.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw(&evidence)["rejection_reason"],
        Value::String("stale_range".to_string())
    );
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));
}

#[test]
fn rejects_future_range_as_replay() {
    let future = UwbRange {
        measured_at_ms: NOW_MS + ALLOWED_CLOCK_SKEW_MS + 1,
        ..range()
    };
    let (p, _) = provider(future);
    let evidence = p.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw(&evidence)["rejection_reason"],
        Value::String("range_in_future".to_string())
    );
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));
}

#[test]
fn accepts_range_at_max_age_boundary() {
    let max_age = UwbProviderConfig::default().max_range_age_ms;
    let boundary = UwbRange {
        measured_at_ms: NOW_MS - max_age,
        ..range()
    };
    let (p, _) = provider_with(boundary, Some(provisioned_sts_config()));
    assert!(p.verify(&challenge()).unwrap().confidence > 0.9);
}

#[test]
fn missing_session_token_is_rejected_as_relay() {
    let insecure = UwbRange {
        session_token: Vec::new(),
        ..range()
    };
    let (p, mock) = provider(insecure);
    let evidence = p.verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    let signals = evidence
        .anti_spoof
        .as_ref()
        .expect("relay rejection must flag replay");
    assert_eq!(signals.replay_detected, Some(true));
    assert_eq!(raw(&evidence)["relay_detected"], Value::Bool(true));
    assert_eq!(
        raw(&evidence)["rejection_reason"],
        Value::String("insecure_session".to_string())
    );
    assert_eq!(raw(&evidence)["session_token_present"], Value::Bool(false));

    // A secure session was requested even though the source did not
    // authenticate it.
    let calls = mock.calls.lock().unwrap();
    assert_eq!(calls.secure_sessions.len(), 1);
    assert!(calls.range_once.is_empty());
}

#[test]
fn insecure_mode_uses_range_once_and_discounts_confidence() {
    let config = UwbProviderConfig {
        require_secure_session: false,
        ..UwbProviderConfig::default()
    };
    let insecure = UwbRange {
        session_token: Vec::new(),
        ..range()
    };
    let (p, mock) = provider_with(insecure, Some(config));
    let evidence = p.verify(&challenge()).unwrap();

    // An explicitly allowed insecure range is discounted below the default 0.5
    // policy threshold (0.95 * 0.4 = 0.38).
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence <= 0.45);
    assert!(evidence.confidence < 0.95);
    assert!(evidence.confidence.is_finite());
    let signals = evidence.anti_spoof.as_ref().expect("insecure signal");
    assert_eq!(signals.distance_bounded, Some(false));
    assert_eq!(signals.relay_detected, Some(false));
    assert_eq!(raw(&evidence)["session_token_present"], Value::Bool(false));

    let calls = mock.calls.lock().unwrap();
    assert!(calls.secure_sessions.is_empty());
    assert_eq!(calls.range_once.len(), 1);
}

#[test]
fn insecure_mode_still_rejects_out_of_range_readings() {
    let config = UwbProviderConfig {
        require_secure_session: false,
        ..UwbProviderConfig::default()
    };
    let far = UwbRange {
        distance_m: 8.0,
        session_token: Vec::new(),
        ..range()
    };
    let (p, _) = provider_with(far, Some(config));
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw(&evidence)["rejection_reason"],
        Value::String("distance_exceeded".to_string())
    );
}

#[test]
fn insecure_mode_keeps_full_confidence_when_a_token_is_present() {
    let config = UwbProviderConfig {
        require_secure_session: false,
        security_mode: UwbSecurityMode::ProvisionedSts,
        ..UwbProviderConfig::default()
    };
    let (p, mock) = provider_with(range(), Some(config));
    let evidence = p.verify(&challenge()).unwrap();
    assert!((evidence.confidence - 0.95).abs() < 1e-9);

    let calls = mock.calls.lock().unwrap();
    assert_eq!(calls.range_once.len(), 1);
    assert!(calls.secure_sessions.is_empty());
}

// ---------------------------------------------------------------------------
// Azimuth sector
// ---------------------------------------------------------------------------

fn sector_config(min_deg: f64, max_deg: f64) -> UwbProviderConfig {
    UwbProviderConfig {
        allowed_azimuth_deg: Some((min_deg, max_deg)),
        security_mode: UwbSecurityMode::ProvisionedSts,
        ..UwbProviderConfig::default()
    }
}

#[test]
fn accepts_azimuth_inside_sector_and_rejects_outside() {
    let inside = UwbRange {
        azimuth_deg: Some(20.0),
        ..range()
    };
    let (p, _) = provider_with(inside, Some(sector_config(-45.0, 45.0)));
    assert!(p.verify(&challenge()).unwrap().confidence > 0.9);

    let outside = UwbRange {
        azimuth_deg: Some(90.0),
        ..range()
    };
    let (p, _) = provider_with(outside, Some(sector_config(-45.0, 45.0)));
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
    let raw = raw(&evidence);
    assert_eq!(
        raw["rejection_reason"],
        Value::String("azimuth_outside_sector".to_string())
    );
    assert_eq!(raw["allowed_azimuth_min_deg"], Value::from(-45.0));
    assert_eq!(raw["allowed_azimuth_max_deg"], Value::from(45.0));
}

#[test]
fn sector_boundaries_are_inclusive() {
    let config = sector_config(-45.0, 45.0);
    for azimuth in [-45.0, 0.0, 45.0] {
        let ranged = UwbRange {
            azimuth_deg: Some(azimuth),
            ..range()
        };
        let (p, _) = provider_with(ranged, Some(config.clone()));
        assert!(
            p.verify(&challenge()).unwrap().confidence > 0.9,
            "azimuth {azimuth} should be inside the sector"
        );
    }

    let just_outside = UwbRange {
        azimuth_deg: Some(45.01),
        ..range()
    };
    let (p, _) = provider_with(just_outside, Some(config));
    assert_eq!(p.verify(&challenge()).unwrap().confidence, 0.0);
}

#[test]
fn missing_azimuth_fails_closed_when_a_sector_is_configured() {
    let no_azimuth = UwbRange {
        azimuth_deg: None,
        ..range()
    };
    let (p, _) = provider_with(no_azimuth, Some(sector_config(-45.0, 45.0)));
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw(&evidence)["rejection_reason"],
        Value::String("azimuth_outside_sector".to_string())
    );
}

#[test]
fn sector_supports_wrapping_through_180_degrees() {
    // (170, -170) is the 20° arc centred on ±180°.
    let config = sector_config(170.0, -170.0);
    for azimuth in [170.0, 175.0, 180.0, -180.0, -175.0, -170.0] {
        let ranged = UwbRange {
            azimuth_deg: Some(azimuth),
            ..range()
        };
        let (p, _) = provider_with(ranged, Some(config.clone()));
        assert!(
            p.verify(&challenge()).unwrap().confidence > 0.9,
            "azimuth {azimuth} should be inside the wrapped sector"
        );
    }
    for azimuth in [0.0, 90.0, -90.0, 169.0, -169.0] {
        let ranged = UwbRange {
            azimuth_deg: Some(azimuth),
            ..range()
        };
        let (p, _) = provider_with(ranged, Some(config.clone()));
        assert_eq!(
            p.verify(&challenge()).unwrap().confidence,
            0.0,
            "azimuth {azimuth} should be outside the wrapped sector"
        );
    }
}

#[test]
fn azimuth_reported_in_0_360_range_is_normalised() {
    // 350° is the same direction as -10°, inside (-45, 45).
    let ranged = UwbRange {
        azimuth_deg: Some(350.0),
        ..range()
    };
    let (p, _) = provider_with(ranged, Some(sector_config(-45.0, 45.0)));
    assert!(p.verify(&challenge()).unwrap().confidence > 0.9);

    // 100° is outside (-45, 45).
    let ranged = UwbRange {
        azimuth_deg: Some(100.0),
        ..range()
    };
    let (p, _) = provider_with(ranged, Some(sector_config(-45.0, 45.0)));
    assert_eq!(p.verify(&challenge()).unwrap().confidence, 0.0);
}

#[test]
fn sector_bounds_may_use_the_0_360_convention() {
    // (350, 10) wraps through 0° and is the 20° arc centred on north.
    let config = sector_config(350.0, 10.0);
    for azimuth in [350.0, 355.0, 0.0, 5.0, 10.0] {
        let ranged = UwbRange {
            azimuth_deg: Some(azimuth),
            ..range()
        };
        let (p, _) = provider_with(ranged, Some(config.clone()));
        assert!(
            p.verify(&challenge()).unwrap().confidence > 0.9,
            "azimuth {azimuth} should be inside the sector"
        );
    }
    for azimuth in [20.0, 180.0, 340.0] {
        let ranged = UwbRange {
            azimuth_deg: Some(azimuth),
            ..range()
        };
        let (p, _) = provider_with(ranged, Some(config.clone()));
        assert_eq!(
            p.verify(&challenge()).unwrap().confidence,
            0.0,
            "azimuth {azimuth} should be outside the sector"
        );
    }

    // (0, 360) covers every direction.
    let full_circle = sector_config(0.0, 360.0);
    for azimuth in [-179.0, 0.0, 179.0] {
        let ranged = UwbRange {
            azimuth_deg: Some(azimuth),
            ..range()
        };
        let (p, _) = provider_with(ranged, Some(full_circle.clone()));
        assert!(p.verify(&challenge()).unwrap().confidence > 0.9);
    }
}

// ---------------------------------------------------------------------------
// Peer handling
// ---------------------------------------------------------------------------

#[test]
fn configured_peer_id_is_used_for_the_secure_session() {
    let mock = Arc::new(MockUwbSource::new(range()));
    let p = UwbPresenceProvider::new(mock.clone())
        .with_peer_id("tag-1")
        .with_config(provisioned_sts_config())
        .with_now_ms(NOW_MS);
    let evidence = p.verify(&challenge()).unwrap();
    assert!(evidence.confidence > 0.9);

    let calls = mock.calls.lock().unwrap();
    assert_eq!(calls.secure_sessions.len(), 1);
    assert_eq!(calls.secure_sessions[0].0, "tag-1");
}

#[test]
fn peer_id_can_come_from_challenge_metadata() {
    let mock = Arc::new(MockUwbSource::new(UwbRange {
        peer_id: "tag-9".to_string(),
        ..range()
    }));
    let p = UwbPresenceProvider::new(mock.clone())
        .with_config(provisioned_sts_config())
        .with_now_ms(NOW_MS);
    let evidence = p.verify(&challenge_with_peer("tag-9")).unwrap();
    assert!(evidence.confidence > 0.9);

    let calls = mock.calls.lock().unwrap();
    assert_eq!(calls.secure_sessions.len(), 1);
    assert_eq!(calls.secure_sessions[0].0, "tag-9");
}

#[test]
fn rejects_range_for_a_different_peer() {
    let wrong_peer = UwbRange {
        peer_id: "tag-2".to_string(),
        ..range()
    };
    let mock = Arc::new(MockUwbSource::new(wrong_peer));
    let p = UwbPresenceProvider::new(mock.clone())
        .with_peer_id("tag-1")
        .with_now_ms(NOW_MS);
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw(&evidence)["rejection_reason"],
        Value::String("peer_mismatch".to_string())
    );
}

// ---------------------------------------------------------------------------
// Source delegation and operational errors
// ---------------------------------------------------------------------------

#[test]
fn delegates_availability_and_permissions_to_the_source() {
    let mock = Arc::new(MockUwbSource::new(range()).unavailable());
    let p = UwbPresenceProvider::new(mock.clone()).with_now_ms(NOW_MS);

    let availability = p.check_availability();
    assert!(!availability.available);
    assert_eq!(availability.reason.as_deref(), Some("uwb radio is off"));
    assert!(p.request_permissions().granted);

    let available = Arc::new(MockUwbSource::new(range()));
    let p = UwbPresenceProvider::new(available).with_now_ms(NOW_MS);
    assert!(p.check_availability().available);
}

#[test]
fn propagates_operational_source_errors() {
    let mock = Arc::new(MockUwbSource::new(range()).failing());
    let p = UwbPresenceProvider::new(mock).with_now_ms(NOW_MS);
    let error = p.verify(&challenge()).unwrap_err();
    assert!(matches!(error, Error::Provider(id, _) if id == "uwb"));

    let mock = Arc::new(MockUwbSource::new(range()).failing());
    let p = UwbPresenceProvider::new(mock)
        .with_config(UwbProviderConfig {
            require_secure_session: false,
            ..UwbProviderConfig::default()
        })
        .with_now_ms(NOW_MS);
    let error = p.verify(&challenge()).unwrap_err();
    assert!(matches!(error, Error::Provider(id, _) if id == "uwb"));
}

// ---------------------------------------------------------------------------
// Configuration: defaults, validation, sanitization
// ---------------------------------------------------------------------------

#[test]
fn default_config_is_valid_and_secure_by_default() {
    let config = UwbProviderConfig::default();
    assert!(config.validate().is_ok());
    assert!(config.require_secure_session);
    assert!(config.allowed_azimuth_deg.is_none());
    assert_eq!(config.security_mode, UwbSecurityMode::ApplicationToken);
    assert!((config.base_confidence - 0.95).abs() < 1e-9);
    assert!(config.max_distance_m > 0.0);
    assert!(config.max_stddev_m > 0.0);
    assert!(config.max_range_age_ms > 0);
}

#[test]
fn validate_rejects_invalid_config() {
    let base = UwbProviderConfig::default();

    for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        let config = UwbProviderConfig {
            max_distance_m: bad,
            ..base.clone()
        };
        assert!(config.validate().is_err(), "max_distance_m = {bad}");
    }

    for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        let config = UwbProviderConfig {
            max_stddev_m: bad,
            ..base.clone()
        };
        assert!(config.validate().is_err(), "max_stddev_m = {bad}");
    }

    for bad in [-0.01, 1.01, f64::NAN, f64::INFINITY] {
        let config = UwbProviderConfig {
            base_confidence: bad,
            ..base.clone()
        };
        assert!(config.validate().is_err(), "base_confidence = {bad}");
    }

    let config = UwbProviderConfig {
        max_range_age_ms: 0,
        ..base.clone()
    };
    assert!(config.validate().is_err(), "zero range age window");

    for bad_sector in [
        (f64::NAN, 10.0),
        (10.0, f64::INFINITY),
        (f64::NEG_INFINITY, 0.0),
        (0.0, f64::NAN),
    ] {
        let config = UwbProviderConfig {
            allowed_azimuth_deg: Some(bad_sector),
            ..base.clone()
        };
        assert!(
            config.validate().is_err(),
            "allowed_azimuth_deg = {bad_sector:?}"
        );
    }

    // Wrapping, full-circle, 0..360 and zero-width sectors are all valid.
    for good_sector in [
        (170.0, -170.0),
        (-180.0, 180.0),
        (45.0, 45.0),
        (0.0, 360.0),
        (270.0, 90.0),
    ] {
        let config = UwbProviderConfig {
            allowed_azimuth_deg: Some(good_sector),
            ..base.clone()
        };
        assert!(
            config.validate().is_ok(),
            "allowed_azimuth_deg = {good_sector:?}"
        );
    }
}

#[test]
fn sanitized_replaces_invalid_fields_with_defaults() {
    let config = UwbProviderConfig {
        max_distance_m: f64::NAN,
        max_stddev_m: 0.0,
        require_secure_session: false,
        allowed_azimuth_deg: Some((f64::NAN, 10.0)),
        max_range_age_ms: 0,
        security_mode: UwbSecurityMode::StaticSts,
        base_confidence: f64::NAN,
    };
    let sanitized = config.sanitized();
    let defaults = UwbProviderConfig::default();

    assert_eq!(sanitized.max_distance_m, defaults.max_distance_m);
    assert_eq!(sanitized.max_stddev_m, defaults.max_stddev_m);
    assert!(!sanitized.require_secure_session);
    assert_eq!(sanitized.allowed_azimuth_deg, None);
    assert_eq!(sanitized.max_range_age_ms, defaults.max_range_age_ms);
    assert_eq!(sanitized.security_mode, UwbSecurityMode::StaticSts);
    assert_eq!(sanitized.base_confidence, defaults.base_confidence);
    assert!(sanitized.validate().is_ok());

    // Valid values are preserved, and out-of-unit confidence is clamped.
    let config = UwbProviderConfig {
        max_distance_m: 2.5,
        max_stddev_m: 0.1,
        require_secure_session: true,
        allowed_azimuth_deg: Some((-10.0, 10.0)),
        max_range_age_ms: 2_000,
        security_mode: UwbSecurityMode::ProvisionedSts,
        base_confidence: 1.5,
    };
    let sanitized = config.sanitized();
    assert_eq!(sanitized.max_distance_m, 2.5);
    assert_eq!(sanitized.max_stddev_m, 0.1);
    assert_eq!(sanitized.allowed_azimuth_deg, Some((-10.0, 10.0)));
    assert_eq!(sanitized.max_range_age_ms, 2_000);
    assert_eq!(sanitized.security_mode, UwbSecurityMode::ProvisionedSts);
    assert_eq!(sanitized.base_confidence, 1.0);
}

#[test]
fn invalid_config_sanitized_keeps_confidence_finite() {
    // `max_distance_m = 0`, `max_stddev_m = -1`, a NaN sector and a NaN
    // `base_confidence` would all poison the math unless sanitized at
    // construction.
    let config = UwbProviderConfig {
        max_distance_m: 0.0,
        max_stddev_m: -1.0,
        allowed_azimuth_deg: Some((f64::NAN, f64::NAN)),
        base_confidence: f64::NAN,
        ..UwbProviderConfig::default()
    };
    let (p, _) = provider_with(range(), Some(config));
    let evidence = p.verify(&challenge()).unwrap();
    assert!(evidence.confidence.is_finite());
    assert!((0.0..=1.0).contains(&evidence.confidence));
    // Default security mode (ApplicationToken) caps a token-present range at 0.45.
    assert!((evidence.confidence - 0.45).abs() < 1e-9);
}

#[test]
fn application_token_mode_caps_confidence_at_0_45() {
    // The default security mode is ApplicationToken: an app-level token is NOT
    // a PHY-level distance bound, so a token-present range is capped at 0.45 and
    // reported as not distance-bounded.
    let (p, _) = provider(range());
    let evidence = p.verify(&challenge()).unwrap();
    assert!((evidence.confidence - 0.45).abs() < 1e-9);
    let signals = evidence.anti_spoof.as_ref().unwrap();
    assert_eq!(signals.distance_bounded, Some(false));
    assert_eq!(signals.relay_detected, Some(false));
}

#[test]
fn static_sts_mode_also_caps_confidence_at_0_45() {
    let config = UwbProviderConfig {
        security_mode: UwbSecurityMode::StaticSts,
        ..UwbProviderConfig::default()
    };
    let (p, _) = provider_with(range(), Some(config));
    let evidence = p.verify(&challenge()).unwrap();
    assert!((evidence.confidence - 0.45).abs() < 1e-9);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );
}
