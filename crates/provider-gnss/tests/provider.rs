use std::sync::Arc;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{GeoHint, GeoPoint, PresenceChallenge};
use kairotopos_core::{Error, Result};
use kairotopos_provider_gnss::{GnssFix, GnssPresenceProvider, GnssProviderConfig, GnssSource};

struct MockGnssSource {
    fixes: Vec<GnssFix>,
}

impl GnssSource for MockGnssSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn current_fix(&self) -> Result<GnssFix> {
        self.fixes
            .last()
            .cloned()
            .ok_or_else(|| Error::Provider("gnss".to_string(), "no fix".to_string()))
    }

    fn recent_fixes(&self, _window_ms: u64) -> Vec<GnssFix> {
        self.fixes.clone()
    }
}

fn p(latitude: f64, longitude: f64) -> GeoPoint {
    GeoPoint {
        latitude,
        longitude,
    }
}

fn fix(latitude: f64, longitude: f64) -> GnssFix {
    GnssFix {
        latitude,
        longitude,
        altitude_m: None,
        horizontal_accuracy_m: 5.0,
        speed_mps: None,
        bearing_deg: None,
        utc_time_ms: 1_000_000,
        satellites_used: 8,
        is_mocked: false,
        osnma_authenticated: None,
        constellation_count: None,
        mean_cn0_dbhz: None,
    }
}

fn provider(fixes: Vec<GnssFix>, now_ms: u64) -> GnssPresenceProvider {
    GnssPresenceProvider::new(Arc::new(MockGnssSource { fixes })).with_now_ms(now_ms)
}

fn radius_challenge(center: GeoPoint, radius_m: f64) -> PresenceChallenge {
    ChallengeBuilder::new()
        .now_ms(1_000_000)
        .geo(GeoHint {
            center: Some(center),
            radius_meters: Some(radius_m),
            polygon: None,
        })
        .build()
        .unwrap()
}

fn polygon_challenge(polygon: Vec<GeoPoint>) -> PresenceChallenge {
    ChallengeBuilder::new()
        .now_ms(1_000_000)
        .geo(GeoHint {
            center: None,
            radius_meters: None,
            polygon: Some(polygon),
        })
        .build()
        .unwrap()
}

#[test]
fn accepts_fix_inside_radius_geofence() {
    let p = provider(vec![fix(0.0001, 0.0)], 1_000_000);
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence < 1.0);
}

#[test]
fn rejects_fix_outside_radius_geofence() {
    let p = provider(vec![fix(0.01, 0.0)], 1_000_000);
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_mocked_location_with_signal() {
    let mut mocked = fix(0.0001, 0.0);
    mocked.is_mocked = true;
    let p = provider(vec![mocked], 1_000_000);
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        evidence.anti_spoof.unwrap().mock_location_detected,
        Some(true)
    );
}

#[test]
fn rejects_velocity_anomaly_with_signal() {
    // ~1111 m between the two fixes over 1 second => ~1111 m/s (impossible).
    let fixes = vec![
        {
            let mut f = fix(0.0, 0.0);
            f.utc_time_ms = 1_000_000;
            f
        },
        {
            let mut f = fix(0.01, 0.0);
            f.utc_time_ms = 1_001_000;
            f
        },
    ];
    let p = provider(fixes, 1_001_000);
    let evidence = p
        .verify(&ChallengeBuilder::new().now_ms(1_001_000).build().unwrap())
        .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().velocity_anomaly, Some(true));
}

#[test]
fn rejects_too_few_satellites() {
    let mut weak = fix(0.0001, 0.0);
    weak.satellites_used = 3;
    let p = provider(vec![weak], 1_000_000);
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_poor_horizontal_accuracy() {
    let mut inaccurate = fix(0.0001, 0.0);
    inaccurate.horizontal_accuracy_m = 500.0;
    let p = provider(vec![inaccurate], 1_000_000);
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_stale_fix() {
    let p = provider(vec![fix(0.0001, 0.0)], 2_000_000);
    // Fix is 1_000_000 ms old, above the default 30_000 ms max age.
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_invalid_coordinates() {
    let p = provider(vec![fix(91.0, 0.0)], 1_000_000);
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn accepts_point_inside_polygon_rejects_outside() {
    let square = vec![p(0.0, 0.0), p(0.0, 1.0), p(1.0, 1.0), p(1.0, 0.0)];
    let inside = provider(vec![fix(0.5, 0.5)], 1_000_000);
    assert!(
        inside
            .verify(&polygon_challenge(square.clone()))
            .unwrap()
            .confidence
            > 0.0
    );

    let outside = provider(vec![fix(1.5, 0.5)], 1_000_000);
    assert_eq!(
        outside
            .verify(&polygon_challenge(square))
            .unwrap()
            .confidence,
        0.0
    );
}

fn p0() -> GeoPoint {
    p(0.0, 0.0)
}

#[test]
fn default_config_is_valid() {
    assert!(GnssProviderConfig::default().validate().is_ok());
}

#[test]
fn validate_rejects_invalid_config() {
    let base = GnssProviderConfig::default();

    let mut c = base.clone();
    c.max_velocity_mps = 0.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.max_velocity_mps = f64::NAN;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.min_satellites = 0;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.max_horizontal_accuracy_m = 0.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.max_horizontal_accuracy_m = f64::INFINITY;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.velocity_window_ms = 0;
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
    // `max_horizontal_accuracy_m = 0` and `base_confidence = NaN` would both
    // poison the confidence math with NaN unless sanitized at construction.
    let config = GnssProviderConfig {
        max_horizontal_accuracy_m: 0.0,
        base_confidence: f64::NAN,
        ..GnssProviderConfig::default()
    };

    let mut good = fix(0.0001, 0.0);
    good.horizontal_accuracy_m = 0.0;

    let p = GnssPresenceProvider::new(Arc::new(MockGnssSource { fixes: vec![good] }))
        .with_config(config)
        .with_now_ms(1_000_000);
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    assert!(evidence.confidence.is_finite());
    assert!((0.0..=1.0).contains(&evidence.confidence));
}

fn confidence_for(fix: GnssFix) -> f64 {
    provider(vec![fix], 1_000_000)
        .verify(&radius_challenge(p0(), 100.0))
        .unwrap()
        .confidence
}

#[test]
fn osnma_unauthenticated_downgrades_confidence_and_is_recorded() {
    let baseline = confidence_for(fix(0.0001, 0.0));

    let mut unauthenticated = fix(0.0001, 0.0);
    unauthenticated.osnma_authenticated = Some(false);
    let p = provider(vec![unauthenticated], 1_000_000);
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    assert!(evidence.confidence < baseline);
    let raw = evidence.raw.as_ref().unwrap();
    assert_eq!(raw["osnma_authenticated"].as_bool(), Some(false));
}

#[test]
fn osnma_authenticated_is_recorded_without_raising_the_ceiling() {
    let baseline = confidence_for(fix(0.0001, 0.0));

    let mut authenticated = fix(0.0001, 0.0);
    authenticated.osnma_authenticated = Some(true);
    let p = provider(vec![authenticated], 1_000_000);
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    // A client-provided OSNMA "true" is a hint, not a boost above the ceiling.
    assert_eq!(evidence.confidence, baseline);
    assert_eq!(
        evidence.raw.as_ref().unwrap()["osnma_authenticated"].as_bool(),
        Some(true)
    );
}

#[test]
fn osnma_none_leaves_confidence_and_raw_unchanged() {
    let baseline = confidence_for(fix(0.0001, 0.0));
    let p = provider(vec![fix(0.0001, 0.0)], 1_000_000);
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    assert_eq!(evidence.confidence, baseline);
    assert!(!evidence
        .raw
        .as_ref()
        .map(|r| r.contains_key("osnma_authenticated"))
        .unwrap_or(false));
}

#[test]
fn fewer_constellations_downgrades_confidence() {
    let mut single = fix(0.0001, 0.0);
    single.constellation_count = Some(1);
    let mut multi = fix(0.0001, 0.0);
    multi.constellation_count = Some(3);
    assert!(confidence_for(single) < confidence_for(multi));
}

#[test]
fn weak_cn0_downgrades_confidence() {
    let mut weak = fix(0.0001, 0.0);
    weak.mean_cn0_dbhz = Some(20.0);
    let mut strong = fix(0.0001, 0.0);
    strong.mean_cn0_dbhz = Some(40.0);
    assert!(confidence_for(weak) < confidence_for(strong));
}

#[test]
fn raw_echoes_client_provided_hints() {
    let mut f = fix(0.0001, 0.0);
    f.osnma_authenticated = Some(true);
    f.constellation_count = Some(2);
    f.mean_cn0_dbhz = Some(35.0);
    let p = provider(vec![f], 1_000_000);
    let evidence = p.verify(&radius_challenge(p0(), 100.0)).unwrap();
    let raw = evidence.raw.as_ref().unwrap();
    assert_eq!(raw["osnma_authenticated"].as_bool(), Some(true));
    assert_eq!(raw["constellation_count"].as_u64(), Some(2));
    assert_eq!(raw["mean_cn0_dbhz"].as_f64(), Some(35.0));
}
