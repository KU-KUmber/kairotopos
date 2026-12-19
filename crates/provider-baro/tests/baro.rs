use std::sync::Arc;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::PresenceChallenge;
use kairotopos_core::{Error, Result};
use kairotopos_provider_baro::{BaroPresenceProvider, BaroProviderConfig, BaroReading, BaroSource};

struct MockBaroSource {
    current: Option<BaroReading>,
    history: Vec<BaroReading>,
}

impl BaroSource for MockBaroSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn read_pressure(&self) -> Result<BaroReading> {
        self.current
            .clone()
            .ok_or_else(|| Error::Provider("baro".to_string(), "no reading".to_string()))
    }

    fn read_pressure_history(&self, _window_ms: u64) -> Result<Vec<BaroReading>> {
        Ok(self.history.clone())
    }
}

fn reading(pressure_hpa: f64) -> BaroReading {
    BaroReading {
        pressure_hpa,
        t_ms: 1_000_000,
    }
}

fn provider(current: BaroReading, history: Vec<BaroReading>, now_ms: u64) -> BaroPresenceProvider {
    BaroPresenceProvider::new(Arc::new(MockBaroSource {
        current: Some(current),
        history,
    }))
    .with_now_ms(now_ms)
}

fn challenge() -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(1_000_000).build().unwrap()
}

#[test]
fn accepts_reading_within_altitude_band() {
    // 1013.25 hPa maps to ~0 m, inside the default [-500, 9000] band.
    let p = provider(reading(1013.25), vec![], 1_000_000);
    let evidence = p.verify(&challenge()).unwrap();
    // Accepted at exactly the base confidence (0.45), never above it.
    assert_eq!(evidence.confidence, 0.45);
}

#[test]
fn rejects_reading_outside_altitude_band() {
    // 1013.25 hPa (~0 m) lies below a [100, 200] band.
    let config = BaroProviderConfig {
        expected_altitude_min_m: 100.0,
        expected_altitude_max_m: 200.0,
        ..BaroProviderConfig::default()
    };
    let p = BaroPresenceProvider::new(Arc::new(MockBaroSource {
        current: Some(reading(1013.25)),
        history: vec![],
    }))
    .with_config(config)
    .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_implausible_altitude_jump_with_signal() {
    // 1013.25 hPa (~0 m) to 900 hPa (~988 m) implies a jump far above the
    // default 100 m maximum over the history window.
    let history = vec![
        BaroReading {
            pressure_hpa: 1013.25,
            t_ms: 1_000_000,
        },
        BaroReading {
            pressure_hpa: 900.0,
            t_ms: 1_001_000,
        },
    ];
    let p = provider(reading(1013.25), history, 1_001_000);
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().velocity_anomaly, Some(true));
}

#[test]
fn rejects_jump_between_history_and_current_reading() {
    // History is internally flat (~0 m), but the current reading (~988 m) jumps
    // from the last history sample — the current reading must participate in
    // the jump analysis.
    let history = vec![
        BaroReading {
            pressure_hpa: 1013.25,
            t_ms: 1_000_000,
        },
        BaroReading {
            pressure_hpa: 1013.25,
            t_ms: 1_001_000,
        },
    ];
    let p = provider(reading(900.0), history, 1_001_000);
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().velocity_anomaly, Some(true));
}

#[test]
fn rejects_non_physical_pressure() {
    for bad in [f64::NEG_INFINITY, f64::NAN, -5.0, 0.0] {
        let p = provider(reading(bad), vec![], 1_000_000);
        let evidence = p.verify(&challenge()).unwrap();
        assert_eq!(evidence.confidence, 0.0);
        assert!(evidence.anti_spoof.is_none());
    }
}

#[test]
fn delegates_availability_permissions_and_id() {
    let p = provider(reading(1013.25), vec![], 1_000_000);
    assert_eq!(p.id(), "baro");
    assert!(p.check_availability().available);
    assert!(p.request_permissions().granted);
}

#[test]
fn default_config_is_valid() {
    assert!(BaroProviderConfig::default().validate().is_ok());
}

#[test]
fn validate_rejects_invalid_config() {
    let base = BaroProviderConfig::default();

    let mut c = base.clone();
    c.sea_level_hpa = 0.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.sea_level_hpa = f64::NAN;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.expected_altitude_min_m = f64::NAN;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.expected_altitude_max_m = f64::INFINITY;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.expected_altitude_min_m = 200.0;
    c.expected_altitude_max_m = 100.0;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.max_altitude_jump_m = 0.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.max_altitude_jump_m = f64::NAN;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.history_window_ms = 0;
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
    // `sea_level_hpa = 0` would make the altitude NaN, and `base_confidence =
    // NaN` would poison the confidence, unless sanitized at construction.
    let config = BaroProviderConfig {
        sea_level_hpa: 0.0,
        base_confidence: f64::NAN,
        ..BaroProviderConfig::default()
    };

    let p = BaroPresenceProvider::new(Arc::new(MockBaroSource {
        current: Some(reading(1013.25)),
        history: vec![],
    }))
    .with_config(config)
    .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge()).unwrap();
    assert!(evidence.confidence.is_finite());
    assert!((0.0..=1.0).contains(&evidence.confidence));
    assert!(evidence.confidence > 0.0);
}
