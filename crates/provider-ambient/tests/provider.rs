use std::sync::Arc;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::PresenceChallenge;
use kairotopos_core::{Error, Result};
use kairotopos_provider_ambient::{
    AmbientPresenceProvider, AmbientProviderConfig, AmbientReading, AmbientSource,
};

struct MockAmbientSource {
    readings: Vec<AmbientReading>,
}

impl AmbientSource for MockAmbientSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn read(&self) -> Result<AmbientReading> {
        self.readings
            .last()
            .cloned()
            .ok_or_else(|| Error::Provider("ambient".to_string(), "no reading".to_string()))
    }

    fn read_history(&self, _window_ms: u64) -> Result<Vec<AmbientReading>> {
        Ok(self.readings.clone())
    }
}

fn reading() -> AmbientReading {
    AmbientReading {
        noise_db: Some(50.0),
        light_lux: Some(300.0),
        temperature_c: Some(22.0),
        t_ms: 1_000_000,
    }
}

fn ranged_config() -> AmbientProviderConfig {
    AmbientProviderConfig {
        noise_db_min: Some(20.0),
        noise_db_max: Some(90.0),
        light_lux_min: Some(0.0),
        light_lux_max: Some(100_000.0),
        temperature_c_min: Some(-40.0),
        temperature_c_max: Some(60.0),
        base_confidence: 0.4,
    }
}

fn provider(readings: Vec<AmbientReading>, now_ms: u64) -> AmbientPresenceProvider {
    AmbientPresenceProvider::new(Arc::new(MockAmbientSource { readings })).with_now_ms(now_ms)
}

fn ranged_provider(readings: Vec<AmbientReading>, now_ms: u64) -> AmbientPresenceProvider {
    AmbientPresenceProvider::new(Arc::new(MockAmbientSource { readings }))
        .with_config(ranged_config())
        .with_now_ms(now_ms)
}

fn challenge(now_ms: u64) -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(now_ms).build().unwrap()
}

#[test]
fn accepts_reading_within_all_ranges() {
    let p = ranged_provider(vec![reading()], 1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence <= 1.0);
    assert_eq!(evidence.confidence, 0.4);
}

#[test]
fn rejects_noise_out_of_range() {
    let mut r = reading();
    r.noise_db = Some(120.0);
    let p = ranged_provider(vec![r], 1_000_000);
    assert_eq!(p.verify(&challenge(1_000_000)).unwrap().confidence, 0.0);
}

#[test]
fn rejects_light_out_of_range() {
    let mut r = reading();
    r.light_lux = Some(-5.0);
    let p = ranged_provider(vec![r], 1_000_000);
    assert_eq!(p.verify(&challenge(1_000_000)).unwrap().confidence, 0.0);
}

#[test]
fn rejects_temperature_out_of_range() {
    let mut r = reading();
    r.temperature_c = Some(80.0);
    let p = ranged_provider(vec![r], 1_000_000);
    assert_eq!(p.verify(&challenge(1_000_000)).unwrap().confidence, 0.0);
}

#[test]
fn rejects_all_none_reading() {
    let r = AmbientReading {
        noise_db: None,
        light_lux: None,
        temperature_c: None,
        t_ms: 1_000_000,
    };
    let p = provider(vec![r], 1_000_000);
    assert_eq!(p.verify(&challenge(1_000_000)).unwrap().confidence, 0.0);
}

#[test]
fn rejects_non_finite_reading() {
    let mut r = reading();
    r.noise_db = Some(f64::NAN);
    let p = ranged_provider(vec![r], 1_000_000);
    assert_eq!(p.verify(&challenge(1_000_000)).unwrap().confidence, 0.0);

    let mut r = reading();
    r.light_lux = Some(f64::INFINITY);
    let p = ranged_provider(vec![r], 1_000_000);
    assert_eq!(p.verify(&challenge(1_000_000)).unwrap().confidence, 0.0);

    let mut r = reading();
    r.temperature_c = Some(f64::NEG_INFINITY);
    let p = ranged_provider(vec![r], 1_000_000);
    assert_eq!(p.verify(&challenge(1_000_000)).unwrap().confidence, 0.0);
}

#[test]
fn default_config_is_valid() {
    assert!(AmbientProviderConfig::default().validate().is_ok());
}

#[test]
fn validate_rejects_invalid_config() {
    let base = AmbientProviderConfig::default();

    let mut c = base.clone();
    c.noise_db_min = Some(f64::NAN);
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.noise_db_min = Some(80.0);
    c.noise_db_max = Some(20.0);
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.light_lux_max = Some(f64::INFINITY);
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.temperature_c_min = Some(60.0);
    c.temperature_c_max = Some(-40.0);
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.base_confidence = 0.0;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.base_confidence = 1.5;
    assert!(c.validate().is_err());

    let mut c = base;
    c.base_confidence = f64::NAN;
    assert!(c.validate().is_err());
}

#[test]
fn invalid_config_sanitized_keeps_confidence_finite() {
    let config = AmbientProviderConfig {
        noise_db_min: Some(f64::NAN),
        base_confidence: f64::NAN,
        ..AmbientProviderConfig::default()
    };

    let p = AmbientPresenceProvider::new(Arc::new(MockAmbientSource {
        readings: vec![reading()],
    }))
    .with_config(config)
    .with_now_ms(1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence.is_finite());
    assert!((0.0..=1.0).contains(&evidence.confidence));
}
