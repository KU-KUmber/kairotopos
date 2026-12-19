use std::sync::Arc;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::PresenceChallenge;
use kairotopos_core::{Error, Result};
use kairotopos_provider_imu::{ImuPresenceProvider, ImuProviderConfig, ImuSample, ImuSource};

const GRAVITY: f64 = 9.80665;

struct MockImuSource {
    samples: Vec<ImuSample>,
    fail: bool,
}

impl ImuSource for MockImuSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn sample(&self, _duration_ms: u64, _rate_hz: u32) -> Result<Vec<ImuSample>> {
        if self.fail {
            return Err(Error::Provider(
                "imu".to_string(),
                "sensor unavailable".to_string(),
            ));
        }
        Ok(self.samples.clone())
    }
}

/// Synthetic walking trace: the z-axis acceleration oscillates above and below
/// gravity `steps` times over `duration_ms`, so the magnitude crosses the 1.2 g
/// step threshold once per step.
fn walking_trace(steps: u32, duration_ms: u64, rate_hz: u32) -> Vec<ImuSample> {
    let duration_s = duration_ms as f64 / 1000.0;
    let count = (duration_s * f64::from(rate_hz)) as usize;
    let amplitude = 0.6; // peak magnitude ≈ 1.6 g, trough ≈ 0.4 g

    (0..count)
        .map(|i| {
            let t_s = i as f64 / f64::from(rate_hz);
            let phase = 2.0 * std::f64::consts::PI * f64::from(steps) * t_s / duration_s;
            ImuSample {
                ax: 0.0,
                ay: 0.0,
                az: GRAVITY * (1.0 + amplitude * phase.sin()),
                gx: 0.0,
                gy: 0.0,
                gz: 0.0,
                mx: 0.0,
                my: 0.0,
                mz: 0.0,
                t_ms: (t_s * 1000.0).round() as u64,
            }
        })
        .collect()
}

/// A stationary trace: exactly 1 g of gravity, zero variance.
fn static_trace(duration_ms: u64, rate_hz: u32) -> Vec<ImuSample> {
    let count = (duration_ms as f64 / 1000.0 * f64::from(rate_hz)) as usize;
    (0..count)
        .map(|i| {
            let t_s = i as f64 / f64::from(rate_hz);
            ImuSample {
                ax: 0.0,
                ay: 0.0,
                az: GRAVITY,
                gx: 0.0,
                gy: 0.0,
                gz: 0.0,
                mx: 0.0,
                my: 0.0,
                mz: 0.0,
                t_ms: (t_s * 1000.0).round() as u64,
            }
        })
        .collect()
}

fn provider(samples: Vec<ImuSample>, target: u32, now_ms: u64) -> ImuPresenceProvider {
    let config = ImuProviderConfig {
        step_count_target: target,
        ..ImuProviderConfig::default()
    };
    ImuPresenceProvider::new(Arc::new(MockImuSource {
        samples,
        fail: false,
    }))
    .with_config(config)
    .with_now_ms(now_ms)
}

fn challenge(now_ms: u64) -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(now_ms).build().unwrap()
}

#[test]
fn accepts_matching_step_count() {
    let p = provider(walking_trace(8, 4000, 50), 8, 1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence > 0.0);
    assert!(evidence.confidence <= 0.45);
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn imperfect_match_within_tolerance_gets_lower_confidence() {
    // 8 detected steps vs 10 expected: within the 25% tolerance, accepted but
    // scaled down from `base_confidence` (0.45 * (1 - 0.2/0.25) = 0.09).
    let p = provider(walking_trace(8, 4000, 50), 10, 1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!((evidence.confidence - 0.09).abs() < 1e-9);
}

#[test]
fn rejects_static_stream_claiming_motion() {
    let p = provider(static_trace(4000, 50), 5, 1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().velocity_anomaly, Some(true));
}

#[test]
fn rejects_motion_stream_claiming_static() {
    let p = provider(walking_trace(8, 4000, 50), 0, 1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().velocity_anomaly, Some(true));
}

#[test]
fn accepts_static_stream_claiming_static() {
    let p = provider(static_trace(4000, 50), 0, 1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert!(evidence.confidence > 0.0);
    assert!((evidence.confidence - 0.45).abs() < 1e-12);
}

#[test]
fn rejects_non_finite_sample() {
    let mut samples = walking_trace(8, 4000, 50);
    samples[10].ax = f64::NAN;
    let p = provider(samples, 8, 1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn rejects_overflowing_finite_acceleration() {
    // f64::MAX is finite, so `is_finite()` passes, but squaring it overflows to
    // infinity and would poison the variance with NaN unless rejected.
    let mut samples = walking_trace(8, 4000, 50);
    samples[10].az = f64::MAX;
    let p = provider(samples, 8, 1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn rejects_step_count_mismatch() {
    let p = provider(walking_trace(8, 4000, 50), 20, 1_000_000);
    let evidence = p.verify(&challenge(1_000_000)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().velocity_anomaly, Some(true));
}

#[test]
fn propagates_source_error() {
    let source = MockImuSource {
        samples: Vec::new(),
        fail: true,
    };
    let p = ImuPresenceProvider::new(Arc::new(source)).with_now_ms(1_000_000);
    assert!(p.verify(&challenge(1_000_000)).is_err());
}

#[test]
fn default_config_is_valid() {
    assert!(ImuProviderConfig::default().validate().is_ok());
}

#[test]
fn validate_rejects_invalid_config() {
    let base = ImuProviderConfig::default();

    let mut c = base.clone();
    c.step_detection_threshold_g = 1.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.step_detection_threshold_g = f64::NAN;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.min_motion_variance = -1.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.min_motion_variance = f64::INFINITY;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.step_count_tolerance = 0.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.step_count_tolerance = 1.5;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.sample_duration_ms = 0;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.sample_rate_hz = 0;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.base_confidence = 1.5;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.base_confidence = f64::NAN;
    assert!(c.validate().is_err());
}
