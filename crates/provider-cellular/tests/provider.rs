use std::sync::Arc;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::PresenceChallenge;
use kairotopos_core::{Error, Result};
use kairotopos_provider_cellular::{
    CellTower, CellularPresenceProvider, CellularProviderConfig, CellularSource,
};

struct MockCellularSource {
    serving: Option<CellTower>,
    neighbors: Vec<CellTower>,
}

impl CellularSource for MockCellularSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn serving_cell(&self) -> Result<CellTower> {
        self.serving
            .clone()
            .ok_or_else(|| Error::Provider("cellular".to_string(), "no serving cell".to_string()))
    }

    fn neighbor_cells(&self) -> Result<Vec<CellTower>> {
        Ok(self.neighbors.clone())
    }
}

fn tower(lac_tac: u32, cell_id: u64) -> CellTower {
    CellTower {
        mcc: 310,
        mnc: 410,
        lac_tac,
        cell_id,
        signal_dbm: -80,
        timing_advance: None,
    }
}

fn challenge() -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(1_000_000).build().unwrap()
}

fn trusted_config() -> CellularProviderConfig {
    CellularProviderConfig {
        trusted_cells: vec![(0x1234, 0xABCD)],
        ..CellularProviderConfig::default()
    }
}

fn provider(serving: CellTower, config: CellularProviderConfig) -> CellularPresenceProvider {
    CellularPresenceProvider::new(Arc::new(MockCellularSource {
        serving: Some(serving),
        neighbors: Vec::new(),
    }))
    .with_config(config)
    .with_now_ms(1_000_000)
}

#[test]
fn accepts_expected_serving_cell() {
    let p = provider(tower(0x1234, 0xABCD), trusted_config());
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.provider_id, "cellular");
    assert!(evidence.confidence > 0.0);
    // No timing-advance value → the reading cannot be distance-bounded and is
    // reported at the low no-TA ceiling.
    assert_eq!(evidence.confidence, 0.2);
    assert!(evidence.raw.is_none());
}

#[test]
fn rejects_unexpected_cell_id() {
    let p = provider(tower(0x1234, 0xFFFF), trusted_config());
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(
        raw.get("rejection_reason").and_then(|v| v.as_str()),
        Some("untrusted_cell")
    );
}

#[test]
fn rejects_unexpected_lac_tac() {
    let p = provider(tower(0x9999, 0xABCD), trusted_config());
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(
        raw.get("rejection_reason").and_then(|v| v.as_str()),
        Some("untrusted_cell")
    );
}

#[test]
fn accepts_ta_within_distance() {
    let mut cell = tower(0x1234, 0xABCD);
    // 10 * 550 m = 5500 m, below the default 35_000 m bound.
    cell.timing_advance = Some(10);
    let p = provider(cell, trusted_config());
    let evidence = p.verify(&challenge()).unwrap();
    // Timing advance present and within distance → base confidence.
    assert_eq!(evidence.confidence, 0.45);
}

#[test]
fn rejects_ta_beyond_distance() {
    let mut cell = tower(0x1234, 0xABCD);
    // 100 * 550 m = 55_000 m, above the default 35_000 m bound.
    cell.timing_advance = Some(100);
    let p = provider(cell, trusted_config());
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(
        raw.get("rejection_reason").and_then(|v| v.as_str()),
        Some("ta_distance_exceeded")
    );
}

#[test]
fn rejects_weak_signal() {
    let mut cell = tower(0x1234, 0xABCD);
    cell.signal_dbm = -120;
    let p = provider(cell, trusted_config());
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.unwrap();
    assert_eq!(
        raw.get("rejection_reason").and_then(|v| v.as_str()),
        Some("weak_signal")
    );
}

#[test]
fn empty_trusted_list_rejects_everything() {
    // Default config has no trusted cells: fail closed.
    let p = provider(tower(0x1234, 0xABCD), CellularProviderConfig::default());
    let evidence = p.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn default_config_is_valid() {
    assert!(CellularProviderConfig::default().validate().is_ok());
}

#[test]
fn validate_rejects_invalid_config() {
    let base = CellularProviderConfig::default();

    let mut c = base.clone();
    c.timing_advance_distance_factor_m = 0.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.timing_advance_distance_factor_m = f64::NAN;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.max_ta_distance_m = 0.0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.max_ta_distance_m = f64::INFINITY;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.min_signal_dbm = 0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.min_signal_dbm = 10;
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
    // A NaN factor and NaN base confidence would poison the confidence math
    // unless sanitized at construction.
    let config = CellularProviderConfig {
        trusted_cells: vec![(0x1234, 0xABCD)],
        timing_advance_distance_factor_m: f64::NAN,
        base_confidence: f64::NAN,
        ..CellularProviderConfig::default()
    };

    let p = provider(tower(0x1234, 0xABCD), config);
    let evidence = p.verify(&challenge()).unwrap();
    assert!(evidence.confidence.is_finite());
    assert!((0.0..=1.0).contains(&evidence.confidence));
    assert!(evidence.confidence > 0.0);
}
