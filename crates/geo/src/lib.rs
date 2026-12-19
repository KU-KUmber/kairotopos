//! # kairotopos-geo
//!
//! Pure, deterministic geospatial math shared by the Kairotopos providers.
//! No I/O and no hardware: every function is a pure calculation over inputs,
//! so it is trivially unit-testable.

use kairotopos_core::types::GeoPoint;

/// Mean Earth radius in meters (spherical approximation).
const EARTH_RADIUS_M: f64 = 6_371_000.0;

/// Standard barometric lapse-rate exponent used by the hypsometric formula.
const BAROMETRIC_EXPONENT: f64 = 1.0 / 5.255;

/// Great-circle distance between two WGS84 points, in meters (Haversine).
///
/// The intermediate value is clamped to `[0, 1]` before the `asin` so that
/// floating-point rounding (notably for near-antipodal points) can never push
/// the argument outside the arcsine domain and yield `NaN`.
pub fn haversine_m(a: &GeoPoint, b: &GeoPoint) -> f64 {
    let lat1 = a.latitude.to_radians();
    let lat2 = b.latitude.to_radians();
    let dlat = (b.latitude - a.latitude).to_radians();
    let dlon = (b.longitude - a.longitude).to_radians();

    let sin_dlat = (dlat / 2.0).sin();
    let sin_dlon = (dlon / 2.0).sin();
    let h = sin_dlat * sin_dlat + lat1.cos() * lat2.cos() * sin_dlon * sin_dlon;
    2.0 * EARTH_RADIUS_M * h.clamp(0.0, 1.0).sqrt().asin()
}

/// Whether `point` lies within `radius_m` meters of `center`.
pub fn point_in_radius(point: &GeoPoint, center: &GeoPoint, radius_m: f64) -> bool {
    haversine_m(point, center) <= radius_m
}

/// Whether `point` lies inside the polygon (even-odd ray casting).
///
/// Vertices must be in order and may form a convex or concave polygon. Points
/// exactly on an edge have unspecified (but defined) behavior — no panic.
pub fn point_in_polygon(point: &GeoPoint, polygon: &[GeoPoint]) -> bool {
    if polygon.len() < 3 {
        return false;
    }

    let mut inside = false;
    let mut j = polygon.len() - 1;
    for i in 0..polygon.len() {
        let pi = &polygon[i];
        let pj = &polygon[j];
        // Straddle test: the edge crosses the horizontal ray when one vertex is
        // strictly beyond and the other at/before the point's longitude. The
        // interpolated-latitude comparison below is only reached when the
        // longitudes differ, so the division can never be by zero.
        let crosses = (pi.longitude > point.longitude) != (pj.longitude > point.longitude)
            && point.latitude
                < (pj.latitude - pi.latitude) * (point.longitude - pi.longitude)
                    / (pj.longitude - pi.longitude)
                    + pi.latitude;
        if crosses {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Speed between two positions and their timestamps, in meters per second.
///
/// Returns `None` when the time delta is not strictly positive.
pub fn speed_mps(a: &GeoPoint, a_time_ms: u64, b: &GeoPoint, b_time_ms: u64) -> Option<f64> {
    let dt_ms = b_time_ms.checked_sub(a_time_ms)?;
    if dt_ms == 0 {
        return None;
    }
    Some(haversine_m(a, b) / (dt_ms as f64 / 1000.0))
}

/// Estimate distance in meters from an RSSI reading using the log-distance
/// path-loss model: `distance = 10^((tx_power - rssi) / (10 * n))`.
///
/// `path_loss_exponent` values that are non-finite or at/below zero fall back
/// to free space (2.0).
pub fn rssi_to_distance_m(rssi_dbm: i32, tx_power_dbm: i32, path_loss_exponent: f64) -> f64 {
    let n = if !path_loss_exponent.is_finite() || path_loss_exponent <= 0.0 {
        2.0
    } else {
        path_loss_exponent
    };
    // Subtract in f64 to avoid i32 overflow when the two dBm values are at
    // opposite extremes of the i32 range (e.g. i32::MIN and i32::MAX).
    let delta = f64::from(tx_power_dbm) - f64::from(rssi_dbm);
    let ratio = delta / (10.0 * n);
    10f64.powf(ratio)
}

/// Estimate altitude in meters from atmospheric pressure using the hypsometric
/// formula (sea-level reference). Returns `NaN` for non-physical pressures.
pub fn altitude_from_pressure_m(pressure_hpa: f64, sea_level_hpa: f64) -> f64 {
    if pressure_hpa <= 0.0 || sea_level_hpa <= 0.0 {
        return f64::NAN;
    }
    44_330.0 * (1.0 - (pressure_hpa / sea_level_hpa).powf(BAROMETRIC_EXPONENT))
}
