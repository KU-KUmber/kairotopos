use kairotopos_core::types::GeoPoint;
use kairotopos_geo::{
    altitude_from_pressure_m, haversine_m, point_in_polygon, point_in_radius, rssi_to_distance_m,
    speed_mps,
};

fn p(latitude: f64, longitude: f64) -> GeoPoint {
    GeoPoint {
        latitude,
        longitude,
    }
}

fn approx(a: f64, b: f64, tol: f64) {
    assert!(
        (a - b).abs() <= tol,
        "expected {a} to be within {tol} of {b}"
    );
}

#[test]
fn haversine_self_distance_is_zero() {
    approx(haversine_m(&p(10.0, 20.0), &p(10.0, 20.0)), 0.0, 1e-6);
}

#[test]
fn haversine_one_degree_longitude_at_equator() {
    // One degree of longitude at the equator is ~111.19 km.
    approx(haversine_m(&p(0.0, 0.0), &p(0.0, 1.0)), 111_195.0, 200.0);
}

#[test]
fn haversine_antipodal_is_finite_half_circumference() {
    // Antipodal points are exactly half the Earth's circumference apart; the
    // result must stay finite (no NaN from an out-of-domain asin argument).
    let dist = haversine_m(&p(10.0, 20.0), &p(-10.0, -160.0));
    assert!(dist.is_finite());
    approx(dist, std::f64::consts::PI * 6_371_000.0, 1.0);
}

#[test]
fn radius_geofence_accepts_inside_rejects_outside() {
    let center = p(0.0, 0.0);
    assert!(point_in_radius(&p(0.0001, 0.0), &center, 100.0));
    // 0.01 deg ≈ 1111 m, clearly outside a 100 m radius.
    assert!(!point_in_radius(&p(0.01, 0.0), &center, 100.0));
}

#[test]
fn polygon_square_inside_and_outside() {
    let square = [p(0.0, 0.0), p(0.0, 1.0), p(1.0, 1.0), p(1.0, 0.0)];
    assert!(point_in_polygon(&p(0.5, 0.5), &square));
    assert!(!point_in_polygon(&p(1.5, 0.5), &square));
}

#[test]
fn concave_polygon_notch_is_outside() {
    // L-shaped polygon with a notch in the top-right quadrant.
    let l_shape = [
        p(0.0, 0.0),
        p(0.0, 2.0),
        p(1.0, 2.0),
        p(1.0, 1.0),
        p(2.0, 1.0),
        p(2.0, 0.0),
    ];
    // Inside the lower-left arm.
    assert!(point_in_polygon(&p(0.5, 0.5), &l_shape));
    // In the notch (inside the bounding box, outside the polygon).
    assert!(!point_in_polygon(&p(1.5, 1.5), &l_shape));
}

#[test]
fn polygon_requires_at_least_three_vertices() {
    assert!(!point_in_polygon(&p(0.0, 0.0), &[p(0.0, 0.0), p(1.0, 1.0)]));
}

#[test]
fn speed_uses_haversine_over_time() {
    // ~111.19 m over 1 second ≈ 111.19 m/s.
    let a = p(0.0, 0.0);
    let b = p(0.0, 0.001);
    let speed = speed_mps(&a, 0, &b, 1000).expect("positive time delta");
    approx(speed, 111.195, 1.0);
}

#[test]
fn speed_returns_none_for_non_positive_delta() {
    let a = p(0.0, 0.0);
    assert!(speed_mps(&a, 1000, &a, 1000).is_none());
    assert!(speed_mps(&a, 1000, &a, 500).is_none());
}

#[test]
fn rssi_distance_matches_path_loss_model() {
    // Equal RSSI and tx power => 1 meter.
    approx(rssi_to_distance_m(-59, -59, 2.0), 1.0, 1e-9);
    // 20 dB below tx power at n=2 => 10 meters.
    approx(rssi_to_distance_m(-79, -59, 2.0), 10.0, 1e-6);
}

#[test]
fn rssi_distance_falls_back_to_free_space_for_bad_exponent() {
    approx(
        rssi_to_distance_m(-79, -59, 0.0),
        rssi_to_distance_m(-79, -59, 2.0),
        1e-9,
    );
}

#[test]
fn rssi_distance_falls_back_for_non_finite_exponent() {
    approx(
        rssi_to_distance_m(-79, -59, f64::NAN),
        rssi_to_distance_m(-79, -59, 2.0),
        1e-9,
    );
    approx(
        rssi_to_distance_m(-79, -59, f64::INFINITY),
        rssi_to_distance_m(-79, -59, 2.0),
        1e-9,
    );
}

#[test]
fn rssi_distance_handles_extreme_i32_values_without_overflow() {
    // `i32::MIN - i32::MAX` overflows the i32 subtraction; computing the delta
    // in f64 avoids the overflow. The result is astronomically large
    // (10^(~2^31/20) → +inf), but the call must not panic and must not produce
    // NaN or a negative value from a wrapped subtraction.
    let distance = rssi_to_distance_m(i32::MIN, i32::MAX, 2.0);
    assert!(distance.is_sign_positive());
    assert!(!distance.is_nan());
}

#[test]
fn altitude_is_zero_at_sea_level_pressure() {
    approx(altitude_from_pressure_m(1013.25, 1013.25), 0.0, 1e-6);
}

#[test]
fn altitude_rises_as_pressure_drops() {
    let low = altitude_from_pressure_m(900.0, 1013.25);
    let high = altitude_from_pressure_m(500.0, 1013.25);
    assert!(low > 0.0);
    assert!(high > low);
}

#[test]
fn altitude_rejects_non_physical_pressure() {
    assert!(altitude_from_pressure_m(0.0, 1013.25).is_nan());
    assert!(altitude_from_pressure_m(1013.25, 0.0).is_nan());
}
