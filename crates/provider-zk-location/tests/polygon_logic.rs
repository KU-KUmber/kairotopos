//! Pure-logic tests: quantization, polygon validation, deterministic
//! triangulation, exact point-in-triangle semantics, statement binding,
//! config validation/sanitization and proof wire-format parsing.
//!
//! None of these tests touch the ZK keys or do any proving.

mod common;

use common::*;
use kairotopos_core::types::GeoPoint;
use kairotopos_provider_zk_location::{
    binding_hash, challenge_binding_hash, cross, point_in_triangle, polygon_hash, quantize_polygon,
    signed_area2, triangulate, validate_vk_id, GridPoint, PolygonError, ZkLocationProviderConfig,
    ZkProof, MAX_BASE_CONFIDENCE, MAX_GRID_COORDINATE, MAX_POLYGON_VERTICES, PROOF_SCHEME,
};

fn grid(x: i64, y: i64) -> GridPoint {
    GridPoint { x, y }
}

#[test]
fn quantize_is_deterministic_and_frames_witness() {
    let polygon = square_polygon();
    let a = quantize_polygon(&polygon, 100, 64).expect("square quantizes");
    let b = quantize_polygon(&polygon, 100, 64).expect("square quantizes");
    assert_eq!(a, b, "quantization must be deterministic");
    assert_eq!(a.vertices.len(), 4);
    assert_eq!(a.triangles.len(), 2);
    assert!(a.vertices.iter().all(GridPoint::in_circuit_range));

    let inside = a.quantize(&inside_point()).expect("finite point");
    assert!(inside.in_circuit_range());
    assert!(a.contains_grid(inside));
    assert!(a.contains(&inside_point()));

    let outside = a.quantize(&outside_point()).expect("finite point");
    assert!(!a.contains_grid(outside));
    assert!(!a.contains(&outside_point()));

    // The frame agrees between polygon and witness: the same point quantizes
    // to the same grid point through both paths.
    assert_eq!(a.frame.quantize(&inside_point()), Some(inside));
    // Non-finite / out-of-WGS84 inputs never quantize.
    assert!(a
        .frame
        .quantize(&GeoPoint {
            latitude: f64::NAN,
            longitude: 37.6
        })
        .is_none());
    assert!(a
        .frame
        .quantize(&GeoPoint {
            latitude: 95.0,
            longitude: 37.6
        })
        .is_none());
    // A point far away still quantizes into the (very wide) 32-bit grid at the
    // default centimetre scale, but it is outside the polygon. (Out-of-grid
    // range witnesses are exercised with a fine-grid prover in
    // `zk_location.rs` and by `polygon_overflowing_grid_is_rejected`.)
    let far_point = GeoPoint {
        latitude: 55.75,
        longitude: 100.0,
    };
    let far = a.quantize(&far_point).expect("finite point");
    assert!(far.in_circuit_range());
    assert!(!a.contains(&far_point));
}

#[test]
fn triangulation_covers_polygon_and_is_ccw() {
    let polygons = [
        ("square", square_polygon()),
        ("square-cw", square_polygon_cw()),
        ("l-shape", l_shape_polygon()),
        ("10-gon", regular_polygon(10)),
        ("collinear-midpoint", square_with_collinear_vertex()),
    ];
    for (name, polygon) in polygons {
        let qp = quantize_polygon(&polygon, 100, 64).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            qp.triangles.len(),
            qp.vertices.len() - 2,
            "{name}: ear clipping must yield n-2 triangles"
        );

        let mut total_twice_area: i128 = 0;
        for tri in &qp.triangles {
            let twice_area = cross(tri[0], tri[1], tri[2]);
            assert!(
                twice_area > 0,
                "{name}: every triangle must be CCW and non-degenerate"
            );
            total_twice_area += twice_area;
            // Every triangle vertex is a polygon vertex.
            for v in tri {
                assert!(
                    qp.vertices.contains(v),
                    "{name}: triangle vertex must be a polygon vertex"
                );
            }
            // The centroid of each triangle is inside the polygon.
            let centroid = grid(
                (tri[0].x + tri[1].x + tri[2].x) / 3,
                (tri[0].y + tri[1].y + tri[2].y) / 3,
            );
            assert!(
                qp.contains_grid(centroid),
                "{name}: triangle centroid must be classified inside"
            );
        }
        assert_eq!(
            total_twice_area,
            signed_area2(&qp.vertices).abs(),
            "{name}: triangle area must sum to the polygon area"
        );

        // Deterministic: re-quantizing and re-triangulating gives identical output.
        let again = quantize_polygon(&polygon, 100, 64).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            qp, again,
            "{name}: quantization/triangulation must be deterministic"
        );
        assert_eq!(
            triangulate(&qp.vertices).expect("triangulate"),
            qp.triangles
        );
        // Reversing the input (CW) is normalized to the same CCW triangles.
        let mut reversed = qp.vertices.clone();
        reversed.reverse();
        assert_eq!(triangulate(&reversed).expect("triangulate"), qp.triangles);
    }
}

#[test]
fn concave_l_shape_membership_matches_geometry() {
    let polygon = l_shape_polygon();
    let qp = quantize_polygon(&polygon, 100, 64).expect("L-shape quantizes");
    assert_eq!(qp.triangles.len(), 4);

    // Inside the left arm.
    let arm = GeoPoint {
        latitude: 55.7550,
        longitude: 37.6120,
    };
    assert!(qp.contains(&arm), "left arm must be inside");
    // Inside the bottom bar.
    let bar = GeoPoint {
        latitude: 55.7510,
        longitude: 37.6180,
    };
    assert!(qp.contains(&bar), "bottom bar must be inside");
    // In the notch: inside the bounding box but outside the L.
    let notch = GeoPoint {
        latitude: 55.7550,
        longitude: 37.6180,
    };
    assert!(!qp.contains(&notch), "notch must be outside");
    // Far outside.
    assert!(!qp.contains(&outside_point()));
}

#[test]
fn collinear_vertices_are_skipped_not_treated_as_ears() {
    let polygon = square_with_collinear_vertex();
    let qp = quantize_polygon(&polygon, 100, 64).expect("collinear midpoint is valid");
    assert_eq!(qp.vertices.len(), 5, "all five vertices are kept");
    assert_eq!(qp.triangles.len(), 3, "n-2 = 3 triangles");
    let area: i128 = qp
        .triangles
        .iter()
        .map(|tri| cross(tri[0], tri[1], tri[2]))
        .sum();
    assert_eq!(area, signed_area2(&qp.vertices).abs());
    assert!(qp.contains(&inside_point()));
    assert!(!qp.contains(&outside_point()));
    // The midpoint vertex itself lies on the boundary and is classified inside.
    let midpoint = GeoPoint {
        latitude: 55.7500,
        longitude: 37.6150,
    };
    assert!(qp.contains(&midpoint));
}

#[test]
fn point_in_triangle_and_on_edge_semantics() {
    let a = grid(0, 0);
    let b = grid(10, 0);
    let c = grid(0, 10);
    // CCW triangle (a, b, c): inside / on boundary / outside.
    assert!(point_in_triangle(grid(1, 1), a, b, c));
    assert!(
        point_in_triangle(grid(5, 0), a, b, c),
        "on edge AB counts as inside"
    );
    assert!(
        point_in_triangle(grid(5, 5), a, b, c),
        "on hypotenuse counts as inside"
    );
    assert!(
        point_in_triangle(grid(0, 0), a, b, c),
        "vertex counts as inside"
    );
    assert!(!point_in_triangle(grid(6, 6), a, b, c));
    assert!(!point_in_triangle(grid(0, 11), a, b, c));
    assert!(!point_in_triangle(grid(-1, 0), a, b, c));
    // Orientation-agnostic: clockwise (a, c, b) gives the same answers.
    assert!(point_in_triangle(grid(1, 1), a, c, b));
    assert!(point_in_triangle(grid(5, 0), a, c, b));
    assert!(!point_in_triangle(grid(6, 6), a, c, b));
    // Degenerate triangles never contain a point.
    assert!(!point_in_triangle(grid(1, 0), a, b, grid(2, 0)));
    // Cross product sign: positive for a left turn.
    assert!(cross(a, b, c) > 0);
    assert!(cross(a, c, b) < 0);
    assert_eq!(cross(a, b, grid(5, 0)), 0);
}

#[test]
fn validation_rejects_bad_polygons() {
    // Too few vertices.
    assert_eq!(
        quantize_polygon(&square_polygon()[..2], 100, 64),
        Err(PolygonError::TooFewVertices { count: 2 })
    );
    // Over the hard circuit cap and over a tighter configured cap.
    let over = regular_polygon(MAX_POLYGON_VERTICES + 1);
    assert_eq!(
        quantize_polygon(&over, 100, 64),
        Err(PolygonError::TooManyVertices { count: 65, max: 64 })
    );
    let nine = regular_polygon(9);
    assert_eq!(
        quantize_polygon(&nine, 100, 8),
        Err(PolygonError::TooManyVertices { count: 9, max: 8 })
    );
    assert!(quantize_polygon(&nine, 100, 64).is_ok());
    // Self-intersecting bowtie.
    assert_eq!(
        quantize_polygon(&bowtie_polygon(), 100, 64),
        Err(PolygonError::SelfIntersecting)
    );
    // Zero-area (collinear) polygon.
    assert_eq!(
        quantize_polygon(&collinear_polygon(), 100, 64),
        Err(PolygonError::Degenerate)
    );
    // A spike that folds back over its previous edge is not simple.
    let spike = vec![
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6100,
        },
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6200,
        },
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6150,
        },
        GeoPoint {
            latitude: 55.7600,
            longitude: 37.6150,
        },
    ];
    assert_eq!(
        quantize_polygon(&spike, 100, 64),
        Err(PolygonError::SelfIntersecting)
    );
    // Duplicate vertex.
    let mut dup = square_polygon();
    dup.push(dup[1]);
    assert!(matches!(
        quantize_polygon(&dup, 100, 64),
        Err(PolygonError::DuplicateVertex { .. })
    ));
    // Non-finite and out-of-bounds coordinates.
    let mut nan = square_polygon();
    nan[1].latitude = f64::NAN;
    assert_eq!(
        quantize_polygon(&nan, 100, 64),
        Err(PolygonError::NonFiniteCoordinate { index: 1 })
    );
    let mut out = square_polygon();
    out[2].latitude = 91.0;
    assert_eq!(
        quantize_polygon(&out, 100, 64),
        Err(PolygonError::OutOfBounds { index: 2 })
    );
    // Zero scale.
    assert_eq!(
        quantize_polygon(&square_polygon(), 0, 64),
        Err(PolygonError::InvalidScale)
    );
    // Degenerate triangles are rejected directly as well.
    assert_eq!(
        triangulate(&[grid(0, 0), grid(1, 0), grid(2, 0)]),
        Err(PolygonError::Degenerate)
    );
}

#[test]
fn polygon_overflowing_grid_is_rejected() {
    // A 4° x 0.01° rectangle at a 10,000 units/metre grid spans ~4.45e9 grid
    // units, which does not fit the circuit's 32-bit coordinate range.
    let big = vec![
        GeoPoint {
            latitude: 55.75,
            longitude: 37.61,
        },
        GeoPoint {
            latitude: 55.75,
            longitude: 37.62,
        },
        GeoPoint {
            latitude: 59.75,
            longitude: 37.62,
        },
        GeoPoint {
            latitude: 59.75,
            longitude: 37.61,
        },
    ];
    assert!(matches!(
        quantize_polygon(&big, 10_000, 64),
        Err(PolygonError::CoordinateOverflow { .. })
    ));
    // At the default centimetre grid the same polygon fits (but is just a
    // valid, very tall polygon).
    assert!(quantize_polygon(&big, 100, 64).is_ok());
    assert!(MAX_GRID_COORDINATE == i64::from(u32::MAX));
}

#[test]
fn binding_hash_binds_nonce_challenge_id_and_issued_at() {
    let base = binding_hash("nonce-a", "challenge-1", 1_000);
    assert_eq!(base, binding_hash("nonce-a", "challenge-1", 1_000));
    assert_ne!(base, binding_hash("nonce-b", "challenge-1", 1_000));
    assert_ne!(base, binding_hash("nonce-a", "challenge-2", 1_000));
    assert_ne!(base, binding_hash("nonce-a", "challenge-1", 1_001));
    // Length prefixes prevent concatenation ambiguity.
    assert_ne!(binding_hash("ab", "c", 1), binding_hash("a", "bc", 1));
    // The challenge helper hashes exactly (nonce, id, issued_at).
    let challenge = default_challenge();
    assert_eq!(
        challenge_binding_hash(&challenge),
        binding_hash(&challenge.nonce, &challenge.id, challenge.issued_at)
    );
}

#[test]
fn polygon_hash_binds_vertices_order_and_scale() {
    let polygon = square_polygon();
    let base = polygon_hash(&polygon, 100);
    assert_eq!(base, polygon_hash(&square_polygon(), 100));
    // Any vertex change (even sub-grid) changes the commitment.
    let mut tampered = square_polygon();
    tampered[2].latitude += 1.0e-9;
    assert_ne!(base, polygon_hash(&tampered, 100));
    // Scale, order and vertex count are bound.
    assert_ne!(base, polygon_hash(&polygon, 10_000));
    let mut reordered = polygon.clone();
    reordered.reverse();
    assert_ne!(base, polygon_hash(&reordered, 100));
    let mut extended = polygon.clone();
    extended.push(inside_point());
    assert_ne!(base, polygon_hash(&extended, 100));
    // Different polygons hash differently.
    assert_ne!(base, polygon_hash(&l_shape_polygon(), 100));
}

#[test]
fn config_defaults_validate_and_sanitize() {
    let defaults = ZkLocationProviderConfig::default();
    defaults.validate().expect("defaults are valid");
    assert_eq!(defaults.base_confidence, MAX_BASE_CONFIDENCE);
    assert!(
        defaults.base_confidence <= 0.45,
        "self-asserted witness must stay below the 0.5 default threshold"
    );
    assert!(defaults.base_confidence < 0.5);
    assert_eq!(defaults.coordinate_scale, 100);
    assert_eq!(defaults.max_polygon_vertices, 64);
    assert_eq!(defaults.vk_id, "zk-loc-v1");
    assert_eq!(defaults.prover_threads, 1);
    assert_eq!(defaults.max_horizontal_accuracy_m, 50.0);
    assert_eq!(
        defaults.sanitized().base_confidence,
        defaults.base_confidence
    );

    // Invalid fields are rejected by validate().
    let mut bad = defaults.clone();
    bad.base_confidence = 0.46;
    assert!(bad.validate().is_err());
    bad.base_confidence = 0.9;
    assert!(bad.validate().is_err());
    bad.base_confidence = f64::NAN;
    assert!(bad.validate().is_err());

    let mut bad = defaults.clone();
    bad.coordinate_scale = 0;
    assert!(bad.validate().is_err());
    bad = defaults.clone();
    bad.max_polygon_vertices = 2;
    assert!(bad.validate().is_err());
    bad.max_polygon_vertices = 65;
    assert!(bad.validate().is_err());
    bad = defaults.clone();
    bad.vk_id = String::new();
    assert!(bad.validate().is_err());
    assert!(validate_vk_id("bad id!").is_err());
    assert!(validate_vk_id(&"x".repeat(65)).is_err());
    assert!(validate_vk_id("zk-loc-v1").is_ok());
    bad = defaults.clone();
    bad.prover_threads = 0;
    assert!(bad.validate().is_err());
    bad = defaults.clone();
    bad.max_horizontal_accuracy_m = 0.0;
    assert!(bad.validate().is_err());
    bad.max_horizontal_accuracy_m = f64::NAN;
    assert!(bad.validate().is_err());

    // A valid non-default config round-trips through sanitized().
    let custom = ZkLocationProviderConfig {
        coordinate_scale: 10_000,
        max_polygon_vertices: 32,
        base_confidence: 0.3,
        vk_id: "zk-loc-custom".to_string(),
        prover_threads: 2,
        max_horizontal_accuracy_m: 20.0,
    };
    custom.validate().expect("custom config is valid");
    let sanitized = custom.sanitized();
    assert_eq!(sanitized.coordinate_scale, custom.coordinate_scale);
    assert_eq!(sanitized.max_polygon_vertices, custom.max_polygon_vertices);
    assert_eq!(sanitized.base_confidence, custom.base_confidence);
    assert_eq!(sanitized.vk_id, custom.vk_id);
    assert_eq!(sanitized.prover_threads, custom.prover_threads);
    assert_eq!(
        sanitized.max_horizontal_accuracy_m,
        custom.max_horizontal_accuracy_m
    );

    // sanitized() clamps/replaces every bad field and never yields > 0.45.
    let wild = ZkLocationProviderConfig {
        coordinate_scale: 0,
        max_polygon_vertices: 1000,
        base_confidence: 0.9,
        vk_id: "no spaces allowed".to_string(),
        prover_threads: 0,
        max_horizontal_accuracy_m: -1.0,
    };
    let safe = wild.sanitized();
    assert_eq!(safe.coordinate_scale, 100);
    assert_eq!(safe.max_polygon_vertices, 64);
    assert_eq!(safe.base_confidence, MAX_BASE_CONFIDENCE);
    assert_eq!(safe.vk_id, "zk-loc-v1");
    assert_eq!(safe.prover_threads, 1);
    assert_eq!(safe.max_horizontal_accuracy_m, 50.0);
    let nan_conf = ZkLocationProviderConfig {
        base_confidence: f64::NAN,
        ..defaults.clone()
    };
    assert_eq!(nan_conf.sanitized().base_confidence, MAX_BASE_CONFIDENCE);
    let negative_conf = ZkLocationProviderConfig {
        base_confidence: -5.0,
        ..defaults.clone()
    };
    assert_eq!(negative_conf.sanitized().base_confidence, 0.0);
}

#[test]
fn proof_raw_wire_format_roundtrips_and_rejects_malformed() {
    let proof = ZkProof {
        proof_bytes: vec![1, 2, 3, 4, 250, 255],
        vk_id: "zk-loc-v1".to_string(),
        nonce_hash: vec![0xab; 32],
        polygon_hash: vec![0xcd; 32],
    };
    let raw = proof.to_raw();
    assert_eq!(
        raw.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["nonce_hash", "polygon_hash", "proof", "scheme", "vk_id"]
    );
    assert_eq!(raw["scheme"], PROOF_SCHEME);
    assert_eq!(ZkProof::from_raw(&raw).expect("roundtrip"), proof);

    // Missing fields are rejected.
    for key in ["scheme", "proof", "vk_id", "nonce_hash", "polygon_hash"] {
        let mut broken = raw.clone();
        broken.remove(key);
        assert!(
            ZkProof::from_raw(&broken).is_err(),
            "missing {key} must be rejected"
        );
    }
    // Wrong scheme.
    let mut wrong_scheme = raw.clone();
    wrong_scheme.insert("scheme".to_string(), serde_json::json!("groth16-bn254"));
    assert!(ZkProof::from_raw(&wrong_scheme).is_err());
    // Invalid base64.
    let mut bad_proof = raw.clone();
    bad_proof.insert("proof".to_string(), serde_json::json!("!!!not-base64!!!"));
    assert!(ZkProof::from_raw(&bad_proof).is_err());
    // Invalid / short / non-hex hashes.
    for field in ["nonce_hash", "polygon_hash"] {
        for value in [
            "zz",
            "abc",
            "00",
            "00".repeat(31).as_str(),
            "00".repeat(33).as_str(),
        ] {
            let mut broken = raw.clone();
            broken.insert(field.to_string(), serde_json::json!(value));
            assert!(
                ZkProof::from_raw(&broken).is_err(),
                "{field}={value:?} must be rejected"
            );
        }
    }
    // Wrong JSON type.
    let mut wrong_type = raw.clone();
    wrong_type.insert("proof".to_string(), serde_json::json!(17));
    assert!(ZkProof::from_raw(&wrong_type).is_err());
}
