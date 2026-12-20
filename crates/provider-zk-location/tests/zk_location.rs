//! End-to-end tests of the zk-location provider, proof layer and server-side
//! verifier. Covers the named cases from `docs/ZK-LOCATION.md` §7.2 and the
//! fail-closed / confidence-cap rules of the provider framework.

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use common::*;
use kairotopos_core::policy::{Policy, PolicyEngine, Rule};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    EvidenceKind, GeoHint, GeoPoint, PresenceChallenge, PresenceDecision, PresenceEvidence,
};
use kairotopos_core::Result;
use kairotopos_provider_zk_location::*;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_json::Value;

// The confidence cap is a hard requirement, not a tunable: a self-declared
// witness must never reach the policy engine's default 0.5 threshold alone.
const _: () = assert!(MAX_BASE_CONFIDENCE <= 0.45);

/// Read the machine-readable rejection reason from an evidence's `raw` map.
fn rejection_reason(evidence: &PresenceEvidence) -> Option<&str> {
    evidence
        .raw
        .as_ref()
        .and_then(|raw| raw.get("rejection_reason"))
        .and_then(Value::as_str)
}

/// Prove with the shared fixture prover and the challenge's binding hash.
fn prove_for(challenge: &PresenceChallenge, point: &GeoPoint, polygon: &[GeoPoint]) -> ZkProof {
    let hash = challenge_binding_hash(challenge);
    fixture()
        .prover
        .prove(point, polygon, &hash)
        .expect("honest point inside a valid polygon must be provable")
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

// ---------------------------------------------------------------------------
// Named §7.2 cases: proof layer
// ---------------------------------------------------------------------------

#[test]
fn honest_proof_verifies_for_point_inside_polygon() {
    let f = fixture();
    let polygon = square_polygon();
    let challenge = default_challenge();
    let hash = challenge_binding_hash(&challenge);

    let proof = f
        .prover
        .prove(&inside_point(), &polygon, &hash)
        .expect("honest witness must be provable");

    assert_eq!(proof.vk_id, f.vk_id);
    assert_eq!(
        proof.nonce_hash, hash,
        "proof must carry the challenge binding hash"
    );
    assert_eq!(
        proof.polygon_hash,
        polygon_hash(&polygon, f.params.coordinate_scale),
        "proof must carry the polygon commitment"
    );
    assert!(!proof.proof_bytes.is_empty());
    assert!(
        proof.proof_bytes.len() <= 256,
        "a compressed Groth16 proof is ~192 bytes, got {}",
        proof.proof_bytes.len()
    );

    assert!(
        f.verifier.verify_proof(&proof, &polygon, &hash),
        "honest proof must verify against the public polygon + binding hash"
    );
    assert!(
        f.verifier.verify_challenge_proof(&proof, &challenge),
        "verifier must rebuild the binding hash from the challenge itself"
    );
    // Sanity: the pure predicate agrees that the witness is inside.
    let qp = quantize_polygon(&polygon, 100, 64).expect("quantize");
    assert!(qp.contains(&inside_point()));
}

#[test]
fn outside_point_proof_is_rejected() {
    let f = fixture();
    let polygon = square_polygon();
    let challenge = default_challenge();
    let hash = challenge_binding_hash(&challenge);

    // The circuit is unsatisfiable for an outside witness: proving fails
    // closed and no fake proof is produced.
    let err = f
        .prover
        .prove(&outside_point(), &polygon, &hash)
        .expect_err("outside point must not be provable");
    assert!(
        err.to_string().contains("outside"),
        "error should explain the rejection, got: {err}"
    );
    // A point just one grid unit south of the bottom edge is outside as well
    // (edge points are inside; strictly-beyond points are not).
    let just_outside = GeoPoint {
        latitude: 55.7500 - 0.0001,
        longitude: 37.6150,
    };
    assert!(f.prover.prove(&just_outside, &polygon, &hash).is_err());

    // Even a valid proof made for an inside point does not verify when the
    // polygon is moved so that the point lies outside it.
    let proof = prove_for(&challenge, &inside_point(), &polygon);
    let moved: Vec<GeoPoint> = square_polygon()
        .into_iter()
        .map(|p| GeoPoint {
            latitude: p.latitude,
            longitude: p.longitude + 0.05,
        })
        .collect();
    assert!(!f.verifier.verify_proof(&proof, &moved, &hash));
    assert!(!f
        .verifier
        .verify_challenge_proof(&proof, &challenge_with_polygon(Some(moved))));
}

#[test]
fn forged_proof_is_rejected() {
    let f = fixture();
    let polygon = square_polygon();
    let challenge = default_challenge();
    let hash = challenge_binding_hash(&challenge);
    let proof = prove_for(&challenge, &inside_point(), &polygon);
    assert!(f.verifier.verify_proof(&proof, &polygon, &hash));

    // Flip a bit in the first, middle and last byte of the proof.
    let len = proof.proof_bytes.len();
    for pos in [0, len / 2, len - 1] {
        let mut forged = proof.clone();
        forged.proof_bytes[pos] ^= 0x01;
        assert!(
            !f.verifier.verify_proof(&forged, &polygon, &hash),
            "bit flip at byte {pos} must be rejected"
        );
    }
    // Truncated, empty and trailing-garbage encodings are rejected (no panic).
    let mut truncated = proof.clone();
    truncated.proof_bytes.pop();
    assert!(!f.verifier.verify_proof(&truncated, &polygon, &hash));
    let mut empty = proof.clone();
    empty.proof_bytes.clear();
    assert!(!f.verifier.verify_proof(&empty, &polygon, &hash));
    let mut trailing = proof.clone();
    trailing.proof_bytes.push(0);
    assert!(!f.verifier.verify_proof(&trailing, &polygon, &hash));
    let mut random = proof.clone();
    random.proof_bytes = vec![0x42; 192];
    assert!(!f.verifier.verify_proof(&random, &polygon, &hash));

    // A proof whose vk_id does not match the pinned key is rejected.
    let mut wrong_vk = proof.clone();
    wrong_vk.vk_id = "zk-loc-v2".to_string();
    assert!(!f.verifier.verify_proof(&wrong_vk, &polygon, &hash));

    // Tampering with the proof inside the emitted evidence is caught by the
    // server-side evidence verifier as well.
    let provider = provider_for(MockSource::new(inside_point()));
    let evidence = provider.verify(&challenge).expect("verify");
    assert!(f.verifier.verify_evidence(&evidence, &challenge));
    let mut forged_evidence = evidence.clone();
    let raw = forged_evidence.raw.as_mut().expect("raw");
    let proof_b64 = raw.get("proof").and_then(|v| v.as_str()).expect("proof");
    let mut bytes = base64_decode(proof_b64);
    bytes[0] ^= 0x80;
    raw.insert(
        "proof".to_string(),
        serde_json::json!(base64_encode(&bytes)),
    );
    assert!(!f.verifier.verify_evidence(&forged_evidence, &challenge));
}

#[test]
fn replay_with_different_nonce_is_rejected() {
    let f = fixture();
    let polygon = square_polygon();
    let challenge_a = default_challenge();
    let hash_a = challenge_binding_hash(&challenge_a);
    let proof_a = prove_for(&challenge_a, &inside_point(), &polygon);
    assert!(f.verifier.verify_challenge_proof(&proof_a, &challenge_a));

    // Same polygon, different nonce ⇒ different binding hash ⇒ rejected.
    let mut challenge_b = challenge_a.clone();
    challenge_b.nonce = "nonce-other-challenge".to_string();
    let hash_b = challenge_binding_hash(&challenge_b);
    assert_ne!(hash_a, hash_b);
    assert!(!f.verifier.verify_proof(&proof_a, &polygon, &hash_b));
    assert!(!f.verifier.verify_challenge_proof(&proof_a, &challenge_b));

    // Strong binding: an attacker who rewrites proof.nonce_hash to the new
    // challenge's hash still fails, because H is a *public input of the
    // circuit*, not merely a field compared outside it.
    let mut rebound = proof_a.clone();
    rebound.nonce_hash = hash_b.to_vec();
    assert!(
        !f.verifier.verify_proof(&rebound, &polygon, &hash_b),
        "re-bound nonce hash must still fail the pairing check"
    );
    assert!(!f.verifier.verify_challenge_proof(&rebound, &challenge_b));

    // Changing the challenge id or issued_at alone also breaks the binding.
    let mut challenge_id = challenge_a.clone();
    challenge_id.id = "challenge-zk-99".to_string();
    assert!(!f.verifier.verify_challenge_proof(&proof_a, &challenge_id));
    let mut challenge_issued = challenge_a.clone();
    challenge_issued.issued_at += 1;
    assert!(!f
        .verifier
        .verify_challenge_proof(&proof_a, &challenge_issued));

    // Evidence-level replay: evidence for challenge A is not accepted for B.
    let provider = provider_for(MockSource::new(inside_point()));
    let evidence = provider.verify(&challenge_a).expect("verify");
    assert!(f.verifier.verify_evidence(&evidence, &challenge_a));
    assert!(!f.verifier.verify_evidence(&evidence, &challenge_b));
    assert!(!f.verifier.verify_evidence(&evidence, &challenge_issued));
}

#[test]
fn tampered_polygon_is_rejected() {
    let f = fixture();
    let polygon = square_polygon();
    let challenge = default_challenge();
    let hash = challenge_binding_hash(&challenge);
    let proof = prove_for(&challenge, &inside_point(), &polygon);
    assert!(f.verifier.verify_proof(&proof, &polygon, &hash));

    // (a) Move one vertex by ~100 m: the verifier re-quantizes and re-triangulates
    // the polygon it is given, so the proof no longer matches its statement.
    let mut tampered = polygon.clone();
    tampered[2].latitude += 0.001;
    assert!(!f.verifier.verify_proof(&proof, &tampered, &hash));

    // (b) An attacker also rewrites the polygon commitment in the proof to the
    // tampered polygon's hash — the circuit's public triangle table still
    // differs, so the proof is rejected.
    let mut adapted = proof.clone();
    adapted.polygon_hash = polygon_hash(&tampered, f.params.coordinate_scale).to_vec();
    assert!(
        !f.verifier.verify_proof(&adapted, &tampered, &hash),
        "proof must not verify for a polygon with a different triangle table"
    );

    // (c) Even a sub-grid tamper (same quantized table) is rejected while the
    // raw polygon commitment still names the original polygon.
    let mut sub_grid = polygon.clone();
    sub_grid[0].latitude += 1.0e-9;
    assert!(!f.verifier.verify_proof(&proof, &sub_grid, &hash));

    // (d) A completely different (larger) polygon that still contains the
    // witness point is rejected too: the proof is bound to the polygon.
    let larger = vec![
        GeoPoint {
            latitude: 55.7400,
            longitude: 37.6000,
        },
        GeoPoint {
            latitude: 55.7400,
            longitude: 37.6300,
        },
        GeoPoint {
            latitude: 55.7700,
            longitude: 37.6300,
        },
        GeoPoint {
            latitude: 55.7700,
            longitude: 37.6000,
        },
    ];
    assert!(quantize_polygon(&larger, 100, 64)
        .unwrap()
        .contains(&inside_point()));
    let mut adapted_larger = proof.clone();
    adapted_larger.polygon_hash = polygon_hash(&larger, f.params.coordinate_scale).to_vec();
    assert!(!f.verifier.verify_proof(&adapted_larger, &larger, &hash));

    // Reordered vertices describe the same shape but a different table/commitment.
    let mut reordered = polygon.clone();
    reordered.swap(0, 1);
    assert!(!f.verifier.verify_proof(&proof, &reordered, &hash));
}

#[test]
fn point_on_edge_classified_inside() {
    let f = fixture();
    let polygon = square_polygon();
    let challenge = default_challenge();
    let hash = challenge_binding_hash(&challenge);
    let qp = quantize_polygon(&polygon, 100, 64).expect("quantize");

    // Midpoints of two edges, plus two vertices: all exactly on the boundary.
    let boundary = [
        (
            "bottom edge midpoint",
            GeoPoint {
                latitude: 55.7500,
                longitude: 37.6150,
            },
        ),
        (
            "right edge midpoint",
            GeoPoint {
                latitude: 55.7550,
                longitude: 37.6200,
            },
        ),
        (
            "top-left vertex",
            GeoPoint {
                latitude: 55.7600,
                longitude: 37.6100,
            },
        ),
        (
            "bottom-right vertex",
            GeoPoint {
                latitude: 55.7500,
                longitude: 37.6200,
            },
        ),
    ];
    for (name, point) in boundary {
        let grid = qp.quantize(&point).expect("finite boundary point");
        assert!(grid.in_circuit_range(), "{name}: grid range");
        assert!(
            qp.contains_grid(grid),
            "{name}: boundary points must be classified inside"
        );

        let proof = f
            .prover
            .prove(&point, &polygon, &hash)
            .unwrap_or_else(|e| panic!("{name}: on-edge witness must be provable: {e}"));
        assert!(
            f.verifier.verify_challenge_proof(&proof, &challenge),
            "{name}: on-edge proof must verify"
        );
    }

    // A point strictly outside the edge is not classified inside.
    let outside = GeoPoint {
        latitude: 55.7500 - 0.0001,
        longitude: 37.6150,
    };
    assert!(!qp.contains(&outside));
}

#[test]
fn degenerate_polygon_rejected_fail_closed() {
    let f = fixture();
    let provider = provider_for(MockSource::new(inside_point()));
    let challenge = challenge_with_polygon(Some(collinear_polygon()));
    let hash = challenge_binding_hash(&challenge);

    // Pure validation names the defect.
    assert_eq!(
        quantize_polygon(&collinear_polygon(), 100, 64),
        Err(PolygonError::Degenerate)
    );

    // Provider: fail closed, no proof, no anti-spoof signal, but a rejection
    // reason is recorded.
    let evidence = provider.verify(&challenge).expect("rejection is Ok(0.0)");
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(rejection_reason(&evidence), Some("invalid_polygon"));
    assert!(evidence.anti_spoof.is_none());
    assert_eq!(evidence.kind, EvidenceKind::ZkLocation);
    assert!(!f.verifier.verify_evidence(&evidence, &challenge));

    // Prover: refuses to prove for a degenerate polygon.
    assert!(f
        .prover
        .prove(&inside_point(), &collinear_polygon(), &hash)
        .is_err());

    // Duplicate vertices are degenerate too.
    let mut dup = square_polygon();
    dup.push(dup[1]);
    assert!(matches!(
        quantize_polygon(&dup, 100, 64),
        Err(PolygonError::DuplicateVertex { .. })
    ));
    let dup_challenge = challenge_with_polygon(Some(dup.clone()));
    assert_eq!(
        provider.verify(&dup_challenge).expect("verify").confidence,
        0.0
    );
    assert!(f.prover.prove(&inside_point(), &dup, &hash).is_err());
}

#[test]
fn self_intersecting_polygon_rejected() {
    let f = fixture();
    let provider = provider_for(MockSource::new(inside_point()));
    let challenge = challenge_with_polygon(Some(bowtie_polygon()));
    let hash = challenge_binding_hash(&challenge);

    assert_eq!(
        quantize_polygon(&bowtie_polygon(), 100, 64),
        Err(PolygonError::SelfIntersecting)
    );
    let evidence = provider.verify(&challenge).expect("rejection is Ok(0.0)");
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(rejection_reason(&evidence), Some("invalid_polygon"));
    assert!(!f.verifier.verify_evidence(&evidence, &challenge));
    assert!(f
        .prover
        .prove(&inside_point(), &bowtie_polygon(), &hash)
        .is_err());
}

#[test]
fn mocked_witness_fails_closed_with_signal() {
    let f = fixture();
    let challenge = default_challenge();
    let witness = ZkLocationWitness {
        point: inside_point(),
        is_mocked: true,
        horizontal_accuracy_m: Some(5.0),
    };
    let provider = provider_for(MockSource::with_witness(witness));

    let evidence = provider.verify(&challenge).expect("rejection is Ok(0.0)");
    assert_eq!(evidence.confidence, 0.0, "mocked witness must fail closed");
    assert!(
        evidence.raw.is_none(),
        "no proof may be emitted for a mocked witness"
    );
    let signal = evidence
        .anti_spoof
        .clone()
        .expect("mock signal must be set");
    assert_eq!(signal.mock_location_detected, Some(true));
    assert_eq!(signal.velocity_anomaly, None);
    assert_eq!(signal.replay_detected, None);
    assert!(!f.verifier.verify_evidence(&evidence, &challenge));

    // Sanity: the same source without the mock flag does produce a proof.
    let honest = provider_for(MockSource::new(inside_point()));
    let ok = honest.verify(&challenge).expect("verify");
    assert!(ok.confidence > 0.0);
    assert!(ok.raw.is_some());
    assert!(ok.anti_spoof.is_none());
}

#[test]
fn missing_polygon_fails_closed() {
    let f = fixture();
    let provider = provider_for(MockSource::new(inside_point()));
    let base = default_challenge();

    let without_geo = PresenceChallenge {
        geo: None,
        ..base.clone()
    };
    let without_polygon = PresenceChallenge {
        geo: Some(GeoHint {
            center: Some(inside_point()),
            radius_meters: Some(250.0),
            polygon: None,
        }),
        ..base.clone()
    };
    let empty_polygon = challenge_with_polygon(Some(Vec::new()));

    for challenge in [&without_geo, &without_polygon, &empty_polygon] {
        let evidence = provider.verify(challenge).expect("rejection is Ok(0.0)");
        assert_eq!(evidence.confidence, 0.0, "missing polygon ⇒ confidence 0.0");
        assert!(evidence.raw.is_none());
        assert!(evidence.anti_spoof.is_none());
        assert!(!f.verifier.verify_evidence(&evidence, challenge));
    }

    // A valid proof for a polygon-carrying challenge is not accepted for a
    // challenge without a polygon either.
    let proof = prove_for(&base, &inside_point(), &square_polygon());
    assert!(!f.verifier.verify_challenge_proof(&proof, &without_polygon));
    assert!(!f.verifier.verify_challenge_proof(&proof, &without_geo));
    assert!(!f
        .verifier
        .verify_evidence(&provider.verify(&base).expect("verify"), &without_polygon));
}

#[test]
fn polygon_over_vertex_cap_rejected() {
    let f = fixture();
    let over = regular_polygon(MAX_POLYGON_VERTICES + 1);
    let challenge = challenge_with_polygon(Some(over.clone()));
    let hash = challenge_binding_hash(&challenge);

    // 65 > 64 circuit cap: rejected by the pure validator, the prover and the
    // provider, with no proof emitted.
    assert_eq!(
        quantize_polygon(&over, 100, 64),
        Err(PolygonError::TooManyVertices { count: 65, max: 64 })
    );
    assert!(f.prover.prove(&inside_point(), &over, &hash).is_err());

    let provider = provider_for(MockSource::new(inside_point()));
    let evidence = provider.verify(&challenge).expect("rejection is Ok(0.0)");
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.raw.is_none());
    assert!(!f.verifier.verify_evidence(&evidence, &challenge));

    // A tighter *configured* cap (8) also rejects a 9-gon while accepting an
    // 8-gon — even though the prover's key could handle 64 vertices.
    let config = ZkLocationProviderConfig {
        max_polygon_vertices: 8,
        ..ZkLocationProviderConfig::default()
    };
    config.validate().expect("cap 8 is a valid config");
    let capped = provider_with_config(
        MockSource::new(GeoPoint {
            latitude: 55.755,
            longitude: 37.615,
        }),
        config,
    );
    assert_eq!(capped.config().max_polygon_vertices, 8);

    let nine = regular_polygon(9);
    let nine_challenge = challenge_with_polygon(Some(nine));
    let evidence = capped.verify(&nine_challenge).expect("verify");
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.raw.is_none());

    let eight = regular_polygon(8);
    let eight_challenge = challenge_with_polygon(Some(eight.clone()));
    let evidence = capped.verify(&eight_challenge).expect("verify");
    assert!(
        evidence.confidence > 0.0,
        "8-gon is within the configured cap"
    );
    assert!(f.verifier.verify_evidence(&evidence, &eight_challenge));
}

// ---------------------------------------------------------------------------
// Circuit vs reference cross-check (property test)
// ---------------------------------------------------------------------------

/// Random star-shaped polygon around a centre: angles strictly increasing
/// (small jitter) and positive radii, so it is simple and may be concave.
fn random_star_polygon(rng: &mut ChaCha20Rng, n: usize) -> Vec<GeoPoint> {
    let cx = 55.755_f64;
    let cy = 37.615_f64;
    let step = std::f64::consts::TAU / n as f64;
    let mut polygon = Vec::with_capacity(n);
    for i in 0..n {
        let jitter = rng.gen_range(-0.3_f64..0.3_f64) * step * 0.5;
        let angle = step * i as f64 + jitter;
        let r = rng.gen_range(0.010_f64..0.032_f64);
        polygon.push(GeoPoint {
            latitude: cx + r * angle.sin(),
            longitude: cy + r * angle.cos() * 1.4,
        });
    }
    polygon
}

/// Whether `p` is within `margin` grid units of any polygon edge (infinite
/// line distance, a conservative superset of segment distance).
fn near_any_edge(qp: &QuantizedPolygon, p: GridPoint, margin: f64) -> bool {
    let n = qp.vertices.len();
    for i in 0..n {
        let a = qp.vertices[i];
        let b = qp.vertices[(i + 1) % n];
        let dx = (b.x - a.x) as f64;
        let dy = (b.y - a.y) as f64;
        let edge_len = (dx * dx + dy * dy).sqrt();
        let distance = (cross(a, b, p) as f64).abs() / edge_len;
        if distance < margin {
            return true;
        }
    }
    false
}

#[test]
fn circuit_agrees_with_geo_point_in_polygon() {
    let f = fixture();
    let mut rng = ChaCha20Rng::seed_from_u64(0x5EED_2026);

    let mut checked = 0_usize;
    let mut inside_checked = 0_usize;
    let mut outside_checked = 0_usize;
    // Per polygon: a couple of safe inside and outside sample points.
    let mut samples: Vec<(Vec<GeoPoint>, Vec<GeoPoint>, Vec<GeoPoint>)> = Vec::new();

    for case in 0..12 {
        let n = 5 + (case % 7); // 5..=11 vertices, partly concave
        let polygon = random_star_polygon(&mut rng, n);
        let qp = quantize_polygon(&polygon, 100, 64)
            .unwrap_or_else(|e| panic!("case {case}: random simple polygon must quantize: {e}"));
        assert_eq!(qp.triangles.len(), n - 2);

        let mut inside_samples = Vec::new();
        let mut outside_samples = Vec::new();
        for _ in 0..120 {
            let point = GeoPoint {
                latitude: 55.755 + rng.gen_range(-0.045_f64..0.045_f64),
                longitude: 37.615 + rng.gen_range(-0.06_f64..0.06_f64),
            };
            let Some(grid) = qp.quantize(&point) else {
                continue;
            };
            if !grid.in_circuit_range() {
                continue;
            }
            // Quantization can flip points within a grid unit of an edge; keep
            // only points that are comfortably away from every edge so the
            // float reference and the quantized circuit must agree.
            if near_any_edge(&qp, grid, 4.0) {
                continue;
            }
            let circuit = qp.contains_grid(grid);
            let reference = kairotopos_geo::point_in_polygon(&point, &polygon);
            assert_eq!(
                circuit, reference,
                "case {case}: circuit and geo disagree for ({}, {})",
                point.latitude, point.longitude
            );
            checked += 1;
            if circuit {
                inside_checked += 1;
                if inside_samples.len() < 2 {
                    inside_samples.push(point);
                }
            } else {
                outside_checked += 1;
                if outside_samples.len() < 2 {
                    outside_samples.push(point);
                }
            }
        }
        samples.push((polygon, inside_samples, outside_samples));
    }

    assert!(
        checked >= 500,
        "expected many safe points, only checked {checked}"
    );
    assert!(
        inside_checked > 20,
        "need inside coverage, got {inside_checked}"
    );
    assert!(
        outside_checked > 20,
        "need outside coverage, got {outside_checked}"
    );

    // Cross-check the real proof layer on a sample of safe points.
    let mut proved = 0_usize;
    let mut refused = 0_usize;
    for (polygon, inside_samples, outside_samples) in &samples {
        let challenge = challenge_with_polygon(Some(polygon.clone()));
        let hash = challenge_binding_hash(&challenge);
        for point in inside_samples {
            let proof = f
                .prover
                .prove(point, polygon, &hash)
                .unwrap_or_else(|e| panic!("safe inside point must prove: {e}"));
            assert!(f.verifier.verify_challenge_proof(&proof, &challenge));
            proved += 1;
        }
        for point in outside_samples {
            assert!(
                f.prover.prove(point, polygon, &hash).is_err(),
                "safe outside point must be refused by the prover"
            );
            refused += 1;
        }
    }
    assert!(proved >= 5, "proved only {proved} inside points");
    assert!(refused >= 5, "refused only {refused} outside points");
}

// ---------------------------------------------------------------------------
// Provider behaviour, confidence, evidence shape and fail-closed rules
// ---------------------------------------------------------------------------

#[test]
fn provider_emits_zk_location_evidence_with_confidence_cap() {
    let f = fixture();
    let challenge = default_challenge();
    let provider = provider_for(MockSource::new(inside_point()));
    let evidence = provider.verify(&challenge).expect("verify");

    assert_eq!(evidence.provider_id, "zk-location");
    assert_eq!(evidence.kind, EvidenceKind::ZkLocation);
    assert_eq!(evidence.challenge_id, challenge.id);
    assert_eq!(evidence.nonce, challenge.nonce);
    assert_eq!(evidence.collected_at, NOW_MS);
    assert_eq!(evidence.confidence, MAX_BASE_CONFIDENCE);
    assert!(evidence.confidence <= 0.45, "confidence cap is 0.45");
    assert!(
        evidence.confidence < 0.5,
        "must stay below the default threshold"
    );
    assert!(evidence.anti_spoof.is_none());

    let raw = evidence.raw.as_ref().expect("raw proof evidence");
    let proof = ZkProof::from_raw(raw).expect("raw evidence parses as ZkProof");
    assert_eq!(proof.vk_id, f.vk_id);
    assert_eq!(proof.nonce_hash, challenge_binding_hash(&challenge));
    assert_eq!(
        proof.polygon_hash,
        polygon_hash(&square_polygon(), f.params.coordinate_scale)
    );
    assert!(f.verifier.verify_evidence(&evidence, &challenge));

    // The evidence must not reveal the witness point: neither decimal
    // coordinates nor their IEEE-754 bytes appear in the raw JSON or proof.
    let raw_json = serde_json::to_string(raw).expect("serialize raw");
    assert!(
        !raw_json.contains("55.755"),
        "raw must not contain the latitude"
    );
    assert!(
        !raw_json.contains("37.615"),
        "raw must not contain the longitude"
    );
    let lat_bytes = inside_point().latitude.to_bits().to_le_bytes();
    let lon_bytes = inside_point().longitude.to_bits().to_le_bytes();
    assert!(!contains_subslice(&proof.proof_bytes, &lat_bytes));
    assert!(!contains_subslice(&proof.proof_bytes, &lon_bytes));

    // The proof is randomized: a second proof (even for the same point) differs,
    // so the wire bytes do not leak a deterministic encoding of the witness.
    let challenge_again = default_challenge();
    let proof_again = prove_for(&challenge_again, &inside_point(), &square_polygon());
    assert_ne!(proof.proof_bytes, proof_again.proof_bytes);
    assert!(f
        .verifier
        .verify_challenge_proof(&proof_again, &challenge_again));

    // A different inside point also produces a verifying proof (same statement).
    let other = prove_for(&challenge, &inside_point_b(), &square_polygon());
    assert!(f.verifier.verify_challenge_proof(&other, &challenge));
}

#[test]
fn default_confidence_cannot_pass_default_threshold_alone() {
    let f = fixture();
    let challenge = default_challenge();
    assert!(ZkLocationProviderConfig::default().base_confidence <= 0.45);

    let provider = provider_for(MockSource::new(inside_point()));
    let evidence = provider.verify(&challenge).expect("verify");
    assert!(evidence.confidence <= 0.45);

    // A policy consisting only of zk-location at the default 0.5 threshold
    // must not accept: the witness is self-asserted.
    let policy = Policy {
        id: "zk-only".to_string(),
        rule: Rule::provider("zk-location"),
        threshold: None,
        fallbacks: Vec::new(),
        min_contributors: None,
        privacy_profile: None,
        require_distance_bounded: false,
    };
    let mut evidence_map = HashMap::new();
    evidence_map.insert("zk-location".to_string(), evidence.clone());
    let result = PolicyEngine::new().evaluate(&policy, &evidence_map, false);
    assert_eq!(result.confidence, evidence.confidence);
    assert!(result.confidence < 0.5);
    assert_ne!(result.decision, PresenceDecision::Accepted);

    // Even a caller who asks for base_confidence = 0.9 gets it clamped to 0.45.
    let greedy = ZkLocationProviderConfig {
        base_confidence: 0.9,
        ..ZkLocationProviderConfig::default()
    };
    assert!(greedy.validate().is_err(), "validate rejects > 0.45");
    let provider = provider_with_config(MockSource::new(inside_point()), greedy);
    assert_eq!(provider.config().base_confidence, MAX_BASE_CONFIDENCE);
    let evidence = provider.verify(&challenge).expect("verify");
    assert_eq!(evidence.confidence, MAX_BASE_CONFIDENCE);
    assert!(evidence.confidence <= 0.45);
    assert!(f.verifier.verify_evidence(&evidence, &challenge));
}

#[test]
fn provider_delegates_availability_and_permissions() {
    let provider = provider_for(MockSource::new(inside_point()));
    assert_eq!(provider.id(), "zk-location");
    assert!(provider.check_availability().available);
    assert!(provider.request_permissions().granted);

    let failing =
        ZkLocationPresenceProvider::new(Arc::new(MockSource::failing()), fixture().prover.clone());
    let availability = failing.check_availability();
    assert!(!availability.available);
    assert!(availability.reason.is_some());
    let permissions = failing.request_permissions();
    assert!(!permissions.granted);
    assert_eq!(permissions.missing, vec!["location".to_string()]);
}

#[test]
fn source_error_propagates_as_operational_error() {
    let provider = provider_for(MockSource::failing());
    let result = provider.verify(&default_challenge());
    let err = result.expect_err("a failed source read is an operational error, not confidence 0");
    assert!(matches!(err, kairotopos_core::Error::Provider(..)));
}

/// A minimal source that only implements the three required methods; the
/// default `witness()` must still work (non-mocked, no accuracy bound).
struct PlainSource(GeoPoint);

impl ZkLocationSource for PlainSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn honest_location(&self) -> Result<GeoPoint> {
        Ok(self.0)
    }
}

#[test]
fn invalid_witness_and_accuracy_fail_closed() {
    let challenge = default_challenge();

    // Accuracy over the 50 m bound, negative, or non-finite ⇒ confidence 0.0.
    for accuracy in [50.1, -1.0, f64::NAN, f64::INFINITY] {
        let witness = ZkLocationWitness {
            point: inside_point(),
            is_mocked: false,
            horizontal_accuracy_m: Some(accuracy),
        };
        let provider = provider_for(MockSource::with_witness(witness));
        let evidence = provider.verify(&challenge).expect("rejection is Ok(0.0)");
        assert_eq!(
            evidence.confidence, 0.0,
            "accuracy {accuracy} must fail closed"
        );
        assert!(evidence.raw.is_none());
        assert!(evidence.anti_spoof.is_none());
    }

    // Exactly at the bound (50 m) is accepted.
    let witness = ZkLocationWitness {
        point: inside_point(),
        is_mocked: false,
        horizontal_accuracy_m: Some(50.0),
    };
    let provider = provider_for(MockSource::with_witness(witness));
    assert!(provider.verify(&challenge).expect("verify").confidence > 0.0);

    // Non-finite / out-of-WGS84 witness coordinates fail closed.
    for point in [
        GeoPoint {
            latitude: f64::NAN,
            longitude: 37.615,
        },
        GeoPoint {
            latitude: 55.755,
            longitude: f64::INFINITY,
        },
        GeoPoint {
            latitude: 95.0,
            longitude: 37.615,
        },
        GeoPoint {
            latitude: 55.755,
            longitude: 200.0,
        },
    ] {
        let witness = ZkLocationWitness {
            point,
            is_mocked: false,
            horizontal_accuracy_m: Some(5.0),
        };
        let provider = provider_for(MockSource::with_witness(witness));
        let evidence = provider.verify(&challenge).expect("rejection is Ok(0.0)");
        assert_eq!(evidence.confidence, 0.0);
        assert!(evidence.raw.is_none());
    }

    // An outside witness goes through the membership pre-flight and fails closed.
    let outside = provider_for(MockSource::new(outside_point()));
    let evidence = outside.verify(&challenge).expect("rejection is Ok(0.0)");
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(rejection_reason(&evidence), Some("witness_outside_polygon"));
    assert!(evidence.anti_spoof.is_none());

    // A source that only implements `honest_location()` still works through the
    // default `witness()` (no mock flag, no accuracy bound).
    let plain = ZkLocationPresenceProvider::new(
        Arc::new(PlainSource(inside_point())),
        fixture().prover.clone(),
    )
    .with_now_ms(NOW_MS);
    let evidence = plain.verify(&challenge).expect("plain source verifies");
    assert!(evidence.confidence > 0.0);
    assert!(evidence.raw.is_some());
    assert!(fixture().verifier.verify_evidence(&evidence, &challenge));
}

#[test]
fn evidence_fields_are_checked_by_verifier() {
    let f = fixture();
    let challenge = default_challenge();
    let provider = provider_for(MockSource::new(inside_point()));
    let evidence = provider.verify(&challenge).expect("verify");
    assert!(
        f.verifier.verify_evidence(&evidence, &challenge),
        "baseline evidence must verify"
    );

    let mut wrong_kind = evidence.clone();
    wrong_kind.kind = EvidenceKind::Gnss;
    assert!(!f.verifier.verify_evidence(&wrong_kind, &challenge));

    let mut wrong_provider = evidence.clone();
    wrong_provider.provider_id = "gnss".to_string();
    assert!(!f.verifier.verify_evidence(&wrong_provider, &challenge));

    let mut wrong_challenge = evidence.clone();
    wrong_challenge.challenge_id = "some-other-challenge".to_string();
    assert!(!f.verifier.verify_evidence(&wrong_challenge, &challenge));

    let mut wrong_nonce = evidence.clone();
    wrong_nonce.nonce = "some-other-nonce".to_string();
    assert!(!f.verifier.verify_evidence(&wrong_nonce, &challenge));

    let mut no_raw = evidence.clone();
    no_raw.raw = None;
    assert!(!f.verifier.verify_evidence(&no_raw, &challenge));

    let mut missing_vk = evidence.clone();
    missing_vk.raw.as_mut().expect("raw").remove("vk_id");
    assert!(!f.verifier.verify_evidence(&missing_vk, &challenge));

    let mut bad_scheme = evidence.clone();
    bad_scheme
        .raw
        .as_mut()
        .expect("raw")
        .insert("scheme".to_string(), serde_json::json!("plonk-bn254"));
    assert!(!f.verifier.verify_evidence(&bad_scheme, &challenge));

    let mut wrong_hash = evidence.clone();
    wrong_hash
        .raw
        .as_mut()
        .expect("raw")
        .insert("nonce_hash".to_string(), serde_json::json!("00".repeat(32)));
    assert!(!f.verifier.verify_evidence(&wrong_hash, &challenge));

    // The untouched evidence is still accepted.
    assert!(f.verifier.verify_evidence(&evidence, &challenge));
}

// ---------------------------------------------------------------------------
// Polygon shapes, vertex cap edge cases, custom scale, key handling
// ---------------------------------------------------------------------------

#[test]
fn concave_polygon_proves_inside_only() {
    let f = fixture();
    let polygon = l_shape_polygon();
    let challenge = challenge_with_polygon(Some(polygon.clone()));
    let hash = challenge_binding_hash(&challenge);

    for point in [
        GeoPoint {
            latitude: 55.7550,
            longitude: 37.6120,
        }, // left arm
        GeoPoint {
            latitude: 55.7510,
            longitude: 37.6180,
        }, // bottom bar
    ] {
        let proof = f
            .prover
            .prove(&point, &polygon, &hash)
            .expect("point inside the concave L must prove");
        assert!(f.verifier.verify_challenge_proof(&proof, &challenge));
    }

    // Point in the notch: inside the bounding box, outside the polygon.
    let notch = GeoPoint {
        latitude: 55.7550,
        longitude: 37.6180,
    };
    assert!(!quantize_polygon(&polygon, 100, 64)
        .expect("quantize")
        .contains(&notch));
    assert!(f.prover.prove(&notch, &polygon, &hash).is_err());

    let provider = provider_for(MockSource::new(notch));
    let evidence = provider.verify(&challenge).expect("verify");
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(rejection_reason(&evidence), Some("witness_outside_polygon"));
}

#[test]
fn collinear_vertex_polygon_proves_and_verifies() {
    let f = fixture();
    let polygon = square_with_collinear_vertex();
    let challenge = challenge_with_polygon(Some(polygon.clone()));
    let proof = prove_for(&challenge, &inside_point(), &polygon);
    assert!(f.verifier.verify_challenge_proof(&proof, &challenge));

    let provider = provider_for(MockSource::new(inside_point()));
    let evidence = provider.verify(&challenge).expect("verify");
    assert!(evidence.confidence > 0.0);
    assert!(f.verifier.verify_evidence(&evidence, &challenge));
}

#[test]
fn maximum_size_polygon_proves_and_verifies() {
    let f = fixture();
    let polygon = regular_polygon(MAX_POLYGON_VERTICES);
    assert_eq!(polygon.len(), 64);
    let qp = quantize_polygon(&polygon, 100, 64).expect("64-gon quantizes");
    assert_eq!(qp.vertices.len(), 64);
    assert_eq!(qp.triangles.len(), 62, "n-2 triangles");

    let centre = GeoPoint {
        latitude: 55.7550,
        longitude: 37.6150,
    };
    assert!(qp.contains(&centre));
    let challenge = challenge_with_polygon(Some(polygon.clone()));
    let proof = prove_for(&challenge, &centre, &polygon);
    assert!(f.verifier.verify_challenge_proof(&proof, &challenge));

    let provider = provider_for(MockSource::new(centre));
    let evidence = provider.verify(&challenge).expect("verify");
    assert!(evidence.confidence > 0.0);
    assert!(f.verifier.verify_evidence(&evidence, &challenge));
}

#[test]
fn fine_scale_prover_rejects_out_of_range_witness() {
    // At 10,000 grid units/metre the 32-bit coordinate range spans only ~3.86°
    // of latitude, so a witness 4.2° away quantizes outside the grid.
    let params = ZkCircuitParams {
        coordinate_scale: 10_000,
        max_polygon_vertices: 64,
    };
    let prover = ZkProver::setup_with_seed("zk-loc-fine", params.clone(), [0x33; 32])
        .expect("fine-scale setup");
    let verifier = ZkLocationVerifier::from_prover(&prover).expect("verifier");
    let polygon = square_polygon();
    let challenge = default_challenge();
    let hash = challenge_binding_hash(&challenge);

    let proof = prover
        .prove(&inside_point(), &polygon, &hash)
        .expect("inside point proves at fine scale");
    assert!(verifier.verify_challenge_proof(&proof, &challenge));

    let far = GeoPoint {
        latitude: 60.0,
        longitude: 37.615,
    };
    let qp = quantize_polygon(&polygon, 10_000, 64).expect("quantize at fine scale");
    assert!(!qp.quantize(&far).expect("finite").in_circuit_range());
    assert!(prover.prove(&far, &polygon, &hash).is_err());

    let provider = ZkLocationPresenceProvider::new(Arc::new(MockSource::new(far)), prover.clone())
        .with_now_ms(NOW_MS);
    // The provider aligns its circuit-shaping config fields with the key.
    assert_eq!(provider.config().coordinate_scale, 10_000);
    assert_eq!(provider.config().vk_id, "zk-loc-fine");
    let evidence = provider.verify(&challenge).expect("verify");
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        rejection_reason(&evidence),
        Some("witness_outside_grid_range")
    );
    assert!(!verifier.verify_evidence(&evidence, &challenge));

    // A polygon too large for the fine grid is rejected fail-closed too.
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
    assert!(prover.prove(&inside_point(), &big, &hash).is_err());
    let big_challenge = challenge_with_polygon(Some(big.clone()));
    let big_provider = ZkLocationPresenceProvider::new(
        Arc::new(MockSource::new(inside_point())),
        provider.prover().clone(),
    )
    .with_now_ms(NOW_MS);
    let evidence = big_provider.verify(&big_challenge).expect("verify");
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(rejection_reason(&evidence), Some("invalid_polygon"));
}

#[test]
fn provider_config_is_aligned_with_the_proving_key() {
    let f = fixture();
    // Default config matches the fixture prover's circuit.
    let provider = provider_for(MockSource::new(inside_point()));
    assert_eq!(provider.config().coordinate_scale, 100);
    assert_eq!(provider.config().max_polygon_vertices, 64);
    assert_eq!(provider.config().vk_id, f.vk_id);
    assert_eq!(provider.circuit_params(), f.params);

    // Circuit-shaping fields from a hand-built config never override the key:
    // the scale and vk_id come from the prover, and the vertex cap can only be
    // stricter, never looser, than the key's circuit.
    let mismatched = ZkLocationProviderConfig {
        coordinate_scale: 10_000,
        max_polygon_vertices: 128,
        vk_id: "not-the-key".to_string(),
        ..ZkLocationProviderConfig::default()
    };
    let aligned = provider_with_config(MockSource::new(inside_point()), mismatched);
    assert_eq!(aligned.config().coordinate_scale, 100);
    assert_eq!(aligned.config().max_polygon_vertices, 64);
    assert_eq!(aligned.config().vk_id, f.vk_id);
    assert_eq!(aligned.config().base_confidence, MAX_BASE_CONFIDENCE);

    // A stricter cap is honoured.
    let stricter = ZkLocationProviderConfig {
        max_polygon_vertices: 12,
        ..ZkLocationProviderConfig::default()
    };
    let aligned = provider_with_config(MockSource::new(inside_point()), stricter);
    assert_eq!(aligned.config().max_polygon_vertices, 12);
}

#[test]
fn server_verifier_rejects_wrong_keys_and_bad_key_material() {
    let f = fixture();
    let polygon = square_polygon();
    let challenge = default_challenge();
    let hash = challenge_binding_hash(&challenge);
    let proof = prove_for(&challenge, &inside_point(), &polygon);
    assert!(f.verifier.verify_proof(&proof, &polygon, &hash));

    // A verifier pinned to a different vk_id rejects even the same key material.
    let renamed = ZkLocationVerifier::from_verifying_key_bytes(
        "zk-loc-v2",
        f.params.clone(),
        &f.prover.verifying_key_bytes().expect("vk bytes"),
    )
    .expect("renamed verifier");
    assert!(!renamed.verify_proof(&proof, &polygon, &hash));

    // A key pair from a different setup (different seed) rejects the proof.
    let other_prover =
        ZkProver::setup_with_seed("zk-loc-v1", f.params.clone(), [0x99; 32]).expect("second setup");
    let other_verifier = ZkLocationVerifier::from_prover(&other_prover).expect("verifier");
    assert!(!other_verifier.verify_proof(&proof, &polygon, &hash));
    // ... and a proof under the other key does not verify with the fixture key.
    let other_proof = other_prover
        .prove(&inside_point(), &polygon, &hash)
        .expect("prove under other key");
    assert!(other_verifier.verify_proof(&other_proof, &polygon, &hash));
    assert!(!f.verifier.verify_proof(&other_proof, &polygon, &hash));

    // Corrupt verifying-key bytes and invalid parameters are rejected cleanly.
    assert!(
        ZkLocationVerifier::from_verifying_key_bytes("zk-loc-v1", f.params.clone(), &[]).is_err()
    );
    assert!(ZkLocationVerifier::from_verifying_key_bytes(
        "zk-loc-v1",
        f.params.clone(),
        &[0u8; 32]
    )
    .is_err());
    let vk_bytes = f.prover.verifying_key_bytes().expect("vk bytes");
    assert!(ZkLocationVerifier::from_verifying_key_bytes("", f.params.clone(), &vk_bytes).is_err());
    assert!(
        ZkLocationVerifier::from_verifying_key_bytes("bad id!", f.params.clone(), &vk_bytes)
            .is_err()
    );
    let bad_params = ZkCircuitParams {
        coordinate_scale: 0,
        max_polygon_vertices: 64,
    };
    assert!(
        ZkLocationVerifier::from_verifying_key_bytes("zk-loc-v1", bad_params, &vk_bytes).is_err()
    );

    // A verifying key for a *different circuit shape* (wrong number of public
    // inputs) is rejected at construction instead of panicking at verify time.
    use ark_bls12_381::{Bls12_381, Fr};
    use ark_groth16::Groth16;
    use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, Result as R1csResult};
    use ark_relations::lc;
    use ark_serialize::CanonicalSerialize;
    use ark_snark::SNARK;
    use rand::rngs::OsRng;

    struct TinyCircuit;
    impl ConstraintSynthesizer<Fr> for TinyCircuit {
        fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> R1csResult<()> {
            let y = cs.new_input_variable(|| Ok(Fr::from(1u64)))?;
            let x = cs.new_witness_variable(|| Ok(Fr::from(1u64)))?;
            cs.enforce_r1cs_constraint(|| lc!() + x, || lc!() + x, || lc!() + y)?;
            Ok(())
        }
    }
    let (_, tiny_vk) =
        Groth16::<Bls12_381>::circuit_specific_setup(TinyCircuit, &mut OsRng).expect("tiny setup");
    let mut tiny_vk_bytes = Vec::new();
    tiny_vk
        .serialize_compressed(&mut tiny_vk_bytes)
        .expect("serialize tiny vk");
    let err =
        ZkLocationVerifier::from_verifying_key_bytes("zk-loc-v1", f.params.clone(), &tiny_vk_bytes)
            .expect_err("wrong-shape verifying key must be rejected");
    assert!(
        err.to_string().contains("shape") || err.to_string().contains("circuit"),
        "unexpected error: {err}"
    );
}

#[test]
fn key_serialization_roundtrip() {
    let f = fixture();
    let challenge = default_challenge();
    let hash = challenge_binding_hash(&challenge);
    let polygon = square_polygon();

    let pk_bytes = f.prover.proving_key_bytes().expect("pk bytes");
    let vk_bytes = f.prover.verifying_key_bytes().expect("vk bytes");
    assert!(!pk_bytes.is_empty());
    assert!(!vk_bytes.is_empty());

    let rebuilt_prover = ZkProver::from_keys(&f.vk_id, f.params.clone(), &pk_bytes, &vk_bytes)
        .expect("rebuild prover from serialized keys");
    let rebuilt_verifier =
        ZkLocationVerifier::from_verifying_key_bytes(&f.vk_id, f.params.clone(), &vk_bytes)
            .expect("rebuild verifier from serialized vk");
    assert_eq!(rebuilt_prover.vk_id(), f.vk_id);
    assert_eq!(rebuilt_verifier.vk_id(), f.vk_id);

    // Proof made by the original prover verifies with the rebuilt verifier.
    let proof = prove_for(&challenge, &inside_point(), &polygon);
    assert!(rebuilt_verifier.verify_challenge_proof(&proof, &challenge));
    // Proof made by the rebuilt prover verifies with the original verifier.
    let proof2 = rebuilt_prover
        .prove(&inside_point_b(), &polygon, &hash)
        .expect("rebuilt prover proves");
    assert!(f.verifier.verify_challenge_proof(&proof2, &challenge));

    // Mismatched pk/vk pairs are rejected on load.
    let other =
        ZkProver::setup_with_seed(&f.vk_id, f.params.clone(), [0x77; 32]).expect("other setup");
    let other_vk_bytes = other.verifying_key_bytes().expect("other vk bytes");
    assert!(
        ZkProver::from_keys(&f.vk_id, f.params.clone(), &pk_bytes, &other_vk_bytes).is_err(),
        "pk/vk mismatch must be rejected"
    );
    // Corrupt key bytes are rejected.
    assert!(ZkProver::from_keys(&f.vk_id, f.params.clone(), &[0u8; 16], &vk_bytes).is_err());
    assert!(ZkProver::from_keys(&f.vk_id, f.params.clone(), &pk_bytes, &[0u8; 16]).is_err());
    // Invalid circuit identity is rejected before key material is touched.
    assert!(ZkProver::from_keys("", f.params.clone(), &pk_bytes, &vk_bytes).is_err());
    let bad_params = ZkCircuitParams {
        coordinate_scale: 0,
        max_polygon_vertices: 64,
    };
    assert!(ZkProver::from_keys(&f.vk_id, bad_params, &pk_bytes, &vk_bytes).is_err());
}

// -- tiny base64 helpers for the forged-evidence case -----------------------

fn base64_encode(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    URL_SAFE_NO_PAD.encode(bytes)
}

fn base64_decode(text: &str) -> Vec<u8> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    URL_SAFE_NO_PAD
        .decode(text)
        .expect("valid base64url in evidence")
}

// ---------------------------------------------------------------------------
// Signed-zero commitment, Send/Sync, concurrency, key/param edge cases
// ---------------------------------------------------------------------------

/// A unit square around the origin; `neg` uses `-0.0` for the first vertex's
/// latitude, otherwise `+0.0`.
fn signed_zero_polygon(neg: bool) -> Vec<GeoPoint> {
    let first = if neg { -0.0_f64 } else { 0.0_f64 };
    vec![
        GeoPoint {
            latitude: first,
            longitude: 0.0,
        },
        GeoPoint {
            latitude: 0.0,
            longitude: 1.0,
        },
        GeoPoint {
            latitude: 1.0,
            longitude: 1.0,
        },
        GeoPoint {
            latitude: 1.0,
            longitude: 0.0,
        },
    ]
}

#[test]
fn signed_zero_polygon_hashes_and_verifies_identically() {
    let f = fixture();
    let neg = signed_zero_polygon(true);
    let pos = signed_zero_polygon(false);
    // -0.0 and +0.0 are numerically equal and must commit to the same bits.
    assert_eq!(polygon_hash(&neg, 100), polygon_hash(&pos, 100));

    let inside = GeoPoint {
        latitude: 0.5,
        longitude: 0.5,
    };
    let challenge_neg = challenge_with_polygon(Some(neg.clone()));
    let challenge_pos = challenge_with_polygon(Some(pos.clone()));
    assert_eq!(
        challenge_binding_hash(&challenge_neg),
        challenge_binding_hash(&challenge_pos),
        "same challenge id/nonce/issued_at ⇒ same binding hash"
    );

    // A proof produced against the -0.0 spelling verifies against the +0.0 one.
    let proof = f
        .prover
        .prove(&inside, &neg, &challenge_binding_hash(&challenge_neg))
        .expect("prove with -0.0 polygon");
    assert!(
        f.verifier.verify_challenge_proof(&proof, &challenge_pos),
        "proof must verify against the +0.0 spelling of the same polygon"
    );

    // The provider path agrees: evidence from a -0.0 challenge verifies for +0.0.
    let provider = provider_for(MockSource::new(inside));
    let evidence = provider.verify(&challenge_neg).expect("verify");
    assert!(evidence.confidence > 0.0);
    assert!(f.verifier.verify_evidence(&evidence, &challenge_pos));
}

#[test]
fn zk_types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ZkProver>();
    assert_send_sync::<ZkLocationVerifier>();
    assert_send_sync::<ZkLocationPresenceProvider>();
}

#[test]
fn concurrent_prove_and_verify_share_one_key_pair() {
    let f = fixture();
    let polygon = square_polygon();
    let challenge = default_challenge();
    let hash = challenge_binding_hash(&challenge);

    let handles: Vec<_> = (0..4)
        .map(|i| {
            let prover = f.prover.clone();
            let verifier = f.verifier.clone();
            let polygon = polygon.clone();
            let challenge = challenge.clone();
            std::thread::spawn(move || {
                let point = if i % 2 == 0 {
                    inside_point()
                } else {
                    inside_point_b()
                };
                let proof = prover.prove(&point, &polygon, &hash).expect("prove");
                assert!(verifier.verify_proof(&proof, &polygon, &hash));
                assert!(verifier.verify_challenge_proof(&proof, &challenge));
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("worker panicked");
    }
}

#[test]
fn verifier_with_same_key_but_different_scale_rejects() {
    let f = fixture();
    let polygon = square_polygon();
    let challenge = default_challenge();
    let proof = prove_for(&challenge, &inside_point(), &polygon);
    assert!(f.verifier.verify_challenge_proof(&proof, &challenge));

    // Same verifying-key material, pinned to a different coordinate scale: the
    // polygon commitment and the quantized triangle table no longer match.
    let wrong_params = ZkCircuitParams {
        coordinate_scale: 200,
        max_polygon_vertices: 64,
    };
    let vk_bytes = f.prover.verifying_key_bytes().expect("vk bytes");
    let wrong_scale =
        ZkLocationVerifier::from_verifying_key_bytes(&f.vk_id, wrong_params, &vk_bytes)
            .expect("same key material, different (still valid) params");
    assert!(!wrong_scale.verify_challenge_proof(&proof, &challenge));
}

#[test]
fn proof_from_raw_rejects_non_string_vk_id() {
    let proof = ZkProof {
        proof_bytes: vec![1, 2, 3, 4],
        vk_id: "zk-loc-v1".to_string(),
        nonce_hash: vec![0xab; 32],
        polygon_hash: vec![0xcd; 32],
    };
    let mut raw = proof.to_raw();
    raw.insert("vk_id".to_string(), serde_json::json!(42));
    assert!(ZkProof::from_raw(&raw).is_err());
}

#[test]
fn prove_and_verify_reject_wrong_nonce_hash_length() {
    let f = fixture();
    let polygon = square_polygon();

    // prove: the binding hash must be exactly 32 bytes.
    assert!(f
        .prover
        .prove(&inside_point(), &polygon, &[0u8; 31])
        .is_err());
    assert!(f
        .prover
        .prove(&inside_point(), &polygon, &[0u8; 33])
        .is_err());

    // verify_proof: a wrong-length nonce_hash fails closed (false, no panic).
    let proof = prove_for(&default_challenge(), &inside_point(), &polygon);
    assert!(!f.verifier.verify_proof(&proof, &polygon, &[0u8; 31]));
    assert!(!f.verifier.verify_proof(&proof, &polygon, &[0u8; 33]));
}
