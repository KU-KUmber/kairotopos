//! Shared fixtures and mocks for the zk-location integration tests.
#![allow(dead_code)]

use std::sync::{Arc, OnceLock};

use kairotopos_core::provider::{AvailabilityReport, PermissionReport};
use kairotopos_core::types::{GeoHint, GeoPoint, PresenceChallenge};
use kairotopos_core::{Error, Result};
use kairotopos_provider_zk_location::{
    ZkCircuitParams, ZkLocationPresenceProvider, ZkLocationSource, ZkLocationVerifier,
    ZkLocationWitness, ZkProver, DEFAULT_VK_ID,
};

/// Fixed clock for deterministic evidence.
pub const NOW_MS: u64 = 1_700_000_000_000;

/// Test seed for the deterministic (insecure, dev-only) Groth16 setup.
pub const TEST_SETUP_SEED: [u8; 32] = [0x5a; 32];

/// A ~1.1 km × 0.63 km axis-aligned rectangle in Moscow, counter-clockwise.
pub fn square_polygon() -> Vec<GeoPoint> {
    vec![
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6100,
        },
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6200,
        },
        GeoPoint {
            latitude: 55.7600,
            longitude: 37.6200,
        },
        GeoPoint {
            latitude: 55.7600,
            longitude: 37.6100,
        },
    ]
}

/// The same rectangle in clockwise vertex order.
pub fn square_polygon_cw() -> Vec<GeoPoint> {
    let mut polygon = square_polygon();
    polygon.reverse();
    polygon
}

/// A concave L-shaped polygon (in Moscow) with a `1/4` notch cut out.
pub fn l_shape_polygon() -> Vec<GeoPoint> {
    vec![
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6100,
        },
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6200,
        },
        GeoPoint {
            latitude: 55.7500 + 0.0020,
            longitude: 37.6200,
        },
        GeoPoint {
            latitude: 55.7500 + 0.0020,
            longitude: 37.6150,
        },
        GeoPoint {
            latitude: 55.7500 + 0.0080,
            longitude: 37.6150,
        },
        GeoPoint {
            latitude: 55.7500 + 0.0080,
            longitude: 37.6100,
        },
    ]
}

/// A square with an extra vertex in the middle of its bottom edge (collinear
/// consecutive vertices, as produced by many map tools).
pub fn square_with_collinear_vertex() -> Vec<GeoPoint> {
    vec![
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6100,
        },
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6150,
        },
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6200,
        },
        GeoPoint {
            latitude: 55.7600,
            longitude: 37.6200,
        },
        GeoPoint {
            latitude: 55.7600,
            longitude: 37.6100,
        },
    ]
}

/// A point safely inside [`square_polygon`].
pub fn inside_point() -> GeoPoint {
    GeoPoint {
        latitude: 55.7550,
        longitude: 37.6150,
    }
}

/// A point clearly outside [`square_polygon`] (north of it).
pub fn outside_point() -> GeoPoint {
    GeoPoint {
        latitude: 55.7700,
        longitude: 37.6150,
    }
}

/// A second point inside the square, distinct from [`inside_point`].
pub fn inside_point_b() -> GeoPoint {
    GeoPoint {
        latitude: 55.7520,
        longitude: 37.6120,
    }
}

/// A regular `n`-gon (vertices on a circle around a Moscow centre), CCW.
///
/// Simple and non-degenerate for every `n >= 3`; at radius 0.05° (~5.5 km) the
/// vertices stay well apart on the centimetre grid. Used for vertex-cap and
/// maximum-size tests.
pub fn regular_polygon(n: usize) -> Vec<GeoPoint> {
    let mut polygon = Vec::with_capacity(n);
    let cx = 55.7550_f64;
    let cy = 37.6150_f64;
    let r = 0.05_f64;
    for i in 0..n {
        let angle = 2.0 * std::f64::consts::PI * (i as f64) / (n as f64);
        polygon.push(GeoPoint {
            latitude: cx + r * angle.sin(),
            longitude: cy + r * angle.cos(),
        });
    }
    polygon
}

/// A self-intersecting "bowtie" quadrilateral around Moscow.
pub fn bowtie_polygon() -> Vec<GeoPoint> {
    vec![
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6100,
        },
        GeoPoint {
            latitude: 55.7600,
            longitude: 37.6200,
        },
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6200,
        },
        GeoPoint {
            latitude: 55.7600,
            longitude: 37.6100,
        },
    ]
}

/// A zero-area polygon: four collinear points.
pub fn collinear_polygon() -> Vec<GeoPoint> {
    vec![
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6100,
        },
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6130,
        },
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6160,
        },
        GeoPoint {
            latitude: 55.7500,
            longitude: 37.6200,
        },
    ]
}

/// Build a challenge carrying `polygon`.
pub fn challenge_with_polygon(polygon: Option<Vec<GeoPoint>>) -> PresenceChallenge {
    PresenceChallenge {
        id: "challenge-zk-42".to_string(),
        nonce: "nonce-6f1c0d8e-zk-location".to_string(),
        issued_at: NOW_MS,
        expires_at: NOW_MS + 60_000,
        audience: Some("kairotopos-tests".to_string()),
        geo: polygon.map(|polygon| GeoHint {
            center: None,
            radius_meters: None,
            polygon: Some(polygon),
        }),
        metadata: None,
    }
}

/// Challenge with the default square polygon.
pub fn default_challenge() -> PresenceChallenge {
    challenge_with_polygon(Some(square_polygon()))
}

/// In-memory [`ZkLocationSource`] for tests, driven by a fixed witness.
pub struct MockSource {
    witness: Option<ZkLocationWitness>,
    available: bool,
    permission_granted: bool,
}

impl MockSource {
    /// An honest (non-mocked) witness with 5 m accuracy.
    pub fn new(point: GeoPoint) -> Self {
        Self::with_witness(ZkLocationWitness {
            point,
            is_mocked: false,
            horizontal_accuracy_m: Some(5.0),
        })
    }

    /// A source returning exactly the given witness.
    pub fn with_witness(witness: ZkLocationWitness) -> Self {
        Self {
            witness: Some(witness),
            available: true,
            permission_granted: true,
        }
    }

    /// A source whose location read fails (operational error).
    pub fn failing() -> Self {
        Self {
            witness: None,
            available: false,
            permission_granted: false,
        }
    }
}

impl ZkLocationSource for MockSource {
    fn check_availability(&self) -> AvailabilityReport {
        if self.available {
            AvailabilityReport::available()
        } else {
            AvailabilityReport::unavailable("mock source is unavailable")
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        if self.permission_granted {
            PermissionReport::granted()
        } else {
            PermissionReport {
                granted: false,
                missing: vec!["location".to_string()],
                permanently_denied: false,
            }
        }
    }

    fn honest_location(&self) -> Result<GeoPoint> {
        self.witness
            .as_ref()
            .map(|w| w.point)
            .ok_or_else(|| Error::Provider("mock-zk-source".to_string(), "no fix".to_string()))
    }

    fn witness(&self) -> Result<ZkLocationWitness> {
        self.witness
            .clone()
            .ok_or_else(|| Error::Provider("mock-zk-source".to_string(), "no fix".to_string()))
    }
}

/// Shared setup: one deterministic Groth16 key pair + verifier per test process.
pub struct Fixture {
    pub prover: ZkProver,
    pub verifier: ZkLocationVerifier,
    pub params: ZkCircuitParams,
    pub vk_id: String,
}

/// Lazily run the deterministic test setup once and reuse it across tests.
pub fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let params = ZkCircuitParams::default();
        let vk_id = DEFAULT_VK_ID.to_string();
        let prover = ZkProver::setup_with_seed(&vk_id, params.clone(), TEST_SETUP_SEED)
            .expect("deterministic Groth16 setup");
        let verifier = ZkLocationVerifier::from_prover(&prover).expect("verifier from prover");
        Fixture {
            prover,
            verifier,
            params,
            vk_id,
        }
    })
}

/// Provider wired to `source`, with the fixture's prover and a fixed clock.
pub fn provider_for(source: MockSource) -> ZkLocationPresenceProvider {
    ZkLocationPresenceProvider::new(Arc::new(source), fixture().prover.clone()).with_now_ms(NOW_MS)
}

/// Provider with a custom config, wired to `source` and the fixture prover.
pub fn provider_with_config(
    source: MockSource,
    config: kairotopos_provider_zk_location::ZkLocationProviderConfig,
) -> ZkLocationPresenceProvider {
    ZkLocationPresenceProvider::new(Arc::new(source), fixture().prover.clone())
        .with_config(config)
        .with_now_ms(NOW_MS)
}
