//! # kairotopos-provider-zk-location
//!
//! Zero-knowledge geofence-membership provider: proves that a claimed point
//! lies inside a public polygon **without revealing the point**.
//!
//! This crate implements the design in `docs/ZK-LOCATION.md` (MVP scope). It
//! contains the prover-side [`ZkLocationPresenceProvider`] / [`ZkLocationSource`]
//! pair, the pure polygon logic, and a **server-side** [`ZkLocationVerifier`].
//!
//! ## What is proved
//!
//! For a public geofence polygon `G` and a secret point `P`, the prover
//! produces a proof `π` of
//!
//! ```text
//! ∃ P : inside(G, P)  ∧  H = H(nonce ‖ challenge_id ‖ issued_at)
//! ```
//!
//! The verifier checks `π` against public inputs `(G, H)` and learns only the
//! boolean "inside" — never `P`. `H` is a public input of the circuit, so a
//! captured proof cannot be replayed against a different challenge.
//!
//! ## Trust model (read this before relying on the proof)
//!
//! **ZK hides the coordinate; it does not make the coordinate honest.** The
//! prover may invent any point inside `G` and prove membership for it. A ZK
//! proof is a privacy-preserving *geofence-membership attestation*, not a
//! presence proof on its own: fuse it in a `Policy` with a challenge-response
//! modality (QR / BLE / NFC / ultrasonic). Because the witness is
//! self-asserted, the provider's default `base_confidence` is **0.45** (below
//! the policy engine's default `0.5` threshold), not the `0.9` first sketched
//! in the design document.
//!
//! ## Proof layer — implementation note (deviation from the design)
//!
//! The design recommended PLONK over BLS12-381 via `ark-plonk`. **`ark-plonk`
//! is not published on crates.io**, so that integration is not available from
//! the arkworks stack. This crate therefore uses a real, non-faked arkworks
//! proof system:
//!
//! - **Groth16 over BLS12-381** (`ark-groth16` 0.6, `ark-bls12-381` 0.6), with
//!   192-byte compressed proofs and a constant-size pairing check (verification
//!   cost does not grow with the polygon's vertex count).
//! - A **fixed-shape circuit** (64 triangle slots, 32-bit coordinates) that is
//!   independent of the polygon's vertex count, so **one key pair covers every
//!   polygon up to 64 vertices** — the practical benefit the design wanted
//!   from PLONK's universal SRS. The trade-off is that the key is still
//!   circuit-specific (`vk_id` pins curve, scale, vertex cap and circuit
//!   version) and requires a trusted setup per circuit version, not a
//!   universal powers-of-tau SRS.
//! - The prover selects one triangle of the deterministic triangulation in
//!   the witness; the circuit checks membership in that triangle (exact,
//!   wraparound-proof bit-decomposed edge tests) and binds the choice to the
//!   public triangle table with a 64-to-1 multiplexer. This is ~660 R1CS
//!   constraints in total, constant in `n`.
//!
//! See [`proof`] for the trusted-setup warning, key handling and measured
//! timings. Groth16 was the design's documented future optimisation for proof
//! size; here it is the MVP proof system because a maintained arkworks PLONK
//! implementation is unavailable.
//!
//! ## Layout
//!
//! - [`polygon`] — projection/quantization, polygon validation (simple,
//!   non-degenerate, ≤ 64 vertices), deterministic ear-clipping triangulation,
//!   exact point-in-triangle test.
//! - [`binding`] — challenge binding hash `H` and polygon commitment.
//! - [`proof`] — [`ZkProof`], [`ZkProver`], key setup/serialization.
//! - [`verifier`] — [`ZkLocationVerifier`] for the server.
//! - [`provider`] — [`ZkLocationSource`], [`ZkLocationPresenceProvider`],
//!   [`ZkLocationProviderConfig`].
//!
//! ## Example
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use kairotopos_core::provider::{
//!     AvailabilityReport, PermissionReport, PresenceProvider,
//! };
//! use kairotopos_core::types::{GeoHint, GeoPoint, PresenceChallenge};
//! use kairotopos_core::Result;
//! use kairotopos_provider_zk_location::{
//!     ZkCircuitParams, ZkLocationPresenceProvider, ZkLocationSource, ZkLocationVerifier,
//!     ZkLocationWitness, ZkProver,
//! };
//!
//! struct FixedSource(ZkLocationWitness);
//!
//! impl ZkLocationSource for FixedSource {
//!     fn check_availability(&self) -> AvailabilityReport {
//!         AvailabilityReport::available()
//!     }
//!     fn request_permissions(&self) -> PermissionReport {
//!         PermissionReport::granted()
//!     }
//!     fn honest_location(&self) -> Result<GeoPoint> {
//!         Ok(self.0.point)
//!     }
//!     fn witness(&self) -> Result<ZkLocationWitness> {
//!         Ok(self.0.clone())
//!     }
//! }
//!
//! # fn main() -> Result<()> {
//! let params = ZkCircuitParams::default();
//! // DEV/TEST ONLY: `ZkProver::setup` derives the key from the OS CSPRNG and
//! // discards the toxic waste. Production keys come from a trusted-setup
//! // ceremony and are loaded with `ZkProver::from_keys` /
//! // `ZkLocationVerifier::from_verifying_key_bytes`.
//! let prover = ZkProver::setup("zk-loc-v1", params.clone())?;
//! let verifier = ZkLocationVerifier::from_prover(&prover)?;
//!
//! let polygon = vec![
//!     GeoPoint { latitude: 55.7500, longitude: 37.6100 },
//!     GeoPoint { latitude: 55.7500, longitude: 37.6200 },
//!     GeoPoint { latitude: 55.7600, longitude: 37.6200 },
//!     GeoPoint { latitude: 55.7600, longitude: 37.6100 },
//! ];
//! let challenge = PresenceChallenge {
//!     id: "challenge-1".to_string(),
//!     nonce: "fresh-nonce".to_string(),
//!     issued_at: 1_700_000_000_000,
//!     expires_at: 1_700_000_060_000,
//!     audience: None,
//!     geo: Some(GeoHint {
//!         center: None,
//!         radius_meters: None,
//!         polygon: Some(polygon),
//!     }),
//!     metadata: None,
//! };
//!
//! let source = FixedSource(ZkLocationWitness {
//!     point: GeoPoint { latitude: 55.7550, longitude: 37.6150 },
//!     is_mocked: false,
//!     horizontal_accuracy_m: Some(8.0),
//! });
//! let provider = ZkLocationPresenceProvider::new(Arc::new(source), prover);
//! let evidence = provider.verify(&challenge)?;
//! assert!(evidence.confidence > 0.0);
//!
//! // The server re-verifies the proof against the challenge it issued.
//! assert!(verifier.verify_evidence(&evidence, &challenge));
//! # Ok(())
//! # }
//! ```
//!
//! ## Security caveats
//!
//! 1. **Honesty of `P`** is not established (see above). Always fuse.
//! 2. **Trusted setup.** A compromised Groth16 setup forges proofs. The
//!    in-process [`ZkProver::setup`] / [`ZkProver::setup_with_seed`] helpers
//!    are for development, tests and interoperability only; production must
//!    run a ceremony, persist and custody the keys, and never derive them from
//!    a public seed. See the [`proof`] module docs.
//! 3. **Server must re-verify.** A client can prove any fabricated point; a
//!    client-side "proof generated ⇒ confidence" is meaningless without
//!    [`ZkLocationVerifier`].
//! 4. **Polygon validity is a soundness precondition.** Self-intersecting or
//!    degenerate polygons are rejected on both sides, and both sides derive the
//!    triangle table with the same deterministic code.
//! 5. **Quantization boundary.** Classification happens on the integer grid;
//!    a point within one grid unit of an edge can flip classification. Points
//!    exactly on an edge or vertex are classified **inside**.
//! 6. **Raw polygon commitment.** Besides the quantized triangle table, the
//!    proof carries a SHA-256 commitment to the raw IEEE-754 vertices; a
//!    sub-grid tamper is rejected by the verifier's consistency check.
//! 7. **Mocked witnesses** are rejected before proving; a valid proof over a
//!    mocked location is still a proof over a dishonest point.
//! 8. **Groth16 proofs are malleable.** Anyone can re-randomize a valid proof,
//!    so a proof does not identify its author and two proofs of the same
//!    statement are not linkable. Replay resistance comes from the design, not
//!    from proof uniqueness: the challenge-binding hash `H` is a *public input*
//!    of the circuit, so a proof is only valid for the exact
//!    `(nonce, challenge_id, issued_at)` it was produced for.
//! 9. **`vk_id → vk` is an operator trust boundary.** The verifier's
//!    shape-check ([`crate::proof::check_verifying_key_shape`]) only proves a
//!    verifying key has the fixed circuit's public-input count; it is **not** a
//!    cryptographic binding between a `vk_id` string and a specific
//!    ceremony-generated key. The operator must load the correct key for each
//!    `vk_id`.
//!
//! ## Verification tests
//!
//! The integration tests cover the named cases from `docs/ZK-LOCATION.md`
//! §7.2: honest proof, outside point, forged proof, replayed nonce, tampered
//! polygon, on-edge point, degenerate polygon, self-intersecting polygon,
//! mocked witness, missing polygon, vertex cap, and agreement with
//! `kairotopos-geo::point_in_polygon`.

pub mod binding;
mod circuit;
pub mod polygon;
pub mod proof;
pub mod provider;
pub mod verifier;

pub use binding::{binding_hash, challenge_binding_hash, polygon_hash, HASH_LEN};
pub use circuit::PUBLIC_INPUT_COUNT;
pub use polygon::{
    cross, point_in_triangle, quantize_polygon, signed_area2, triangulate, GridFrame, GridPoint,
    PolygonError, QuantizedPolygon, COORDINATE_BITS, MAX_COORDINATE_SCALE, MAX_GRID_COORDINATE,
    MAX_POLYGON_VERTICES, TRIANGLE_SLOTS,
};
pub use proof::{validate_vk_id, ZkCircuitParams, ZkProof, ZkProver, MAX_VK_ID_LEN, PROOF_SCHEME};
pub use provider::{
    ZkLocationPresenceProvider, ZkLocationProviderConfig, ZkLocationSource, ZkLocationWitness,
    DEFAULT_MAX_HORIZONTAL_ACCURACY_M, DEFAULT_VK_ID, MAX_BASE_CONFIDENCE, PROVIDER_ID,
};
pub use verifier::ZkLocationVerifier;
