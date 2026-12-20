//! Proof type, key management and the prover.
//!
//! # Proof system
//!
//! The proof layer uses **Groth16 over BLS12-381** via `ark-groth16` /
//! `ark-bls12-381` 0.6 (the design's preferred `ark-plonk` crate is not
//! published on crates.io). The circuit is fixed-shape (64 triangle slots,
//! 32-bit coordinates) and independent of the polygon's vertex count, so one
//! proving/verifying key pair covers every polygon up to 64 vertices — the
//! same practical benefit the design wanted from a universal PLONK SRS.
//!
//! A proof is 192 bytes compressed. In the unoptimised debug test profile the
//! crate measures roughly 190 ms to prove (any polygon up to 64 vertices) and
//! 75 ms to verify; release builds are substantially faster. Both numbers are
//! dominated by fixed-size MSM/pairing work, not by the polygon size.
//!
//! The circuit has exactly 660 R1CS constraints and 386 public inputs (384
//! triangle-table coordinates + 2 hash limbs).
//!
//! # Trusted setup warning
//!
//! Groth16 requires a **circuit-specific trusted setup**. [`ZkProver::setup`]
//! and [`ZkProver::setup_with_seed`] run the setup in-process and discard the
//! toxic waste; they exist for development, tests and interoperability. Anyone
//! who observes the setup randomness can forge proofs. In production, run a
//! multi-party ceremony for this circuit, persist the resulting keys, load
//! them with [`ZkProver::from_keys`] / [`crate::ZkLocationVerifier::from_verifying_key_bytes`],
//! and pin the `vk_id`.

use std::collections::BTreeMap;
use std::fmt;

use ark_bls12_381::Bls12_381;
use ark_groth16::{Groth16, ProvingKey, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress};
use ark_snark::SNARK;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use kairotopos_core::types::GeoPoint;
use kairotopos_core::{Error, Result};
use rand::rngs::OsRng;
use rand::SeedableRng;
use rand::{CryptoRng, RngCore};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::binding::{polygon_hash, HASH_LEN};
use crate::circuit::{CircuitWitness, PublicInputs, ZkLocationCircuit, PUBLIC_INPUT_COUNT};
use crate::polygon::{
    point_in_triangle, quantize_polygon, MAX_COORDINATE_SCALE, MAX_POLYGON_VERTICES,
};
use crate::provider::PROVIDER_ID;

/// Human-readable identifier of the proof system encoded in `raw.scheme`.
pub const PROOF_SCHEME: &str = "groth16-bls12-381";

/// Maximum accepted length of a `vk_id` string.
pub const MAX_VK_ID_LEN: usize = 64;

/// Circuit identity: the parameters that shape the statement and the keys.
///
/// A verifying key is only valid for the exact `(coordinate_scale,
/// max_polygon_vertices)` pair it was generated with; callers pin that pair
/// under a `vk_id` (e.g. `"zk-loc-v1"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkCircuitParams {
    /// Quantization grid resolution in grid units per metre (`100` = centimetres).
    pub coordinate_scale: u32,
    /// Vertex cap for polygons accepted by the prover/verifier (3..=64).
    pub max_polygon_vertices: usize,
}

impl Default for ZkCircuitParams {
    fn default() -> Self {
        Self {
            coordinate_scale: 100,
            max_polygon_vertices: MAX_POLYGON_VERTICES,
        }
    }
}

impl ZkCircuitParams {
    /// Validate the circuit parameters.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.coordinate_scale == 0 || self.coordinate_scale > MAX_COORDINATE_SCALE {
            return Err(format!(
                "coordinate_scale must be within 1..={MAX_COORDINATE_SCALE}, got {}",
                self.coordinate_scale
            ));
        }
        if !(3..=MAX_POLYGON_VERTICES).contains(&self.max_polygon_vertices) {
            return Err(format!(
                "max_polygon_vertices must be within 3..={MAX_POLYGON_VERTICES}, got {}",
                self.max_polygon_vertices
            ));
        }
        Ok(())
    }
}

/// Whether a `vk_id` is a sensible circuit-version identifier: non-empty, at
/// most [`MAX_VK_ID_LEN`] bytes, ASCII alphanumeric plus `-`, `_`, `.`.
pub fn validate_vk_id(vk_id: &str) -> std::result::Result<(), String> {
    if vk_id.is_empty() {
        return Err("vk_id must not be empty".to_string());
    }
    if vk_id.len() > MAX_VK_ID_LEN {
        return Err(format!(
            "vk_id must be at most {MAX_VK_ID_LEN} bytes, got {}",
            vk_id.len()
        ));
    }
    if !vk_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "vk_id may only contain ASCII alphanumerics, '-', '_' and '.', got {vk_id:?}"
        ));
    }
    Ok(())
}

/// A serializable ZK-location proof and its public binding fields.
///
/// Field types are FFI-mappable (`Vec<u8>`, `String`); the struct is carried in
/// `PresenceEvidence.raw` via [`ZkProof::to_raw`] and read back with
/// [`ZkProof::from_raw`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkProof {
    /// Canonical compressed Groth16 proof encoding (BLS12-381).
    pub proof_bytes: Vec<u8>,
    /// Circuit version → verifying key, e.g. `"zk-loc-v1"`.
    pub vk_id: String,
    /// Public input `H = H(nonce ‖ challenge_id ‖ issued_at)` (32 bytes).
    pub nonce_hash: Vec<u8>,
    /// Commitment to the exact input polygon and coordinate scale (32 bytes).
    pub polygon_hash: Vec<u8>,
}

impl ZkProof {
    /// Encode the proof as the `PresenceEvidence.raw` map used by the provider.
    ///
    /// Keys: `scheme`, `proof` (base64url, no padding), `vk_id`, `nonce_hash`
    /// and `polygon_hash` (lower-case hex).
    pub fn to_raw(&self) -> BTreeMap<String, Value> {
        let mut raw = BTreeMap::new();
        raw.insert(
            "scheme".to_string(),
            Value::String(PROOF_SCHEME.to_string()),
        );
        raw.insert(
            "proof".to_string(),
            Value::String(URL_SAFE_NO_PAD.encode(&self.proof_bytes)),
        );
        raw.insert("vk_id".to_string(), Value::String(self.vk_id.clone()));
        raw.insert(
            "nonce_hash".to_string(),
            Value::String(hex_encode(&self.nonce_hash)),
        );
        raw.insert(
            "polygon_hash".to_string(),
            Value::String(hex_encode(&self.polygon_hash)),
        );
        raw
    }

    /// Parse the `raw` map produced by [`ZkProof::to_raw`].
    ///
    /// Returns `Err` when a field is missing, has the wrong type, the scheme is
    /// not [`PROOF_SCHEME`], or a hex/base64 field is malformed. The verifier
    /// treats any error as a rejected proof.
    pub fn from_raw(raw: &BTreeMap<String, Value>) -> Result<Self> {
        let scheme = raw.get("scheme").and_then(Value::as_str).ok_or_else(|| {
            Error::Verification("zk-location raw evidence is missing 'scheme'".into())
        })?;
        if scheme != PROOF_SCHEME {
            return Err(Error::Verification(format!(
                "unsupported zk-location proof scheme {scheme:?}, expected {PROOF_SCHEME:?}"
            )));
        }
        let proof_b64 = raw.get("proof").and_then(Value::as_str).ok_or_else(|| {
            Error::Verification("zk-location raw evidence is missing 'proof'".into())
        })?;
        let proof_bytes = URL_SAFE_NO_PAD.decode(proof_b64).map_err(|e| {
            Error::Verification(format!("zk-location proof is not valid base64url: {e}"))
        })?;
        let vk_id = raw.get("vk_id").and_then(Value::as_str).ok_or_else(|| {
            Error::Verification("zk-location raw evidence is missing 'vk_id'".into())
        })?;
        let nonce_hash = raw
            .get("nonce_hash")
            .and_then(Value::as_str)
            .and_then(hex_decode)
            .ok_or_else(|| {
                Error::Verification("zk-location raw evidence has a bad 'nonce_hash'".into())
            })?;
        let polygon_hash = raw
            .get("polygon_hash")
            .and_then(Value::as_str)
            .and_then(hex_decode)
            .ok_or_else(|| {
                Error::Verification("zk-location raw evidence has a bad 'polygon_hash'".into())
            })?;
        if nonce_hash.len() != HASH_LEN || polygon_hash.len() != HASH_LEN {
            return Err(Error::Verification(format!(
                "zk-location raw evidence hashes must be {HASH_LEN} bytes each"
            )));
        }
        Ok(Self {
            proof_bytes,
            vk_id: vk_id.to_string(),
            nonce_hash,
            polygon_hash,
        })
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // Writing into a String is infallible.
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(u8::try_from(hi * 16 + lo).ok()?);
    }
    Some(out)
}

fn provider_error(message: impl Into<String>) -> Error {
    Error::Provider(PROVIDER_ID.to_string(), message.into())
}

fn serialize_compressed<T: CanonicalSerialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(value.serialized_size(Compress::Yes));
    value
        .serialize_compressed(&mut bytes)
        .map_err(|e| Error::Serialization(format!("zk-location key serialization failed: {e}")))?;
    Ok(bytes)
}

/// Holds the proving key (and the matching verifying key) for one circuit.
///
/// The key pairs the fixed-shape circuit with `vk_id` and [`ZkCircuitParams`].
/// See the module docs for the trusted-setup caveat.
#[derive(Clone)]
pub struct ZkProver {
    vk_id: String,
    params: ZkCircuitParams,
    pk: ProvingKey<Bls12_381>,
    vk: VerifyingKey<Bls12_381>,
}

impl fmt::Debug for ZkProver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZkProver")
            .field("vk_id", &self.vk_id)
            .field("params", &self.params)
            .field("public_inputs", &PUBLIC_INPUT_COUNT)
            .finish_non_exhaustive()
    }
}

impl ZkProver {
    /// Run a **fresh, in-process** trusted setup for the circuit.
    ///
    /// The setup randomness is taken from the OS and discarded. See the module
    /// docs: production deployments must use a ceremony-generated key instead.
    pub fn setup(vk_id: &str, params: ZkCircuitParams) -> Result<Self> {
        let mut rng = OsRng;
        Self::setup_with_rng(vk_id, params, &mut rng)
    }

    /// Deterministic setup from a caller-supplied seed.
    ///
    /// **Development and tests only**: anyone who knows the seed can derive the
    /// toxic waste and forge proofs for this key. Never use a public or
    /// low-entropy seed in production.
    pub fn setup_with_seed(vk_id: &str, params: ZkCircuitParams, seed: [u8; 32]) -> Result<Self> {
        let mut rng = ChaCha20Rng::from_seed(seed);
        Self::setup_with_rng(vk_id, params, &mut rng)
    }

    /// Setup with a caller-provided RNG (used by [`ZkProver::setup`] and
    /// [`ZkProver::setup_with_seed`]).
    pub fn setup_with_rng<R: RngCore + CryptoRng>(
        vk_id: &str,
        params: ZkCircuitParams,
        rng: &mut R,
    ) -> Result<Self> {
        validate_circuit_identity(vk_id, &params)?;
        let circuit = ZkLocationCircuit {
            public: PublicInputs::dummy(),
            witness: None,
        };
        let (pk, vk) = Groth16::<Bls12_381>::circuit_specific_setup(circuit, rng)
            .map_err(|e| provider_error(format!("zk-location Groth16 setup failed: {e}")))?;
        Ok(Self {
            vk_id: vk_id.to_string(),
            params,
            pk,
            vk,
        })
    }

    /// Rebuild a prover from previously serialized keys (production path).
    ///
    /// Both keys must be compressed arkworks encodings for the fixed
    /// zk-location circuit; the embedded verifying key must equal `vk_bytes`.
    pub fn from_keys(
        vk_id: &str,
        params: ZkCircuitParams,
        pk_bytes: &[u8],
        vk_bytes: &[u8],
    ) -> Result<Self> {
        validate_circuit_identity(vk_id, &params)?;
        let pk = ProvingKey::<Bls12_381>::deserialize_compressed(pk_bytes).map_err(|e| {
            Error::Serialization(format!("zk-location proving key is invalid: {e}"))
        })?;
        let vk = VerifyingKey::<Bls12_381>::deserialize_compressed(vk_bytes).map_err(|e| {
            Error::Serialization(format!("zk-location verifying key is invalid: {e}"))
        })?;
        check_verifying_key_shape(&vk)?;
        if pk.vk != vk {
            return Err(Error::Serialization(
                "zk-location proving key does not match the verifying key".to_string(),
            ));
        }
        Ok(Self {
            vk_id: vk_id.to_string(),
            params,
            pk,
            vk,
        })
    }

    /// The `vk_id` this key pair is registered under.
    pub fn vk_id(&self) -> &str {
        &self.vk_id
    }

    /// The circuit parameters this key pair was set up for.
    pub fn params(&self) -> &ZkCircuitParams {
        &self.params
    }

    /// Compressed verifying key bytes (for [`crate::ZkLocationVerifier`]).
    pub fn verifying_key_bytes(&self) -> Result<Vec<u8>> {
        serialize_compressed(&self.vk)
    }

    /// Compressed proving key bytes (to persist for [`ZkProver::from_keys`]).
    pub fn proving_key_bytes(&self) -> Result<Vec<u8>> {
        serialize_compressed(&self.pk)
    }

    /// The verifying key embedded in this prover.
    pub fn verifying_key(&self) -> &VerifyingKey<Bls12_381> {
        &self.vk
    }

    /// Prove that `point` lies inside `polygon`, bound to `nonce_hash`.
    ///
    /// `nonce_hash` must be the 32-byte [`crate::binding_hash`] of the fresh
    /// challenge (see [`crate::challenge_binding_hash`]). The witness point is
    /// **never** included in the returned proof or in any error message.
    ///
    /// # Errors
    ///
    /// - invalid / degenerate / self-intersecting / oversized polygon;
    /// - point outside the polygon or outside the quantized grid range (the
    ///   circuit would be unsatisfiable, so no proof exists and none is
    ///   fabricated);
    /// - malformed `nonce_hash` (must be exactly 32 bytes);
    /// - an internal proving/serialization failure.
    pub fn prove(
        &self,
        point: &GeoPoint,
        polygon: &[GeoPoint],
        nonce_hash: &[u8],
    ) -> Result<ZkProof> {
        let hash: [u8; HASH_LEN] = nonce_hash.try_into().map_err(|_| {
            provider_error(format!(
                "zk-location nonce hash must be {HASH_LEN} bytes, got {}",
                nonce_hash.len()
            ))
        })?;

        // 1. Validate + quantize the public polygon and triangulate it.
        let quantized = quantize_polygon(
            polygon,
            self.params.coordinate_scale,
            self.params.max_polygon_vertices,
        )
        .map_err(|e| provider_error(format!("zk-location rejected polygon: {e}")))?;

        // 2. Quantize the secret witness point. Points outside the quantized
        //    bounding box cannot be represented in 32 bits and are rejected;
        //    an inside point is always in range.
        let grid = quantized
            .quantize(point)
            .ok_or_else(|| provider_error("zk-location witness is not a finite WGS84 point"))?;
        if !grid.in_circuit_range() {
            return Err(provider_error(
                "zk-location witness is outside the polygon's quantized grid range",
            ));
        }
        let x = u32::try_from(grid.x).map_err(|_| provider_error("witness x out of range"))?;
        let y = u32::try_from(grid.y).map_err(|_| provider_error("witness y out of range"))?;

        // 3. Pick a triangle that contains the point. If none does, the witness
        //    is outside the polygon: refuse to prove (fail closed, no fake proof).
        let triangle_index = quantized
            .triangles
            .iter()
            .position(|tri| point_in_triangle(grid, tri[0], tri[1], tri[2]))
            .ok_or_else(|| {
                provider_error("zk-location witness is outside the polygon; refusing to prove")
            })?;

        // 4. Public statement: padded triangle table + binding hash.
        let public = PublicInputs::from_quantized_polygon(&quantized, &hash)
            .map_err(|e| provider_error(format!("zk-location could not build statement: {e}")))?;

        // 5. Prove.
        let circuit = ZkLocationCircuit {
            public,
            witness: Some(CircuitWitness {
                x,
                y,
                triangle_index,
            }),
        };
        let mut rng = OsRng;
        let proof = Groth16::<Bls12_381>::prove(&self.pk, circuit, &mut rng)
            .map_err(|e| provider_error(format!("zk-location proving failed: {e}")))?;
        let proof_bytes = serialize_compressed(&proof)?;

        Ok(ZkProof {
            proof_bytes,
            vk_id: self.vk_id.clone(),
            nonce_hash: hash.to_vec(),
            polygon_hash: polygon_hash(polygon, self.params.coordinate_scale).to_vec(),
        })
    }
}

pub(crate) fn validate_circuit_identity(vk_id: &str, params: &ZkCircuitParams) -> Result<()> {
    validate_vk_id(vk_id).map_err(provider_error)?;
    params.validate().map_err(provider_error)?;
    Ok(())
}

/// Check that a verifying key really belongs to the fixed zk-location circuit
/// (the number of IC points equals the number of public inputs plus one).
///
/// This is a **shape** check only: it proves the key has the right circuit
/// dimension, but does **not** cryptographically bind the key to any particular
/// `vk_id` or to a specific trusted-setup ceremony. The operator owns that
/// mapping (`vk_id` → persisted key) and must load the correct key for each
/// circuit version.
pub(crate) fn check_verifying_key_shape(vk: &VerifyingKey<Bls12_381>) -> Result<()> {
    let expected = PUBLIC_INPUT_COUNT + 1;
    if vk.gamma_abc_g1.len() != expected {
        return Err(Error::Verification(format!(
            "zk-location verifying key has the wrong circuit shape: expected {expected} IC points, got {}",
            vk.gamma_abc_g1.len()
        )));
    }
    Ok(())
}
