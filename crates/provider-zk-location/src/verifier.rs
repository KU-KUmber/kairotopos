//! Server-side verification helper for zk-location proofs.
//!
//! This is **not** part of the [`PresenceProvider`](kairotopos_core::PresenceProvider)
//! contract: a client can always generate a valid proof for a fabricated point
//! inside the geofence, so the proof is only meaningful when the **server**
//! re-verifies it against the public polygon and the fresh challenge binding.
//!
//! The verifier reconstructs the public statement itself from the polygon and
//! the challenge — it never trusts the prover's claimed `nonce_hash` or
//! `polygon_hash`; those fields are only compared as an extra consistency
//! check:
//!
//! 1. `proof.vk_id` must equal the key's pinned `vk_id`.
//! 2. `proof.nonce_hash` must equal the expected `H` (and `H` is rebuilt from
//!    the challenge in [`ZkLocationVerifier::verify_challenge_proof`]).
//! 3. `proof.polygon_hash` must equal the commitment of the supplied polygon.
//! 4. The polygon is re-validated, re-quantized and deterministically
//!    re-triangulated; the resulting triangle table is the circuit's public
//!    input.
//! 5. The Groth16 proof is checked against the pinning verifying key and those
//!    public inputs.
//!
//! Any failure returns `false`; malformed attacker-controlled bytes never
//! panic.

use std::fmt;

use ark_bls12_381::Bls12_381;
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{
    EvidenceKind, GeoPoint, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::{Error, Result};

use crate::binding::{challenge_binding_hash, polygon_hash, HASH_LEN};
use crate::circuit::{PublicInputs, PUBLIC_INPUT_COUNT};
use crate::polygon::quantize_polygon;
use crate::proof::{
    check_verifying_key_shape, validate_circuit_identity, validate_vk_id, ZkCircuitParams, ZkProof,
    ZkProver,
};
use crate::provider::PROVIDER_ID;

/// Server-side verifier: holds one verifying key pinned to one `vk_id` and one
/// circuit parameter set.
#[derive(Clone)]
pub struct ZkLocationVerifier {
    vk_id: String,
    params: ZkCircuitParams,
    vk: VerifyingKey<Bls12_381>,
    prepared: PreparedVerifyingKey<Bls12_381>,
}

impl fmt::Debug for ZkLocationVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZkLocationVerifier")
            .field("vk_id", &self.vk_id)
            .field("params", &self.params)
            .field("public_inputs", &PUBLIC_INPUT_COUNT)
            .finish_non_exhaustive()
    }
}

impl ZkLocationVerifier {
    /// Build a verifier from a compressed verifying key (the production path:
    /// the key comes from the trusted setup ceremony, not from the prover).
    ///
    /// Rejects keys whose circuit shape does not match the fixed zk-location
    /// circuit, so a wrong or truncated key fails closed instead of panicking.
    pub fn from_verifying_key_bytes(
        vk_id: &str,
        params: ZkCircuitParams,
        vk_bytes: &[u8],
    ) -> Result<Self> {
        validate_circuit_identity(vk_id, &params)?;
        let vk = VerifyingKey::<Bls12_381>::deserialize_compressed(vk_bytes).map_err(|e| {
            Error::Verification(format!("zk-location verifying key is invalid: {e}"))
        })?;
        Self::from_verifying_key(vk_id, params, vk)
    }

    /// Build a verifier from an already-deserialized verifying key.
    pub fn from_verifying_key(
        vk_id: &str,
        params: ZkCircuitParams,
        vk: VerifyingKey<Bls12_381>,
    ) -> Result<Self> {
        validate_vk_id(vk_id).map_err(Error::Verification)?;
        params.validate().map_err(Error::Verification)?;
        check_verifying_key_shape(&vk)?;
        let prepared = prepare_verifying_key(&vk);
        Ok(Self {
            vk_id: vk_id.to_string(),
            params,
            vk,
            prepared,
        })
    }

    /// Convenience for tests / single-process demos: trust the verifying key
    /// embedded in `prover`. In production load the key from the ceremony
    /// artifacts with [`ZkLocationVerifier::from_verifying_key_bytes`].
    pub fn from_prover(prover: &ZkProver) -> Result<Self> {
        Self::from_verifying_key(
            prover.vk_id(),
            prover.params().clone(),
            prover.verifying_key().clone(),
        )
    }

    /// The circuit version this verifier is pinned to.
    pub fn vk_id(&self) -> &str {
        &self.vk_id
    }

    /// The circuit parameters this verifier is pinned to.
    pub fn params(&self) -> &ZkCircuitParams {
        &self.params
    }

    /// Compressed verifying key bytes.
    pub fn verifying_key_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.vk.serialize_compressed(&mut bytes).map_err(|e| {
            Error::Serialization(format!("zk-location vk serialization failed: {e}"))
        })?;
        Ok(bytes)
    }

    /// Verify a proof against the public polygon and the expected challenge
    /// binding hash `H`.
    ///
    /// `nonce_hash` is the value the **server** computed (e.g. with
    /// [`challenge_binding_hash`]); it must be exactly [`HASH_LEN`] bytes.
    /// Returns `true` only if the proof is valid for this exact statement.
    pub fn verify_proof(&self, proof: &ZkProof, polygon: &[GeoPoint], nonce_hash: &[u8]) -> bool {
        // 1. Shape / identity / binding checks (cheap, no cryptography yet).
        if nonce_hash.len() != HASH_LEN {
            return false;
        }
        let Ok(hash) = <[u8; HASH_LEN]>::try_from(nonce_hash) else {
            return false;
        };
        if proof.vk_id != self.vk_id {
            return false;
        }
        if proof.nonce_hash.as_slice() != nonce_hash {
            return false;
        }
        if proof.polygon_hash.as_slice() != polygon_hash(polygon, self.params.coordinate_scale) {
            return false;
        }

        // 2. Rebuild the public statement from the polygon itself: validate,
        //    quantize, triangulate deterministically. Anything invalid fails
        //    closed.
        let Ok(quantized) = quantize_polygon(
            polygon,
            self.params.coordinate_scale,
            self.params.max_polygon_vertices,
        ) else {
            return false;
        };
        let Ok(public) = PublicInputs::from_quantized_polygon(&quantized, &hash) else {
            return false;
        };
        let inputs = public.to_field_elements();
        if inputs.len() != PUBLIC_INPUT_COUNT {
            return false;
        }

        // 3. Parse the proof strictly (no trailing bytes, validated points).
        let mut reader: &[u8] = proof.proof_bytes.as_slice();
        let Ok(parsed) = Proof::<Bls12_381>::deserialize_compressed(&mut reader) else {
            return false;
        };
        if !reader.is_empty() {
            return false;
        }

        // 4. Pairing check against the pinned verifying key and public inputs.
        matches!(
            Groth16::<Bls12_381>::verify_with_processed_vk(&self.prepared, &inputs, &parsed),
            Ok(true)
        )
    }

    /// Verify a proof against the polygon carried by `challenge`, using the
    /// challenge binding hash `H = H(nonce ‖ challenge_id ‖ issued_at)`.
    ///
    /// Returns `false` when the challenge carries no polygon, the polygon is
    /// invalid, or the proof was made for another challenge/polygon.
    pub fn verify_challenge_proof(&self, proof: &ZkProof, challenge: &PresenceChallenge) -> bool {
        let Some(polygon) = challenge.geo.as_ref().and_then(|geo| geo.polygon.as_ref()) else {
            return false;
        };
        let hash = challenge_binding_hash(challenge);
        self.verify_proof(proof, polygon, &hash)
    }

    /// Verify the zk-location `PresenceEvidence` emitted by the provider
    /// against the challenge it claims to answer.
    ///
    /// Checks the evidence's kind/provider/challenge/nonce fields, parses
    /// `raw` back into a [`ZkProof`] (see [`ZkProof::from_raw`]), and runs
    /// [`ZkLocationVerifier::verify_challenge_proof`]. Confidence and policy
    /// are intentionally not judged here — use a `Policy` for that.
    pub fn verify_evidence(
        &self,
        evidence: &PresenceEvidence,
        challenge: &PresenceChallenge,
    ) -> bool {
        if evidence.kind != EvidenceKind::ZkLocation {
            return false;
        }
        if evidence.provider_id != PROVIDER_ID {
            return false;
        }
        if evidence.challenge_id != challenge.id || evidence.nonce != challenge.nonce {
            return false;
        }
        let Some(raw) = evidence.raw.as_ref() else {
            return false;
        };
        let Ok(proof) = ZkProof::from_raw(raw) else {
            return false;
        };
        self.verify_challenge_proof(&proof, challenge)
    }
}

impl EvidenceVerifier for ZkLocationVerifier {
    fn provider_id(&self) -> ProviderId {
        PROVIDER_ID.to_string()
    }

    fn verify(
        &self,
        evidence: &PresenceEvidence,
        challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        if self.verify_evidence(evidence, challenge) {
            EvidenceVerdict::Pass
        } else {
            EvidenceVerdict::Fail("zk-location proof verification failed".to_string())
        }
    }
}

impl ZkLocationVerifier {
    /// Wrap this verifier as a server-side evidence re-verification hook.
    pub fn into_evidence_verifier(self) -> std::sync::Arc<dyn EvidenceVerifier> {
        std::sync::Arc::new(self)
    }
}
