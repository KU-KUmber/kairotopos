//! Statement binding: SHA-256 hashes that tie a proof to exactly one challenge
//! and one polygon.
//!
//! The design's statement is
//!
//! > ∃ P : `inside(G, P)` ∧ `H = H(nonce ‖ challenge_id ‖ issued_at)`
//!
//! `H` ([`binding_hash`]) is a public input of the circuit, so a proof made for
//! one challenge cannot be replayed against another: the verifier recomputes
//! `H` from the challenge it is checking and rejects unless the proof was
//! produced for that exact hash. Encoding is length-prefixed (and domain
//! separated) so the concatenation is unambiguous.

use kairotopos_core::types::{GeoPoint, PresenceChallenge};
use sha2::{Digest, Sha256};

/// Length in bytes of the challenge binding hash and the polygon hash.
pub const HASH_LEN: usize = 32;

const BINDING_DOMAIN: &[u8] = b"kairotopos.zk-location.binding.v1";
const POLYGON_DOMAIN: &[u8] = b"kairotopos.zk-location.polygon.v1";

/// `H(nonce ‖ challenge_id ‖ issued_at)` — the challenge-binding public input.
///
/// The encoding is domain-separated and length-prefixed:
/// `domain ‖ len(nonce) as u32 LE ‖ nonce ‖ len(challenge_id) as u32 LE ‖
/// challenge_id ‖ issued_at as u64 LE`.
///
/// `issued_at` is part of the hash, so a proof is bound not only to the nonce
/// but also to the challenge's issuance timestamp.
pub fn binding_hash(nonce: &str, challenge_id: &str, issued_at: u64) -> [u8; HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(BINDING_DOMAIN);
    hasher.update((nonce.len() as u32).to_le_bytes());
    hasher.update(nonce.as_bytes());
    hasher.update((challenge_id.len() as u32).to_le_bytes());
    hasher.update(challenge_id.as_bytes());
    hasher.update(issued_at.to_le_bytes());
    hasher.finalize().into()
}

/// Convenience wrapper around [`binding_hash`] for a [`PresenceChallenge`].
pub fn challenge_binding_hash(challenge: &PresenceChallenge) -> [u8; HASH_LEN] {
    binding_hash(&challenge.nonce, &challenge.id, challenge.issued_at)
}

/// Commitment to the exact input polygon (raw IEEE-754 bits, in vertex order)
/// and the coordinate scale.
///
/// This is an *additional* binding carried in [`crate::ZkProof`]; the circuit
/// itself is bound to the quantized triangle table derived from the polygon.
/// Comparing this hash as well means that even a sub-grid tamper of a vertex
/// (which might quantize to the same table) is rejected by the verifier.
///
/// `-0.0` and `+0.0` are normalized to the same bits before hashing: they are
/// numerically equal and quantize identically, so a proof produced against one
/// spelling must verify against the other.
pub fn polygon_hash(polygon: &[GeoPoint], coordinate_scale: u32) -> [u8; HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(POLYGON_DOMAIN);
    hasher.update(coordinate_scale.to_le_bytes());
    hasher.update((polygon.len() as u32).to_le_bytes());
    for vertex in polygon {
        hasher.update(
            normalize_signed_zero(vertex.latitude)
                .to_bits()
                .to_le_bytes(),
        );
        hasher.update(
            normalize_signed_zero(vertex.longitude)
                .to_bits()
                .to_le_bytes(),
        );
    }
    hasher.finalize().into()
}

/// Map `-0.0` to `+0.0` so that IEEE-754 signed zero does not change the hash.
fn normalize_signed_zero(value: f64) -> f64 {
    if value == 0.0 {
        0.0
    } else {
        value
    }
}
