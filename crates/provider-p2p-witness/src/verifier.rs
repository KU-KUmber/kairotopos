//! Server-side re-verification of `p2p-witness` evidence.
//!
//! The client provider writes the counted (valid) witness proofs into
//! `PresenceEvidence.raw["proofs"]` (see [`crate::encode_raw_proofs`]). The
//! counters in `raw` are advisory only: this verifier re-checks every proof's
//! Ed25519 signature over the challenge nonce ([`crate::witness_signing_message`])
//! against the enrolled trusted keys, the proof freshness, distinct-key dedupe,
//! and the quorum.
//!
//! Configuration is [`P2pWitnessEvidenceConfig`]: the trusted witness keys,
//! the quorum threshold `k`, `max_proof_age_ms`, and `max_future_skew_ms`.
//! Register the verifier on the server with
//! `ServerVerifier::with_evidence_verifier(Arc::new(verifier))`.
//!
//! Fail-closed: a malformed proof list, an untrusted key, a stale or
//! future-dated proof, or a bad signature yields [`EvidenceVerdict::Fail`]
//! (the evidence is dropped). Duplicate keys count once and never raise the
//! quorum; client-asserted counts are ignored.

use std::collections::HashSet;

use kairotopos_core::challenge::{system_time_ms, ALLOWED_CLOCK_SKEW_MS};
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId};

use crate::{decode_raw_proofs, decode_trusted_key, PROVIDER_ID, RAW_PROOFS_KEY};

/// Tunable policy for server-side `p2p-witness` evidence re-verification.
#[derive(Debug, Clone)]
pub struct P2pWitnessEvidenceConfig {
    /// Enrolled Ed25519 public keys of devices trusted to act as witnesses.
    /// Each entry must be a non-weak 32-byte Ed25519 public key.
    ///
    /// Empty by default: fail closed until the operator enrolls the trusted
    /// witness devices.
    pub trusted_witnesses: Vec<Vec<u8>>,
    /// Minimum number of *distinct* trusted witnesses with a valid proof.
    /// Must be at least 1. Defaults to `2` (anti-collusion).
    pub threshold_k: usize,
    /// Reject proofs older than this many milliseconds relative to the
    /// verifier's clock. Must be > 0.
    pub max_proof_age_ms: u64,
    /// Tolerate proofs timestamped at most this many milliseconds in the
    /// future (clock skew). Defaults to `ALLOWED_CLOCK_SKEW_MS`.
    pub max_future_skew_ms: u64,
}

impl Default for P2pWitnessEvidenceConfig {
    fn default() -> Self {
        Self {
            trusted_witnesses: Vec::new(),
            threshold_k: 2,
            max_proof_age_ms: 30_000,
            max_future_skew_ms: ALLOWED_CLOCK_SKEW_MS,
        }
    }
}

impl P2pWitnessEvidenceConfig {
    /// Validate that every field is sane and every trust anchor is a usable
    /// Ed25519 public key. Returns `Err` describing the first invalid field.
    ///
    /// The trust list is intentionally not required to hold at least
    /// `threshold_k` keys: an under-provisioned trust list can never reach
    /// quorum and simply fails closed during verification.
    pub fn validate(&self) -> std::result::Result<(), String> {
        let mut seen: HashSet<&[u8]> = HashSet::new();
        for (index, key) in self.trusted_witnesses.iter().enumerate() {
            if decode_trusted_key(key).is_none() {
                return Err(format!(
                    "trusted_witnesses[{index}] is not a valid non-weak 32-byte Ed25519 public key"
                ));
            }
            if !seen.insert(key.as_slice()) {
                return Err(format!(
                    "trusted_witnesses[{index}] duplicates an earlier trust anchor"
                ));
            }
        }
        if self.threshold_k == 0 {
            return Err("threshold_k must be at least 1".to_string());
        }
        if self.max_proof_age_ms == 0 {
            return Err("max_proof_age_ms must be > 0".to_string());
        }
        Ok(())
    }

    /// Return a copy with invalid or unsafe fields repaired:
    ///
    /// * malformed, weak, or duplicate trust anchors are dropped (the trust set
    ///   only shrinks — never trust a key the operator did not validly enroll);
    /// * `threshold_k == 0` becomes the default threshold;
    /// * `max_proof_age_ms == 0` becomes the default age window.
    pub fn sanitized(&self) -> Self {
        let defaults = Self::default();
        let mut seen: HashSet<&[u8]> = HashSet::new();
        let mut trusted_witnesses = Vec::with_capacity(self.trusted_witnesses.len());
        for key in &self.trusted_witnesses {
            if decode_trusted_key(key).is_some() && seen.insert(key.as_slice()) {
                trusted_witnesses.push(key.clone());
            }
        }
        Self {
            trusted_witnesses,
            threshold_k: if self.threshold_k == 0 {
                defaults.threshold_k
            } else {
                self.threshold_k
            },
            max_proof_age_ms: if self.max_proof_age_ms == 0 {
                defaults.max_proof_age_ms
            } else {
                self.max_proof_age_ms
            },
            max_future_skew_ms: self.max_future_skew_ms,
        }
    }
}

/// Server-side verifier for `p2p-witness` evidence.
///
/// Holds the trust list and quorum/freshness policy and re-verifies the proofs
/// persisted in `evidence.raw["proofs"]`; see the module docs for the exact
/// checks.
#[derive(Debug, Clone)]
pub struct P2pWitnessEvidenceVerifier {
    config: P2pWitnessEvidenceConfig,
    now_ms: Option<u64>,
}

impl P2pWitnessEvidenceVerifier {
    /// Create a verifier from a config. Invalid fields are sanitized (fail
    /// closed: malformed or duplicate trust anchors are dropped, never added).
    pub fn new(config: P2pWitnessEvidenceConfig) -> Self {
        Self {
            config: config.sanitized(),
            now_ms: None,
        }
    }

    /// Convenience: trust `trusted_witnesses` with quorum `threshold_k` and the
    /// default freshness window.
    pub fn from_trusted_keys(trusted_witnesses: Vec<Vec<u8>>, threshold_k: usize) -> Self {
        Self::new(P2pWitnessEvidenceConfig {
            trusted_witnesses,
            threshold_k,
            ..P2pWitnessEvidenceConfig::default()
        })
    }

    /// Override the verifier's clock for deterministic tests; defaults to
    /// system time.
    pub fn with_now_ms(mut self, value: u64) -> Self {
        self.now_ms = Some(value);
        self
    }

    /// The sanitized configuration in effect.
    pub fn config(&self) -> &P2pWitnessEvidenceConfig {
        &self.config
    }

    fn now(&self) -> std::result::Result<u64, String> {
        match self.now_ms {
            Some(ms) => Ok(ms),
            None => system_time_ms().map_err(|e| format!("system clock unavailable: {e}")),
        }
    }

    /// Re-verify one piece of `p2p-witness` evidence against `challenge`.
    ///
    /// Counts in `raw` are ignored. The proof list must exist, decode cleanly,
    /// and contain at least `threshold_k` distinct trusted witnesses whose
    /// proofs are fresh and carry a valid Ed25519 signature over
    /// `challenge.nonce`.
    pub fn verify_evidence(
        &self,
        evidence: &PresenceEvidence,
        challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        if evidence.provider_id != PROVIDER_ID {
            return fail(format!(
                "p2p-witness verifier received evidence for provider '{}'",
                evidence.provider_id
            ));
        }
        if evidence.kind != EvidenceKind::P2pWitness {
            return fail("p2p-witness evidence has the wrong EvidenceKind");
        }
        if evidence.challenge_id != challenge.id || evidence.nonce != challenge.nonce {
            return fail("p2p-witness evidence is not bound to this challenge (id/nonce mismatch)");
        }
        let Some(raw) = evidence.raw.as_ref() else {
            return fail("p2p-witness evidence has no raw proof material");
        };
        let Some(proofs_value) = raw.get(RAW_PROOFS_KEY) else {
            return fail("p2p-witness evidence is missing raw 'proofs'");
        };
        let proofs = match decode_raw_proofs(proofs_value) {
            Ok(proofs) => proofs,
            Err(e) => return fail(format!("p2p-witness raw proofs are malformed: {e}")),
        };

        let now = match self.now() {
            Ok(now) => now,
            Err(reason) => return fail(reason),
        };
        let trusted: HashSet<&[u8]> = self
            .config
            .trusted_witnesses
            .iter()
            .map(Vec::as_slice)
            .collect();
        let required = self.config.threshold_k.max(1);
        // Count distinct witness keys only: one enrolled key cannot satisfy a
        // k > 1 quorum by repeating its proof.
        let mut counted: HashSet<&[u8]> = HashSet::new();

        for (index, proof) in proofs.iter().enumerate() {
            if proof.witness_device_id.trim().is_empty() {
                return fail(format!(
                    "raw proofs[{index}] has an empty witness_device_id"
                ));
            }
            if !trusted.contains(proof.witness_public_key.as_slice()) {
                return fail(format!(
                    "raw proofs[{index}] is signed by an untrusted witness key"
                ));
            }
            if proof.t_ms > now.saturating_add(self.config.max_future_skew_ms) {
                return fail(format!("raw proofs[{index}] is timestamped in the future"));
            }
            if now.saturating_sub(proof.t_ms) > self.config.max_proof_age_ms {
                return fail(format!("raw proofs[{index}] is stale"));
            }
            if !proof.has_valid_signature(&challenge.nonce) {
                return fail(format!(
                    "raw proofs[{index}] has an invalid Ed25519 signature over the challenge nonce"
                ));
            }
            counted.insert(proof.witness_public_key.as_slice());
        }

        if counted.len() < required {
            return fail(format!(
                "p2p-witness quorum not met: {} distinct valid trusted witness key(s), need {required}",
                counted.len()
            ));
        }
        EvidenceVerdict::Pass
    }
}

fn fail(reason: impl Into<String>) -> EvidenceVerdict {
    EvidenceVerdict::Fail(reason.into())
}

impl EvidenceVerifier for P2pWitnessEvidenceVerifier {
    fn provider_id(&self) -> ProviderId {
        PROVIDER_ID.to_string()
    }

    fn verify(
        &self,
        evidence: &PresenceEvidence,
        challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        self.verify_evidence(evidence, challenge)
    }
}
