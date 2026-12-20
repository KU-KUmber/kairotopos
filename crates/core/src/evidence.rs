//! Server-side evidence re-verification contract.
//!
//! The server is authoritative: the client's per-provider `PresenceEvidence`
//! (including any self-asserted confidence, scores and anti-spoof flags) is not
//! trusted on its own. For providers that *can* be re-checked cryptographically
//! (ZK proofs, Ed25519/MAC signatures, NTAG SDM MACs, attestation assertions),
//! the server registers an [`EvidenceVerifier`] and re-runs the check. A
//! [`EvidenceVerdict::Fail`] drops that evidence from the server-side policy
//! evaluation.
//!
//! The contract references only core types, so provider crates can implement it
//! without a dependency cycle and the server crate consumes it generically.

use crate::types::{PresenceChallenge, PresenceEvidence, PresencePayload, ProviderId};

/// Outcome of a server-side evidence re-verification hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceVerdict {
    /// The evidence re-verified successfully; admit it.
    Pass,
    /// The evidence failed re-verification; drop it (confidence 0 for the
    /// server's policy evaluation).
    Fail(String),
    /// No hook is needed for this provider; the evidence is admitted as-is
    /// (it is an unverifiable client hint that policy must not rely on alone).
    NotApplicable,
}

/// Per-provider hook outcome, surfaced in the server verification result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceStatus {
    pub provider_id: ProviderId,
    pub verdict: EvidenceVerdict,
}

/// Server-side evidence re-verification hook.
///
/// Implementations live in provider crates (e.g. `ZkLocationVerifier` in
/// `kairotopos-provider-zk-location`) or as stubs in the server crate. The
/// server injects them into the hook map keyed by [`EvidenceVerifier::provider_id`].
pub trait EvidenceVerifier: Send + Sync {
    /// The provider id whose evidence this hook re-verifies.
    fn provider_id(&self) -> ProviderId;

    /// Re-verify one piece of evidence against the challenge it claims to answer.
    fn verify(&self, evidence: &PresenceEvidence, challenge: &PresenceChallenge)
        -> EvidenceVerdict;

    /// Re-verify one piece of evidence, also given the full canonical payload
    /// that accompanied it.
    ///
    /// Hooks that bind attestation to the *payload* (not just the challenge
    /// nonce) — e.g. App Attest `clientDataHash` / Play Integrity `requestHash`
    /// — override this and compute the binding hash from `payload`. The default
    /// delegates to [`Self::verify`] so existing hooks are unchanged.
    fn verify_with_payload(
        &self,
        evidence: &PresenceEvidence,
        challenge: &PresenceChallenge,
        _payload: &PresencePayload,
    ) -> EvidenceVerdict {
        self.verify(evidence, challenge)
    }
}
