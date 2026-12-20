//! Server-side evidence re-verification hooks.
//!
//! Real cryptographic re-verification for each provider lives in the provider
//! crate (it implements the core [`EvidenceVerifier`] trait, so the
//! `kairotopos-verifier` server crate does not depend on the providers) and
//! the application injects it into the `ServerVerifier` hook map:
//!
//! * `zk-location` — `ZkLocationVerifier` in `kairotopos-provider-zk-location`
//!   (Groth16 proof re-check against the polygon + nonce binding).
//! * `nfc` — `SdmVerifier` in `kairotopos-provider-nfc` (NTAG 424 DNA AES-CMAC).
//! * `qr-dynamic` — `QrTotpEvidenceVerifier` in `kairotopos-provider-qr-dynamic`
//!   (re-reads the scanned QR proof from `evidence.raw`, re-checks challenge
//!   binding, scan age, and the TOTP at `evidence.collected_at`).
//! * `p2p-witness` — `P2pWitnessEvidenceVerifier` in
//!   `kairotopos-provider-p2p-witness` (re-verifies every counted witness
//!   Ed25519 signature over the challenge nonce, trust, freshness, dedupe, and
//!   quorum from `evidence.raw["proofs"]`).
//! * `tee-attest` — full App Attest / Play Integrity verification lives in
//!   `kairotopos-attestation`; the fail-closed placeholder below remains for
//!   deployments that have not injected a real verifier.
//!
//! The stubs here return [`EvidenceVerdict::Fail`], so the corresponding
//! evidence is dropped from the server's policy evaluation and can never
//! satisfy a server policy on its own.

use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{PresenceChallenge, PresenceEvidence, ProviderId};

/// Stub: full Apple App Attest / Google Play Integrity verification is P0-2
/// and is implemented by `AppAttestVerifier` / `PlayIntegrityVerifier` in
/// `kairotopos-attestation` (inject the real verifier into the hook map).
///
/// Until such a verifier is injected, a `tee-attest` assertion is an unverified
/// blob: this placeholder fails closed.
#[derive(Debug, Default)]
pub struct TeeAttestEvidenceVerifier;

impl EvidenceVerifier for TeeAttestEvidenceVerifier {
    fn provider_id(&self) -> ProviderId {
        "tee-attest".to_string()
    }

    fn verify(
        &self,
        _evidence: &PresenceEvidence,
        _challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        EvidenceVerdict::Fail(
            "unverifiable: no TEE attestation verifier is wired (inject AppAttestVerifier / PlayIntegrityVerifier)"
                .to_string(),
        )
    }
}

/// Stub: NTAG 424 DNA SDM (AES-CMAC) re-verification.
///
/// The real verifier is [`kairotopos_provider_nfc::SdmVerifier`], which the
/// application injects into the server's hook map (it implements
/// [`EvidenceVerifier`] directly, mirroring `ZkLocationVerifier`). This stub
/// stays here as a fail-closed placeholder for deployments that have not wired
/// a real SDM verifier; it returns [`EvidenceVerdict::Fail`] for every read.
#[derive(Debug, Default)]
pub struct NfcSdmEvidenceVerifier;

impl EvidenceVerifier for NfcSdmEvidenceVerifier {
    fn provider_id(&self) -> ProviderId {
        "nfc".to_string()
    }

    fn verify(
        &self,
        _evidence: &PresenceEvidence,
        _challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        EvidenceVerdict::Fail(
            "unverifiable: NTAG 424 DNA SDM verification is not wired (inject SdmVerifier)"
                .to_string(),
        )
    }
}
