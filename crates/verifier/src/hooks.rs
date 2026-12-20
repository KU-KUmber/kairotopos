//! Server-side evidence re-verification hooks.
//!
//! The real cryptographic re-verification for each provider is split across
//! phases:
//!
//! * `zk-location` — wired in `kairotopos-provider-zk-location`
//!   (`impl EvidenceVerifier for ZkLocationVerifier`); the application injects
//!   it into the hook map.
//! * `tee-attest` (App Attest / Play Integrity), `nfc` (NTAG 424 DNA SDM), and
//!   `p2p-witness` (witness signature re-check) — stubs here that fail closed
//!   until their real verification lands (P0-2 / P0-6 / P0-7).
//!
//! A stub returns [`EvidenceVerdict::Fail`], so the corresponding evidence is
//! dropped from the server's policy evaluation and can never satisfy a server
//! policy on its own.

use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{PresenceChallenge, PresenceEvidence, ProviderId};

/// Stub: full Apple App Attest / Google Play Integrity verification is P0-2.
///
/// Until the server parses the CBOR/JWS assertion and checks the certificate /
/// signature chain, a `tee-attest` assertion is an unverified blob.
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
            "unverifiable: TEE attestation verification is not yet implemented".to_string(),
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

/// Stub: p2p-witness signature re-check requires enrolled witness keys.
#[derive(Debug, Default)]
pub struct P2pWitnessEvidenceVerifier;

impl EvidenceVerifier for P2pWitnessEvidenceVerifier {
    fn provider_id(&self) -> ProviderId {
        "p2p-witness".to_string()
    }

    fn verify(
        &self,
        _evidence: &PresenceEvidence,
        _challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        EvidenceVerdict::Fail(
            "unverifiable: p2p-witness signature re-check is not yet implemented".to_string(),
        )
    }
}

/// Stub: server-side TOTP re-check for the QR flow is optional and not yet
/// wired (it needs the shared TOTP secret on the server).
#[derive(Debug, Default)]
pub struct QrTotpEvidenceVerifier;

impl EvidenceVerifier for QrTotpEvidenceVerifier {
    fn provider_id(&self) -> ProviderId {
        "qr-dynamic".to_string()
    }

    fn verify(
        &self,
        _evidence: &PresenceEvidence,
        _challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        EvidenceVerdict::Fail(
            "unverifiable: server-side TOTP re-check is not yet implemented".to_string(),
        )
    }
}
