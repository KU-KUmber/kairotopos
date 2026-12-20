//! # kairotopos-verifier
//!
//! Server-side validation for Kairotopos: verifies the integrity and freshness of a [`SignedPresencePayload`] produced by the client SDK, and validates TOTP tokens against a shared secret.
//!
//! The legacy [`PresencePayloadVerifier`] is a stateless "signature + freshness + decision" check.
//!
//! The newer [`ServerVerifier`] is the stateful, server-authoritative layer: it issues challenges, consumes nonces exactly once, binds audience, subject, action and policy, re-verifies evidence, and re-evaluates the server-side policy.

pub mod hooks;
pub mod issue;
pub mod policy_registry;
pub mod server;
pub mod store;

pub use hooks::{
    NfcSdmEvidenceVerifier, P2pWitnessEvidenceVerifier, QrTotpEvidenceVerifier,
    TeeAttestEvidenceVerifier,
};
pub use issue::{ChallengeIssuer, POLICY_ID_METADATA_KEY};
pub use policy_registry::PolicyRegistry;
pub use server::{
    KeyRegistry, MapKeyRegistry, ServerVerificationResult, ServerVerifier, SingleKeyRegistry,
    VerifyContext,
};
pub use store::{ChallengeRecord, ChallengeStore, InMemoryChallengeStore};

use kairotopos_core::challenge::{system_time_ms, validate_challenge};
use kairotopos_core::signer::{Ed25519Verifier, ED25519_ALGORITHM};
use kairotopos_core::types::{PresenceDecision, SignedPresencePayload, PAYLOAD_SCHEMA};
use kairotopos_core::Result;
use kairotopos_totp::{verify_totp, TotpAlgorithm, TotpVerification};

/// Outcome of a payload verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationResult {
    pub valid: bool,
    pub reason: Option<String>,
}

/// Verifies signed presence payloads against an Ed25519 public key.
///
/// **Legacy / not authoritative.** This is a stateless check (signature,
/// schema, freshness, `decision == Accepted`). It does **not** issue or
/// consume challenges, bind `audience`/`subject`/`action`/policy, re-verify
/// evidence, or re-evaluate the policy. Use the stateful [`ServerVerifier`]
/// for authoritative verification; keep this only for offline/legacy scenarios.
pub struct PresencePayloadVerifier {
    verifier: Ed25519Verifier,
    now_ms: Option<u64>,
    max_clock_skew_ms: u64,
}

impl PresencePayloadVerifier {
    /// Build a verifier from a 32-byte Ed25519 public key.
    pub fn new(public_key: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            verifier: Ed25519Verifier::from_public(public_key)?,
            now_ms: None,
            max_clock_skew_ms: 0,
        })
    }

    /// Override the current time for deterministic tests.
    pub fn now_ms(mut self, value: u64) -> Self {
        self.now_ms = Some(value);
        self
    }

    /// Extra tolerance added to every expiry check, in milliseconds.
    pub fn max_clock_skew_ms(mut self, value: u64) -> Self {
        self.max_clock_skew_ms = value;
        self
    }

    fn now(&self) -> Result<u64> {
        match self.now_ms {
            Some(ms) => Ok(ms),
            None => system_time_ms(),
        }
    }

    /// Verify, in order: algorithm, signature, schema, challenge structure,
    /// payload/challenge freshness, decision.
    ///
    /// Any `Err` returned from this method MUST be treated by the caller as a
    /// rejection, exactly like a `VerificationResult { valid: false, .. }`.
    pub fn verify(&self, envelope: &SignedPresencePayload) -> Result<VerificationResult> {
        let now = self.now()?;

        if envelope.algorithm != ED25519_ALGORITHM {
            return Ok(VerificationResult {
                valid: false,
                reason: Some(format!("unsupported algorithm: {}", envelope.algorithm)),
            });
        }

        if !self.verifier.verify_payload(envelope)? {
            return Ok(VerificationResult {
                valid: false,
                reason: Some("signature verification failed".to_string()),
            });
        }

        let payload = &envelope.payload;
        if payload.schema != PAYLOAD_SCHEMA {
            return Ok(VerificationResult {
                valid: false,
                reason: Some(format!("unsupported schema: {}", payload.schema)),
            });
        }

        if let Err(e) = validate_challenge(&payload.challenge, now) {
            return Ok(VerificationResult {
                valid: false,
                reason: Some(format!("invalid challenge: {e}")),
            });
        }

        if now > payload.expires_at.saturating_add(self.max_clock_skew_ms) {
            return Ok(VerificationResult {
                valid: false,
                reason: Some("payload expired".to_string()),
            });
        }
        if now
            > payload
                .challenge
                .expires_at
                .saturating_add(self.max_clock_skew_ms)
        {
            return Ok(VerificationResult {
                valid: false,
                reason: Some("challenge expired".to_string()),
            });
        }
        if payload.result.decision != PresenceDecision::Accepted {
            return Ok(VerificationResult {
                valid: false,
                reason: Some("decision is not accepted".to_string()),
            });
        }

        Ok(VerificationResult {
            valid: true,
            reason: None,
        })
    }
}

/// Server-side TOTP token validator with clock injection support.
pub struct TotpVerifier {
    secret: Vec<u8>,
    digits: u32,
    step_seconds: u64,
    window: i64,
    now_ms: Option<u64>,
}

impl TotpVerifier {
    pub fn new(secret: Vec<u8>) -> Self {
        Self {
            secret,
            digits: 6,
            step_seconds: 30,
            window: 1,
            now_ms: None,
        }
    }

    pub fn digits(mut self, value: u32) -> Self {
        self.digits = value;
        self
    }

    pub fn step_seconds(mut self, value: u64) -> Self {
        self.step_seconds = value;
        self
    }

    pub fn window(mut self, value: i64) -> Self {
        self.window = value;
        self
    }

    pub fn now_ms(mut self, value: u64) -> Self {
        self.now_ms = Some(value);
        self
    }

    fn now(&self) -> Result<u64> {
        match self.now_ms {
            Some(ms) => Ok(ms),
            None => system_time_ms(),
        }
    }

    /// Verify a TOTP token against the configured secret.
    pub fn verify(&self, token: &str) -> Result<TotpVerification> {
        verify_totp(
            token,
            &self.secret,
            self.digits,
            self.step_seconds,
            self.now()? / 1000,
            self.window,
            TotpAlgorithm::Sha1,
        )
        .map_err(|e| kairotopos_core::Error::Totp(e.to_string()))
    }
}
