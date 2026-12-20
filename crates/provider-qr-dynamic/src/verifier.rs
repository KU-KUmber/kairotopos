//! Server-side re-verification of `qr-dynamic` evidence.
//!
//! The client provider writes the scanned QR payload's proof material into
//! `PresenceEvidence.raw` (see [`crate::QrChallengePayload::to_raw`]). This
//! verifier re-reads it, binds it to the challenge, and re-checks the TOTP and
//! the scan age — it never trusts `evidence.confidence` or the client's
//! `anti_spoof` flags.
//!
//! ## What is checked
//!
//! 1. Evidence shape: `provider_id == "qr-dynamic"`, `kind == Qr`, and
//!    `challenge_id`/`nonce` equal the challenge being verified.
//! 2. Raw proof material: `qr_v` (must be 1), `qr_challenge_id`, `qr_nonce`,
//!    `qr_totp`, `qr_issued_at`, and optional `qr_issuer` (must be a string).
//! 3. Challenge binding: `qr_challenge_id` and `qr_nonce` equal the challenge
//!    id and nonce (a QR scanned for another challenge is a replay).
//! 4. Freshness: `qr_issued_at <= evidence.collected_at`, scan age
//!    `collected_at - qr_issued_at <= max_scan_age_ms`, and `collected_at`
//!    lies within `[now - max_scan_age_ms, now + ALLOWED_CLOCK_SKEW_MS]`.
//! 5. TOTP: `qr_totp` is valid for the shared secret at
//!    `evidence.collected_at` (with the configured digits/step/window).
//!
//! The TOTP is checked at the claimed scan time (`collected_at`), while the
//! freshness gate pins that scan time to the verifier's clock (`now_ms` when
//! injected, otherwise system time). That stops a client from recycling an old
//! scan by claiming it was collected now.
//!
//! This hook needs the shared TOTP secret. Load it from server-side operator
//! configuration, never from the client, and register it on the server:
//!
//! ```ignore
//! let hook = QrTotpEvidenceVerifier::new(secret);
//! let server = ServerVerifier::new(store, keys, policies)
//!     .with_evidence_verifier(Arc::new(hook));
//! ```

use std::fmt;

use kairotopos_core::challenge::{system_time_ms, ALLOWED_CLOCK_SKEW_MS};
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId};
use kairotopos_totp::{verify_totp, TotpAlgorithm};
use serde_json::Value;

use crate::{
    MAX_SCAN_AGE_MS, PROVIDER_ID, QR_PAYLOAD_VERSION, RAW_KEY_CHALLENGE_ID, RAW_KEY_ISSUED_AT,
    RAW_KEY_ISSUER, RAW_KEY_NONCE, RAW_KEY_TOTP, RAW_KEY_VERSION,
};

/// Server-side verifier for `qr-dynamic` evidence.
///
/// Holds the shared TOTP secret and the TOTP/scan-age policy. A
/// [`QrTotpEvidenceVerifier::verify_evidence`] call returns
/// [`EvidenceVerdict::Pass`] only when the raw proof material binds to the
/// challenge and the TOTP is valid at the claimed scan time.
#[derive(Clone)]
pub struct QrTotpEvidenceVerifier {
    secret: Vec<u8>,
    digits: u32,
    step_seconds: u64,
    window: i64,
    max_scan_age_ms: u64,
    now_ms: Option<u64>,
}

impl fmt::Debug for QrTotpEvidenceVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrTotpEvidenceVerifier")
            .field("secret", &"<redacted>")
            .field("digits", &self.digits)
            .field("step_seconds", &self.step_seconds)
            .field("window", &self.window)
            .field("max_scan_age_ms", &self.max_scan_age_ms)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

impl QrTotpEvidenceVerifier {
    /// Create a verifier for the shared TOTP `secret` with the provider's
    /// defaults: 6 digits, 30-second step, window `1`, 60-second scan age.
    pub fn new(secret: Vec<u8>) -> Self {
        Self {
            secret,
            digits: 6,
            step_seconds: 30,
            window: 1,
            max_scan_age_ms: MAX_SCAN_AGE_MS as u64,
            now_ms: None,
        }
    }

    /// TOTP digit count (must match the QR generator).
    pub fn digits(mut self, value: u32) -> Self {
        self.digits = value;
        self
    }

    /// TOTP time-step length in seconds (must match the QR generator).
    pub fn step_seconds(mut self, value: u64) -> Self {
        self.step_seconds = value;
        self
    }

    /// TOTP acceptance window in steps either side of the scan time.
    pub fn window(mut self, value: i64) -> Self {
        self.window = value;
        self
    }

    /// Maximum accepted age of the scanned QR payload and of
    /// `evidence.collected_at` relative to the verifier's clock. Defaults to
    /// [`MAX_SCAN_AGE_MS`] (60 s).
    pub fn max_scan_age_ms(mut self, value: u64) -> Self {
        self.max_scan_age_ms = value;
        self
    }

    /// Override the verifier's clock for deterministic tests; defaults to
    /// system time.
    pub fn now_ms(mut self, value: u64) -> Self {
        self.now_ms = Some(value);
        self
    }

    fn now(&self) -> std::result::Result<u64, String> {
        match self.now_ms {
            Some(ms) => Ok(ms),
            None => system_time_ms().map_err(|e| format!("system clock unavailable: {e}")),
        }
    }

    /// Re-verify one piece of `qr-dynamic` evidence against `challenge`.
    ///
    /// Returns [`EvidenceVerdict::Fail`] with a specific reason for any
    /// mismatch, missing field, stale scan, or invalid TOTP.
    pub fn verify_evidence(
        &self,
        evidence: &PresenceEvidence,
        challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        if evidence.provider_id != PROVIDER_ID {
            return fail(format!(
                "qr-dynamic verifier received evidence for provider '{}'",
                evidence.provider_id
            ));
        }
        if evidence.kind != EvidenceKind::Qr {
            return fail("qr-dynamic evidence has the wrong EvidenceKind");
        }
        if evidence.challenge_id != challenge.id || evidence.nonce != challenge.nonce {
            return fail("qr-dynamic evidence is not bound to this challenge (id/nonce mismatch)");
        }
        let Some(raw) = evidence.raw.as_ref() else {
            return fail("qr-dynamic evidence has no raw proof material");
        };

        let Some(version) = raw.get(RAW_KEY_VERSION).and_then(Value::as_u64) else {
            return fail("qr-dynamic evidence is missing qr_v");
        };
        if version != u64::from(QR_PAYLOAD_VERSION) {
            return fail(format!("unsupported QR payload version {version}"));
        }
        let Some(raw_challenge_id) = raw.get(RAW_KEY_CHALLENGE_ID).and_then(Value::as_str) else {
            return fail("qr-dynamic evidence is missing qr_challenge_id");
        };
        let Some(raw_nonce) = raw.get(RAW_KEY_NONCE).and_then(Value::as_str) else {
            return fail("qr-dynamic evidence is missing qr_nonce");
        };
        if raw_challenge_id != challenge.id || raw_nonce != challenge.nonce {
            return fail("scanned QR is bound to a different challenge (id/nonce mismatch)");
        }
        let Some(totp) = raw.get(RAW_KEY_TOTP).and_then(Value::as_str) else {
            return fail("qr-dynamic evidence is missing qr_totp");
        };
        let Some(issued_at) = raw.get(RAW_KEY_ISSUED_AT).and_then(Value::as_u64) else {
            return fail("qr-dynamic evidence is missing qr_issued_at");
        };
        if let Some(issuer) = raw.get(RAW_KEY_ISSUER) {
            if !issuer.is_string() {
                return fail("qr-dynamic evidence has a non-string qr_issuer");
            }
        }

        let now = match self.now() {
            Ok(now) => now,
            Err(reason) => return fail(reason),
        };
        if evidence.collected_at > now.saturating_add(ALLOWED_CLOCK_SKEW_MS) {
            return fail("qr-dynamic evidence was collected in the future");
        }
        if now.saturating_sub(evidence.collected_at) > self.max_scan_age_ms {
            return fail("qr-dynamic evidence is older than the allowed scan age");
        }
        if issued_at > evidence.collected_at {
            return fail("qr_issued_at is after evidence.collected_at");
        }
        let scan_age_ms = evidence.collected_at - issued_at;
        if scan_age_ms > self.max_scan_age_ms {
            return fail(format!(
                "scanned QR is too old: {scan_age_ms} ms exceeds {} ms",
                self.max_scan_age_ms
            ));
        }

        let totp_result = match verify_totp(
            totp,
            &self.secret,
            self.digits,
            self.step_seconds,
            evidence.collected_at / 1000,
            self.window,
            TotpAlgorithm::Sha1,
        ) {
            Ok(result) => result,
            Err(e) => return fail(format!("TOTP verification error: {e}")),
        };
        if !totp_result.valid {
            return fail("TOTP token is not valid at evidence.collected_at");
        }

        EvidenceVerdict::Pass
    }
}

fn fail(reason: impl Into<String>) -> EvidenceVerdict {
    EvidenceVerdict::Fail(reason.into())
}

impl EvidenceVerifier for QrTotpEvidenceVerifier {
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
