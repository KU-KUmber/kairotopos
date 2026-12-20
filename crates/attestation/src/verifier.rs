//! `EvidenceVerifier` implementations for `tee-attest` evidence.
//!
//! Both verifiers are keyed to the provider id `"tee-attest"` and read the
//! opaque assertion from `evidence.raw["assertion"]` (base64url, as emitted by
//! `kairotopos-provider-tee-attest`). The application injects the verifier
//! appropriate to the platform (or both, distinguished by `raw["platform"]`).
//!
//! The authoritative binding is to the **canonical payload**, not the challenge
//! nonce: [`EvidenceVerifier::verify_with_payload`] recomputes `clientDataHash`
//! (App Attest) / `requestHash` (Play Integrity) from the RFC 8785 JCS
//! canonicalization of the payload, so a valid attestation for a *different*
//! payload is rejected. The native side must sign/assert over the same
//! canonical bytes.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{PresenceChallenge, PresenceEvidence, PresencePayload, ProviderId};
use kairotopos_core::{canonicalize_payload, Error};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::appattest::{
    extract_nonce_extension, extract_public_key, parse_assertion, parse_attestation,
    parse_authenticator_data, verify_assertion_signature, verify_cert_chain,
};
use crate::keystore::{AppAttestKeyStore, CounterError, RevocationList};
use crate::play_integrity::{parse_claims, parse_jws, verify_es256, verify_rs256};
use crate::trust::TrustAnchorProvider;

/// The future-clock tolerance (ms) for Play Integrity `timestampMillis`.
const PLAY_INTEGRITY_FUTURE_SKEW_MS: i64 = 1_000;

/// Recompute the binding hash (`SHA256(canonical payload)`) used by both
/// attestation verifiers.
fn payload_binding_hash(payload: &PresencePayload) -> Result<[u8; 32], String> {
    let canonical =
        canonicalize_payload(payload).map_err(|e| format!("cannot canonicalize payload: {e}"))?;
    Ok(Sha256::digest(canonical.as_bytes()).into())
}

/// Verifies Apple App Attest assertions against registered attested keys.
pub struct AppAttestVerifier {
    store: Arc<dyn AppAttestKeyStore>,
    anchors: Arc<dyn TrustAnchorProvider>,
    rp_id: String,
    revocation_list: Option<Arc<dyn RevocationList>>,
}

impl AppAttestVerifier {
    pub fn new(
        store: Arc<dyn AppAttestKeyStore>,
        anchors: Arc<dyn TrustAnchorProvider>,
        rp_id: impl Into<String>,
    ) -> Self {
        Self {
            store,
            anchors,
            rp_id: rp_id.into(),
            revocation_list: None,
        }
    }

    /// Consult a [`RevocationList`] before accepting any assertion.
    pub fn with_revocation_list(mut self, revocation_list: Arc<dyn RevocationList>) -> Self {
        self.revocation_list = Some(revocation_list);
        self
    }

    /// Verify a single assertion: `clientDataHash` must be the exact value the
    /// app signed (the assertion binds `authData ‖ clientDataHash`).
    pub fn verify_assertion(
        &self,
        key_id: &str,
        client_data_hash: &[u8; 32],
        assertion_bytes: &[u8],
    ) -> EvidenceVerdict {
        if let Some(revocation_list) = &self.revocation_list {
            if revocation_list.is_revoked(key_id) {
                return EvidenceVerdict::Fail(format!("App Attest key_id {key_id:?} is revoked"));
            }
        }
        let Some(key) = self.store.get(key_id) else {
            return EvidenceVerdict::Fail(format!("unknown App Attest key_id {key_id:?}"));
        };

        let assertion = match parse_assertion(assertion_bytes) {
            Ok(assertion) => assertion,
            Err(e) => return EvidenceVerdict::Fail(format!("assertion parse: {e}")),
        };
        let auth = match parse_authenticator_data(&assertion.authenticator_data) {
            Ok(auth) => auth,
            Err(e) => return EvidenceVerdict::Fail(format!("authData parse: {e}")),
        };
        if auth.flags & 0x01 != 0x01 {
            return EvidenceVerdict::Fail("authData missing user-presence flag".to_string());
        }

        let expected_rp_id_hash: [u8; 32] = Sha256::digest(self.rp_id.as_bytes()).into();
        if auth.rp_id_hash != expected_rp_id_hash {
            return EvidenceVerdict::Fail("authData rpIdHash mismatch".to_string());
        }

        if !verify_assertion_signature(
            &key.public_key,
            &assertion.authenticator_data,
            client_data_hash,
            &assertion.signature,
        ) {
            return EvidenceVerdict::Fail("assertion signature verification failed".to_string());
        }

        match self.store.advance_counter(key_id, auth.counter) {
            Ok(_) => EvidenceVerdict::Pass,
            Err(CounterError::UnknownKey) => {
                EvidenceVerdict::Fail(format!("unknown App Attest key_id {key_id:?}"))
            }
            Err(CounterError::Regressed { current, presented }) => EvidenceVerdict::Fail(format!(
                "App Attest counter regressed: {presented} <= {current}"
            )),
        }
    }

    /// Verify an App Attest **attestation** object and, on success, register the
    /// attested key (`key_id → public key, counter = 0`) for later assertions.
    ///
    /// This is the registration path that makes self-attestation impossible: the
    /// credential certificate chain is verified to a pinned Apple root, the
    /// nonce extension must equal `clientDataHash`, and `authData` must carry
    /// the app's `rpIdHash` with `counter == 0`.
    pub fn verify_attestation(
        &self,
        key_id: &str,
        client_data_hash: &[u8; 32],
        attestation_bytes: &[u8],
    ) -> EvidenceVerdict {
        let attestation = match parse_attestation(attestation_bytes) {
            Ok(attestation) => attestation,
            Err(e) => return EvidenceVerdict::Fail(format!("attestation parse: {e}")),
        };
        if attestation.fmt != "apple-appattest" {
            return EvidenceVerdict::Fail(format!(
                "unexpected attestation fmt {:?}",
                attestation.fmt
            ));
        }

        // X.509 chain to the pinned Apple root. RSA-signed chain elements are
        // fail-closed, so an unverifiable chain is rejected, never accepted.
        let roots = self.anchors.apple_root_certs();
        if let Err(e) = verify_cert_chain(&attestation.x5c, &roots) {
            return EvidenceVerdict::Fail(format!("attestation chain: {e}"));
        }

        // Nonce extension must be exactly the 32-byte clientDataHash.
        let leaf = &attestation.x5c[0];
        let Some(nonce) = extract_nonce_extension(leaf) else {
            return EvidenceVerdict::Fail("credential cert has no nonce extension".to_string());
        };
        if nonce.as_slice() != client_data_hash.as_slice() {
            return EvidenceVerdict::Fail("credential cert nonce != clientDataHash".to_string());
        }

        let auth = match parse_authenticator_data(&attestation.auth_data) {
            Ok(auth) => auth,
            Err(e) => return EvidenceVerdict::Fail(format!("authData parse: {e}")),
        };
        let expected_rp_id_hash: [u8; 32] = Sha256::digest(self.rp_id.as_bytes()).into();
        if auth.rp_id_hash != expected_rp_id_hash {
            return EvidenceVerdict::Fail("attestation rpIdHash mismatch".to_string());
        }
        if auth.counter != 0 {
            return EvidenceVerdict::Fail("attestation counter must be 0".to_string());
        }

        let public_key = match extract_public_key(leaf) {
            Ok(public_key) => public_key,
            Err(e) => return EvidenceVerdict::Fail(format!("credential public key: {e}")),
        };
        if let Err(e) = self.store.register(key_id.to_string(), public_key, 0) {
            return EvidenceVerdict::Fail(format!("key registration: {e}"));
        }
        EvidenceVerdict::Pass
    }

    fn verify_evidence(
        &self,
        evidence: &PresenceEvidence,
        client_data_hash: &[u8; 32],
    ) -> EvidenceVerdict {
        let Some(raw) = evidence.raw.as_ref() else {
            return EvidenceVerdict::Fail("tee-attest evidence has no raw material".to_string());
        };
        let Some(key_id) = raw.get("key_id").and_then(Value::as_str) else {
            return EvidenceVerdict::Fail("tee-attest evidence has no key_id".to_string());
        };
        let Some(assertion_b64) = raw.get("assertion").and_then(Value::as_str) else {
            return EvidenceVerdict::Fail("tee-attest evidence has no assertion".to_string());
        };
        let Ok(assertion) = URL_SAFE_NO_PAD.decode(assertion_b64) else {
            return EvidenceVerdict::Fail("tee-attest assertion is not base64url".to_string());
        };
        self.verify_assertion(key_id, client_data_hash, &assertion)
    }

    /// The deterministic `clientDataHash` the challenge-only path uses.
    ///
    /// This is a fallback for callers without the full payload; the
    /// authoritative binding is [`Self::verify_with_payload`], which hashes the
    /// canonical payload.
    pub fn client_data_hash_for(challenge: &PresenceChallenge) -> [u8; 32] {
        Sha256::digest(challenge.nonce.as_bytes()).into()
    }
}

impl EvidenceVerifier for AppAttestVerifier {
    fn provider_id(&self) -> ProviderId {
        "tee-attest".to_string()
    }

    fn verify(
        &self,
        evidence: &PresenceEvidence,
        challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        let client_data_hash = Self::client_data_hash_for(challenge);
        self.verify_evidence(evidence, &client_data_hash)
    }

    fn verify_with_payload(
        &self,
        evidence: &PresenceEvidence,
        _challenge: &PresenceChallenge,
        payload: &PresencePayload,
    ) -> EvidenceVerdict {
        let client_data_hash = match payload_binding_hash(payload) {
            Ok(hash) => hash,
            Err(e) => return EvidenceVerdict::Fail(e),
        };
        self.verify_evidence(evidence, &client_data_hash)
    }
}

/// Verifies Google Play Integrity responses against pinned keys.
pub struct PlayIntegrityVerifier {
    anchors: Arc<dyn TrustAnchorProvider>,
    package_name: String,
    max_age_ms: i64,
    now_ms: Option<i64>,
}

impl PlayIntegrityVerifier {
    pub fn new(anchors: Arc<dyn TrustAnchorProvider>, package_name: impl Into<String>) -> Self {
        Self {
            anchors,
            package_name: package_name.into(),
            max_age_ms: 60_000,
            now_ms: None,
        }
    }

    /// Cap the accepted `requestDetails.timestampMillis` age. Default `60_000` ms.
    pub fn with_max_age_ms(mut self, max_age_ms: i64) -> Self {
        self.max_age_ms = max_age_ms;
        self
    }

    /// Override the current time (ms) for deterministic tests. When `None` the
    /// system clock is used; a clock failure fails closed.
    pub fn with_now_ms(mut self, now_ms: Option<i64>) -> Self {
        self.now_ms = now_ms;
        self
    }

    fn current_now(&self) -> Result<i64, String> {
        match self.now_ms {
            Some(ms) => Ok(ms),
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .map_err(|e| format!("clock error: {e}")),
        }
    }

    /// Verify a Play Integrity JWS, binding it to the expected `requestHash`.
    pub fn verify_response(&self, jws: &str, expected_request_hash: &str) -> EvidenceVerdict {
        let parsed = match parse_jws(jws) {
            Ok(parsed) => parsed,
            Err(e) => return EvidenceVerdict::Fail(format!("Play Integrity JWS: {e}")),
        };

        // ES256 and RS256 are supported; any other alg is rejected.
        let alg = parsed
            .header
            .get("alg")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let keys: Vec<(String, Vec<u8>)> = match alg {
            "ES256" => self.anchors.google_p256_keys(),
            "RS256" => self.anchors.google_rsa_keys(),
            other => {
                return EvidenceVerdict::Fail(format!("unsupported Play Integrity alg {other:?}"));
            }
        };
        let verifier: fn(&[u8], &[u8], &[u8]) -> bool = match alg {
            "ES256" => verify_es256,
            _ => verify_rs256,
        };

        // `kid` selects the pinned key; with an empty kid every pinned key is
        // tried (never a silent first-match). A kid with no pinned match fails.
        let kid = parsed
            .header
            .get("kid")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let candidates: Vec<&(String, Vec<u8>)> = if kid.is_empty() {
            keys.iter().collect()
        } else {
            keys.iter()
                .filter(|(pinned_kid, _)| pinned_kid == kid)
                .collect()
        };
        if candidates.is_empty() {
            return EvidenceVerdict::Fail("no pinned Google key matches the kid".to_string());
        }
        let verified = candidates
            .iter()
            .any(|(_, public_key)| verifier(public_key, &parsed.signing_input, &parsed.signature));
        if !verified {
            return EvidenceVerdict::Fail(
                "Play Integrity signature verification failed".to_string(),
            );
        }

        let claims = match parse_claims(&parsed.payload) {
            Ok(claims) => claims,
            Err(e) => return EvidenceVerdict::Fail(format!("Play Integrity claims: {e}")),
        };
        if claims.request_hash != expected_request_hash {
            return EvidenceVerdict::Fail("Play Integrity requestHash mismatch".to_string());
        }
        if claims.package_name != self.package_name {
            return EvidenceVerdict::Fail(format!(
                "Play Integrity package mismatch: {:?} != {:?}",
                claims.package_name, self.package_name
            ));
        }
        // Freshness: `requestDetails.timestampMillis` within `max_age_ms`, with a
        // small future skew; a clock failure fails closed (never open).
        let now = match self.current_now() {
            Ok(now) => now,
            Err(e) => return EvidenceVerdict::Fail(e),
        };
        let age = now - claims.timestamp_ms;
        if age < -PLAY_INTEGRITY_FUTURE_SKEW_MS {
            return EvidenceVerdict::Fail(
                "Play Integrity timestamp too far in the future".to_string(),
            );
        }
        if age > self.max_age_ms {
            return EvidenceVerdict::Fail(
                "Play Integrity timestamp outside the allowed window".to_string(),
            );
        }
        if claims.app_verdict != "PLAY_RECOGNIZED" {
            return EvidenceVerdict::Fail(format!(
                "Play Integrity app verdict {:?}",
                claims.app_verdict
            ));
        }
        let meets_integrity = claims
            .device_verdicts
            .iter()
            .any(|v| v == "MEETS_DEVICE_INTEGRITY" || v == "MEETS_STRONG_INTEGRITY");
        if !meets_integrity {
            return EvidenceVerdict::Fail(
                "Play Integrity device does not meet integrity".to_string(),
            );
        }
        EvidenceVerdict::Pass
    }

    fn verify_evidence(
        &self,
        evidence: &PresenceEvidence,
        expected_request_hash: &str,
    ) -> EvidenceVerdict {
        let Some(raw) = evidence.raw.as_ref() else {
            return EvidenceVerdict::Fail("tee-attest evidence has no raw material".to_string());
        };
        let Some(assertion_b64) = raw.get("assertion").and_then(Value::as_str) else {
            return EvidenceVerdict::Fail("tee-attest evidence has no assertion".to_string());
        };
        let Ok(bytes) = URL_SAFE_NO_PAD.decode(assertion_b64) else {
            return EvidenceVerdict::Fail("tee-attest assertion is not base64url".to_string());
        };
        let Ok(jws) = String::from_utf8(bytes) else {
            return EvidenceVerdict::Fail("tee-attest assertion is not a JWS string".to_string());
        };
        self.verify_response(&jws, expected_request_hash)
    }

    /// The deterministic `requestHash` the challenge-only path uses (fallback).
    pub fn request_hash_for(challenge: &PresenceChallenge) -> String {
        let hash = Sha256::digest(challenge.nonce.as_bytes());
        URL_SAFE_NO_PAD.encode(hash)
    }

    /// The authoritative `requestHash` bound to the canonical payload.
    pub fn request_hash_for_payload(payload: &PresencePayload) -> Result<String, Error> {
        let canonical = canonicalize_payload(payload)?;
        Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes())))
    }
}

impl EvidenceVerifier for PlayIntegrityVerifier {
    fn provider_id(&self) -> ProviderId {
        "tee-attest".to_string()
    }

    fn verify(
        &self,
        evidence: &PresenceEvidence,
        challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        let request_hash = Self::request_hash_for(challenge);
        self.verify_evidence(evidence, &request_hash)
    }

    fn verify_with_payload(
        &self,
        evidence: &PresenceEvidence,
        _challenge: &PresenceChallenge,
        payload: &PresencePayload,
    ) -> EvidenceVerdict {
        let canonical = match canonicalize_payload(payload) {
            Ok(canonical) => canonical,
            Err(e) => return EvidenceVerdict::Fail(format!("cannot canonicalize payload: {e}")),
        };
        let request_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
        self.verify_evidence(evidence, &request_hash)
    }
}
