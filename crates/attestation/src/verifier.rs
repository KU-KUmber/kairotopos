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
use crate::devicecheck::DeviceCheckReceiptVerifier;
use crate::eat::EarAppraisal;
use crate::jwks::JwksProvider;
use crate::keystore::{AppAttestKeyStore, CounterError, RevocationList};
use crate::play_integrity::{
    parse_claims, parse_jws, verify_es256, verify_rs256, ParsedJws, PlayIntegrityClaims,
};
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
    devicecheck: Option<Arc<DeviceCheckReceiptVerifier>>,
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
            devicecheck: None,
        }
    }

    /// Consult a [`RevocationList`] before accepting any assertion.
    pub fn with_revocation_list(mut self, revocation_list: Arc<dyn RevocationList>) -> Self {
        self.revocation_list = Some(revocation_list);
        self
    }

    /// Require the online DeviceCheck receipt check for every attestation
    /// registration (see [`DeviceCheckReceiptVerifier`]).
    ///
    /// When configured, [`Self::verify_attestation`] rejects an attestation that
    /// carries no `attStmt.receipt`, one whose receipt exchange fails (including
    /// the fail-closed [`DeviceCheckReceiptVerifier::fail_closed`] stub), or one
    /// whose receipt does not bind to this app / `clientDataHash` / attested
    /// key — and the key is **not** registered. When not configured, the
    /// verifier stays in its offline mode and does not inspect the receipt.
    /// Assertion verification is unaffected either way.
    pub fn with_devicecheck(mut self, verifier: Arc<DeviceCheckReceiptVerifier>) -> Self {
        self.devicecheck = Some(verifier);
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

    /// Verify a single assertion and return the server's EAR-shaped appraisal
    /// (see [`crate::eat`]).
    ///
    /// The appraisal's `verified` flag matches the verdict; EAT claims record
    /// `ueid` = `key_id` and `eat_nonce` = the hex-encoded `clientDataHash`.
    pub fn verify_assertion_appraisal(
        &self,
        key_id: &str,
        client_data_hash: &[u8; 32],
        assertion_bytes: &[u8],
    ) -> EarAppraisal {
        let verdict = self.verify_assertion(key_id, client_data_hash, assertion_bytes);
        EarAppraisal::from_app_attest(key_id, client_data_hash, &verdict)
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

        // Optional online DeviceCheck receipt check. When configured, a missing
        // or unbound receipt is a hard reject and the key is never registered;
        // the fail-closed stub transport rejects every receipt.
        if let Some(devicecheck) = &self.devicecheck {
            let Some(receipt) = attestation.receipt.as_deref() else {
                return EvidenceVerdict::Fail(
                    "App Attest attestation has no DeviceCheck receipt".to_string(),
                );
            };
            if let Err(e) = devicecheck.verify_receipt(receipt, client_data_hash, &public_key) {
                return EvidenceVerdict::Fail(format!("DeviceCheck receipt: {e}"));
            }
        }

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

/// Verifies Google Play Integrity responses against pinned keys and, optionally,
/// a rotating JWKS source.
pub struct PlayIntegrityVerifier {
    anchors: Arc<dyn TrustAnchorProvider>,
    jwks: Option<Arc<dyn JwksProvider>>,
    package_name: String,
    max_age_ms: i64,
    now_ms: Option<i64>,
}

impl PlayIntegrityVerifier {
    pub fn new(anchors: Arc<dyn TrustAnchorProvider>, package_name: impl Into<String>) -> Self {
        Self {
            anchors,
            jwks: None,
            package_name: package_name.into(),
            max_age_ms: 60_000,
            now_ms: None,
        }
    }

    /// Supply a rotating JWKS source in addition to the pinned anchors.
    ///
    /// Pinned keys keep working and remain the offline fallback. When a token's
    /// `kid` is not found in the available keys, the verifier asks the provider
    /// to [`JwksProvider::refresh_keys`] once for rotation and retries. Unknown
    /// `kid`s, empty key sets, and a failed fetch/refresh with no pinned match
    /// all fail closed.
    pub fn with_jwks(mut self, jwks: Arc<dyn JwksProvider>) -> Self {
        self.jwks = Some(jwks);
        self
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
    ///
    /// This is the `EvidenceVerdict`-shaped entry point; use
    /// [`Self::verify_response_claims`] to get the parsed claims on success or
    /// [`Self::verify_response_appraisal`] for the EAR-shaped appraisal.
    pub fn verify_response(&self, jws: &str, expected_request_hash: &str) -> EvidenceVerdict {
        match self.verify_response_claims(jws, expected_request_hash) {
            Ok(_) => EvidenceVerdict::Pass,
            Err(reason) => EvidenceVerdict::Fail(reason),
        }
    }

    /// Verify a Play Integrity JWS and return its parsed claims.
    ///
    /// Any failure — malformed JWS, unsupported `alg`, no matching key (pinned
    /// or JWKS), a JWKS fetch/refresh failure, bad signature, missing claims,
    /// wrong `requestHash`/package, stale/future timestamp, or an insufficient
    /// app/device verdict — is an `Err` (fail-closed).
    pub fn verify_response_claims(
        &self,
        jws: &str,
        expected_request_hash: &str,
    ) -> Result<PlayIntegrityClaims, String> {
        let parsed = parse_jws(jws).map_err(|e| format!("Play Integrity JWS: {e}"))?;
        self.verify_signature(&parsed)?;

        let claims =
            parse_claims(&parsed.payload).map_err(|e| format!("Play Integrity claims: {e}"))?;
        if claims.request_hash != expected_request_hash {
            return Err("Play Integrity requestHash mismatch".to_string());
        }
        if claims.package_name != self.package_name {
            return Err(format!(
                "Play Integrity package mismatch: {:?} != {:?}",
                claims.package_name, self.package_name
            ));
        }
        // Freshness: `requestDetails.timestampMillis` within `max_age_ms`, with a
        // small future skew; a clock failure fails closed (never open).
        let now = self.current_now()?;
        let age = now - claims.timestamp_ms;
        if age < -PLAY_INTEGRITY_FUTURE_SKEW_MS {
            return Err("Play Integrity timestamp too far in the future".to_string());
        }
        if age > self.max_age_ms {
            return Err("Play Integrity timestamp outside the allowed window".to_string());
        }
        if claims.app_verdict != "PLAY_RECOGNIZED" {
            return Err(format!(
                "Play Integrity app verdict {:?}",
                claims.app_verdict
            ));
        }
        let meets_integrity = claims
            .device_verdicts
            .iter()
            .any(|v| v == "MEETS_DEVICE_INTEGRITY" || v == "MEETS_STRONG_INTEGRITY");
        if !meets_integrity {
            return Err("Play Integrity device does not meet integrity".to_string());
        }
        Ok(claims)
    }

    /// Verify a Play Integrity JWS and return the server's EAR-shaped appraisal
    /// (see [`crate::eat`]).
    ///
    /// The appraisal is always returned: on failure it carries `verified: false`
    /// and an all-`unknown` trustworthiness vector. Claims are attached when the
    /// JWS payload parsed, even if the signature/binding/verdict checks failed;
    /// `verified` is the authoritative flag. On such a failed appraisal,
    /// `claims.eat_nonce` is the expected server-side binding that was checked
    /// (it may differ from the unverified token's own `requestHash`).
    pub fn verify_response_appraisal(
        &self,
        jws: &str,
        expected_request_hash: &str,
    ) -> EarAppraisal {
        let verdict = self.verify_response(jws, expected_request_hash);
        let parsed_claims = parse_jws(jws)
            .ok()
            .and_then(|parsed| parse_claims(&parsed.payload).ok());
        match parsed_claims {
            Some(claims) => {
                EarAppraisal::from_play_integrity(&claims, expected_request_hash, &verdict)
            }
            None => EarAppraisal::unverified(match &verdict {
                EvidenceVerdict::Fail(reason) => reason.clone(),
                _ => "Play Integrity response could not be parsed as claims".to_string(),
            }),
        }
    }

    /// Verify the JWS signature against the pinned anchors and, when configured,
    /// the rotating JWKS source.
    ///
    /// `kid` selects the candidate keys; with an empty `kid` every key of the
    /// token's algorithm is tried (never a silent first-match). An unknown
    /// `kid` triggers one JWKS refresh, and only when a JWKS provider is
    /// configured and the current fetch succeeded. Anything else fails closed.
    fn verify_signature(&self, parsed: &ParsedJws) -> Result<(), String> {
        let alg = parsed
            .header
            .get("alg")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if alg != "ES256" && alg != "RS256" {
            return Err(format!("unsupported Play Integrity alg {alg:?}"));
        }
        let verifier: fn(&[u8], &[u8], &[u8]) -> bool = if alg == "ES256" {
            verify_es256
        } else {
            verify_rs256
        };
        let kid = parsed
            .header
            .get("kid")
            .and_then(Value::as_str)
            .unwrap_or_default();

        // Pinned keys are always available and remain the offline fallback.
        let mut candidates = matching_keys(&pinned_keys(self.anchors.as_ref(), alg), kid);

        // JWKS snapshot (if configured). A fetch error is tolerated only if a
        // pinned key ends up verifying the token.
        let mut jwks_error: Option<String> = None;
        if let Some(provider) = &self.jwks {
            match provider.current_keys() {
                Ok(key_set) => candidates.extend(matching_keys(key_set.keys_for_alg(alg), kid)),
                Err(e) => jwks_error = Some(e),
            }
        }

        if candidates.is_empty() {
            if let Some(e) = jwks_error {
                return Err(format!("Play Integrity JWKS unavailable: {e}"));
            }
            // A non-empty `kid` with no matching key may be a key Google rotated
            // in after the cache was filled: ask for one refresh and retry.
            if let (Some(provider), false) = (&self.jwks, kid.is_empty()) {
                let refreshed = provider
                    .refresh_keys()
                    .map_err(|e| format!("Play Integrity JWKS refresh failed: {e}"))?;
                candidates = matching_keys(refreshed.keys_for_alg(alg), kid);
                if candidates.is_empty() {
                    return Err(format!(
                        "no Play Integrity key matches kid {kid:?} after JWKS refresh"
                    ));
                }
            } else {
                return Err("no Play Integrity key matches the kid".to_string());
            }
        }

        let verified = candidates
            .iter()
            .any(|(_, public_key)| verifier(public_key, &parsed.signing_input, &parsed.signature));
        if verified {
            Ok(())
        } else {
            Err("Play Integrity signature verification failed".to_string())
        }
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

/// Pinned keys for `alg` from the anchors.
fn pinned_keys(anchors: &dyn TrustAnchorProvider, alg: &str) -> Vec<(String, Vec<u8>)> {
    match alg {
        "ES256" => anchors.google_p256_keys(),
        "RS256" => anchors.google_rsa_keys(),
        _ => Vec::new(),
    }
}

/// Keys matching `kid`. An empty `kid` returns every key (tried one by one,
/// never a silent first-match). An unknown `kid` yields an empty candidate
/// list, which the caller treats as fail-closed.
fn matching_keys(keys: &[(String, Vec<u8>)], kid: &str) -> Vec<(String, Vec<u8>)> {
    keys.iter()
        .filter(|(candidate, _)| kid.is_empty() || candidate == kid)
        .cloned()
        .collect()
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
