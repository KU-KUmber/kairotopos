//! `EvidenceVerifier` implementations for `tee-attest` evidence.
//!
//! Both verifiers are keyed to the provider id `"tee-attest"` and read the
//! opaque assertion from `evidence.raw["assertion"]` (base64url, as emitted by
//! `kairotopos-provider-tee-attest`). The application injects the verifier
//! appropriate to the platform (or both, distinguished by `raw["platform"]`).

use std::sync::Arc;
use std::time::SystemTime;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{PresenceChallenge, PresenceEvidence, ProviderId};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::appattest::{parse_assertion, parse_authenticator_data, verify_assertion_signature};
use crate::keystore::{AppAttestKeyStore, CounterError};
use crate::play_integrity::{parse_claims, parse_jws, verify_es256};
use crate::trust::TrustAnchorProvider;

/// Verifies Apple App Attest assertions against registered attested keys.
pub struct AppAttestVerifier {
    store: Arc<dyn AppAttestKeyStore>,
    rp_id: String,
}

impl AppAttestVerifier {
    pub fn new(store: Arc<dyn AppAttestKeyStore>, rp_id: impl Into<String>) -> Self {
        Self {
            store,
            rp_id: rp_id.into(),
        }
    }

    /// Verify a single assertion: `clientDataHash = SHA256(payload)` must be the
    /// exact value the app signed (the assertion binds `authData ‖ clientDataHash`).
    pub fn verify_assertion(
        &self,
        key_id: &str,
        client_data_hash: &[u8; 32],
        assertion_bytes: &[u8],
    ) -> EvidenceVerdict {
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

    /// The deterministic `clientDataHash` the MVP uses from a challenge.
    ///
    /// The production binding is `SHA256(canonical payload)`; the challenge-only
    /// form is a documented simplification for the hook, since
    /// [`EvidenceVerifier::verify`] receives the challenge, not the payload.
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
        let client_data_hash = Self::client_data_hash_for(challenge);
        self.verify_assertion(key_id, &client_data_hash, &assertion)
    }
}

/// Verifies Google Play Integrity responses against pinned keys.
pub struct PlayIntegrityVerifier {
    anchors: Arc<dyn TrustAnchorProvider>,
    package_name: String,
    max_age_ms: i64,
}

impl PlayIntegrityVerifier {
    pub fn new(anchors: Arc<dyn TrustAnchorProvider>, package_name: impl Into<String>) -> Self {
        Self {
            anchors,
            package_name: package_name.into(),
            max_age_ms: 60_000,
        }
    }

    /// Cap the accepted `timestampMillis` age. Default `60_000` ms.
    pub fn with_max_age_ms(mut self, max_age_ms: i64) -> Self {
        self.max_age_ms = max_age_ms;
        self
    }

    /// Verify a Play Integrity JWS, binding it to the expected `requestHash`.
    pub fn verify_response(&self, jws: &str, expected_request_hash: &str) -> EvidenceVerdict {
        let parsed = match parse_jws(jws) {
            Ok(parsed) => parsed,
            Err(e) => return EvidenceVerdict::Fail(format!("Play Integrity JWS: {e}")),
        };

        // Try every pinned key (optionally keyed by `kid` in the header).
        let kid = parsed
            .header
            .get("kid")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let keys = self.anchors.google_p256_keys();
        let matched = keys
            .iter()
            .find(|(pinned_kid, _)| kid.is_empty() || pinned_kid.is_empty() || pinned_kid == kid);
        let Some((_, public_key)) = matched else {
            return EvidenceVerdict::Fail("no pinned Google key matches".to_string());
        };
        if !verify_es256(public_key, &parsed.signing_input, &parsed.signature) {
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
        // Freshness: `timestampMillis` must be within `max_age_ms` of now.
        if let Ok(delta) = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_millis() as i64) - claims.timestamp_ms)
        {
            if delta.abs() > self.max_age_ms {
                return EvidenceVerdict::Fail(
                    "Play Integrity timestamp outside the allowed window".to_string(),
                );
            }
        }
        if claims.app_verdict != "PLAY_RECOGNIZED" {
            return EvidenceVerdict::Fail(format!(
                "Play Integrity app verdict {:?}",
                claims.app_verdict
            ));
        }
        if !claims
            .device_verdicts
            .iter()
            .any(|v| v == "MEETS_DEVICE_INTEGRITY")
        {
            return EvidenceVerdict::Fail(
                "Play Integrity device does not meet integrity".to_string(),
            );
        }
        EvidenceVerdict::Pass
    }

    /// The deterministic `requestHash` the MVP uses from a challenge.
    pub fn request_hash_for(challenge: &PresenceChallenge) -> String {
        let hash = Sha256::digest(challenge.nonce.as_bytes());
        URL_SAFE_NO_PAD.encode(hash)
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
        let request_hash = Self::request_hash_for(challenge);
        self.verify_response(&jws, &request_hash)
    }
}
