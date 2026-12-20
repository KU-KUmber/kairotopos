//! Google Play Integrity API parsing and verification (MVP).
//!
//! The response is a JWS (compact form): `base64url(header).base64url(payload)
//! .base64url(signature)`. Google signs with ES256 and RS256; both are verified
//! against pinned keys and/or a rotating [`crate::JwksProvider`] by
//! [`crate::PlayIntegrityVerifier`], and the
//! `deviceIntegrity`/`appIntegrity` verdicts plus the `requestHash` binding are
//! read. This module only holds the parsing and signature primitives; the
//! verification policy (keys, freshness, verdicts) lives in `verifier.rs`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::RsaPublicKey;
use serde_json::Value;
use sha2::Sha256;

/// A parsed Play Integrity JWS.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedJws {
    /// Decoded protected header (JSON).
    pub header: Value,
    /// Decoded payload (JSON).
    pub payload: Value,
    /// Raw signature bytes.
    pub signature: Vec<u8>,
    /// The exact `header_b64url.payload_b64url` bytes that were signed.
    pub signing_input: Vec<u8>,
}

/// The Play Integrity claims Kairotopos cares about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayIntegrityClaims {
    /// `requestDetails.requestHash` — must match the server-recomputed hash.
    pub request_hash: String,
    /// `requestDetails.requestPackageName`.
    pub package_name: String,
    /// `timestampMillis`.
    pub timestamp_ms: i64,
    /// `appIntegrity.appRecognitionVerdict`.
    pub app_verdict: String,
    /// `deviceIntegrity.deviceRecognitionVerdict`.
    pub device_verdicts: Vec<String>,
}

/// Split and base64url-decode a JWS compact form.
pub fn parse_jws(jws: &str) -> Result<ParsedJws, String> {
    let parts: Vec<&str> = jws.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("JWS must have 3 parts, got {}", parts.len()));
    }
    let header = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| format!("JWS header b64: {e}"))?;
    let payload = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| format!("JWS payload b64: {e}"))?;
    let signature = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| format!("JWS signature b64: {e}"))?;

    let header: Value =
        serde_json::from_slice(&header).map_err(|e| format!("JWS header JSON: {e}"))?;
    let payload: Value =
        serde_json::from_slice(&payload).map_err(|e| format!("JWS payload JSON: {e}"))?;

    let signing_input = format!("{}.{}", parts[0], parts[1]).into_bytes();
    Ok(ParsedJws {
        header,
        payload,
        signature,
        signing_input,
    })
}

/// Verify an ES256 (ECDSA P-256 / SHA-256) JWS signature.
///
/// `public_key` is a SEC1 uncompressed P-256 point; `signature` is the raw
/// 64-byte R‖S encoding used by JWS ES256.
pub fn verify_es256(public_key: &[u8], signing_input: &[u8], signature: &[u8]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(public_key) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    verifying_key.verify(signing_input, &signature).is_ok()
}

/// Verify an RS256 (RSA PKCS#1 v1.5 / SHA-256) JWS signature.
///
/// `public_key` is an RSA PKCS#1 DER (`RSAPublicKey ::= SEQUENCE`); `signature`
/// is the raw signature bytes.
pub fn verify_rs256(public_key: &[u8], signing_input: &[u8], signature: &[u8]) -> bool {
    let Ok(rsa_key) = RsaPublicKey::from_pkcs1_der(public_key) else {
        return false;
    };
    let verifying_key = RsaVerifyingKey::<Sha256>::new(rsa_key);
    let Ok(signature) = RsaSignature::try_from(signature) else {
        return false;
    };
    verifying_key.verify(signing_input, &signature).is_ok()
}

/// Extract the [`PlayIntegrityClaims`] from a parsed payload.
pub fn parse_claims(payload: &Value) -> Result<PlayIntegrityClaims, String> {
    let request_hash = payload["requestDetails"]["requestHash"]
        .as_str()
        .ok_or("requestDetails.requestHash missing")?
        .to_string();
    let package_name = payload["requestDetails"]["requestPackageName"]
        .as_str()
        .ok_or("requestDetails.requestPackageName missing")?
        .to_string();
    let timestamp_ms = payload["requestDetails"]["timestampMillis"]
        .as_i64()
        .ok_or("requestDetails.timestampMillis missing")?;
    let app_verdict = payload["appIntegrity"]["appRecognitionVerdict"]
        .as_str()
        .ok_or("appIntegrity.appRecognitionVerdict missing")?
        .to_string();
    let device_verdicts = payload["deviceIntegrity"]["deviceRecognitionVerdict"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    Ok(PlayIntegrityClaims {
        request_hash,
        package_name,
        timestamp_ms,
        app_verdict,
        device_verdicts,
    })
}
