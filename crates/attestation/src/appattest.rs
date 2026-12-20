//! Apple App Attest parsing and verification (MVP).
//!
//! App Attest has two objects:
//!
//! * **Attestation** (registration, once per key): a CBOR map
//!   `{ fmt, attStmt: { x5c, receipt? }, authData }`. The leaf of `x5c` is the
//!   credential certificate whose nonce extension `1.2.840.113635.100.8.2`
//!   carries the `clientDataHash` and whose subject public key is the attested
//!   P-256 key.
//! * **Assertion** (per challenge): a CBOR map `{ signature, authenticatorData }`.
//!   The ECDSA-P256 `signature` is over `authenticatorData ‖ clientDataHash`.
//!
//! **Deferred** (see crate docs): full X.509 chain-of-trust verification up to
//! the pinned Apple root, and the DeviceCheck receipt exchange. The leaf
//! certificate is parsed (nonce + public key) here; chain trust is a
//! [`crate::trust::TrustAnchorProvider`] seam.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::Deserialize;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Apple App Attest nonce extension OID (`1.2.840.113635.100.8.2`).
const NONCE_OID: &str = "1.2.840.113635.100.8.2";

/// Parsed `authData` (WebAuthn/App Attest authenticator data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorData {
    /// SHA-256 of the relying-party id (the `rpId`).
    pub rp_id_hash: [u8; 32],
    /// Authenticator flags byte.
    pub flags: u8,
    /// Signature counter (big-endian `u32`), used for replay protection.
    pub counter: u32,
}

/// Parsed App Attest **attestation** object (registration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAttestAttestation {
    /// `fmt` (e.g. `"apple-appattest"`).
    pub fmt: String,
    /// `attStmt.x5c` — the certificate chain (DER), leaf first.
    pub x5c: Vec<Vec<u8>>,
    /// `attStmt.receipt` — optional DeviceCheck receipt.
    pub receipt: Option<Vec<u8>>,
    /// `authData` — the raw authenticator data.
    pub auth_data: Vec<u8>,
}

/// Parsed App Attest **assertion** object (per challenge).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAttestAssertion {
    /// ECDSA-P256 signature (DER), over `authenticatorData ‖ clientDataHash`.
    pub signature: Vec<u8>,
    /// The raw authenticator data.
    pub authenticator_data: Vec<u8>,
}

#[derive(Deserialize)]
struct AttStmtCbor {
    x5c: Vec<Vec<u8>>,
    receipt: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct AttestationCbor {
    fmt: String,
    #[serde(rename = "attStmt")]
    att_stmt: AttStmtCbor,
    #[serde(rename = "authData")]
    auth_data: Vec<u8>,
}

#[derive(Deserialize)]
struct AssertionCbor {
    signature: Vec<u8>,
    #[serde(rename = "authenticatorData")]
    authenticator_data: Vec<u8>,
}

/// Parse an App Attest attestation object from CBOR.
pub fn parse_attestation(bytes: &[u8]) -> Result<AppAttestAttestation, String> {
    let parsed: AttestationCbor =
        ciborium::de::from_reader(bytes).map_err(|e| format!("attestation CBOR: {e}"))?;
    if parsed.att_stmt.x5c.is_empty() {
        return Err("attestation attStmt.x5c is empty".to_string());
    }
    Ok(AppAttestAttestation {
        fmt: parsed.fmt,
        x5c: parsed.att_stmt.x5c,
        receipt: parsed.att_stmt.receipt,
        auth_data: parsed.auth_data,
    })
}

/// Parse an App Attest assertion object from CBOR.
pub fn parse_assertion(bytes: &[u8]) -> Result<AppAttestAssertion, String> {
    let parsed: AssertionCbor =
        ciborium::de::from_reader(bytes).map_err(|e| format!("assertion CBOR: {e}"))?;
    Ok(AppAttestAssertion {
        signature: parsed.signature,
        authenticator_data: parsed.authenticator_data,
    })
}

/// Parse `authData` (rpIdHash ‖ flags ‖ counter ‖ optional attested data).
pub fn parse_authenticator_data(bytes: &[u8]) -> Result<AuthenticatorData, String> {
    if bytes.len() < 37 {
        return Err(format!(
            "authenticatorData too short: {} bytes (need >= 37)",
            bytes.len()
        ));
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&bytes[..32]);
    Ok(AuthenticatorData {
        rp_id_hash,
        flags: bytes[32],
        counter: u32::from_be_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]),
    })
}

/// Verify an App Attest assertion's ECDSA-P256 signature.
///
/// `public_key` is the attested SEC1 uncompressed P-256 point (65 bytes);
/// `signature` is DER-encoded; the signed message is
/// `authenticator_data ‖ client_data_hash`.
pub fn verify_assertion_signature(
    public_key: &[u8],
    authenticator_data: &[u8],
    client_data_hash: &[u8; 32],
    signature: &[u8],
) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(public_key) else {
        return false;
    };
    let Ok(signature) = Signature::from_der(signature) else {
        return false;
    };
    let mut message = Vec::with_capacity(authenticator_data.len() + 32);
    message.extend_from_slice(authenticator_data);
    message.extend_from_slice(client_data_hash);
    verifying_key.verify(&message, &signature).is_ok()
}

/// Extract the nonce extension (`1.2.840.113635.100.8.2`) value from a
/// credential certificate, returning the raw nonce bytes (the `clientDataHash`).
pub fn extract_nonce_extension(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == NONCE_OID {
            return inner_octet_string(ext.value);
        }
    }
    None
}

/// Extract the subject public key from a credential certificate as a SEC1
/// uncompressed P-256 point (65 bytes).
pub fn extract_public_key(cert_der: &[u8]) -> Result<Vec<u8>, String> {
    let (_, cert) =
        X509Certificate::from_der(cert_der).map_err(|e| format!("certificate DER: {e}"))?;
    Ok(cert.public_key().subject_public_key.data.to_vec())
}

/// The nonce extension wraps its value in a single inner OCTET STRING; strip it.
fn inner_octet_string(der: &[u8]) -> Option<Vec<u8>> {
    if der.len() < 2 || der[0] != 0x04 {
        return None;
    }
    let len = der[1] as usize;
    der.get(2..2 + len).map(|slice| slice.to_vec())
}
