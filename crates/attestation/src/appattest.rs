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
//! The X.509 chain (ECDSA + RSA-SHA256 certificate signatures) is verified up to
//! the pinned Apple root. The `attStmt.receipt` bytes are parsed but not checked
//! here: the online DeviceCheck receipt exchange lives behind
//! [`crate::devicecheck::DeviceCheckTransport`] and can be required on
//! registration with [`crate::AppAttestVerifier::with_devicecheck`].

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::RsaPublicKey;
use serde::Deserialize;
use sha2::Sha256;
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Apple App Attest nonce extension OID (`1.2.840.113635.100.8.2`).
const NONCE_OID: &str = "1.2.840.113635.100.8.2";
/// ECDSA-with-SHA256 signature algorithm OID.
const ECDSA_SHA256_OID: &str = "1.2.840.10045.4.3.2";
/// EC public key algorithm OID (id-ecPublicKey).
const EC_PUBLIC_KEY_OID: &str = "1.2.840.10045.2.1";
/// RSA-with-SHA256 signature algorithm OID (sha256WithRSAEncryption).
const RSA_SHA256_OID: &str = "1.2.840.113549.1.1.11";
/// RSA public key algorithm OID (rsaEncryption).
const RSA_PUBLIC_KEY_OID: &str = "1.2.840.113549.1.1.1";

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
///
/// Rejects any certificate whose subject public key is not an EC P-256 key in
/// SEC1 uncompressed form, so a non-P256 key can never be registered.
pub fn extract_public_key(cert_der: &[u8]) -> Result<Vec<u8>, String> {
    let (_, cert) =
        X509Certificate::from_der(cert_der).map_err(|e| format!("certificate DER: {e}"))?;
    let spki = cert.public_key();
    if spki.algorithm.algorithm.to_id_string() != EC_PUBLIC_KEY_OID {
        return Err(format!(
            "subject public key algorithm {:?} is not EC P-256",
            spki.algorithm.algorithm.to_id_string()
        ));
    }
    let point = spki.subject_public_key.data.as_ref();
    if point.len() != 65 || point[0] != 0x04 {
        return Err("subject public key is not a SEC1 uncompressed P-256 point".to_string());
    }
    // The point must actually be a valid P-256 curve point.
    if VerifyingKey::from_sec1_bytes(point).is_err() {
        return Err("subject public key is not a valid P-256 point".to_string());
    }
    Ok(point.to_vec())
}

/// Recursively verify an X.509 chain `x5c` (leaf first) up to a pinned root.
///
/// Each certificate's signature (ECDSA or RSA-SHA256) is checked against its
/// issuer (the next entry in `x5c`), its validity period is checked against the
/// system clock, and the final entry must either *be* a pinned root or be signed
/// by one.
pub fn verify_cert_chain(x5c: &[Vec<u8>], roots: &[Vec<u8>]) -> Result<(), String> {
    let now_ms =
        kairotopos_core::challenge::system_time_ms().map_err(|e| format!("system clock: {e}"))?;
    verify_cert_chain_at(x5c, roots, now_ms)
}

/// Like [`verify_cert_chain`], with an explicit `now_ms` for deterministic tests.
pub fn verify_cert_chain_at(x5c: &[Vec<u8>], roots: &[Vec<u8>], now_ms: u64) -> Result<(), String> {
    if roots.is_empty() {
        return Err("no pinned Apple root certificates".to_string());
    }
    if x5c.is_empty() {
        return Err("empty x5c chain".to_string());
    }

    for der in x5c {
        let (_, cert) =
            X509Certificate::from_der(der).map_err(|e| format!("chain certificate DER: {e}"))?;
        if !cert_time_valid(&cert, now_ms) {
            return Err("certificate is outside its validity period".to_string());
        }
    }

    // Every intermediate (anything after the leaf in x5c) must be a CA
    // certificate and, when a keyUsage extension is present, be allowed to
    // sign certificates. The pinned root is trusted as-is.
    for (index, der) in x5c.iter().enumerate().skip(1) {
        let (_, cert) =
            X509Certificate::from_der(der).map_err(|e| format!("chain certificate DER: {e}"))?;
        if !cert_is_ca(&cert) {
            return Err(format!("x5c[{index}] is not a CA certificate"));
        }
        if !cert_may_sign_certificates(&cert) {
            return Err(format!("x5c[{index}] keyUsage does not allow keyCertSign"));
        }
    }

    for window in x5c.windows(2) {
        verify_cert_signature(&window[0], &window[1])?;
    }

    let last = x5c.last().expect("non-empty");
    for root_der in roots {
        // The final chain cert is anchored if it is byte-identical to a pinned
        // root, or if it is signed by a pinned root.
        if last == root_der || verify_cert_signature(last, root_der).is_ok() {
            return Ok(());
        }
    }
    Err("chain does not anchor to a pinned Apple root".to_string())
}

/// Whether a certificate's `notBefore`/`notAfter` window contains `now_ms`.
fn cert_time_valid(cert: &X509Certificate<'_>, now_ms: u64) -> bool {
    let now_sec = (now_ms / 1000) as i64;
    let validity = cert.validity();
    now_sec >= validity.not_before.timestamp() && now_sec <= validity.not_after.timestamp()
}

/// Whether the certificate carries `basicConstraints: CA=true` (RFC 5280
/// §4.2.1.9). A missing basicConstraints extension means CA=false.
fn cert_is_ca(cert: &X509Certificate<'_>) -> bool {
    cert.extensions().iter().any(|ext| {
        matches!(
            ext.parsed_extension(),
            ParsedExtension::BasicConstraints(bc) if bc.ca
        )
    })
}

/// Whether the certificate's `keyUsage` extension (when present) allows
/// `keyCertSign` (RFC 5280 §4.2.1.3). Absent keyUsage imposes no restriction.
fn cert_may_sign_certificates(cert: &X509Certificate<'_>) -> bool {
    for ext in cert.extensions() {
        if let ParsedExtension::KeyUsage(ku) = ext.parsed_extension() {
            if !ku.key_cert_sign() {
                return false;
            }
        }
    }
    true
}

/// Verify `child`'s certificate signature using `issuer`'s public key.
fn verify_cert_signature(child_der: &[u8], issuer_der: &[u8]) -> Result<(), String> {
    let (_, child) =
        X509Certificate::from_der(child_der).map_err(|e| format!("chain certificate DER: {e}"))?;
    let (_, issuer) =
        X509Certificate::from_der(issuer_der).map_err(|e| format!("chain certificate DER: {e}"))?;
    // The TBS bytes are the first element inside the outer SEQUENCE.
    let tbs = tbs_der(child_der)?;
    let signature = child.signature_value.data.as_ref();
    let alg = child.signature_algorithm.algorithm.to_id_string();
    let issuer_alg = issuer.public_key().algorithm.algorithm.to_id_string();

    match (alg.as_str(), issuer_alg.as_str()) {
        (ECDSA_SHA256_OID, EC_PUBLIC_KEY_OID) => {
            let public_key = issuer.public_key().subject_public_key.data.as_ref();
            let verifying_key = VerifyingKey::from_sec1_bytes(public_key)
                .map_err(|e| format!("issuer EC key: {e}"))?;
            let signature = Signature::from_der(signature)
                .map_err(|e| format!("certificate signature DER: {e}"))?;
            verifying_key
                .verify(tbs, &signature)
                .map_err(|e| format!("certificate signature verify: {e}"))
        }
        // RSA-SHA256 chain elements (Apple's intermediate/root): verify the
        // PKCS#1 v1.5 signature with the issuer's RSA public key.
        (RSA_SHA256_OID, RSA_PUBLIC_KEY_OID) => {
            let der = issuer.public_key().subject_public_key.data.as_ref();
            let rsa_key =
                RsaPublicKey::from_pkcs1_der(der).map_err(|e| format!("issuer RSA key: {e}"))?;
            let verifying_key = RsaVerifyingKey::<Sha256>::new(rsa_key);
            let signature = RsaSignature::try_from(signature)
                .map_err(|e| format!("certificate RSA signature: {e}"))?;
            verifying_key
                .verify(tbs, &signature)
                .map_err(|e| format!("certificate RSA signature verify: {e}"))
        }
        _ => Err(format!(
            "unsupported certificate signature algorithm {alg} / key {issuer_alg}"
        )),
    }
}

/// Extract the raw `tbsCertificate` DER (including its SEQUENCE tag and length),
/// which is exactly the bytes covered by the certificate's signature.
fn tbs_der(cert_der: &[u8]) -> Result<&[u8], String> {
    let tbs_start = der_header_len(cert_der, 0x30).ok_or("certificate is not a SEQUENCE")?;
    let tbs_total =
        der_total_len(&cert_der[tbs_start..], 0x30).ok_or("tbsCertificate is not a SEQUENCE")?;
    Ok(&cert_der[tbs_start..tbs_start + tbs_total])
}

/// The byte length of a DER tag+length header for a TLV starting at `input`.
fn der_header_len(input: &[u8], tag: u8) -> Option<usize> {
    if input.len() < 2 || input[0] != tag {
        return None;
    }
    let first = input[1];
    if first < 0x80 {
        Some(2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        Some(2 + n)
    }
}

/// The total byte length (header + content) of a DER TLV starting at `input`.
fn der_total_len(input: &[u8], tag: u8) -> Option<usize> {
    if input.len() < 2 || input[0] != tag {
        return None;
    }
    let first = input[1];
    let content_len = if first < 0x80 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(input[2 + i]);
        }
        len
    };
    let header_len = der_header_len(input, tag)?;
    Some(header_len + content_len)
}

/// The nonce extension wraps its value in a single inner OCTET STRING; strip it.
fn inner_octet_string(der: &[u8]) -> Option<Vec<u8>> {
    if der.len() < 2 || der[0] != 0x04 {
        return None;
    }
    let first = der[1];
    let (len, offset) = if first < 0x80 {
        (first as usize, 2)
    } else if first == 0x81 {
        (*der.get(2)? as usize, 3)
    } else {
        // Long-form length > 255 is unexpected for a 32-byte nonce; reject.
        return None;
    };
    der.get(offset..offset + len).map(|slice| slice.to_vec())
}
