//! Small, dependency-light utilities: base64url and randomness.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;

use crate::error::Error;

/// Encode bytes as unpadded base64url (RFC 4648 §5).
pub fn base64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode unpadded base64url (RFC 4648 §5).
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|e| Error::Signing(format!("invalid base64url: {e}")))
}

/// Fill `len` bytes with cryptographically secure randomness.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Generate a URL-safe, cryptographically random nonce.
pub fn random_nonce(byte_len: usize) -> String {
    base64url_encode(&random_bytes(byte_len))
}
