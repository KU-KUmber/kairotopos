//! # kairotopos-totp
//!
//! RFC 6238 TOTP/HOTP and RFC 4648 base32 primitives, with no dependencies on
//! the rest of Kairotopos. Used by `kairotopos-provider-qr-dynamic` and by
//! `kairotopos-verifier` for server-side token validation.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

/// HMAC hash algorithm used for TOTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

/// Error type for this crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid base32 input: {0}")]
    Base32(String),
    #[error("invalid TOTP step duration {0}: must be greater than zero")]
    InvalidStepSeconds(u64),
    #[error("invalid TOTP digit count {0}: must be between 1 and 9")]
    InvalidDigits(u32),
}

/// Largest digit count accepted by [`generate_totp`]: `10u32.pow(digits)` must
/// not overflow a `u32`, and the padded decimal output must stay bounded.
const MAX_DIGITS: u32 = 9;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encode bytes to RFC 4648 base32 (uppercase, unpadded).
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut output = String::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &byte in bytes {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(BASE32_ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        output.push(BASE32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    output
}

/// Decode RFC 4648 base32 (padding and whitespace are tolerated).
pub fn base32_decode(input: &str) -> Result<Vec<u8>, Error> {
    let normalized: String = input
        .chars()
        .map(|c| c.to_ascii_uppercase())
        .filter(|c| !c.is_whitespace() && *c != '=')
        .collect();

    let mut result = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for c in normalized.chars() {
        let value = BASE32_ALPHABET
            .iter()
            .position(|&a| a as char == c)
            .ok_or_else(|| Error::Base32(format!("invalid character '{c}'")))?;
        buffer = (buffer << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            result.push((buffer >> bits) as u8);
        }
    }
    Ok(result)
}

/// Generate a TOTP token (RFC 6238) for the given shared secret.
///
/// Returns an error instead of panicking when `step_seconds` is zero (which
/// would divide by zero) or `digits` is outside `1..=9` (which would overflow
/// `10u32.pow(digits)` and, for a huge `digits`, trigger unbounded allocation
/// in the padded decimal formatting).
pub fn generate_totp(
    secret: &[u8],
    digits: u32,
    step_seconds: u64,
    time: u64,
    algorithm: TotpAlgorithm,
) -> Result<String, Error> {
    if step_seconds == 0 {
        return Err(Error::InvalidStepSeconds(step_seconds));
    }
    if digits == 0 || digits > MAX_DIGITS {
        return Err(Error::InvalidDigits(digits));
    }
    let counter = time / step_seconds;
    let digest = hmac_digest(algorithm, secret, &counter.to_be_bytes());
    Ok(dynamic_truncate(&digest, digits))
}

/// Result of a TOTP verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpVerification {
    pub valid: bool,
    /// Signed step offset of the match, when valid.
    pub delta: i64,
}

/// Verify a TOTP token within the configured time-step window.
pub fn verify_totp(
    token: &str,
    secret: &[u8],
    digits: u32,
    step_seconds: u64,
    time: u64,
    window: i64,
    algorithm: TotpAlgorithm,
) -> Result<TotpVerification, Error> {
    for delta in -window..=window {
        let adjusted = (time as i64 + delta * step_seconds as i64).max(0) as u64;
        let candidate = generate_totp(secret, digits, step_seconds, adjusted, algorithm)?;
        if constant_time_eq(token.as_bytes(), candidate.as_bytes()) {
            return Ok(TotpVerification { valid: true, delta });
        }
    }
    Ok(TotpVerification {
        valid: false,
        delta: 0,
    })
}

fn hmac_digest(algorithm: TotpAlgorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
    match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

/// RFC 4226 dynamic truncation of an HMAC digest to `digits` decimal digits.
///
/// `digits` is validated by [`generate_totp`] before this is reached, so the
/// `10u32.pow(digits)` and width computation here cannot overflow.
fn dynamic_truncate(digest: &[u8], digits: u32) -> String {
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let modulo = 10u32.pow(digits);
    format!("{:0width$}", binary % modulo, width = digits as usize)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
