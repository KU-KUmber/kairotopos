//! # kairotopos-ffi
//!
//! uniffi-rs bindings that expose the Kairotopos core to Swift and Kotlin.
//!
//! The full domain mapping (challenge/evidence/payload round-trip over FFI) is
//! tracked as a follow-up; this scaffold proves the binding layer end-to-end
//! with FFI-safe primitives.
//!
//! Generate the native bindings with:
//!
//! ```text
//! cargo install uniffi_bindgen
//! cargo build -p kairotopos-ffi --release
//! uniffi-bindgen generate --library target/release/libkairotopos_ffi.dylib \
//!     --language kotlin --out-dir bindings/kotlin
//! uniffi-bindgen generate --library target/release/libkairotopos_ffi.dylib \
//!     --language swift --out-dir bindings/swift
//! ```
//!
//! (The exact shared-library filename differs per platform.)

uniffi::setup_scaffolding!();

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_totp::{base32_decode, generate_totp, verify_totp, TotpAlgorithm};

/// FFI-safe mirror of a presence challenge (metadata and geo are mapped later).
#[derive(uniffi::Record)]
pub struct Challenge {
    pub id: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub audience: Option<String>,
}

/// Error thrown across the Swift/Kotlin boundary instead of panicking.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("invalid base32 secret: {0}")]
    InvalidSecret(String),
    #[error("invalid TOTP parameters: {0}")]
    InvalidTotp(String),
}

/// Build a fresh, single-use presence challenge.
#[uniffi::export]
pub fn new_challenge() -> Challenge {
    let c = ChallengeBuilder::new()
        .build()
        .expect("challenge build cannot fail");
    Challenge {
        id: c.id,
        nonce: c.nonce,
        issued_at: c.issued_at,
        expires_at: c.expires_at,
        audience: c.audience,
    }
}

/// Generate a TOTP token (RFC 6238, HMAC-SHA1, 30 s step) from a base32 secret.
#[uniffi::export]
pub fn totp(secret_base32: String, time_seconds: u64, digits: u32) -> Result<String, FfiError> {
    let secret =
        base32_decode(&secret_base32).map_err(|e| FfiError::InvalidSecret(e.to_string()))?;
    generate_totp(&secret, digits, 30, time_seconds, TotpAlgorithm::Sha1)
        .map_err(|e| FfiError::InvalidTotp(e.to_string()))
}

/// Verify a TOTP token within `window` time-steps.
#[uniffi::export]
pub fn check_totp(
    token: String,
    secret_base32: String,
    time_seconds: u64,
    digits: u32,
    window: u32,
) -> Result<bool, FfiError> {
    let secret =
        base32_decode(&secret_base32).map_err(|e| FfiError::InvalidSecret(e.to_string()))?;
    let verification = verify_totp(
        &token,
        &secret,
        digits,
        30,
        time_seconds,
        window as i64,
        TotpAlgorithm::Sha1,
    )
    .map_err(|e| FfiError::InvalidTotp(e.to_string()))?;
    Ok(verification.valid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_rejects_invalid_base32_without_panicking() {
        assert!(totp("!!!not-base32!!!".to_string(), 1_000, 6).is_err());
    }

    #[test]
    fn totp_rejects_out_of_range_digits_without_panicking() {
        // "Hello!" in base32.
        assert!(totp("JBSWY3DPEHPK3PXP".to_string(), 1_000, 10).is_err());
    }

    #[test]
    fn check_totp_rejects_invalid_base32_without_panicking() {
        assert!(check_totp(
            "000000".to_string(),
            "!!!not-base32!!!".to_string(),
            1_000,
            6,
            1
        )
        .is_err());
    }

    #[test]
    fn totp_generates_a_token_for_valid_input() {
        let token = totp("JBSWY3DPEHPK3PXP".to_string(), 59, 8).unwrap();
        assert_eq!(token.len(), 8);
    }
}
