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
pub fn totp(secret_base32: String, time_seconds: u64, digits: u32) -> String {
    let secret = base32_decode(&secret_base32).expect("valid base32 secret");
    generate_totp(&secret, digits, 30, time_seconds, TotpAlgorithm::Sha1)
}

/// Verify a TOTP token within `window` time-steps.
#[uniffi::export]
pub fn check_totp(
    token: String,
    secret_base32: String,
    time_seconds: u64,
    digits: u32,
    window: u32,
) -> bool {
    let secret = base32_decode(&secret_base32).expect("valid base32 secret");
    verify_totp(
        &token,
        &secret,
        digits,
        30,
        time_seconds,
        window as i64,
        TotpAlgorithm::Sha1,
    )
    .valid
}
