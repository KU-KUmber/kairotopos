//! # kairotopos-ffi
//!
//! uniffi-rs (proc-macro mode) bindings that expose the Kairotopos core to Swift
//! and Kotlin.
//!
//! This crate is a **binding layer only**: it maps the `kairotopos-core` domain
//! to FFI-safe records/enums, validates untrusted input at the boundary, calls
//! into the core (`ChallengeBuilder` / `validate_challenge`, `PolicyEngine`,
//! `Ed25519Signer` / `Ed25519Verifier`, the provider crates), and maps the
//! results back. It contains no verification logic of its own and performs no
//! file or network I/O.
//!
//! ## Domain mirror types
//!
//! | FFI type | `kairotopos_core` type |
//! | --- | --- |
//! | [`GeoPoint`], [`GeoHint`] | `types::{GeoPoint, GeoHint}` |
//! | [`PresenceChallenge`] | `types::PresenceChallenge` (`metadata` → `metadata_json`) |
//! | [`EvidenceKind`], [`PresenceDecision`] | fieldless enums, all variants mapped |
//! | [`AntiSpoofSignals`], [`PresenceEvidence`] | `types::*` (`raw` → `raw_json`) |
//! | [`Contribution`], [`EvaluationResult`] | `types::*` |
//! | [`PresencePayload`], [`SignedPresencePayload`] | `types::*` |
//! | [`Policy`] | `policy::Policy` (rule tree as JSON in `rule_json`) |
//! | [`SigningKeypair`] | new Ed25519 key material (helper for signing) |
//! | [`AvailabilityReport`], [`PermissionReport`] | `core::provider` mirrors shared by all callback bridges |
//! | [`GnssFix`], [`BleAdvertisement`], [`WifiAp`], [`UwbRange`], [`NfcTag`], [`AttestationResult`], [`AudioFrames`], [`BiometricResult`] | provider reading-type mirrors for the callback bridges |
//!
//! Each mirror has `to_core()` / `from_core()` conversions. Untrusted input is
//! validated: non-finite numbers, out-of-range coordinates, out-of-range
//! confidences, invalid polygons, and non-object JSON are rejected with an
//! [`FfiError`]. JSON-encoded fields:
//!
//! * `PresenceChallenge::metadata_json` — JSON object string for the core
//!   `BTreeMap<String, Value>` metadata, or `None`.
//! * `PresenceEvidence::raw_json` — JSON object string for provider raw data.
//!
//! ## Exported operations
//!
//! * [`create_challenge`] — build a fresh challenge with optional audience,
//!   geo hint, metadata JSON, TTL and clock override; validates before return.
//! * [`validate_challenge`] — structural + freshness validation at `now_ms`.
//! * [`evaluate_policy`] — run `PolicyEngine::evaluate` over already-collected
//!   evidence (no providers, no I/O).
//! * [`create_payload`] — assemble a signable payload from a challenge and an
//!   evaluation result (validates the challenge, sets `PAYLOAD_SCHEMA` and the
//!   core expiry rule `min(challenge.expires_at, now + ttl)`).
//! * [`sign_payload`] — Ed25519-sign a payload with a 32-byte secret key.
//! * [`verify_signed_payload`] — verify the Ed25519 signature with a 32-byte
//!   public key (signature check only; see the function docs).
//! * [`generate_signing_keypair`] — fresh Ed25519 keypair from the OS CSPRNG.
//! * [`policy_from_json`] / [`policy_to_json`] — whole-policy JSON documents.
//! * **Callback bridges** — one per sensor/ownership provider, each with
//!   `*_check_availability`, `*_request_permissions` and `*_verify`, plus a
//!   `*_verify_with_config` variant that exposes the provider configuration:
//!   [`gnss_verify`], [`ble_verify`], [`wifi_verify`], [`uwb_verify`],
//!   [`nfc_verify`], [`tee_attest_verify`], [`ultrasonic_verify`],
//!   [`biometric_verify`] (see below).
//! * [`ultrasonic_play_nonce`] / [`ultrasonic_play_nonce_with_config`] — the
//!   emitting side of the ultrasonic flow (encode + play a challenge nonce).
//!
//! ### End-to-end sketch
//!
//! ```text
//! let challenge = create_challenge(Some("kiosk-7"), Some(geo), Some(metadataJson), None, Some(now))?;
//! let evidence  = vec![gnssEvidence];
//! let result    = evaluate_policy(policy, evidence, false)?;
//! let payload   = create_payload(challenge, result, now, Some(30_000))?;
//! let envelope  = sign_payload(payload, secretKey32, Some("key-1".into()))?;
//! let valid     = verify_signed_payload(envelope, publicKey32)?;
//! ```
//!
//! ## `Policy` rule tree
//!
//! `Rule` is recursive, so the FFI [`Policy`] record keeps the scalar fields
//! typed and transports the rule tree as a JSON string in `Policy::rule_json`.
//! [`policy_from_json`] / [`policy_to_json`] handle a whole-policy document.
//! The JSON schema is documented on the [`policy`] module; brief example:
//!
//! ```json
//! {
//!   "id": "kiosk-entry",
//!   "rule": { "type": "all", "rules": [
//!     { "type": "provider", "provider_id": "gnss" },
//!     { "type": "any", "rules": [
//!       { "type": "provider", "provider_id": "qr-dynamic" },
//!       { "type": "provider", "provider_id": "ble" }
//!     ] }
//!   ] },
//!   "threshold": 0.6,
//!   "fallbacks": ["qr-dynamic"],
//!   "min_contributors": 1
//! }
//! ```
//!
//! ## `*Source` callback bridges
//!
//! uniffi cannot export Rust traits, so each provider's `*Source` trait has a
//! `#[uniffi::export(callback_interface)]` callback mirror with FFI-safe
//! reading mirrors, a `Callback*Source` adapter implementing the real `*Source`
//! trait, and exported functions that run the unmodified provider over it:
//!
//! | Provider | Callback trait | Adapter | Exports |
//! | --- | --- | --- | --- |
//! | GNSS | [`GnssSourceCallback`] | [`CallbackGnssSource`] | [`gnss_check_availability`], [`gnss_request_permissions`], [`gnss_verify`] |
//! | BLE | [`BleSourceCallback`] | [`CallbackBleSource`] | [`ble_check_availability`], [`ble_request_permissions`], [`ble_verify`], [`ble_verify_with_config`] |
//! | Wi-Fi | [`WifiSourceCallback`] | [`CallbackWifiSource`] | [`wifi_check_availability`], [`wifi_request_permissions`], [`wifi_verify`], [`wifi_verify_with_config`] |
//! | UWB | [`UwbSourceCallback`] | [`CallbackUwbSource`] | [`uwb_check_availability`], [`uwb_request_permissions`], [`uwb_verify`], [`uwb_verify_with_config`] |
//! | NFC | [`NfcSourceCallback`] | [`CallbackNfcSource`] | [`nfc_check_availability`], [`nfc_request_permissions`], [`nfc_verify`], [`nfc_verify_with_config`] |
//! | TEE attest | [`TeeAttestSourceCallback`] | [`CallbackTeeAttestSource`] | [`tee_attest_check_availability`], [`tee_attest_request_permissions`], [`tee_attest_verify`], [`tee_attest_verify_with_config`] |
//! | Ultrasonic | [`UltrasonicSourceCallback`] | [`CallbackUltrasonicSource`] | [`ultrasonic_check_availability`], [`ultrasonic_request_permissions`], [`ultrasonic_verify`], [`ultrasonic_verify_with_config`], [`ultrasonic_play_nonce`], [`ultrasonic_play_nonce_with_config`] |
//! | Biometric | [`BiometricSourceCallback`] | [`CallbackBiometricSource`] | [`biometric_check_availability`], [`biometric_request_permissions`], [`biometric_verify`], [`biometric_verify_with_config`] |
//!
//! Every `*_verify(callback, challenge, now_ms)` validates the challenge at
//! `now_ms` (system clock when `None`), runs the provider with its default
//! configuration and its clock pinned to that value, and returns FFI evidence.
//! `Err` means an operational failure (invalid challenge, clock error, or a
//! callback `Err`); a rejected claim is `Ok(PresenceEvidence)` with
//! `confidence == 0.0`. Reading values flow through losslessly, so the
//! provider — not the adapter — applies its fail-closed checks. The
//! `*_verify_with_config` variants additionally accept the provider's
//! configuration mirror (trust anchors are empty by default, so BLE / Wi-Fi /
//! NFC / TEE-attest default-config verification can only be zero-confidence).
//!
//! ## Legacy scaffold exports (kept for compatibility)
//!
//! The original scaffold's exports still exist:
//! [`new_challenge`] (returns the trimmed [`Challenge`] record; now returns
//! `Result` instead of panicking), [`totp`], and [`check_totp`] (whose `window`
//! is now bounded by [`MAX_TOTP_WINDOW`]). The trimmed record has no
//! `geo`/`metadata`; new code should use [`create_challenge`] +
//! [`PresenceChallenge`] (and [`validate_challenge`]) instead. [`FfiError`]
//! keeps its original `InvalidSecret` / `InvalidTotp` variants and adds domain
//! variants.
//!
//! ## Generating native bindings
//!
//! ```text
//! cargo install uniffi --version 0.33.0 --features cli   # provides uniffi-bindgen
//! cargo build -p kairotopos-ffi --release
//! uniffi-bindgen generate --library target/release/libkairotopos_ffi.dylib \
//!     --language kotlin --out-dir bindings/kotlin
//! uniffi-bindgen generate --library target/release/libkairotopos_ffi.dylib \
//!     --language swift --out-dir bindings/swift
//! ```
//!
//! (The exact shared-library filename differs per platform.)

uniffi::setup_scaffolding!();

mod api;
mod biometric;
mod ble;
mod bridge;
mod error;
mod gnss;
mod mirror;
mod nfc;
pub mod policy;
mod tee_attest;
mod ultrasonic;
mod uwb;
mod wifi;

#[cfg(test)]
mod tests;

pub use api::{
    create_challenge, create_payload, evaluate_policy, generate_signing_keypair, policy_from_json,
    policy_to_json, sign_payload, validate_challenge, verify_signed_payload,
};
pub use biometric::{
    biometric_check_availability, biometric_request_permissions, biometric_verify,
    biometric_verify_with_config, BiometricModality, BiometricProviderConfig, BiometricResult,
    BiometricSourceCallback, CallbackBiometricSource,
};
pub use ble::{
    ble_check_availability, ble_request_permissions, ble_verify, ble_verify_with_config,
    BleAdvertisement, BleProviderConfig, BleRangingSecurity, BleSourceCallback, CallbackBleSource,
    EddystoneUid, Ibeacon,
};
pub use bridge::{AvailabilityReport, PermissionReport};
pub use error::FfiError;
pub use gnss::{
    gnss_check_availability, gnss_request_permissions, gnss_verify, CallbackGnssSource, GnssFix,
    GnssSourceCallback,
};
pub use mirror::{
    AntiSpoofSignals, Contribution, EvaluationResult, EvidenceKind, GeoHint, GeoPoint,
    PresenceChallenge, PresenceDecision, PresenceEvidence, PresencePayload, SignedPresencePayload,
    SigningKeypair,
};
pub use nfc::{
    nfc_check_availability, nfc_request_permissions, nfc_verify, nfc_verify_with_config,
    CallbackNfcSource, NfcCounterWatermark, NfcProviderConfig, NfcSourceCallback, NfcTag,
};
pub use policy::Policy;
pub use tee_attest::{
    tee_attest_check_availability, tee_attest_request_permissions, tee_attest_verify,
    tee_attest_verify_with_config, AttestPlatform, AttestationResult, CallbackTeeAttestSource,
    TeeAttestProviderConfig, TeeAttestSourceCallback,
};
pub use ultrasonic::{
    ultrasonic_check_availability, ultrasonic_play_nonce, ultrasonic_play_nonce_with_config,
    ultrasonic_request_permissions, ultrasonic_verify, ultrasonic_verify_with_config, AudioFrames,
    CallbackUltrasonicSource, UltrasonicProviderConfig, UltrasonicSourceCallback,
};
pub use uwb::{
    uwb_check_availability, uwb_request_permissions, uwb_verify, uwb_verify_with_config,
    CallbackUwbSource, UwbAzimuthSector, UwbProviderConfig, UwbRange, UwbSecurityMode,
    UwbSourceCallback,
};
pub use wifi::{
    wifi_check_availability, wifi_request_permissions, wifi_verify, wifi_verify_with_config,
    CallbackWifiSource, WifiAp, WifiProviderConfig, WifiRange, WifiRangingSecurity,
    WifiSourceCallback,
};

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_totp::{base32_decode, generate_totp, verify_totp, TotpAlgorithm};

/// Maximum TOTP verification window accepted by [`check_totp`].
///
/// Bounds the number of HMAC evaluations to `2 * window + 1`; a caller-supplied
/// `window = u32::MAX` would otherwise trigger ~4.3 billion evaluations.
pub const MAX_TOTP_WINDOW: u32 = 10;

/// Legacy trimmed mirror of a presence challenge (no `geo`, no `metadata`).
///
/// Kept so the original `new_challenge()` export keeps its exact shape. Prefer
/// [`PresenceChallenge`] + [`create_challenge`] for new code: it mirrors the
/// full core domain, including `geo` and `metadata_json`.
#[derive(uniffi::Record)]
pub struct Challenge {
    pub id: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub audience: Option<String>,
}

/// Build a fresh, single-use presence challenge (legacy trimmed record).
///
/// The challenge is generated exactly as before (UUIDv4 id, 16 random nonce
/// bytes, 60 s default TTL, system clock). For a full [`PresenceChallenge`] with
/// geo/metadata and validation, use [`create_challenge`].
///
/// This is a breaking change from the original scaffold: the function now
/// returns `Result<Challenge, FfiError>` instead of panicking on a failed
/// `ChallengeBuilder::build` (e.g. a pre-epoch system clock), so callers must
/// handle the error case.
#[uniffi::export]
pub fn new_challenge() -> Result<Challenge, FfiError> {
    let c = ChallengeBuilder::new().build()?;
    Ok(Challenge {
        id: c.id,
        nonce: c.nonce,
        issued_at: c.issued_at,
        expires_at: c.expires_at,
        audience: c.audience,
    })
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
///
/// `window` is bounded to at most [`MAX_TOTP_WINDOW`] steps: a huge window would
/// turn the `2*window+1` HMAC evaluations into a denial-of-service vector.
#[uniffi::export]
pub fn check_totp(
    token: String,
    secret_base32: String,
    time_seconds: u64,
    digits: u32,
    window: u32,
) -> Result<bool, FfiError> {
    if window > MAX_TOTP_WINDOW {
        return Err(FfiError::InvalidTotp(format!(
            "window must be at most {MAX_TOTP_WINDOW} steps, got {window}"
        )));
    }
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
