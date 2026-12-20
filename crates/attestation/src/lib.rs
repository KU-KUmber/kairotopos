//! # kairotopos-attestation
//!
//! Server-side verification of hardware attestation — **Apple App Attest** and
//! **Google Play Integrity** — for Kairotopos (design: `docs/ATTESTATION.md`,
//! MVP phases 1–3).
//!
//! The two-layer trust model: Layer A is the app's Ed25519 payload signature
//! (integrity + key possession); Layer B is the platform attestation proving
//! "genuine app on genuine hardware", bound to the exact payload via the App
//! Attest `clientDataHash` / Play Integrity `requestHash`.
//!
//! # MVP scope and honest boundaries
//!
//! * **App Attest** — parses the CBOR `attestation` / `assertion` objects,
//!   parses `authData`, extracts the nonce extension (`1.2.840.113635.100.8.2`)
//!   and the attested P-256 public key from the credential certificate, and
//!   verifies the assertion's ECDSA-P256 signature over
//!   `authData ‖ clientDataHash`.
//! * **Play Integrity** — parses the JWS compact form, verifies an ES256
//!   signature against a pinned P-256 key, and reads the
//!   `deviceIntegrity`/`appIntegrity` verdicts plus `requestHash`.
//! * **Key binding** — [`AppAttestKeyStore`] (per-key read-counter) and
//!   [`AttestedKeyRegistry`] (`key_id → attested public key`).
//!
//! **Deferred (documented, not silently faked):** full X.509 chain-of-trust
//! signature verification up to the pinned Apple root (only the leaf credential
//! certificate is parsed and its nonce/public key extracted), the Apple
//! DeviceCheck receipt exchange (online), and Google's `RS256`/JWKS rotation.
//! These hang off the pluggable [`TrustAnchorProvider`] seam, so an operator can
//! pin the Apple root / Google keys without changing this crate's API.

pub mod appattest;
pub mod keystore;
pub mod play_integrity;
pub mod trust;
pub mod verifier;

pub use appattest::{
    extract_nonce_extension, extract_public_key, parse_assertion, parse_attestation,
    parse_authenticator_data, verify_assertion_signature, verify_cert_chain, AppAttestAssertion,
    AppAttestAttestation, AuthenticatorData,
};
pub use keystore::{
    AppAttestKey, AppAttestKeyStore, AttestedKeyRegistry, CounterError, InMemoryAppAttestKeyStore,
    InMemoryAttestedKeyRegistry,
};
pub use play_integrity::{parse_claims, parse_jws, verify_es256, ParsedJws, PlayIntegrityClaims};
pub use trust::{StaticTrustAnchors, TrustAnchorProvider};
pub use verifier::{AppAttestVerifier, PlayIntegrityVerifier};
