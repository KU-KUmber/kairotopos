//! # kairotopos-attestation
//!
//! Server-side verification of hardware attestation — **Apple App Attest** and
//! **Google Play Integrity** — for Kairotopos (design: `docs/ATTESTATION.md`,
//! `docs/ATTESTATION-BREADTH.md`).
//!
//! The two-layer trust model: Layer A is the app's Ed25519 payload signature
//! (integrity + key possession); Layer B is the platform attestation proving
//! "genuine app on genuine hardware", bound to the exact payload via the App
//! Attest `clientDataHash` / Play Integrity `requestHash`.
//!
//! # Scope and honest boundaries
//!
//! * **App Attest** — parses the CBOR `attestation` / `assertion` objects,
//!   parses `authData`, extracts the nonce extension (`1.2.840.113635.100.8.2`)
//!   and the attested P-256 public key from the credential certificate, verifies
//!   the X.509 chain (ECDSA **and** RSA-SHA256 certificate signatures) to the
//!   pinned Apple root, and verifies the assertion's ECDSA-P256 signature over
//!   `authData ‖ clientDataHash`.
//! * **Play Integrity** — parses the JWS compact form, verifies ES256 and RS256
//!   signatures against pinned keys and/or a rotating [`JwksProvider`], and
//!   reads the `deviceIntegrity`/`appIntegrity` verdicts plus `requestHash`.
//! * **Key binding** — [`AppAttestKeyStore`] (per-key read-counter),
//!   [`AttestedKeyRegistry`] (`key_id → attested public key`, `retire`/`rotate`),
//!   and [`RevocationList`].
//! * **EAT / EAR mapping** ([`eat`]) — serializable EAT-shaped claims and an
//!   EAR-shaped trustworthiness vector derived from verification outcomes.
//!   This is a **mapping, not full conformance**: no CWT/JWT envelope is signed
//!   or verified, and unexposed claims stay absent.
//! * **Online seams (no network in this crate).** Play Integrity key rotation
//!   is served by [`JwksProvider`] + [`CachingJwks`] (TTL cache, unknown-`kid`
//!   refresh) and wired into [`PlayIntegrityVerifier::with_jwks`]. The Apple
//!   DeviceCheck receipt exchange is behind [`DeviceCheckTransport`] +
//!   [`DeviceCheckReceiptVerifier`] (fail-closed [`DisabledDeviceCheckTransport`]
//!   default) and wired into [`AppAttestVerifier::with_devicecheck`]. Operators
//!   supply the HTTP implementations; pinned keys / offline verification keep
//!   working without them.
//!
//! **Deferred (documented, not silently faked):** the actual HTTP clients for
//! Google JWKS and Apple's DeviceCheck `attestationData` endpoint, and offline
//! PKCS#7/ASN.1 parsing of Apple receipts. No live Apple/Google calls are made
//! by this crate or its tests.

pub mod appattest;
pub mod devicecheck;
pub mod eat;
pub mod jwks;
pub mod keystore;
pub mod play_integrity;
pub mod trust;
pub mod verifier;

pub use appattest::{
    extract_nonce_extension, extract_public_key, parse_assertion, parse_attestation,
    parse_authenticator_data, verify_assertion_signature, verify_cert_chain, verify_cert_chain_at,
    AppAttestAssertion, AppAttestAttestation, AuthenticatorData,
};
pub use devicecheck::{
    DeviceCheckReceipt, DeviceCheckReceiptType, DeviceCheckReceiptVerifier, DeviceCheckTransport,
    DisabledDeviceCheckTransport,
};
pub use eat::{
    AppIntegrity, AttestationResult, DbgStat, DeviceIntegrity, EarAppraisal, EatClaims,
    HardwareAuthenticity, TrustworthinessVector,
};
pub use jwks::{
    CachingJwks, GoogleKeySet, JwksProvider, StaticJwks, DEFAULT_JWKS_MIN_REFRESH_INTERVAL_MS,
    DEFAULT_JWKS_TTL_MS,
};
pub use keystore::{
    AppAttestKey, AppAttestKeyStore, AttestedKeyRegistry, CounterError, InMemoryAppAttestKeyStore,
    InMemoryAttestedKeyRegistry, InMemoryRevocationList, RevocationList,
};
pub use play_integrity::{
    parse_claims, parse_jws, verify_es256, verify_rs256, ParsedJws, PlayIntegrityClaims,
};
pub use trust::{StaticTrustAnchors, TrustAnchorProvider};
pub use verifier::{AppAttestVerifier, PlayIntegrityVerifier};
