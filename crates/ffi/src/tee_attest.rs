//! TEE attestation `*Source` callback bridge.
//!
//! `kairotopos-provider-tee-attest` consumes hardware-backed attestations
//! through its [`kairotopos_provider_tee_attest::TeeAttestSource`] trait. This
//! module exposes that seam to Swift/Kotlin: [`TeeAttestSourceCallback`]
//! mirrors the trait with FFI-safe reading mirrors, [`CallbackTeeAttestSource`]
//! adapts a foreign implementation to the real `TeeAttestSource` trait, and
//! the exported functions run the unmodified
//! [`kairotopos_provider_tee_attest::TeeAttestProvider`].
//!
//! ```text
//! Swift/Kotlin (App Attest / Play Integrity SDK + platform network call)
//!     implements TeeAttestSourceCallback
//!            │  uniffi callback vtable
//!            ▼
//! CallbackTeeAttestSource : kairotopos_provider_tee_attest::TeeAttestSource
//!            │
//!            ▼
//! TeeAttestProvider (pure logic: structure, platform allowlist, nonce
//!                    binding, freshness; full crypto verdict is server-side)
//! ```
//!
//! ## Callback contract
//!
//! * `attest(nonce)` receives exactly `challenge.nonce.as_bytes()`. The source
//!   owns the platform SDK calls and any network round-trip. The returned
//!   [`AttestationResult::nonce`] must echo the original challenge-nonce bytes
//!   unchanged so the provider can bind it; `assertion` is opaque attestation
//!   bytes preserved (base64url) in `PresenceEvidence.raw` for the server.
//! * Return `Err` only for an operational failure (hardware unavailable,
//!   network error, quota exhausted). An invalid, wrong-platform, mismatched,
//!   stale or oversized attestation is data: the provider rejects it
//!   fail-closed with `Ok(evidence { confidence: 0.0 })` and a
//!   `raw["rejection_reason"]`.
//!
//! ## Confidence
//!
//! Attestation is an **integrity factor**, not a location sensor. The default
//! `base_confidence` is `0.0` because this crate does not cryptographically
//! verify the attestation (that is server-side), and the provider caps
//! `base_confidence` at `0.49` — strictly below the default `0.5` policy
//! threshold. [`tee_attest_verify`] therefore returns zero-confidence evidence
//! for a well-formed attestation; use [`tee_attest_verify_with_config`] to
//! raise the ceiling (at most `0.49`) once server-side verification is wired.

use std::sync::Arc;

use kairotopos_core::provider::PresenceProvider;
use kairotopos_provider_tee_attest::{
    AttestPlatform as CoreAttestPlatform, AttestationResult as CoreAttestationResult,
    TeeAttestProvider, TeeAttestProviderConfig as CoreTeeAttestProviderConfig, TeeAttestSource,
};

use crate::bridge::{prepare_challenge, provider_error, AvailabilityReport, PermissionReport};
use crate::{FfiError, PresenceChallenge, PresenceEvidence};

/// FFI mirror of `kairotopos_provider_tee_attest::AttestPlatform`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AttestPlatform {
    /// Apple App Attest (iOS).
    AppleAppAttest,
    /// Google Play Integrity (Android).
    GooglePlayIntegrity,
}

impl AttestPlatform {
    /// Convert to the provider's platform enum (lossless).
    pub fn to_core(self) -> CoreAttestPlatform {
        match self {
            Self::AppleAppAttest => CoreAttestPlatform::AppleAppAttest,
            Self::GooglePlayIntegrity => CoreAttestPlatform::GooglePlayIntegrity,
        }
    }

    /// Build an FFI platform from the provider's enum (lossless).
    pub fn from_core(platform: CoreAttestPlatform) -> Self {
        match platform {
            CoreAttestPlatform::AppleAppAttest => Self::AppleAppAttest,
            CoreAttestPlatform::GooglePlayIntegrity => Self::GooglePlayIntegrity,
        }
    }
}

impl From<AttestPlatform> for CoreAttestPlatform {
    fn from(platform: AttestPlatform) -> Self {
        platform.to_core()
    }
}

impl From<&CoreAttestPlatform> for AttestPlatform {
    fn from(platform: &CoreAttestPlatform) -> Self {
        Self::from_core(*platform)
    }
}

/// FFI mirror of `kairotopos_provider_tee_attest::AttestationResult`.
///
/// The conversion is lossless and infallible: the provider owns the structural,
/// platform, nonce-binding and freshness checks and fails closed with zero
/// confidence for an attestation it rejects.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttestationResult {
    /// Which platform produced the attestation.
    pub platform: AttestPlatform,
    /// Non-empty identifier of the attested key/request (e.g. App Attest key id).
    pub key_id: String,
    /// The exact challenge nonce bytes that were attested.
    pub nonce: Vec<u8>,
    /// Opaque attestation/assertion bytes (CBOR object, assertion, or JWS
    /// token). Must be non-empty and at most 64 KiB; verified server-side.
    pub assertion: Vec<u8>,
    /// Time the platform produced the attestation, in Unix milliseconds.
    pub t_ms: u64,
}

impl AttestationResult {
    /// Lossless conversion to the provider's attestation type.
    pub fn to_core(&self) -> CoreAttestationResult {
        CoreAttestationResult {
            platform: self.platform.to_core(),
            key_id: self.key_id.clone(),
            nonce: self.nonce.clone(),
            assertion: self.assertion.clone(),
            t_ms: self.t_ms,
        }
    }

    /// Build an FFI attestation from the provider's type (lossless).
    pub fn from_core(result: &CoreAttestationResult) -> Self {
        Self {
            platform: AttestPlatform::from_core(result.platform),
            key_id: result.key_id.clone(),
            nonce: result.nonce.clone(),
            assertion: result.assertion.clone(),
            t_ms: result.t_ms,
        }
    }
}

impl From<AttestationResult> for CoreAttestationResult {
    fn from(result: AttestationResult) -> Self {
        result.to_core()
    }
}

impl From<&CoreAttestationResult> for AttestationResult {
    fn from(result: &CoreAttestationResult) -> Self {
        Self::from_core(result)
    }
}

/// FFI mirror of `kairotopos_provider_tee_attest::TeeAttestProviderConfig`.
///
/// A lossless mirror; the provider's `with_config` sanitizes invalid values.
/// `base_confidence` is clamped to `[0.0, 0.49]` by the provider, so an
/// attestation can never satisfy a default `0.5` policy threshold on its own.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct TeeAttestProviderConfig {
    /// Platforms accepted as trustworthy (must contain at least one entry).
    pub allowed_platforms: Vec<AttestPlatform>,
    /// Reject attestations older than this many milliseconds.
    pub max_attestation_age_ms: u64,
    /// Confidence reported for an accepted attestation, within `[0.0, 0.49]`.
    pub base_confidence: f64,
}

impl Default for TeeAttestProviderConfig {
    fn default() -> Self {
        Self::from_core(&CoreTeeAttestProviderConfig::default())
    }
}

impl TeeAttestProviderConfig {
    /// Lossless conversion to the provider's configuration type.
    pub fn to_core(&self) -> CoreTeeAttestProviderConfig {
        CoreTeeAttestProviderConfig {
            allowed_platforms: self
                .allowed_platforms
                .iter()
                .map(|platform| platform.to_core())
                .collect(),
            max_attestation_age_ms: self.max_attestation_age_ms,
            base_confidence: self.base_confidence,
        }
    }

    /// Build an FFI configuration from the provider's type (lossless).
    pub fn from_core(config: &CoreTeeAttestProviderConfig) -> Self {
        Self {
            allowed_platforms: config
                .allowed_platforms
                .iter()
                .map(|platform| AttestPlatform::from_core(*platform))
                .collect(),
            max_attestation_age_ms: config.max_attestation_age_ms,
            base_confidence: config.base_confidence,
        }
    }
}

impl From<TeeAttestProviderConfig> for CoreTeeAttestProviderConfig {
    fn from(config: TeeAttestProviderConfig) -> Self {
        config.to_core()
    }
}

impl From<&CoreTeeAttestProviderConfig> for TeeAttestProviderConfig {
    fn from(config: &CoreTeeAttestProviderConfig) -> Self {
        Self::from_core(config)
    }
}

/// Callback interface the native layer implements to provide hardware-backed
/// attestations.
///
/// Mirrors [`kairotopos_provider_tee_attest::TeeAttestSource`] method-for-
/// method, with FFI-safe types. Swift/Kotlin implement this over App Attest /
/// Play Integrity and hand an instance to [`tee_attest_verify`] or
/// [`tee_attest_verify_with_config`].
#[uniffi::export(callback_interface)]
pub trait TeeAttestSourceCallback: Send + Sync {
    /// Whether hardware-backed attestation is currently usable on this device.
    fn check_availability(&self) -> AvailabilityReport;
    /// Request (or report) the OS attestation-related permission state.
    fn request_permissions(&self) -> PermissionReport;
    /// Obtain a hardware-backed attestation over `nonce` (exactly
    /// `challenge.nonce.as_bytes()`). Return `Err` only for an operational
    /// failure (hardware/network/service), not for a verdict that should reject
    /// the attestation.
    fn attest(&self, nonce: Vec<u8>) -> Result<AttestationResult, FfiError>;
}

/// Adapter implementing the provider crate's `TeeAttestSource` trait by
/// forwarding every call to a foreign [`TeeAttestSourceCallback`]
/// implementation.
pub struct CallbackTeeAttestSource {
    callback: Box<dyn TeeAttestSourceCallback>,
}

impl CallbackTeeAttestSource {
    /// Wrap a foreign callback in the Rust adapter.
    pub fn new(callback: Box<dyn TeeAttestSourceCallback>) -> Self {
        Self { callback }
    }
}

impl TeeAttestSource for CallbackTeeAttestSource {
    fn check_availability(&self) -> kairotopos_core::provider::AvailabilityReport {
        self.callback.check_availability().to_core()
    }

    fn request_permissions(&self) -> kairotopos_core::provider::PermissionReport {
        self.callback.request_permissions().to_core()
    }

    fn attest(&self, nonce: Vec<u8>) -> kairotopos_core::Result<CoreAttestationResult> {
        self.callback
            .attest(nonce)
            .map_err(|error| provider_error("tee-attest", error))
            .map(|result| result.to_core())
    }
}

/// Report whether the native attestation source is currently available.
#[uniffi::export]
pub fn tee_attest_check_availability(
    callback: Box<dyn TeeAttestSourceCallback>,
) -> AvailabilityReport {
    let source = CallbackTeeAttestSource::new(callback);
    AvailabilityReport::from_core(&source.check_availability())
}

/// Ask the native attestation source to request/report OS permissions.
#[uniffi::export]
pub fn tee_attest_request_permissions(
    callback: Box<dyn TeeAttestSourceCallback>,
) -> PermissionReport {
    let source = CallbackTeeAttestSource::new(callback);
    PermissionReport::from_core(&source.request_permissions())
}

/// Run the TEE attestation provider over a native [`TeeAttestSourceCallback`]
/// with the provider's **default** configuration.
///
/// The default `base_confidence` is `0.0` (this crate does not verify the
/// attestation cryptographically), so a well-formed, fresh, challenge-bound
/// attestation is returned as `Ok(evidence { confidence: 0.0, .. })` whose
/// `raw_json` preserves `platform`, `key_id`, `assertion` (base64url), `t_ms`
/// and `age_ms` for the server. Use [`tee_attest_verify_with_config`] to raise
/// the ceiling (at most `0.49`).
///
/// Returns `Err` only for operational failures (invalid challenge, system
/// clock error, or an `attest` callback error). A rejected claim is
/// `Ok(PresenceEvidence)` with `confidence == 0.0`.
#[uniffi::export]
pub fn tee_attest_verify(
    callback: Box<dyn TeeAttestSourceCallback>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn TeeAttestSource> = Arc::new(CallbackTeeAttestSource::new(callback));
    let provider = TeeAttestProvider::new(source).with_now_ms(now);
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}

/// Run the TEE attestation provider over a native [`TeeAttestSourceCallback`]
/// with an explicit configuration.
///
/// `config` carries the allowed platforms, maximum attestation age and the
/// `base_confidence` ceiling (mirrors `TeeAttestProviderConfig`; the provider
/// sanitizes invalid values and clamps `base_confidence` to `[0.0, 0.49]`).
/// Rejection and error semantics match [`tee_attest_verify`].
#[uniffi::export]
pub fn tee_attest_verify_with_config(
    callback: Box<dyn TeeAttestSourceCallback>,
    config: TeeAttestProviderConfig,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn TeeAttestSource> = Arc::new(CallbackTeeAttestSource::new(callback));
    let provider = TeeAttestProvider::new(source)
        .with_config(config.to_core())
        .with_now_ms(now);
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}
