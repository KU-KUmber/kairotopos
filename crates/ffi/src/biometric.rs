//! Biometric `*Source` callback bridge.
//!
//! `kairotopos-provider-biometric` consumes OS biometric verdicts through its
//! [`kairotopos_provider_biometric::BiometricSource`] trait. This module
//! exposes that seam to Swift/Kotlin: [`BiometricSourceCallback`] mirrors the
//! trait with FFI-safe reading mirrors, [`CallbackBiometricSource`] adapts a
//! foreign implementation to the real `BiometricSource` trait, and the
//! exported functions run the unmodified
//! [`kairotopos_provider_biometric::BiometricPresenceProvider`].
//!
//! ```text
//! Swift/Kotlin (LocalAuthentication / Android BiometricPrompt)
//!     implements BiometricSourceCallback
//!            │  uniffi callback vtable
//!            ▼
//! CallbackBiometricSource : kairotopos_provider_biometric::BiometricSource
//!            │
//!            ▼
//! BiometricPresenceProvider (pure logic: explicit success, allowed modality,
//!                            future/stale timestamp checks)
//! ```
//!
//! ## What this proves
//!
//! A successful biometric check proves **device ownership** (a live, enrolled
//! owner is operating the device), not location. The provider ignores
//! `challenge.geo` and emits no location evidence; an accepted result is capped
//! at `base_confidence` (default `0.45`). Fuse it with a location-bearing
//! modality in policy for high-assurance decisions.
//!
//! ## Callback contract
//!
//! * `authenticate(reason)` shows the OS biometric prompt with the
//!   user-visible `reason` and returns its verdict. Return
//!   `Ok(BiometricResult { success: false, .. })` when the prompt ran and did
//!   not succeed (mismatch, cancellation, lockout). Return `Err` only when no
//!   usable verdict could be produced (scanner unavailable, prompt could not be
//!   shown); the provider treats that as an operational failure and propagates
//!   it.
//! * A disallowed modality, a future or stale `t_ms`, or `success == false` is
//!   data: the provider rejects it fail-closed with
//!   `Ok(evidence { confidence: 0.0 })`.
//!
//! ## Configuration
//!
//! [`biometric_verify`] uses the provider's defaults (all three modalities
//! allowed, 30 s freshness, `base_confidence = 0.45`, default prompt reason).
//! [`biometric_verify_with_config`] accepts an explicit config mirror and an
//! optional prompt reason.

use std::sync::Arc;

use kairotopos_core::provider::PresenceProvider;
use kairotopos_provider_biometric::{
    BiometricModality as CoreBiometricModality, BiometricPresenceProvider,
    BiometricProviderConfig as CoreBiometricProviderConfig, BiometricResult as CoreBiometricResult,
    BiometricSource,
};

use crate::bridge::{prepare_challenge, provider_error, AvailabilityReport, PermissionReport};
use crate::{FfiError, PresenceChallenge, PresenceEvidence};

/// FFI mirror of `kairotopos_provider_biometric::BiometricModality`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BiometricModality {
    /// Apple Face ID.
    FaceId,
    /// Apple Touch ID.
    TouchId,
    /// Android `BiometricPrompt` (fingerprint, face, or iris as exposed by the
    /// OS).
    AndroidBiometric,
}

impl BiometricModality {
    /// Convert to the provider's modality enum (lossless).
    pub fn to_core(self) -> CoreBiometricModality {
        match self {
            Self::FaceId => CoreBiometricModality::FaceId,
            Self::TouchId => CoreBiometricModality::TouchId,
            Self::AndroidBiometric => CoreBiometricModality::AndroidBiometric,
        }
    }

    /// Build an FFI modality from the provider's enum (lossless).
    pub fn from_core(modality: CoreBiometricModality) -> Self {
        match modality {
            CoreBiometricModality::FaceId => Self::FaceId,
            CoreBiometricModality::TouchId => Self::TouchId,
            CoreBiometricModality::AndroidBiometric => Self::AndroidBiometric,
        }
    }
}

impl From<BiometricModality> for CoreBiometricModality {
    fn from(modality: BiometricModality) -> Self {
        modality.to_core()
    }
}

impl From<&CoreBiometricModality> for BiometricModality {
    fn from(modality: &CoreBiometricModality) -> Self {
        Self::from_core(*modality)
    }
}

/// FFI mirror of `kairotopos_provider_biometric::BiometricResult`.
///
/// The conversion is lossless and infallible: the provider owns the
/// success/modality/freshness checks and fails closed with zero confidence for
/// a verdict it rejects.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BiometricResult {
    /// `true` only when the OS reports a successful match for an enrolled
    /// owner. A failed or cancelled prompt reports `false`.
    pub success: bool,
    /// Which OS biometric modality produced the verdict.
    pub modality: BiometricModality,
    /// When the OS completed the prompt, in Unix milliseconds.
    pub t_ms: u64,
}

impl BiometricResult {
    /// Lossless conversion to the provider's result type.
    pub fn to_core(&self) -> CoreBiometricResult {
        CoreBiometricResult {
            success: self.success,
            modality: self.modality.to_core(),
            t_ms: self.t_ms,
        }
    }

    /// Build an FFI result from the provider's type (lossless).
    pub fn from_core(result: &CoreBiometricResult) -> Self {
        Self {
            success: result.success,
            modality: BiometricModality::from_core(result.modality),
            t_ms: result.t_ms,
        }
    }
}

impl From<BiometricResult> for CoreBiometricResult {
    fn from(result: BiometricResult) -> Self {
        result.to_core()
    }
}

impl From<&CoreBiometricResult> for BiometricResult {
    fn from(result: &CoreBiometricResult) -> Self {
        Self::from_core(result)
    }
}

/// FFI mirror of `kairotopos_provider_biometric::BiometricProviderConfig`.
///
/// A lossless mirror; the provider's `with_config` sanitizes an invalid
/// `base_confidence` to the default `0.45` (not clamped upward). An empty
/// `allowed_modalities` list is preserved and fails closed (every result is
/// rejected) rather than silently widening to the defaults.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct BiometricProviderConfig {
    /// Modalities accepted as device-ownership proof.
    pub allowed_modalities: Vec<BiometricModality>,
    /// Maximum accepted age of a biometric result in milliseconds.
    pub max_result_age_ms: u64,
    /// Confidence awarded for an accepted result (the device-ownership factor).
    pub base_confidence: f64,
}

impl Default for BiometricProviderConfig {
    fn default() -> Self {
        Self::from_core(&CoreBiometricProviderConfig::default())
    }
}

impl BiometricProviderConfig {
    /// Lossless conversion to the provider's configuration type.
    pub fn to_core(&self) -> CoreBiometricProviderConfig {
        CoreBiometricProviderConfig {
            allowed_modalities: self
                .allowed_modalities
                .iter()
                .map(|modality| modality.to_core())
                .collect(),
            max_result_age_ms: self.max_result_age_ms,
            base_confidence: self.base_confidence,
        }
    }

    /// Build an FFI configuration from the provider's type (lossless).
    pub fn from_core(config: &CoreBiometricProviderConfig) -> Self {
        Self {
            allowed_modalities: config
                .allowed_modalities
                .iter()
                .map(|modality| BiometricModality::from_core(*modality))
                .collect(),
            max_result_age_ms: config.max_result_age_ms,
            base_confidence: config.base_confidence,
        }
    }
}

impl From<BiometricProviderConfig> for CoreBiometricProviderConfig {
    fn from(config: BiometricProviderConfig) -> Self {
        config.to_core()
    }
}

impl From<&CoreBiometricProviderConfig> for BiometricProviderConfig {
    fn from(config: &CoreBiometricProviderConfig) -> Self {
        Self::from_core(config)
    }
}

/// Callback interface the native layer implements to provide OS biometric
/// verdicts.
///
/// Mirrors [`kairotopos_provider_biometric::BiometricSource`] method-for-
/// method, with FFI-safe types. Swift/Kotlin implement this over
/// LocalAuthentication / Android BiometricPrompt and hand an instance to
/// [`biometric_verify`] or [`biometric_verify_with_config`].
#[uniffi::export(callback_interface)]
pub trait BiometricSourceCallback: Send + Sync {
    /// Whether the OS biometric scanner is currently usable on this device.
    fn check_availability(&self) -> AvailabilityReport;
    /// Request (or report) the OS biometric permission state.
    fn request_permissions(&self) -> PermissionReport;
    /// Prompt the OS biometric scanner with a user-visible `reason` and return
    /// its verdict.
    ///
    /// Return `Ok(BiometricResult { success: false, .. })` when the prompt ran
    /// and did not succeed; return `Err` only when no usable verdict could be
    /// produced (scanner unavailable, prompt could not be shown).
    fn authenticate(&self, reason: String) -> Result<BiometricResult, FfiError>;
}

/// Adapter implementing the provider crate's `BiometricSource` trait by
/// forwarding every call to a foreign [`BiometricSourceCallback`]
/// implementation.
pub struct CallbackBiometricSource {
    callback: Box<dyn BiometricSourceCallback>,
}

impl CallbackBiometricSource {
    /// Wrap a foreign callback in the Rust adapter.
    pub fn new(callback: Box<dyn BiometricSourceCallback>) -> Self {
        Self { callback }
    }
}

impl BiometricSource for CallbackBiometricSource {
    fn check_availability(&self) -> kairotopos_core::provider::AvailabilityReport {
        self.callback.check_availability().to_core()
    }

    fn request_permissions(&self) -> kairotopos_core::provider::PermissionReport {
        self.callback.request_permissions().to_core()
    }

    fn authenticate(&self, reason: String) -> kairotopos_core::Result<CoreBiometricResult> {
        self.callback
            .authenticate(reason)
            .map_err(|error| provider_error("biometric", error))
            .map(|result| result.to_core())
    }
}

/// Report whether the native biometric source is currently available.
#[uniffi::export]
pub fn biometric_check_availability(
    callback: Box<dyn BiometricSourceCallback>,
) -> AvailabilityReport {
    let source = CallbackBiometricSource::new(callback);
    AvailabilityReport::from_core(&source.check_availability())
}

/// Ask the native biometric source to request/report OS permissions.
#[uniffi::export]
pub fn biometric_request_permissions(
    callback: Box<dyn BiometricSourceCallback>,
) -> PermissionReport {
    let source = CallbackBiometricSource::new(callback);
    PermissionReport::from_core(&source.request_permissions())
}

/// Run the biometric presence provider over a native
/// [`BiometricSourceCallback`] with the provider's **default** configuration.
///
/// The provider prompts through `authenticate(default_reason)` and accepts an
/// explicit `success` from an allowed modality within the 30 s freshness
/// window at `confidence = 0.45` (device ownership, not location).
///
/// Returns `Err` only for operational failures (invalid challenge, system
/// clock error, or an `authenticate` callback error). A rejected claim is
/// `Ok(PresenceEvidence)` with `confidence == 0.0`.
#[uniffi::export]
pub fn biometric_verify(
    callback: Box<dyn BiometricSourceCallback>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn BiometricSource> = Arc::new(CallbackBiometricSource::new(callback));
    let provider = BiometricPresenceProvider::new(source).with_now_ms(now);
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}

/// Run the biometric presence provider over a native
/// [`BiometricSourceCallback`] with an explicit configuration and optional
/// prompt reason.
///
/// * `config` — allowed modalities, freshness window and ownership factor
///   (mirrors `BiometricProviderConfig`; invalid values are sanitized by the
///   provider's `with_config`, and an empty allowlist fails closed).
/// * `reason` — user-visible prompt reason; `None` keeps the provider's
///   default reason.
///
/// Rejection and error semantics match [`biometric_verify`].
#[uniffi::export]
pub fn biometric_verify_with_config(
    callback: Box<dyn BiometricSourceCallback>,
    config: BiometricProviderConfig,
    reason: Option<String>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn BiometricSource> = Arc::new(CallbackBiometricSource::new(callback));
    let mut provider = BiometricPresenceProvider::new(source)
        .with_config(config.to_core())
        .with_now_ms(now);
    if let Some(reason) = reason {
        provider = provider.with_reason(reason);
    }
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}
