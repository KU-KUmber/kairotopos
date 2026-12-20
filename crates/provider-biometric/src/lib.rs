//! # kairotopos-provider-biometric
//!
//! Biometric device-ownership provider: confirms that the device owner passed
//! the OS biometric scanner (Face ID, Touch ID, or Android `BiometricPrompt`)
//! recently.
//!
//! ## What this proves — and what it does not
//!
//! A successful biometric check proves **ownership/possession of the device**
//! (a live, enrolled owner is operating it). It does **not** prove that the
//! device — or its owner — is at any particular location. The provider ignores
//! [`PresenceChallenge::geo`] entirely and emits no location evidence. An
//! accepted result is therefore capped at
//! [`BiometricProviderConfig::base_confidence`] (default `0.45`), the
//! device-ownership factor, and is meant to be fused by policy with a
//! location-bearing modality (QR, GNSS, BLE, ...) rather than used as
//! standalone presence proof.
//!
//! ## Anti-spoof posture
//!
//! - **Liveness / presentation-attack detection (PAD)** is delegated to the OS
//!   biometric stack (LocalAuthentication / `BiometricPrompt`), which is the
//!   only component that can observe the sensor. This crate never touches
//!   hardware; it consumes the OS verdict through [`BiometricSource`]. It adds
//!   no sensor-level liveness check of its own.
//! - The verdict must be explicit: `success == true`. A failed or cancelled
//!   prompt can never produce positive confidence.
//! - The reported [`BiometricModality`] must be listed in
//!   [`BiometricProviderConfig::allowed_modalities`].
//! - The result must be structurally valid and fresh: a `t_ms` in the future is
//!   rejected as invalid, and a result older than
//!   [`BiometricProviderConfig::max_result_age_ms`] is rejected as stale and
//!   flagged with `replay_detected` plus the observed `timestamp_delta_ms`.
//! - No usable result is trusted: an `Err` from
//!   [`BiometricSource::authenticate`] is propagated as an operational failure.
//!
//! ## Challenge binding
//!
//! The spec-level [`BiometricResult`] carries no nonce or signature, so this
//! provider does not cryptographically bind the biometric verdict to the
//! challenge nonce. Replay is bounded by the freshness window and by evidence
//! binding ([`PresenceEvidence`] copies the challenge `id` and `nonce`), but a
//! buggy or malicious source could return a fresh-looking `success`. Treat the
//! result as a single ownership factor and fuse it with a challenge-response
//! modality for high-assurance decisions. A nonce-bound, OS-signed assertion
//! would be an additive extension of the source contract (e.g. a `nonce` and
//! signature on the reading); the spec-level types here are intentionally kept
//! unchanged.
//!
//! ## Fail-closed contract
//!
//! Verification rejections (failed authentication, disallowed modality, stale
//! or invalid result) return `Ok(PresenceEvidence { confidence: 0.0, .. })`.
//! `Err` is reserved for operational failures: the system clock is unavailable
//! or [`BiometricSource::authenticate`] itself failed (no usable result).

use std::fmt;
use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;

/// Default user-visible reason passed to the OS biometric prompt.
///
/// It explains why the scan is requested. Override it per provider instance
/// with [`BiometricPresenceProvider::with_reason`].
pub const DEFAULT_AUTHENTICATION_REASON: &str =
    "Confirm you own this device to continue presence verification";

/// The OS biometric modality that produced a [`BiometricResult`].
///
/// Fieldless and `Copy`, so it can be mapped directly to a Swift/Kotlin enum
/// (e.g. via uniffi) by the native layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    /// Stable, log/FFI-friendly label for the modality.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FaceId => "face_id",
            Self::TouchId => "touch_id",
            Self::AndroidBiometric => "android_biometric",
        }
    }
}

impl fmt::Display for BiometricModality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome reported by the OS biometric scanner. Field types are FFI-mappable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BiometricResult {
    /// `true` only when the OS reports a successful match for an enrolled
    /// owner. A failed or cancelled prompt reports `false`.
    pub success: bool,
    /// Which OS biometric modality produced the verdict.
    pub modality: BiometricModality,
    /// When the OS completed the prompt, in Unix milliseconds.
    pub t_ms: u64,
}

/// The hardware/OS abstraction the native/FFI layer implements.
///
/// The native side owns the biometric prompt and the OS liveness/PAD verdict;
/// the provider crate only applies policy to the returned [`BiometricResult`].
pub trait BiometricSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;

    /// Prompt the OS biometric scanner with a user-visible `reason` and return
    /// its verdict.
    ///
    /// Return `Ok(BiometricResult { success: false, .. })` when the prompt ran
    /// and did not succeed (mismatch, cancellation, lockout). Return `Err` when
    /// no usable verdict could be produced (scanner unavailable, prompt could
    /// not be shown); the provider treats that as an operational failure.
    fn authenticate(&self, reason: String) -> Result<BiometricResult>;
}

/// Tunable policy for the biometric provider.
#[derive(Debug, Clone, PartialEq)]
pub struct BiometricProviderConfig {
    /// Modalities accepted as device-ownership proof. Defaults to all three
    /// (Face ID, Touch ID, Android biometrics).
    ///
    /// An empty list is rejected by [`validate`](Self::validate). If passed to
    /// [`BiometricPresenceProvider::with_config`] anyway it is preserved and
    /// fails closed — every authentication is rejected — rather than silently
    /// widening to the defaults.
    pub allowed_modalities: Vec<BiometricModality>,
    /// Maximum accepted age of a biometric result in milliseconds (relative to
    /// the provider's clock). `0` accepts only results timestamped exactly now.
    /// Results timestamped in the future are always rejected as invalid.
    pub max_result_age_ms: u64,
    /// Confidence awarded for an accepted result: the device-ownership factor.
    /// Defaults to `0.45` (biometrics prove who holds the device, not where it
    /// is). Must be finite and within `[0.0, 1.0]`.
    pub base_confidence: f64,
}

impl Default for BiometricProviderConfig {
    fn default() -> Self {
        Self {
            allowed_modalities: vec![
                BiometricModality::FaceId,
                BiometricModality::TouchId,
                BiometricModality::AndroidBiometric,
            ],
            max_result_age_ms: 30_000,
            base_confidence: 0.45,
        }
    }
}

impl BiometricProviderConfig {
    /// Validate that the configuration is sane before the provider runs.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider explicitly.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.allowed_modalities.is_empty() {
            return Err("allowed_modalities must contain at least one modality".to_string());
        }
        let confidence = self.base_confidence;
        if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
            return Err(format!(
                "base_confidence must be finite and within [0.0, 1.0], got {confidence}"
            ));
        }
        Ok(())
    }

    /// Return a copy where a non-finite or out-of-range `base_confidence` is
    /// replaced by its default (`0.45`).
    ///
    /// This guarantees the provider can never emit a non-finite or
    /// out-of-range confidence even when a caller builds a config by hand and
    /// skips [`validate`](Self::validate). Invalid values fall back to the
    /// default instead of being clamped, so a typo cannot silently raise the
    /// ownership factor. `allowed_modalities` is preserved verbatim (an empty
    /// list fails closed).
    fn sanitized(&self) -> Self {
        let base_confidence =
            if self.base_confidence.is_finite() && (0.0..=1.0).contains(&self.base_confidence) {
                self.base_confidence
            } else {
                Self::default().base_confidence
            };
        Self {
            allowed_modalities: self.allowed_modalities.clone(),
            max_result_age_ms: self.max_result_age_ms,
            base_confidence,
        }
    }
}

/// Biometric device-ownership provider.
pub struct BiometricPresenceProvider {
    source: Arc<dyn BiometricSource>,
    config: BiometricProviderConfig,
    now_ms: Option<u64>,
    reason: String,
}

impl BiometricPresenceProvider {
    /// Create a provider with the default config, the default prompt reason,
    /// and the system clock.
    pub fn new(source: Arc<dyn BiometricSource>) -> Self {
        Self {
            source,
            config: BiometricProviderConfig::default(),
            now_ms: None,
            reason: DEFAULT_AUTHENTICATION_REASON.to_string(),
        }
    }

    /// Replace the configuration, sanitizing `base_confidence` so the provider
    /// can never emit a non-finite or out-of-range confidence. Use
    /// [`BiometricProviderConfig::validate`] first to reject a bad config
    /// explicitly.
    pub fn with_config(mut self, config: BiometricProviderConfig) -> Self {
        self.config = config.sanitized();
        self
    }

    /// Override the current time for deterministic tests.
    pub fn with_now_ms(mut self, now_ms: u64) -> Self {
        self.now_ms = Some(now_ms);
        self
    }

    /// Override the user-visible reason shown in the OS biometric prompt.
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = reason.into();
        self
    }

    fn now(&self) -> Result<u64> {
        match self.now_ms {
            Some(ms) => Ok(ms),
            None => system_time_ms(),
        }
    }

    fn evidence(
        &self,
        challenge: &PresenceChallenge,
        collected_at: u64,
        confidence: f64,
        anti_spoof: Option<AntiSpoofSignals>,
    ) -> PresenceEvidence {
        PresenceEvidence {
            provider_id: self.id(),
            kind: EvidenceKind::Biometric,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw: None,
            anti_spoof,
        }
    }
}

impl PresenceProvider for BiometricPresenceProvider {
    fn id(&self) -> ProviderId {
        "biometric".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        // Fail closed on an unavailable clock before showing a user prompt.
        self.now()?;

        // `Err` here means no usable verdict was produced (operational
        // failure). It is propagated, never converted into positive evidence.
        let result = self.source.authenticate(self.reason.clone())?;

        // Read the clock *after* the prompt: `authenticate` blocks while the user
        // interacts with the OS scanner, so `result.t_ms` (completion time) is
        // normally later than a timestamp captured before the call. Reading
        // `now_ms` afterwards is what makes the future-timestamp check below
        // sound for real sources.
        let now_ms = self.now()?;

        // The checks below follow a fixed, deterministic order so the rejection
        // reason is observable in the evidence and does not depend on which
        // fields happen to be wrong first.

        // 1. Structural sanity: a result timestamped in the future is invalid
        //    (the scanner and the provider share the device clock, and `now_ms`
        //    was read after the prompt returned). Keep the negative delta
        //    observable in the evidence.
        if result.t_ms > now_ms {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(AntiSpoofSignals {
                    timestamp_delta_ms: Some(timestamp_delta_ms(now_ms, result.t_ms)),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }

        // 2. The OS must report an explicit success. Failed or cancelled
        //    prompts never yield positive confidence.
        if !result.success {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }

        // 3. Only configured modalities count as ownership proof (e.g. a Face
        //    ID verdict on a deployment that only allows Touch ID is rejected).
        if !self.config.allowed_modalities.contains(&result.modality) {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }

        // 4. Freshness: a stale verdict may replay an earlier real
        //    authentication. Reject past the configured window and surface the
        //    replay flag plus the observed age (`result.t_ms <= now_ms` is
        //    established above).
        let age_ms = now_ms - result.t_ms;
        if age_ms > self.config.max_result_age_ms {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(AntiSpoofSignals {
                    replay_detected: Some(true),
                    timestamp_delta_ms: Some(timestamp_delta_ms(now_ms, result.t_ms)),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }

        // 5. Accepted: award the full provider ceiling (`base_confidence`,
        //    sanitized to [0, 1] at construction). Biometrics prove device
        //    ownership, not location, so this is deliberately below 1.0 by
        //    default; policies fuse it with a location-bearing modality.
        Ok(self.evidence(challenge, now_ms, self.config.base_confidence, None))
    }
}

/// `now_ms - t_ms` as an `i64` for `AntiSpoofSignals::timestamp_delta_ms`.
///
/// Negative when `t_ms` lies in the future; saturates instead of wrapping for
/// pathological timestamps.
fn timestamp_delta_ms(now_ms: u64, t_ms: u64) -> i64 {
    if now_ms >= t_ms {
        i64::try_from(now_ms - t_ms).unwrap_or(i64::MAX)
    } else {
        i64::try_from(t_ms - now_ms).map_or(i64::MIN, |delta| -delta)
    }
}
