//! Ultrasonic `*Source` callback bridge.
//!
//! `kairotopos-provider-ultrasonic` consumes speaker/microphone access through
//! its [`kairotopos_provider_ultrasonic::UltrasonicSource`] trait. This module
//! exposes that seam to Swift/Kotlin: [`UltrasonicSourceCallback`] mirrors the
//! trait with FFI-safe reading mirrors, [`CallbackUltrasonicSource`] adapts a
//! foreign implementation to the real `UltrasonicSource` trait, and the
//! exported functions run the unmodified
//! [`kairotopos_provider_ultrasonic::UltrasonicPresenceProvider`].
//!
//! ```text
//! Swift/Kotlin (AVAudioEngine / AudioRecord, 18–22 kHz)
//!     implements UltrasonicSourceCallback
//!            │  uniffi callback vtable
//!            ▼
//! CallbackUltrasonicSource : kairotopos_provider_ultrasonic::UltrasonicSource
//!            │
//!            ▼
//! UltrasonicPresenceProvider (pure logic: OOK codec, freshness, SNR/band
//!                             gates, nonce binding)
//! ```
//!
//! ## Two sides of the flow
//!
//! * **Capture side (`ul*_verify`)** — `verify` calls `capture(duration_ms)`
//!   and decodes the returned PCM block; it never calls `play`. A capture that
//!   is malformed, stale, too quiet/noisy, or carries a different nonce is
//!   rejected by the provider as `Ok(evidence { confidence: 0.0 })` (with
//!   `raw["rejection_reason"]` and, for stale/mismatch, `replay_detected`).
//!   `Err` from `capture` is an operational failure and is propagated.
//! * **Emitting side (`ultrasonic_play_nonce*`)** — a verifier terminal encodes
//!   the challenge nonce into an OOK frame and sends it to the native speaker
//!   through `play(samples, sample_rate_hz)`. These exports exist so the
//!   emitting side does not have to reimplement the codec in Swift/Kotlin.
//!
//! ## Capture callback contract
//!
//! `capture(duration_ms)` returns mono PCM `i16` samples, the sample rate in
//! Hz, and the Unix-millisecond completion time. Return `Err` only for an
//! operational failure (microphone unavailable, permission revoked, audio I/O
//! error); invalid audio content is data.
//!
//! ## Configuration
//!
//! [`ultrasonic_verify`] uses the provider's defaults (20 kHz carrier, 8 ms
//! symbols, 2 s capture, 5 s freshness, `base_confidence = 0.45`).
//! [`ultrasonic_verify_with_config`] accepts an explicit mirror of
//! `UltrasonicProviderConfig`; invalid values are sanitized to valid defaults
//! by the provider's `with_config`.

use std::sync::Arc;

use kairotopos_core::provider::PresenceProvider;
use kairotopos_provider_ultrasonic::{
    AudioFrames as CoreAudioFrames, UltrasonicPresenceProvider,
    UltrasonicProviderConfig as CoreUltrasonicProviderConfig, UltrasonicSource,
};

use crate::bridge::{prepare_challenge, provider_error, AvailabilityReport, PermissionReport};
use crate::{FfiError, PresenceChallenge, PresenceEvidence};

/// FFI mirror of `kairotopos_provider_ultrasonic::AudioFrames`.
///
/// The conversion is lossless and infallible: the provider owns the structural,
/// freshness, SNR/band-power and nonce checks and fails closed with zero
/// confidence for a capture it rejects.
#[derive(Debug, Clone, PartialEq, Eq, Default, uniffi::Record)]
pub struct AudioFrames {
    /// Mono PCM samples, nominally in `i16` full scale.
    pub samples: Vec<i16>,
    /// Capture sample rate in Hz (must be above twice the carrier frequency).
    pub sample_rate_hz: u32,
    /// Unix milliseconds at which the capture was taken; sources should stamp
    /// the capture as close as possible to its completion.
    pub captured_at_ms: u64,
}

impl AudioFrames {
    /// Lossless conversion to the provider's audio type.
    pub fn to_core(&self) -> CoreAudioFrames {
        CoreAudioFrames {
            samples: self.samples.clone(),
            sample_rate_hz: self.sample_rate_hz,
            captured_at_ms: self.captured_at_ms,
        }
    }

    /// Build an FFI audio block from the provider's type (lossless).
    pub fn from_core(audio: &CoreAudioFrames) -> Self {
        Self {
            samples: audio.samples.clone(),
            sample_rate_hz: audio.sample_rate_hz,
            captured_at_ms: audio.captured_at_ms,
        }
    }
}

impl From<AudioFrames> for CoreAudioFrames {
    fn from(audio: AudioFrames) -> Self {
        audio.to_core()
    }
}

impl From<&CoreAudioFrames> for AudioFrames {
    fn from(audio: &CoreAudioFrames) -> Self {
        Self::from_core(audio)
    }
}

/// FFI mirror of `kairotopos_provider_ultrasonic::UltrasonicProviderConfig`.
///
/// A lossless mirror; the provider's `with_config` sanitizes invalid values
/// (including the coupled `symbol_duration_ms`/`capture_duration_ms` pair) to
/// valid defaults.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct UltrasonicProviderConfig {
    /// Carrier frequency of a mark (tone) symbol in Hz, within 18 000–22 000.
    pub frequency_hz: u32,
    /// Duration of one OOK symbol (one bit) in milliseconds, 1–1000.
    pub symbol_duration_ms: u32,
    /// Duration of one microphone capture in milliseconds.
    pub capture_duration_ms: u64,
    /// Reject captures older (or further in the future) than this, in ms.
    pub max_capture_age_ms: u64,
    /// Confidence emitted for a valid, in-band challenge code, within `[0, 1]`.
    pub base_confidence: f64,
    /// Minimum mark/space SNR in dB for a decoded frame to count as present.
    pub snr_threshold: f64,
    /// Minimum normalised in-band mark power for a decoded frame to count as
    /// present.
    pub min_band_power: f64,
}

impl Default for UltrasonicProviderConfig {
    fn default() -> Self {
        Self::from_core(&CoreUltrasonicProviderConfig::default())
    }
}

impl UltrasonicProviderConfig {
    /// Lossless conversion to the provider's configuration type.
    pub fn to_core(&self) -> CoreUltrasonicProviderConfig {
        CoreUltrasonicProviderConfig {
            frequency_hz: self.frequency_hz,
            symbol_duration_ms: self.symbol_duration_ms,
            capture_duration_ms: self.capture_duration_ms,
            max_capture_age_ms: self.max_capture_age_ms,
            base_confidence: self.base_confidence,
            snr_threshold: self.snr_threshold,
            min_band_power: self.min_band_power,
        }
    }

    /// Build an FFI configuration from the provider's type (lossless).
    pub fn from_core(config: &CoreUltrasonicProviderConfig) -> Self {
        Self {
            frequency_hz: config.frequency_hz,
            symbol_duration_ms: config.symbol_duration_ms,
            capture_duration_ms: config.capture_duration_ms,
            max_capture_age_ms: config.max_capture_age_ms,
            base_confidence: config.base_confidence,
            snr_threshold: config.snr_threshold,
            min_band_power: config.min_band_power,
        }
    }
}

impl From<UltrasonicProviderConfig> for CoreUltrasonicProviderConfig {
    fn from(config: UltrasonicProviderConfig) -> Self {
        config.to_core()
    }
}

impl From<&CoreUltrasonicProviderConfig> for UltrasonicProviderConfig {
    fn from(config: &CoreUltrasonicProviderConfig) -> Self {
        Self::from_core(config)
    }
}

/// Callback interface the native layer implements to provide ultrasonic audio
/// I/O.
///
/// Mirrors [`kairotopos_provider_ultrasonic::UltrasonicSource`] method-for-
/// method, with FFI-safe types. Swift/Kotlin implement this over AVAudioEngine /
/// AudioRecord and hand an instance to [`ultrasonic_verify`] or
/// [`ultrasonic_verify_with_config`].
#[uniffi::export(callback_interface)]
pub trait UltrasonicSourceCallback: Send + Sync {
    /// Whether ultrasonic audio I/O is currently usable on this device.
    fn check_availability(&self) -> AvailabilityReport;
    /// Request (or report) the OS microphone/speaker permission state.
    fn request_permissions(&self) -> PermissionReport;
    /// Play mono PCM `samples` through the speaker at `sample_rate_hz`.
    ///
    /// Called only by [`ultrasonic_play_nonce`] /
    /// [`ultrasonic_play_nonce_with_config`] (emitting side); `verify` never
    /// plays.
    fn play(&self, samples: Vec<i16>, sample_rate_hz: u32) -> Result<(), FfiError>;
    /// Capture `duration_ms` of mono audio from the microphone; `Err` only for
    /// an operational failure.
    fn capture(&self, duration_ms: u64) -> Result<AudioFrames, FfiError>;
}

/// Adapter implementing the provider crate's `UltrasonicSource` trait by
/// forwarding every call to a foreign [`UltrasonicSourceCallback`]
/// implementation.
pub struct CallbackUltrasonicSource {
    callback: Box<dyn UltrasonicSourceCallback>,
}

impl CallbackUltrasonicSource {
    /// Wrap a foreign callback in the Rust adapter.
    pub fn new(callback: Box<dyn UltrasonicSourceCallback>) -> Self {
        Self { callback }
    }
}

impl UltrasonicSource for CallbackUltrasonicSource {
    fn check_availability(&self) -> kairotopos_core::provider::AvailabilityReport {
        self.callback.check_availability().to_core()
    }

    fn request_permissions(&self) -> kairotopos_core::provider::PermissionReport {
        self.callback.request_permissions().to_core()
    }

    fn play(&self, samples: Vec<i16>, sample_rate_hz: u32) -> kairotopos_core::Result<()> {
        self.callback
            .play(samples, sample_rate_hz)
            .map_err(|error| provider_error("ultrasonic", error))
    }

    fn capture(&self, duration_ms: u64) -> kairotopos_core::Result<CoreAudioFrames> {
        self.callback
            .capture(duration_ms)
            .map_err(|error| provider_error("ultrasonic", error))
            .map(|audio| audio.to_core())
    }
}

/// Report whether the native ultrasonic source is currently available.
#[uniffi::export]
pub fn ultrasonic_check_availability(
    callback: Box<dyn UltrasonicSourceCallback>,
) -> AvailabilityReport {
    let source = CallbackUltrasonicSource::new(callback);
    AvailabilityReport::from_core(&source.check_availability())
}

/// Ask the native ultrasonic source to request/report OS permissions.
#[uniffi::export]
pub fn ultrasonic_request_permissions(
    callback: Box<dyn UltrasonicSourceCallback>,
) -> PermissionReport {
    let source = CallbackUltrasonicSource::new(callback);
    PermissionReport::from_core(&source.request_permissions())
}

/// Run the ultrasonic presence provider over a native
/// [`UltrasonicSourceCallback`] with the provider's **default** configuration.
///
/// `verify` captures audio for `capture_duration_ms` and decodes it; it never
/// calls `play`. A capture carrying the challenge nonce in-band yields
/// `confidence = base_confidence` (default `0.45`).
///
/// Returns `Err` only for operational failures (invalid challenge, system
/// clock error, or a `capture` callback error). A rejected claim is
/// `Ok(PresenceEvidence)` with `confidence == 0.0`.
#[uniffi::export]
pub fn ultrasonic_verify(
    callback: Box<dyn UltrasonicSourceCallback>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn UltrasonicSource> = Arc::new(CallbackUltrasonicSource::new(callback));
    let provider = UltrasonicPresenceProvider::new(source).with_now_ms(now);
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}

/// Run the ultrasonic presence provider over a native
/// [`UltrasonicSourceCallback`] with an explicit configuration.
///
/// `config` mirrors `UltrasonicProviderConfig` (carrier frequency, symbol and
/// capture durations, freshness, SNR/band gates, confidence); invalid values
/// are sanitized to valid defaults by the provider's `with_config`. Rejection
/// and error semantics match [`ultrasonic_verify`].
#[uniffi::export]
pub fn ultrasonic_verify_with_config(
    callback: Box<dyn UltrasonicSourceCallback>,
    config: UltrasonicProviderConfig,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn UltrasonicSource> = Arc::new(CallbackUltrasonicSource::new(callback));
    let provider = UltrasonicPresenceProvider::new(source)
        .with_config(config.to_core())
        .with_now_ms(now);
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}

/// Encode `nonce` (for example `challenge.nonce`) and play it through the
/// native speaker using the provider's default codec settings.
///
/// This is the **emitting** side of the flow (a verifier terminal broadcasting
/// the challenge). It never calls `capture`. Returns `Err` for an operational
/// `play` failure or a nonce that cannot be framed (empty, or longer than 255
/// bytes).
#[uniffi::export]
pub fn ultrasonic_play_nonce(
    callback: Box<dyn UltrasonicSourceCallback>,
    nonce: String,
) -> Result<(), FfiError> {
    let source: Arc<dyn UltrasonicSource> = Arc::new(CallbackUltrasonicSource::new(callback));
    let provider = UltrasonicPresenceProvider::new(source);
    provider.play_nonce(&nonce)?;
    Ok(())
}

/// Encode `nonce` and play it through the native speaker using an explicit
/// configuration (must match the capture side's carrier/symbol settings).
///
/// Rejection and error semantics match [`ultrasonic_play_nonce`].
#[uniffi::export]
pub fn ultrasonic_play_nonce_with_config(
    callback: Box<dyn UltrasonicSourceCallback>,
    config: UltrasonicProviderConfig,
    nonce: String,
) -> Result<(), FfiError> {
    let source: Arc<dyn UltrasonicSource> = Arc::new(CallbackUltrasonicSource::new(callback));
    let provider = UltrasonicPresenceProvider::new(source).with_config(config.to_core());
    provider.play_nonce(&nonce)?;
    Ok(())
}
