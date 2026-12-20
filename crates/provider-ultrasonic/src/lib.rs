//! # kairotopos-provider-ultrasonic
//!
//! Ultrasonic presence provider: proves co-presence by carrying the challenge
//! nonce over an inaudible **18–22 kHz** audio channel, using on-off keying
//! (OOK): a `1` bit is a tone burst at the configured carrier frequency and a
//! `0` bit is silence.
//!
//! The provider is **pure logic**: all speaker/microphone access goes through
//! the [`UltrasonicSource`] trait, which the native/FFI layer implements. The
//! codec (framing, modulation and demodulation) is implemented in this crate
//! and is deterministic, so it can be exercised with synthetic [`AudioFrames`].
//!
//! ## Flow
//!
//! 1. **Emit (verifier terminal side).** [`UltrasonicPresenceProvider::play_challenge`]
//!    (or [`UltrasonicPresenceProvider::play_nonce`]) encodes `challenge.nonce`
//!    as an OOK frame and plays it through [`UltrasonicSource::play`] at
//!    [`DEFAULT_SAMPLE_RATE_HZ`].
//! 2. **Capture (prover side).** `verify(&challenge)` calls
//!    [`UltrasonicSource::capture`] for `capture_duration_ms` and decodes the
//!    returned audio with a Goertzel-style band-energy detector at
//!    `frequency_hz`.
//! 3. **Check.** `verify` rejects a capture that is malformed, stale (older
//!    than `max_capture_age_ms` or timestamped in the future), too quiet or too
//!    noisy in the carrier band, or that carries a different nonce. A capture
//!    that carries the *challenge nonce* with enough in-band energy yields
//!    `confidence = base_confidence` (default `0.45`).
//!
//! `verify` deliberately does **not** call [`UltrasonicSource::play`]: a device
//! that plays the expected code and then records its own speaker would only
//! prove speaker/microphone loopback, not that the code was received from the
//! verifier terminal. The nonce must be present in the ambient capture.
//!
//! ## Frame format
//!
//! ```text
//! | preamble (16 bits) | length (8 bits) | nonce bytes (8 * len bits) | CRC-16 (16 bits) |
//! ```
//!
//! - **Preamble** — `1010_1010_1010_1010`: alternating tone/silence symbols
//!   used to find the frame start and to calibrate the mark/space threshold.
//! - **Length** — number of nonce bytes, big-endian, `1..=255`.
//! - **Payload** — the raw UTF-8 bytes of the nonce, most-significant bit first.
//! - **CRC-16** — CRC-16/CCITT-FALSE (poly `0x1021`, init `0xFFFF`) over the
//!   length byte followed by the payload bytes.
//!
//! Each bit lasts `symbol_duration_ms` and is sampled as four *hops*, so the
//! decoder can locate a frame whose onset is not aligned to a symbol boundary.
//! Every hop window is scored with a single-bin DFT (Goertzel) at
//! `frequency_hz`; the preamble gives an adaptive mark/space threshold, and a
//! candidate is accepted only when its frame CRC matches, its payload is valid
//! UTF-8, its measured mark/space SNR is at least `snr_threshold` dB, and its
//! normalised mark band power is at least `min_band_power`.
//!
//! The default frame for a 22-byte challenge nonce (`ChallengeBuilder` default)
//! is 216 bits = 1.728 s at 8 ms per symbol, which fits the default 2 s capture
//! window. Longer nonces require a smaller `symbol_duration_ms` or a longer
//! `capture_duration_ms`; `verify` rejects a nonce whose frame cannot fit the
//! configured capture. The 8-bit length field caps a nonce at 255 bytes.
//!
//! ## Fail-closed behaviour
//!
//! `Err` is returned only for operational failures (clock read, `capture`
//! failure). Every verification rejection is `Ok(PresenceEvidence)` with
//! `confidence: 0.0`; a stale/future capture or a nonce mismatch additionally
//! sets `anti_spoof.replay_detected = Some(true)`, and every post-capture
//! result carries `raw` diagnostics (including `rejection_reason` on failure).

use std::collections::BTreeMap;
use std::f64::consts::PI;
use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::{Error, Result};
use serde_json::Value;

/// Stable provider id reported by [`UltrasonicPresenceProvider::id`].
pub const PROVIDER_ID: &str = "ultrasonic";

/// Sample rate used when this crate emits a code (`play_challenge` /
/// `play_nonce` / [`encode_nonce`]).
pub const DEFAULT_SAMPLE_RATE_HZ: u32 = 48_000;

/// Lower bound of the supported inaudible ultrasonic band (Hz).
pub const MIN_FREQUENCY_HZ: u32 = 18_000;
/// Upper bound of the supported inaudible ultrasonic band (Hz).
pub const MAX_FREQUENCY_HZ: u32 = 22_000;

/// Maximum nonce size accepted by the 8-bit frame length field (bytes).
pub const MAX_NONCE_BYTES: usize = 255;

/// Accepted sample-rate range for captures (Hz). Rates outside this range are
/// rejected as structurally invalid audio (the upper bound also keeps the
/// decoder's sample math well inside `usize` range).
const MIN_SAMPLE_RATE_HZ: u32 = 8_000;
const MAX_SAMPLE_RATE_HZ: u32 = 384_000;

/// Supported range for `symbol_duration_ms`.
const MAX_SYMBOL_DURATION_MS: u32 = 1_000;

/// Preamble alternates mark/space symbols, starting with a mark.
const PREAMBLE_BITS: usize = 16;
/// Length field size in bits (payload byte count, MSB first).
const LENGTH_BITS: usize = 8;
/// CRC-16 field size in bits.
const CRC_BITS: usize = 16;
/// Bits that are not payload: preamble + length + CRC.
const FRAME_OVERHEAD_BITS: usize = PREAMBLE_BITS + LENGTH_BITS + CRC_BITS;
/// Shortest frame that can carry a non-empty nonce (a single byte).
const MIN_FRAME_BITS: usize = FRAME_OVERHEAD_BITS + 8;
/// Each symbol is divided into this many decoder hops.
const SYMBOL_HOPS: usize = 4;

/// Peak amplitude of an emitted tone, as a fraction of `i16::MAX` (~ -6 dBFS).
const TONE_AMPLITUDE: f64 = 0.5;
/// Sample normalisation denominator for captures (`i16` full scale).
const SAMPLE_SCALE: f64 = 32_768.0;
/// SNR values are capped here so evidence always carries a finite number.
const MAX_REPORTED_SNR_DB: f64 = 120.0;
/// Minimum mark/space power contrast (linear, 3 dB) for a preamble lock.
/// Deliberately independent of `snr_threshold`: the configured SNR gate is
/// applied after demodulation, so a noisy-but-decodable frame is still
/// reported (and rejected with `snr_below_threshold`) rather than discarded as
/// if no signal were present.
const MIN_PREAMBLE_CONTRAST: f64 = 2.0;
/// Upper bound on how many preamble candidates are checked for a frame.
const MAX_DECODE_ATTEMPTS: usize = 32;
/// CRC-16/CCITT-FALSE parameters.
const CRC16_INIT: u16 = 0xFFFF;
const CRC16_POLY: u16 = 0x1021;
/// `raw` key carrying the machine-readable rejection reason.
const RAW_REJECTION_REASON: &str = "rejection_reason";

/// A raw block of captured audio.
///
/// Field types are FFI-mappable by design (primitives and `Vec<i16>`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AudioFrames {
    /// Mono PCM samples, nominally in `i16` full scale.
    pub samples: Vec<i16>,
    /// Capture sample rate in Hz. Must be above twice `frequency_hz`.
    pub sample_rate_hz: u32,
    /// Unix milliseconds at which the capture was taken. Sources should stamp
    /// the capture as close as possible to its completion so that
    /// `max_capture_age_ms` measures replay delay rather than capture length.
    pub captured_at_ms: u64,
}

/// The hardware abstraction the native/FFI layer implements.
pub trait UltrasonicSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// Play mono PCM `samples` through the speaker at `sample_rate_hz`.
    ///
    /// The provider calls this only from [`UltrasonicPresenceProvider::play_challenge`]
    /// / [`UltrasonicPresenceProvider::play_nonce`], i.e. on the emitting
    /// (verifier terminal) side; `verify` never plays.
    fn play(&self, samples: Vec<i16>, sample_rate_hz: u32) -> Result<()>;
    /// Capture `duration_ms` of mono audio from the microphone.
    fn capture(&self, duration_ms: u64) -> Result<AudioFrames>;
}

/// Tunable thresholds for the ultrasonic provider.
#[derive(Debug, Clone)]
pub struct UltrasonicProviderConfig {
    /// Carrier frequency of a mark (tone) symbol in Hz. Must be within
    /// `[MIN_FREQUENCY_HZ, MAX_FREQUENCY_HZ]`. Default `20_000`.
    pub frequency_hz: u32,
    /// Duration of one OOK symbol (one bit) in milliseconds. Must be within
    /// `[1, 1000]`. Default `8`.
    pub symbol_duration_ms: u32,
    /// Duration of one microphone capture in milliseconds. Must be long enough
    /// for at least a one-byte nonce frame. Default `2_000`.
    pub capture_duration_ms: u64,
    /// Reject captures older (or further in the future) than this, in ms.
    /// Must be `> 0`. Default `5_000`.
    pub max_capture_age_ms: u64,
    /// Confidence emitted for a valid, in-band challenge code. Must be within
    /// `[0.0, 1.0]`. Default `0.45`: the code proves the nonce was received over
    /// the audio channel, but ultrasonic capture remains a self-reported sensor
    /// claim, so the provider does not reach full proof on its own.
    pub base_confidence: f64,
    /// Minimum mark/space SNR in dB for a decoded frame to count as present.
    /// Must be finite and within `[0.0, 120.0]`. Default `6.0`.
    pub snr_threshold: f64,
    /// Minimum normalised in-band mark power for a decoded frame to count as
    /// present: mean Goertzel power of the mark symbols divided by
    /// `symbol_samples^2` (≈ `A^2 / 4` for a sine of amplitude `A` in `[0, 1]`
    /// full scale). Rejects near-silent captures even when the SNR is high.
    /// Must be finite and within `[0.0, 1.0]`. Default `1e-5`.
    pub min_band_power: f64,
}

impl Default for UltrasonicProviderConfig {
    fn default() -> Self {
        Self {
            frequency_hz: 20_000,
            symbol_duration_ms: 8,
            capture_duration_ms: 2_000,
            max_capture_age_ms: 5_000,
            base_confidence: 0.45,
            snr_threshold: 6.0,
            min_band_power: 1e-5,
        }
    }
}

impl UltrasonicProviderConfig {
    /// Validate that every threshold is physically sane.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !(MIN_FREQUENCY_HZ..=MAX_FREQUENCY_HZ).contains(&self.frequency_hz) {
            return Err(format!(
                "frequency_hz must be within [{MIN_FREQUENCY_HZ}, {MAX_FREQUENCY_HZ}], got {}",
                self.frequency_hz
            ));
        }
        if !(1..=MAX_SYMBOL_DURATION_MS).contains(&self.symbol_duration_ms) {
            return Err(format!(
                "symbol_duration_ms must be within [1, {MAX_SYMBOL_DURATION_MS}], got {}",
                self.symbol_duration_ms
            ));
        }
        let min_capture_ms = u64::from(self.symbol_duration_ms) * MIN_FRAME_BITS as u64;
        if self.capture_duration_ms < min_capture_ms {
            return Err(format!(
                "capture_duration_ms must be at least {min_capture_ms} ms to hold one \
                 {MIN_FRAME_BITS}-bit frame, got {}",
                self.capture_duration_ms
            ));
        }
        if self.max_capture_age_ms == 0 {
            return Err("max_capture_age_ms must be > 0".to_string());
        }
        if !self.base_confidence.is_finite() || !(0.0..=1.0).contains(&self.base_confidence) {
            return Err(format!(
                "base_confidence must be finite and within [0.0, 1.0], got {}",
                self.base_confidence
            ));
        }
        if !self.snr_threshold.is_finite()
            || !(0.0..=MAX_REPORTED_SNR_DB).contains(&self.snr_threshold)
        {
            return Err(format!(
                "snr_threshold must be finite and within [0.0, {MAX_REPORTED_SNR_DB}] dB, got {}",
                self.snr_threshold
            ));
        }
        if !self.min_band_power.is_finite() || !(0.0..=1.0).contains(&self.min_band_power) {
            return Err(format!(
                "min_band_power must be finite and within [0.0, 1.0], got {}",
                self.min_band_power
            ));
        }
        Ok(())
    }

    /// Return a copy with any invalid field replaced by a valid value.
    ///
    /// This guarantees the codec and the confidence math stay finite even when
    /// a caller builds a config by hand and skips [`validate`](Self::validate).
    /// The returned configuration always passes `validate()`.
    pub fn sanitized(&self) -> Self {
        let defaults = Self::default();
        let frequency_hz = if (MIN_FREQUENCY_HZ..=MAX_FREQUENCY_HZ).contains(&self.frequency_hz) {
            self.frequency_hz
        } else {
            defaults.frequency_hz
        };

        // `symbol_duration_ms` and `capture_duration_ms` are coupled: the
        // capture must be able to hold at least a one-byte-nonce frame. Keep a
        // valid pair if possible; otherwise keep a usable capture with the
        // default symbol duration; otherwise fall back to the default pair.
        let symbol_valid = (1..=MAX_SYMBOL_DURATION_MS).contains(&self.symbol_duration_ms);
        let min_capture_for_symbol = u64::from(self.symbol_duration_ms) * MIN_FRAME_BITS as u64;
        let min_capture_for_default =
            u64::from(defaults.symbol_duration_ms) * MIN_FRAME_BITS as u64;
        let (symbol_duration_ms, capture_duration_ms) =
            if symbol_valid && self.capture_duration_ms >= min_capture_for_symbol {
                (self.symbol_duration_ms, self.capture_duration_ms)
            } else if self.capture_duration_ms >= min_capture_for_default {
                (defaults.symbol_duration_ms, self.capture_duration_ms)
            } else {
                (defaults.symbol_duration_ms, defaults.capture_duration_ms)
            };

        Self {
            frequency_hz,
            symbol_duration_ms,
            capture_duration_ms,
            max_capture_age_ms: if self.max_capture_age_ms > 0 {
                self.max_capture_age_ms
            } else {
                defaults.max_capture_age_ms
            },
            base_confidence: if self.base_confidence.is_finite() {
                self.base_confidence.clamp(0.0, 1.0)
            } else {
                defaults.base_confidence
            },
            snr_threshold: if self.snr_threshold.is_finite()
                && (0.0..=MAX_REPORTED_SNR_DB).contains(&self.snr_threshold)
            {
                self.snr_threshold
            } else {
                defaults.snr_threshold
            },
            min_band_power: if self.min_band_power.is_finite()
                && (0.0..=1.0).contains(&self.min_band_power)
            {
                self.min_band_power
            } else {
                defaults.min_band_power
            },
        }
    }
}

/// Result of demodulating an [`AudioFrames`] capture.
///
/// A frame is accepted when the preamble locks, the CRC-16 matches, the payload
/// is valid UTF-8, and the measured SNR and in-band mark power clear the
/// configured thresholds. `frame_nonce` keeps the CRC-valid payload even when
/// only the signal-quality gates failed, so callers can report *why* a capture
/// was rejected.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DecodeReport {
    /// Nonce accepted by the decoder: present only when a CRC-valid frame also
    /// clears `snr_threshold` and `min_band_power`.
    pub nonce: Option<String>,
    /// Nonce carried by the best CRC-valid frame, regardless of signal
    /// quality. Diagnostic only; never treat this as accepted evidence.
    pub frame_nonce: Option<String>,
    /// Measured mark/space SNR of the reported frame in dB, capped to
    /// `[0, 120]` (finite). `0.0` when no preamble locked.
    pub snr_db: f64,
    /// Normalised in-band mark power of the reported frame (finite, `>= 0`).
    pub band_power: f64,
    /// Whether a preamble timing candidate cleared the minimum mark/space
    /// contrast (3 dB).
    pub preamble_locked: bool,
    /// Whether the reported candidate's frame passed the CRC-16 check.
    pub crc_valid: bool,
    /// Coarse start offset of the reported candidate in samples (a multiple of
    /// the symbol hop, so it may differ from the true onset by up to half a hop).
    pub frame_offset_samples: Option<usize>,
}

/// Ultrasonic presence provider.
pub struct UltrasonicPresenceProvider {
    source: Arc<dyn UltrasonicSource>,
    config: UltrasonicProviderConfig,
    now_ms: Option<u64>,
}

/// Convenience alias for [`UltrasonicPresenceProvider`].
pub type UltrasonicProvider = UltrasonicPresenceProvider;

impl UltrasonicPresenceProvider {
    pub fn new(source: Arc<dyn UltrasonicSource>) -> Self {
        Self {
            source,
            config: UltrasonicProviderConfig::default(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields to valid defaults
    /// so that the provider can never emit non-finite confidence or decode with
    /// degenerate parameters. Use [`UltrasonicProviderConfig::validate`] first
    /// to reject a bad config explicitly.
    pub fn with_config(mut self, config: UltrasonicProviderConfig) -> Self {
        self.config = config.sanitized();
        self
    }

    /// Override the current time for deterministic tests.
    pub fn with_now_ms(mut self, now_ms: u64) -> Self {
        self.now_ms = Some(now_ms);
        self
    }

    /// The effective (sanitized) configuration.
    pub fn config(&self) -> &UltrasonicProviderConfig {
        &self.config
    }

    fn now(&self) -> Result<u64> {
        match self.now_ms {
            Some(ms) => Ok(ms),
            None => system_time_ms(),
        }
    }

    /// Encode `nonce` and play it through the speaker.
    ///
    /// This is the **emitting** side of the flow (e.g. a verifier terminal
    /// broadcasting the challenge to nearby prover devices). `verify` does not
    /// call it.
    pub fn play_nonce(&self, nonce: &str) -> Result<()> {
        let samples = encode_nonce(nonce, &self.config)?;
        self.source.play(samples, DEFAULT_SAMPLE_RATE_HZ)
    }

    /// Encode `challenge.nonce` and play it through the speaker.
    ///
    /// See [`play_nonce`](Self::play_nonce); the emitted frame can be
    /// demodulated back to `challenge.nonce` with [`decode_nonce`].
    pub fn play_challenge(&self, challenge: &PresenceChallenge) -> Result<()> {
        self.play_nonce(&challenge.nonce)
    }

    fn evidence(
        &self,
        challenge: &PresenceChallenge,
        collected_at: u64,
        confidence: f64,
        raw: Option<BTreeMap<String, Value>>,
        anti_spoof: Option<AntiSpoofSignals>,
    ) -> PresenceEvidence {
        let confidence = if confidence.is_finite() {
            confidence.clamp(0.0, 1.0)
        } else {
            0.0
        };
        PresenceEvidence {
            provider_id: self.id(),
            kind: EvidenceKind::Ultrasonic,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw,
            anti_spoof,
        }
    }
}

impl PresenceProvider for UltrasonicPresenceProvider {
    fn id(&self) -> ProviderId {
        PROVIDER_ID.to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let expected_nonce = challenge.nonce.as_str();
        let nonce_len = expected_nonce.len();

        // 1. Challenge/framing sanity, before touching the sensor.
        if nonce_len == 0 {
            let raw = raw_evidence(&self.config, None, None, None, Some("empty_nonce"));
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw), None));
        }
        if nonce_len > MAX_NONCE_BYTES {
            let raw = raw_evidence(&self.config, None, None, None, Some("nonce_too_long"));
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw), None));
        }
        let frame_ms = frame_bits(nonce_len) as u64 * u64::from(self.config.symbol_duration_ms);
        if frame_ms > self.config.capture_duration_ms {
            let raw = raw_evidence(
                &self.config,
                None,
                None,
                None,
                Some("nonce_exceeds_capture_window"),
            );
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw), None));
        }

        // 2. Capture. `?` propagates only operational failures.
        let audio = self.source.capture(self.config.capture_duration_ms)?;
        let capture_age_ms = signed_age_ms(now_ms, audio.captured_at_ms);

        // 3. Structural sanity of the captured block.
        let audio_valid = !audio.samples.is_empty()
            && (MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ).contains(&audio.sample_rate_hz)
            && u64::from(self.config.frequency_hz) * 2 < u64::from(audio.sample_rate_hz);
        if !audio_valid {
            let raw = raw_evidence(
                &self.config,
                Some(&audio),
                Some(capture_age_ms),
                None,
                Some("invalid_audio"),
            );
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw), None));
        }

        // 4. Freshness: a capture from the future or older than the allowed
        //    age is treated as a replay. Age is one-directional on purpose:
        //    `.abs()` would fold a future-dated capture into the window.
        if capture_age_ms < 0 || capture_age_ms as u64 > self.config.max_capture_age_ms {
            let reason = if capture_age_ms < 0 {
                "capture_from_future"
            } else {
                "stale_capture"
            };
            let raw = raw_evidence(
                &self.config,
                Some(&audio),
                Some(capture_age_ms),
                None,
                Some(reason),
            );
            let anti_spoof = Some(AntiSpoofSignals {
                replay_detected: Some(true),
                timestamp_delta_ms: Some(capture_age_ms),
                ..AntiSpoofSignals::default()
            });
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw), anti_spoof));
        }

        // 5. Demodulate and enforce the band-energy / SNR gates.
        let report = decode(&audio, &self.config);
        let Some(decoded_nonce) = report.nonce.as_deref() else {
            let reason = if !report.preamble_locked {
                "signal_not_detected"
            } else if !report.crc_valid {
                "frame_not_decoded"
            } else if report.frame_nonce.is_none() {
                "frame_payload_invalid"
            } else if report.snr_db < self.config.snr_threshold {
                "snr_below_threshold"
            } else {
                "band_power_below_threshold"
            };
            let raw = raw_evidence(
                &self.config,
                Some(&audio),
                Some(capture_age_ms),
                Some(&report),
                Some(reason),
            );
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw), None));
        };

        // 6. Nonce binding: the captured code must carry *this* challenge nonce.
        if decoded_nonce != expected_nonce {
            let raw = raw_evidence(
                &self.config,
                Some(&audio),
                Some(capture_age_ms),
                Some(&report),
                Some("nonce_mismatch"),
            );
            let anti_spoof = Some(AntiSpoofSignals {
                replay_detected: Some(true),
                timestamp_delta_ms: Some(capture_age_ms),
                ..AntiSpoofSignals::default()
            });
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw), anti_spoof));
        }

        // 7. Valid challenge-response code.
        let raw = raw_evidence(
            &self.config,
            Some(&audio),
            Some(capture_age_ms),
            Some(&report),
            None,
        );
        let anti_spoof = Some(AntiSpoofSignals {
            replay_detected: Some(false),
            timestamp_delta_ms: Some(capture_age_ms),
            ..AntiSpoofSignals::default()
        });
        Ok(self.evidence(
            challenge,
            now_ms,
            self.config.base_confidence,
            Some(raw),
            anti_spoof,
        ))
    }
}

/// Encode `nonce` into an OOK audio frame at [`DEFAULT_SAMPLE_RATE_HZ`].
///
/// Returns the mono `i16` samples to pass to [`UltrasonicSource::play`]. The
/// configuration is sanitized first. Returns `Err(Error::Provider)` when the
/// nonce is empty or longer than [`MAX_NONCE_BYTES`].
pub fn encode_nonce(nonce: &str, config: &UltrasonicProviderConfig) -> Result<Vec<i16>> {
    encode_nonce_at(nonce, config, DEFAULT_SAMPLE_RATE_HZ)
}

/// Encode `nonce` into an OOK audio frame at an explicit `sample_rate_hz`.
///
/// The sample rate must be within `[8000, 384000]` Hz and strictly greater than
/// twice `frequency_hz` (the tone must sit below Nyquist). Uses the same
/// symbol-hop quantisation as [`decode`], so `encode_nonce_at` → capture →
/// `decode` round-trips at any supported rate.
pub fn encode_nonce_at(
    nonce: &str,
    config: &UltrasonicProviderConfig,
    sample_rate_hz: u32,
) -> Result<Vec<i16>> {
    let config = config.sanitized();
    let provider_error = |message: String| Error::Provider(PROVIDER_ID.to_string(), message);

    let payload = nonce.as_bytes();
    if payload.is_empty() {
        return Err(provider_error("nonce must not be empty".to_string()));
    }
    if payload.len() > MAX_NONCE_BYTES {
        return Err(provider_error(format!(
            "nonce is {} bytes; the frame length field supports at most {MAX_NONCE_BYTES} bytes",
            payload.len()
        )));
    }
    if !(MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ).contains(&sample_rate_hz) {
        return Err(provider_error(format!(
            "sample_rate_hz must be within [{MIN_SAMPLE_RATE_HZ}, {MAX_SAMPLE_RATE_HZ}], got \
             {sample_rate_hz}"
        )));
    }
    if u64::from(config.frequency_hz) * 2 >= u64::from(sample_rate_hz) {
        return Err(provider_error(format!(
            "frequency_hz {} must be strictly below the Nyquist frequency of a {sample_rate_hz} Hz \
             capture",
            config.frequency_hz
        )));
    }

    let bits = build_frame_bits(payload);
    let hop = symbol_hop_samples(sample_rate_hz, config.symbol_duration_ms);
    let symbol_samples = hop * SYMBOL_HOPS;
    let total_samples = bits.len().checked_mul(symbol_samples).ok_or_else(|| {
        provider_error("encoded frame exceeds the sample index range".to_string())
    })?;
    let mut samples = vec![0i16; total_samples];

    // Short fade in/out on every tone burst: reduces clicks (which would be
    // audible and spread energy outside the carrier band) without meaningfully
    // reducing in-band power. At most 1 ms and at most 1/8 of a symbol.
    let max_fade = (sample_rate_hz / 1_000) as usize;
    let fade = (symbol_samples / 8).clamp(1, max_fade.max(1));
    let sample_rate = f64::from(sample_rate_hz);
    let carrier_hz = f64::from(config.frequency_hz);

    for (bit_index, mark) in bits.iter().enumerate() {
        if !mark {
            continue;
        }
        let base = bit_index * symbol_samples;
        for i in 0..symbol_samples {
            let envelope = if i < fade {
                (i as f64 + 0.5) / fade as f64
            } else if i + fade >= symbol_samples {
                ((symbol_samples - 1 - i) as f64 + 0.5) / fade as f64
            } else {
                1.0
            };
            // Phase is continuous across the whole frame, so neighbouring mark
            // symbols do not introduce a discontinuity at their boundary.
            let phase = 2.0 * PI * carrier_hz * ((base + i) as f64) / sample_rate;
            let value = envelope * TONE_AMPLITUDE * f64::from(i16::MAX) * phase.sin();
            samples[base + i] = value.round().clamp(-32768.0, 32767.0) as i16;
        }
    }

    Ok(samples)
}

/// Demodulate an ultrasonic capture and apply the configured signal gates.
///
/// Returns a [`DecodeReport`]. `report.nonce` is `Some` only when a frame
/// passed the preamble lock, CRC-16, UTF-8 decoding, `snr_threshold` **and**
/// `min_band_power`. The configuration is sanitized first; malformed audio
/// (empty samples, unsupported sample rate, tone at/above Nyquist) yields an
/// empty report rather than an error.
pub fn decode(audio: &AudioFrames, config: &UltrasonicProviderConfig) -> DecodeReport {
    let config = config.sanitized();
    let empty = DecodeReport::default();

    let sample_rate_hz = audio.sample_rate_hz;
    let carrier_hz = config.frequency_hz;
    if audio.samples.is_empty()
        || !(MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ).contains(&sample_rate_hz)
        || u64::from(carrier_hz) * 2 >= u64::from(sample_rate_hz)
    {
        return empty;
    }

    let hop = symbol_hop_samples(sample_rate_hz, config.symbol_duration_ms);
    let symbol_samples = hop * SYMBOL_HOPS;
    let total_samples = audio.samples.len();
    if total_samples < symbol_samples * MIN_FRAME_BITS {
        return empty;
    }
    // Number of hop-aligned windows of `symbol_samples` that fit in the audio.
    let window_count = (total_samples - symbol_samples) / hop + 1;
    let preamble_span = (PREAMBLE_BITS - 1) * SYMBOL_HOPS;
    if window_count <= preamble_span {
        return empty;
    }

    // Single-bin DFT (Goertzel-equivalent) magnitude squared at the carrier for
    // every hop-aligned window. A tone at `carrier_hz` produces |X| ≈ A*N/2,
    // while broadband noise spreads its power over all N/2 bins.
    let cos_table: Vec<f64> = (0..symbol_samples)
        .map(|i| {
            let phase = 2.0 * PI * f64::from(carrier_hz) * (i as f64) / f64::from(sample_rate_hz);
            phase.cos()
        })
        .collect();
    let sin_table: Vec<f64> = (0..symbol_samples)
        .map(|i| {
            let phase = 2.0 * PI * f64::from(carrier_hz) * (i as f64) / f64::from(sample_rate_hz);
            phase.sin()
        })
        .collect();
    let mut tone_power = Vec::with_capacity(window_count);
    for k in 0..window_count {
        let start = k * hop;
        let mut real = 0.0;
        let mut imag = 0.0;
        for i in 0..symbol_samples {
            let x = f64::from(audio.samples[start + i]) / SAMPLE_SCALE;
            real += x * cos_table[i];
            imag += x * sin_table[i];
        }
        tone_power.push(real * real + imag * imag);
    }

    // Preamble search: for every candidate onset compare the mean power of the
    // mark positions (even preamble bits, which are tone bursts) with the
    // silent positions (odd preamble bits). The true onset, even when shifted
    // by up to half a hop, has a large mark/space contrast; an unmodulated
    // tone, silence or broadband noise does not.
    let preamble_half = (PREAMBLE_BITS / 2) as f64;
    let last_start = window_count - 1 - preamble_span;
    let mut candidates: Vec<(f64, usize)> = Vec::new();
    for k0 in 0..=last_start {
        let mut mark_sum = 0.0;
        let mut space_sum = 0.0;
        for j in 0..PREAMBLE_BITS {
            let power = tone_power[k0 + j * SYMBOL_HOPS];
            if j & 1 == 0 {
                mark_sum += power;
            } else {
                space_sum += power;
            }
        }
        let mark_mean = mark_sum / preamble_half;
        let space_mean = space_sum / preamble_half;
        let contrast = power_contrast(mark_mean, space_mean);
        if contrast >= MIN_PREAMBLE_CONTRAST {
            candidates.push((contrast, k0));
        }
    }
    // Strongest contrast first; the window offset breaks ties deterministically.
    candidates.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));

    let mut fallback_locked: Option<DecodeReport> = None;
    let mut fallback_crc: Option<DecodeReport> = None;

    for &(_, k0) in candidates.iter().take(MAX_DECODE_ATTEMPTS) {
        let mut mark_sum = 0.0;
        let mut space_sum = 0.0;
        for j in 0..PREAMBLE_BITS {
            let power = tone_power[k0 + j * SYMBOL_HOPS];
            if j & 1 == 0 {
                mark_sum += power;
            } else {
                space_sum += power;
            }
        }
        let mark_mean = mark_sum / preamble_half;
        let space_mean = space_sum / preamble_half;
        let threshold = (mark_mean + space_mean) * 0.5;
        if !threshold.is_finite() || threshold <= 0.0 {
            continue;
        }
        let bit_at = |j: usize| tone_power[k0 + j * SYMBOL_HOPS] > threshold;

        // Length byte -> total frame length. Reject impossible lengths before
        // reading further bits.
        let length = read_bits(&bit_at, PREAMBLE_BITS, LENGTH_BITS);
        if length == 0 || length > MAX_NONCE_BYTES {
            continue;
        }
        let total_bits = frame_bits(length);
        if k0 + (total_bits - 1) * SYMBOL_HOPS >= window_count {
            continue;
        }

        // CRC-16 covers the length byte and the payload bytes.
        let mut framed: Vec<u8> = Vec::with_capacity(1 + length);
        framed.push(length as u8);
        for byte_index in 0..length {
            let start = PREAMBLE_BITS + LENGTH_BITS + byte_index * 8;
            framed.push(read_bits(&bit_at, start, 8) as u8);
        }
        let expected_crc =
            read_bits(&bit_at, PREAMBLE_BITS + LENGTH_BITS + length * 8, CRC_BITS) as u16;
        let crc_ok = crc16_ccitt(&framed) == expected_crc;

        // Measure SNR and in-band power over the whole frame using the decided
        // bits: mark windows hold tone + noise, space windows hold noise only.
        let mut on_sum = 0.0;
        let mut off_sum = 0.0;
        let mut on_count = 0usize;
        let mut off_count = 0usize;
        for j in 0..total_bits {
            let power = tone_power[k0 + j * SYMBOL_HOPS];
            if bit_at(j) {
                on_sum += power;
                on_count += 1;
            } else {
                off_sum += power;
                off_count += 1;
            }
        }
        let (snr_db, band_power) =
            measure_powers(on_sum, on_count, off_sum, off_count, symbol_samples);

        if crc_ok {
            let frame_nonce = std::str::from_utf8(&framed[1..])
                .ok()
                .map(str::to_string)
                .filter(|nonce| !nonce.is_empty());
            let accepted = frame_nonce.is_some()
                && snr_db >= config.snr_threshold
                && band_power >= config.min_band_power;
            let report = DecodeReport {
                nonce: if accepted { frame_nonce.clone() } else { None },
                frame_nonce,
                snr_db,
                band_power,
                preamble_locked: true,
                crc_valid: true,
                frame_offset_samples: Some(k0 * hop),
            };
            if accepted {
                return report;
            }
            if fallback_crc.is_none() {
                fallback_crc = Some(report);
            }
            continue;
        }

        // First (highest-contrast) candidate is the best diagnostic fallback if
        // no CRC-valid frame is found at all.
        if fallback_locked.is_none() {
            fallback_locked = Some(DecodeReport {
                nonce: None,
                frame_nonce: None,
                snr_db,
                band_power,
                preamble_locked: true,
                crc_valid: false,
                frame_offset_samples: Some(k0 * hop),
            });
        }
    }

    fallback_crc.or(fallback_locked).unwrap_or(empty)
}

/// Convenience wrapper around [`decode`]: the challenge nonce carried by the
/// capture, or `None` when no frame cleared the preamble, CRC, UTF-8, SNR and
/// band-power checks.
pub fn decode_nonce(audio: &AudioFrames, config: &UltrasonicProviderConfig) -> Option<String> {
    decode(audio, config).nonce
}

/// Build the bit sequence of an OOK frame (mark = `true`, space = `false`).
fn build_frame_bits(payload: &[u8]) -> Vec<bool> {
    let mut bits = Vec::with_capacity(frame_bits(payload.len()));
    // Preamble: 1,0,1,0,... (starts with a mark).
    for j in 0..PREAMBLE_BITS {
        bits.push(j & 1 == 0);
    }
    push_byte_bits(&mut bits, payload.len() as u8);
    for byte in payload {
        push_byte_bits(&mut bits, *byte);
    }
    let mut crc_input = Vec::with_capacity(1 + payload.len());
    crc_input.push(payload.len() as u8);
    crc_input.extend_from_slice(payload);
    let crc = crc16_ccitt(&crc_input);
    for shift in (0..CRC_BITS).rev() {
        bits.push((crc >> shift) & 1 == 1);
    }
    bits
}

/// Append the 8 bits of `byte`, most-significant bit first.
fn push_byte_bits(bits: &mut Vec<bool>, byte: u8) {
    for shift in (0..8).rev() {
        bits.push((byte >> shift) & 1 == 1);
    }
}

/// Read `count` bits starting at `start` as an unsigned MSB-first integer.
fn read_bits(bit_at: &impl Fn(usize) -> bool, start: usize, count: usize) -> usize {
    let mut value = 0usize;
    for j in 0..count {
        value = (value << 1) | usize::from(bit_at(start + j));
    }
    value
}

/// Total number of bits in a frame carrying `nonce_len` payload bytes.
fn frame_bits(nonce_len: usize) -> usize {
    FRAME_OVERHEAD_BITS + nonce_len * 8
}

/// Samples in one symbol hop: `sample_rate_hz * symbol_ms / 4000`, rounded to
/// the nearest sample and at least 1. A symbol is always exactly
/// [`SYMBOL_HOPS`] hops, so encoder and decoder quantise identically.
fn symbol_hop_samples(sample_rate_hz: u32, symbol_duration_ms: u32) -> usize {
    let numerator = u64::from(sample_rate_hz) * u64::from(symbol_duration_ms);
    ((numerator + 2_000) / 4_000).max(1) as usize
}

/// CRC-16/CCITT-FALSE: polynomial `0x1021`, initial value `0xFFFF`, no
/// reflection, no final XOR.
fn crc16_ccitt(bytes: &[u8]) -> u16 {
    let mut crc = CRC16_INIT;
    for &byte in bytes {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ CRC16_POLY
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Mark/space power ratio. Infinite when the space windows are exactly silent
/// (a clean synthetic capture); zero when there is no mark energy at all.
fn power_contrast(mark_power: f64, space_power: f64) -> f64 {
    if space_power > 0.0 {
        mark_power / space_power
    } else if mark_power > 0.0 {
        f64::INFINITY
    } else {
        0.0
    }
}

/// Convert mean mark and space powers to a capped, finite SNR in dB.
fn snr_db_from_powers(mark_power: f64, space_power: f64) -> f64 {
    if !mark_power.is_finite() || !space_power.is_finite() || mark_power <= 0.0 {
        return 0.0;
    }
    if space_power <= 1e-12 {
        return MAX_REPORTED_SNR_DB;
    }
    let db = 10.0 * (mark_power / space_power).log10();
    if db.is_finite() {
        db.clamp(-MAX_REPORTED_SNR_DB, MAX_REPORTED_SNR_DB)
    } else {
        MAX_REPORTED_SNR_DB
    }
}

/// Compute `(snr_db, band_power)` from the summed powers of the decided mark and
/// space symbols of a frame.
fn measure_powers(
    on_sum: f64,
    on_count: usize,
    off_sum: f64,
    off_count: usize,
    symbol_samples: usize,
) -> (f64, f64) {
    let mean_on = if on_count > 0 {
        on_sum / on_count as f64
    } else {
        0.0
    };
    let mean_off = if off_count > 0 {
        off_sum / off_count as f64
    } else {
        0.0
    };
    let snr_db = snr_db_from_powers(mean_on, mean_off);
    let norm = (symbol_samples as f64) * (symbol_samples as f64);
    let band_power = if norm > 0.0 && mean_on.is_finite() {
        (mean_on / norm).max(0.0)
    } else {
        0.0
    };
    (snr_db, band_power)
}

/// Signed age of a capture relative to `now_ms`: positive when the capture is
/// in the past, negative when it is timestamped in the future. Saturates
/// instead of overflowing.
fn signed_age_ms(now_ms: u64, captured_at_ms: u64) -> i64 {
    if now_ms >= captured_at_ms {
        (now_ms - captured_at_ms).min(i64::MAX as u64) as i64
    } else {
        -((captured_at_ms - now_ms).min(i64::MAX as u64) as i64)
    }
}

/// Build the `raw` diagnostics map for an evidence item.
///
/// Only finite values are inserted: SNR and band power come from [`decode`],
/// which caps them, and the capture age is an integer.
fn raw_evidence(
    config: &UltrasonicProviderConfig,
    audio: Option<&AudioFrames>,
    capture_age_ms: Option<i64>,
    report: Option<&DecodeReport>,
    rejection_reason: Option<&str>,
) -> BTreeMap<String, Value> {
    let mut raw = BTreeMap::new();
    raw.insert(
        "tone_frequency_hz".to_string(),
        Value::from(config.frequency_hz),
    );
    raw.insert(
        "symbol_duration_ms".to_string(),
        Value::from(config.symbol_duration_ms),
    );
    if let Some(audio) = audio {
        raw.insert(
            "sample_rate_hz".to_string(),
            Value::from(audio.sample_rate_hz),
        );
        raw.insert("sample_count".to_string(), Value::from(audio.samples.len()));
    }
    if let Some(age_ms) = capture_age_ms {
        raw.insert("capture_age_ms".to_string(), Value::from(age_ms));
    }
    if let Some(report) = report {
        raw.insert("snr_db".to_string(), Value::from(report.snr_db));
        raw.insert("band_power".to_string(), Value::from(report.band_power));
        raw.insert(
            "preamble_locked".to_string(),
            Value::from(report.preamble_locked),
        );
        raw.insert("crc_valid".to_string(), Value::from(report.crc_valid));
        if let Some(offset) = report.frame_offset_samples {
            raw.insert("frame_offset_samples".to_string(), Value::from(offset));
        }
        if let Some(nonce) = report.nonce.as_ref().or(report.frame_nonce.as_ref()) {
            raw.insert("decoded_nonce".to_string(), Value::from(nonce.clone()));
        }
    }
    if let Some(reason) = rejection_reason {
        raw.insert(
            RAW_REJECTION_REASON.to_string(),
            Value::from(reason.to_string()),
        );
    }
    raw
}
