//! # kairotopos-provider-vlc
//!
//! Visible Light Communication (VLC) presence provider: proves that the prover
//! can *see* a light source transmitting the current challenge nonce, by
//! demodulating an on-off keyed (OOK) or Manchester-encoded luminance stream
//! captured by the camera.
//!
//! The provider is **pure logic**: it consumes captures through the
//! [`VlcSource`] trait, which the native/FFI layer implements by reading
//! camera frames. Because the transmitter must know the fresh challenge nonce,
//! a clean decode is a challenge-response proof; the reported confidence is
//! still capped at [`VlcProviderConfig::base_confidence`] (0.45 by default)
//! because a recorded light source or a replayed capture is hard to rule out
//! from luminance alone.
//!
//! ## Wire format
//!
//! A frame is a sequence of bytes sent most-significant bit first:
//!
//! ```text
//! [0xAA, 0xAA]  preamble: 16 alternating bits
//! [length]      payload length in bytes (1..=64)
//! [payload...]  challenge nonce, UTF-8 bytes
//! ```
//!
//! The bits are mapped to luminance at `symbol_rate_hz`:
//!
//! * **OOK** — one symbol per bit: high luminance is `1`, low luminance is `0`.
//! * **Manchester** — two half-symbols per bit: low→high is `1`, high→low
//!   is `0`. A bit without a mid-bit transition is not a valid symbol.
//!
//! The receiver binarizes the capture at the midpoint of its luminance range
//! and samples symbol centres, so a capture may contain idle frames before and
//! after the code and its frame-to-symbol ratio need not be an integer. OOK
//! requires at least 2 camera frames per symbol; Manchester requires at least
//! 4 frames per bit (2 per half-symbol). Captures with too little contrast
//! (constant luminance) carry no signal and are rejected.

use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;

/// Wire-format preamble: two `0xAA` bytes (`1010_1010` repeated), MSB-first.
const PREAMBLE: [u8; 2] = [0xAA, 0xAA];
/// Bit length of the preamble.
const PREAMBLE_BITS: usize = PREAMBLE.len() * 8;
/// Bit length of the payload-length field.
const LENGTH_BITS: usize = 8;
/// Bit length of the preamble plus the length field.
const HEADER_BITS: usize = PREAMBLE_BITS + LENGTH_BITS;

/// Largest payload (in bytes) the single-byte length field accepts.
pub const MAX_PAYLOAD_BYTES: usize = 64;

/// Minimum peak-to-peak luminance swing (in 8-bit luminance units) that counts
/// as a modulated light signal. Anything flatter is treated as constant light.
pub const MIN_LUMINANCE_CONTRAST: u8 = 16;

/// Extra capture time (ms) requested on top of the nominal frame duration, to
/// absorb start-up latency, clock drift, and partial trailing symbols.
const CAPTURE_HEADROOM_MS: u64 = 25;

/// Minimum camera frames per OOK symbol (so both levels of every symbol are
/// observable).
const OOK_MIN_FRAMES_PER_SYMBOL: u64 = 2;
/// Minimum camera frames per Manchester bit (two per half-symbol).
const MANCHESTER_MIN_FRAMES_PER_BIT: u64 = 4;

/// One camera capture of ambient light: one luminance sample per frame.
///
/// Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightFrames {
    /// Per-frame luminance in `[0, 255]`, in capture order (oldest first).
    pub luminance: Vec<u8>,
    /// Camera capture rate in frames per second. Must be greater than zero.
    pub frame_rate_hz: u32,
    /// Capture time in Unix milliseconds.
    pub captured_at_ms: u64,
}

/// The hardware abstraction the native/FFI layer implements.
pub trait VlcSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// Capture camera luminance frames for up to `duration_ms`.
    ///
    /// The provider derives the duration from the challenge nonce length and
    /// the configured symbol rate; it is long enough for the slower Manchester
    /// modulation plus headroom. `Err` signals an operational camera failure
    /// and is propagated by the provider rather than treated as a rejection.
    fn capture_frames(&self, duration_ms: u64) -> Result<LightFrames>;
}

/// Bit-to-light modulation used by the transmitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modulation {
    /// On-off keying: one symbol per bit; high luminance is `1`, low is `0`.
    Ook,
    /// Manchester: two half-symbols per bit; low→high is `1`, high→low is `0`.
    Manchester,
}

/// A structurally valid frame recovered from a luminance capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    /// Modulation that produced the frame.
    pub modulation: Modulation,
    /// Payload bytes carried by the frame (not yet checked against a nonce).
    pub payload: Vec<u8>,
}

/// Tunable thresholds for the VLC provider.
#[derive(Debug, Clone)]
pub struct VlcProviderConfig {
    /// Bit rate of the transmitted light code, in Hz. Must be greater than 0.
    ///
    /// This is a **bit rate**, not a raw symbol rate: OOK maps one bit to one
    /// symbol and Manchester maps one bit to two half-symbols, but both decode
    /// at `symbol_rate_hz` bits per second.
    pub symbol_rate_hz: u32,
    /// Minimum acceptable camera frame rate, in frames per second. Must be at
    /// least `2 * symbol_rate_hz` (the OOK sampling bound); a value of at least
    /// `4 * symbol_rate_hz` additionally enables Manchester decoding.
    pub min_frame_rate_hz: u32,
    /// Reject captures older than this, in milliseconds. Must be greater than 0.
    pub max_capture_age_ms: u64,
    /// Confidence reported for a verified code. Must be finite and within
    /// `[0.0, 1.0]`.
    pub base_confidence: f64,
}

impl Default for VlcProviderConfig {
    fn default() -> Self {
        Self {
            symbol_rate_hz: 6,
            min_frame_rate_hz: 30,
            max_capture_age_ms: 5_000,
            base_confidence: 0.45,
        }
    }
}

impl VlcProviderConfig {
    /// Validate that every threshold is physically sane.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.symbol_rate_hz == 0 {
            return Err(format!(
                "symbol_rate_hz must be > 0, got {}",
                self.symbol_rate_hz
            ));
        }
        let min_for_symbols = 2 * u64::from(self.symbol_rate_hz);
        if u64::from(self.min_frame_rate_hz) < min_for_symbols {
            return Err(format!(
                "min_frame_rate_hz must be at least 2 * symbol_rate_hz ({min_for_symbols}), got {}",
                self.min_frame_rate_hz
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
        Ok(())
    }

    /// Return a copy with any invalid field replaced by a sane value.
    ///
    /// This guarantees the provider's downstream arithmetic stays finite even
    /// when a caller builds a config by hand and skips [`validate`](Self::validate).
    /// `min_frame_rate_hz` is raised (never lowered) when it is below the
    /// sampling bound implied by `symbol_rate_hz`; an absurd `symbol_rate_hz`
    /// whose doubled value does not fit in `u32` falls back to the default.
    pub fn sanitized(&self) -> Self {
        let defaults = Self::default();
        let symbol_rate_hz = if self.symbol_rate_hz == 0
            || u64::from(self.symbol_rate_hz) * 2 > u64::from(u32::MAX)
        {
            defaults.symbol_rate_hz
        } else {
            self.symbol_rate_hz
        };
        let min_for_symbols = symbol_rate_hz * 2;
        let min_frame_rate_hz = if self.min_frame_rate_hz < min_for_symbols {
            defaults.min_frame_rate_hz.max(min_for_symbols)
        } else {
            self.min_frame_rate_hz
        };
        let max_capture_age_ms = if self.max_capture_age_ms == 0 {
            defaults.max_capture_age_ms
        } else {
            self.max_capture_age_ms
        };
        let base_confidence = if self.base_confidence.is_finite() {
            self.base_confidence.clamp(0.0, 1.0)
        } else {
            defaults.base_confidence
        };
        Self {
            symbol_rate_hz,
            min_frame_rate_hz,
            max_capture_age_ms,
            base_confidence,
        }
    }
}

/// VLC presence provider.
pub struct VlcPresenceProvider {
    source: Arc<dyn VlcSource>,
    config: VlcProviderConfig,
    now_ms: Option<u64>,
}

impl VlcPresenceProvider {
    pub fn new(source: Arc<dyn VlcSource>) -> Self {
        Self {
            source,
            config: VlcProviderConfig::default(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields so that the
    /// provider can never emit non-finite confidence or request an empty
    /// capture. Use [`VlcProviderConfig::validate`] first to reject a bad
    /// config explicitly.
    pub fn with_config(mut self, config: VlcProviderConfig) -> Self {
        self.config = config.sanitized();
        self
    }

    /// Override the current time for deterministic tests.
    pub fn with_now_ms(mut self, now_ms: u64) -> Self {
        self.now_ms = Some(now_ms);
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
            kind: EvidenceKind::Vlc,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw: None,
            anti_spoof,
        }
    }

    /// How long the native layer should capture for a frame carrying a payload
    /// of `payload_len` bytes: enough for the Manchester modulation (two
    /// half-symbols per bit) plus headroom for start-up latency and clock drift.
    fn capture_duration_ms(&self, payload_len: usize) -> u64 {
        let frame_bits = (PREAMBLE.len() + 1 + payload_len) * 8;
        // `symbol_rate_hz` is the *bit* rate (see `VlcProviderConfig`), so the
        // frame lasts `frame_bits / symbol_rate_hz` seconds for both OOK and
        // Manchester. Multiplying the bit count by 2 here would double-count
        // Manchester's two half-symbols per bit and roughly double the requested
        // capture duration.
        let symbol_rate_hz = u64::from(self.config.symbol_rate_hz.max(1));
        let frame_ms = u64::try_from(frame_bits)
            .unwrap_or(u64::MAX)
            .saturating_mul(1_000)
            .div_ceil(symbol_rate_hz);
        let with_headroom = frame_ms
            .saturating_add(frame_ms / 4)
            .saturating_add(CAPTURE_HEADROOM_MS);
        with_headroom.max(1)
    }
}

impl PresenceProvider for VlcPresenceProvider {
    fn id(&self) -> ProviderId {
        "vlc".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let expected = challenge.nonce.as_bytes();

        // The nonce must fit the frame's single-byte length field. A challenge
        // that cannot be put on the wire fails closed without touching the
        // camera.
        if expected.is_empty() || expected.len() > MAX_PAYLOAD_BYTES {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }

        let capture = self
            .source
            .capture_frames(self.capture_duration_ms(expected.len()))?;

        // Structural sanity of the capture.
        if capture.luminance.is_empty() || capture.frame_rate_hz == 0 {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }

        // Freshness: a capture stamped in the future is not usable, and a stale
        // capture is treated as a replay. Both are one-directional replay
        // signals, consistent with the stale branch below.
        if capture.captured_at_ms > now_ms {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(AntiSpoofSignals {
                    replay_detected: Some(true),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }
        if now_ms - capture.captured_at_ms > self.config.max_capture_age_ms {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(AntiSpoofSignals {
                    replay_detected: Some(true),
                    ..AntiSpoofSignals::default()
                }),
            ));
        }

        // The camera frame rate must be high enough to resolve the symbols of
        // the configured code rate.
        let frame_rate_ok = capture.frame_rate_hz >= self.config.min_frame_rate_hz
            && u64::from(capture.frame_rate_hz)
                >= OOK_MIN_FRAMES_PER_SYMBOL * u64::from(self.config.symbol_rate_hz);
        if !frame_rate_ok {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        }

        // Constant (or nearly constant) luminance carries no modulation.
        let Some(samples) = binarize_luminance(&capture.luminance) else {
            return Ok(self.evidence(challenge, now_ms, 0.0, None));
        };

        let frames =
            decode_frames_from_samples(&samples, capture.frame_rate_hz, self.config.symbol_rate_hz);
        if frames.iter().any(|frame| frame.payload == expected) {
            let confidence = self.config.base_confidence.clamp(0.0, 1.0);
            return Ok(self.evidence(challenge, now_ms, confidence, None));
        }

        // A well-formed frame that does not carry the challenge nonce is a
        // wrong code (or a replayed one). Undecodable noise is a plain
        // rejection without an anti-spoof flag.
        let anti_spoof = if frames.is_empty() {
            None
        } else {
            Some(AntiSpoofSignals {
                replay_detected: Some(true),
                ..AntiSpoofSignals::default()
            })
        };
        Ok(self.evidence(challenge, now_ms, 0.0, anti_spoof))
    }
}

/// Binarize a luminance capture into one high/low sample per camera frame.
///
/// The threshold is the midpoint of the capture's luminance range. Returns
/// `None` for an empty capture or one whose peak-to-peak swing is below
/// [`MIN_LUMINANCE_CONTRAST`] — i.e. constant light with no modulated signal.
pub fn binarize_luminance(luminance: &[u8]) -> Option<Vec<bool>> {
    let min = *luminance.iter().min()?;
    let max = *luminance.iter().max()?;
    let swing = max - min;
    if swing < MIN_LUMINANCE_CONTRAST {
        return None;
    }
    let threshold = u16::from(min) + u16::from(swing) / 2;
    Some(
        luminance
            .iter()
            .map(|&value| u16::from(value) > threshold)
            .collect(),
    )
}

/// Demodulate a luminance capture as OOK: one bit per symbol, sampled at the
/// centre of each symbol.
///
/// Returns `None` when the capture has no usable contrast or cannot hold two
/// camera frames per symbol at the given rates. The returned bit vector covers
/// the complete symbols in the capture; any partial trailing symbol is ignored.
pub fn demodulate_ook(
    luminance: &[u8],
    frame_rate_hz: u32,
    symbol_rate_hz: u32,
) -> Option<Vec<bool>> {
    let samples = binarize_luminance(luminance)?;
    demodulate_ook_samples(&samples, frame_rate_hz, symbol_rate_hz)
}

/// Demodulate a luminance capture as Manchester: two half-symbols per bit,
/// sampled at the centre of each half-symbol. `1` is a low→high transition and
/// `0` is a high→low transition; a half-symbol pair without a transition is
/// mapped to `0` (it cannot form the alternating preamble).
///
/// Returns `None` when the capture has no usable contrast or cannot hold four
/// camera frames per bit at the given rates.
pub fn demodulate_manchester(
    luminance: &[u8],
    frame_rate_hz: u32,
    symbol_rate_hz: u32,
) -> Option<Vec<bool>> {
    let samples = binarize_luminance(luminance)?;
    demodulate_manchester_samples(&samples, frame_rate_hz, symbol_rate_hz)
}

/// Search a demodulated bit stream for the first structurally valid VLC frame
/// and return its payload bytes.
pub fn decode_payload(bits: &[bool]) -> Option<Vec<u8>> {
    decode_payloads(bits).into_iter().next()
}

/// Demodulate and decode every structurally valid frame in a capture.
///
/// OOK is attempted first, then Manchester (when the frame rate supports it).
/// An empty result means no frame could be recovered — constant light, an
/// unsupported rate, or corrupted modulation. Callers still have to compare
/// each payload against the expected challenge nonce.
pub fn decode_frames(capture: &LightFrames, symbol_rate_hz: u32) -> Vec<DecodedFrame> {
    let Some(samples) = binarize_luminance(&capture.luminance) else {
        return Vec::new();
    };
    decode_frames_from_samples(&samples, capture.frame_rate_hz, symbol_rate_hz)
}

fn decode_frames_from_samples(
    samples: &[bool],
    frame_rate_hz: u32,
    symbol_rate_hz: u32,
) -> Vec<DecodedFrame> {
    let mut frames = Vec::new();
    if let Some(bits) = demodulate_ook_samples(samples, frame_rate_hz, symbol_rate_hz) {
        frames.extend(
            decode_payloads(&bits)
                .into_iter()
                .map(|payload| DecodedFrame {
                    modulation: Modulation::Ook,
                    payload,
                }),
        );
    }
    if let Some(bits) = demodulate_manchester_samples(samples, frame_rate_hz, symbol_rate_hz) {
        frames.extend(
            decode_payloads(&bits)
                .into_iter()
                .map(|payload| DecodedFrame {
                    modulation: Modulation::Manchester,
                    payload,
                }),
        );
    }
    frames
}

fn demodulate_ook_samples(
    samples: &[bool],
    frame_rate_hz: u32,
    symbol_rate_hz: u32,
) -> Option<Vec<bool>> {
    if frame_rate_hz == 0 || symbol_rate_hz == 0 {
        return None;
    }
    if u64::from(frame_rate_hz) < OOK_MIN_FRAMES_PER_SYMBOL * u64::from(symbol_rate_hz) {
        return None;
    }
    let symbol_count =
        (samples.len() as u64 * u64::from(symbol_rate_hz) / u64::from(frame_rate_hz)) as usize;
    let mut bits = Vec::with_capacity(symbol_count);
    for symbol in 0..symbol_count {
        // Centre of symbol `symbol`: floor((2 * symbol + 1) * fr / (2 * sr)).
        let index = ((2 * symbol as u64 + 1) * u64::from(frame_rate_hz)
            / (2 * u64::from(symbol_rate_hz))) as usize;
        bits.push(*samples.get(index)?);
    }
    Some(bits)
}

fn demodulate_manchester_samples(
    samples: &[bool],
    frame_rate_hz: u32,
    symbol_rate_hz: u32,
) -> Option<Vec<bool>> {
    if frame_rate_hz == 0 || symbol_rate_hz == 0 {
        return None;
    }
    if u64::from(frame_rate_hz) < MANCHESTER_MIN_FRAMES_PER_BIT * u64::from(symbol_rate_hz) {
        return None;
    }
    let half_symbols =
        (samples.len() as u64 * 2 * u64::from(symbol_rate_hz) / u64::from(frame_rate_hz)) as usize;
    let bit_count = half_symbols / 2;
    let mut bits = Vec::with_capacity(bit_count);
    for bit in 0..bit_count {
        // Centre of half-symbol `h`: floor((2 * h + 1) * fr / (4 * sr)).
        let first_index = ((2 * (2 * bit) as u64 + 1) * u64::from(frame_rate_hz)
            / (4 * u64::from(symbol_rate_hz))) as usize;
        let second_index = ((2 * (2 * bit + 1) as u64 + 1) * u64::from(frame_rate_hz)
            / (4 * u64::from(symbol_rate_hz))) as usize;
        let first = *samples.get(first_index)?;
        let second = *samples.get(second_index)?;
        let value = match (first, second) {
            // Low -> high is a `1`.
            (false, true) => true,
            // High -> low is a `0`.
            (true, false) => false,
            // No mid-bit transition: not a valid Manchester symbol.
            _ => false,
        };
        bits.push(value);
    }
    Some(bits)
}

/// Extract the payload of every structurally valid frame in a demodulated bit
/// stream.
///
/// Every bit offset is tried, so arbitrary idle samples before the frame (and
/// a non-byte-aligned start) are tolerated. A candidate must start with the
/// alternating preamble, carry a length in `1..=MAX_PAYLOAD_BYTES`, and contain
/// that many complete payload bytes.
fn decode_payloads(bits: &[bool]) -> Vec<Vec<u8>> {
    let mut payloads = Vec::new();
    if bits.len() < HEADER_BITS {
        return payloads;
    }
    for start in 0..=bits.len() - HEADER_BITS {
        let header = &bits[start..start + HEADER_BITS];
        if !header[..PREAMBLE_BITS]
            .iter()
            .enumerate()
            .all(|(index, &bit)| bit == index.is_multiple_of(2))
        {
            continue;
        }
        let length = usize::from(bits_to_byte(&header[PREAMBLE_BITS..]));
        if length == 0 || length > MAX_PAYLOAD_BYTES {
            continue;
        }
        let payload_start = start + HEADER_BITS;
        let payload_end = payload_start + length * 8;
        if payload_end > bits.len() {
            continue;
        }
        let payload = bits[payload_start..payload_end]
            .chunks_exact(8)
            .map(bits_to_byte)
            .collect();
        payloads.push(payload);
    }
    payloads
}

/// Pack eight MSB-first bits into one byte.
fn bits_to_byte(bits: &[bool]) -> u8 {
    bits.iter()
        .fold(0u8, |acc, &bit| (acc << 1) | u8::from(bit))
}
