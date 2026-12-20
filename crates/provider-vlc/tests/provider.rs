use std::sync::{Arc, Mutex};

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge};
use kairotopos_core::{Error, Result};
use kairotopos_provider_vlc::{
    binarize_luminance, decode_frames, decode_payload, demodulate_manchester, demodulate_ook,
    LightFrames, Modulation, VlcPresenceProvider, VlcProviderConfig, VlcSource, MAX_PAYLOAD_BYTES,
};

const NOW_MS: u64 = 1_000_000;
const CAPTURED_AT_MS: u64 = NOW_MS - 100;
/// Matches `VlcProviderConfig::default().symbol_rate_hz`.
const SYMBOL_RATE_HZ: u32 = 6;
/// 60 fps at 6 Hz gives 10 frames per symbol, so both modulations are supported.
const FRAME_RATE_HZ: u32 = 60;
const FRAMES_PER_SYMBOL: usize = (FRAME_RATE_HZ / SYMBOL_RATE_HZ) as usize;
/// Manchester sends two half-symbols per bit, so each half lasts half as long.
const FRAMES_PER_HALF_SYMBOL: usize = (FRAME_RATE_HZ / (2 * SYMBOL_RATE_HZ)) as usize;
const NONCE: &str = "vlc-nonce-0123456789";
const LOW: u8 = 20;
const HIGH: u8 = 235;

// ---------------------------------------------------------------------------
// Mock source
// ---------------------------------------------------------------------------

struct MockVlcSource {
    frames: Option<LightFrames>,
    fail_capture: bool,
    available: bool,
    permissions_granted: bool,
    requested_durations_ms: Mutex<Vec<u64>>,
}

impl MockVlcSource {
    fn new(frames: LightFrames) -> Self {
        Self {
            frames: Some(frames),
            fail_capture: false,
            available: true,
            permissions_granted: true,
            requested_durations_ms: Mutex::new(Vec::new()),
        }
    }

    fn failing() -> Self {
        Self {
            frames: None,
            fail_capture: true,
            available: true,
            permissions_granted: true,
            requested_durations_ms: Mutex::new(Vec::new()),
        }
    }

    fn unavailable() -> Self {
        Self {
            available: false,
            permissions_granted: false,
            ..Self::new(make_frames(Vec::new(), FRAME_RATE_HZ, CAPTURED_AT_MS))
        }
    }

    fn requested_durations_ms(&self) -> Vec<u64> {
        self.requested_durations_ms
            .lock()
            .expect("duration mutex is not poisoned")
            .clone()
    }
}

impl VlcSource for MockVlcSource {
    fn check_availability(&self) -> AvailabilityReport {
        if self.available {
            AvailabilityReport::available()
        } else {
            AvailabilityReport::unavailable("camera unavailable")
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        if self.permissions_granted {
            PermissionReport::granted()
        } else {
            PermissionReport {
                granted: false,
                missing: vec!["camera".to_string()],
                permanently_denied: false,
            }
        }
    }

    fn capture_frames(&self, duration_ms: u64) -> Result<LightFrames> {
        self.requested_durations_ms
            .lock()
            .expect("duration mutex is not poisoned")
            .push(duration_ms);
        if self.fail_capture {
            return Err(Error::Provider(
                "vlc".to_string(),
                "camera capture failed".to_string(),
            ));
        }
        self.frames
            .clone()
            .ok_or_else(|| Error::Provider("vlc".to_string(), "no frames configured".to_string()))
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_frames(luminance: Vec<u8>, frame_rate_hz: u32, captured_at_ms: u64) -> LightFrames {
    LightFrames {
        luminance,
        frame_rate_hz,
        captured_at_ms,
    }
}

fn provider(source: impl VlcSource + 'static) -> VlcPresenceProvider {
    VlcPresenceProvider::new(Arc::new(source)).with_now_ms(NOW_MS)
}

fn default_provider(luminance: Vec<u8>, frame_rate_hz: u32) -> VlcPresenceProvider {
    provider(MockVlcSource::new(make_frames(
        luminance,
        frame_rate_hz,
        CAPTURED_AT_MS,
    )))
}

fn challenge(nonce: &str) -> PresenceChallenge {
    let mut challenge = ChallengeBuilder::new()
        .now_ms(NOW_MS)
        .ttl_ms(60_000)
        .build()
        .unwrap();
    challenge.nonce = nonce.to_string();
    challenge
}

/// Wire-format bytes, built independently of the crate implementation:
/// `[0xAA, 0xAA, length, payload...]`.
fn frame_bytes(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![
        0xAA,
        0xAA,
        u8::try_from(payload.len()).expect("payload length fits one byte"),
    ];
    bytes.extend_from_slice(payload);
    bytes
}

fn frame_bits(payload: &[u8]) -> Vec<bool> {
    let mut bits = Vec::new();
    for byte in frame_bytes(payload) {
        for shift in (0..8).rev() {
            bits.push((byte >> shift) & 1 == 1);
        }
    }
    bits
}

fn manchester_symbols(payload: &[u8]) -> Vec<bool> {
    frame_bits(payload)
        .into_iter()
        .flat_map(|bit| if bit { [false, true] } else { [true, false] })
        .collect()
}

/// OOK: one symbol per bit; `frames_per_symbol` holds for both levels.
fn ook_luminance(payload: &[u8], frames_per_symbol: usize, low: u8, high: u8) -> Vec<u8> {
    let mut luminance = Vec::new();
    for bit in frame_bits(payload) {
        let level = if bit { high } else { low };
        luminance.extend(std::iter::repeat_n(level, frames_per_symbol));
    }
    luminance
}

/// Manchester: two half-symbols per bit (`frames_per_half_symbol` frames each).
fn manchester_luminance(
    payload: &[u8],
    frames_per_half_symbol: usize,
    low: u8,
    high: u8,
) -> Vec<u8> {
    let mut luminance = Vec::new();
    for symbol in manchester_symbols(payload) {
        let level = if symbol { high } else { low };
        luminance.extend(std::iter::repeat_n(level, frames_per_half_symbol));
    }
    luminance
}

/// Sample a symbol sequence at an arbitrary (possibly non-integral) frame rate:
/// each camera frame takes the symbol that is active when the frame starts.
fn sample_symbols(
    symbols: &[bool],
    frame_rate_hz: u32,
    symbols_per_second: u32,
    low: u8,
    high: u8,
) -> Vec<u8> {
    let frame_count =
        (symbols.len() as u64 * u64::from(frame_rate_hz)).div_ceil(u64::from(symbols_per_second));
    (0..frame_count)
        .map(|frame| {
            let slot = (frame * u64::from(symbols_per_second) / u64::from(frame_rate_hz)) as usize;
            let is_high = symbols.get(slot).copied().unwrap_or(false);
            if is_high {
                high
            } else {
                low
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Provider surface
// ---------------------------------------------------------------------------

#[test]
fn provider_reports_vlc_identity_and_delegates_to_source() {
    let unavailable = provider(MockVlcSource::unavailable());
    assert_eq!(unavailable.id(), "vlc");
    let availability = unavailable.check_availability();
    assert!(!availability.available);
    assert_eq!(availability.reason.as_deref(), Some("camera unavailable"));
    let permissions = unavailable.request_permissions();
    assert!(!permissions.granted);
    assert_eq!(permissions.missing, vec!["camera".to_string()]);

    let available = default_provider(
        ook_luminance(NONCE.as_bytes(), FRAMES_PER_SYMBOL, LOW, HIGH),
        FRAME_RATE_HZ,
    );
    assert!(available.check_availability().available);
    assert!(available.request_permissions().granted);
}

#[test]
fn capture_duration_is_derived_from_nonce_length_and_symbol_rate() {
    let short = Arc::new(MockVlcSource::new(make_frames(
        ook_luminance(NONCE.as_bytes(), FRAMES_PER_SYMBOL, LOW, HIGH),
        FRAME_RATE_HZ,
        CAPTURED_AT_MS,
    )));
    let vlc = VlcPresenceProvider::new(short.clone()).with_now_ms(NOW_MS);
    vlc.verify(&challenge(NONCE)).unwrap();
    let durations = short.requested_durations_ms();
    assert_eq!(durations.len(), 1);
    assert!(durations[0] > 0);

    // A shorter nonce needs a shorter capture than a longer one.
    let long_nonce = "vlc-nonce-0123456789-0123456789";
    let long = Arc::new(MockVlcSource::new(make_frames(
        ook_luminance(long_nonce.as_bytes(), FRAMES_PER_SYMBOL, LOW, HIGH),
        FRAME_RATE_HZ,
        CAPTURED_AT_MS,
    )));
    let vlc = VlcPresenceProvider::new(long.clone()).with_now_ms(NOW_MS);
    vlc.verify(&challenge(long_nonce)).unwrap();
    assert!(long.requested_durations_ms()[0] > durations[0]);
}

#[test]
fn capture_duration_is_bit_rate_based_not_doubled() {
    let source = Arc::new(MockVlcSource::new(make_frames(
        ook_luminance(NONCE.as_bytes(), FRAMES_PER_SYMBOL, LOW, HIGH),
        FRAME_RATE_HZ,
        CAPTURED_AT_MS,
    )));
    let vlc = VlcPresenceProvider::new(source.clone()).with_now_ms(NOW_MS);
    vlc.verify(&challenge(NONCE)).unwrap();

    // `symbol_rate_hz` is a bit rate: the frame is
    // `(preamble + length + payload) * 8` bits at `symbol_rate_hz` bits/s, plus
    // 25% headroom and a fixed 25 ms pad. Manchester's two half-symbols per bit
    // must NOT double the bit count (that would ~double the capture duration).
    let payload_len = NONCE.len();
    let frame_bits = (2 + 1 + payload_len) * 8;
    let symbol_rate_hz = u64::from(VlcProviderConfig::default().symbol_rate_hz);
    let frame_ms = (frame_bits as u64 * 1_000).div_ceil(symbol_rate_hz);
    let expected = frame_ms + frame_ms / 4 + 25;

    assert_eq!(source.requested_durations_ms(), vec![expected]);
    assert!(expected >= frame_ms);
    assert!(expected < frame_ms * 2);
}

#[test]
fn propagates_source_errors() {
    let vlc = provider(MockVlcSource::failing());
    match vlc.verify(&challenge(NONCE)).unwrap_err() {
        Error::Provider(id, message) => {
            assert_eq!(id, "vlc");
            assert!(message.contains("camera capture failed"));
        }
        other => panic!("unexpected error variant: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Demodulation
// ---------------------------------------------------------------------------

#[test]
fn demodulates_ook_code() {
    let payload = NONCE.as_bytes();
    let luminance = ook_luminance(payload, FRAMES_PER_SYMBOL, LOW, HIGH);

    let bits = demodulate_ook(&luminance, FRAME_RATE_HZ, SYMBOL_RATE_HZ).expect("OOK demodulates");
    assert_eq!(bits, frame_bits(payload));
    assert_eq!(decode_payload(&bits).as_deref(), Some(payload));

    let decoded = decode_frames(
        &make_frames(luminance.clone(), FRAME_RATE_HZ, CAPTURED_AT_MS),
        SYMBOL_RATE_HZ,
    );
    assert!(decoded
        .iter()
        .any(|frame| frame.modulation == Modulation::Ook && frame.payload == payload));

    let challenge_data = challenge(NONCE);
    let source = Arc::new(MockVlcSource::new(make_frames(
        luminance,
        FRAME_RATE_HZ,
        CAPTURED_AT_MS,
    )));
    let vlc = VlcPresenceProvider::new(source).with_now_ms(NOW_MS);
    let evidence = vlc.verify(&challenge_data).unwrap();

    assert_eq!(evidence.provider_id, "vlc");
    assert_eq!(evidence.kind, EvidenceKind::Vlc);
    assert_eq!(evidence.challenge_id, challenge_data.id);
    assert_eq!(evidence.nonce, NONCE);
    assert_eq!(evidence.collected_at, NOW_MS);
    assert_eq!(
        evidence.confidence,
        VlcProviderConfig::default().base_confidence
    );
    assert!(evidence.anti_spoof.is_none());
    assert_eq!(evidence.raw, None);
}

#[test]
fn demodulates_manchester_code() {
    let payload = NONCE.as_bytes();
    let luminance = manchester_luminance(payload, FRAMES_PER_HALF_SYMBOL, LOW, HIGH);

    let bits = demodulate_manchester(&luminance, FRAME_RATE_HZ, SYMBOL_RATE_HZ)
        .expect("Manchester demodulates");
    assert_eq!(bits, frame_bits(payload));
    assert_eq!(decode_payload(&bits).as_deref(), Some(payload));

    let decoded = decode_frames(
        &make_frames(luminance.clone(), FRAME_RATE_HZ, CAPTURED_AT_MS),
        SYMBOL_RATE_HZ,
    );
    assert!(decoded
        .iter()
        .any(|frame| { frame.modulation == Modulation::Manchester && frame.payload == payload }));

    let evidence = default_provider(luminance, FRAME_RATE_HZ)
        .verify(&challenge(NONCE))
        .unwrap();
    assert_eq!(
        evidence.confidence,
        VlcProviderConfig::default().base_confidence
    );
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn demodulates_with_non_integer_frame_to_symbol_ratio() {
    let payload = NONCE.as_bytes();
    let frame_rate_hz = 50;
    // 50 fps / 6 Hz gives 8.33 frames per OOK symbol and 4.17 per Manchester
    // half-symbol: above the sampling bounds, but not integral.
    let ook = sample_symbols(
        &frame_bits(payload),
        frame_rate_hz,
        SYMBOL_RATE_HZ,
        LOW,
        HIGH,
    );
    let bits = demodulate_ook(&ook, frame_rate_hz, SYMBOL_RATE_HZ).expect("OOK demodulates");
    assert_eq!(bits, frame_bits(payload));
    let evidence = default_provider(ook, frame_rate_hz)
        .verify(&challenge(NONCE))
        .unwrap();
    assert_eq!(
        evidence.confidence,
        VlcProviderConfig::default().base_confidence
    );

    let manchester = sample_symbols(
        &manchester_symbols(payload),
        frame_rate_hz,
        2 * SYMBOL_RATE_HZ,
        LOW,
        HIGH,
    );
    let bits = demodulate_manchester(&manchester, frame_rate_hz, SYMBOL_RATE_HZ)
        .expect("Manchester demodulates");
    assert_eq!(bits, frame_bits(payload));
    let evidence = default_provider(manchester, frame_rate_hz)
        .verify(&challenge(NONCE))
        .unwrap();
    assert_eq!(
        evidence.confidence,
        VlcProviderConfig::default().base_confidence
    );
}

#[test]
fn demodulates_at_minimum_sampling_bounds() {
    let payload = NONCE.as_bytes();

    // OOK with exactly 2 frames per symbol at a 10 Hz symbol rate.
    let config = VlcProviderConfig {
        symbol_rate_hz: 10,
        min_frame_rate_hz: 20,
        ..VlcProviderConfig::default()
    };
    assert!(config.validate().is_ok());
    let luminance = ook_luminance(payload, 2, LOW, HIGH);
    let source = MockVlcSource::new(make_frames(luminance, 20, CAPTURED_AT_MS));
    let evidence = VlcPresenceProvider::new(Arc::new(source))
        .with_config(config)
        .with_now_ms(NOW_MS)
        .verify(&challenge(NONCE))
        .unwrap();
    assert_eq!(
        evidence.confidence,
        VlcProviderConfig::default().base_confidence
    );

    // Manchester with exactly 4 frames per bit (2 per half-symbol) at 6 Hz.
    let config = VlcProviderConfig {
        symbol_rate_hz: 6,
        min_frame_rate_hz: 24,
        ..VlcProviderConfig::default()
    };
    assert!(config.validate().is_ok());
    let luminance = manchester_luminance(payload, 2, LOW, HIGH);
    let source = MockVlcSource::new(make_frames(luminance, 24, CAPTURED_AT_MS));
    let evidence = VlcPresenceProvider::new(Arc::new(source))
        .with_config(config)
        .with_now_ms(NOW_MS)
        .verify(&challenge(NONCE))
        .unwrap();
    assert_eq!(
        evidence.confidence,
        VlcProviderConfig::default().base_confidence
    );
}

#[test]
fn accepts_code_surrounded_by_idle_frames() {
    let payload = NONCE.as_bytes();
    let mut luminance = vec![LOW; 37];
    luminance.extend(ook_luminance(payload, FRAMES_PER_SYMBOL, LOW, HIGH));
    luminance.extend(vec![LOW; 23]);

    let evidence = default_provider(luminance, FRAME_RATE_HZ)
        .verify(&challenge(NONCE))
        .unwrap();
    assert_eq!(
        evidence.confidence,
        VlcProviderConfig::default().base_confidence
    );
}

// ---------------------------------------------------------------------------
// Rejections (fail closed with `Ok(confidence == 0.0)`)
// ---------------------------------------------------------------------------

#[test]
fn rejects_wrong_nonce() {
    let payload = NONCE.as_bytes();
    let luminance = ook_luminance(payload, FRAMES_PER_SYMBOL, LOW, HIGH);

    // A valid, fresh, well-framed code for a *different* nonce.
    let evidence = default_provider(luminance, FRAME_RATE_HZ)
        .verify(&challenge("vlc-nonce-9999999999"))
        .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));
}

#[test]
fn rejects_manchester_code_for_wrong_nonce() {
    let luminance = manchester_luminance(NONCE.as_bytes(), FRAMES_PER_HALF_SYMBOL, LOW, HIGH);
    let evidence = default_provider(luminance, FRAME_RATE_HZ)
        .verify(&challenge("vlc-nonce-9999999999"))
        .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));
}

#[test]
fn rejects_capture_frame_rate_below_symbol_rate_requirement() {
    // 20 Hz symbols need at least 40 fps (2 frames per symbol). This capture
    // claims 30 fps, below the 40 fps implied by the configured symbol rate.
    let config = VlcProviderConfig {
        symbol_rate_hz: 20,
        min_frame_rate_hz: 40,
        ..VlcProviderConfig::default()
    };
    assert!(config.validate().is_ok());
    let luminance = ook_luminance(NONCE.as_bytes(), 2, LOW, HIGH);
    let source = MockVlcSource::new(make_frames(luminance, 30, CAPTURED_AT_MS));
    let vlc = VlcPresenceProvider::new(Arc::new(source))
        .with_config(config)
        .with_now_ms(NOW_MS);
    let evidence = vlc.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_capture_below_configured_min_frame_rate() {
    // 24 fps can carry a 6 Hz OOK code (4 frames per symbol) but is below the
    // default 30 fps camera floor, so it is rejected before decoding.
    let luminance = ook_luminance(NONCE.as_bytes(), 4, LOW, HIGH);
    let evidence = default_provider(luminance, 24)
        .verify(&challenge(NONCE))
        .unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_constant_luminance() {
    for level in [0u8, 20, 128, 255] {
        let luminance = vec![level; 600];
        let evidence = default_provider(luminance, FRAME_RATE_HZ)
            .verify(&challenge(NONCE))
            .unwrap();
        assert_eq!(
            evidence.confidence, 0.0,
            "constant luminance level {level} must be rejected"
        );
        assert!(evidence.anti_spoof.is_none());
    }

    // Tiny flicker below the contrast floor is also treated as no signal.
    let flicker: Vec<u8> = (0..600)
        .map(|index| if index % 2 == 0 { 100 } else { 110 })
        .collect();
    assert!(binarize_luminance(&flicker).is_none());
    let evidence = default_provider(flicker, FRAME_RATE_HZ)
        .verify(&challenge(NONCE))
        .unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_stale_capture_and_accepts_the_age_boundary() {
    let payload = NONCE.as_bytes();
    let max_age = VlcProviderConfig::default().max_capture_age_ms;

    let stale_at = NOW_MS - max_age - 1;
    let luminance = ook_luminance(payload, FRAMES_PER_SYMBOL, LOW, HIGH);
    let source = MockVlcSource::new(make_frames(luminance, FRAME_RATE_HZ, stale_at));
    let evidence = provider(source).verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));

    // Exactly `max_capture_age_ms` old is still fresh.
    let fresh_at = NOW_MS - max_age;
    let luminance = ook_luminance(payload, FRAMES_PER_SYMBOL, LOW, HIGH);
    let source = MockVlcSource::new(make_frames(luminance, FRAME_RATE_HZ, fresh_at));
    let evidence = provider(source).verify(&challenge(NONCE)).unwrap();
    assert_eq!(
        evidence.confidence,
        VlcProviderConfig::default().base_confidence
    );
}

#[test]
fn rejects_future_capture() {
    let luminance = ook_luminance(NONCE.as_bytes(), FRAMES_PER_SYMBOL, LOW, HIGH);
    let source = MockVlcSource::new(make_frames(luminance, FRAME_RATE_HZ, NOW_MS + 1));
    let evidence = provider(source).verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    // A future-dated capture is a replay signal, consistent with the stale case.
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));
}

#[test]
fn rejects_empty_capture_and_zero_frame_rate() {
    let evidence = default_provider(Vec::new(), FRAME_RATE_HZ)
        .verify(&challenge(NONCE))
        .unwrap();
    assert_eq!(evidence.confidence, 0.0);

    let luminance = ook_luminance(NONCE.as_bytes(), FRAMES_PER_SYMBOL, LOW, HIGH);
    let evidence = default_provider(luminance, 0)
        .verify(&challenge(NONCE))
        .unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_nonce_that_cannot_fit_a_frame_without_capturing() {
    let source = Arc::new(MockVlcSource::new(make_frames(
        ook_luminance(NONCE.as_bytes(), FRAMES_PER_SYMBOL, LOW, HIGH),
        FRAME_RATE_HZ,
        CAPTURED_AT_MS,
    )));
    let vlc = VlcPresenceProvider::new(source.clone()).with_now_ms(NOW_MS);

    let too_long = "x".repeat(MAX_PAYLOAD_BYTES + 1);
    let evidence = vlc.verify(&challenge(&too_long)).unwrap();
    assert_eq!(evidence.confidence, 0.0);

    let evidence = vlc.verify(&challenge("")).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(source.requested_durations_ms().is_empty());
}

#[test]
fn rejects_contrasting_but_undecodable_light() {
    // Alternating blocks of high and low light: plenty of contrast, but no
    // alternating preamble and no valid Manchester frame.
    let mut luminance = Vec::new();
    for _ in 0..3 {
        luminance.extend(std::iter::repeat_n(HIGH, 100));
        luminance.extend(std::iter::repeat_n(LOW, 100));
    }
    let evidence = default_provider(luminance, FRAME_RATE_HZ)
        .verify(&challenge(NONCE))
        .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[test]
fn default_config_is_valid_and_supports_both_modulations() {
    let config = VlcProviderConfig::default();
    assert!(config.validate().is_ok());
    assert_eq!(config.symbol_rate_hz, SYMBOL_RATE_HZ);
    assert_eq!(config.base_confidence, 0.45);
    assert!((0.0..=1.0).contains(&config.base_confidence));
    // At the default 30 fps floor, 6 Hz symbols leave at least 4 frames per
    // bit, so both OOK and Manchester are decodable with the defaults.
    assert!(config.min_frame_rate_hz >= 4 * config.symbol_rate_hz);
}

#[test]
fn validate_rejects_invalid_config() {
    let base = VlcProviderConfig::default();

    let mut config = base.clone();
    config.symbol_rate_hz = 0;
    assert!(config.validate().is_err());

    let mut config = base.clone();
    config.symbol_rate_hz = 20;
    config.min_frame_rate_hz = 30;
    assert!(config.validate().is_err());

    let mut config = base.clone();
    config.min_frame_rate_hz = 0;
    assert!(config.validate().is_err());

    let mut config = base.clone();
    config.max_capture_age_ms = 0;
    assert!(config.validate().is_err());

    for bad_confidence in [1.5, -0.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut config = base.clone();
        config.base_confidence = bad_confidence;
        assert!(
            config.validate().is_err(),
            "base_confidence {bad_confidence} must be rejected"
        );
    }
}

#[test]
fn sanitized_config_is_always_valid() {
    let defaults = VlcProviderConfig::default();

    let all_invalid = VlcProviderConfig {
        symbol_rate_hz: 0,
        min_frame_rate_hz: 0,
        max_capture_age_ms: 0,
        base_confidence: f64::NAN,
    };
    let sanitized = all_invalid.sanitized();
    assert!(sanitized.validate().is_ok());
    assert_eq!(sanitized.symbol_rate_hz, defaults.symbol_rate_hz);
    assert_eq!(sanitized.min_frame_rate_hz, defaults.min_frame_rate_hz);
    assert_eq!(sanitized.max_capture_age_ms, defaults.max_capture_age_ms);
    assert_eq!(sanitized.base_confidence, defaults.base_confidence);

    // A valid symbol rate with too-low frame floor: the floor is raised, not
    // lowered, so the resulting config can actually sample the code.
    let raised = VlcProviderConfig {
        symbol_rate_hz: 20,
        min_frame_rate_hz: 10,
        ..VlcProviderConfig::default()
    };
    let sanitized = raised.sanitized();
    assert!(sanitized.validate().is_ok());
    assert_eq!(sanitized.min_frame_rate_hz, 40);

    // An absurd symbol rate that cannot be doubled in `u32` falls back.
    let absurd = VlcProviderConfig {
        symbol_rate_hz: u32::MAX,
        min_frame_rate_hz: u32::MAX,
        ..VlcProviderConfig::default()
    };
    assert!(absurd.sanitized().validate().is_ok());

    // Out-of-range confidence is clamped, not passed through.
    let clamped = VlcProviderConfig {
        base_confidence: 7.0,
        ..VlcProviderConfig::default()
    };
    assert_eq!(clamped.sanitized().base_confidence, 1.0);
}

#[test]
fn invalid_config_is_sanitized_at_construction() {
    let quirky = VlcProviderConfig {
        symbol_rate_hz: SYMBOL_RATE_HZ,
        min_frame_rate_hz: 0,
        max_capture_age_ms: 0,
        base_confidence: f64::NAN,
    };
    let luminance = ook_luminance(NONCE.as_bytes(), FRAMES_PER_SYMBOL, LOW, HIGH);
    let source = MockVlcSource::new(make_frames(luminance, FRAME_RATE_HZ, CAPTURED_AT_MS));
    let evidence = VlcPresenceProvider::new(Arc::new(source))
        .with_config(quirky)
        .with_now_ms(NOW_MS)
        .verify(&challenge(NONCE))
        .unwrap();
    assert!(evidence.confidence.is_finite());
    assert!((0.0..=1.0).contains(&evidence.confidence));
    assert_eq!(
        evidence.confidence,
        VlcProviderConfig::default().base_confidence
    );
}
