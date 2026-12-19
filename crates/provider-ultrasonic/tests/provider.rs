//! Provider-level tests for the ultrasonic presence provider, using a mock
//! `UltrasonicSource` and synthetic captures.

use std::sync::{Arc, Mutex};

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge};
use kairotopos_core::Error;
use kairotopos_provider_ultrasonic::{
    decode, encode_nonce, AudioFrames, UltrasonicPresenceProvider, UltrasonicProviderConfig,
    UltrasonicSource, DEFAULT_SAMPLE_RATE_HZ,
};
use serde_json::Value;

const NOW_MS: u64 = 1_700_000_000_000;
const NONCE: &str = "challenge-nonce1";

/* ------------------------------- mock source ------------------------------ */

#[derive(Default)]
struct MockState {
    capture: Option<AudioFrames>,
    capture_error: Option<String>,
    play_error: Option<String>,
    played: Vec<(Vec<i16>, u32)>,
    capture_durations: Vec<u64>,
}

struct MockSource {
    state: Mutex<MockState>,
    availability: AvailabilityReport,
    permissions: PermissionReport,
}

impl MockSource {
    fn new(capture: AudioFrames) -> Self {
        Self {
            state: Mutex::new(MockState {
                capture: Some(capture),
                ..MockState::default()
            }),
            availability: AvailabilityReport::available(),
            permissions: PermissionReport::granted(),
        }
    }

    fn failing_capture(message: &str) -> Self {
        Self {
            state: Mutex::new(MockState {
                capture_error: Some(message.to_string()),
                ..MockState::default()
            }),
            availability: AvailabilityReport::available(),
            permissions: PermissionReport::granted(),
        }
    }

    fn failing_play(message: &str) -> Self {
        Self {
            state: Mutex::new(MockState {
                play_error: Some(message.to_string()),
                ..MockState::default()
            }),
            availability: AvailabilityReport::available(),
            permissions: PermissionReport::granted(),
        }
    }

    fn with_availability(mut self, report: AvailabilityReport) -> Self {
        self.availability = report;
        self
    }

    fn with_permissions(mut self, report: PermissionReport) -> Self {
        self.permissions = report;
        self
    }

    fn capture_durations(&self) -> Vec<u64> {
        self.state.lock().unwrap().capture_durations.clone()
    }

    fn played(&self) -> Vec<(Vec<i16>, u32)> {
        self.state.lock().unwrap().played.clone()
    }
}

impl UltrasonicSource for MockSource {
    fn check_availability(&self) -> AvailabilityReport {
        self.availability.clone()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.permissions.clone()
    }

    fn play(&self, samples: Vec<i16>, sample_rate_hz: u32) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        state.played.push((samples, sample_rate_hz));
        if let Some(message) = &state.play_error {
            return Err(Error::Provider("ultrasonic".to_string(), message.clone()));
        }
        Ok(())
    }

    fn capture(&self, duration_ms: u64) -> Result<AudioFrames, Error> {
        let mut state = self.state.lock().unwrap();
        state.capture_durations.push(duration_ms);
        if let Some(message) = &state.capture_error {
            return Err(Error::Provider("ultrasonic".to_string(), message.clone()));
        }
        state.capture.clone().ok_or_else(|| {
            Error::Provider(
                "ultrasonic".to_string(),
                "no capture configured".to_string(),
            )
        })
    }
}

/* --------------------------------- helpers -------------------------------- */

fn challenge(nonce: &str) -> PresenceChallenge {
    PresenceChallenge {
        id: "challenge-ultrasonic-1".to_string(),
        nonce: nonce.to_string(),
        issued_at: NOW_MS,
        expires_at: NOW_MS + 60_000,
        audience: None,
        geo: None,
        metadata: None,
    }
}

fn capture_at(samples: Vec<i16>, captured_at_ms: u64) -> AudioFrames {
    AudioFrames {
        samples,
        sample_rate_hz: DEFAULT_SAMPLE_RATE_HZ,
        captured_at_ms,
    }
}

/// A capture holding the clean encoding of `nonce`, stamped at `captured_at_ms`.
fn encoded_capture(
    nonce: &str,
    config: &UltrasonicProviderConfig,
    captured_at_ms: u64,
) -> AudioFrames {
    capture_at(encode_nonce(nonce, config).unwrap(), captured_at_ms)
}

fn source_with(
    nonce: &str,
    config: &UltrasonicProviderConfig,
    captured_at_ms: u64,
) -> Arc<MockSource> {
    Arc::new(MockSource::new(encoded_capture(
        nonce,
        config,
        captured_at_ms,
    )))
}

fn provider(source: Arc<MockSource>, now_ms: u64) -> UltrasonicPresenceProvider {
    UltrasonicPresenceProvider::new(source).with_now_ms(now_ms)
}

/// Deterministic band-unlimited noise (xorshift64) added in place.
fn add_noise(samples: &mut [i16], amplitude: f64, seed: u64) {
    let mut state = seed | 1;
    for sample in samples.iter_mut() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let unit = ((state >> 11) as f64) / ((1u64 << 53) as f64);
        let noise = (unit * 2.0 - 1.0) * amplitude;
        let value = f64::from(*sample) + noise;
        *sample = value.round().clamp(-32768.0, 32767.0) as i16;
    }
}

fn rejection_reason(evidence: &kairotopos_core::types::PresenceEvidence) -> String {
    evidence
        .raw
        .as_ref()
        .and_then(|raw| raw.get("rejection_reason"))
        .and_then(Value::as_str)
        .unwrap_or("<missing>")
        .to_string()
}

/* ------------------------------- happy path ------------------------------- */

#[test]
fn id_and_delegation() {
    let unavailable = AvailabilityReport::unavailable("microphone busy");
    let denied = PermissionReport {
        granted: false,
        missing: vec!["microphone".to_string()],
        permanently_denied: false,
    };
    let source = Arc::new(
        MockSource::new(encoded_capture(
            NONCE,
            &UltrasonicProviderConfig::default(),
            NOW_MS,
        ))
        .with_availability(unavailable.clone())
        .with_permissions(denied.clone()),
    );
    let provider = provider(source, NOW_MS);
    assert_eq!(provider.id(), "ultrasonic");
    assert_eq!(provider.check_availability(), unavailable);
    assert_eq!(provider.request_permissions(), denied);
}

#[test]
fn accepts_capture_carrying_the_challenge_nonce() {
    let config = UltrasonicProviderConfig::default();
    let source = source_with(NONCE, &config, NOW_MS);
    let provider = provider(source.clone(), NOW_MS);
    let challenge = challenge(NONCE);

    let evidence = provider.verify(&challenge).unwrap();

    assert_eq!(evidence.provider_id, "ultrasonic");
    assert_eq!(evidence.kind, EvidenceKind::Ultrasonic);
    assert_eq!(evidence.challenge_id, challenge.id);
    assert_eq!(evidence.nonce, NONCE);
    assert_eq!(evidence.collected_at, NOW_MS);
    assert!((evidence.confidence - 0.8).abs() < 1e-12);
    assert!(
        evidence.confidence < 1.0,
        "ultrasonic is not full proof alone"
    );

    let anti_spoof = evidence
        .anti_spoof
        .expect("success carries anti-spoof signals");
    assert_eq!(anti_spoof.replay_detected, Some(false));
    assert_eq!(anti_spoof.timestamp_delta_ms, Some(0));
    assert_eq!(anti_spoof.mock_location_detected, None);
    assert_eq!(anti_spoof.velocity_anomaly, None);

    let raw = evidence.raw.expect("success carries raw diagnostics");
    assert!(raw.get("rejection_reason").is_none());
    assert_eq!(raw["crc_valid"], Value::Bool(true));
    assert_eq!(raw["preamble_locked"], Value::Bool(true));
    assert_eq!(raw["decoded_nonce"], Value::String(NONCE.to_string()));
    assert_eq!(raw["capture_age_ms"], Value::from(0));
    assert_eq!(raw["sample_rate_hz"], Value::from(DEFAULT_SAMPLE_RATE_HZ));
    assert_eq!(raw["tone_frequency_hz"], Value::from(20_000u32));
    let snr_db = raw["snr_db"].as_f64().unwrap();
    assert!(snr_db.is_finite() && snr_db >= config.snr_threshold);
    let band_power = raw["band_power"].as_f64().unwrap();
    assert!(band_power.is_finite() && band_power >= config.min_band_power);

    // The configured capture duration is requested exactly once.
    assert_eq!(source.capture_durations(), vec![config.capture_duration_ms]);
    // verify is capture-only: it must not play the code it expects to hear.
    assert!(source.played().is_empty());
}

#[test]
fn accepts_default_challenge_builder_nonce() {
    // A nonce created by core's ChallengeBuilder is 22 bytes -> a 216-bit
    // frame (1728 ms at 8 ms symbols), which must fit the default 2 s capture.
    let challenge = ChallengeBuilder::new().now_ms(NOW_MS).build().unwrap();
    assert_eq!(challenge.nonce.len(), 22);
    let config = UltrasonicProviderConfig::default();
    let source = source_with(&challenge.nonce, &config, NOW_MS);
    let provider = provider(source, NOW_MS);

    let evidence = provider.verify(&challenge).unwrap();
    assert_eq!(evidence.confidence, config.base_confidence);
    assert_eq!(evidence.nonce, challenge.nonce);
    assert_eq!(evidence.challenge_id, challenge.id);
}

#[test]
fn accepts_noisy_capture_with_leading_offset() {
    let config = UltrasonicProviderConfig::default();
    let nonce = "challenge-nonce1";
    let encoded = encode_nonce(nonce, &config).unwrap();

    // 2 s capture with the code starting at 300 ms plus noise across the block.
    let mut samples = vec![0i16; 96_000];
    let offset = 14_400;
    samples[offset..offset + encoded.len()].copy_from_slice(&encoded);
    add_noise(&mut samples, 6_000.0, 0x5EED_7777);

    let source = Arc::new(MockSource::new(capture_at(samples, NOW_MS)));
    let provider = provider(source, NOW_MS);
    let evidence = provider.verify(&challenge(nonce)).unwrap();

    assert!(
        evidence.confidence > 0.0,
        "noisy in-band code must be accepted"
    );
    assert_eq!(evidence.confidence, config.base_confidence);
    let raw = evidence.raw.unwrap();
    assert!(raw.get("rejection_reason").is_none());
    assert_eq!(raw["crc_valid"], Value::Bool(true));
    assert_eq!(raw["decoded_nonce"], Value::String(nonce.to_string()));
    let snr_db = raw["snr_db"].as_f64().unwrap();
    assert!(snr_db.is_finite() && snr_db >= config.snr_threshold && snr_db < 120.0);
    assert_eq!(raw["frame_offset_samples"], Value::from(14_400u64));
}

#[test]
fn uses_configured_base_confidence() {
    let config = UltrasonicProviderConfig {
        base_confidence: 0.65,
        ..UltrasonicProviderConfig::default()
    };
    let source = source_with(NONCE, &config, NOW_MS);
    let provider = UltrasonicPresenceProvider::new(source)
        .with_config(config.clone())
        .with_now_ms(NOW_MS);
    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert!((evidence.confidence - 0.65).abs() < 1e-12);
}

#[test]
fn accepts_capture_at_exact_max_age_boundary() {
    let config = UltrasonicProviderConfig::default();
    let captured_at = NOW_MS - config.max_capture_age_ms;
    let source = source_with(NONCE, &config, captured_at);
    let provider = provider(source, NOW_MS);

    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, config.base_confidence);
    assert_eq!(
        evidence.anti_spoof.unwrap().timestamp_delta_ms,
        Some(config.max_capture_age_ms as i64)
    );
    assert_eq!(
        evidence.raw.unwrap()["capture_age_ms"],
        Value::from(config.max_capture_age_ms)
    );
}

/* --------------------------- nonce binding / replay ------------------------ */

#[test]
fn rejects_audio_carrying_a_different_nonce() {
    let config = UltrasonicProviderConfig::default();
    let source = source_with("some-other-nonce2", &config, NOW_MS);
    let provider = provider(source.clone(), NOW_MS);

    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let anti_spoof = evidence
        .anti_spoof
        .expect("nonce mismatch sets replay signal");
    assert_eq!(anti_spoof.replay_detected, Some(true));
    assert_eq!(anti_spoof.timestamp_delta_ms, Some(0));
    let raw = evidence.raw.unwrap();
    assert_eq!(
        raw["rejection_reason"],
        Value::String("nonce_mismatch".to_string())
    );
    assert_eq!(
        raw["decoded_nonce"],
        Value::String("some-other-nonce2".to_string())
    );
    assert_eq!(raw["crc_valid"], Value::Bool(true));
    assert_eq!(source.capture_durations(), vec![config.capture_duration_ms]);
    assert!(source.played().is_empty());
}

#[test]
fn rejects_stale_capture_as_replay() {
    let config = UltrasonicProviderConfig::default();
    let captured_at = NOW_MS - config.max_capture_age_ms - 1;
    let source = source_with(NONCE, &config, captured_at);
    let provider = provider(source, NOW_MS);

    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let anti_spoof = evidence
        .anti_spoof
        .expect("stale capture sets replay signal");
    assert_eq!(anti_spoof.replay_detected, Some(true));
    assert_eq!(
        anti_spoof.timestamp_delta_ms,
        Some((config.max_capture_age_ms + 1) as i64)
    );
    let raw = evidence.raw.unwrap();
    assert_eq!(
        raw["rejection_reason"],
        Value::String("stale_capture".to_string())
    );
    assert_eq!(
        raw["capture_age_ms"],
        Value::from(config.max_capture_age_ms + 1)
    );
    // Staleness is checked before demodulation, so no signal metrics are added.
    assert!(raw.get("snr_db").is_none());
}

#[test]
fn rejects_future_dated_capture_as_replay() {
    let config = UltrasonicProviderConfig::default();
    let source = source_with(NONCE, &config, NOW_MS + 1_000);
    let provider = provider(source, NOW_MS);

    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let anti_spoof = evidence
        .anti_spoof
        .expect("future capture sets replay signal");
    assert_eq!(anti_spoof.replay_detected, Some(true));
    assert_eq!(anti_spoof.timestamp_delta_ms, Some(-1_000));
    let raw = evidence.raw.unwrap();
    assert_eq!(
        raw["rejection_reason"],
        Value::String("capture_from_future".to_string())
    );
    assert_eq!(raw["capture_age_ms"], Value::from(-1_000i64));
}

/* ------------------------- weak / absent / bad audio ----------------------- */

#[test]
fn rejects_silent_capture() {
    let config = UltrasonicProviderConfig::default();
    let source = Arc::new(MockSource::new(capture_at(vec![0i16; 96_000], NOW_MS)));
    let provider = provider(source, NOW_MS);

    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(
        evidence.anti_spoof.is_none(),
        "silence is a quality failure, not replay"
    );
    let raw = evidence.raw.unwrap();
    assert_eq!(
        raw["rejection_reason"],
        Value::String("signal_not_detected".to_string())
    );
    assert_eq!(raw["preamble_locked"], Value::Bool(false));
    assert_eq!(raw["crc_valid"], Value::Bool(false));
    assert_eq!(raw["snr_db"], Value::from(0.0));
    assert_eq!(raw["band_power"], Value::from(0.0));
}

#[test]
fn rejects_unmodulated_carrier() {
    // A continuous 20 kHz tone for the whole capture: in-band energy exists,
    // but there is no OOK modulation, so no frame (and no nonce) can be read.
    let samples: Vec<i16> = (0..96_000)
        .map(|i| {
            let phase = 2.0 * std::f64::consts::PI * 20_000.0 * (i as f64) / 48_000.0;
            (16_000.0 * phase.sin()).round() as i16
        })
        .collect();
    let source = Arc::new(MockSource::new(capture_at(samples, NOW_MS)));
    let provider = provider(source, NOW_MS);

    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
    let raw = evidence.raw.unwrap();
    assert_eq!(
        raw["rejection_reason"],
        Value::String("signal_not_detected".to_string())
    );
}

#[test]
fn rejects_broadband_noise_without_a_code() {
    let mut samples = vec![0i16; 96_000];
    add_noise(&mut samples, 12_000.0, 0x0BAD_F00D);
    let source = Arc::new(MockSource::new(capture_at(samples, NOW_MS)));
    let provider = provider(source, NOW_MS);

    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
    let raw = evidence.raw.unwrap();
    assert!(
        raw.get("snr_db").is_some(),
        "post-capture diagnostics are present"
    );
    let reason = raw["rejection_reason"].as_str().unwrap();
    assert_ne!(reason, "nonce_mismatch");
}

#[test]
fn rejects_weak_tone_as_band_power_below_threshold() {
    let config = UltrasonicProviderConfig::default();
    // Clean waveform scaled to peak amplitude ≈ 32 (band power far below 1e-5).
    let samples: Vec<i16> = encode_nonce(NONCE, &config)
        .unwrap()
        .into_iter()
        .map(|sample| sample / 512)
        .collect();
    let source = Arc::new(MockSource::new(capture_at(samples, NOW_MS)));
    let provider = provider(source, NOW_MS);

    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
    let raw = evidence.raw.unwrap();
    assert_eq!(
        raw["rejection_reason"],
        Value::String("band_power_below_threshold".to_string())
    );
    assert_eq!(raw["crc_valid"], Value::Bool(true));
    assert_eq!(raw["decoded_nonce"], Value::String(NONCE.to_string()));
    let band_power = raw["band_power"].as_f64().unwrap();
    assert!(band_power > 0.0 && band_power < config.min_band_power);
}

#[test]
fn rejects_frame_when_configured_snr_threshold_is_not_met() {
    let config = UltrasonicProviderConfig {
        snr_threshold: 60.0,
        ..UltrasonicProviderConfig::default()
    };
    let mut samples = encode_nonce(NONCE, &config).unwrap();
    add_noise(&mut samples, 12_000.0, 0xC0FF_EE02);
    let source = Arc::new(MockSource::new(capture_at(samples, NOW_MS)));
    let provider = UltrasonicPresenceProvider::new(source)
        .with_config(config.clone())
        .with_now_ms(NOW_MS);

    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
    let raw = evidence.raw.unwrap();
    assert_eq!(
        raw["rejection_reason"],
        Value::String("snr_below_threshold".to_string())
    );
    assert_eq!(raw["decoded_nonce"], Value::String(NONCE.to_string()));
    let snr_db = raw["snr_db"].as_f64().unwrap();
    assert!(snr_db > 0.0 && snr_db < config.snr_threshold);
}

#[test]
fn rejects_corrupted_frame() {
    let config = UltrasonicProviderConfig::default();
    let mut samples = encode_nonce(NONCE, &config).unwrap();
    let hop = ((48_000u64 * u64::from(config.symbol_duration_ms) + 2_000) / 4_000) as usize;
    let symbol_samples = hop * 4;
    // Zero the payload (keep preamble, length and CRC): CRC must fail.
    let payload_start = 24 * symbol_samples;
    let payload_end = payload_start + NONCE.len() * 8 * symbol_samples;
    for sample in &mut samples[payload_start..payload_end] {
        *sample = 0;
    }
    let source = Arc::new(MockSource::new(capture_at(samples, NOW_MS)));
    let provider = provider(source, NOW_MS);

    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
    let raw = evidence.raw.unwrap();
    assert_eq!(raw["crc_valid"], Value::Bool(false));
    assert_eq!(raw["preamble_locked"], Value::Bool(true));
    assert_eq!(
        raw["rejection_reason"],
        Value::String("frame_not_decoded".to_string())
    );
}

#[test]
fn rejects_structurally_invalid_audio() {
    let config = UltrasonicProviderConfig::default();
    let cases: Vec<(&str, AudioFrames)> = vec![
        (
            "empty samples",
            AudioFrames {
                samples: Vec::new(),
                sample_rate_hz: DEFAULT_SAMPLE_RATE_HZ,
                captured_at_ms: NOW_MS,
            },
        ),
        (
            "zero sample rate",
            AudioFrames {
                samples: vec![0i16; 96_000],
                sample_rate_hz: 0,
                captured_at_ms: NOW_MS,
            },
        ),
        (
            "carrier above Nyquist",
            AudioFrames {
                samples: vec![0i16; 96_000],
                sample_rate_hz: 32_000,
                captured_at_ms: NOW_MS,
            },
        ),
        (
            "unsupported sample rate",
            AudioFrames {
                samples: vec![0i16; 96_000],
                sample_rate_hz: 1_000_000,
                captured_at_ms: NOW_MS,
            },
        ),
    ];

    for (label, audio) in cases {
        let source = Arc::new(MockSource::new(audio));
        let provider = provider(source.clone(), NOW_MS);
        let evidence = provider.verify(&challenge(NONCE)).unwrap();
        assert_eq!(evidence.confidence, 0.0, "{label}");
        assert!(evidence.anti_spoof.is_none(), "{label}");
        assert_eq!(rejection_reason(&evidence), "invalid_audio", "{label}");
        assert_eq!(
            source.capture_durations(),
            vec![config.capture_duration_ms],
            "{label}: capture still happens so audio can be inspected"
        );
    }
}

/* ----------------------- challenge-shape preconditions --------------------- */

#[test]
fn rejects_empty_nonce_without_capturing() {
    let config = UltrasonicProviderConfig::default();
    let source = source_with(NONCE, &config, NOW_MS);
    let provider = provider(source.clone(), NOW_MS);

    let evidence = provider.verify(&challenge("")).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
    assert_eq!(rejection_reason(&evidence), "empty_nonce");
    assert!(source.capture_durations().is_empty());
}

#[test]
fn rejects_oversized_nonce_without_capturing() {
    let source = Arc::new(MockSource::new(capture_at(vec![0i16; 96_000], NOW_MS)));
    let provider = provider(source.clone(), NOW_MS);

    let evidence = provider.verify(&challenge(&"x".repeat(256))).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
    assert_eq!(rejection_reason(&evidence), "nonce_too_long");
    assert!(source.capture_durations().is_empty());
}

#[test]
fn rejects_nonce_that_cannot_fit_the_configured_capture() {
    // 27 bytes -> 256 bits * 8 ms = 2048 ms > default 2000 ms capture.
    let nonce = "x".repeat(27);
    let source = Arc::new(MockSource::new(capture_at(vec![0i16; 96_000], NOW_MS)));
    let provider = provider(source.clone(), NOW_MS);

    let evidence = provider.verify(&challenge(&nonce)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
    assert_eq!(rejection_reason(&evidence), "nonce_exceeds_capture_window");
    assert!(source.capture_durations().is_empty());
}

/* --------------------------- configuration timing -------------------------- */

#[test]
fn honours_custom_symbol_and_capture_durations() {
    let config = UltrasonicProviderConfig {
        symbol_duration_ms: 4,
        capture_duration_ms: 800,
        ..UltrasonicProviderConfig::default()
    };
    // 16-byte nonce -> 168 bits * 4 ms = 672 ms, fits the 800 ms capture.
    let source = source_with("abcdefghijklmnop", &config, NOW_MS);
    let provider = UltrasonicPresenceProvider::new(source.clone())
        .with_config(config.clone())
        .with_now_ms(NOW_MS);

    let evidence = provider.verify(&challenge("abcdefghijklmnop")).unwrap();
    assert_eq!(evidence.confidence, config.base_confidence);
    let raw = evidence.raw.unwrap();
    assert!(raw.get("rejection_reason").is_none());
    assert_eq!(raw["symbol_duration_ms"], Value::from(4u32));
    assert_eq!(source.capture_durations(), vec![800]);
}

#[test]
fn honours_custom_max_capture_age() {
    let config = UltrasonicProviderConfig {
        max_capture_age_ms: 500,
        ..UltrasonicProviderConfig::default()
    };
    // 600 ms old is stale under the custom 500 ms limit.
    let source = source_with(NONCE, &config, NOW_MS - 600);
    let provider = UltrasonicPresenceProvider::new(source)
        .with_config(config.clone())
        .with_now_ms(NOW_MS);
    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(rejection_reason(&evidence), "stale_capture");
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));
}

#[test]
fn sanitizes_invalid_config_instead_of_emitting_non_finite_confidence() {
    let broken = UltrasonicProviderConfig {
        frequency_hz: 0,
        symbol_duration_ms: 0,
        capture_duration_ms: 0,
        max_capture_age_ms: 0,
        base_confidence: f64::NAN,
        snr_threshold: f64::NAN,
        min_band_power: f64::NAN,
    };
    let defaults = UltrasonicProviderConfig::default();
    let source = source_with(NONCE, &defaults, NOW_MS);
    let provider = UltrasonicPresenceProvider::new(source)
        .with_config(broken)
        .with_now_ms(NOW_MS);

    assert!(provider.config().validate().is_ok());
    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert!(evidence.confidence.is_finite());
    assert_eq!(evidence.confidence, defaults.base_confidence);
    assert_eq!(provider.config().frequency_hz, defaults.frequency_hz);
}

/* ------------------------------- play / emit ------------------------------- */

#[test]
fn play_challenge_emits_a_decodable_frame() {
    let config = UltrasonicProviderConfig::default();
    let source = Arc::new(MockSource::new(capture_at(vec![0i16; 96_000], NOW_MS)));
    let provider = UltrasonicPresenceProvider::new(source.clone()).with_now_ms(NOW_MS);

    provider.play_challenge(&challenge(NONCE)).unwrap();

    let played = source.played();
    assert_eq!(played.len(), 1);
    assert_eq!(played[0].1, DEFAULT_SAMPLE_RATE_HZ);
    let audio = AudioFrames {
        samples: played[0].0.clone(),
        sample_rate_hz: played[0].1,
        captured_at_ms: NOW_MS,
    };
    let report = decode(&audio, &config);
    assert_eq!(report.nonce.as_deref(), Some(NONCE));
    assert!(report.crc_valid);

    // Playing our own code does not make the silent microphone capture pass:
    // verify is capture-only, not a self-loopback check.
    let evidence = provider.verify(&challenge(NONCE)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(source.capture_durations(), vec![config.capture_duration_ms]);
}

#[test]
fn play_nonce_rejects_empty_nonce_without_playing() {
    let source = Arc::new(MockSource::new(capture_at(vec![0i16; 96_000], NOW_MS)));
    let provider = UltrasonicPresenceProvider::new(source.clone()).with_now_ms(NOW_MS);

    let error = provider.play_nonce("").unwrap_err();
    assert!(matches!(error, Error::Provider(id, _) if id == "ultrasonic"));
    assert!(source.played().is_empty());
}

#[test]
fn play_error_is_propagated() {
    let source = Arc::new(MockSource::failing_play("speaker unavailable"));
    let provider = UltrasonicPresenceProvider::new(source.clone()).with_now_ms(NOW_MS);

    let error = provider.play_challenge(&challenge(NONCE)).unwrap_err();
    match error {
        Error::Provider(id, message) => {
            assert_eq!(id, "ultrasonic");
            assert!(message.contains("speaker unavailable"), "got: {message}");
        }
        other => panic!("expected Error::Provider, got {other:?}"),
    }
    assert_eq!(source.played().len(), 1, "the play call was attempted");
}

#[test]
fn capture_error_is_propagated() {
    let source = Arc::new(MockSource::failing_capture("microphone unavailable"));
    let provider = provider(source.clone(), NOW_MS);

    let error = provider.verify(&challenge(NONCE)).unwrap_err();
    match error {
        Error::Provider(id, message) => {
            assert_eq!(id, "ultrasonic");
            assert!(message.contains("microphone unavailable"), "got: {message}");
        }
        other => panic!("expected Error::Provider, got {other:?}"),
    }
    assert_eq!(
        source.capture_durations(),
        vec![UltrasonicProviderConfig::default().capture_duration_ms]
    );
}

#[test]
fn capture_error_after_a_previous_success_is_not_swallowed() {
    let config = UltrasonicProviderConfig::default();
    let source = source_with(NONCE, &config, NOW_MS);
    let provider = provider(source.clone(), NOW_MS);
    assert_eq!(
        provider.verify(&challenge(NONCE)).unwrap().confidence,
        config.base_confidence
    );

    // Replace the source behavior with an operational failure.
    *source.state.lock().unwrap() = MockState {
        capture_error: Some("microphone disconnected".to_string()),
        ..MockState::default()
    };
    let error = provider.verify(&challenge(NONCE)).unwrap_err();
    assert!(matches!(error, Error::Provider(id, _) if id == "ultrasonic"));
}
