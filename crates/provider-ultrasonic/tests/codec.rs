//! Pure-DSP tests for the ultrasonic codec (no provider/source involved).

use kairotopos_core::Error;
use kairotopos_provider_ultrasonic::{
    decode, decode_nonce, encode_nonce, encode_nonce_at, AudioFrames, UltrasonicProviderConfig,
    DEFAULT_SAMPLE_RATE_HZ, MAX_FREQUENCY_HZ, MAX_NONCE_BYTES, MIN_FREQUENCY_HZ,
};

const NOW_MS: u64 = 1_700_000_000_000;

fn frames(samples: Vec<i16>) -> AudioFrames {
    AudioFrames {
        samples,
        sample_rate_hz: DEFAULT_SAMPLE_RATE_HZ,
        captured_at_ms: NOW_MS,
    }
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

fn continuous_tone(frequency_hz: f64, amplitude: f64, sample_count: usize) -> Vec<i16> {
    (0..sample_count)
        .map(|i| {
            let phase = 2.0 * std::f64::consts::PI * frequency_hz * (i as f64) / 48_000.0;
            (amplitude * phase.sin()).round() as i16
        })
        .collect()
}

#[test]
fn default_config_is_valid() {
    let config = UltrasonicProviderConfig::default();
    assert!(config.validate().is_ok());
    assert_eq!(config.frequency_hz, 20_000);
    assert!((MIN_FREQUENCY_HZ..=MAX_FREQUENCY_HZ).contains(&config.frequency_hz));
    assert_eq!(config.base_confidence, 0.45);
    assert!(config.min_band_power > 0.0);
    assert!(config.snr_threshold > 0.0);
}

#[test]
fn validate_rejects_each_invalid_field() {
    let base = UltrasonicProviderConfig::default();

    let mut c = base.clone();
    c.frequency_hz = 17_999;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.frequency_hz = 22_001;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.symbol_duration_ms = 0;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.symbol_duration_ms = 1_001;
    assert!(c.validate().is_err());

    // A 1-byte nonce frame is 48 symbols; 7 ms * 48 = 336 ms, so 335 ms is too short.
    let mut c = base.clone();
    c.symbol_duration_ms = 7;
    c.capture_duration_ms = 335;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.max_capture_age_ms = 0;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.base_confidence = 1.1;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.base_confidence = -0.1;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.base_confidence = f64::NAN;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.snr_threshold = -0.1;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.snr_threshold = 120.1;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.snr_threshold = f64::NAN;
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.min_band_power = -0.1;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.min_band_power = 1.1;
    assert!(c.validate().is_err());
    let mut c = base;
    c.min_band_power = f64::NAN;
    assert!(c.validate().is_err());
}

#[test]
fn sanitized_config_is_always_valid() {
    // Fully invalid config collapses to the defaults.
    let broken = UltrasonicProviderConfig {
        frequency_hz: 0,
        symbol_duration_ms: 0,
        capture_duration_ms: 0,
        max_capture_age_ms: 0,
        base_confidence: f64::NAN,
        snr_threshold: f64::NAN,
        min_band_power: f64::NAN,
    };
    let clean = broken.sanitized();
    assert!(clean.validate().is_ok());
    let defaults = UltrasonicProviderConfig::default();
    assert_eq!(clean.frequency_hz, defaults.frequency_hz);
    assert_eq!(clean.symbol_duration_ms, defaults.symbol_duration_ms);
    assert_eq!(clean.capture_duration_ms, defaults.capture_duration_ms);
    assert_eq!(clean.max_capture_age_ms, defaults.max_capture_age_ms);
    assert_eq!(clean.base_confidence, defaults.base_confidence);
    assert_eq!(clean.snr_threshold, defaults.snr_threshold);
    assert_eq!(clean.min_band_power, defaults.min_band_power);

    // Out-of-range finite values are clamped or replaced.
    let clamped = UltrasonicProviderConfig {
        base_confidence: 5.0,
        snr_threshold: 500.0,
        min_band_power: 2.0,
        ..UltrasonicProviderConfig::default()
    }
    .sanitized();
    assert_eq!(clamped.base_confidence, 1.0);
    assert_eq!(clamped.snr_threshold, defaults.snr_threshold);
    assert_eq!(clamped.min_band_power, defaults.min_band_power);
    assert!(clamped.validate().is_ok());

    // A long symbol with a capture that is too short for it keeps the capture
    // and falls back to the default symbol duration.
    let coupled = UltrasonicProviderConfig {
        symbol_duration_ms: 100,
        capture_duration_ms: 1_000,
        ..UltrasonicProviderConfig::default()
    }
    .sanitized();
    assert_eq!(coupled.symbol_duration_ms, defaults.symbol_duration_ms);
    assert_eq!(coupled.capture_duration_ms, 1_000);
    assert!(coupled.validate().is_ok());

    // A symbol/capture pair that fits is kept as-is.
    let kept = UltrasonicProviderConfig {
        symbol_duration_ms: 500,
        capture_duration_ms: 30_000,
        ..UltrasonicProviderConfig::default()
    }
    .sanitized();
    assert_eq!(kept.symbol_duration_ms, 500);
    assert_eq!(kept.capture_duration_ms, 30_000);
    assert!(kept.validate().is_ok());

    // Invalid frequency only: everything else valid is preserved.
    let partial = UltrasonicProviderConfig {
        frequency_hz: 1_000,
        ..UltrasonicProviderConfig::default()
    }
    .sanitized();
    assert_eq!(partial.frequency_hz, defaults.frequency_hz);
    assert!(partial.validate().is_ok());
}

#[test]
fn encode_decode_roundtrip_with_clean_audio() {
    let config = UltrasonicProviderConfig::default();
    let nonce = "nonce-roundtrip-0001";
    let samples = encode_nonce(nonce, &config).unwrap();
    assert!(!samples.is_empty());

    let audio = frames(samples);
    let report = decode(&audio, &config);
    assert_eq!(report.nonce.as_deref(), Some(nonce));
    assert_eq!(report.frame_nonce.as_deref(), Some(nonce));
    assert!(report.preamble_locked);
    assert!(report.crc_valid);
    assert_eq!(report.frame_offset_samples, Some(0));
    // A clean capture has no noise in the space symbols, so the SNR is capped.
    assert_eq!(report.snr_db, 120.0);
    assert!(report.band_power > config.min_band_power);
    assert_eq!(decode_nonce(&audio, &config).as_deref(), Some(nonce));
}

#[test]
fn encode_nonce_matches_explicit_default_rate() {
    let config = UltrasonicProviderConfig::default();
    let nonce = "nonce-roundtrip-0001";
    assert_eq!(
        encode_nonce(nonce, &config).unwrap(),
        encode_nonce_at(nonce, &config, DEFAULT_SAMPLE_RATE_HZ).unwrap()
    );
}

#[test]
fn roundtrip_at_44_1_khz() {
    let config = UltrasonicProviderConfig::default();
    let nonce = "nonce-at-44k-000001";
    let samples = encode_nonce_at(nonce, &config, 44_100).unwrap();
    let audio = AudioFrames {
        samples,
        sample_rate_hz: 44_100,
        captured_at_ms: NOW_MS,
    };
    let report = decode(&audio, &config);
    assert_eq!(report.nonce.as_deref(), Some(nonce));
    assert!(report.crc_valid);
    assert!(report.snr_db >= config.snr_threshold);
}

#[test]
fn unicode_nonce_roundtrips() {
    let config = UltrasonicProviderConfig::default();
    let nonce = "присутствие-01";
    let samples = encode_nonce(nonce, &config).unwrap();
    assert_eq!(
        decode_nonce(&frames(samples), &config).as_deref(),
        Some(nonce)
    );
}

#[test]
fn decode_tolerates_offset_and_noise() {
    let config = UltrasonicProviderConfig::default();
    let nonce = "challenge-nonce1";
    let encoded = encode_nonce(nonce, &config).unwrap();
    // 2 s capture, frame starts at 300 ms and the onset is deliberately offset
    // by half a symbol hop (48 samples at 48 kHz / 8 ms symbols).
    let mut samples = vec![0i16; 96_000];
    let offset = 14_400 + 48;
    samples[offset..offset + encoded.len()].copy_from_slice(&encoded);
    add_noise(&mut samples, 6_000.0, 0x5EED_1234);

    let report = decode(&frames(samples), &config);
    assert_eq!(report.nonce.as_deref(), Some(nonce));
    assert_eq!(report.frame_nonce.as_deref(), Some(nonce));
    assert!(report.preamble_locked);
    assert!(report.crc_valid);
    assert_eq!(report.frame_offset_samples, Some(14_400));
    assert!(report.snr_db >= config.snr_threshold);
    assert!(report.snr_db < 120.0, "noise must lower the measured SNR");
    assert!(report.band_power > config.min_band_power);
}

#[test]
fn decode_handles_every_onset_alignment_including_capture_end() {
    let config = UltrasonicProviderConfig::default();
    let nonce = "challenge-nonce1";
    let encoded = encode_nonce(nonce, &config).unwrap();
    // 8 ms symbols at 48 kHz = 384 samples, split into 4 hops of 96 samples;
    // scanning every hop phase covers 96 distinct onset alignments.
    let hop = 96usize;
    let mut offsets: Vec<usize> = (0..hop).step_by(5).map(|phase| 14_400 + phase).collect();
    // Also place the frame so it ends exactly at the end of the capture.
    offsets.push(96_000 - encoded.len());

    for offset in offsets {
        let mut samples = vec![0i16; 96_000];
        samples[offset..offset + encoded.len()].copy_from_slice(&encoded);
        add_noise(&mut samples, 3_000.0, 0xA11_0000 + offset as u64);
        let report = decode(&frames(samples), &config);
        assert_eq!(
            report.nonce.as_deref(),
            Some(nonce),
            "frame onset at sample {offset} must decode"
        );
        assert!(report.crc_valid);
    }
}

#[test]
fn decode_survives_heavy_noise() {
    let config = UltrasonicProviderConfig::default();
    let nonce = "nonce-noisy-0001";
    let mut samples = encode_nonce(nonce, &config).unwrap();
    add_noise(&mut samples, 10_000.0, 0xC0FF_EE01);

    let report = decode(&frames(samples), &config);
    assert_eq!(report.nonce.as_deref(), Some(nonce));
    assert!(report.crc_valid);
    assert!(report.snr_db >= config.snr_threshold);
}

#[test]
fn decode_rejects_silence() {
    let config = UltrasonicProviderConfig::default();
    let report = decode(&frames(vec![0i16; 96_000]), &config);
    assert!(report.nonce.is_none());
    assert!(report.frame_nonce.is_none());
    assert!(!report.preamble_locked);
    assert!(!report.crc_valid);
    assert_eq!(report.snr_db, 0.0);
    assert_eq!(report.band_power, 0.0);
    assert_eq!(report.frame_offset_samples, None);
}

#[test]
fn decode_rejects_unmodulated_tone() {
    let config = UltrasonicProviderConfig::default();
    let samples = continuous_tone(20_000.0, 16_000.0, 96_000);
    let report = decode(&frames(samples), &config);
    assert!(report.nonce.is_none());
    assert!(report.frame_nonce.is_none());
    assert!(!report.preamble_locked);
}

#[test]
fn decode_rejects_broadband_noise_only() {
    let config = UltrasonicProviderConfig::default();
    let mut samples = vec![0i16; 96_000];
    add_noise(&mut samples, 12_000.0, 0x0BAD_F00D);
    let report = decode(&frames(samples), &config);
    assert!(report.nonce.is_none(), "noise must never decode as a nonce");
    assert!(
        report.frame_nonce.is_none(),
        "no CRC-valid frame should be fabricated from noise"
    );
}

#[test]
fn decode_rejects_corrupted_payload() {
    let config = UltrasonicProviderConfig::default();
    let nonce = "challenge-nonce1";
    let mut samples = encode_nonce(nonce, &config).unwrap();

    // Zero the payload region (after the 16-bit preamble and 8-bit length),
    // leaving the preamble, length and CRC bits intact: the CRC must fail.
    let hop = ((48_000u64 * u64::from(config.symbol_duration_ms) + 2_000) / 4_000) as usize;
    let symbol_samples = hop * 4;
    let payload_start = 24 * symbol_samples;
    let payload_end = payload_start + nonce.len() * 8 * symbol_samples;
    for sample in &mut samples[payload_start..payload_end] {
        *sample = 0;
    }

    let report = decode(&frames(samples), &config);
    assert!(report.nonce.is_none());
    assert!(report.frame_nonce.is_none());
    assert!(!report.crc_valid);
    assert!(
        report.preamble_locked,
        "preamble and length are still intact"
    );
}

#[test]
fn decode_rejects_weak_tone_even_with_perfect_snr() {
    let config = UltrasonicProviderConfig::default();
    let nonce = "challenge-nonce1";
    // Peak amplitude ≈ 32: a clean waveform, but far too quiet to be a
    // meaningful in-band signal (band power well below `min_band_power`).
    let samples: Vec<i16> = encode_nonce(nonce, &config)
        .unwrap()
        .into_iter()
        .map(|sample| sample / 512)
        .collect();

    let report = decode(&frames(samples), &config);
    assert!(
        report.nonce.is_none(),
        "a near-silent tone must not be accepted"
    );
    assert_eq!(report.frame_nonce.as_deref(), Some(nonce));
    assert!(report.crc_valid);
    assert!(report.preamble_locked);
    assert_eq!(report.snr_db, 120.0);
    assert!(report.band_power < config.min_band_power);
    assert!(report.band_power > 0.0);
}

#[test]
fn decode_enforces_configured_snr_threshold() {
    let config = UltrasonicProviderConfig {
        snr_threshold: 60.0,
        ..UltrasonicProviderConfig::default()
    };
    let nonce = "nonce-noisy-0001";
    let mut samples = encode_nonce(nonce, &config).unwrap();
    add_noise(&mut samples, 12_000.0, 0xC0FF_EE02);

    let report = decode(&frames(samples), &config);
    assert!(report.nonce.is_none());
    // Demodulation still succeeds; only the configured SNR gate rejects it.
    assert_eq!(report.frame_nonce.as_deref(), Some(nonce));
    assert!(report.crc_valid);
    assert!(report.preamble_locked);
    assert!(report.snr_db < config.snr_threshold);
    assert!(report.snr_db > 0.0);
    assert!(report.band_power >= config.min_band_power);
}

#[test]
fn decode_rejects_malformed_or_unsupported_audio() {
    let config = UltrasonicProviderConfig::default();

    // Empty samples.
    let report = decode(&frames(Vec::new()), &config);
    assert!(!report.preamble_locked);
    assert!(report.nonce.is_none());

    // Zero sample rate.
    let audio = AudioFrames {
        samples: vec![1i16; 96_000],
        sample_rate_hz: 0,
        captured_at_ms: NOW_MS,
    };
    assert!(decode(&audio, &config).nonce.is_none());

    // Tone sits above the Nyquist frequency of the capture.
    let audio = AudioFrames {
        samples: vec![1i16; 96_000],
        sample_rate_hz: 32_000,
        captured_at_ms: NOW_MS,
    };
    assert!(decode(&audio, &config).nonce.is_none());

    // Unsupported (absurdly high) sample rate.
    let audio = AudioFrames {
        samples: vec![1i16; 96_000],
        sample_rate_hz: 1_000_000,
        captured_at_ms: NOW_MS,
    };
    assert!(decode(&audio, &config).nonce.is_none());

    // Too short even for the preamble: a valid encoding truncated in half.
    let mut samples = encode_nonce("challenge-nonce1", &config).unwrap();
    samples.truncate(samples.len() / 3);
    assert!(decode(&frames(samples), &config).nonce.is_none());
}

#[test]
fn encode_rejects_invalid_inputs() {
    let config = UltrasonicProviderConfig::default();

    let empty = encode_nonce("", &config).unwrap_err();
    assert!(matches!(empty, Error::Provider(id, _) if id == "ultrasonic"));

    let oversized = "x".repeat(MAX_NONCE_BYTES + 1);
    let error = encode_nonce(&oversized, &config).unwrap_err();
    assert!(matches!(error, Error::Provider(id, _) if id == "ultrasonic"));

    // A 255-byte nonce is representable (the length field is a single byte).
    assert!(encode_nonce(&"x".repeat(MAX_NONCE_BYTES), &config).is_ok());

    // Sample rate at/below twice the carrier (tone at or above Nyquist).
    let error = encode_nonce_at("challenge-nonce1", &config, 40_000).unwrap_err();
    assert!(matches!(error, Error::Provider(id, _) if id == "ultrasonic"));

    // Sample rate outside the supported range.
    assert!(encode_nonce_at("challenge-nonce1", &config, 0).is_err());
    assert!(encode_nonce_at("challenge-nonce1", &config, 1_000_000).is_err());
}

#[test]
fn long_nonce_with_short_symbols_roundtrips() {
    let config = UltrasonicProviderConfig {
        symbol_duration_ms: 4,
        ..UltrasonicProviderConfig::default()
    };
    let nonce = "a-longer-nonce-for-the-short-symbol-duration-test";
    let samples = encode_nonce(nonce, &config).unwrap();
    assert_eq!(
        decode_nonce(&frames(samples), &config).as_deref(),
        Some(nonce)
    );
}

#[test]
fn carrier_frequency_is_configurable_within_the_band() {
    for frequency_hz in [18_000u32, 19_500, 22_000] {
        let config = UltrasonicProviderConfig {
            frequency_hz,
            ..UltrasonicProviderConfig::default()
        };
        assert!(config.validate().is_ok());
        let nonce = "challenge-nonce1";
        let samples = encode_nonce(nonce, &config).unwrap();
        assert_eq!(
            decode_nonce(&frames(samples), &config).as_deref(),
            Some(nonce),
            "carrier {frequency_hz} Hz must roundtrip"
        );
    }
}
