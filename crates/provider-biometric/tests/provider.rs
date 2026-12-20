use std::sync::{Arc, Mutex};

use kairotopos_core::challenge::{system_time_ms, ChallengeBuilder};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge};
use kairotopos_core::{Error, Result};
use kairotopos_provider_biometric::{
    BiometricModality, BiometricPresenceProvider, BiometricProviderConfig, BiometricResult,
    BiometricSource, DEFAULT_AUTHENTICATION_REASON,
};

const NOW_MS: u64 = 1_000_000;
/// Default device-ownership confidence ceiling. Never 1.0: biometrics prove
/// ownership of the device, not its location.
const DEFAULT_BASE_CONFIDENCE: f64 = 0.45;
const ALL_MODALITIES: [BiometricModality; 3] = [
    BiometricModality::FaceId,
    BiometricModality::TouchId,
    BiometricModality::AndroidBiometric,
];

enum MockReply {
    Result(BiometricResult),
    Error(String),
}

struct MockBiometricSource {
    reply: MockReply,
    availability: AvailabilityReport,
    permissions: PermissionReport,
    reasons: Mutex<Vec<String>>,
}

impl MockBiometricSource {
    fn returning(result: BiometricResult) -> Self {
        Self {
            reply: MockReply::Result(result),
            availability: AvailabilityReport::available(),
            permissions: PermissionReport::granted(),
            reasons: Mutex::new(Vec::new()),
        }
    }

    fn failing(message: &str) -> Self {
        Self {
            reply: MockReply::Error(message.to_string()),
            availability: AvailabilityReport::available(),
            permissions: PermissionReport::granted(),
            reasons: Mutex::new(Vec::new()),
        }
    }

    /// Reasons passed to `authenticate`, in call order.
    fn reasons(&self) -> Vec<String> {
        self.reasons.lock().unwrap().clone()
    }
}

impl BiometricSource for MockBiometricSource {
    fn check_availability(&self) -> AvailabilityReport {
        self.availability.clone()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.permissions.clone()
    }

    fn authenticate(&self, reason: String) -> Result<BiometricResult> {
        self.reasons.lock().unwrap().push(reason);
        match &self.reply {
            MockReply::Result(result) => Ok(result.clone()),
            MockReply::Error(message) => {
                Err(Error::Provider("biometric".to_string(), message.clone()))
            }
        }
    }
}

fn challenge() -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(NOW_MS).build().unwrap()
}

fn outcome(success: bool, modality: BiometricModality, t_ms: u64) -> BiometricResult {
    BiometricResult {
        success,
        modality,
        t_ms,
    }
}

fn ok(modality: BiometricModality, t_ms: u64) -> BiometricResult {
    outcome(true, modality, t_ms)
}

fn provider(source: Arc<MockBiometricSource>) -> BiometricPresenceProvider {
    BiometricPresenceProvider::new(source).with_now_ms(NOW_MS)
}

fn provider_with_config(
    source: Arc<MockBiometricSource>,
    config: BiometricProviderConfig,
) -> BiometricPresenceProvider {
    BiometricPresenceProvider::new(source)
        .with_config(config)
        .with_now_ms(NOW_MS)
}

#[test]
fn success_yields_full_provider_confidence() {
    let source = Arc::new(MockBiometricSource::returning(ok(
        BiometricModality::TouchId,
        NOW_MS,
    )));
    let p = provider(Arc::clone(&source));
    let challenge = challenge();
    let evidence = p.verify(&challenge).unwrap();

    // "Full confidence" for this provider is the configured ownership ceiling
    // (0.45 by default), not 1.0: a biometric scan proves possession of the
    // device, not that the device is at any location.
    assert_eq!(evidence.confidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(
        evidence.confidence,
        BiometricProviderConfig::default().base_confidence
    );
    assert!(evidence.confidence < 1.0);

    // Evidence is bound to the challenge and carries the provider's identity.
    assert_eq!(evidence.provider_id, "biometric");
    assert_eq!(evidence.kind, EvidenceKind::Biometric);
    assert_eq!(evidence.challenge_id, challenge.id);
    assert_eq!(evidence.nonce, challenge.nonce);
    assert_eq!(evidence.collected_at, NOW_MS);
    assert!(evidence.anti_spoof.is_none());
    assert!(evidence.raw.is_none());

    // Exactly one OS prompt was issued, with the default human-readable reason.
    assert!(!DEFAULT_AUTHENTICATION_REASON.is_empty());
    assert_eq!(
        source.reasons(),
        vec![DEFAULT_AUTHENTICATION_REASON.to_string()]
    );
}

#[test]
fn failed_authentication_yields_zero_confidence() {
    let source = Arc::new(MockBiometricSource::returning(outcome(
        false,
        BiometricModality::FaceId,
        NOW_MS,
    )));
    let evidence = provider(source).verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    // A plain failed/cancelled prompt is not an anti-spoof event.
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn default_config_accepts_every_modality() {
    for modality in ALL_MODALITIES {
        let source = Arc::new(MockBiometricSource::returning(ok(modality, NOW_MS)));
        let evidence = provider(source).verify(&challenge()).unwrap();
        assert_eq!(
            evidence.confidence, DEFAULT_BASE_CONFIDENCE,
            "{modality} should be accepted under the default config"
        );
        assert!(evidence.anti_spoof.is_none());
    }
}

#[test]
fn rejects_modality_not_in_allowed_modalities() {
    let config = BiometricProviderConfig {
        allowed_modalities: vec![BiometricModality::FaceId],
        ..BiometricProviderConfig::default()
    };

    // Face ID is the one allowed modality.
    let allowed = provider_with_config(
        Arc::new(MockBiometricSource::returning(ok(
            BiometricModality::FaceId,
            NOW_MS,
        ))),
        config.clone(),
    );
    assert_eq!(
        allowed.verify(&challenge()).unwrap().confidence,
        DEFAULT_BASE_CONFIDENCE
    );

    // Touch ID and Android biometrics are rejected under a Face-ID-only config,
    // even though the OS reported success.
    for modality in [
        BiometricModality::TouchId,
        BiometricModality::AndroidBiometric,
    ] {
        let rejected = provider_with_config(
            Arc::new(MockBiometricSource::returning(ok(modality, NOW_MS))),
            config.clone(),
        );
        let evidence = rejected.verify(&challenge()).unwrap();
        assert_eq!(
            evidence.confidence, 0.0,
            "{modality} must be rejected when not allowed"
        );
        assert!(evidence.anti_spoof.is_none());
    }
}

#[test]
fn face_id_and_touch_id_map_to_their_configured_modality() {
    // Touch-ID-only config: Touch ID is accepted, Face ID is rejected.
    let touch_only = BiometricProviderConfig {
        allowed_modalities: vec![BiometricModality::TouchId],
        ..BiometricProviderConfig::default()
    };
    assert!(touch_only.validate().is_ok());
    let touch_ok = provider_with_config(
        Arc::new(MockBiometricSource::returning(ok(
            BiometricModality::TouchId,
            NOW_MS,
        ))),
        touch_only.clone(),
    );
    assert_eq!(
        touch_ok.verify(&challenge()).unwrap().confidence,
        DEFAULT_BASE_CONFIDENCE
    );
    let face_rejected = provider_with_config(
        Arc::new(MockBiometricSource::returning(ok(
            BiometricModality::FaceId,
            NOW_MS,
        ))),
        touch_only,
    );
    assert_eq!(face_rejected.verify(&challenge()).unwrap().confidence, 0.0);

    // Face-ID-only config: Face ID is accepted, Touch ID is rejected.
    let face_only = BiometricProviderConfig {
        allowed_modalities: vec![BiometricModality::FaceId],
        ..BiometricProviderConfig::default()
    };
    assert!(face_only.validate().is_ok());
    let face_ok = provider_with_config(
        Arc::new(MockBiometricSource::returning(ok(
            BiometricModality::FaceId,
            NOW_MS,
        ))),
        face_only.clone(),
    );
    assert_eq!(
        face_ok.verify(&challenge()).unwrap().confidence,
        DEFAULT_BASE_CONFIDENCE
    );
    let touch_rejected = provider_with_config(
        Arc::new(MockBiometricSource::returning(ok(
            BiometricModality::TouchId,
            NOW_MS,
        ))),
        face_only,
    );
    assert_eq!(touch_rejected.verify(&challenge()).unwrap().confidence, 0.0);
}

#[test]
fn modality_labels_are_stable_and_distinct() {
    let cases = [
        (BiometricModality::FaceId, "face_id"),
        (BiometricModality::TouchId, "touch_id"),
        (BiometricModality::AndroidBiometric, "android_biometric"),
    ];
    let mut labels = Vec::new();
    for (modality, label) in cases {
        assert_eq!(modality.as_str(), label);
        assert_eq!(modality.to_string(), label);
        labels.push(label);
    }
    labels.sort_unstable();
    labels.dedup();
    assert_eq!(labels.len(), cases.len());
}

#[test]
fn rejects_stale_result_with_replay_signal() {
    let max_age = BiometricProviderConfig::default().max_result_age_ms;
    let stale_at = NOW_MS - max_age - 1;
    let source = Arc::new(MockBiometricSource::returning(ok(
        BiometricModality::FaceId,
        stale_at,
    )));
    let evidence = provider(source).verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    let signals = evidence
        .anti_spoof
        .expect("a stale result must carry anti-spoof signals");
    assert_eq!(signals.replay_detected, Some(true));
    assert_eq!(
        signals.timestamp_delta_ms,
        Some(i64::try_from(max_age + 1).unwrap())
    );
    assert_eq!(signals.mock_location_detected, None);
    assert_eq!(signals.velocity_anomaly, None);
}

#[test]
fn accepts_result_at_exact_freshness_boundary() {
    let max_age = BiometricProviderConfig::default().max_result_age_ms;
    let source = Arc::new(MockBiometricSource::returning(ok(
        BiometricModality::TouchId,
        NOW_MS - max_age,
    )));
    let evidence = provider(source).verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, DEFAULT_BASE_CONFIDENCE);
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn rejects_future_timestamp_as_invalid_result() {
    let source = Arc::new(MockBiometricSource::returning(ok(
        BiometricModality::FaceId,
        NOW_MS + 1,
    )));
    let evidence = provider(source).verify(&challenge()).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    let signals = evidence
        .anti_spoof
        .expect("a future-dated result must carry a timestamp signal");
    assert_eq!(signals.timestamp_delta_ms, Some(-1));
    assert_eq!(signals.replay_detected, None);
}

#[test]
fn rejects_zero_timestamp_as_stale() {
    // A zeroed/default timestamp is not "fresh by accident": with a real clock
    // it is far outside the freshness window and must be rejected as stale.
    let source = Arc::new(MockBiometricSource::returning(ok(
        BiometricModality::FaceId,
        0,
    )));
    let evidence = provider(source).verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let signals = evidence.anti_spoof.unwrap();
    assert_eq!(signals.replay_detected, Some(true));
    assert_eq!(
        signals.timestamp_delta_ms,
        Some(i64::try_from(NOW_MS).unwrap())
    );
}

#[test]
fn source_error_is_operational_failure_not_positive_evidence() {
    let source = Arc::new(MockBiometricSource::failing("scanner unavailable"));
    let err = provider(source)
        .verify(&challenge())
        .expect_err("an authenticate() error must propagate, not turn into confidence");
    match err {
        Error::Provider(provider_id, message) => {
            assert_eq!(provider_id, "biometric");
            assert!(message.contains("scanner unavailable"));
        }
        other => panic!("expected Error::Provider, got {other:?}"),
    }
}

#[test]
fn delegates_id_availability_and_permissions_to_source() {
    let unavailable = AvailabilityReport::unavailable("no enrolled biometrics");
    let denied = PermissionReport {
        granted: false,
        missing: vec!["biometric".to_string()],
        permanently_denied: true,
    };
    let mut source = MockBiometricSource::returning(ok(BiometricModality::FaceId, NOW_MS));
    source.availability = unavailable.clone();
    source.permissions = denied.clone();
    let p = provider(Arc::new(source));

    assert_eq!(p.id(), "biometric");
    assert_eq!(p.check_availability(), unavailable);
    assert_eq!(p.request_permissions(), denied);
}

#[test]
fn passes_configured_prompt_reason_to_source() {
    let source = Arc::new(MockBiometricSource::returning(ok(
        BiometricModality::FaceId,
        NOW_MS,
    )));
    let p = BiometricPresenceProvider::new(source.clone())
        .with_now_ms(NOW_MS)
        .with_reason("Approve the transfer");
    p.verify(&challenge()).unwrap();
    assert_eq!(source.reasons(), vec!["Approve the transfer".to_string()]);
}

#[test]
fn each_verification_issues_exactly_one_prompt() {
    let source = Arc::new(MockBiometricSource::returning(ok(
        BiometricModality::FaceId,
        NOW_MS,
    )));
    let p = provider(Arc::clone(&source));
    let challenge = challenge();
    p.verify(&challenge).unwrap();
    p.verify(&challenge).unwrap();
    assert_eq!(source.reasons().len(), 2);
}

#[test]
fn clock_is_read_after_the_prompt_completes() {
    // Regression: `authenticate` blocks while the user interacts with the OS
    // scanner, so a real result timestamp is captured *after* verification
    // starts. The provider must read `now` after the prompt returns; otherwise
    // every real completion timestamp would look like it lies in the future and
    // every genuine authentication would be rejected.
    struct PromptTakingSource;

    impl BiometricSource for PromptTakingSource {
        fn check_availability(&self) -> AvailabilityReport {
            AvailabilityReport::available()
        }

        fn request_permissions(&self) -> PermissionReport {
            PermissionReport::granted()
        }

        fn authenticate(&self, _reason: String) -> Result<BiometricResult> {
            // Simulate the user taking a moment to scan.
            std::thread::sleep(std::time::Duration::from_millis(10));
            Ok(BiometricResult {
                success: true,
                modality: BiometricModality::FaceId,
                t_ms: system_time_ms()?,
            })
        }
    }

    // No `with_now_ms`: use the real clock, as a production caller would.
    let p = BiometricPresenceProvider::new(Arc::new(PromptTakingSource));
    let evidence = p.verify(&ChallengeBuilder::new().build().unwrap()).unwrap();
    assert_eq!(evidence.confidence, DEFAULT_BASE_CONFIDENCE);
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn accepted_result_uses_configured_base_confidence() {
    let config = BiometricProviderConfig {
        base_confidence: 0.55,
        ..BiometricProviderConfig::default()
    };
    assert!(config.validate().is_ok());
    let source = Arc::new(MockBiometricSource::returning(ok(
        BiometricModality::AndroidBiometric,
        NOW_MS,
    )));
    let evidence = provider_with_config(source, config)
        .verify(&challenge())
        .unwrap();
    assert_eq!(evidence.confidence, 0.55);
}

#[test]
fn zero_max_result_age_accepts_only_results_at_exactly_now() {
    let config = BiometricProviderConfig {
        max_result_age_ms: 0,
        ..BiometricProviderConfig::default()
    };
    assert!(config.validate().is_ok());

    let at_now = provider_with_config(
        Arc::new(MockBiometricSource::returning(ok(
            BiometricModality::FaceId,
            NOW_MS,
        ))),
        config.clone(),
    );
    assert_eq!(
        at_now.verify(&challenge()).unwrap().confidence,
        DEFAULT_BASE_CONFIDENCE
    );

    let one_ms_old = provider_with_config(
        Arc::new(MockBiometricSource::returning(ok(
            BiometricModality::FaceId,
            NOW_MS - 1,
        ))),
        config,
    );
    let evidence = one_ms_old.verify(&challenge()).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));
}

#[test]
fn default_config_is_valid() {
    let config = BiometricProviderConfig::default();
    assert!(config.validate().is_ok());
    assert_eq!(config.base_confidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(config.max_result_age_ms, 30_000);
    assert_eq!(config.allowed_modalities.len(), ALL_MODALITIES.len());
    for modality in ALL_MODALITIES {
        assert!(config.allowed_modalities.contains(&modality));
    }
}

#[test]
fn validate_rejects_invalid_config() {
    let base = BiometricProviderConfig::default();

    let no_modalities = BiometricProviderConfig {
        allowed_modalities: Vec::new(),
        ..base.clone()
    };
    assert!(no_modalities.validate().is_err());

    for bad in [1.5, -0.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let config = BiometricProviderConfig {
            base_confidence: bad,
            ..base.clone()
        };
        assert!(
            config.validate().is_err(),
            "base_confidence {bad} must be rejected"
        );
    }

    // Boundary and in-range values are valid.
    for good in [0.0, 0.5, 0.7, 1.0] {
        let config = BiometricProviderConfig {
            base_confidence: good,
            ..base.clone()
        };
        assert!(
            config.validate().is_ok(),
            "base_confidence {good} must be accepted"
        );
    }
}

#[test]
fn invalid_base_confidence_is_sanitized_to_a_finite_ownership_factor() {
    // 7.0 is out of range and must NOT be clamped to 1.0 (that would silently
    // raise the ownership factor); invalid values fall back to the default.
    for bad in [f64::NAN, f64::INFINITY, 7.0, -0.5] {
        let config = BiometricProviderConfig {
            base_confidence: bad,
            ..BiometricProviderConfig::default()
        };
        assert!(config.validate().is_err());

        let source = Arc::new(MockBiometricSource::returning(ok(
            BiometricModality::FaceId,
            NOW_MS,
        )));
        let evidence = provider_with_config(source, config)
            .verify(&challenge())
            .unwrap();
        assert!(
            evidence.confidence.is_finite(),
            "base_confidence {bad} must not leak a non-finite confidence"
        );
        assert!((0.0..=1.0).contains(&evidence.confidence));
        assert_eq!(evidence.confidence, DEFAULT_BASE_CONFIDENCE);
    }
}

#[test]
fn empty_allowed_modalities_fails_closed() {
    let config = BiometricProviderConfig {
        allowed_modalities: Vec::new(),
        ..BiometricProviderConfig::default()
    };
    assert!(config.validate().is_err());

    // Even if a caller skips validate(), with_config must not widen an empty
    // allow-list back to "all modalities": every authentication is rejected.
    let source = Arc::new(MockBiometricSource::returning(ok(
        BiometricModality::FaceId,
        NOW_MS,
    )));
    let evidence = provider_with_config(source, config)
        .verify(&challenge())
        .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn provider_is_usable_as_a_trait_object() {
    // The provider must be Send + Sync + 'static so it can be registered in a
    // ProviderRegistry behind Arc<dyn PresenceProvider>.
    fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<BiometricPresenceProvider>();
    assert_send_sync::<MockBiometricSource>();

    let source = Arc::new(MockBiometricSource::returning(ok(
        BiometricModality::AndroidBiometric,
        NOW_MS,
    )));
    let p: Arc<dyn PresenceProvider> = Arc::new(provider(source));
    assert_eq!(p.id(), "biometric");
    assert_eq!(
        p.verify(&challenge()).unwrap().confidence,
        DEFAULT_BASE_CONFIDENCE
    );
}
