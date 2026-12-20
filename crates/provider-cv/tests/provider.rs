use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::{
    AvailabilityReport, PermissionReport, PresenceProvider, ProviderRegistry,
};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence};
use kairotopos_core::{Error, Result};
use kairotopos_provider_cv::{
    cosine_similarity, CvPresenceProvider, CvProviderConfig, CvSource, FaceObservation,
    VisualLocalization, DEFAULT_BASE_CONFIDENCE, DEFAULT_MAP_ID, DEFAULT_MIN_COSINE_SIMILARITY,
    DEFAULT_MIN_LIVENESS_SCORE, MAP_ID_METADATA_KEY,
};
use serde_json::Value;

const NOW_MS: u64 = 1_700_000_000_000;
const CAPTURED_AT_MS: u64 = NOW_MS - 1_234;

/// Mock camera + VPS source. Every read is cloneable and the localization
/// requests are recorded, so tests can assert whether and how VPS was called.
struct MockCvSource {
    face: Option<FaceObservation>,
    face_error: Option<String>,
    localization: Option<VisualLocalization>,
    localization_error: Option<String>,
    availability: AvailabilityReport,
    permissions: PermissionReport,
    localize_calls: Mutex<Vec<String>>,
}

impl Default for MockCvSource {
    fn default() -> Self {
        Self {
            face: None,
            face_error: None,
            localization: None,
            localization_error: None,
            availability: AvailabilityReport::available(),
            permissions: PermissionReport::granted(),
            localize_calls: Mutex::new(Vec::new()),
        }
    }
}

impl MockCvSource {
    fn with_face(face: FaceObservation) -> Self {
        Self {
            face: Some(face),
            ..Self::default()
        }
    }

    fn with_face_error(message: &str) -> Self {
        Self {
            face_error: Some(message.to_string()),
            ..Self::default()
        }
    }

    fn with_localization(mut self, localization: VisualLocalization) -> Self {
        self.localization = Some(localization);
        self
    }

    fn with_localization_error(mut self, message: &str) -> Self {
        self.localization_error = Some(message.to_string());
        self
    }

    /// Map ids passed to `localize_scene`, in call order.
    fn calls(&self) -> Vec<String> {
        self.localize_calls
            .lock()
            .expect("localize_calls mutex poisoned")
            .clone()
    }
}

impl CvSource for MockCvSource {
    fn check_availability(&self) -> AvailabilityReport {
        self.availability.clone()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.permissions.clone()
    }

    fn capture_face(&self) -> Result<FaceObservation> {
        if let Some(message) = &self.face_error {
            return Err(Error::Provider("cv".to_string(), message.clone()));
        }
        self.face.clone().ok_or_else(|| {
            Error::Provider("cv".to_string(), "no face capture configured".to_string())
        })
    }

    fn localize_scene(&self, map_id: String) -> Result<VisualLocalization> {
        self.localize_calls
            .lock()
            .expect("localize_calls mutex poisoned")
            .push(map_id);
        if let Some(message) = &self.localization_error {
            return Err(Error::Provider("cv".to_string(), message.clone()));
        }
        self.localization.clone().ok_or_else(|| {
            Error::Provider("cv".to_string(), "no localization configured".to_string())
        })
    }
}

/// Reference embedding used by the default test config: a unit vector on the
/// first axis of a 3-D embedding space.
const REFERENCE: [f32; 3] = [1.0, 0.0, 0.0];

fn challenge() -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(NOW_MS).build().unwrap()
}

fn challenge_with_map_id(map_id: Value) -> PresenceChallenge {
    let mut metadata = BTreeMap::new();
    metadata.insert(MAP_ID_METADATA_KEY.to_string(), map_id);
    ChallengeBuilder::new()
        .now_ms(NOW_MS)
        .metadata(metadata)
        .build()
        .unwrap()
}

fn face(embedding: Vec<f32>, liveness_score: f32) -> FaceObservation {
    FaceObservation {
        embedding,
        liveness_score,
        bbox: vec![10.0, 20.0, 100.0, 100.0],
        captured_at_ms: CAPTURED_AT_MS,
        injection_detected: None,
    }
}

fn good_face() -> FaceObservation {
    face(REFERENCE.to_vec(), 0.95)
}

/// A good face whose capture layer reported an injection verdict
/// (`Some(true)` = flagged, `Some(false)` = checked and clean).
fn face_with_injection(verdict: Option<bool>) -> FaceObservation {
    let mut face = good_face();
    face.injection_detected = verdict;
    face
}

fn config(reference: &[f32]) -> CvProviderConfig {
    CvProviderConfig {
        reference_embedding: reference.to_vec(),
        ..CvProviderConfig::default()
    }
}

fn good_config() -> CvProviderConfig {
    config(&REFERENCE)
}

fn vps_config() -> CvProviderConfig {
    CvProviderConfig {
        allowed_position: Some((10.0, 20.0, 30.0)),
        position_radius_m: Some(2.5),
        ..good_config()
    }
}

fn localization(position: [f64; 3]) -> VisualLocalization {
    VisualLocalization {
        position: position.to_vec(),
        orientation_quat: vec![0.0, 0.0, 0.0, 1.0],
        confidence: 0.95,
    }
}

fn provider_with(source: Arc<MockCvSource>, config: CvProviderConfig) -> CvPresenceProvider {
    CvPresenceProvider::new(source)
        .with_config(config)
        .with_now_ms(NOW_MS)
}

/// Build a provider whose mock source captures `face` and has no VPS reply.
fn provider_for(
    face: FaceObservation,
    config: CvProviderConfig,
) -> (CvPresenceProvider, Arc<MockCvSource>) {
    let source = Arc::new(MockCvSource::with_face(face));
    (provider_with(source.clone(), config), source)
}

fn raw(evidence: &PresenceEvidence) -> &BTreeMap<String, Value> {
    evidence
        .raw
        .as_ref()
        .expect("evidence must carry raw diagnostics")
}

fn raw_reason(evidence: &PresenceEvidence) -> &str {
    raw(evidence)
        .get("reason")
        .and_then(Value::as_str)
        .expect("rejected evidence must carry raw[\"reason\"]")
}

fn assert_confidence(evidence: &PresenceEvidence, expected: f64) {
    assert_eq!(evidence.confidence, expected);
    assert!(evidence.confidence.is_finite());
    assert!((0.0..=1.0).contains(&evidence.confidence));
}

// ---------------------------------------------------------------------------
// Contract: id, availability, permissions, registry, thread-safety
// ---------------------------------------------------------------------------

#[test]
fn provider_id_is_cv() {
    let provider = provider_with(
        Arc::new(MockCvSource::with_face(good_face())),
        good_config(),
    );
    assert_eq!(provider.id(), "cv");
}

#[test]
fn availability_and_permissions_are_delegated_to_the_source() {
    let availability = AvailabilityReport::unavailable("camera unavailable");
    let permissions = PermissionReport {
        granted: false,
        missing: vec!["camera".to_string()],
        permanently_denied: true,
    };
    let source = Arc::new(MockCvSource {
        availability: availability.clone(),
        permissions: permissions.clone(),
        ..MockCvSource::default()
    });
    let provider = CvPresenceProvider::new(source);

    assert_eq!(provider.check_availability(), availability);
    assert_eq!(provider.request_permissions(), permissions);

    // The default source reports available + granted; the provider mirrors it.
    let available = provider_with(
        Arc::new(MockCvSource::with_face(good_face())),
        good_config(),
    );
    assert_eq!(
        available.check_availability(),
        AvailabilityReport::available()
    );
    assert_eq!(available.request_permissions(), PermissionReport::granted());
}

#[test]
fn registers_in_provider_registry_under_cv() {
    let (provider, _) = provider_for(good_face(), good_config());
    let mut registry = ProviderRegistry::new();
    registry.register(provider);

    assert!(registry.has("cv"));
    let evidence = registry
        .get("cv")
        .expect("cv provider registered")
        .verify(&challenge())
        .unwrap();
    assert_eq!(evidence.kind, EvidenceKind::Cv);
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
}

#[test]
fn provider_and_source_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CvPresenceProvider>();
    assert_send_sync::<MockCvSource>();
    assert_send_sync::<Arc<dyn CvSource>>();
}

// ---------------------------------------------------------------------------
// Face embedding match
// ---------------------------------------------------------------------------

#[test]
fn accepts_matching_embedding_and_binds_evidence_to_the_challenge() {
    let (provider, source) = provider_for(good_face(), good_config());
    let challenge = challenge();

    let evidence = provider.verify(&challenge).unwrap();

    assert_eq!(evidence.provider_id, "cv");
    assert_eq!(evidence.kind, EvidenceKind::Cv);
    assert_eq!(evidence.challenge_id, challenge.id);
    assert_eq!(evidence.nonce, challenge.nonce);
    // `collected_at` is the provider clock, not the capture timestamp.
    assert_eq!(evidence.collected_at, NOW_MS);
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().liveness_passed,
        Some(true)
    );
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().injection_detected,
        None,
        "no detector reported: the provider must not claim a clean pipeline"
    );
    assert!(
        evidence.confidence < 1.0,
        "the default cap stays below full proof"
    );

    let raw = raw(&evidence);
    assert!((raw["cosine_similarity"].as_f64().unwrap() - 1.0).abs() < 1e-12);
    assert_eq!(raw["liveness_score"].as_f64().unwrap(), f64::from(0.95_f32));
    assert_eq!(raw["captured_at_ms"].as_u64().unwrap(), CAPTURED_AT_MS);
    assert_eq!(raw["embedding_len"].as_u64().unwrap(), 3);
    assert!(
        raw["injection_detected"].is_null(),
        "an unreported injection verdict is audited as null, not false"
    );
    assert!(raw.get("reason").is_none());
    assert_eq!(raw["bbox"], Value::from(vec![10.0_f32, 20.0, 100.0, 100.0]));

    // VPS is not configured, so `localize_scene` must never be touched.
    assert!(source.calls().is_empty());
}

#[test]
fn accepts_embedding_above_similarity_threshold() {
    // 0.9^2 + 0.4358899^2 ~= 1.0, so the cosine with [1, 0, 0] is ~0.9, above
    // the default 0.8 threshold.
    let embedding = vec![0.9_f32, 0.435_889_9, 0.0];
    let expected = cosine_similarity(&embedding, &REFERENCE).unwrap();
    assert!(expected > 0.89 && expected < 0.91, "cosine was {expected}");

    let (provider, source) = provider_for(face(embedding, 0.95), good_config());
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert!(raw(&evidence)["cosine_similarity"].as_f64().unwrap() > 0.89);
    assert!(source.calls().is_empty());
}

#[test]
fn rejects_embedding_below_similarity_threshold() {
    // Orthogonal, opposite, and a 0.6-cosine embedding: all below the 0.8
    // default threshold.
    let below = [
        vec![0.0_f32, 1.0, 0.0],
        vec![-1.0_f32, 0.0, 0.0],
        vec![0.6_f32, 0.8, 0.0],
    ];
    for embedding in below {
        let similarity = cosine_similarity(&embedding, &REFERENCE).unwrap();
        assert!(similarity < 0.8, "test vector must be below threshold");

        let (provider, source) = provider_for(face(embedding, 0.95), good_config());
        let evidence = provider.verify(&challenge()).unwrap();

        assert_confidence(&evidence, 0.0);
        assert_eq!(raw_reason(&evidence), "cosine_below_threshold");
        assert!((raw(&evidence)["cosine_similarity"].as_f64().unwrap() - similarity).abs() < 1e-12);
        assert!(evidence.anti_spoof.is_none());
        assert!(
            source.calls().is_empty(),
            "a failed match must not trigger VPS"
        );
    }
}

#[test]
fn similarity_threshold_is_inclusive() {
    let embedding = vec![0.8_f32, 0.6, 0.0];
    let similarity = cosine_similarity(&embedding, &REFERENCE).unwrap();
    assert!(similarity > 0.79 && similarity < 0.81);

    // Similarity exactly at the threshold is accepted.
    let mut at_threshold = good_config();
    at_threshold.min_cosine_similarity = similarity;
    assert!(at_threshold.validate().is_ok());
    let (provider, _) = provider_for(face(embedding.clone(), 0.95), at_threshold);
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);

    // One micro-unit above the observed similarity rejects.
    let mut just_above = good_config();
    just_above.min_cosine_similarity = similarity + 1e-6;
    assert!(just_above.validate().is_ok());
    let (provider, _) = provider_for(face(embedding, 0.95), just_above);
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "cosine_below_threshold");
}

#[test]
fn works_with_high_dimensional_embeddings() {
    let mut reference = vec![0.0_f32; 128];
    reference[0] = 1.0;
    reference[64] = 0.25;

    // Close to the reference: cosine ~= 0.9999.
    let mut matching = reference.clone();
    matching[0] = 0.99;
    matching[1] = 0.1;
    let expected = cosine_similarity(&matching, &reference).unwrap();
    assert!(expected > 0.99, "cosine was {expected}");
    assert!(expected > DEFAULT_MIN_COSINE_SIMILARITY);

    let (provider, _) = provider_for(face(matching, 0.95), config(&reference));
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);

    // Far from the reference: cosine ~= 0.1.
    let mut far = vec![0.0_f32; 128];
    far[0] = 0.1;
    far[1] = 0.9;
    let expected = cosine_similarity(&far, &reference).unwrap();
    assert!(expected < DEFAULT_MIN_COSINE_SIMILARITY);

    let (provider, _) = provider_for(face(far, 0.95), config(&reference));
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "cosine_below_threshold");
}

// ---------------------------------------------------------------------------
// Liveness (PAD)
// ---------------------------------------------------------------------------

#[test]
fn rejects_low_liveness_and_flags_the_presentation_attack() {
    for liveness_score in [0.0_f32, 0.5, 0.79] {
        let (provider, source) =
            provider_for(face(REFERENCE.to_vec(), liveness_score), good_config());
        let evidence = provider.verify(&challenge()).unwrap();

        assert_confidence(&evidence, 0.0);
        assert_eq!(raw_reason(&evidence), "liveness_below_threshold");
        assert_eq!(
            raw(&evidence)["liveness_score"].as_f64().unwrap(),
            f64::from(liveness_score)
        );
        assert_eq!(
            raw(&evidence)["min_liveness_score"].as_f64().unwrap(),
            f64::from(DEFAULT_MIN_LIVENESS_SCORE)
        );
        let anti_spoof = evidence
            .anti_spoof
            .expect("a liveness failure must carry an anti-spoof signal");
        assert_eq!(anti_spoof.replay_detected, Some(true));
        assert_eq!(anti_spoof.liveness_passed, Some(false));
        assert_eq!(anti_spoof.injection_detected, None);
        assert_eq!(anti_spoof.mock_location_detected, None);
        assert_eq!(anti_spoof.velocity_anomaly, None);
        assert!(
            source.calls().is_empty(),
            "a failed liveness check must not trigger VPS"
        );
    }
}

#[test]
fn liveness_threshold_is_inclusive() {
    // Exactly at the default threshold is accepted.
    let (provider, _) = provider_for(
        face(REFERENCE.to_vec(), DEFAULT_MIN_LIVENESS_SCORE),
        good_config(),
    );
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().liveness_passed,
        Some(true)
    );

    // A configured threshold of 0.5: 0.5 passes, 0.499 fails.
    let mut config_05 = good_config();
    config_05.min_liveness_score = 0.5;

    let (provider, _) = provider_for(face(REFERENCE.to_vec(), 0.5), config_05.clone());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);

    let (provider, _) = provider_for(face(REFERENCE.to_vec(), 0.499), config_05);
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "liveness_below_threshold");
}

#[test]
fn rejects_non_finite_liveness() {
    for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let (provider, _) = provider_for(face(REFERENCE.to_vec(), bad), good_config());
        let evidence = provider.verify(&challenge()).unwrap();

        assert_confidence(&evidence, 0.0);
        assert_eq!(raw_reason(&evidence), "non_finite_liveness");
        assert!(evidence.anti_spoof.is_none());
    }
}

#[test]
fn rejects_stale_face_capture_as_replay() {
    let max_age = CvProviderConfig::default().max_capture_age_ms;
    let mut stale = good_face();
    stale.captured_at_ms = NOW_MS - max_age - 1;

    let (provider, _) = provider_for(stale, good_config());
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "stale_capture");
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));
}

#[test]
fn rejects_future_face_capture_as_replay() {
    let mut future = good_face();
    future.captured_at_ms = NOW_MS + 1;

    let (provider, _) = provider_for(future, good_config());
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "capture_from_future");
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));
}

#[test]
fn capture_at_max_age_boundary_is_accepted() {
    let max_age = CvProviderConfig::default().max_capture_age_ms;
    let mut boundary = good_face();
    boundary.captured_at_ms = NOW_MS - max_age;

    let (provider, _) = provider_for(boundary, good_config());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().liveness_passed,
        Some(true)
    );
}

// ---------------------------------------------------------------------------
// Digital injection (capture-pipeline integrity)
// ---------------------------------------------------------------------------

#[test]
fn accepts_capture_with_reported_clean_injection_verdict() {
    let (provider, _) = provider_for(face_with_injection(Some(false)), good_config());
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    let anti_spoof = evidence.anti_spoof.as_ref().unwrap();
    assert_eq!(anti_spoof.liveness_passed, Some(true));
    assert_eq!(
        anti_spoof.injection_detected,
        Some(false),
        "a reported clean verdict is passed through"
    );
    assert_eq!(raw(&evidence)["injection_detected"], Value::Bool(false));
    assert!(raw(&evidence).get("reason").is_none());
}

#[test]
fn rejects_injected_capture_fail_closed() {
    let (provider, source) = provider_for(face_with_injection(Some(true)), good_config());
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "injection_detected");
    assert_eq!(raw(&evidence)["injection_detected"], Value::Bool(true));
    // The injected capture is rejected before the face match is computed.
    assert!(raw(&evidence).get("cosine_similarity").is_none());
    let anti_spoof = evidence
        .anti_spoof
        .expect("an injected capture must carry anti-spoof signals");
    assert_eq!(anti_spoof.injection_detected, Some(true));
    assert_eq!(anti_spoof.liveness_passed, Some(false));
    assert_eq!(
        anti_spoof.replay_detected, None,
        "injection is a capture-pipeline attack, not a replayed presentation"
    );
    assert!(source.calls().is_empty());
}

#[test]
fn injection_rejection_precedes_liveness_match_and_vps() {
    // A matching face with high liveness and an in-bounds VPS fix would
    // otherwise be accepted; the injection verdict wins and VPS is not read.
    let source = Arc::new(
        MockCvSource::with_face(face_with_injection(Some(true)))
            .with_localization(localization([10.0, 20.0, 30.0])),
    );
    let provider = provider_with(source.clone(), vps_config());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "injection_detected");
    assert_eq!(evidence.anti_spoof.unwrap().injection_detected, Some(true));
    assert!(source.calls().is_empty());

    // Low liveness and an empty embedding are reported as injection too: a
    // tampered capture is the strongest, earliest reason.
    let mut low_liveness = face_with_injection(Some(true));
    low_liveness.liveness_score = 0.0;
    let (provider, _) = provider_for(low_liveness, good_config());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_eq!(raw_reason(&evidence), "injection_detected");
    assert_eq!(
        raw(&evidence)["liveness_score"].as_f64().unwrap(),
        0.0,
        "the observed score is still audited"
    );

    let mut empty = face_with_injection(Some(true));
    empty.embedding.clear();
    let (provider, _) = provider_for(empty, good_config());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_eq!(raw_reason(&evidence), "injection_detected");
    assert_eq!(raw(&evidence)["embedding_len"].as_u64().unwrap(), 0);
}

#[test]
fn require_injection_check_rejects_unreported_verdict() {
    let strict = CvProviderConfig {
        require_injection_check: true,
        ..good_config()
    };
    assert!(strict.validate().is_ok());
    assert!(strict.sanitized().require_injection_check);

    let (provider, source) = provider_for(good_face(), strict);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "injection_check_missing");
    assert!(raw(&evidence)["injection_detected"].is_null());
    let anti_spoof = evidence
        .anti_spoof
        .expect("a missing required injection verdict must be flagged");
    assert_eq!(anti_spoof.injection_detected, None);
    assert_eq!(anti_spoof.liveness_passed, Some(false));
    assert!(source.calls().is_empty());
}

#[test]
fn require_injection_check_accepts_reported_clean_and_rejects_detected() {
    let strict = CvProviderConfig {
        require_injection_check: true,
        ..good_config()
    };

    let (provider, _) = provider_for(face_with_injection(Some(false)), strict.clone());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    let anti_spoof = evidence.anti_spoof.as_ref().unwrap();
    assert_eq!(anti_spoof.liveness_passed, Some(true));
    assert_eq!(anti_spoof.injection_detected, Some(false));

    let (provider, _) = provider_for(face_with_injection(Some(true)), strict);
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "injection_detected");
    assert_eq!(evidence.anti_spoof.unwrap().injection_detected, Some(true));
}

#[test]
fn injection_check_is_opt_in_by_default() {
    // The default config does not require an injection verdict, so a source
    // that never reports one still accepts — but never claims a clean verdict.
    assert!(!CvProviderConfig::default().require_injection_check);
    let (provider, _) = provider_for(good_face(), good_config());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().injection_detected,
        None
    );
    assert!(raw(&evidence)["injection_detected"].is_null());
}

// ---------------------------------------------------------------------------
// Structural sanity: enrollment, empty / mismatched / non-finite embeddings
// ---------------------------------------------------------------------------

#[test]
fn rejects_empty_embedding() {
    let (provider, _) = provider_for(face(Vec::new(), 0.95), good_config());
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "empty_embedding");
    assert_eq!(raw(&evidence)["embedding_len"].as_u64().unwrap(), 0);
    assert!(raw(&evidence).get("cosine_similarity").is_none());
}

#[test]
fn rejects_mismatched_embedding_length() {
    // Probe longer than the reference.
    let (provider, _) = provider_for(face(vec![1.0, 0.0, 0.0, 0.0], 0.95), good_config());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "embedding_length_mismatch");
    assert_eq!(raw(&evidence)["embedding_len"].as_u64().unwrap(), 4);

    // Reference longer than the probe.
    let (provider, _) = provider_for(face(vec![1.0, 0.0], 0.95), config(&[1.0, 0.0, 0.0]));
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "embedding_length_mismatch");
    assert!(raw(&evidence).get("cosine_similarity").is_none());
}

#[test]
fn rejects_non_finite_embedding() {
    for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let (provider, _) = provider_for(face(vec![1.0, bad, 0.0], 0.95), good_config());
        let evidence = provider.verify(&challenge()).unwrap();

        assert_confidence(&evidence, 0.0);
        assert_eq!(raw_reason(&evidence), "non_finite_embedding");
        assert!(raw(&evidence).get("cosine_similarity").is_none());
    }
}

#[test]
fn rejects_zero_norm_embedding_even_with_the_most_permissive_threshold() {
    let mut permissive = good_config();
    permissive.min_cosine_similarity = -1.0;
    assert!(permissive.validate().is_ok());

    let (provider, _) = provider_for(face(vec![0.0, 0.0, 0.0], 0.95), permissive);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "embedding_not_comparable");
    assert!(raw(&evidence).get("cosine_similarity").is_none());
}

#[test]
fn default_config_is_unconfigured_and_rejects_everything_fail_closed() {
    let default = CvProviderConfig::default();
    assert!(default.reference_embedding.is_empty());
    assert_eq!(default.min_cosine_similarity, DEFAULT_MIN_COSINE_SIMILARITY);
    assert_eq!(default.min_liveness_score, DEFAULT_MIN_LIVENESS_SCORE);
    assert_eq!(default.base_confidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(default.allowed_position, None);
    assert_eq!(default.position_radius_m, None);
    assert!(
        default.validate().is_err(),
        "an empty enrollment reference cannot be a valid config"
    );

    let (provider, source) = provider_for(good_face(), CvProviderConfig::default());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "reference_embedding_unconfigured");
    assert!(source.calls().is_empty());
}

#[test]
fn invalid_reference_is_cleared_and_rejects_fail_closed() {
    let invalid_references = [
        vec![1.0_f32, f32::NAN, 0.0],
        vec![1.0_f32, f32::INFINITY, 0.0],
        vec![0.0_f32, 0.0, 0.0],
        Vec::new(),
    ];
    for reference in invalid_references {
        let bad = CvProviderConfig {
            reference_embedding: reference.clone(),
            ..CvProviderConfig::default()
        };
        assert!(
            bad.validate().is_err(),
            "reference {reference:?} should be invalid"
        );
        assert!(
            bad.sanitized().reference_embedding.is_empty(),
            "an invalid reference must be cleared, not invented"
        );

        let (provider, _) = provider_for(good_face(), bad);
        let evidence = provider.verify(&challenge()).unwrap();
        assert_confidence(&evidence, 0.0);
        assert_eq!(raw_reason(&evidence), "reference_embedding_unconfigured");
    }
}

// ---------------------------------------------------------------------------
// Optional VPS
// ---------------------------------------------------------------------------

#[test]
fn vps_within_bounds_is_accepted() {
    let source = Arc::new(
        MockCvSource::with_face(good_face()).with_localization(localization([11.0, 20.0, 30.5])),
    );
    let provider = provider_with(source.clone(), vps_config());
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(source.calls(), vec![DEFAULT_MAP_ID.to_string()]);

    let raw = raw(&evidence);
    let distance = raw["vps_distance_m"].as_f64().unwrap();
    assert!((distance - 1.118_033_988_749_895).abs() < 1e-9);
    assert_eq!(raw["vps_position"], Value::from(vec![11.0, 20.0, 30.5]));
    assert_eq!(
        raw["vps_orientation_quat"],
        Value::from(vec![0.0, 0.0, 0.0, 1.0])
    );
    assert_eq!(raw["vps_map_id"], DEFAULT_MAP_ID);
    assert_eq!(raw["vps_confidence"].as_f64().unwrap(), f64::from(0.95_f32));
    assert!(raw.get("reason").is_none());
}

#[test]
fn vps_outside_bounds_is_rejected() {
    // 3 m from the allowed point, radius 2.5 m.
    let source = Arc::new(
        MockCvSource::with_face(good_face()).with_localization(localization([13.0, 20.0, 30.0])),
    );
    let provider = provider_with(source.clone(), vps_config());
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "vps_position_out_of_bounds");
    assert_eq!(raw(&evidence)["vps_distance_m"].as_f64().unwrap(), 3.0);
    assert_eq!(
        raw(&evidence)["vps_position"],
        Value::from(vec![13.0, 20.0, 30.0])
    );
    // The localization was requested, so the VPS sensor path was exercised.
    assert_eq!(source.calls(), vec![DEFAULT_MAP_ID.to_string()]);
}

#[test]
fn vps_radius_boundary_is_inclusive() {
    let on_boundary = CvProviderConfig {
        allowed_position: Some((0.0, 0.0, 0.0)),
        position_radius_m: Some(5.0),
        ..good_config()
    };

    // The 3-4-5 triangle puts the position exactly 5.0 m from the allowed point.
    let source = Arc::new(
        MockCvSource::with_face(good_face()).with_localization(localization([3.0, 4.0, 0.0])),
    );
    let provider = provider_with(source, on_boundary.clone());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(raw(&evidence)["vps_distance_m"].as_f64().unwrap(), 5.0);

    // Just outside the radius is rejected.
    let source = Arc::new(
        MockCvSource::with_face(good_face()).with_localization(localization([3.0, 4.0, 0.001])),
    );
    let provider = provider_with(source, on_boundary);
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "vps_position_out_of_bounds");
    assert!(raw(&evidence)["vps_distance_m"].as_f64().unwrap() > 5.0);
}

#[test]
fn vps_invalid_position_is_rejected() {
    let invalid_positions = [
        Vec::new(),
        vec![10.0, 20.0],
        vec![10.0, 20.0, 30.0, 40.0],
        vec![10.0, f64::NAN, 30.0],
        vec![10.0, 20.0, f64::INFINITY],
        vec![f64::NEG_INFINITY, 20.0, 30.0],
    ];
    for position in invalid_positions {
        let source = Arc::new(MockCvSource::with_face(good_face()).with_localization(
            VisualLocalization {
                position: position.clone(),
                orientation_quat: vec![0.0, 0.0, 0.0, 1.0],
                confidence: 0.95,
            },
        ));
        let provider = provider_with(source.clone(), vps_config());
        let evidence = provider.verify(&challenge()).unwrap();

        assert_confidence(&evidence, 0.0);
        assert_eq!(
            raw_reason(&evidence),
            "vps_position_invalid",
            "position {position:?} should be rejected as invalid"
        );
        assert!(raw(&evidence)["vps_distance_m"].is_null());
        assert_eq!(source.calls(), vec![DEFAULT_MAP_ID.to_string()]);
    }
}

#[test]
fn vps_is_skipped_and_localize_scene_is_not_called_when_not_configured() {
    // The mock has no localization reply, so any call would surface as an
    // operational error. Face-only config must not call it.
    let source = Arc::new(MockCvSource::with_face(good_face()));
    let provider = provider_with(source.clone(), good_config());
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert!(source.calls().is_empty());
    assert!(raw(&evidence).get("vps_map_id").is_none());
    assert!(raw(&evidence).get("vps_distance_m").is_none());

    // Even when the source *could* localize, an unconfigured provider ignores it.
    let source =
        Arc::new(MockCvSource::with_face(good_face()).with_localization(localization([999.0; 3])));
    let provider = provider_with(source.clone(), good_config());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert!(source.calls().is_empty());
}

#[test]
fn vps_source_failure_is_an_operational_error() {
    let source = Arc::new(
        MockCvSource::with_face(good_face()).with_localization_error("vps backend unavailable"),
    );
    let provider = provider_with(source.clone(), vps_config());

    let error = provider.verify(&challenge()).unwrap_err();
    match error {
        Error::Provider(provider_id, message) => {
            assert_eq!(provider_id, "cv");
            assert!(
                message.contains("vps backend unavailable"),
                "unexpected message: {message}"
            );
        }
        other => panic!("expected Error::Provider, got {other:?}"),
    }
    assert_eq!(source.calls(), vec![DEFAULT_MAP_ID.to_string()]);
}

#[test]
fn vps_uses_map_id_from_challenge_metadata() {
    let source = Arc::new(
        MockCvSource::with_face(good_face()).with_localization(localization([10.0, 20.0, 30.0])),
    );
    let provider = provider_with(source.clone(), vps_config());

    let challenge = challenge_with_map_id(Value::String("campus/building-a/floor-2".to_string()));
    let evidence = provider.verify(&challenge).unwrap();

    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(
        source.calls(),
        vec!["campus/building-a/floor-2".to_string()]
    );
    assert_eq!(raw(&evidence)["vps_map_id"], "campus/building-a/floor-2");
}

#[test]
fn with_map_id_overrides_metadata_and_default() {
    let source = Arc::new(
        MockCvSource::with_face(good_face()).with_localization(localization([10.0, 20.0, 30.0])),
    );
    let provider = provider_with(source.clone(), vps_config()).with_map_id("warehouse-3");

    // The explicit map id wins even when the challenge carries metadata.
    let challenge = challenge_with_map_id(Value::String("campus/floor-2".to_string()));
    let evidence = provider.verify(&challenge).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(source.calls(), vec!["warehouse-3".to_string()]);
    assert_eq!(raw(&evidence)["vps_map_id"], "warehouse-3");

    // A blank override is ignored, restoring the metadata / default fallback.
    let source = Arc::new(
        MockCvSource::with_face(good_face()).with_localization(localization([10.0, 20.0, 30.0])),
    );
    let provider = provider_with(source.clone(), vps_config()).with_map_id("   ");
    let challenge = challenge_with_map_id(Value::String("campus/floor-2".to_string()));
    let evidence = provider.verify(&challenge).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(source.calls(), vec!["campus/floor-2".to_string()]);
}

#[test]
fn vps_falls_back_to_default_map_id_for_blank_or_non_string_metadata() {
    for map_id in [
        Value::String("   ".to_string()),
        Value::from(42),
        Value::Null,
    ] {
        let source = Arc::new(
            MockCvSource::with_face(good_face())
                .with_localization(localization([10.0, 20.0, 30.0])),
        );
        let provider = provider_with(source.clone(), vps_config());
        let challenge = challenge_with_map_id(map_id);

        let evidence = provider.verify(&challenge).unwrap();

        assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
        assert_eq!(source.calls(), vec![DEFAULT_MAP_ID.to_string()]);
    }
}

#[test]
fn malformed_vps_configuration_fails_closed_without_calling_localize_scene() {
    let malformed = [
        // Position without a radius.
        CvProviderConfig {
            allowed_position: Some((10.0, 20.0, 30.0)),
            position_radius_m: None,
            ..good_config()
        },
        // Radius without a position.
        CvProviderConfig {
            allowed_position: None,
            position_radius_m: Some(2.5),
            ..good_config()
        },
        // Non-finite position components.
        CvProviderConfig {
            allowed_position: Some((f64::NAN, 20.0, 30.0)),
            position_radius_m: Some(2.5),
            ..good_config()
        },
        CvProviderConfig {
            allowed_position: Some((10.0, f64::INFINITY, 30.0)),
            position_radius_m: Some(2.5),
            ..good_config()
        },
        // Non-positive or non-finite radius.
        CvProviderConfig {
            allowed_position: Some((10.0, 20.0, 30.0)),
            position_radius_m: Some(0.0),
            ..good_config()
        },
        CvProviderConfig {
            allowed_position: Some((10.0, 20.0, 30.0)),
            position_radius_m: Some(-2.5),
            ..good_config()
        },
        CvProviderConfig {
            allowed_position: Some((10.0, 20.0, 30.0)),
            position_radius_m: Some(f64::NAN),
            ..good_config()
        },
        // Both halves invalid: VPS intent must still keep the check enabled.
        CvProviderConfig {
            allowed_position: Some((f64::NAN, f64::NAN, f64::NAN)),
            position_radius_m: Some(f64::NAN),
            ..good_config()
        },
    ];

    for bad in malformed {
        assert!(bad.validate().is_err(), "config should be invalid: {bad:?}");

        let source = Arc::new(
            MockCvSource::with_face(good_face())
                .with_localization(localization([10.0, 20.0, 30.0])),
        );
        let provider = provider_with(source.clone(), bad);
        let evidence = provider.verify(&challenge()).unwrap();

        assert_confidence(&evidence, 0.0);
        assert_eq!(raw_reason(&evidence), "vps_misconfigured");
        assert!(
            source.calls().is_empty(),
            "a malformed VPS config must fail closed before touching the VPS source"
        );
        assert!(raw(&evidence).get("vps_distance_m").is_none());
    }
}

#[test]
fn vps_positional_bound_is_authoritative_over_informational_confidence() {
    // Out of bounds despite a high localization confidence: still rejected.
    let mut confident_but_far = localization([13.0, 20.0, 30.0]);
    confident_but_far.confidence = 1.0;
    let source =
        Arc::new(MockCvSource::with_face(good_face()).with_localization(confident_but_far));
    let provider = provider_with(source, vps_config());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, 0.0);
    assert_eq!(raw_reason(&evidence), "vps_position_out_of_bounds");

    // In bounds with a zero localization confidence: the bound decides.
    let mut unconfident_but_near = localization([10.0, 20.0, 30.0]);
    unconfident_but_near.confidence = 0.0;
    let source =
        Arc::new(MockCvSource::with_face(good_face()).with_localization(unconfident_but_near));
    let provider = provider_with(source, vps_config());
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(raw(&evidence)["vps_confidence"].as_f64().unwrap(), 0.0);
}

// ---------------------------------------------------------------------------
// Operational failures (capture / clock) are Err, never positive evidence
// ---------------------------------------------------------------------------

#[test]
fn capture_failure_propagates_as_an_operational_error() {
    let source = Arc::new(MockCvSource::with_face_error("camera permission revoked"));
    let provider = provider_with(source, good_config());

    let error = provider.verify(&challenge()).unwrap_err();
    match error {
        Error::Provider(provider_id, message) => {
            assert_eq!(provider_id, "cv");
            assert!(
                message.contains("camera permission revoked"),
                "unexpected message: {message}"
            );
        }
        other => panic!("expected Error::Provider, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Config validation & sanitization
// ---------------------------------------------------------------------------

#[test]
fn valid_configs_pass_validation() {
    assert!(good_config().validate().is_ok());
    assert!(vps_config().validate().is_ok());

    let extremes = CvProviderConfig {
        reference_embedding: vec![2.0_f32, -1.0, 0.5],
        min_cosine_similarity: -1.0,
        min_liveness_score: 0.0,
        allowed_position: Some((0.0, 0.0, 0.0)),
        position_radius_m: Some(0.001),
        max_capture_age_ms: 1,
        base_confidence: 0.0,
        require_injection_check: false,
    };
    assert!(extremes.validate().is_ok());

    let upper = CvProviderConfig {
        reference_embedding: vec![1.0_f32],
        min_cosine_similarity: 1.0,
        min_liveness_score: 1.0,
        allowed_position: None,
        position_radius_m: None,
        max_capture_age_ms: u64::MAX,
        base_confidence: 1.0,
        require_injection_check: true,
    };
    assert!(upper.validate().is_ok());
}

#[test]
fn validate_rejects_invalid_reference_embeddings() {
    let empty = config(&[]);
    let error = empty.validate().unwrap_err();
    assert!(error.contains("reference_embedding"), "message: {error}");

    for reference in [
        vec![1.0_f32, f32::NAN, 0.0],
        vec![1.0_f32, f32::INFINITY, 0.0],
        vec![1.0_f32, f32::NEG_INFINITY, 0.0],
    ] {
        let error = config(&reference).validate().unwrap_err();
        assert!(error.contains("finite"), "message: {error}");
    }

    for zero_norm in [vec![0.0_f32, 0.0, 0.0], vec![0.0_f32], vec![-0.0_f32]] {
        let error = config(&zero_norm).validate().unwrap_err();
        assert!(error.contains("non-zero norm"), "message: {error}");
    }
}

#[test]
fn validate_rejects_invalid_thresholds_and_confidence() {
    let base = good_config();

    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1.01, -1.01] {
        let mut c = base.clone();
        c.min_cosine_similarity = bad;
        let error = c.validate().unwrap_err();
        assert!(
            error.contains("min_cosine_similarity"),
            "bad value {bad}, message: {error}"
        );
    }

    for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 1.01, -0.01] {
        let mut c = base.clone();
        c.min_liveness_score = bad;
        let error = c.validate().unwrap_err();
        assert!(
            error.contains("min_liveness_score"),
            "bad value {bad}, message: {error}"
        );
    }

    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1.01, -0.01] {
        let mut c = base.clone();
        c.base_confidence = bad;
        let error = c.validate().unwrap_err();
        assert!(
            error.contains("base_confidence"),
            "bad value {bad}, message: {error}"
        );
    }
}

#[test]
fn validate_rejects_invalid_vps_configuration() {
    let base = good_config();

    // Half-configured bounds.
    let error = CvProviderConfig {
        allowed_position: Some((1.0, 2.0, 3.0)),
        ..base.clone()
    }
    .validate()
    .unwrap_err();
    assert!(error.contains("position_radius_m"), "message: {error}");

    let error = CvProviderConfig {
        position_radius_m: Some(2.0),
        ..base.clone()
    }
    .validate()
    .unwrap_err();
    assert!(error.contains("allowed_position"), "message: {error}");

    // Non-finite allowed position.
    for bad in [
        (f64::NAN, 1.0, 2.0),
        (1.0, f64::INFINITY, 2.0),
        (1.0, 2.0, f64::NEG_INFINITY),
    ] {
        let error = CvProviderConfig {
            allowed_position: Some(bad),
            position_radius_m: Some(2.0),
            ..base.clone()
        }
        .validate()
        .unwrap_err();
        assert!(error.contains("allowed_position"), "message: {error}");
    }

    // Non-positive / non-finite radius.
    for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        let error = CvProviderConfig {
            allowed_position: Some((1.0, 2.0, 3.0)),
            position_radius_m: Some(bad),
            ..base.clone()
        }
        .validate()
        .unwrap_err();
        assert!(
            error.contains("position_radius_m"),
            "bad radius {bad}, message: {error}"
        );
    }
}

#[test]
fn validate_rejects_zero_capture_age() {
    let mut config = good_config();
    config.max_capture_age_ms = 0;
    assert!(config.validate().is_err());

    // A zero age bound is sanitized back to the default, not to a stale-open value.
    assert_eq!(
        config.sanitized().max_capture_age_ms,
        CvProviderConfig::default().max_capture_age_ms
    );
}

#[test]
fn sanitized_keeps_confidence_finite_for_invalid_scalars() {
    let config = CvProviderConfig {
        min_cosine_similarity: f64::NAN,
        min_liveness_score: f32::NAN,
        base_confidence: f64::NAN,
        ..good_config()
    };
    let sanitized = config.sanitized();
    assert_eq!(
        sanitized.min_cosine_similarity,
        DEFAULT_MIN_COSINE_SIMILARITY
    );
    assert_eq!(sanitized.min_liveness_score, DEFAULT_MIN_LIVENESS_SCORE);
    assert_eq!(sanitized.base_confidence, DEFAULT_BASE_CONFIDENCE);

    let (provider, _) = provider_for(good_face(), config);
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
}

#[test]
fn sanitized_falls_back_to_defaults_instead_of_clamping_invalid_scalars() {
    let config = CvProviderConfig {
        min_cosine_similarity: 1.5,
        min_liveness_score: 2.0,
        base_confidence: 5.0,
        ..good_config()
    };
    let sanitized = config.sanitized();

    // A typo must not silently raise the confidence ceiling to 1.0 or lower a
    // threshold to a boundary value.
    assert_eq!(
        sanitized.min_cosine_similarity,
        DEFAULT_MIN_COSINE_SIMILARITY
    );
    assert_eq!(sanitized.min_liveness_score, DEFAULT_MIN_LIVENESS_SCORE);
    assert_eq!(sanitized.base_confidence, DEFAULT_BASE_CONFIDENCE);
    assert!(sanitized.base_confidence < 1.0);

    // The sanitized provider still accepts a clean observation at the default cap.
    let (provider, _) = provider_for(good_face(), config);
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
}

#[test]
fn sanitized_preserves_valid_fields_and_vps_intent() {
    // A valid config is unchanged.
    let valid = vps_config();
    assert_eq!(valid.sanitized(), valid);

    // A valid enrollment reference is preserved verbatim.
    let valid_ref = config(&[0.25_f32, 0.5, -0.75]);
    assert_eq!(
        valid_ref.sanitized().reference_embedding,
        vec![0.25, 0.5, -0.75]
    );

    // VPS requested with only one half stays enabled (the missing half is left
    // for `verify` to reject fail-closed).
    let half_position = CvProviderConfig {
        allowed_position: Some((1.0, 2.0, 3.0)),
        position_radius_m: None,
        ..good_config()
    }
    .sanitized();
    assert!(half_position.allowed_position.is_some());
    assert!(half_position.position_radius_m.is_none());

    let half_radius = CvProviderConfig {
        allowed_position: None,
        position_radius_m: Some(2.0),
        ..good_config()
    }
    .sanitized();
    assert!(
        half_radius.allowed_position.is_some(),
        "radius-only config must stay enabled with a fail-closed sentinel"
    );
    assert_eq!(half_radius.position_radius_m, Some(2.0));

    // No VPS intent: both stay None.
    let none = good_config().sanitized();
    assert_eq!(none.allowed_position, None);
    assert_eq!(none.position_radius_m, None);
}

// ---------------------------------------------------------------------------
// Pure cosine similarity helper
// ---------------------------------------------------------------------------

#[test]
fn cosine_similarity_math() {
    // Identical and opposite vectors.
    assert!((cosine_similarity(&[1.0, 0.0], &[1.0, 0.0]).unwrap() - 1.0).abs() < 1e-12);
    assert!((cosine_similarity(&[1.0, 0.0], &[-1.0, 0.0]).unwrap() + 1.0).abs() < 1e-12);
    // Orthogonal vectors.
    assert!(cosine_similarity(&[1.0, 0.0], &[0.0, 1.0]).unwrap().abs() < 1e-12);
    // Positive scale invariance.
    assert!((cosine_similarity(&[3.0, 4.0], &[0.6, 0.8]).unwrap() - 1.0).abs() < 1e-6);
    assert!((cosine_similarity(&[2.0, 0.0], &[1.0, 0.0]).unwrap() - 1.0).abs() < 1e-12);
    // A known 0.8 cosine (the default threshold).
    let similarity = cosine_similarity(&[0.8_f32, 0.6, 0.0], &[1.0_f32, 0.0, 0.0]).unwrap();
    assert!((similarity - 0.8).abs() < 1e-6, "cosine was {similarity}");
    // Symmetry.
    let a = [1.0_f32, 2.0, 3.0];
    let b = [4.0_f32, -5.0, 6.0];
    assert_eq!(cosine_similarity(&a, &b), cosine_similarity(&b, &a));
    // The result is always within [-1, 1].
    for pair in [([1.0_f32, 1.0], [1.0_f32, 1.0]), ([1.0, -1.0], [-1.0, 1.0])] {
        let value = cosine_similarity(&pair.0, &pair.1).unwrap();
        assert!((-1.0..=1.0).contains(&value));
    }
}

#[test]
fn cosine_similarity_is_exactly_one_and_minus_one_for_collinear_vectors() {
    // `sqrt(norm_a) * sqrt(norm_b)` rounds to one ulp off the norm for some
    // vectors (e.g. [1.0, 1.0]), so exact collinearity needs an explicit
    // shortcut; otherwise a threshold of 1.0 would reject an identical probe.
    for vector in [
        vec![1.0_f32, 1.0],
        vec![0.1_f32, 0.2, 0.3],
        vec![0.8_f32, 0.6, 0.0],
        vec![-2.5_f32, 3.5, 0.25, 7.0],
        vec![0.0_f32, -0.0, 1.0],
    ] {
        assert_eq!(
            cosine_similarity(&vector, &vector),
            Some(1.0),
            "identical {vector:?}"
        );
        let opposite: Vec<f32> = vector.iter().map(|x| -*x).collect();
        assert_eq!(
            cosine_similarity(&vector, &opposite),
            Some(-1.0),
            "opposite of {vector:?}"
        );
    }
}

#[test]
fn similarity_threshold_of_one_accepts_an_identical_embedding() {
    let reference = vec![0.1_f32, 0.2, 0.3];
    let mut strictest = config(&reference);
    strictest.min_cosine_similarity = 1.0;
    assert!(strictest.validate().is_ok());

    let (provider, _) = provider_for(face(reference.clone(), 0.95), strictest);
    let evidence = provider.verify(&challenge()).unwrap();

    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(raw(&evidence)["cosine_similarity"].as_f64().unwrap(), 1.0);

    // A scalar multiple of the reference is the same direction; its cosine is
    // ~1.0 and must also pass the strictest threshold.
    let scaled: Vec<f32> = reference.iter().map(|x| x * 2.0).collect();
    let mut strictest = config(&reference);
    strictest.min_cosine_similarity = 1.0;
    let (provider, _) = provider_for(face(scaled, 0.95), strictest);
    let evidence = provider.verify(&challenge()).unwrap();
    assert_confidence(&evidence, DEFAULT_BASE_CONFIDENCE);
}

#[test]
fn cosine_similarity_is_none_for_unusable_vectors() {
    // Empty.
    assert_eq!(cosine_similarity(&[], &[]), None);
    assert_eq!(cosine_similarity(&[1.0], &[]), None);
    // Mismatched lengths.
    assert_eq!(cosine_similarity(&[1.0, 0.0], &[1.0]), None);
    assert_eq!(cosine_similarity(&[1.0], &[1.0, 0.0]), None);
    // Zero norm on either side: the cosine is undefined (0/0), not 0 or 1.
    assert_eq!(cosine_similarity(&[0.0, 0.0], &[1.0, 0.0]), None);
    assert_eq!(cosine_similarity(&[1.0, 0.0], &[0.0, 0.0]), None);
    assert_eq!(cosine_similarity(&[0.0, 0.0], &[0.0, 0.0]), None);
    // Non-finite components on either side.
    assert_eq!(cosine_similarity(&[1.0, f32::NAN], &[1.0, 0.0]), None);
    assert_eq!(cosine_similarity(&[1.0, 0.0], &[f32::NAN, 0.0]), None);
    assert_eq!(cosine_similarity(&[1.0, f32::INFINITY], &[1.0, 0.0]), None);
    assert_eq!(
        cosine_similarity(&[1.0, 0.0], &[f32::NEG_INFINITY, 0.0]),
        None
    );
}
