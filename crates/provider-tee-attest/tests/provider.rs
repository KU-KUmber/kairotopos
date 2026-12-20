use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use kairotopos_core::challenge::{ChallengeBuilder, ALLOWED_CLOCK_SKEW_MS};
use kairotopos_core::policy::{Policy, PolicyEngine, Rule};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceDecision, PresenceEvidence};
use kairotopos_core::{Error, Result};
use kairotopos_provider_tee_attest::{
    AttestPlatform, AttestationResult, TeeAttestPresenceProvider, TeeAttestProvider,
    TeeAttestProviderConfig, TeeAttestSource, DEFAULT_BASE_CONFIDENCE,
    DEFAULT_MAX_ATTESTATION_AGE_MS, MAX_ASSERTION_BYTES, MAX_BASE_CONFIDENCE, PROVIDER_ID,
};

const NOW_MS: u64 = 1_000_000;
const KEY_ID: &str = "attest-key-1";
const ASSERTION: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];
/// Base64url (no padding) encoding of `ASSERTION`; contains `-`, not `+`, which
/// proves the raw payload uses the URL-safe alphabet.
const ASSERTION_B64: &str = "3q2-7w";

/// Configurable mock of the native attestation source.
struct MockTeeAttestSource {
    result: Mutex<AttestationResult>,
    fail: bool,
    availability: AvailabilityReport,
    permissions: PermissionReport,
    seen_nonces: Mutex<Vec<Vec<u8>>>,
}

impl MockTeeAttestSource {
    fn new(result: AttestationResult) -> Self {
        Self {
            result: Mutex::new(result),
            fail: false,
            availability: AvailabilityReport::available(),
            permissions: PermissionReport::granted(),
            seen_nonces: Mutex::new(Vec::new()),
        }
    }

    fn failing() -> Self {
        let mut source = Self::new(sample_result(b"irrelevant"));
        source.fail = true;
        source
    }

    fn seen_nonces(&self) -> Vec<Vec<u8>> {
        self.seen_nonces.lock().unwrap().clone()
    }
}

impl TeeAttestSource for MockTeeAttestSource {
    fn check_availability(&self) -> AvailabilityReport {
        self.availability.clone()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.permissions.clone()
    }

    fn attest(&self, nonce: Vec<u8>) -> Result<AttestationResult> {
        self.seen_nonces.lock().unwrap().push(nonce);
        if self.fail {
            return Err(Error::Provider(
                PROVIDER_ID.to_string(),
                "attestation service unavailable".to_string(),
            ));
        }
        Ok(self.result.lock().unwrap().clone())
    }
}

fn challenge(now_ms: u64) -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(now_ms).build().unwrap()
}

fn sample_result(nonce: &[u8]) -> AttestationResult {
    AttestationResult {
        platform: AttestPlatform::AppleAppAttest,
        key_id: KEY_ID.to_string(),
        nonce: nonce.to_vec(),
        assertion: ASSERTION.to_vec(),
        t_ms: NOW_MS,
    }
}

/// A result bound to `challenge` and dated `t_ms`.
fn valid_result(challenge: &PresenceChallenge, t_ms: u64) -> AttestationResult {
    let mut result = sample_result(challenge.nonce.as_bytes());
    result.t_ms = t_ms;
    result
}

fn provider(source: &Arc<MockTeeAttestSource>, now_ms: u64) -> TeeAttestProvider {
    TeeAttestProvider::new(source.clone()).with_now_ms(now_ms)
}

fn config_provider(
    source: &Arc<MockTeeAttestSource>,
    now_ms: u64,
    config: TeeAttestProviderConfig,
) -> TeeAttestProvider {
    TeeAttestProvider::new(source.clone())
        .with_config(config)
        .with_now_ms(now_ms)
}

fn raw_str<'a>(evidence: &'a PresenceEvidence, key: &str) -> Option<&'a str> {
    evidence.raw.as_ref()?.get(key)?.as_str()
}

fn raw_u64(evidence: &PresenceEvidence, key: &str) -> Option<u64> {
    evidence.raw.as_ref()?.get(key)?.as_u64()
}

#[test]
fn matching_nonce_is_accepted_with_expected_evidence() {
    let ch = challenge(NOW_MS);
    let source = Arc::new(MockTeeAttestSource::new(valid_result(&ch, NOW_MS - 1_000)));
    let p = provider(&source, NOW_MS);

    let evidence = p.verify(&ch).unwrap();

    assert_eq!(evidence.provider_id, "tee-attest");
    assert_eq!(evidence.kind, EvidenceKind::TeeAttest);
    assert_eq!(evidence.challenge_id, ch.id);
    assert_eq!(evidence.nonce, ch.nonce);
    assert_eq!(evidence.collected_at, NOW_MS);
    // Default confidence is 0.0: the attestation is not cryptographically
    // verified by this crate, so a matched nonce earns no positive trust.
    assert_eq!(evidence.confidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.confidence < 0.5);
    // The client never verifies its own attestation: this is a server-side
    // verdict, recorded here as `false`.
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().attestation_verified,
        Some(false)
    );

    // The raw map preserves the attestation material for server-side verdict
    // verification, with the assertion base64url (no padding) encoded.
    assert_eq!(raw_str(&evidence, "platform"), Some("apple_app_attest"));
    assert_eq!(raw_str(&evidence, "key_id"), Some(KEY_ID));
    assert_eq!(raw_str(&evidence, "assertion"), Some(ASSERTION_B64));
    assert_eq!(raw_u64(&evidence, "t_ms"), Some(NOW_MS - 1_000));
    assert_eq!(raw_u64(&evidence, "age_ms"), Some(1_000));
    assert!(evidence
        .raw
        .as_ref()
        .unwrap()
        .get("rejection_reason")
        .is_none());

    // The source was asked to attest exactly the challenge nonce bytes.
    assert_eq!(source.seen_nonces(), vec![ch.nonce.as_bytes().to_vec()]);
}

#[test]
fn google_play_integrity_is_accepted_by_default() {
    let ch = challenge(NOW_MS);
    let mut result = valid_result(&ch, NOW_MS);
    result.platform = AttestPlatform::GooglePlayIntegrity;
    let source = Arc::new(MockTeeAttestSource::new(result));

    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    assert_eq!(evidence.confidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(
        raw_str(&evidence, "platform"),
        Some("google_play_integrity")
    );
    assert_eq!(AttestPlatform::AppleAppAttest.as_str(), "apple_app_attest");
    assert_eq!(
        AttestPlatform::GooglePlayIntegrity.as_str(),
        "google_play_integrity"
    );
}

#[test]
fn wrong_nonce_is_rejected_as_replay() {
    let ch = challenge(NOW_MS);
    let mut result = valid_result(&ch, NOW_MS);
    result.nonce = b"a-different-nonce".to_vec();
    let source = Arc::new(MockTeeAttestSource::new(result));

    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw_str(&evidence, "rejection_reason"),
        Some("nonce_mismatch")
    );
    let signals = evidence.anti_spoof.clone().expect("replay signal");
    assert_eq!(signals.replay_detected, Some(true));
    assert_eq!(signals.timestamp_delta_ms, Some(0));
    // The evidence still carries the challenge nonce (not the mismatched one)
    // and the attached attestation for forensics.
    assert_eq!(evidence.nonce, ch.nonce);
    assert_eq!(raw_str(&evidence, "platform"), Some("apple_app_attest"));
    assert_eq!(raw_str(&evidence, "assertion"), Some(ASSERTION_B64));
    assert_eq!(source.seen_nonces(), vec![ch.nonce.as_bytes().to_vec()]);
}

#[test]
fn nonce_must_match_exactly_not_just_by_prefix() {
    let ch = challenge(NOW_MS);
    let mut result = valid_result(&ch, NOW_MS);
    result.nonce.push(0x00);
    let source = Arc::new(MockTeeAttestSource::new(result));

    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw_str(&evidence, "rejection_reason"),
        Some("nonce_mismatch")
    );
}

#[test]
fn disallowed_platform_is_rejected() {
    let ch = challenge(NOW_MS);
    let mut result = valid_result(&ch, NOW_MS);
    result.platform = AttestPlatform::GooglePlayIntegrity;
    let source = Arc::new(MockTeeAttestSource::new(result));
    let config = TeeAttestProviderConfig {
        allowed_platforms: vec![AttestPlatform::AppleAppAttest],
        ..TeeAttestProviderConfig::default()
    };
    assert!(config.validate().is_ok());

    let evidence = config_provider(&source, NOW_MS, config)
        .verify(&ch)
        .unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw_str(&evidence, "rejection_reason"),
        Some("platform_not_allowed")
    );
    assert_eq!(
        raw_str(&evidence, "platform"),
        Some("google_play_integrity")
    );
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn apple_is_rejected_when_only_google_is_allowed() {
    let ch = challenge(NOW_MS);
    let source = Arc::new(MockTeeAttestSource::new(valid_result(&ch, NOW_MS)));
    let config = TeeAttestProviderConfig {
        allowed_platforms: vec![AttestPlatform::GooglePlayIntegrity],
        ..TeeAttestProviderConfig::default()
    };

    let apple = config_provider(&source, NOW_MS, config.clone())
        .verify(&ch)
        .unwrap();
    assert_eq!(apple.confidence, 0.0);
    assert_eq!(
        raw_str(&apple, "rejection_reason"),
        Some("platform_not_allowed")
    );

    let mut google_result = valid_result(&ch, NOW_MS);
    google_result.platform = AttestPlatform::GooglePlayIntegrity;
    let google_source = Arc::new(MockTeeAttestSource::new(google_result));
    let google = config_provider(&google_source, NOW_MS, config)
        .verify(&ch)
        .unwrap();
    assert_eq!(google.confidence, DEFAULT_BASE_CONFIDENCE);
}

#[test]
fn empty_assertion_is_rejected() {
    let ch = challenge(NOW_MS);
    let mut result = valid_result(&ch, NOW_MS);
    result.assertion.clear();
    let source = Arc::new(MockTeeAttestSource::new(result));

    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw_str(&evidence, "rejection_reason"),
        Some("empty_assertion")
    );
    assert_eq!(raw_str(&evidence, "assertion"), Some(""));
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn oversized_assertion_is_rejected() {
    let ch = challenge(NOW_MS);
    let mut result = valid_result(&ch, NOW_MS);
    result.assertion = vec![0xAA; MAX_ASSERTION_BYTES + 1];
    let source = Arc::new(MockTeeAttestSource::new(result));

    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw_str(&evidence, "rejection_reason"),
        Some("assertion_too_large")
    );
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn empty_or_blank_key_id_is_rejected() {
    for key_id in ["", "   ", "\t\n"] {
        let ch = challenge(NOW_MS);
        let mut result = valid_result(&ch, NOW_MS);
        result.key_id = key_id.to_string();
        let source = Arc::new(MockTeeAttestSource::new(result));

        let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

        assert_eq!(evidence.confidence, 0.0, "key_id = {key_id:?}");
        assert_eq!(
            raw_str(&evidence, "rejection_reason"),
            Some("empty_key_id"),
            "key_id = {key_id:?}"
        );
        assert_eq!(raw_str(&evidence, "key_id"), Some(key_id));
        assert!(evidence.anti_spoof.is_none());
    }
}

#[test]
fn stale_attestation_is_rejected_as_replay() {
    let ch = challenge(NOW_MS);
    let age = DEFAULT_MAX_ATTESTATION_AGE_MS + 1;
    let source = Arc::new(MockTeeAttestSource::new(valid_result(&ch, NOW_MS - age)));

    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw_str(&evidence, "rejection_reason"),
        Some("stale_attestation")
    );
    let signals = evidence.anti_spoof.clone().expect("replay signal");
    assert_eq!(signals.replay_detected, Some(true));
    assert_eq!(signals.timestamp_delta_ms, Some(age as i64));
    assert_eq!(raw_u64(&evidence, "age_ms"), Some(age));
}

#[test]
fn age_boundary_is_inclusive() {
    let ch = challenge(NOW_MS);
    let source = Arc::new(MockTeeAttestSource::new(valid_result(
        &ch,
        NOW_MS - DEFAULT_MAX_ATTESTATION_AGE_MS,
    )));

    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    assert_eq!(evidence.confidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(
        raw_u64(&evidence, "age_ms"),
        Some(DEFAULT_MAX_ATTESTATION_AGE_MS)
    );
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().attestation_verified,
        Some(false)
    );
}

#[test]
fn custom_max_attestation_age_is_enforced() {
    let ch = challenge(NOW_MS);
    let config = TeeAttestProviderConfig {
        max_attestation_age_ms: 5_000,
        ..TeeAttestProviderConfig::default()
    };

    let at_bound = Arc::new(MockTeeAttestSource::new(valid_result(&ch, NOW_MS - 5_000)));
    let accepted = config_provider(&at_bound, NOW_MS, config.clone())
        .verify(&ch)
        .unwrap();
    assert_eq!(accepted.confidence, DEFAULT_BASE_CONFIDENCE);

    let over_bound = Arc::new(MockTeeAttestSource::new(valid_result(&ch, NOW_MS - 5_001)));
    let rejected = config_provider(&over_bound, NOW_MS, config)
        .verify(&ch)
        .unwrap();
    assert_eq!(rejected.confidence, 0.0);
    assert_eq!(
        raw_str(&rejected, "rejection_reason"),
        Some("stale_attestation")
    );
}

#[test]
fn future_dated_attestation_is_rejected_beyond_clock_skew() {
    let ch = challenge(NOW_MS);
    let skew = ALLOWED_CLOCK_SKEW_MS + 1;
    let source = Arc::new(MockTeeAttestSource::new(valid_result(&ch, NOW_MS + skew)));

    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw_str(&evidence, "rejection_reason"),
        Some("future_attestation")
    );
    let signals = evidence.anti_spoof.clone().expect("replay signal");
    assert_eq!(signals.replay_detected, Some(true));
    assert_eq!(signals.timestamp_delta_ms, Some(-(skew as i64)));
    assert_eq!(raw_u64(&evidence, "age_ms"), Some(0));
}

#[test]
fn small_future_clock_skew_is_tolerated() {
    let ch = challenge(NOW_MS);
    let source = Arc::new(MockTeeAttestSource::new(valid_result(
        &ch,
        NOW_MS + ALLOWED_CLOCK_SKEW_MS,
    )));

    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    assert_eq!(evidence.confidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().attestation_verified,
        Some(false)
    );
}

#[test]
fn empty_challenge_nonce_is_rejected_without_attesting() {
    let mut ch = challenge(NOW_MS);
    ch.nonce.clear();
    let source = Arc::new(MockTeeAttestSource::new(valid_result(&ch, NOW_MS)));

    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw_str(&evidence, "rejection_reason"),
        Some("empty_challenge_nonce")
    );
    assert!(evidence.anti_spoof.is_none());
    assert!(source.seen_nonces().is_empty());
}

#[test]
fn source_failure_propagates_as_operational_error() {
    let ch = challenge(NOW_MS);
    let source = Arc::new(MockTeeAttestSource::failing());

    let err = provider(&source, NOW_MS).verify(&ch).unwrap_err();

    match err {
        Error::Provider(provider, message) => {
            assert_eq!(provider, PROVIDER_ID);
            assert!(
                message.contains("unavailable"),
                "unexpected message: {message}"
            );
        }
        other => panic!("expected Error::Provider, got {other:?}"),
    }
    assert_eq!(source.seen_nonces(), vec![ch.nonce.as_bytes().to_vec()]);
}

#[test]
fn id_availability_and_permissions_are_delegated() {
    let ch = challenge(NOW_MS);
    let mut mock = MockTeeAttestSource::new(valid_result(&ch, NOW_MS));
    mock.availability = AvailabilityReport {
        available: false,
        reason: Some("no secure hardware".to_string()),
        requires_permissions: true,
    };
    mock.permissions = PermissionReport {
        granted: false,
        missing: vec!["attestation".to_string()],
        permanently_denied: true,
    };
    let expected_availability = mock.availability.clone();
    let expected_permissions = mock.permissions.clone();
    let source = Arc::new(mock);
    let p = provider(&source, NOW_MS);

    assert_eq!(p.id(), "tee-attest");
    assert_eq!(p.check_availability(), expected_availability);
    assert_eq!(p.request_permissions(), expected_permissions);
}

#[test]
fn alias_and_dyn_source_constructors_work() {
    let ch = challenge(NOW_MS);
    let source: Arc<dyn TeeAttestSource> =
        Arc::new(MockTeeAttestSource::new(valid_result(&ch, NOW_MS)));
    let p: TeeAttestPresenceProvider = TeeAttestPresenceProvider::new(source).with_now_ms(NOW_MS);

    let evidence = p.verify(&ch).unwrap();

    assert_eq!(evidence.confidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(p.id(), PROVIDER_ID);
}

#[test]
fn nonce_is_bound_as_utf8_bytes() {
    let mut ch = challenge(NOW_MS);
    ch.nonce = "nonce-ü-✓-challenge".to_string();
    let source = Arc::new(MockTeeAttestSource::new(valid_result(&ch, NOW_MS)));

    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    assert_eq!(evidence.confidence, DEFAULT_BASE_CONFIDENCE);
    assert_eq!(
        source.seen_nonces(),
        vec!["nonce-ü-✓-challenge".as_bytes().to_vec()]
    );
}

#[test]
fn default_config_is_valid_and_below_policy_threshold() {
    let config = TeeAttestProviderConfig::default();

    assert!(config.validate().is_ok());
    assert_eq!(
        config.allowed_platforms,
        vec![
            AttestPlatform::AppleAppAttest,
            AttestPlatform::GooglePlayIntegrity
        ]
    );
    assert_eq!(
        config.max_attestation_age_ms,
        DEFAULT_MAX_ATTESTATION_AGE_MS
    );
    assert_eq!(config.base_confidence, DEFAULT_BASE_CONFIDENCE);
    // The default and the tunable ceiling both sit strictly below the default
    // 0.5 policy threshold (the compile-time invariants live in the crate).
    assert!(config.base_confidence >= 0.0);
    assert!(config.base_confidence < 0.5);
    assert!(config.base_confidence <= MAX_BASE_CONFIDENCE);
}

#[test]
fn validate_rejects_invalid_config() {
    let base = TeeAttestProviderConfig::default();

    let mut c = base.clone();
    c.allowed_platforms.clear();
    assert!(c.validate().is_err());

    let mut c = base.clone();
    c.max_attestation_age_ms = 0;
    assert!(c.validate().is_err());

    for bad in [
        -0.01,
        0.5,
        0.51,
        1.0,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ] {
        let mut c = base.clone();
        c.base_confidence = bad;
        assert!(
            c.validate().is_err(),
            "base_confidence = {bad} must be rejected"
        );
    }

    // The boundary values below the policy threshold are valid.
    let mut c = base.clone();
    c.base_confidence = 0.0;
    assert!(c.validate().is_ok());

    let mut c = base.clone();
    c.base_confidence = MAX_BASE_CONFIDENCE;
    assert!(c.validate().is_ok());
}

#[test]
fn with_config_sanitizes_invalid_values() {
    let ch = challenge(NOW_MS);
    let source = Arc::new(MockTeeAttestSource::new(valid_result(&ch, NOW_MS)));

    // An empty allowlist, a zero age bound, and an over-ceiling confidence are
    // all repaired at construction: defaults for the first two, ceiling for the
    // last. The provider never emits a confidence that could pass alone.
    let config = TeeAttestProviderConfig {
        allowed_platforms: Vec::new(),
        max_attestation_age_ms: 0,
        base_confidence: 0.99,
    };
    assert!(config.validate().is_err());

    let evidence = config_provider(&source, NOW_MS, config)
        .verify(&ch)
        .unwrap();

    assert_eq!(evidence.confidence, MAX_BASE_CONFIDENCE);
    assert!(evidence.confidence.is_finite());
    assert!(evidence.confidence < 0.5);
    assert_eq!(raw_str(&evidence, "platform"), Some("apple_app_attest"));

    // A non-finite confidence falls back to the default and stays finite.
    let config = TeeAttestProviderConfig {
        base_confidence: f64::NAN,
        ..TeeAttestProviderConfig::default()
    };
    let evidence = config_provider(&source, NOW_MS, config)
        .verify(&ch)
        .unwrap();
    assert_eq!(evidence.confidence, DEFAULT_BASE_CONFIDENCE);
    assert!(evidence.confidence.is_finite());
}

#[test]
fn accepted_attestation_cannot_satisfy_default_policy_alone() {
    let ch = challenge(NOW_MS);
    let source = Arc::new(MockTeeAttestSource::new(valid_result(&ch, NOW_MS)));
    let evidence = provider(&source, NOW_MS).verify(&ch).unwrap();

    let mut evidence_map = HashMap::new();
    evidence_map.insert(evidence.provider_id.clone(), evidence);

    let policy = Policy {
        id: "tee-only".to_string(),
        rule: Rule::provider(PROVIDER_ID),
        threshold: None,
        fallbacks: Vec::new(),
        min_contributors: None,
        privacy_profile: None,
        require_distance_bounded: false,
    };
    let result = PolicyEngine::new().evaluate(&policy, &evidence_map, false);

    // Default threshold is 0.5; integrity evidence alone stays strictly below it.
    assert_eq!(result.threshold, 0.5);
    assert_eq!(result.confidence, DEFAULT_BASE_CONFIDENCE);
    assert!(result.confidence < result.threshold);
    assert_eq!(result.decision, PresenceDecision::Rejected);
}
