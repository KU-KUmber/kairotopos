use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::policy::{Policy, Rule};
use kairotopos_core::provider::{
    AvailabilityReport, PermissionReport, PresenceProvider, ProviderRegistry,
};
use kairotopos_core::types::{
    EvidenceKind, PresenceChallenge, PresenceDecision, PresenceEvidence, ProviderId, PAYLOAD_SCHEMA,
};
use kairotopos_core::verifier::PresenceVerifier;
use kairotopos_core::Result;

struct FakeProvider {
    id: &'static str,
    available: bool,
    confidence: f64,
}

impl PresenceProvider for FakeProvider {
    fn id(&self) -> ProviderId {
        self.id.to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        if self.available {
            AvailabilityReport::available()
        } else {
            AvailabilityReport::unavailable("sensor disabled")
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        Ok(PresenceEvidence {
            provider_id: self.id.to_string(),
            kind: EvidenceKind::Custom,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at: 0,
            confidence: self.confidence,
            raw: None,
            anti_spoof: None,
        })
    }
}

fn policy(provider_id: &str) -> Policy {
    Policy {
        id: "p".to_string(),
        rule: Rule::provider(provider_id),
        threshold: None,
        fallbacks: vec![],
        min_contributors: None,
        privacy_profile: None,
        require_distance_bounded: false,
    }
}

#[test]
fn accepts_a_satisfied_policy() {
    let mut registry = ProviderRegistry::new();
    registry.register(FakeProvider {
        id: "qr-dynamic",
        available: true,
        confidence: 1.0,
    });
    let verifier = PresenceVerifier::new(registry);
    let challenge = ChallengeBuilder::new().now_ms(1000).build().unwrap();

    let payload = verifier
        .verify(&policy("qr-dynamic"), &challenge, 2000, None)
        .unwrap();

    assert_eq!(payload.schema, PAYLOAD_SCHEMA);
    assert_eq!(payload.result.decision, PresenceDecision::Accepted);
    assert!(!payload.result.degraded);
}

#[test]
fn degrades_to_a_fallback_provider() {
    let mut registry = ProviderRegistry::new();
    registry.register(FakeProvider {
        id: "gnss",
        available: false,
        confidence: 0.0,
    });
    registry.register(FakeProvider {
        id: "ble",
        available: true,
        confidence: 0.8,
    });
    let verifier = PresenceVerifier::new(registry);
    let challenge = ChallengeBuilder::new().now_ms(1000).build().unwrap();
    let policy = Policy {
        id: "p".to_string(),
        rule: Rule::provider("gnss"),
        threshold: None,
        fallbacks: vec!["ble".to_string()],
        min_contributors: None,
        privacy_profile: None,
        require_distance_bounded: false,
    };

    let payload = verifier.verify(&policy, &challenge, 2000, None).unwrap();

    assert_eq!(payload.result.decision, PresenceDecision::Accepted);
    assert!(payload.result.degraded);
    assert!(payload
        .result
        .contributions
        .iter()
        .any(|c| c.provider_id == "ble"));
}

#[test]
fn rejects_an_expired_challenge() {
    let mut registry = ProviderRegistry::new();
    registry.register(FakeProvider {
        id: "qr-dynamic",
        available: true,
        confidence: 1.0,
    });
    let verifier = PresenceVerifier::new(registry);
    let challenge = ChallengeBuilder::new()
        .now_ms(1000)
        .ttl_ms(10_000)
        .build()
        .unwrap();

    let result = verifier.verify(&policy("qr-dynamic"), &challenge, 20_000, None);
    assert!(result.is_err());
}

#[test]
fn skips_a_provider_that_errors() {
    struct Broken;
    impl PresenceProvider for Broken {
        fn id(&self) -> ProviderId {
            "broken".to_string()
        }
        fn check_availability(&self) -> AvailabilityReport {
            AvailabilityReport::available()
        }
        fn request_permissions(&self) -> PermissionReport {
            PermissionReport::granted()
        }
        fn verify(&self, _challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
            Err(kairotopos_core::Error::Provider(
                "broken".to_string(),
                "sensor exploded".to_string(),
            ))
        }
    }

    let mut registry = ProviderRegistry::new();
    registry.register(Broken);
    let verifier = PresenceVerifier::new(registry);
    let challenge = ChallengeBuilder::new().now_ms(1000).build().unwrap();

    let payload = verifier
        .verify(&policy("broken"), &challenge, 2000, None)
        .unwrap();
    assert_eq!(payload.result.decision, PresenceDecision::Rejected);
    let reason = payload.result.contributions[0].skipped_reason.as_deref();
    assert!(reason.is_some_and(|r| r.contains("sensor exploded")));
}

#[test]
fn degrades_when_a_referenced_provider_has_no_fallback() {
    let registry = ProviderRegistry::new();
    let verifier = PresenceVerifier::new(registry);
    let challenge = ChallengeBuilder::new().now_ms(1000).build().unwrap();

    let payload = verifier
        .verify(&policy("missing"), &challenge, 2000, None)
        .unwrap();

    assert!(payload.result.degraded);
    assert_eq!(payload.result.decision, PresenceDecision::Rejected);
    assert!(payload.result.contributions[0]
        .skipped_reason
        .as_deref()
        .is_some_and(|r| r.contains("missing")));
}
