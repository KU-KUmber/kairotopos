//! End-to-end assertions for the quickstart scenario.
//!
//! Every test calls the same [`run`] function that `cargo run -p
//! kairotopos-examples` executes (the test harness captures its printed
//! output) and asserts on the returned [`QuickstartReport`].

use std::sync::Arc;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::policy::policy_hash;
use kairotopos_core::provider::PresenceProvider;
use kairotopos_core::types::PresenceDecision;
use kairotopos_examples::{
    demo_policy, run, DemoGnssEvidenceVerifier, MockGnssSource, QuickstartReport,
    CLEAN_FIX_CONFIDENCE, DEMO_THRESHOLD, LOW_ACCURACY_CONFIDENCE, NOW_MS,
};
use kairotopos_provider_gnss::GnssPresenceProvider;

fn assert_close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() < 1e-12,
        "expected {expected}, got {actual}"
    );
}

fn report() -> QuickstartReport {
    run().expect("quickstart run should succeed")
}

#[test]
fn happy_path_is_accepted_and_replay_is_rejected() {
    let report = report();

    // The registered policy is bound to the challenge by its canonical hash.
    assert_eq!(report.policy_hash, policy_hash(&demo_policy()).unwrap());

    // Client side: a clean GNSS fix inside the geofence is accepted.
    assert_eq!(report.client_accepted.decision, PresenceDecision::Accepted);
    assert_close(report.client_accepted.confidence, CLEAN_FIX_CONFIDENCE);
    assert!(report.client_accepted.confidence > DEMO_THRESHOLD);

    // Server side: authoritative verification accepts the signed envelope and
    // re-verifies the GNSS evidence through the registered hook.
    assert!(report.accepted.valid);
    assert_eq!(report.accepted.decision, PresenceDecision::Accepted);
    assert_close(
        report.accepted.confidence,
        report.client_accepted.confidence,
    );
    assert!(report.accepted.reason.is_none());
    assert_eq!(report.accepted.evidence_status.len(), 1);
    assert_eq!(report.accepted.evidence_status[0].provider_id, "gnss");
    assert_eq!(
        report.accepted.evidence_status[0].verdict,
        EvidenceVerdict::Pass
    );

    // Replay: the exact same envelope is rejected because the nonce was already
    // consumed by the first verification.
    assert!(!report.replay.valid);
    assert_eq!(report.replay.decision, PresenceDecision::Rejected);
    assert_close(report.replay.confidence, 0.0);
    assert!(report.replay.evidence_status.is_empty());
    let reason = report.replay.reason.as_deref().unwrap_or_default();
    assert!(
        reason.contains("replay") && reason.contains("already consumed"),
        "unexpected replay reason: {reason}"
    );
}

#[test]
fn tampered_payload_and_signature_are_rejected_without_burning_the_nonce() {
    let report = report();

    // Both a mutated payload and a mutated signature fail the Ed25519 check.
    for result in [&report.tampered_payload, &report.tampered_signature] {
        assert!(!result.valid);
        assert_eq!(result.decision, PresenceDecision::Rejected);
        assert_close(result.confidence, 0.0);
        assert!(result.evidence_status.is_empty());
        let reason = result.reason.as_deref().unwrap_or_default();
        assert!(
            reason.contains("signature"),
            "unexpected tamper reason: {reason}"
        );
    }

    // Both bad copies were rejected before the single-use consume, so the
    // original envelope for the same challenge is still accepted.
    assert!(report.retry_after_tamper.valid);
    assert_eq!(
        report.retry_after_tamper.decision,
        PresenceDecision::Accepted
    );
    assert_close(report.retry_after_tamper.confidence, CLEAN_FIX_CONFIDENCE);
    assert_eq!(
        report.retry_after_tamper.evidence_status[0].verdict,
        EvidenceVerdict::Pass
    );
}

#[test]
fn below_threshold_evidence_is_rejected_by_client_and_server() {
    let report = report();

    // The 45 m fix is genuine and passes the provider's quality gates, yet it
    // scores below the policy threshold on the client.
    assert_eq!(report.client_rejected.decision, PresenceDecision::Rejected);
    assert_close(report.client_rejected.confidence, LOW_ACCURACY_CONFIDENCE);
    assert!(report.client_rejected.confidence < report.client_rejected.threshold);

    // The server accepts the evidence through the hook but, re-evaluating the
    // policy itself, rejects the payload even though the signature is valid.
    assert!(!report.server_rejected.valid);
    assert_eq!(report.server_rejected.decision, PresenceDecision::Rejected);
    assert_close(
        report.server_rejected.confidence,
        report.client_rejected.confidence,
    );
    assert_eq!(report.server_rejected.evidence_status.len(), 1);
    assert_eq!(
        report.server_rejected.evidence_status[0].verdict,
        EvidenceVerdict::Pass
    );
    let reason = report.server_rejected.reason.as_deref().unwrap_or_default();
    assert!(
        reason.contains("server policy rejected"),
        "unexpected policy-rejection reason: {reason}"
    );
}

#[test]
fn mocked_fix_scores_zero_and_is_refused_by_the_evidence_hook() {
    // The provider itself zeroes a mocked fix and records the anti-spoof flag.
    let source = MockGnssSource::mocked();
    let challenge = ChallengeBuilder::new().now_ms(NOW_MS).build().unwrap();
    let provider = GnssPresenceProvider::new(Arc::new(source)).with_now_ms(NOW_MS);
    assert!(provider.check_availability().available);
    let evidence = provider
        .verify(&challenge)
        .expect("collect mocked evidence");

    assert_close(evidence.confidence, 0.0);
    assert_eq!(
        evidence
            .anti_spoof
            .as_ref()
            .and_then(|signals| signals.mock_location_detected),
        Some(true)
    );

    // The demo server hook refuses the flagged evidence outright rather than
    // admitting a zero-confidence contribution.
    let hook = DemoGnssEvidenceVerifier;
    match hook.verify(&evidence, &challenge) {
        EvidenceVerdict::Fail(reason) => {
            assert!(
                reason.contains("mocked"),
                "unexpected hook reason: {reason}"
            );
        }
        other => panic!("expected the hook to refuse mocked evidence, got {other:?}"),
    }
}
