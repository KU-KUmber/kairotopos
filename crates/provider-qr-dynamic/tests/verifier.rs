//! Tests for the server-side `QrTotpEvidenceVerifier`.

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::privacy::{redact_evidence, PrivacyProfile};
use kairotopos_core::provider::PresenceProvider;
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence};
use kairotopos_provider_qr_dynamic::{
    QrPresenceProvider, QrTotpEvidenceVerifier, RAW_KEY_ISSUED_AT, RAW_KEY_NONCE, RAW_KEY_TOTP,
};
use kairotopos_totp::base32_decode;
use serde_json::Value;

// "Hello!" in base32.
const SECRET: &str = "JBSWY3DPEHPK3PXP";
const NOW_MS: u64 = 1_000_000;

fn secret() -> Vec<u8> {
    base32_decode(SECRET).unwrap()
}

fn challenge_at(now_ms: u64) -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(now_ms).build().unwrap()
}

fn challenge() -> PresenceChallenge {
    challenge_at(NOW_MS)
}

/// Produce real provider evidence for a scan of `challenge` at `NOW_MS`.
fn evidence_for(challenge: &PresenceChallenge) -> PresenceEvidence {
    let provider = QrPresenceProvider::new(secret()).now_ms(NOW_MS);
    let scanned = provider.create_challenge_payload(challenge).unwrap();
    provider
        .with_scanned_payload(scanned)
        .verify(challenge)
        .unwrap()
}

fn verifier() -> QrTotpEvidenceVerifier {
    QrTotpEvidenceVerifier::new(secret()).now_ms(NOW_MS)
}

fn assert_fail(verdict: EvidenceVerdict, needle: &str) {
    match verdict {
        EvidenceVerdict::Fail(reason) => assert!(
            reason.contains(needle),
            "expected failure reason containing {needle:?}, got {reason:?}"
        ),
        other => panic!("expected Fail({needle:?}), got {other:?}"),
    }
}

#[test]
fn valid_qr_evidence_passes_server_reverification() {
    let challenge = challenge();
    let evidence = evidence_for(&challenge);
    assert_eq!(evidence.kind, EvidenceKind::Qr);
    let hook = verifier();
    assert_eq!(hook.provider_id(), "qr-dynamic");
    assert_eq!(
        hook.verify(&evidence, &challenge),
        EvidenceVerdict::Pass,
        "a fresh, correctly bound QR scan must re-verify"
    );
    // `verify_with_payload` must agree with `verify`.
    assert_eq!(
        hook.verify_evidence(&evidence, &challenge),
        EvidenceVerdict::Pass
    );
}

#[test]
fn tampered_totp_token_fails() {
    let challenge = challenge();
    let mut evidence = evidence_for(&challenge);
    let raw = evidence.raw.as_mut().unwrap();
    raw.insert(RAW_KEY_TOTP.to_string(), Value::from("000000"));
    // The client can still claim full confidence; the server ignores it.
    evidence.confidence = 1.0;
    assert_fail(verifier().verify(&evidence, &challenge), "TOTP");
}

#[test]
fn wrong_challenge_nonce_in_raw_fails() {
    let challenge = challenge();
    let mut evidence = evidence_for(&challenge);
    evidence
        .raw
        .as_mut()
        .unwrap()
        .insert(RAW_KEY_NONCE.to_string(), Value::from("another-nonce"));
    assert_fail(
        verifier().verify(&evidence, &challenge),
        "different challenge",
    );
}

#[test]
fn replayed_qr_evidence_for_another_challenge_fails() {
    let first = challenge_at(NOW_MS);
    let second = challenge_at(NOW_MS);
    let evidence = evidence_for(&first);
    // The QR carries the first challenge's id/nonce; verifying it against the
    // second challenge must fail even though both are fresh.
    assert_fail(
        verifier().verify(&evidence, &second),
        "not bound to this challenge",
    );
}

#[test]
fn stale_scan_age_fails() {
    let challenge = challenge();
    let mut evidence = evidence_for(&challenge);
    // `qr_issued_at` is 61 s before `collected_at` (> MAX_SCAN_AGE_MS = 60 s).
    evidence
        .raw
        .as_mut()
        .unwrap()
        .insert(RAW_KEY_ISSUED_AT.to_string(), Value::from(NOW_MS - 61_000));
    assert_fail(verifier().verify(&evidence, &challenge), "too old");
}

#[test]
fn future_qr_issued_at_fails() {
    let challenge = challenge();
    let mut evidence = evidence_for(&challenge);
    evidence
        .raw
        .as_mut()
        .unwrap()
        .insert(RAW_KEY_ISSUED_AT.to_string(), Value::from(NOW_MS + 1));
    assert_fail(verifier().verify(&evidence, &challenge), "qr_issued_at");
}

#[test]
fn scan_age_is_one_directional() {
    // A payload issued exactly at collected_at is fine; one issued in the
    // future is not (checked above). A future `collected_at` beyond clock skew
    // is rejected by the verifier's freshness gate.
    let challenge = challenge();
    let evidence = evidence_for(&challenge);
    let behind = QrTotpEvidenceVerifier::new(secret()).now_ms(NOW_MS - 5_001);
    assert_fail(behind.verify(&evidence, &challenge), "future");
}

#[test]
fn evidence_collected_too_long_ago_fails() {
    let challenge = challenge();
    let evidence = evidence_for(&challenge);
    // TOTP is still valid at `collected_at`, but the scan is 61 s old relative
    // to the verifier's clock.
    let late = QrTotpEvidenceVerifier::new(secret()).now_ms(NOW_MS + 61_000);
    assert_fail(late.verify(&evidence, &challenge), "older than");
    // Within the window it passes, and the TOTP is checked at `collected_at`
    // (not at the verifier's clock, which may be a different TOTP step).
    let within = QrTotpEvidenceVerifier::new(secret()).now_ms(NOW_MS + 60_000);
    assert_eq!(within.verify(&evidence, &challenge), EvidenceVerdict::Pass);
}

#[test]
fn missing_or_malformed_raw_fails_closed() {
    let challenge = challenge();
    let hook = verifier();

    let mut no_raw = evidence_for(&challenge);
    no_raw.raw = None;
    assert_fail(hook.verify(&no_raw, &challenge), "no raw proof material");

    let mut missing_totp = evidence_for(&challenge);
    missing_totp.raw.as_mut().unwrap().remove(RAW_KEY_TOTP);
    assert_fail(hook.verify(&missing_totp, &challenge), "missing qr_totp");

    let mut bad_version = evidence_for(&challenge);
    bad_version
        .raw
        .as_mut()
        .unwrap()
        .insert("qr_v".to_string(), Value::from(2));
    assert_fail(
        hook.verify(&bad_version, &challenge),
        "unsupported QR payload",
    );
}

#[test]
fn wrong_provider_kind_or_evidence_binding_fails() {
    let challenge = challenge();
    let hook = verifier();

    let mut wrong_provider = evidence_for(&challenge);
    wrong_provider.provider_id = "nfc".to_string();
    assert_fail(hook.verify(&wrong_provider, &challenge), "provider");

    let mut wrong_kind = evidence_for(&challenge);
    wrong_kind.kind = EvidenceKind::Nfc;
    assert_fail(hook.verify(&wrong_kind, &challenge), "EvidenceKind");

    let mut wrong_binding = evidence_for(&challenge);
    wrong_binding.nonce = "some-other-nonce".to_string();
    assert_fail(hook.verify(&wrong_binding, &challenge), "not bound");
}

#[test]
fn minimal_redaction_keeps_the_qr_proof_and_it_still_passes() {
    let challenge = challenge();
    let evidence = evidence_for(&challenge);
    let redacted = redact_evidence(&evidence, PrivacyProfile::Minimal);
    assert_eq!(
        redacted.raw, evidence.raw,
        "Minimal must keep all qr_* fields"
    );
    assert_eq!(
        verifier().verify(&redacted, &challenge),
        EvidenceVerdict::Pass
    );
}

#[test]
fn verifier_ignores_client_confidence_and_wrong_totp_config() {
    let challenge = challenge();
    // A valid scan with client confidence forced to 0 still passes.
    let mut valid = evidence_for(&challenge);
    valid.confidence = 0.0;
    assert_eq!(verifier().verify(&valid, &challenge), EvidenceVerdict::Pass);
    // A different secret cannot validate the token.
    let wrong_secret =
        QrTotpEvidenceVerifier::new(base32_decode("MFRGGZDFMZTWQ2LK").unwrap()).now_ms(NOW_MS);
    assert_fail(wrong_secret.verify(&valid, &challenge), "TOTP");
}
