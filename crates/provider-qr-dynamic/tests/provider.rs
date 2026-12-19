use std::collections::BTreeMap;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::PresenceProvider;
use kairotopos_core::types::PresenceChallenge;
use kairotopos_provider_qr_dynamic::QrPresenceProvider;
use kairotopos_totp::base32_decode;
use serde_json::Value;

// "Hello!" in base32.
const SECRET: &str = "JBSWY3DPEHPK3PXP";

fn with_scanned(challenge: &mut PresenceChallenge, qr_payload: &str) {
    let mut metadata = challenge.metadata.clone().unwrap_or_default();
    metadata.insert(
        "qrPayload".to_string(),
        Value::String(qr_payload.to_string()),
    );
    challenge.metadata = Some(metadata);
}

#[test]
fn accepts_a_fresh_correctly_scanned_payload() {
    let secret = base32_decode(SECRET).unwrap();
    let provider = QrPresenceProvider::new(secret).now_ms(1_000_000);
    let mut challenge = ChallengeBuilder::new().now_ms(1_000_000).build().unwrap();

    let qr_payload = provider.create_challenge_payload(&challenge).unwrap();
    with_scanned(&mut challenge, &qr_payload);

    let evidence = provider.verify(&challenge).unwrap();
    assert_eq!(evidence.confidence, 1.0);
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(false));
}

#[test]
fn rejects_a_replayed_payload_bound_to_a_different_challenge() {
    let secret = base32_decode(SECRET).unwrap();
    let provider = QrPresenceProvider::new(secret).now_ms(1_000_000);
    let first = ChallengeBuilder::new().now_ms(1_000_000).build().unwrap();
    let mut second = ChallengeBuilder::new().now_ms(1_000_000).build().unwrap();

    let qr_payload = provider.create_challenge_payload(&first).unwrap();
    with_scanned(&mut second, &qr_payload);

    let evidence = provider.verify(&second).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));
}

#[test]
fn rejects_a_tampered_totp_token() {
    let secret = base32_decode(SECRET).unwrap();
    let provider = QrPresenceProvider::new(secret).now_ms(1_000_000);
    let mut challenge = ChallengeBuilder::new().now_ms(1_000_000).build().unwrap();

    let qr_payload = provider.create_challenge_payload(&challenge).unwrap();
    let mut parsed: BTreeMap<String, Value> =
        serde_json::from_str(&qr_payload).expect("valid JSON");
    parsed.insert("totp".to_string(), Value::String(String::new()));
    with_scanned(&mut challenge, &serde_json::to_string(&parsed).unwrap());

    let evidence = provider.verify(&challenge).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn returns_zero_confidence_when_nothing_was_scanned() {
    let secret = base32_decode(SECRET).unwrap();
    let provider = QrPresenceProvider::new(secret);
    let challenge = ChallengeBuilder::new().build().unwrap();

    let evidence = provider.verify(&challenge).unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn rejects_a_future_issued_payload() {
    let secret = base32_decode(SECRET).unwrap();
    let provider = QrPresenceProvider::new(secret).now_ms(1_000_000);
    let mut challenge = ChallengeBuilder::new().now_ms(1_000_000).build().unwrap();

    let qr_payload = provider.create_challenge_payload(&challenge).unwrap();
    let mut parsed: BTreeMap<String, Value> =
        serde_json::from_str(&qr_payload).expect("valid JSON");
    // Push `issued_at` 30 s into the future: still inside the old 60 s
    // `.abs()` window, but it must be rejected as a pre-issued replay.
    parsed.insert("issued_at".to_string(), Value::Number(1_030_000u64.into()));
    with_scanned(&mut challenge, &serde_json::to_string(&parsed).unwrap());

    let evidence = provider.verify(&challenge).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(evidence.anti_spoof.unwrap().replay_detected, Some(true));
}
