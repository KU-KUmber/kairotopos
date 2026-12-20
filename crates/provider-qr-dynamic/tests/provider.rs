use std::collections::BTreeMap;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::provider::PresenceProvider;
use kairotopos_core::types::PresenceChallenge;
use kairotopos_provider_qr_dynamic::{
    QrPresenceProvider, RAW_KEY_CHALLENGE_ID, RAW_KEY_ISSUED_AT, RAW_KEY_ISSUER, RAW_KEY_NONCE,
    RAW_KEY_TOTP, RAW_KEY_VERSION,
};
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
fn accepts_a_builder_supplied_scan_without_touching_challenge_metadata() {
    let secret = base32_decode(SECRET).unwrap();
    let provider = QrPresenceProvider::new(secret)
        .now_ms(1_000_000)
        .issuer("kiosk-7");
    let challenge = ChallengeBuilder::new().now_ms(1_000_000).build().unwrap();
    let qr_payload = provider.create_challenge_payload(&challenge).unwrap();
    let expected: Value = serde_json::from_str(&qr_payload).unwrap();

    // The scan travels in evidence, not in the challenge: the challenge must
    // stay byte-identical to what the server issued.
    let evidence = provider
        .with_scanned_payload(&qr_payload)
        .verify(&challenge)
        .unwrap();

    assert_eq!(evidence.confidence, 1.0);
    assert!(challenge.metadata.is_none());
    let raw = evidence.raw.expect("raw proof material");
    assert_eq!(raw.get(RAW_KEY_VERSION), Some(&Value::from(1)));
    assert_eq!(
        raw.get(RAW_KEY_CHALLENGE_ID),
        Some(&Value::from(challenge.id.as_str()))
    );
    assert_eq!(
        raw.get(RAW_KEY_NONCE),
        Some(&Value::from(challenge.nonce.as_str()))
    );
    assert_eq!(raw.get(RAW_KEY_TOTP), expected.get("totp"));
    assert_eq!(raw.get(RAW_KEY_ISSUED_AT), Some(&Value::from(1_000_000u64)));
    assert_eq!(raw.get(RAW_KEY_ISSUER), Some(&Value::from("kiosk-7")));
}

#[test]
fn builder_supplied_scan_takes_precedence_over_metadata() {
    let secret = base32_decode(SECRET).unwrap();
    let provider = QrPresenceProvider::new(secret).now_ms(1_000_000);
    let mut challenge = ChallengeBuilder::new().now_ms(1_000_000).build().unwrap();
    let valid = provider.create_challenge_payload(&challenge).unwrap();
    // Metadata carries a wrong-challenge payload; the builder carries the
    // payload actually scanned for this challenge.
    with_scanned(&mut challenge, "{\"not\":\"a qr payload\"}");

    let evidence = provider
        .with_scanned_payload(&valid)
        .verify(&challenge)
        .unwrap();
    assert_eq!(evidence.confidence, 1.0);
}

#[test]
fn rejected_scan_still_carries_raw_proof_material_for_the_server() {
    let secret = base32_decode(SECRET).unwrap();
    let provider = QrPresenceProvider::new(secret).now_ms(1_000_000);
    let first = ChallengeBuilder::new().now_ms(1_000_000).build().unwrap();
    let second = ChallengeBuilder::new().now_ms(1_000_000).build().unwrap();
    let qr_payload = provider.create_challenge_payload(&first).unwrap();

    let evidence = provider
        .with_scanned_payload(&qr_payload)
        .verify(&second)
        .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence.raw.expect("raw proof material");
    // The raw material names the challenge the QR was actually issued for, so
    // the server's binding check can reproduce the replay rejection.
    assert_eq!(
        raw.get(RAW_KEY_CHALLENGE_ID),
        Some(&Value::from(first.id.as_str()))
    );
    assert_eq!(
        raw.get(RAW_KEY_NONCE),
        Some(&Value::from(first.nonce.as_str()))
    );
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
