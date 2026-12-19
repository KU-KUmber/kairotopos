use kairotopos_core::challenge::{validate_challenge, ChallengeBuilder};

#[test]
fn builds_and_validates_a_fresh_challenge() {
    let challenge = ChallengeBuilder::new()
        .now_ms(5000)
        .ttl_ms(30_000)
        .build()
        .unwrap();
    assert!(challenge.nonce.len() >= 16);
    assert_eq!(challenge.issued_at, 5000);
    assert_eq!(challenge.expires_at, 35_000);
    assert!(validate_challenge(&challenge, 6000).is_ok());
}

#[test]
fn rejects_an_expired_challenge() {
    let challenge = ChallengeBuilder::new()
        .now_ms(0)
        .ttl_ms(1000)
        .build()
        .unwrap();
    assert!(validate_challenge(&challenge, 2000).is_err());
}

#[test]
fn rejects_a_future_challenge_beyond_clock_skew() {
    let challenge = ChallengeBuilder::new().now_ms(100_000).build().unwrap();
    assert!(validate_challenge(&challenge, 0).is_err());
}

#[test]
fn rejects_a_challenge_with_a_short_nonce() {
    let mut challenge = ChallengeBuilder::new().now_ms(0).build().unwrap();
    challenge.nonce = "short".to_string();
    assert!(validate_challenge(&challenge, 1000).is_err());
}
