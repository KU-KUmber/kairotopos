use kairotopos_totp::{base32_decode, base32_encode, generate_totp, verify_totp, TotpAlgorithm};

// "12345678901234567890" in base32 (RFC 6238 appendix A).
const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

#[test]
fn matches_rfc6238_sha1_vectors() {
    let secret = base32_decode(RFC_SECRET).unwrap();
    let cases = [
        (59u64, "94287082"),
        (1_111_111_109, "07081804"),
        (1_234_567_890, "89005924"),
        (2_000_000_000, "69279037"),
    ];
    for (time, expected) in cases {
        assert_eq!(
            generate_totp(&secret, 8, 30, time, TotpAlgorithm::Sha1).unwrap(),
            expected
        );
    }
}

#[test]
fn verifies_a_token_within_the_window() {
    let secret = base32_decode(RFC_SECRET).unwrap();
    let token = generate_totp(&secret, 6, 30, 1_000_000, TotpAlgorithm::Sha1).unwrap();
    let result = verify_totp(&token, &secret, 6, 30, 1_000_000, 1, TotpAlgorithm::Sha1).unwrap();
    assert!(result.valid);
    assert_eq!(result.delta, 0);
}

#[test]
fn verifies_a_token_one_step_in_the_past() {
    let secret = base32_decode(RFC_SECRET).unwrap();
    let token = generate_totp(&secret, 6, 30, 1_000_000, TotpAlgorithm::Sha1).unwrap();
    let result = verify_totp(&token, &secret, 6, 30, 1_000_030, 1, TotpAlgorithm::Sha1).unwrap();
    assert!(result.valid);
    assert_eq!(result.delta, -1);
}

#[test]
fn rejects_a_token_outside_the_window() {
    let secret = base32_decode(RFC_SECRET).unwrap();
    let token = generate_totp(&secret, 6, 30, 1_000_000, TotpAlgorithm::Sha1).unwrap();
    let result = verify_totp(&token, &secret, 6, 30, 1_000_090, 1, TotpAlgorithm::Sha1).unwrap();
    assert!(!result.valid);
}

#[test]
fn base32_roundtrips_to_the_rfc_vector() {
    let bytes = b"12345678901234567890";
    assert_eq!(base32_encode(bytes), RFC_SECRET);
    assert_eq!(base32_decode(RFC_SECRET).unwrap(), bytes.to_vec());
}

#[test]
fn base32_tolerates_padding_and_whitespace() {
    let decoded = base32_decode("GEZDGNBV GY3TQOJQGEZDGNBVGY3TQOJQ=").unwrap();
    assert_eq!(decoded, b"12345678901234567890".to_vec());
}

#[test]
fn generate_totp_rejects_a_zero_time_step() {
    let secret = base32_decode(RFC_SECRET).unwrap();
    assert!(generate_totp(&secret, 6, 0, 1_000_000, TotpAlgorithm::Sha1).is_err());
}

#[test]
fn generate_totp_rejects_out_of_range_digit_counts() {
    let secret = base32_decode(RFC_SECRET).unwrap();
    // 10.pow(10) overflows u32; a huge digit count also over-allocates.
    assert!(generate_totp(&secret, 10, 30, 1_000_000, TotpAlgorithm::Sha1).is_err());
    assert!(generate_totp(&secret, u32::MAX, 30, 1_000_000, TotpAlgorithm::Sha1).is_err());
    // Zero digits yields a degenerate empty token.
    assert!(generate_totp(&secret, 0, 30, 1_000_000, TotpAlgorithm::Sha1).is_err());
}

#[test]
fn verify_totp_propagates_invalid_parameters() {
    let secret = base32_decode(RFC_SECRET).unwrap();
    assert!(verify_totp("000000", &secret, 10, 30, 1_000_000, 1, TotpAlgorithm::Sha1).is_err());
    assert!(verify_totp("000000", &secret, 6, 0, 1_000_000, 1, TotpAlgorithm::Sha1).is_err());
}
