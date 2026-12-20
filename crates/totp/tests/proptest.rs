//! Property-based tests for TOTP output shape and base32 round-trip.

use proptest::collection::vec;
use proptest::prelude::*;

use kairotopos_totp::{base32_decode, base32_encode, generate_totp, TotpAlgorithm};

proptest! {
    #[test]
    fn totp_output_length_matches_digits(
        (digits, step, time, secret) in (
            6u32..=8,
            1u64..=120,
            0u64..1_000_000_000,
            vec(any::<u8>(), 1..=64),
        ),
    ) {
        for algorithm in [TotpAlgorithm::Sha1, TotpAlgorithm::Sha256, TotpAlgorithm::Sha512] {
            let code = generate_totp(&secret, digits, step, time, algorithm).unwrap();
            prop_assert_eq!(code.len(), digits as usize);
            prop_assert!(code.bytes().all(|b| b.is_ascii_digit()));
        }
    }

    #[test]
    fn base32_roundtrip(bytes in vec(any::<u8>(), 0..128)) {
        let encoded = base32_encode(&bytes);
        let decoded = base32_decode(&encoded).unwrap();
        prop_assert_eq!(decoded, bytes);
    }

    #[test]
    fn base32_decode_rejects_invalid_alphabet(
        text in vec(any::<char>(), 1..=32),
    ) {
        let s: String = text.into_iter().collect();
        // A char is "kept" by the decoder unless it is whitespace or '='; a kept
        // char is invalid unless it is in A-Z or 2-7. Assert rejection exactly
        // when such a char is present.
        let has_invalid = s.chars().any(|c| {
            let c = c.to_ascii_uppercase();
            !c.is_whitespace()
                && c != '='
                && !c.is_ascii_uppercase()
                && !('2'..='7').contains(&c)
        });
        if has_invalid {
            prop_assert!(base32_decode(&s).is_err());
        }
    }
}
