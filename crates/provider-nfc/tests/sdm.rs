//! NTAG 424 DNA SDM (AES-CMAC) verification tests: round-trip, wrong key,
//! tampered MAC, wrong counter/UID, PICCData byte format, and the
//! `EvidenceVerifier` hook.

use std::collections::BTreeMap;

use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence};
use kairotopos_provider_nfc::{picc_data, sdm_mac, SdmVerifier, SDM_MAC_LEN};
use serde_json::Value;

const KEY: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const UID: [u8; 7] = [0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6];
const KEY_NO: u8 = 0x02;

fn verifier() -> SdmVerifier {
    SdmVerifier::new().with_key(KEY_NO, KEY)
}

/// The 8-byte SDM MAC the tag would expose for `counter`.
fn mac_for(counter: u32) -> [u8; SDM_MAC_LEN] {
    let full = sdm_mac(&KEY, &UID, counter);
    full[..SDM_MAC_LEN].try_into().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn evidence_for(mac: &[u8; SDM_MAC_LEN], counter: u32) -> PresenceEvidence {
    let mut raw = BTreeMap::new();
    raw.insert("uid_hex".to_string(), Value::String(hex(&UID)));
    raw.insert("read_counter".to_string(), Value::from(counter));
    raw.insert("sdm_key_no".to_string(), Value::from(KEY_NO));
    raw.insert("sdm_mac".to_string(), Value::String(hex(mac)));
    PresenceEvidence {
        provider_id: "nfc".to_string(),
        kind: EvidenceKind::Nfc,
        challenge_id: "challenge-1".to_string(),
        nonce: "nonce-0123456789".to_string(),
        collected_at: 0,
        confidence: 0.95,
        raw: Some(raw),
        anti_spoof: None,
    }
}

fn challenge() -> PresenceChallenge {
    PresenceChallenge {
        id: "challenge-1".to_string(),
        nonce: "nonce-0123456789".to_string(),
        issued_at: 0,
        expires_at: 1,
        audience: None,
        geo: None,
        metadata: None,
    }
}

#[test]
fn sdm_round_trip_verifies() {
    let verifier = verifier();
    let mac = mac_for(1);
    assert!(verifier.verify_mac(KEY_NO, &UID, 1, &mac));
}

#[test]
fn sdm_wrong_key_number_fails() {
    let verifier = verifier();
    let mac = mac_for(1);
    // key_no 0x03 is not registered.
    assert!(!verifier.verify_mac(0x03, &UID, 1, &mac));
}

#[test]
fn sdm_wrong_key_value_fails() {
    let mut other = [0u8; 16];
    other[0] = 0xff;
    let verifier = SdmVerifier::new().with_key(KEY_NO, other);
    let mac = mac_for(1);
    assert!(!verifier.verify_mac(KEY_NO, &UID, 1, &mac));
}

#[test]
fn sdm_tampered_mac_fails() {
    let verifier = verifier();
    let mut mac = mac_for(1);
    mac[0] ^= 0x01;
    assert!(!verifier.verify_mac(KEY_NO, &UID, 1, &mac));
}

#[test]
fn sdm_wrong_counter_fails() {
    let verifier = verifier();
    let mac = mac_for(1);
    assert!(!verifier.verify_mac(KEY_NO, &UID, 2, &mac));
}

#[test]
fn sdm_wrong_uid_fails() {
    let verifier = verifier();
    let mac = mac_for(1);
    let mut other_uid = UID;
    other_uid[6] ^= 0xff;
    assert!(!verifier.verify_mac(KEY_NO, &other_uid, 1, &mac));
}

#[test]
fn sdm_picc_data_is_uid_then_three_byte_little_endian_counter() {
    // Cross-language: PICCData = UID ‖ SDM Read Counter (3 bytes little-endian).
    let mut expected = UID.to_vec();
    expected.extend_from_slice(&[0x01, 0x00, 0x00]);
    assert_eq!(picc_data(&UID, 0x0000_0001), expected);

    let mut expected = UID.to_vec();
    expected.extend_from_slice(&[0x56, 0x34, 0x12]);
    assert_eq!(picc_data(&UID, 0x0012_3456), expected);

    // The counter is masked to its low 24 bits.
    assert_eq!(picc_data(&UID, 0xff12_3456), expected);
}

#[test]
fn sdm_evidence_verifier_passes_and_fails() {
    let verifier = verifier();
    let mac = mac_for(7);
    let challenge = challenge();

    let evidence = evidence_for(&mac, 7);
    assert_eq!(
        verifier.verify(&evidence, &challenge),
        EvidenceVerdict::Pass
    );

    // A tampered MAC yields a Fail verdict.
    let mut bad_mac = mac;
    bad_mac[7] ^= 0x01;
    let tampered = evidence_for(&bad_mac, 7);
    assert!(matches!(
        verifier.verify(&tampered, &challenge),
        EvidenceVerdict::Fail(_)
    ));

    // Missing raw material yields a Fail verdict, not a panic.
    let mut missing = evidence.clone();
    missing.raw = None;
    assert!(matches!(
        verifier.verify(&missing, &challenge),
        EvidenceVerdict::Fail(_)
    ));
}
