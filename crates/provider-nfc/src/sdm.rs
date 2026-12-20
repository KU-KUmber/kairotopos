//! NTAG 424 DNA Secure Dynamic Messaging (SDM) verification — server-side.
//!
//! SDM authenticates the **tag** and binds a tap to the tag's monotonically
//! increasing read counter. It is **not** reader-proximity proof by itself: an
//! NFC read is a touch channel (typically ≤ 4 cm), and SDM proves the tag
//! produced a valid AES-CMAC over `PICCData = UID ‖ SDM Read Counter` with a
//! provisioned key. A clone of the UID cannot forge the MAC, so SDM is tag
//! authentication + tap freshness, and must be fused with the physical tap
//! channel (and a challenge/NDEF nonce binding) to count as presence.
//!
//! The construction follows NXP AN12196:
//!
//! ```text
//! PICCData   = UID (7 bytes) ‖ SDM Read Counter (3 bytes, little-endian)
//! SDM MAC    = first 8 bytes of AES-128-CMAC(K_SDM_MAC, PICCData)
//! ```
//!
//! This module implements only the **MAC** part. The optional encrypted
//! PICCData / SDM file-data mode (AES-128-CBC under a separate key) is a
//! follow-up; it is not needed to verify the tag-authenticated counter.

use std::collections::HashMap;

use aes::Aes128;
use cmac::{Cmac, Mac};

use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::types::{PresenceChallenge, PresenceEvidence, ProviderId};
use serde_json::Value;

type AesCmac = Cmac<Aes128>;

/// Number of bytes of the 16-byte AES-CMAC that NTAG 424 DNA exposes as the SDM
/// MAC in the mirrored/NDEF data.
pub const SDM_MAC_LEN: usize = 8;

/// Server-side verifier for NTAG 424 DNA Secure Dynamic Messaging.
#[derive(Debug, Clone, Default)]
pub struct SdmVerifier {
    /// `key_no → AES-128 SDM MAC key`.
    keys: HashMap<u8, [u8; 16]>,
}

impl SdmVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an AES-128 SDM key for `key_no`. NTAG 424 DNA supports key
    /// numbers `0x00`–`0x03`; the tag selects which key it uses, so the server
    /// must have every provisioned key enrolled here.
    pub fn with_key(mut self, key_no: u8, key: [u8; 16]) -> Self {
        self.keys.insert(key_no, key);
        self
    }

    /// Verify an SDM MAC for `(key_no, uid, read_counter)`.
    ///
    /// Returns `true` when `mac` equals the first [`SDM_MAC_LEN`] bytes of
    /// `AES-CMAC(key, UID ‖ read_counter)`; `false` for a wrong key, a missing
    /// key, or any mismatch. Comparison is constant-time.
    ///
    /// (Named `verify_mac` to avoid colliding with the [`EvidenceVerifier::verify`]
    /// trait method, which re-verifies a whole [`PresenceEvidence`] from `raw`.)
    pub fn verify_mac(
        &self,
        key_no: u8,
        uid: &[u8],
        read_counter: u32,
        mac: &[u8; SDM_MAC_LEN],
    ) -> bool {
        let Some(key) = self.keys.get(&key_no) else {
            return false;
        };
        let expected = sdm_mac(key, uid, read_counter);
        constant_time_eq(&expected[..SDM_MAC_LEN], mac)
    }
}

impl EvidenceVerifier for SdmVerifier {
    fn provider_id(&self) -> ProviderId {
        "nfc".to_string()
    }

    /// Re-verify NFC SDM evidence from its `raw` map.
    ///
    /// Expects `raw` to carry `uid_hex` (lowercase hex), `read_counter`
    /// (number), `sdm_key_no` (number) and `sdm_mac` (lowercase hex, 8 bytes).
    /// A `Fail` is returned when any field is missing or malformed, or when the
    /// MAC does not verify; the application injects this hook (it is not
    /// registered automatically).
    fn verify(
        &self,
        evidence: &PresenceEvidence,
        _challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        let Some(raw) = evidence.raw.as_ref() else {
            return EvidenceVerdict::Fail("nfc evidence has no raw SDM material".to_string());
        };
        let Some(uid) = raw
            .get("uid_hex")
            .and_then(Value::as_str)
            .and_then(hex_decode)
        else {
            return EvidenceVerdict::Fail(
                "nfc SDM evidence is missing a valid uid_hex".to_string(),
            );
        };
        let Some(counter) = raw.get("read_counter").and_then(Value::as_u64) else {
            return EvidenceVerdict::Fail("nfc SDM evidence is missing read_counter".to_string());
        };
        let Some(key_no) = raw.get("sdm_key_no").and_then(Value::as_u64) else {
            return EvidenceVerdict::Fail("nfc SDM evidence is missing sdm_key_no".to_string());
        };
        let Some(mac) = raw
            .get("sdm_mac")
            .and_then(Value::as_str)
            .and_then(hex_decode)
        else {
            return EvidenceVerdict::Fail(
                "nfc SDM evidence is missing a valid sdm_mac".to_string(),
            );
        };
        let mac: [u8; SDM_MAC_LEN] = match mac.as_slice().try_into() {
            Ok(mac) => mac,
            Err(_) => {
                return EvidenceVerdict::Fail("nfc SDM mac has the wrong length".to_string());
            }
        };
        let counter: u32 = match counter.try_into() {
            Ok(counter) => counter,
            Err(_) => return EvidenceVerdict::Fail("nfc SDM counter overflows u32".to_string()),
        };
        let key_no: u8 = match key_no.try_into() {
            Ok(key_no) => key_no,
            Err(_) => return EvidenceVerdict::Fail("nfc SDM key_no overflows u8".to_string()),
        };
        if self.verify_mac(key_no, &uid, counter, &mac) {
            EvidenceVerdict::Pass
        } else {
            EvidenceVerdict::Fail("nfc SDM MAC verification failed".to_string())
        }
    }
}

/// Compute the full 16-byte AES-128-CMAC over `PICCData = UID ‖ read_counter`.
///
/// `read_counter` is masked to its low 24 bits and encoded as 3 bytes
/// little-endian, matching NTAG 424 DNA's SDM Read Counter.
pub fn sdm_mac(key: &[u8; 16], uid: &[u8], read_counter: u32) -> [u8; 16] {
    let picc_data = picc_data(uid, read_counter);
    let mut mac = AesCmac::new_from_slice(key).expect("AES-128 accepts 16-byte keys");
    mac.update(&picc_data);
    mac.finalize().into_bytes().into()
}

/// Build `PICCData = UID ‖ SDM Read Counter (3 bytes, little-endian)`.
///
/// Exposed for cross-language test vectors: a Swift/Kotlin/Go verifier must
/// reconstruct the exact same bytes before computing the CMAC.
pub fn picc_data(uid: &[u8], read_counter: u32) -> Vec<u8> {
    let mut data = Vec::with_capacity(uid.len() + 3);
    data.extend_from_slice(uid);
    data.extend_from_slice(&(read_counter & 0x00ff_ffff).to_le_bytes()[..3]);
    data
}

/// Constant-time byte-slice equality.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Lowercase hex decoding for the `uid_hex` / `sdm_mac` raw fields.
fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_value(chunk[0])?;
        let lo = hex_value(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
