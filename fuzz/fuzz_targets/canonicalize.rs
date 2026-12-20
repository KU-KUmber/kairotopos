#![no_main]

use libfuzzer_sys::fuzz_target;

use kairotopos_core::types::PresencePayload;
use kairotopos_core::{canonicalize_payload, util::base64url_decode};

/// Fuzz the canonicalization pipeline: parse arbitrary bytes as a payload; if it
/// parses, canonicalization must be a fixed point (re-canonicalizing the output
/// must not change it). Also fuzz the base64url decoder for panics on arbitrary
/// ASCII input.
fuzz_target!(|data: &[u8]| {
    if let Ok(payload) = serde_json::from_slice::<PresencePayload>(data) {
        if let Ok(canonical) = canonicalize_payload(&payload) {
            if let Ok(parsed) = serde_json::from_str::<PresencePayload>(&canonical) {
                if let Ok(again) = canonicalize_payload(&parsed) {
                    assert_eq!(canonical, again, "canonicalization is not a fixed point");
                }
            }
        }
    }
    // Never panic on arbitrary input.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = base64url_decode(text);
    }
});
