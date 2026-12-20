//! Canonical serialization of presence payloads.

use crate::error::{Error, Result};
use crate::types::PresencePayload;

/// Produce the canonical, deterministic serialization used as the signing input.
///
/// Uses **RFC 8785 JSON Canonicalization Scheme (JCS)**: object keys are sorted,
/// numbers are serialized in ECMAScript shortest form (`1.0` → `1`, `-0.0` →
/// `0`, `0.5` → `0.5`), and non-finite numbers are rejected. Unlike
/// `serde_json::to_string`, this output is reproducible by non-Rust verifiers
/// (Swift / Kotlin / Python / Go), so a signed payload can be re-canonicalized
/// and verified in another language.
pub fn canonicalize_payload(payload: &PresencePayload) -> Result<String> {
    serde_jcs::to_string(payload).map_err(|e| Error::Serialization(e.to_string()))
}
