//! Canonical serialization of presence payloads.

use crate::error::{Error, Result};
use crate::types::PresencePayload;

/// Produce the canonical, deterministic serialization used as the signing input.
///
/// The serialization is deterministic because all fields are serialized in
/// declaration order and all maps use `BTreeMap` (sorted keys), so two equal
/// payloads always produce identical bytes.
pub fn canonicalize_payload(payload: &PresencePayload) -> Result<String> {
    serde_json::to_string(payload).map_err(|e| Error::Serialization(e.to_string()))
}
