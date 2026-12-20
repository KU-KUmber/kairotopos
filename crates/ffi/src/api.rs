//! Exported operations over the FFI: challenge lifecycle, policy evaluation,
//! payload construction, Ed25519 signing/verification, and policy JSON helpers.
//!
//! Everything here is FS-free and network-free: functions only transform data
//! passed in by the caller. Verification logic itself lives in `kairotopos-core`
//! and the provider crates; this module converts FFI mirrors, calls into the
//! core, and converts the result back.

use std::collections::HashMap;

use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::policy::PolicyEngine;
use kairotopos_core::signer::{Ed25519Signer, Ed25519Verifier, ED25519_ALGORITHM};
use kairotopos_core::types::{
    PresenceEvidence as CoreEvidence, PresencePayload as CorePayload, ProviderId, PAYLOAD_SCHEMA,
};
use kairotopos_core::DEFAULT_ATTESTATION_TTL_MS;

use crate::mirror::{
    parse_metadata, EvaluationResult, GeoHint, PresenceChallenge, PresenceEvidence,
    PresencePayload, SignedPresencePayload, SigningKeypair,
};
use crate::policy::{format_policy_document, parse_policy_document, Policy};
use crate::FfiError;

/// Build a fresh, single-use presence challenge and validate it before returning.
///
/// Every argument is optional:
///
/// * `audience` — optional audience string;
/// * `geo` — optional geofence hint (validated: finite WGS84 coordinates,
///   finite non-negative radius, polygon with at least three vertices);
/// * `metadata_json` — optional JSON **object** string stored as the challenge
///   metadata, e.g. `{"kiosk":"A-12"}`;
/// * `ttl_ms` — lifetime in milliseconds (defaults to the core's 60 000 ms);
/// * `now_ms` — clock override for deterministic tests (defaults to the system
///   clock).
///
/// The challenge is validated with `kairotopos_core::validate_challenge` at
/// `now_ms` before being returned, so an invalid TTL (e.g. `0`) or an
/// overflowing timestamp comes back as an error rather than a bad challenge.
#[uniffi::export]
pub fn create_challenge(
    audience: Option<String>,
    geo: Option<GeoHint>,
    metadata_json: Option<String>,
    ttl_ms: Option<u64>,
    now_ms: Option<u64>,
) -> Result<PresenceChallenge, FfiError> {
    let geo = geo.map(|hint| hint.to_core()).transpose()?;
    let metadata = metadata_json.as_deref().map(parse_metadata).transpose()?;

    let mut builder = ChallengeBuilder::new();
    if let Some(audience) = audience {
        builder = builder.audience(audience);
    }
    if let Some(geo) = geo {
        builder = builder.geo(geo);
    }
    if let Some(metadata) = metadata {
        builder = builder.metadata(metadata);
    }
    if let Some(ttl_ms) = ttl_ms {
        builder = builder.ttl_ms(ttl_ms);
    }
    if let Some(now_ms) = now_ms {
        builder = builder.now_ms(now_ms);
    }

    let challenge = builder.build()?;
    let reference_ms = now_ms.unwrap_or(challenge.issued_at);
    kairotopos_core::validate_challenge(&challenge, reference_ms)?;
    PresenceChallenge::from_core(&challenge)
}

/// Validate a challenge's structure and freshness at `now_ms`.
///
/// Mirrors `kairotopos_core::validate_challenge`: rejects a missing/short
/// nonce (fewer than 12 bytes), `expires_at <= issued_at`, issuance in the
/// future beyond the allowed clock skew, and expired challenges. Mirror
/// conversion also rejects malformed geo/metadata before validation runs.
#[uniffi::export]
pub fn validate_challenge(challenge: PresenceChallenge, now_ms: u64) -> Result<(), FfiError> {
    let core_challenge = challenge.to_core()?;
    kairotopos_core::validate_challenge(&core_challenge, now_ms)?;
    Ok(())
}

/// Evaluate a policy over a set of already-collected evidence (pure, no I/O).
///
/// The FFI equivalent of `PolicyEngine::evaluate`: `evidence` is keyed by
/// `provider_id` (duplicate provider ids are rejected), `degraded` is recorded
/// on the result, and the policy's rule tree is parsed from `Policy::rule_json`
/// and validated first. Missing evidence is treated as zero confidence and
/// recorded in `contributions[].skipped_reason`, exactly as in the core.
#[uniffi::export]
pub fn evaluate_policy(
    policy: Policy,
    evidence: Vec<PresenceEvidence>,
    degraded: bool,
) -> Result<EvaluationResult, FfiError> {
    let core_policy = policy.to_core()?;
    let mut by_provider: HashMap<ProviderId, CoreEvidence> = HashMap::with_capacity(evidence.len());
    for item in &evidence {
        let core_item = item.to_core()?;
        let provider_id = core_item.provider_id.clone();
        if by_provider.insert(provider_id.clone(), core_item).is_some() {
            return Err(FfiError::InvalidEvidence(format!(
                "duplicate evidence for provider_id '{provider_id}'"
            )));
        }
    }
    let result = PolicyEngine::new().evaluate(&core_policy, &by_provider, degraded);
    EvaluationResult::from_core(&result)
}

/// Assemble a signable [`PresencePayload`] from a validated challenge and an
/// evaluation result.
///
/// This mirrors what `PresenceVerifier::verify` returns after it has run the
/// policy (the FFI caller supplies the evidence and evaluation instead of a
/// provider registry):
///
/// * `schema` is set to the core's `PAYLOAD_SCHEMA`
///   (`"kairotopos.attestation/v2"`);
/// * `issued_at` is `now_ms`;
/// * `expires_at` is `min(challenge.expires_at, now_ms + ttl)`, where `ttl`
///   defaults to the core's `DEFAULT_ATTESTATION_TTL_MS` (30 000 ms);
/// * the challenge is validated at `now_ms` first (expired/invalid challenges
///   fail with [`FfiError::InvalidChallenge`]).
///
/// Sign the returned payload with [`sign_payload`].
#[uniffi::export]
pub fn create_payload(
    challenge: PresenceChallenge,
    result: EvaluationResult,
    now_ms: u64,
    attestation_ttl_ms: Option<u64>,
) -> Result<PresencePayload, FfiError> {
    let core_challenge = challenge.to_core()?;
    let core_result = result.to_core()?;
    kairotopos_core::validate_challenge(&core_challenge, now_ms)?;
    let ttl_ms = attestation_ttl_ms.unwrap_or(DEFAULT_ATTESTATION_TTL_MS);
    let expires_at = core_challenge.expires_at.min(now_ms.saturating_add(ttl_ms));
    let payload = CorePayload {
        schema: PAYLOAD_SCHEMA.to_string(),
        challenge: core_challenge,
        result: core_result,
        issued_at: now_ms,
        expires_at,
    };
    PresencePayload::from_core(&payload)
}

/// Sign a presence payload with a 32-byte Ed25519 secret key.
///
/// `secret_key` must be exactly 32 bytes (the Ed25519 seed). `key_id`, when
/// supplied, is embedded in the envelope for key rotation/lookup. The returned
/// envelope carries `algorithm = "Ed25519"` and the base64url (no padding)
/// signature over the canonical payload serialization.
///
/// Use [`generate_signing_keypair`] to create a fresh keypair. This function
/// does not check the payload's freshness or decision — signing is a pure
/// transformation; the server-side verifier checks those.
#[uniffi::export]
pub fn sign_payload(
    payload: PresencePayload,
    secret_key: Vec<u8>,
    key_id: Option<String>,
) -> Result<SignedPresencePayload, FfiError> {
    let secret = key_array(&secret_key, "secret_key")?;
    let core_payload = payload.to_core()?;
    let signer = Ed25519Signer::from_secret(&secret, key_id);
    let envelope = signer.sign_payload(&core_payload)?;
    SignedPresencePayload::from_core(&envelope)
}

/// Verify the Ed25519 signature of a signed presence payload.
///
/// Returns `Ok(true)` when `envelope.algorithm == "Ed25519"` and
/// `envelope.signature` is a valid Ed25519 signature over the canonical
/// serialization of `envelope.payload` under `public_key` (32 bytes). Returns
/// `Ok(false)` for a well-formed envelope that does not verify: a wrong key, a
/// tampered payload, or a non-`"Ed25519"` algorithm label. Malformed signature
/// material (bad base64, wrong length) or an invalid public key is an error.
///
/// `key_id` is a key-lookup hint and is **not** covered by the signature (same
/// as in the core); the verifier must select the public key by `key_id`/
/// envelope context itself.
///
/// **This is a signature check only.** It deliberately does not check payload
/// `schema`, payload/challenge expiry, challenge structure, or that the
/// decision is `Accepted`; those server-side policy checks belong to
/// `kairotopos-verifier`'s `PresencePayloadVerifier` and are not reimplemented
/// in this binding layer.
#[uniffi::export]
pub fn verify_signed_payload(
    envelope: SignedPresencePayload,
    public_key: Vec<u8>,
) -> Result<bool, FfiError> {
    let key = key_array(&public_key, "public_key")?;
    if envelope.algorithm != ED25519_ALGORITHM {
        return Ok(false);
    }
    let core_envelope = envelope.to_core()?;
    let verifier = Ed25519Verifier::from_public(&key)
        .map_err(|error| FfiError::InvalidKey(error.to_string()))?;
    verifier
        .verify_payload(&core_envelope)
        .map_err(|error| FfiError::Verification(error.to_string()))
}

/// Generate a fresh Ed25519 signing keypair.
///
/// Returns a 32-byte secret seed and the matching 32-byte public key. The
/// secret key is generated from the OS CSPRNG by the core (`random_bytes`);
/// store it in platform secure storage and hand only the public key to the
/// server verifier.
#[uniffi::export]
pub fn generate_signing_keypair() -> SigningKeypair {
    let secret_bytes = kairotopos_core::util::random_bytes(32);
    let secret: [u8; 32] = secret_bytes
        .try_into()
        .expect("random_bytes(32) always returns 32 bytes");
    let signer = Ed25519Signer::from_secret(&secret, None);
    SigningKeypair {
        secret_key: secret.to_vec(),
        public_key: signer.public_key_bytes().to_vec(),
    }
}

/// Parse a whole-policy JSON document into a [`Policy`] (see the `policy`
/// module docs for the schema) and validate it.
///
/// The returned record's `rule_json` is the compact canonical serialization of
/// the parsed rule tree. Unknown fields, unknown rule types, empty provider
/// ids, non-finite/negative weights, and out-of-range thresholds are rejected
/// with [`FfiError::InvalidPolicy`].
#[uniffi::export]
pub fn policy_from_json(policy_json: String) -> Result<Policy, FfiError> {
    parse_policy_document(&policy_json)
}

/// Serialize a [`Policy`] as a whole-policy JSON document, validating it first.
#[uniffi::export]
pub fn policy_to_json(policy: Policy) -> Result<String, FfiError> {
    format_policy_document(&policy)
}

/// Extract a 32-byte Ed25519 key, rejecting any other length.
fn key_array(bytes: &[u8], field: &str) -> Result<[u8; 32], FfiError> {
    let length = bytes.len();
    let key: [u8; 32] = bytes.try_into().map_err(|_| {
        FfiError::InvalidKey(format!("{field} must be exactly 32 bytes, got {length}"))
    })?;
    Ok(key)
}
