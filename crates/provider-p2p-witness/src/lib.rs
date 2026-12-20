//! # kairotopos-provider-p2p-witness
//!
//! P2P witness presence provider: proves physical co-presence by collecting
//! Ed25519-signed confirmations from nearby *trusted* devices ("witnesses").
//!
//! ## How a verification works
//!
//! 1. [`P2pWitnessProvider::verify`] reads the current challenge nonce and asks
//!    its [`WitnessSource`] to [`discover_peers`](WitnessSource::discover_peers).
//! 2. For every peer it calls [`exchange`](WitnessSource::exchange) with the
//!    challenge nonce (UTF-8 bytes) as `my_proof`. The native layer relays the
//!    request, has the peer sign it, and returns the peer's encoded
//!    [`WitnessProof`].
//! 3. Every returned proof is checked in a fixed order: structure (non-empty
//!    `witness_device_id`), trust (`witness_public_key` is enrolled in
//!    [`P2pWitnessProviderConfig::trusted_witnesses`]), freshness (`t_ms`
//!    within `max_proof_age_ms` and not beyond the allowed clock skew), and
//!    finally the Ed25519 signature over the canonical message
//!    [`witness_signing_message`], which binds `witness_device_id`, the
//!    challenge nonce and `t_ms`.
//! 4. Distinct enrolled witness keys are counted. The provider returns
//!    `base_confidence` only when at least `threshold_k` distinct trusted
//!    witnesses produced a valid proof; otherwise the confidence is `0.0`.
//!
//! ## Mutual confirmation and the wire contract
//!
//! Presence confirmation is mutual: this device challenges each peer with its
//! fresh nonce, and a peer proves it received that nonce and holds a trusted
//! witness key by signing the canonical message for it. The reciprocal half
//! (this device signing the peer's nonce) is performed by the native
//! [`WitnessSource`] when it relays `my_proof`.
//!
//! `my_proof` is the UTF-8 encoding of the challenge nonce. A peer's response is
//! a serialized [`WitnessProof`] (JSON, see [`encode_witness_proof`] and
//! [`decode_witness_proof`]). These bytes are opaque to the rest of the core;
//! only this provider and the native source need to agree on the encoding.
//!
//! ## Fail-closed behavior
//!
//! * A verification rejection is always `Ok(PresenceEvidence { confidence: 0.0, .. })`
//!   with per-reason counters in `raw`; it is never `Err`.
//! * `discover_peers` returning `Err` is an operational failure and propagates.
//! * A single peer's `exchange` returning `Err` only removes that peer's
//!   contribution: an unreachable or misbehaving witness must not erase the
//!   valid confirmations of the other witnesses. If no peers reach quorum the
//!   result is a rejection with `exchange_failures` recorded in `raw`.
//! * Duplicate proofs (same witness public key) count once, so a single
//!   enrolled key cannot satisfy a `k > 1` quorum on its own.
//! * Proofs are never accepted from unenrolled keys, for another nonce, or with
//!   a timestamp outside the freshness window.
//!
//! ## Server-side re-verification
//!
//! Counts alone are not verifiable. In addition to the counters, `raw` carries
//! the **counted (valid) proofs** under [`RAW_PROOFS_KEY`] (`"proofs"`): an
//! array of `{ witness_device_id, witness_public_key, signature, t_ms }`
//! objects with the public key and signature hex-encoded (see
//! [`encode_raw_proofs`] / [`decode_raw_proofs`]). The field is hook-required
//! in `kairotopos-core` privacy (always kept in `Minimal`). The server
//! re-checks each proof's Ed25519 signature over the challenge nonce, the
//! trust list, freshness, dedupe and quorum with
//! [`P2pWitnessEvidenceVerifier`]; it never trusts the client-asserted counts
//! on their own.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use kairotopos_core::challenge::{system_time_ms, ALLOWED_CLOCK_SKEW_MS};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::{Error, Result};

pub mod verifier;

pub use verifier::{P2pWitnessEvidenceConfig, P2pWitnessEvidenceVerifier};

/// Stable provider id referenced by `Rule::provider("p2p-witness")`.
pub const PROVIDER_ID: &str = "p2p-witness";

/// `PresenceEvidence.raw` key under which the counted (valid) witness proofs
/// are persisted for server re-verification. Hook-required: always kept in
/// `Minimal` so [`P2pWitnessEvidenceVerifier`] can re-check the signatures.
pub const RAW_PROOFS_KEY: &str = "proofs";

/// Maximum number of proofs decoded from `raw["proofs"]`. Bounds the work a
/// hostile client can force on the server; the provider never emits more
/// proofs than peers it actually heard from.
pub const MAX_RAW_PROOFS: usize = 256;

/// Domain-separation prefix of the canonical witness message.
const WITNESS_MESSAGE_DOMAIN: &[u8] = b"kairotopos.p2p-witness/v1";

/// Byte length of an Ed25519 public key.
pub const WITNESS_PUBLIC_KEY_LEN: usize = 32;

/// Byte length of an Ed25519 signature.
pub const WITNESS_SIGNATURE_LEN: usize = 64;

/// Upper bound on the encoded size of a single [`WitnessProof`] accepted from a
/// peer, in bytes. Keeps a hostile peer from forcing unbounded parsing work.
pub const MAX_ENCODED_PROOF_BYTES: usize = 8 * 1024;

/// A peer's signed confirmation that it observed the current challenge nonce.
///
/// The signature is an Ed25519 signature by `witness_public_key` over the
/// canonical message returned by [`witness_signing_message`] for
/// `(witness_device_id, challenge_nonce, t_ms)`. The challenge nonce is not
/// stored in the proof itself; it is supplied when the proof is verified, so a
/// signature made for one challenge does not verify for another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessProof {
    /// Stable id of the witnessing device. Must be non-empty.
    pub witness_device_id: String,
    /// The witness's Ed25519 public key (32 bytes). Must be enrolled in
    /// [`P2pWitnessProviderConfig::trusted_witnesses`].
    pub witness_public_key: Vec<u8>,
    /// Ed25519 signature (64 bytes) over the canonical witness message.
    pub signature: Vec<u8>,
    /// Time the witness signed the confirmation, in Unix milliseconds.
    pub t_ms: u64,
}

impl WitnessProof {
    /// Canonical bytes this proof must have signed for `challenge_nonce`.
    pub fn signing_message(&self, challenge_nonce: &str) -> Vec<u8> {
        witness_signing_message(&self.witness_device_id, challenge_nonce, self.t_ms)
    }

    /// Whether `signature` is a valid Ed25519 signature by
    /// `witness_public_key` over this proof's canonical message for
    /// `challenge_nonce`.
    ///
    /// This checks the signature only; it does not check whether the key is
    /// trusted, whether the timestamp is fresh, or whether `t_ms` is
    /// acceptable. Callers must enforce those separately (the provider does).
    /// Uses strict verification, which rejects malleable signatures and
    /// small-order public keys.
    pub fn has_valid_signature(&self, challenge_nonce: &str) -> bool {
        let Ok(key_bytes) =
            <[u8; WITNESS_PUBLIC_KEY_LEN]>::try_from(self.witness_public_key.as_slice())
        else {
            return false;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&key_bytes) else {
            return false;
        };
        let Ok(signature) = Signature::from_slice(&self.signature) else {
            return false;
        };
        verifying_key
            .verify_strict(&self.signing_message(challenge_nonce), &signature)
            .is_ok()
    }
}

/// Canonical message signed by a witness: a domain-separated, unambiguous
/// encoding of `(witness_device_id, challenge_nonce, t_ms)`.
///
/// Layout (all integers big-endian):
///
/// ```text
/// "kairotopos.p2p-witness/v1"
/// || u64(len(witness_device_id)) || witness_device_id (UTF-8)
/// || u64(len(challenge_nonce))   || challenge_nonce (UTF-8)
/// || t_ms (u64)
/// ```
///
/// Length prefixes make the binding unambiguous: `("ab", "c")` and
/// `("a", "bc")` produce different messages. The domain prefix keeps a witness
/// signature from being reusable as a signature over any other protocol
/// message.
pub fn witness_signing_message(
    witness_device_id: &str,
    challenge_nonce: &str,
    t_ms: u64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        WITNESS_MESSAGE_DOMAIN.len() + 16 + witness_device_id.len() + challenge_nonce.len() + 8,
    );
    message.extend_from_slice(WITNESS_MESSAGE_DOMAIN);
    message.extend_from_slice(&(witness_device_id.len() as u64).to_be_bytes());
    message.extend_from_slice(witness_device_id.as_bytes());
    message.extend_from_slice(&(challenge_nonce.len() as u64).to_be_bytes());
    message.extend_from_slice(challenge_nonce.as_bytes());
    message.extend_from_slice(&t_ms.to_be_bytes());
    message
}

/// Serialize a [`WitnessProof`] into the bytes returned by
/// [`WitnessSource::exchange`].
///
/// The encoding is UTF-8 JSON with the field names of [`WitnessProof`]. An
/// encoding larger than [`MAX_ENCODED_PROOF_BYTES`] is rejected so that both
/// sides stay within the same limit.
pub fn encode_witness_proof(proof: &WitnessProof) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(proof)
        .map_err(|e| Error::Serialization(format!("witness proof encode: {e}")))?;
    if bytes.len() > MAX_ENCODED_PROOF_BYTES {
        return Err(Error::Serialization(format!(
            "witness proof encoding is {} bytes, above the {MAX_ENCODED_PROOF_BYTES}-byte limit",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// Parse the bytes returned by [`WitnessSource::exchange`] into a
/// [`WitnessProof`].
///
/// Fails with [`Error::Serialization`] for malformed or oversized input.
/// Callers doing verification treat that as a rejected proof, not as an
/// operational error.
pub fn decode_witness_proof(bytes: &[u8]) -> Result<WitnessProof> {
    if bytes.len() > MAX_ENCODED_PROOF_BYTES {
        return Err(Error::Serialization(format!(
            "witness proof encoding is {} bytes, above the {MAX_ENCODED_PROOF_BYTES}-byte limit",
            bytes.len()
        )));
    }
    serde_json::from_slice(bytes)
        .map_err(|e| Error::Serialization(format!("witness proof decode: {e}")))
}

/// Encode the counted (valid) proofs as the `raw["proofs"]` value.
///
/// The stable encoding is a JSON array of objects
/// `{ "witness_device_id": String, "witness_public_key": <64 hex chars>,
/// "signature": <128 hex chars>, "t_ms": <Unix ms> }`: lowercase hex for the
/// 32-byte Ed25519 public key and the 64-byte signature. Decode it with
/// [`decode_raw_proofs`].
pub fn encode_raw_proofs(proofs: &[WitnessProof]) -> Value {
    Value::Array(
        proofs
            .iter()
            .map(|proof| {
                json!({
                    "witness_device_id": proof.witness_device_id.as_str(),
                    "witness_public_key": hex_encode(&proof.witness_public_key),
                    "signature": hex_encode(&proof.signature),
                    "t_ms": proof.t_ms,
                })
            })
            .collect(),
    )
}

/// Decode `raw["proofs"]` back into [`WitnessProof`]s.
///
/// Accepts the encoding produced by [`encode_raw_proofs`] (hex is accepted in
/// either case on input, emitted lowercase). Fails closed on a non-array, an
/// array longer than [`MAX_RAW_PROOFS`], a missing/mistyped field, or a key /
/// signature of the wrong length. Trust and signature verification are the
/// caller's job (see [`P2pWitnessEvidenceVerifier`]).
pub fn decode_raw_proofs(value: &Value) -> Result<Vec<WitnessProof>> {
    let Some(items) = value.as_array() else {
        return Err(Error::Serialization(
            "raw proofs must be an array".to_string(),
        ));
    };
    if items.len() > MAX_RAW_PROOFS {
        return Err(Error::Serialization(format!(
            "raw proofs array has {} entries, above the {MAX_RAW_PROOFS}-entry limit",
            items.len()
        )));
    }
    let mut proofs = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let Some(object) = item.as_object() else {
            return Err(Error::Serialization(format!(
                "raw proofs[{index}] must be an object"
            )));
        };
        let witness_device_id = object
            .get("witness_device_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::Serialization(format!(
                    "raw proofs[{index}] is missing a string witness_device_id"
                ))
            })?;
        let witness_public_key = object
            .get("witness_public_key")
            .and_then(Value::as_str)
            .and_then(hex_decode)
            .ok_or_else(|| {
                Error::Serialization(format!(
                    "raw proofs[{index}] has an invalid witness_public_key"
                ))
            })?;
        if witness_public_key.len() != WITNESS_PUBLIC_KEY_LEN {
            return Err(Error::Serialization(format!(
                "raw proofs[{index}] witness_public_key is {} bytes, expected {WITNESS_PUBLIC_KEY_LEN}",
                witness_public_key.len()
            )));
        }
        let signature = object
            .get("signature")
            .and_then(Value::as_str)
            .and_then(hex_decode)
            .ok_or_else(|| {
                Error::Serialization(format!("raw proofs[{index}] has an invalid signature"))
            })?;
        if signature.len() != WITNESS_SIGNATURE_LEN {
            return Err(Error::Serialization(format!(
                "raw proofs[{index}] signature is {} bytes, expected {WITNESS_SIGNATURE_LEN}",
                signature.len()
            )));
        }
        let Some(t_ms) = object.get("t_ms").and_then(Value::as_u64) else {
            return Err(Error::Serialization(format!(
                "raw proofs[{index}] is missing an unsigned integer t_ms"
            )));
        };
        proofs.push(WitnessProof {
            witness_device_id: witness_device_id.to_string(),
            witness_public_key,
            signature,
            t_ms,
        });
    }
    Ok(proofs)
}

/// The peer/network abstraction the native or FFI layer implements.
pub trait WitnessSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;

    /// Discover peers that are currently nearby and able to act as witnesses.
    ///
    /// Returning `Err` means the witness subsystem itself is unavailable; the
    /// provider propagates it from
    /// [`verify`](PresenceProvider::verify).
    fn discover_peers(&self) -> Result<Vec<String>>;

    /// Ask `peer_id` to witness the challenge nonce and return its encoded
    /// [`WitnessProof`].
    ///
    /// `my_proof` is the UTF-8 encoding of the current challenge nonce. The
    /// native layer relays it to the peer, has the peer sign the canonical
    /// message for this device's nonce, and returns the peer's serialized
    /// proof (see [`encode_witness_proof`]).
    ///
    /// Returning `Err` means this particular peer could not be reached or
    /// failed to answer; the provider records the failure and continues with
    /// the remaining peers. To fail the whole verification because the local
    /// subsystem is unusable, return `Err` from
    /// [`discover_peers`](Self::discover_peers) instead.
    fn exchange(&self, peer_id: String, my_proof: Vec<u8>) -> Result<Vec<u8>>;
}

/// Tunable thresholds for the P2P witness provider.
#[derive(Debug, Clone)]
pub struct P2pWitnessProviderConfig {
    /// Enrolled Ed25519 public keys of devices trusted to act as witnesses.
    /// Each entry must be a non-weak 32-byte Ed25519 public key.
    ///
    /// Empty by default: fail closed until the operator enrolls the trusted
    /// witness devices.
    pub trusted_witnesses: Vec<Vec<u8>>,
    /// Minimum number of *distinct* trusted witnesses with a valid proof.
    /// Must be at least 1.
    ///
    /// Defaults to `2` (anti-collusion): a single enrolled key — or a single
    /// compromised device — must not be able to satisfy the quorum on its own.
    pub threshold_k: usize,
    /// Reject proofs older than this many milliseconds. Must be > 0.
    pub max_proof_age_ms: u64,
    /// Upper confidence bound when the threshold is met. Must be within [0, 1].
    pub base_confidence: f64,
}

impl Default for P2pWitnessProviderConfig {
    fn default() -> Self {
        Self {
            trusted_witnesses: Vec::new(),
            threshold_k: 2,
            max_proof_age_ms: 30_000,
            base_confidence: 0.85,
        }
    }
}

impl P2pWitnessProviderConfig {
    /// Validate that every field is sane and every trust anchor is a usable
    /// Ed25519 public key.
    ///
    /// Returns `Err` with a message describing the first invalid field.
    ///
    /// The trust list is intentionally not required to hold at least
    /// `threshold_k` keys: an under-provisioned trust list can never reach
    /// quorum and simply fails closed during verification.
    pub fn validate(&self) -> std::result::Result<(), String> {
        let mut seen: HashSet<&[u8]> = HashSet::new();
        for (index, key) in self.trusted_witnesses.iter().enumerate() {
            if decode_trusted_key(key).is_none() {
                return Err(format!(
                    "trusted_witnesses[{index}] is not a valid non-weak 32-byte Ed25519 public key"
                ));
            }
            if !seen.insert(key.as_slice()) {
                return Err(format!(
                    "trusted_witnesses[{index}] duplicates an earlier trust anchor"
                ));
            }
        }
        if self.threshold_k == 0 {
            return Err("threshold_k must be at least 1".to_string());
        }
        if self.max_proof_age_ms == 0 {
            return Err("max_proof_age_ms must be > 0".to_string());
        }
        if !(0.0..=1.0).contains(&self.base_confidence) {
            return Err(format!(
                "base_confidence must be within [0.0, 1.0], got {}",
                self.base_confidence
            ));
        }
        Ok(())
    }

    /// Return a copy with invalid or unsafe fields repaired:
    ///
    /// * malformed, weak, or duplicate trust anchors are dropped (fail closed:
    ///   the trust set only shrinks);
    /// * `threshold_k == 0` becomes the default threshold;
    /// * `max_proof_age_ms == 0` becomes the default age window;
    /// * a non-finite `base_confidence` becomes the default and a finite one is
    ///   clamped to `[0, 1]`.
    ///
    /// [`with_config`](P2pWitnessProvider::with_config) applies this
    /// automatically, so the provider can never emit a non-finite confidence or
    /// run with a zero quorum. Use [`validate`](Self::validate) first to reject
    /// a bad config explicitly.
    pub fn sanitized(&self) -> Self {
        let defaults = Self::default();
        let mut seen: HashSet<&[u8]> = HashSet::new();
        let mut trusted_witnesses = Vec::with_capacity(self.trusted_witnesses.len());
        for key in &self.trusted_witnesses {
            if decode_trusted_key(key).is_some() && seen.insert(key.as_slice()) {
                trusted_witnesses.push(key.clone());
            }
        }
        Self {
            trusted_witnesses,
            threshold_k: if self.threshold_k == 0 {
                defaults.threshold_k
            } else {
                self.threshold_k
            },
            max_proof_age_ms: if self.max_proof_age_ms == 0 {
                defaults.max_proof_age_ms
            } else {
                self.max_proof_age_ms
            },
            base_confidence: if self.base_confidence.is_finite() {
                self.base_confidence.clamp(0.0, 1.0)
            } else {
                defaults.base_confidence
            },
        }
    }
}

/// P2P witness presence provider.
pub struct P2pWitnessProvider {
    source: Arc<dyn WitnessSource>,
    config: P2pWitnessProviderConfig,
    now_ms: Option<u64>,
}

/// Alias mirroring the `*PresenceProvider` naming used by the other providers.
pub type P2pWitnessPresenceProvider = P2pWitnessProvider;

impl P2pWitnessProvider {
    /// Create a provider with the default (empty, fail-closed) configuration.
    pub fn new(source: Arc<dyn WitnessSource>) -> Self {
        Self {
            source,
            config: P2pWitnessProviderConfig::default(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields so that the
    /// provider can never emit non-finite confidence or run with a zero
    /// quorum. Use [`P2pWitnessProviderConfig::validate`] first to reject a bad
    /// config explicitly.
    pub fn with_config(mut self, config: P2pWitnessProviderConfig) -> Self {
        self.config = config.sanitized();
        self
    }

    /// Override the current time for deterministic tests.
    pub fn with_now_ms(mut self, now_ms: u64) -> Self {
        self.now_ms = Some(now_ms);
        self
    }

    fn now(&self) -> Result<u64> {
        match self.now_ms {
            Some(ms) => Ok(ms),
            None => system_time_ms(),
        }
    }

    fn evidence(
        &self,
        challenge: &PresenceChallenge,
        collected_at: u64,
        confidence: f64,
        tally: &Tally,
    ) -> PresenceEvidence {
        // Stale proofs and signatures that fail over the current nonce are
        // replay indicators; surface them even if other witnesses reached
        // quorum.
        let anti_spoof = if tally.is_suspicious() {
            Some(AntiSpoofSignals {
                replay_detected: Some(true),
                ..AntiSpoofSignals::default()
            })
        } else {
            None
        };
        PresenceEvidence {
            provider_id: self.id(),
            kind: EvidenceKind::P2pWitness,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence: confidence.clamp(0.0, 1.0),
            raw: Some(tally.to_raw()),
            anti_spoof,
        }
    }

    /// Classify one proof against the trust list, freshness window and current
    /// challenge nonce.
    fn classify(
        &self,
        proof: &WitnessProof,
        challenge_nonce: &str,
        now_ms: u64,
        trusted: &HashSet<&[u8]>,
    ) -> ProofVerdict {
        // 1. Structural sanity.
        if proof.witness_device_id.trim().is_empty() {
            return ProofVerdict::Rejected(Rejection::EmptyDeviceId);
        }
        // 2. Trust anchor: the signing key must be enrolled.
        if !trusted.contains(proof.witness_public_key.as_slice()) {
            return ProofVerdict::Rejected(Rejection::UntrustedKey);
        }
        // 3. Freshness: reject far-future timestamps (which would never go
        //    stale) and proofs older than the configured window. A small
        //    forward skew is tolerated, matching the challenge clock policy.
        if proof.t_ms > now_ms.saturating_add(ALLOWED_CLOCK_SKEW_MS) {
            return ProofVerdict::Rejected(Rejection::Future);
        }
        if now_ms.saturating_sub(proof.t_ms) > self.config.max_proof_age_ms {
            return ProofVerdict::Rejected(Rejection::Stale);
        }
        // 4. Signature over the canonical message binding device id, the
        //    current challenge nonce and t_ms.
        if !proof.has_valid_signature(challenge_nonce) {
            return ProofVerdict::Rejected(Rejection::BadSignature);
        }
        ProofVerdict::Valid
    }
}

impl PresenceProvider for P2pWitnessProvider {
    fn id(&self) -> ProviderId {
        PROVIDER_ID.to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        // `with_config` sanitizes zero to one, but keep a local guard so a
        // zero quorum can never accept without any witness.
        let required = self.config.threshold_k.max(1);
        let mut tally = Tally {
            threshold_k: required,
            ..Tally::default()
        };

        // An empty nonce is structurally invalid; fail closed without touching
        // the peers (the core validates challenges before providers run, so
        // this only guards direct calls).
        if challenge.nonce.trim().is_empty() {
            tally.rejection_reason = Some("empty_nonce");
            return Ok(self.evidence(challenge, now_ms, 0.0, &tally));
        }

        let peers = self.source.discover_peers()?;
        tally.peers_discovered = peers.len();

        let trusted: HashSet<&[u8]> = self
            .config
            .trusted_witnesses
            .iter()
            .map(Vec::as_slice)
            .collect();
        let request = challenge.nonce.as_bytes().to_vec();
        let mut counted_keys: HashSet<Vec<u8>> = HashSet::new();

        for peer_id in peers {
            let response = match self.source.exchange(peer_id, request.clone()) {
                Ok(response) => response,
                Err(_) => {
                    // One unreachable peer must not erase the other witnesses.
                    tally.exchange_failures += 1;
                    continue;
                }
            };
            tally.responses_received += 1;

            let proof = match decode_witness_proof(&response) {
                Ok(proof) => proof,
                Err(_) => {
                    tally.malformed_proofs += 1;
                    continue;
                }
            };

            match self.classify(&proof, &challenge.nonce, now_ms, &trusted) {
                ProofVerdict::Valid => {
                    if counted_keys.insert(proof.witness_public_key.clone()) {
                        tally.valid_proofs += 1;
                        tally.proofs.push(proof);
                    } else {
                        tally.duplicate_proofs += 1;
                    }
                }
                ProofVerdict::Rejected(rejection) => tally.reject(rejection),
            }
        }

        let quorum_met = tally.valid_proofs >= required;
        if !quorum_met {
            tally.rejection_reason = Some("insufficient_valid_witnesses");
        }
        let confidence = if quorum_met {
            self.config.base_confidence.clamp(0.0, 1.0)
        } else {
            0.0
        };
        Ok(self.evidence(challenge, now_ms, confidence, &tally))
    }
}

/// Decode a trust anchor: exactly 32 bytes, a valid Ed25519 compressed point,
/// and not a small-order (weak) key.
fn decode_trusted_key(bytes: &[u8]) -> Option<VerifyingKey> {
    let array: [u8; WITNESS_PUBLIC_KEY_LEN] = bytes.try_into().ok()?;
    let key = VerifyingKey::from_bytes(&array).ok()?;
    if key.is_weak() {
        None
    } else {
        Some(key)
    }
}

/// Outcome of classifying a single proof.
enum ProofVerdict {
    Valid,
    Rejected(Rejection),
}

/// Why a single proof did not count. The first failing check wins.
#[derive(Debug, Clone, Copy)]
enum Rejection {
    EmptyDeviceId,
    UntrustedKey,
    Stale,
    Future,
    BadSignature,
}

/// Per-verification counters and the rejection reason, surfaced in
/// `PresenceEvidence.raw` so the failure is observable.
#[derive(Debug, Default)]
struct Tally {
    threshold_k: usize,
    peers_discovered: usize,
    responses_received: usize,
    exchange_failures: usize,
    malformed_proofs: usize,
    valid_proofs: usize,
    duplicate_proofs: usize,
    rejected_empty_device_id: usize,
    rejected_untrusted_key: usize,
    rejected_stale: usize,
    rejected_future: usize,
    rejected_bad_signature: usize,
    rejection_reason: Option<&'static str>,
    /// The counted (valid) proofs: one per distinct trusted witness key, in
    /// the order they were accepted. Persisted under `raw["proofs"]` so the
    /// server can re-verify them instead of trusting the counters.
    proofs: Vec<WitnessProof>,
}

impl Tally {
    fn reject(&mut self, rejection: Rejection) {
        match rejection {
            Rejection::EmptyDeviceId => self.rejected_empty_device_id += 1,
            Rejection::UntrustedKey => self.rejected_untrusted_key += 1,
            Rejection::Stale => self.rejected_stale += 1,
            Rejection::Future => self.rejected_future += 1,
            Rejection::BadSignature => self.rejected_bad_signature += 1,
        }
    }

    /// Whether any rejected proof looked like a replay: stale, or a signature
    /// that does not cover the current challenge nonce / proof contents.
    fn is_suspicious(&self) -> bool {
        self.rejected_stale > 0 || self.rejected_bad_signature > 0
    }

    fn to_raw(&self) -> BTreeMap<String, Value> {
        let counts = [
            ("threshold_k", self.threshold_k),
            ("peers_discovered", self.peers_discovered),
            ("responses_received", self.responses_received),
            ("exchange_failures", self.exchange_failures),
            ("malformed_proofs", self.malformed_proofs),
            ("valid_proofs", self.valid_proofs),
            ("duplicate_proofs", self.duplicate_proofs),
            ("rejected_empty_device_id", self.rejected_empty_device_id),
            ("rejected_untrusted_key", self.rejected_untrusted_key),
            ("rejected_stale", self.rejected_stale),
            ("rejected_future", self.rejected_future),
            ("rejected_bad_signature", self.rejected_bad_signature),
        ];
        let mut raw = BTreeMap::new();
        for (name, count) in counts {
            raw.insert(
                name.to_string(),
                Value::from(u64::try_from(count).unwrap_or(u64::MAX)),
            );
        }
        raw.insert(RAW_PROOFS_KEY.to_string(), encode_raw_proofs(&self.proofs));
        if let Some(reason) = self.rejection_reason {
            raw.insert("rejection_reason".to_string(), Value::from(reason));
        }
        raw
    }
}

/// Lowercase hex encoding for the `raw["proofs"]` fields.
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// Hex decoding for the `raw["proofs"]` fields (either case accepted).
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
