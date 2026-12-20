//! # kairotopos-provider-nfc
//!
//! NFC presence provider: proves physical proximity through a near-field tap
//! (NFC is a touch channel, typically ≤ 4 cm) and binds the tap to the fresh
//! challenge nonce and, for NTAG 424 DNA tags, to a strictly increasing read
//! counter.
//!
//! The provider is **pure logic**: it consumes tag reads through the
//! [`NfcSource`] trait, which the native/FFI layer implements. A clean tap on
//! an enrolled tag is a strong proximity factor, so the default confidence
//! ceiling is [`NfcProviderConfig::base_confidence`] = 0.95.
//!
//! ## Verification order (fixed, deterministic, fail-closed)
//!
//! 1. Structural sanity: the UID and the challenge nonce must be non-empty.
//! 2. Trust anchor: the UID must be listed in
//!    [`NfcProviderConfig::trusted_uids`]; an empty list trusts **no** tag.
//! 3. Freshness: reject reads timestamped more than 5 s in the future and
//!    reads older than [`NfcProviderConfig::max_read_age_ms`].
//! 4. Anti-replay counter: `read_counter` must be present and strictly greater
//!    than the last counter accepted for the UID (see "Replay caveats").
//! 5. NDEF nonce binding: with [`NfcProviderConfig::require_ndef_nonce`] (the
//!    default), the tag's NDEF payload must contain the challenge **nonce**
//!    (not the challenge id) as a contiguous run of its UTF-8 bytes, i.e.
//!    `challenge.nonce.as_bytes()`. The native layer writes the nonce into the
//!    tag's NDEF payload (or supplies a provisioned payload that echoes it).
//!    The nonce must be at least 12 bytes, matching `validate_challenge`, so
//!    that a short nonce cannot match a payload by accident.
//! 6. Optional keyed custom-HMAC check: when an HMAC key is configured with
//!    [`NfcPresenceProvider::with_hmac_key`], a challenge-bound HMAC response is
//!    read through [`NfcSource::read_challenge_hmac`] and must equal
//!    [`challenge_hmac_response`]`(key, uid, challenge.nonce.as_bytes())`.
//! 7. Confidence: `base_confidence` for a tag that passed every check.
//!
//! Every rejection returns `Ok(PresenceEvidence { confidence: 0.0, .. })` with
//! a `raw["rejection_reason"]` entry; freshness and replay failures also set
//! `anti_spoof.replay_detected = true`. `Err` is reserved for operational
//! failures of the source or the clock.
//!
//! ## Replay caveats
//!
//! The read counter is a value *reported by the tag*. This provider keeps a
//! per-UID high-water mark in memory and requires every accepted read to carry
//! a strictly greater counter; a missing counter fails closed. The watermark
//! resets when the provider instance is dropped, so a process restart re-opens
//! a replay window unless the caller persists the watermark and restores it
//! with [`NfcPresenceProvider::with_last_accepted_counter`] (read it back with
//! [`NfcPresenceProvider::last_accepted_counter`]). The NDEF nonce binding and
//! the short `max_read_age_ms` window limit that window further.
//!
//! A UID and an NDEF payload can be cloned onto a blank tag or emulated, and a
//! cloned tag can report arbitrary counters and a fresh NDEF nonce. NTAG 424
//! DNA **AES-CMAC** SDM verification (the NXP `PICCData` / `CMAC` construction)
//! lives in [`crate::sdm`] — the server-side [`SdmVerifier`]. The keyed check
//! here is a deliberately simple provider-level `HMAC-SHA256` response bound to
//! the UID and challenge nonce; it is **not** wire-compatible with NTAG 424 DNA
//! SDM messages. SDM authenticates the tag and binds a tap to the tag read
//! counter — it is tag authentication + tap freshness, **not** reader-proximity
//! proof.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use kairotopos_core::challenge::{system_time_ms, ALLOWED_CLOCK_SKEW_MS};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;
use serde_json::Value;

pub mod sdm;

pub use sdm::{picc_data, sdm_mac, SdmVerifier, SDM_MAC_LEN};

type HmacSha256 = Hmac<Sha256>;

/// Default upper confidence bound for a clean, verified tap. Near-field NFC is
/// a strong proximity factor.
const DEFAULT_BASE_CONFIDENCE: f64 = 0.95;

/// Default freshness window for a tag read (ms). A tap is read and verified
/// immediately, so a read older than ten seconds is treated as a replay.
const DEFAULT_MAX_READ_AGE_MS: u64 = 10_000;

/// Minimum challenge-nonce length (bytes) accepted for NDEF nonce binding.
///
/// Matches the minimum enforced by
/// `kairotopos_core::challenge::validate_challenge`: shorter nonces are too
/// easy to guess or to match by accident, so a challenge-bound verification
/// fails closed.
const MIN_NDEF_NONCE_BYTES: usize = 12;

/// Maximum amount by which a read timestamp may lead the provider clock (ms).
///
/// Aligned with the core challenge clock-skew tolerance so that a read taken
/// just after `now_ms` was sampled, or a small source clock skew, is tolerated.
const MAX_FUTURE_READ_SKEW_MS: u64 = ALLOWED_CLOCK_SKEW_MS;

/// Domain-separation prefix for the provider-level keyed custom-HMAC response.
const HMAC_DOMAIN: &[u8] = b"kairotopos.nfc.hmac/v1";

/// `raw` map key naming the rejection reason on a fail-closed result.
const RAW_REJECTION_REASON: &str = "rejection_reason";

/// A single NFC tag read. Field types are FFI-mappable by design.
#[derive(Debug, Clone, PartialEq)]
pub struct NfcTag {
    /// Tag UID (typically 4, 7, 8 or 10 bytes depending on the tag family).
    /// Must match an entry in [`NfcProviderConfig::trusted_uids`].
    pub uid: Vec<u8>,
    /// Raw NDEF payload bytes read from the tag. The provider does not parse
    /// NDEF records; it searches these bytes for the challenge nonce.
    pub ndef_payload: Option<Vec<u8>>,
    /// Optional custom-HMAC message captured during the read, when the native
    /// layer obtained one. Informational only: it is never trusted on its own.
    /// The keyed custom-HMAC check uses a fresh
    /// [`NfcSource::read_challenge_hmac`] response instead.
    pub hmac_message: Option<Vec<u8>>,
    /// NTAG 424 DNA read counter (incremented on each read). Required: a tag
    /// read without a counter fails closed as a replay risk.
    pub read_counter: Option<u32>,
    /// Time the tag was read, in Unix milliseconds.
    pub read_at_ms: u64,
}

/// The hardware abstraction the native/FFI layer implements.
pub trait NfcSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// Read the presented tag: UID, NDEF payload, optional custom-HMAC message,
    /// and read counter. `Err` is an operational failure (no tag presented, I/O
    /// error), not a verification rejection.
    fn read_tag(&self) -> Result<NfcTag>;
    /// Request a fresh custom-HMAC response for `uid` bound to `challenge` (the
    /// challenge nonce bytes).
    ///
    /// Called only when an HMAC key is configured on the provider. The returned
    /// message must equal [`challenge_hmac_response`]`(key, uid, challenge)` for that
    /// key. `Err` is an operational failure that is propagated to the caller.
    fn read_challenge_hmac(&self, uid: Vec<u8>, challenge: Vec<u8>) -> Result<Vec<u8>>;
}

/// Tunable thresholds and trust anchors for the NFC provider.
#[derive(Debug, Clone, PartialEq)]
pub struct NfcProviderConfig {
    /// UIDs of the tags trusted to prove presence. Each entry is compared
    /// byte-for-byte with the read UID. An empty list trusts **no** tag; this
    /// is the secure default until an operator enrolls tags. Empty entries are
    /// rejected by [`validate`](Self::validate) and dropped by
    /// [`sanitized`](Self::sanitized).
    pub trusted_uids: Vec<Vec<u8>>,
    /// Upper confidence bound for a clean, verified tap. Must be finite and
    /// within `[0, 1]`; defaults to `0.95` because near-field NFC is a strong
    /// presence factor.
    pub base_confidence: f64,
    /// Reject a read whose `read_at_ms` is older than this many milliseconds.
    /// Defaults to `10_000` (a tap is verified immediately).
    pub max_read_age_ms: u64,
    /// Require the NDEF payload to contain the challenge nonce (UTF-8 bytes).
    /// Defaults to `true`; only disable for tags whose NDEF payload cannot
    /// carry a nonce, accepting the weaker freshness/replay guarantees that
    /// remain.
    pub require_ndef_nonce: bool,
}

impl Default for NfcProviderConfig {
    fn default() -> Self {
        Self {
            // Empty by default: fail closed until the operator enrolls tags.
            trusted_uids: Vec::new(),
            base_confidence: DEFAULT_BASE_CONFIDENCE,
            max_read_age_ms: DEFAULT_MAX_READ_AGE_MS,
            require_ndef_nonce: true,
        }
    }
}

impl NfcProviderConfig {
    /// Validate that every threshold is sane and every trust anchor is usable.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !(0.0..=1.0).contains(&self.base_confidence) {
            return Err(format!(
                "base_confidence must be within [0.0, 1.0], got {}",
                self.base_confidence
            ));
        }
        for (index, uid) in self.trusted_uids.iter().enumerate() {
            if uid.is_empty() {
                return Err(format!("trusted_uids[{index}] must not be empty"));
            }
        }
        Ok(())
    }

    /// Return a copy with any invalid field replaced by its default value.
    ///
    /// This guarantees `base_confidence` is finite and within `[0, 1]` even
    /// when a caller builds a config by hand and skips [`validate`](Self::validate),
    /// and it drops empty `trusted_uids` entries that could otherwise match a
    /// malformed tag.
    pub fn sanitized(&self) -> Self {
        let defaults = Self::default();
        Self {
            trusted_uids: self
                .trusted_uids
                .iter()
                .filter(|uid| !uid.is_empty())
                .cloned()
                .collect(),
            base_confidence: if self.base_confidence.is_finite() {
                self.base_confidence.clamp(0.0, 1.0)
            } else {
                defaults.base_confidence
            },
            max_read_age_ms: self.max_read_age_ms,
            require_ndef_nonce: self.require_ndef_nonce,
        }
    }
}

/// NFC presence provider.
pub struct NfcPresenceProvider {
    source: Arc<dyn NfcSource>,
    config: NfcProviderConfig,
    /// Optional shared secret enabling the provider-level keyed custom-HMAC
    /// check. `None` (the default) skips the HMAC verification.
    hmac_key: Option<Vec<u8>>,
    /// Per-UID highest read counter accepted so far (anti-replay high-water
    /// mark). Interior mutability keeps `verify(&self)` synchronous.
    last_accepted_counters: Mutex<HashMap<Vec<u8>, u32>>,
    now_ms: Option<u64>,
}

impl NfcPresenceProvider {
    pub fn new(source: Arc<dyn NfcSource>) -> Self {
        Self {
            source,
            config: NfcProviderConfig::default(),
            hmac_key: None,
            last_accepted_counters: Mutex::new(HashMap::new()),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields to their defaults
    /// so that the provider can never emit non-finite confidence. Use
    /// [`NfcProviderConfig::validate`] first to reject a bad config explicitly.
    pub fn with_config(mut self, config: NfcProviderConfig) -> Self {
        self.config = config.sanitized();
        self
    }

    /// Enable the optional keyed custom-HMAC check with a shared secret.
    ///
    /// When a non-empty key is configured, `verify` calls
    /// [`NfcSource::read_challenge_hmac`] and requires the returned message to equal
    /// [`challenge_hmac_response`]`(key, uid, challenge.nonce.as_bytes())`. An empty key
    /// leaves the HMAC check disabled (the default). Use a high-entropy random
    /// key shared only with the native reader.
    ///
    /// This is Kairotopos's own symmetric `HMAC-SHA256` binding, not the
    /// NTAG 424 DNA AES-CMAC SDM format; see [`crate::sdm`] and the crate docs.
    pub fn with_hmac_key(mut self, hmac_key: Vec<u8>) -> Self {
        self.hmac_key = if hmac_key.is_empty() {
            None
        } else {
            Some(hmac_key)
        };
        self
    }

    /// Seed the anti-replay high-water mark for `uid` from durable storage.
    ///
    /// A tag read is accepted only when its `read_counter` is strictly greater
    /// than the stored value. Seeding never lowers an existing watermark. The
    /// UID still has to be listed in [`NfcProviderConfig::trusted_uids`].
    pub fn with_last_accepted_counter(self, uid: Vec<u8>, counter: u32) -> Self {
        let mut counters = self.lock_counters();
        counters
            .entry(uid)
            .and_modify(|last| *last = (*last).max(counter))
            .or_insert(counter);
        drop(counters);
        self
    }

    /// Highest `read_counter` accepted for `uid` by this provider instance.
    ///
    /// Persist this value (for example in secure storage) and restore it with
    /// [`with_last_accepted_counter`](Self::with_last_accepted_counter) after a
    /// restart to keep replay protection across process lifetimes.
    pub fn last_accepted_counter(&self, uid: &[u8]) -> Option<u32> {
        self.lock_counters().get(uid).copied()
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

    fn lock_counters(&self) -> MutexGuard<'_, HashMap<Vec<u8>, u32>> {
        // The critical sections never panic, but recover from a poisoned lock
        // rather than turning a prior panic elsewhere into a new panic here.
        self.last_accepted_counters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn uid_trusted(&self, uid: &[u8]) -> bool {
        self.config
            .trusted_uids
            .iter()
            .any(|trusted| trusted.as_slice() == uid)
    }

    /// Atomically check that `counter` is strictly greater than the stored
    /// high-water mark for `uid` and, if so, store it. Returns `false` for a
    /// replayed or out-of-order counter, leaving the watermark unchanged.
    fn commit_counter(&self, uid: &[u8], counter: u32) -> bool {
        let mut counters = self.lock_counters();
        match counters.entry(uid.to_vec()) {
            Entry::Occupied(mut entry) => {
                if counter <= *entry.get() {
                    false
                } else {
                    entry.insert(counter);
                    true
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(counter);
                true
            }
        }
    }

    fn evidence(
        &self,
        challenge: &PresenceChallenge,
        collected_at: u64,
        confidence: f64,
        raw: Option<BTreeMap<String, Value>>,
        anti_spoof: Option<AntiSpoofSignals>,
    ) -> PresenceEvidence {
        PresenceEvidence {
            provider_id: self.id(),
            kind: EvidenceKind::Nfc,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw,
            anti_spoof,
        }
    }

    /// Build a fail-closed rejection: `confidence: 0.0`, a `raw` snapshot with
    /// the rejection reason, and `replay_detected` when the failure is a
    /// freshness/replay anomaly.
    fn reject(
        &self,
        challenge: &PresenceChallenge,
        now_ms: u64,
        tag: &NfcTag,
        reason: &str,
        replay: bool,
    ) -> PresenceEvidence {
        let anti_spoof = if replay {
            Some(AntiSpoofSignals {
                replay_detected: Some(true),
                ..AntiSpoofSignals::default()
            })
        } else {
            None
        };
        self.evidence(
            challenge,
            now_ms,
            0.0,
            Some(rejection_raw(tag, now_ms, reason)),
            anti_spoof,
        )
    }

    /// Apply every anti-spoof check in a fixed order and compute confidence.
    ///
    /// Order: structural sanity → trust anchor → freshness → counter presence
    /// and high-water preview → NDEF nonce binding → optional keyed custom-HMAC
    /// check → counter commit → confidence.
    fn evaluate(
        &self,
        challenge: &PresenceChallenge,
        now_ms: u64,
        tag: &NfcTag,
    ) -> Result<PresenceEvidence> {
        // 1. Structural sanity: an empty UID or an empty challenge nonce cannot
        //    carry a meaningful binding.
        if tag.uid.is_empty() {
            return Ok(self.reject(challenge, now_ms, tag, "empty_uid", false));
        }
        if challenge.nonce.is_empty() {
            return Ok(self.reject(challenge, now_ms, tag, "empty_challenge_nonce", false));
        }

        // 2. Trust anchor: the UID must be explicitly enrolled. An empty
        //    trusted list matches nothing.
        if !self.uid_trusted(&tag.uid) {
            return Ok(self.reject(challenge, now_ms, tag, "untrusted_uid", false));
        }

        // 3. Freshness. A read slightly ahead of the sampled clock is tolerated
        //    (the read commonly completes after `now_ms` was captured); a read
        //    further in the future, or older than the allowed age, is a replay.
        if tag.read_at_ms > now_ms.saturating_add(MAX_FUTURE_READ_SKEW_MS) {
            return Ok(self.reject(challenge, now_ms, tag, "read_in_future", true));
        }
        if now_ms.saturating_sub(tag.read_at_ms) > self.config.max_read_age_ms {
            return Ok(self.reject(challenge, now_ms, tag, "stale_read", true));
        }

        // 4. Anti-replay counter: it must be present. Preview the high-water
        //    mark before any further source I/O so a replayed read is rejected
        //    cheaply. The watermark is only committed after every check passes.
        let Some(counter) = tag.read_counter else {
            return Ok(self.reject(challenge, now_ms, tag, "missing_read_counter", true));
        };
        if self
            .last_accepted_counter(&tag.uid)
            .is_some_and(|last| counter <= last)
        {
            return Ok(self.reject(challenge, now_ms, tag, "read_counter_replayed", true));
        }

        // 5. NDEF nonce binding: the payload must contain the challenge nonce
        //    encoded as its UTF-8 bytes. A nonce shorter than the core minimum
        //    is rejected so that a tiny nonce cannot match a payload by chance.
        let nonce_bytes = challenge.nonce.as_bytes();
        if self.config.require_ndef_nonce {
            if nonce_bytes.len() < MIN_NDEF_NONCE_BYTES {
                return Ok(self.reject(challenge, now_ms, tag, "challenge_nonce_too_short", false));
            }
            let Some(ndef_payload) = tag.ndef_payload.as_deref() else {
                return Ok(self.reject(challenge, now_ms, tag, "missing_ndef_payload", true));
            };
            if !contains_subslice(ndef_payload, nonce_bytes) {
                return Ok(self.reject(challenge, now_ms, tag, "ndef_nonce_mismatch", true));
            }
        }

        // 6. Optional keyed custom-HMAC check. `read_challenge_hmac` is challenged
        //    with the nonce bytes and the response must be the keyed HMAC-SHA256
        //    binding of (UID, nonce). `NfcTag::hmac_message` is informational only.
        let hmac_keyed_check = self.hmac_key.is_some();
        if let Some(hmac_key) = &self.hmac_key {
            let hmac_message = self
                .source
                .read_challenge_hmac(tag.uid.clone(), nonce_bytes.to_vec())?;
            let expected = challenge_hmac_response(hmac_key, &tag.uid, nonce_bytes);
            if !constant_time_eq(&hmac_message, &expected) {
                return Ok(self.reject(challenge, now_ms, tag, "hmac_mismatch", true));
            }
        }

        // 7. Every check passed: commit the counter high-water mark atomically.
        //    A concurrent verification may have advanced it meanwhile, in which
        //    case this read is a replay.
        if !self.commit_counter(&tag.uid, counter) {
            return Ok(self.reject(challenge, now_ms, tag, "read_counter_replayed", true));
        }

        // 8. Confidence: a clean, fully verified tap earns the configured
        //    ceiling. `base_confidence` is sanitized at construction, so the
        //    value is finite and within [0, 1].
        let confidence = self.config.base_confidence.clamp(0.0, 1.0);
        let mut raw = tag_snapshot(tag, now_ms);
        raw.insert(
            "ndef_nonce_required".to_string(),
            Value::Bool(self.config.require_ndef_nonce),
        );
        if self.config.require_ndef_nonce {
            raw.insert("ndef_nonce_matched".to_string(), Value::Bool(true));
        }
        raw.insert(
            "hmac_keyed_check".to_string(),
            Value::Bool(hmac_keyed_check),
        );
        if hmac_keyed_check {
            raw.insert("hmac_verified".to_string(), Value::Bool(true));
        }
        Ok(self.evidence(challenge, now_ms, confidence, Some(raw), None))
    }
}

impl PresenceProvider for NfcPresenceProvider {
    fn id(&self) -> ProviderId {
        "nfc".to_string()
    }

    fn check_availability(&self) -> AvailabilityReport {
        self.source.check_availability()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.source.request_permissions()
    }

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        let now_ms = self.now()?;
        let tag = self.source.read_tag()?;
        self.evaluate(challenge, now_ms, &tag)
    }
}

/// Compute the expected keyed custom-HMAC response for `(uid, challenge)`.
///
/// The construction is
/// `HMAC-SHA256(hmac_key, DOMAIN || len(uid) || uid || len(challenge) || challenge)`,
/// where `DOMAIN` is `b"kairotopos.nfc.hmac/v1"` and both lengths are encoded
/// as big-endian `u64` values. Native implementations and tests can use this
/// helper to build the message that [`NfcSource::read_challenge_hmac`] must return when
/// an HMAC key is configured on the provider.
///
/// This is a simplified provider-level keyed check, **not** NTAG 424 DNA's
/// AES-CMAC SDM format; real SDM verification lives in [`crate::sdm`]
/// ([`SdmVerifier`]).
pub fn challenge_hmac_response(hmac_key: &[u8], uid: &[u8], challenge: &[u8]) -> Vec<u8> {
    let Ok(mut mac) = HmacSha256::new_from_slice(hmac_key) else {
        // HMAC-SHA256 accepts keys of any length, so this branch is unreachable.
        return Vec::new();
    };
    mac.update(HMAC_DOMAIN);
    mac.update(&(uid.len() as u64).to_be_bytes());
    mac.update(uid);
    mac.update(&(challenge.len() as u64).to_be_bytes());
    mac.update(challenge);
    mac.finalize().into_bytes().to_vec()
}

/// Constant-time byte-slice equality, used to compare a custom-HMAC response
/// against its expected HMAC without leaking timing information.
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

/// Whether `needle` occurs contiguously in `haystack`. An empty needle never
/// matches (callers guard non-empty nonces as well).
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Lowercase hex encoding for the `uid_hex` observability field.
fn hex_encode(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Build the observability snapshot attached to evidence for a tag read.
fn tag_snapshot(tag: &NfcTag, now_ms: u64) -> BTreeMap<String, Value> {
    let mut raw = BTreeMap::new();
    raw.insert("uid_hex".to_string(), Value::String(hex_encode(&tag.uid)));
    if let Some(counter) = tag.read_counter {
        raw.insert("read_counter".to_string(), Value::from(counter));
    }
    raw.insert("read_at_ms".to_string(), Value::from(tag.read_at_ms));
    raw.insert(
        "read_age_ms".to_string(),
        Value::from(now_ms.saturating_sub(tag.read_at_ms)),
    );
    raw.insert(
        "ndef_payload_present".to_string(),
        Value::Bool(tag.ndef_payload.is_some()),
    );
    raw.insert(
        "hmac_message_present".to_string(),
        Value::Bool(tag.hmac_message.is_some()),
    );
    raw
}

/// Build a fail-closed `raw` map: tag snapshot plus the rejection reason.
fn rejection_raw(tag: &NfcTag, now_ms: u64, reason: &str) -> BTreeMap<String, Value> {
    let mut raw = tag_snapshot(tag, now_ms);
    raw.insert(
        RAW_REJECTION_REASON.to_string(),
        Value::String(reason.to_string()),
    );
    raw
}
