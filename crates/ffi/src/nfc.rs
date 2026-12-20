//! NFC `*Source` callback bridge.
//!
//! `kairotopos-provider-nfc` consumes tag reads through its
//! [`kairotopos_provider_nfc::NfcSource`] trait. This module exposes that seam
//! to Swift/Kotlin: [`NfcSourceCallback`] mirrors the trait with FFI-safe
//! reading mirrors, [`CallbackNfcSource`] adapts a foreign implementation to
//! the real `NfcSource` trait, and the exported functions run the unmodified
//! [`kairotopos_provider_nfc::NfcPresenceProvider`].
//!
//! ```text
//! Swift/Kotlin (CoreNFC / Android NFC reader)
//!     implements NfcSourceCallback
//!            │  uniffi callback vtable
//!            ▼
//! CallbackNfcSource : kairotopos_provider_nfc::NfcSource
//!            │
//!            ▼
//! NfcPresenceProvider (pure logic: trust anchor, freshness, read counter,
//!                      NDEF nonce binding, optional keyed HMAC)
//! ```
//!
//! ## Callback contract
//!
//! * `read_tag()` returns the presented tag: UID, optional raw NDEF payload,
//!   optional informational `hmac_message`, optional NTAG 424 DNA read counter,
//!   and read time. `Err` is an operational failure (no tag presented, reader
//!   I/O error), not a verification rejection.
//! * `read_challenge_hmac(uid, challenge)` is called **only** when an HMAC key
//!   is configured. It must return the provider-level keyed custom-HMAC
//!   response `challenge_hmac_response(key, uid, challenge)` (HMAC-SHA256 over
//!   a domain prefix and length-prefixed UID/nonce) — this is *not* NTAG 424
//!   DNA AES-CMAC SDM.
//! * Tag values are passed through losslessly. An untrusted UID, stale or
//!   replayed read, missing/old counter, missing NDEF nonce, or wrong HMAC is
//!   rejected by the provider as `Ok(evidence { confidence: 0.0 })` with a
//!   `raw["rejection_reason"]` entry; `Err` is reserved for operational
//!   failures.
//!
//! ## Default configuration and replay watermarks
//!
//! [`nfc_verify`] runs the provider with its default configuration, which
//! enrolls **no trusted UIDs**, so it can only return zero-confidence evidence.
//! Use [`nfc_verify_with_config`] with enrolled `trusted_uids` (and optionally a
//! shared `hmac_key`).
//!
//! Each bridge call constructs a fresh provider, so the provider's in-memory
//! per-UID read-counter high-water mark is discarded when the call returns.
//! `last_accepted_counters` seeds the watermark for this call (the provider
//! never lowers a seeded counter); a caller that wants replay protection
//! across bridge calls must persist the last counter it accepted natively and
//! pass it in on the next call. A stateful session handle would be an additive
//! extension.

use std::sync::Arc;

use kairotopos_core::provider::PresenceProvider;
use kairotopos_provider_nfc::{
    NfcPresenceProvider, NfcProviderConfig as CoreNfcProviderConfig, NfcSource,
    NfcTag as CoreNfcTag,
};

use crate::bridge::{prepare_challenge, provider_error, AvailabilityReport, PermissionReport};
use crate::{FfiError, PresenceChallenge, PresenceEvidence};

/// FFI mirror of `kairotopos_provider_nfc::NfcTag`.
///
/// The conversion is lossless and infallible: the NFC provider owns the
/// trust/freshness/counter/nonce/HMAC checks and fails closed with zero
/// confidence for a read it rejects.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NfcTag {
    /// Tag UID (typically 4, 7, 8 or 10 bytes); must match an enrolled UID.
    pub uid: Vec<u8>,
    /// Raw NDEF payload bytes read from the tag. The provider searches these
    /// bytes for the challenge nonce (UTF-8); it does not parse NDEF records.
    pub ndef_payload: Option<Vec<u8>>,
    /// Optional custom-HMAC message captured during the read. Informational
    /// only: it is never trusted on its own; the keyed check uses
    /// `read_challenge_hmac` instead.
    pub hmac_message: Option<Vec<u8>>,
    /// NTAG 424 DNA read counter (incremented on each read). Required: a read
    /// without a counter fails closed as a replay risk.
    pub read_counter: Option<u32>,
    /// Time the tag was read, in Unix milliseconds.
    pub read_at_ms: u64,
}

impl NfcTag {
    /// Lossless conversion to the provider's tag type.
    pub fn to_core(&self) -> CoreNfcTag {
        CoreNfcTag {
            uid: self.uid.clone(),
            ndef_payload: self.ndef_payload.clone(),
            hmac_message: self.hmac_message.clone(),
            read_counter: self.read_counter,
            read_at_ms: self.read_at_ms,
        }
    }

    /// Build an FFI tag from the provider's type (lossless).
    pub fn from_core(tag: &CoreNfcTag) -> Self {
        Self {
            uid: tag.uid.clone(),
            ndef_payload: tag.ndef_payload.clone(),
            hmac_message: tag.hmac_message.clone(),
            read_counter: tag.read_counter,
            read_at_ms: tag.read_at_ms,
        }
    }
}

impl From<NfcTag> for CoreNfcTag {
    fn from(tag: NfcTag) -> Self {
        tag.to_core()
    }
}

impl From<&CoreNfcTag> for NfcTag {
    fn from(tag: &CoreNfcTag) -> Self {
        Self::from_core(tag)
    }
}

/// FFI mirror of `kairotopos_provider_nfc::NfcProviderConfig`.
///
/// A lossless mirror; the provider's `with_config` sanitizes invalid values
/// (for example an out-of-range `base_confidence`) and drops empty UID
/// entries. Enroll trust anchors here: the default configuration trusts no
/// tag.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct NfcProviderConfig {
    /// UIDs of the tags trusted to prove presence. Empty trusts no tag.
    pub trusted_uids: Vec<Vec<u8>>,
    /// Upper confidence bound for a clean, verified tap.
    pub base_confidence: f64,
    /// Reject a read whose `read_at_ms` is older than this many milliseconds.
    pub max_read_age_ms: u64,
    /// Require the NDEF payload to contain the challenge nonce (UTF-8 bytes).
    pub require_ndef_nonce: bool,
}

impl Default for NfcProviderConfig {
    fn default() -> Self {
        Self::from_core(&CoreNfcProviderConfig::default())
    }
}

impl NfcProviderConfig {
    /// Lossless conversion to the provider's configuration type.
    pub fn to_core(&self) -> CoreNfcProviderConfig {
        CoreNfcProviderConfig {
            trusted_uids: self.trusted_uids.clone(),
            base_confidence: self.base_confidence,
            max_read_age_ms: self.max_read_age_ms,
            require_ndef_nonce: self.require_ndef_nonce,
        }
    }

    /// Build an FFI configuration from the provider's type (lossless).
    pub fn from_core(config: &CoreNfcProviderConfig) -> Self {
        Self {
            trusted_uids: config.trusted_uids.clone(),
            base_confidence: config.base_confidence,
            max_read_age_ms: config.max_read_age_ms,
            require_ndef_nonce: config.require_ndef_nonce,
        }
    }
}

impl From<NfcProviderConfig> for CoreNfcProviderConfig {
    fn from(config: NfcProviderConfig) -> Self {
        config.to_core()
    }
}

impl From<&CoreNfcProviderConfig> for NfcProviderConfig {
    fn from(config: &CoreNfcProviderConfig) -> Self {
        Self::from_core(config)
    }
}

/// A persisted per-UID read-counter high-water mark.
///
/// Seeds [`NfcPresenceProvider::with_last_accepted_counter`] for the duration
/// of one [`nfc_verify_with_config`] call. See the module docs for the
/// stateless-bridge replay caveat.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NfcCounterWatermark {
    /// Tag UID the watermark belongs to.
    pub uid: Vec<u8>,
    /// Highest read counter already accepted for this UID.
    pub counter: u32,
}

/// Callback interface the native layer implements to provide NFC tag reads.
///
/// Mirrors [`kairotopos_provider_nfc::NfcSource`] method-for-method, with
/// FFI-safe types. Swift/Kotlin implement this over CoreNFC / Android NFC and
/// hand an instance to [`nfc_verify`] or [`nfc_verify_with_config`].
#[uniffi::export(callback_interface)]
pub trait NfcSourceCallback: Send + Sync {
    /// Whether NFC reading is currently usable on this device.
    fn check_availability(&self) -> AvailabilityReport;
    /// Request (or report) the OS NFC permission state.
    fn request_permissions(&self) -> PermissionReport;
    /// Read the presented tag; `Err` only for an operational reader failure
    /// (no tag presented, I/O error).
    fn read_tag(&self) -> Result<NfcTag, FfiError>;
    /// Request a fresh custom-HMAC response for `uid` bound to `challenge` (the
    /// challenge nonce bytes). Called only when an HMAC key is configured.
    fn read_challenge_hmac(&self, uid: Vec<u8>, challenge: Vec<u8>) -> Result<Vec<u8>, FfiError>;
}

/// Adapter implementing the provider crate's `NfcSource` trait by forwarding
/// every call to a foreign [`NfcSourceCallback`] implementation.
pub struct CallbackNfcSource {
    callback: Box<dyn NfcSourceCallback>,
}

impl CallbackNfcSource {
    /// Wrap a foreign callback in the Rust adapter.
    pub fn new(callback: Box<dyn NfcSourceCallback>) -> Self {
        Self { callback }
    }
}

impl NfcSource for CallbackNfcSource {
    fn check_availability(&self) -> kairotopos_core::provider::AvailabilityReport {
        self.callback.check_availability().to_core()
    }

    fn request_permissions(&self) -> kairotopos_core::provider::PermissionReport {
        self.callback.request_permissions().to_core()
    }

    fn read_tag(&self) -> kairotopos_core::Result<CoreNfcTag> {
        self.callback
            .read_tag()
            .map_err(|error| provider_error("nfc", error))
            .map(|tag| tag.to_core())
    }

    fn read_challenge_hmac(
        &self,
        uid: Vec<u8>,
        challenge: Vec<u8>,
    ) -> kairotopos_core::Result<Vec<u8>> {
        self.callback
            .read_challenge_hmac(uid, challenge)
            .map_err(|error| provider_error("nfc", error))
    }
}

/// Report whether the native NFC source is currently available.
#[uniffi::export]
pub fn nfc_check_availability(callback: Box<dyn NfcSourceCallback>) -> AvailabilityReport {
    let source = CallbackNfcSource::new(callback);
    AvailabilityReport::from_core(&source.check_availability())
}

/// Ask the native NFC source to request/report OS permissions.
#[uniffi::export]
pub fn nfc_request_permissions(callback: Box<dyn NfcSourceCallback>) -> PermissionReport {
    let source = CallbackNfcSource::new(callback);
    PermissionReport::from_core(&source.request_permissions())
}

/// Run the NFC presence provider over a native [`NfcSourceCallback`] with its
/// **default** configuration.
///
/// The default configuration enrolls no trusted UIDs, so every tap is
/// untrusted and the result is `Ok(evidence { confidence: 0.0 })`; use
/// [`nfc_verify_with_config`] to enroll tags.
///
/// Returns `Err` only for operational failures (invalid challenge, system
/// clock error, or a `read_tag` callback error). A rejected claim is
/// `Ok(PresenceEvidence)` with `confidence == 0.0`, per the core fail-closed
/// contract.
#[uniffi::export]
pub fn nfc_verify(
    callback: Box<dyn NfcSourceCallback>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn NfcSource> = Arc::new(CallbackNfcSource::new(callback));
    let provider = NfcPresenceProvider::new(source).with_now_ms(now);
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}

/// Run the NFC presence provider over a native [`NfcSourceCallback`] with an
/// explicit configuration, optional keyed-HMAC secret, and optional persisted
/// read-counter watermarks.
///
/// * `config` — trusted UIDs and thresholds (mirrors `NfcProviderConfig`;
///   invalid values are sanitized to defaults by the provider's `with_config`).
/// * `hmac_key` — shared secret enabling the provider-level keyed custom-HMAC
///   check. `None` (or empty) skips the check and `read_challenge_hmac` is
///   never called.
/// * `last_accepted_counters` — per-UID high-water marks to seed before the
///   read. See the module docs: the bridge is stateless, so cross-call replay
///   protection requires the caller to persist and reseed the counter.
///
/// Rejection and error semantics match [`nfc_verify`].
#[uniffi::export]
pub fn nfc_verify_with_config(
    callback: Box<dyn NfcSourceCallback>,
    config: NfcProviderConfig,
    hmac_key: Option<Vec<u8>>,
    last_accepted_counters: Vec<NfcCounterWatermark>,
    challenge: PresenceChallenge,
    now_ms: Option<u64>,
) -> Result<PresenceEvidence, FfiError> {
    let (core_challenge, now) = prepare_challenge(&challenge, now_ms)?;
    let source: Arc<dyn NfcSource> = Arc::new(CallbackNfcSource::new(callback));
    let mut provider = NfcPresenceProvider::new(source)
        .with_config(config.to_core())
        .with_now_ms(now);
    if let Some(key) = hmac_key {
        provider = provider.with_hmac_key(key);
    }
    for watermark in last_accepted_counters {
        provider = provider.with_last_accepted_counter(watermark.uid, watermark.counter);
    }
    let evidence = provider.verify(&core_challenge)?;
    PresenceEvidence::from_core(&evidence)
}
