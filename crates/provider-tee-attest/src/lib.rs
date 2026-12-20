//! # kairotopos-provider-tee-attest
//!
//! Hardware-backed **device-integrity** attestation for Kairotopos: Apple App
//! Attest (iOS) and Google Play Integrity (Android).
//!
//! ## An integrity factor, not a location sensor
//!
//! TEE attestation answers *"is this a genuine, unmodified app instance running
//! on a device whose hardware-backed key can attest to this challenge?"*. It
//! does **not** answer *"where is the user?"*. It is therefore an **integrity
//! factor** that must be fused with a presence modality (GNSS, BLE, Wi-Fi, QR,
//! UWB, …) — never a location sensor and never sufficient on its own.
//!
//! That property is enforced by default:
//!
//! - [`DEFAULT_BASE_CONFIDENCE`] is `0.0` (an unverified attestation earns no
//!   positive trust), and
//! - [`TeeAttestProviderConfig::validate`] caps `base_confidence` at
//!   [`MAX_BASE_CONFIDENCE`] (`0.49`), strictly below the default `0.5` policy
//!   threshold.
//!
//! An accepted attestation can therefore never satisfy an unweighted,
//! default-threshold policy on its own; a policy must combine it with at least
//! one location factor (for example `Rule::All([tee-attest, gnss])` or a
//! `Threshold`/`Weighted` rule). A policy that explicitly lowers its threshold
//! below `base_confidence`, or multiplies this provider's rule weight, can still
//! make the attestation decisive — that is the policy author's choice, and it
//! does not turn integrity into presence.
//!
//! ## What this provider checks (pure logic, client side)
//!
//! 1. **Structural sanity** — the challenge nonce, `key_id`, and `assertion`
//!    must be non-empty (a whitespace-only `key_id` counts as empty).
//! 2. **Platform allowlist** — `result.platform` must be listed in
//!    `allowed_platforms`.
//! 3. **Challenge binding** — `result.nonce` must equal
//!    `challenge.nonce.as_bytes()` byte-for-byte.
//! 4. **Freshness** — `t_ms` must not be older than `max_attestation_age_ms`;
//!    an attestation dated more than `ALLOWED_CLOCK_SKEW_MS` in the future is
//!    also rejected.
//! 5. **Confidence** — an accepted attestation is reported at the configured
//!    `base_confidence`, which is always strictly below `0.5`.
//!
//! Verification rejections are fail-closed **evidence**, not errors: they
//! return `Ok(PresenceEvidence { confidence: 0.0, .. })` with a
//! `rejection_reason` in `raw` and, for replay/freshness failures, the relevant
//! [`AntiSpoofSignals`]. `Err` is reserved for operational failure of the
//! source (or the system clock), mirroring the `*Source` convention of
//! `provider-gnss`.
//!
//! ## What this provider does NOT check (full verdict is server-side)
//!
//! This crate is pure logic and performs **no cryptography**. It does not parse
//! or validate the attestation object. Full verification of the platform
//! verdict must happen on the server, using the material preserved in
//! `PresenceEvidence.raw`:
//!
//! - **Apple App Attest**: CBOR attestation/assertion parsing, Apple root CA
//!   certificate chain, App Attest key receipt, `clientDataHash`/nonce binding,
//!   `rpId`/team/app identity, authenticator data, counter monotonicity, and
//!   risk metrics.
//! - **Google Play Integrity**: JWS signature chain to the Google root,
//!   `requestHash` binding, `appIntegrity` / `deviceIntegrity` /
//!   `accountDetails` verdicts, package name and signing-certificate digest,
//!   timestamp, and replay handling.
//!
//! A well-formed, fresh, challenge-bound attestation from an allowed platform
//! is reported at the configured `base_confidence`, which defaults to `0.0`
//! because the platform verdict is **not verified here**. A deployment that
//! wires real server-side verdict verification into its source may raise the
//! ceiling (up to [`MAX_BASE_CONFIDENCE`]), but a positive confidence must never
//! be interpreted as *"the attestation is cryptographically valid"* unless that
//! verification actually ran. The server-side verifier
//! (`kairotopos-verifier`) does not yet parse these formats; wiring the real
//! verdict check there is a server-side follow-up.
//!
//! ## The source pattern
//!
//! [`TeeAttestSource`] is the seam between this pure-logic crate and the
//! native/FFI layer (Swift/Kotlin), which owns the Secure Enclave / Keystore,
//! the platform SDK calls, and any network round-trip:
//!
//! - `attest(nonce)` receives exactly `challenge.nonce.as_bytes()`. The source
//!   is responsible for any platform-specific encoding or hashing (for example
//!   an App Attest `clientDataHash` or a Play Integrity `requestHash`), but
//!   [`AttestationResult::nonce`] must echo the **original challenge-nonce
//!   bytes** unchanged so the provider can bind it. The server re-derives the
//!   platform-specific form when it validates the verdict.
//! - `key_id` is a non-empty identifier for the attested key/request (for
//!   example the App Attest key id).
//! - `assertion` holds the opaque attestation/assertion bytes (attestation
//!   object, assertion, or JWS token). They are preserved in `raw` for the
//!   server.
//! - `t_ms` is the Unix-millisecond time at which the platform produced the
//!   attestation, read from the real device clock.
//! - `attest` returns `Err` for operational failure (hardware unavailable,
//!   network error, quota exhausted, …); the provider propagates it.
//!
//! The provider reads its clock *after* `attest` returns, so `collected_at`
//! and the staleness check reflect the completed attestation.
//!
//! ## Evidence shape
//!
//! `PresenceEvidence` uses `provider_id = "tee-attest"` and
//! `EvidenceKind::TeeAttest`. `raw` is always present:
//!
//! | Key | Type | Meaning |
//! | --- | --- | --- |
//! | `platform` | string | `"apple_app_attest"` or `"google_play_integrity"` |
//! | `key_id` | string | Attested key/request identifier |
//! | `assertion` | string | Base64url (no padding) of the opaque assertion bytes |
//! | `t_ms` | number | Attestation timestamp reported by the source (Unix ms) |
//! | `age_ms` | number | `now_ms.saturating_sub(t_ms)` |
//! | `rejection_reason` | string | Present only on a rejected attestation (see below) |
//!
//! Rejection reason codes:
//!
//! | `rejection_reason` | Condition | `anti_spoof` |
//! | --- | --- | --- |
//! | `empty_challenge_nonce` | `challenge.nonce` is empty (source not called) | none |
//! | `empty_key_id` | `key_id` is empty or whitespace-only | none |
//! | `empty_assertion` | `assertion` is empty | none |
//! | `platform_not_allowed` | Platform not in `allowed_platforms` | none |
//! | `nonce_mismatch` | `result.nonce != challenge.nonce.as_bytes()` | `replay_detected = true`, `timestamp_delta_ms` = age |
//! | `stale_attestation` | `now - t_ms > max_attestation_age_ms` | `replay_detected = true`, `timestamp_delta_ms` = age |
//! | `future_attestation` | `t_ms > now + ALLOWED_CLOCK_SKEW_MS` | `replay_detected = true`, `timestamp_delta_ms` = negative skew |
//!
//! `timestamp_delta_ms` is the signed age (`now - t_ms`) clamped to `i64`; it is
//! negative when `t_ms` is in the future. On `empty_challenge_nonce`, `raw`
//! contains only `rejection_reason`.
//!
//! ## Example
//!
//! ```
//! use std::sync::Arc;
//!
//! use kairotopos_core::challenge::ChallengeBuilder;
//! use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
//! use kairotopos_core::Result;
//! use kairotopos_provider_tee_attest::{
//!     AttestPlatform, AttestationResult, TeeAttestProvider, TeeAttestSource,
//! };
//!
//! struct NativeSource;
//!
//! impl TeeAttestSource for NativeSource {
//!     fn check_availability(&self) -> AvailabilityReport {
//!         AvailabilityReport::available()
//!     }
//!
//!     fn request_permissions(&self) -> PermissionReport {
//!         PermissionReport::granted()
//!     }
//!
//!     fn attest(&self, nonce: Vec<u8>) -> Result<AttestationResult> {
//!         Ok(AttestationResult {
//!             platform: AttestPlatform::AppleAppAttest,
//!             key_id: "key-id".to_string(),
//!             nonce,
//!             assertion: vec![0x01, 0x02, 0x03],
//!             t_ms: 1_000_000,
//!         })
//!     }
//! }
//!
//! let challenge = ChallengeBuilder::new().now_ms(1_000_000).build()?;
//! let provider = TeeAttestProvider::new(Arc::new(NativeSource)).with_now_ms(1_000_000);
//! let evidence = provider.verify(&challenge)?;
//! // The default confidence is 0.0: this crate does not verify the attestation.
//! assert_eq!(evidence.confidence, 0.0);
//! assert!(evidence.confidence < 0.5);
//! # Ok::<(), kairotopos_core::Error>(())
//! ```

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use kairotopos_core::challenge::{system_time_ms, ALLOWED_CLOCK_SKEW_MS};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{
    AntiSpoofSignals, EvidenceKind, PresenceChallenge, PresenceEvidence, ProviderId,
};
use kairotopos_core::Result;
use serde_json::Value;

/// Stable provider id referenced by `Rule::provider(..)` and `ProviderRegistry`.
pub const PROVIDER_ID: &str = "tee-attest";

/// Default maximum accepted attestation age (ms).
pub const DEFAULT_MAX_ATTESTATION_AGE_MS: u64 = 30_000;

/// Upper bound on the accepted size of a single `assertion` (bytes). The
/// assertion is base64url-encoded into `PresenceEvidence.raw`, so a hostile
/// source returning an unbounded blob could otherwise bloat the evidence.
pub const MAX_ASSERTION_BYTES: usize = 64 * 1024;

/// Default confidence for an accepted attestation. Deliberately `0.0`: this
/// crate does **not** cryptographically verify the attestation (that is
/// server-side), so a well-formed, fresh, challenge-bound attestation from an
/// allowed platform earns no positive trust on its own. A deployment that wires
/// real server-side verdict verification into the source may raise
/// `base_confidence` up to [`MAX_BASE_CONFIDENCE`].
pub const DEFAULT_BASE_CONFIDENCE: f64 = 0.0;

/// Hard ceiling for `base_confidence`: strictly below the default `0.5` policy
/// threshold, so an unweighted, default-threshold policy can never be satisfied
/// by an attestation alone. `value < 0.5` is the invariant that matters; `0.49`
/// leaves a little tuning headroom without reaching the threshold.
pub const MAX_BASE_CONFIDENCE: f64 = 0.49;

// Compile-time invariant: even the tunable ceiling stays strictly below the
// default `0.5` policy threshold, and the default is within the valid range.
const _: () = assert!(DEFAULT_BASE_CONFIDENCE >= 0.0);
const _: () = assert!(DEFAULT_BASE_CONFIDENCE <= MAX_BASE_CONFIDENCE);
const _: () = assert!(MAX_BASE_CONFIDENCE < 0.5);

/// Hardware-backed attestation platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttestPlatform {
    /// Apple App Attest (iOS).
    AppleAppAttest,
    /// Google Play Integrity (Android).
    GooglePlayIntegrity,
}

impl AttestPlatform {
    /// Stable label used in `PresenceEvidence.raw["platform"]`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AppleAppAttest => "apple_app_attest",
            Self::GooglePlayIntegrity => "google_play_integrity",
        }
    }
}

/// One hardware attestation result as returned by the native source.
///
/// Field types are FFI-mappable by design (primitives, `String`, `Vec<u8>`).
/// The provider treats `assertion` as opaque: it only checks that it is
/// non-empty and preserves it (base64url-encoded) in `PresenceEvidence.raw`
/// for server-side verdict verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationResult {
    /// Which platform produced the attestation.
    pub platform: AttestPlatform,
    /// Non-empty identifier of the attested key/request (e.g. App Attest key id).
    pub key_id: String,
    /// The exact challenge nonce bytes that were attested. Compared
    /// byte-for-byte against `challenge.nonce.as_bytes()`.
    pub nonce: Vec<u8>,
    /// Opaque attestation/assertion bytes (CBOR object, assertion, JWS token).
    /// Must be non-empty; verified server-side, not by this crate.
    pub assertion: Vec<u8>,
    /// Time the platform produced the attestation, in Unix milliseconds.
    pub t_ms: u64,
}

/// The hardware attestation abstraction implemented by the native/FFI layer.
///
/// The source owns the platform SDK calls (App Attest / Play Integrity) and any
/// network round-trip; this crate only applies the pure-logic anti-spoof gates.
pub trait TeeAttestSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// Obtain a hardware-backed attestation over `nonce`.
    ///
    /// `nonce` is exactly `challenge.nonce.as_bytes()` (UTF-8). The returned
    /// [`AttestationResult::nonce`] must echo those bytes unchanged. Return
    /// `Err` only for operational failure (hardware/network/service), not for
    /// a verdict that should reject the attestation.
    fn attest(&self, nonce: Vec<u8>) -> Result<AttestationResult>;
}

/// Tunable thresholds for the TEE attestation provider.
#[derive(Debug, Clone, PartialEq)]
pub struct TeeAttestProviderConfig {
    /// Platforms accepted as trustworthy. Must contain at least one entry.
    ///
    /// Defaults to both [`AttestPlatform`] variants; deployments targeting a
    /// single OS should restrict this list.
    pub allowed_platforms: Vec<AttestPlatform>,
    /// Reject attestations older than this many milliseconds. Must be `> 0`.
    pub max_attestation_age_ms: u64,
    /// Confidence reported for an accepted attestation.
    ///
    /// Must be finite and within `[0.0, MAX_BASE_CONFIDENCE]` (i.e. strictly
    /// below the default `0.5` policy threshold): integrity is a supporting
    /// factor, not a presence proof.
    pub base_confidence: f64,
}

impl Default for TeeAttestProviderConfig {
    fn default() -> Self {
        Self {
            allowed_platforms: vec![
                AttestPlatform::AppleAppAttest,
                AttestPlatform::GooglePlayIntegrity,
            ],
            max_attestation_age_ms: DEFAULT_MAX_ATTESTATION_AGE_MS,
            base_confidence: DEFAULT_BASE_CONFIDENCE,
        }
    }
}

impl TeeAttestProviderConfig {
    /// Validate every threshold.
    ///
    /// Returns `Err` with a message describing the first invalid field, so
    /// callers can reject a misconfigured provider before it runs.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.allowed_platforms.is_empty() {
            return Err("allowed_platforms must contain at least one platform".to_string());
        }
        if self.max_attestation_age_ms == 0 {
            return Err("max_attestation_age_ms must be > 0".to_string());
        }
        if !self.base_confidence.is_finite()
            || !(0.0..=MAX_BASE_CONFIDENCE).contains(&self.base_confidence)
        {
            return Err(format!(
                "base_confidence must be finite and within [0.0, {MAX_BASE_CONFIDENCE}] (strictly below the default 0.5 policy threshold), got {}",
                self.base_confidence
            ));
        }
        Ok(())
    }

    /// Return a copy with any invalid field replaced by its default value.
    ///
    /// This guarantees the provider's invariants even when a caller builds a
    /// config by hand and skips [`validate`](Self::validate): the allowlist is
    /// never empty, the age bound is never zero, and `base_confidence` stays
    /// finite and below `0.5`. Use `validate` first to reject a bad config
    /// explicitly instead of silently sanitizing it.
    fn sanitized(&self) -> Self {
        let defaults = Self::default();
        Self {
            allowed_platforms: if self.allowed_platforms.is_empty() {
                defaults.allowed_platforms
            } else {
                self.allowed_platforms.clone()
            },
            max_attestation_age_ms: if self.max_attestation_age_ms == 0 {
                defaults.max_attestation_age_ms
            } else {
                self.max_attestation_age_ms
            },
            base_confidence: if self.base_confidence.is_finite() {
                // Clamp (not reject): a value above the ceiling becomes the
                // ceiling, so integrity can never single-handedly pass a
                // default-threshold policy.
                self.base_confidence.clamp(0.0, MAX_BASE_CONFIDENCE)
            } else {
                defaults.base_confidence
            },
        }
    }
}

/// TEE attestation integrity provider.
///
/// See the [crate-level documentation](crate) for the trust model, what is and
/// is not verified here, and the `PresenceEvidence.raw` schema.
pub struct TeeAttestProvider {
    source: Arc<dyn TeeAttestSource>,
    config: TeeAttestProviderConfig,
    now_ms: Option<u64>,
}

/// Alias matching the `*PresenceProvider` naming used by sibling provider
/// crates. [`TeeAttestProvider`] is the canonical type name.
pub type TeeAttestPresenceProvider = TeeAttestProvider;

impl TeeAttestProvider {
    pub fn new(source: Arc<dyn TeeAttestSource>) -> Self {
        Self {
            source,
            config: TeeAttestProviderConfig::default(),
            now_ms: None,
        }
    }

    /// Replace the configuration, sanitizing invalid fields so that the
    /// provider can never emit non-finite confidence or an allowlist that is
    /// empty by accident. Use [`TeeAttestProviderConfig::validate`] first to
    /// reject a bad config explicitly.
    pub fn with_config(mut self, config: TeeAttestProviderConfig) -> Self {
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
        raw: Option<BTreeMap<String, Value>>,
        anti_spoof: Option<AntiSpoofSignals>,
    ) -> PresenceEvidence {
        PresenceEvidence {
            provider_id: self.id(),
            kind: EvidenceKind::TeeAttest,
            challenge_id: challenge.id.clone(),
            nonce: challenge.nonce.clone(),
            collected_at,
            confidence,
            raw,
            anti_spoof,
        }
    }
}

impl PresenceProvider for TeeAttestProvider {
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
        // Defense in depth: never ask the hardware to attest an empty challenge.
        // Core's `validate_challenge` already rejects short nonces before any
        // provider runs; the provider still fails closed when called directly.
        if challenge.nonce.is_empty() {
            let now_ms = self.now()?;
            let mut raw = BTreeMap::new();
            raw.insert(
                "rejection_reason".to_string(),
                Value::from("empty_challenge_nonce"),
            );
            return Ok(self.evidence(challenge, now_ms, 0.0, Some(raw), None));
        }

        // Challenge binding: hand the source the challenge nonce as UTF-8 bytes.
        // `collected_at` is read after `attest` returns so the staleness check
        // reflects the completed attestation (which may involve a network call).
        let result = self.source.attest(challenge.nonce.as_bytes().to_vec())?;
        let now_ms = self.now()?;

        // 1. Structural sanity: an attestation with no key id or assertion
        //    cannot be verified server-side.
        if result.key_id.trim().is_empty() {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejected_raw(&result, now_ms, "empty_key_id")),
                None,
            ));
        }
        if result.assertion.is_empty() {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejected_raw(&result, now_ms, "empty_assertion")),
                None,
            ));
        }
        if result.assertion.len() > MAX_ASSERTION_BYTES {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejected_raw(&result, now_ms, "assertion_too_large")),
                None,
            ));
        }

        // 2. Platform allowlist.
        if !self.config.allowed_platforms.contains(&result.platform) {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejected_raw(&result, now_ms, "platform_not_allowed")),
                None,
            ));
        }

        // 3. The attested nonce must be exactly the challenge nonce.
        if result.nonce.as_slice() != challenge.nonce.as_bytes() {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejected_raw(&result, now_ms, "nonce_mismatch")),
                Some(replay_signals(now_ms, result.t_ms)),
            ));
        }

        // 4. Freshness. Stale attestations are replays; dates implausibly far in
        //    the future are equally untrustworthy. A small future skew is
        //    tolerated because the source may read its clock after we do.
        let future_by_ms = result.t_ms.saturating_sub(now_ms);
        let age_ms = now_ms.saturating_sub(result.t_ms);
        if future_by_ms > ALLOWED_CLOCK_SKEW_MS {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejected_raw(&result, now_ms, "future_attestation")),
                Some(replay_signals(now_ms, result.t_ms)),
            ));
        }
        if age_ms > self.config.max_attestation_age_ms {
            return Ok(self.evidence(
                challenge,
                now_ms,
                0.0,
                Some(rejected_raw(&result, now_ms, "stale_attestation")),
                Some(replay_signals(now_ms, result.t_ms)),
            ));
        }

        // Accepted: integrity is a binary signal here, reported at the
        // configured ceiling. `base_confidence` is sanitized to [0, 0.49], so a
        // single attestation can never satisfy the default 0.5 policy threshold.
        //
        // `attestation_verified = Some(false)` records that the *client* has not
        // cryptographically verified the assertion — full App Attest / Play
        // Integrity verification is server-side (P0-2). The authoritative
        // `attestation_verified = true` is set by the server verifier.
        Ok(self.evidence(
            challenge,
            now_ms,
            self.config.base_confidence,
            Some(attestation_raw(&result, now_ms)),
            Some(AntiSpoofSignals {
                attestation_verified: Some(false),
                ..AntiSpoofSignals::default()
            }),
        ))
    }
}

/// Observability map attached to every evidence item carrying an attestation.
///
/// The opaque `assertion` is preserved (base64url, no padding) so the server
/// can perform the real X.509/JWS verdict verification; this crate never
/// inspects its contents beyond checking that it is non-empty.
fn attestation_raw(attestation: &AttestationResult, now_ms: u64) -> BTreeMap<String, Value> {
    let mut raw = BTreeMap::new();
    raw.insert(
        "platform".to_string(),
        Value::from(attestation.platform.as_str()),
    );
    raw.insert(
        "key_id".to_string(),
        Value::from(attestation.key_id.clone()),
    );
    raw.insert(
        "assertion".to_string(),
        Value::from(URL_SAFE_NO_PAD.encode(&attestation.assertion)),
    );
    raw.insert("t_ms".to_string(), Value::from(attestation.t_ms));
    raw.insert(
        "age_ms".to_string(),
        Value::from(now_ms.saturating_sub(attestation.t_ms)),
    );
    raw
}

/// Attestation observability map with an added `rejection_reason`.
fn rejected_raw(
    attestation: &AttestationResult,
    now_ms: u64,
    reason: &str,
) -> BTreeMap<String, Value> {
    let mut raw = attestation_raw(attestation, now_ms);
    raw.insert(
        "rejection_reason".to_string(),
        Value::from(reason.to_string()),
    );
    raw
}

/// Anti-spoof signals for a challenge-binding or freshness failure.
fn replay_signals(now_ms: u64, t_ms: u64) -> AntiSpoofSignals {
    AntiSpoofSignals {
        replay_detected: Some(true),
        timestamp_delta_ms: Some(signed_age_ms(now_ms, t_ms)),
        ..AntiSpoofSignals::default()
    }
}

/// Signed age `now_ms - t_ms` clamped to `i64`; negative when `t_ms` is in the
/// future. Saturating arithmetic keeps extreme source timestamps harmless.
fn signed_age_ms(now_ms: u64, t_ms: u64) -> i64 {
    if t_ms <= now_ms {
        i64::try_from(now_ms - t_ms).unwrap_or(i64::MAX)
    } else {
        -i64::try_from(t_ms - now_ms).unwrap_or(i64::MAX)
    }
}
