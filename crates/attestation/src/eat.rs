//! EAT / EAR mapping for Kairotopos attestation evidence (P1-5 §1).
//!
//! # What this is — and what it is not
//!
//! This module maps the evidence vocabulary of our platform verifiers (App
//! Attest, Play Integrity) onto a **subset** of the Entity Attestation Token
//! (EAT, RFC 9711) claims, and maps the server's [`EvidenceVerdict`] onto an
//! EAR-shaped appraisal ([`EarAppraisal`]) with an AR4SI-style trustworthiness
//! vector. It is a **mapping, not a claim of conformance**:
//!
//! * **No token envelope.** No CWT/COSE or JWT/JWS is produced or verified here:
//!   [`EatClaims`] and [`EarAppraisal`] are plain serializable structs (JSON or
//!   CBOR). In particular the claims are *not* signed by the client and the
//!   server's verdict is *never* mixed into the signed payload.
//! * **Subset only.** There is no `eat_profile`, `iat`, `submods`, measurement
//!   or location claim. Location in particular is a separate factor
//!   (zk-location / GNSS); attestation is integrity-only.
//! * **`secboot` is profile-local.** RFC 9711 registers `oemboot` and `dbgstat`,
//!   but not a `secboot` claim; `secboot` appears in the RFC's appendix examples
//!   and is used by `docs/ATTESTATION-BREADTH.md` §1. It is carried here as a
//!   boolean with that understood meaning (verified boot), not as a registered
//!   EAT claim.
//! * **Absent means "not reported".** Claims the platforms do not expose
//!   (`oemid`, `hwmodel`, `oemboot`) are `None` and omitted from the
//!   serialization; they are reserved for the Android Key Attestation verifier,
//!   which exposes boot state and security level.
//!
//! # Evidence vs. Attestation Result (RATS roles)
//!
//! The device is the Attester; the Kairotopos server is the Verifier (and
//! Relying Party). [`EatClaims`] is the **evidence** vocabulary: what the
//! verified assertion said. [`EarAppraisal`] is the server's **Attestation
//! Result**: the trustworthiness vector plus `verified`/`reason`. Positive
//! trustworthiness values are only reported when the verifier returned
//! [`EvidenceVerdict::Pass`]; a failed appraisal is all-`unknown` regardless of
//! what verdict strings the unverified token carried.
//!
//! # Mapping table
//!
//! | EAT claim | Kairotopos source |
//! | --- | --- |
//! | `ueid` | App Attest `keyId` — per-app-install, **not** per-device; absent for Play Integrity |
//! | `eat_nonce` (Rust field `nonce`) | server-recomputed binding: `clientDataHash` (App Attest, hex) / `requestHash` (Play Integrity) |
//! | `dbgstat` | Play Integrity `MEETS_STRONG_INTEGRITY` ⇒ `disabled`; otherwise unreported |
//! | `secboot` (profile-local) | Play Integrity `MEETS_DEVICE_INTEGRITY` / `MEETS_STRONG_INTEGRITY` ⇒ `true`; otherwise unreported |
//! | `oemid`, `hwmodel`, `oemboot` | not exposed by App Attest / Play Integrity (future Android Key Attestation) |
//! | `loc`, `origination` | not mapped — attestation is integrity-only; location is a separate factor |
//!
//! For V-PEA (draft-ietf-rats-verifiable-proof-of-environment), this module
//! covers only the **WHAT** half (platform/workload integrity); the **WHERE**
//! half is the zk-location proof. The two are composed by the server, not
//! fused into a single signed object here.

use serde::{Deserialize, Serialize};

use kairotopos_core::evidence::EvidenceVerdict;

use crate::play_integrity::PlayIntegrityClaims;

/// EAT `dbgstat` claim values (RFC 9711 §4.2.9).
///
/// The variant ordering and serialized names follow the registered values
/// (`enabled`, `disabled`, `disabled-since-boot`, `disabled-permanently`,
/// `disabled-fully-and-permanently`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DbgStat {
    /// At least one debug facility is currently enabled.
    Enabled,
    /// All debug facilities are currently disabled (may be re-enabled later).
    Disabled,
    /// All debug facilities are disabled and have been since boot.
    DisabledSinceBoot,
    /// Non-manufacturer debug facilities are permanently disabled.
    DisabledPermanently,
    /// All debug facilities are permanently disabled.
    DisabledFullyAndPermanently,
}

/// EAT-shaped claims (a strict subset) mapped from our attestation evidence.
///
/// Absent (`None`) claims are omitted from the serialization, following the
/// RFC 9711 convention that an absent claim is "not reported" rather than
/// "false". See the module docs for the mapping and its limits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EatClaims {
    /// `ueid`: the App Attest `keyId`. This is **per-app-install**, not
    /// per-device: App Attest keys do not survive reinstall/migration/restore.
    /// Absent for Play Integrity (no per-install identifier is exposed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ueid: Option<String>,
    /// `eat_nonce` (exposed as `nonce` in Rust): the **server-recomputed**
    /// binding — hex-encoded `clientDataHash` (App Attest) or the `requestHash`
    /// (Play Integrity). A client-supplied nonce is never recorded here.
    #[serde(
        rename = "eat_nonce",
        alias = "nonce",
        skip_serializing_if = "Option::is_none"
    )]
    pub nonce: Option<String>,
    /// `dbgstat`: debug status. Only Play Integrity's strongest verdict
    /// (`MEETS_STRONG_INTEGRITY`) maps to [`DbgStat::Disabled`]; App Attest and
    /// other Play Integrity verdicts do not report debug state (`None`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dbgstat: Option<DbgStat>,
    /// `secboot` (profile-local, see module docs): `true` when Play Integrity
    /// reports `MEETS_DEVICE_INTEGRITY` or `MEETS_STRONG_INTEGRITY` (verified
    /// boot); otherwise `None`. App Attest does not expose boot state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secboot: Option<bool>,
    /// `oemid`: not exposed by App Attest / Play Integrity (reserved for
    /// Android Key Attestation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oemid: Option<String>,
    /// `hwmodel`: not exposed by App Attest / Play Integrity (reserved for
    /// Android Key Attestation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hwmodel: Option<String>,
    /// `oemboot`: not exposed by App Attest / Play Integrity (reserved for
    /// Android Key Attestation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oemboot: Option<bool>,
}

impl EatClaims {
    /// Map the evidence verified for one App Attest assertion: `key_id` (EAT
    /// `ueid`) and the server-recomputed `client_data_hash` (EAT `eat_nonce`,
    /// hex-encoded).
    ///
    /// `dbgstat`, `secboot` and the OEM claims stay absent: App Attest does not
    /// expose device debug/boot state or hardware identity.
    pub fn from_app_attest(key_id: &str, client_data_hash: &[u8; 32]) -> Self {
        Self {
            ueid: Some(key_id.to_string()),
            nonce: Some(hex_lower(client_data_hash)),
            ..Self::default()
        }
    }

    /// Map the Play Integrity claims the verifier checked.
    ///
    /// `request_hash` is the **server-recomputed** binding
    /// (`PlayIntegrityVerifier::request_hash_for` /
    /// `request_hash_for_payload`), recorded as `eat_nonce`. `ueid` stays
    /// absent: Play Integrity has no per-install identifier.
    pub fn from_play_integrity(claims: &PlayIntegrityClaims, request_hash: &str) -> Self {
        Self {
            ueid: None,
            nonce: Some(request_hash.to_string()),
            dbgstat: play_integrity_dbgstat(&claims.device_verdicts),
            secboot: play_integrity_secboot(&claims.device_verdicts),
            ..Self::default()
        }
    }

    /// Serialize as JSON.
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| format!("EAT claims JSON: {e}"))
    }

    /// Deserialize from JSON. Accepts either `eat_nonce` or `nonce` as the key
    /// for [`EatClaims::nonce`].
    pub fn from_json(json: &str) -> Result<Self, String> {
        serde_json::from_str(json).map_err(|e| format!("EAT claims JSON: {e}"))
    }

    /// Serialize as CBOR (the claims map only — not a CWT/COSE envelope).
    pub fn to_cbor(&self) -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| format!("EAT claims CBOR: {e}"))?;
        Ok(buf)
    }

    /// Deserialize from CBOR (the claims map only — not a CWT/COSE envelope).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        ciborium::from_reader(bytes).map_err(|e| format!("EAT claims CBOR: {e}"))
    }
}

/// `app-integrity` dimension of the EAR trustworthiness vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AppIntegrity {
    /// App integrity verdict recognized (Play Integrity `PLAY_RECOGNIZED`, or a
    /// passing App Attest chain).
    Recognized,
    /// App verdict explicitly unrecognized (Play Integrity
    /// `PLAY_UNRECOGNIZED_VERSION`).
    Unrecognized,
    /// No positive app-integrity statement (unverified evidence, or a verdict
    /// this mapping does not recognize).
    Unknown,
}

/// `device-integrity` dimension of the EAR trustworthiness vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceIntegrity {
    /// `MEETS_STRONG_INTEGRITY` (strong integrity; also maps `dbgstat` to
    /// `disabled`).
    MeetsStrong,
    /// `MEETS_DEVICE_INTEGRITY` (verified boot / locked bootloader).
    MeetsDevice,
    /// `MEETS_BASIC_INTEGRITY` only (low assurance; rejected by the verifier's
    /// policy).
    MeetsBasic,
    /// `MEETS_VIRTUAL_INTEGRITY` (emulator / virtual environment).
    MeetsVirtual,
    /// No positive device-integrity statement (App Attest does not expose one;
    /// unverified evidence; or no recognized verdict).
    Unknown,
}

/// `hardware-authentic` dimension: which root/mechanism produced the evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HardwareAuthenticity {
    /// Apple App Attest (Secure Enclave-backed credential chain).
    AppAttest,
    /// Google Play Integrity (Google-signed JWS).
    PlayIntegrity,
    /// Unknown / unverified.
    Unknown,
}

/// AR4SI-style trustworthiness vector for the attestation dimensions
/// Kairotopos can speak to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustworthinessVector {
    /// `app-integrity`.
    #[serde(rename = "app-integrity")]
    pub app_integrity: AppIntegrity,
    /// `device-integrity`.
    #[serde(rename = "device-integrity")]
    pub device_integrity: DeviceIntegrity,
    /// `hardware-authentic`: which root produced the evidence.
    #[serde(rename = "hardware-authentic")]
    pub hardware_authentic: HardwareAuthenticity,
}

impl TrustworthinessVector {
    /// Map Play Integrity's app/device **verdict strings** to the trustworthiness
    /// vector, without attaching a verification decision.
    ///
    /// This is the pure evidence mapping; callers that expose it to relying
    /// parties should prefer [`EarAppraisal::from_play_integrity`], which only
    /// reports positive values for verified evidence.
    pub fn from_play_integrity_claims(claims: &PlayIntegrityClaims) -> Self {
        Self {
            app_integrity: match claims.app_verdict.as_str() {
                "PLAY_RECOGNIZED" => AppIntegrity::Recognized,
                "PLAY_UNRECOGNIZED_VERSION" => AppIntegrity::Unrecognized,
                _ => AppIntegrity::Unknown,
            },
            device_integrity: device_integrity_from_verdicts(&claims.device_verdicts),
            hardware_authentic: HardwareAuthenticity::PlayIntegrity,
        }
    }

    /// The fail-closed vector: nothing positive is claimed about unverified
    /// evidence.
    pub fn unknown() -> Self {
        Self {
            app_integrity: AppIntegrity::Unknown,
            device_integrity: DeviceIntegrity::Unknown,
            hardware_authentic: HardwareAuthenticity::Unknown,
        }
    }
}

/// The server's Attestation Result for one piece of attestation evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationResult {
    /// Trustworthiness vector (flattened into `attestation-result`).
    #[serde(flatten)]
    pub trustworthiness: TrustworthinessVector,
    /// `true` iff the server's verifier returned [`EvidenceVerdict::Pass`].
    /// This flag is authoritative; the vector above is all-`unknown` whenever
    /// it is `false`.
    pub verified: bool,
    /// Why the appraisal failed (`None` when `verified` is `true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The EAT-shaped evidence claims this appraisal covers, when the evidence
    /// parsed. Absent when the evidence could not be parsed at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claims: Option<EatClaims>,
}

/// EAR-shaped attestation result: the server's appraisal of attestation
/// evidence, serialized under the top-level `attestation-result` key.
///
/// Produced by the server from verified evidence; never signed by the client,
/// and never mixed into the signed payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarAppraisal {
    /// The `attestation-result` object.
    #[serde(rename = "attestation-result")]
    pub attestation_result: AttestationResult,
}

impl EarAppraisal {
    /// Appraise a Play Integrity verification from its parsed claims and the
    /// verifier's outcome.
    ///
    /// Positive trustworthiness values are reported only when `verdict` is
    /// [`EvidenceVerdict::Pass`]; otherwise the vector is all-`unknown`,
    /// `verified` is `false`, and `reason` carries the failure. The claims are
    /// still attached when available, because they are the evidence
    /// vocabulary, not the verdict.
    pub fn from_play_integrity(
        claims: &PlayIntegrityClaims,
        request_hash: &str,
        verdict: &EvidenceVerdict,
    ) -> Self {
        let verified = matches!(verdict, EvidenceVerdict::Pass);
        let trustworthiness = if verified {
            TrustworthinessVector::from_play_integrity_claims(claims)
        } else {
            TrustworthinessVector::unknown()
        };
        Self {
            attestation_result: AttestationResult {
                trustworthiness,
                verified,
                reason: verdict_reason(verdict),
                claims: Some(EatClaims::from_play_integrity(claims, request_hash)),
            },
        }
    }

    /// Appraise an App Attest verification outcome for one assertion.
    ///
    /// App Attest proves app + key integrity, not device-integrity verdicts:
    /// `device-integrity` is always `unknown`. A passing assertion maps
    /// `app-integrity` to `recognized` and `hardware-authentic` to `app-attest`;
    /// a failing one reports the all-`unknown` vector.
    pub fn from_app_attest(
        key_id: &str,
        client_data_hash: &[u8; 32],
        verdict: &EvidenceVerdict,
    ) -> Self {
        let verified = matches!(verdict, EvidenceVerdict::Pass);
        let trustworthiness = if verified {
            TrustworthinessVector {
                app_integrity: AppIntegrity::Recognized,
                device_integrity: DeviceIntegrity::Unknown,
                hardware_authentic: HardwareAuthenticity::AppAttest,
            }
        } else {
            TrustworthinessVector::unknown()
        };
        Self {
            attestation_result: AttestationResult {
                trustworthiness,
                verified,
                reason: verdict_reason(verdict),
                claims: Some(EatClaims::from_app_attest(key_id, client_data_hash)),
            },
        }
    }

    /// An appraisal for evidence that could not be mapped to EAT claims (e.g. a
    /// malformed JWS or CBOR object): every trustworthiness dimension is
    /// `unknown`, `verified` is `false`, and `claims` is absent.
    pub fn unverified(reason: impl Into<String>) -> Self {
        Self {
            attestation_result: AttestationResult {
                trustworthiness: TrustworthinessVector::unknown(),
                verified: false,
                reason: Some(reason.into()),
                claims: None,
            },
        }
    }

    /// Serialize as JSON.
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| format!("EAR appraisal JSON: {e}"))
    }

    /// Deserialize from JSON.
    pub fn from_json(json: &str) -> Result<Self, String> {
        serde_json::from_str(json).map_err(|e| format!("EAR appraisal JSON: {e}"))
    }

    /// Serialize as CBOR (an EAR-shaped map; not a signed/COSE envelope).
    pub fn to_cbor(&self) -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| format!("EAR appraisal CBOR: {e}"))?;
        Ok(buf)
    }

    /// Deserialize from CBOR (an EAR-shaped map; not a signed/COSE envelope).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        ciborium::from_reader(bytes).map_err(|e| format!("EAR appraisal CBOR: {e}"))
    }
}

/// The failure reason of a verdict (`None` when it passed).
///
/// `NotApplicable` is never a success for attestation evidence: it becomes a
/// failure reason so it cannot be mistaken for a verified appraisal.
pub(crate) fn verdict_reason(verdict: &EvidenceVerdict) -> Option<String> {
    match verdict {
        EvidenceVerdict::Pass => None,
        EvidenceVerdict::Fail(reason) => Some(reason.clone()),
        EvidenceVerdict::NotApplicable => {
            Some("attestation verifier returned NotApplicable".to_string())
        }
    }
}

fn play_integrity_dbgstat(device_verdicts: &[String]) -> Option<DbgStat> {
    // Only the strongest verdict implies debug facilities are disabled; the
    // weaker verdicts say nothing about debug state, so the claim is absent.
    if has_verdict(device_verdicts, "MEETS_STRONG_INTEGRITY") {
        Some(DbgStat::Disabled)
    } else {
        None
    }
}

fn play_integrity_secboot(device_verdicts: &[String]) -> Option<bool> {
    // Play Integrity does not report an explicit "unlocked bootloader" state;
    // only the positive verified-boot verdicts map. Everything else is
    // unreported (`None`), never a synthesized `false`.
    if has_verdict(device_verdicts, "MEETS_DEVICE_INTEGRITY")
        || has_verdict(device_verdicts, "MEETS_STRONG_INTEGRITY")
    {
        Some(true)
    } else {
        None
    }
}

fn device_integrity_from_verdicts(device_verdicts: &[String]) -> DeviceIntegrity {
    if has_verdict(device_verdicts, "MEETS_STRONG_INTEGRITY") {
        DeviceIntegrity::MeetsStrong
    } else if has_verdict(device_verdicts, "MEETS_DEVICE_INTEGRITY") {
        DeviceIntegrity::MeetsDevice
    } else if has_verdict(device_verdicts, "MEETS_BASIC_INTEGRITY") {
        DeviceIntegrity::MeetsBasic
    } else if has_verdict(device_verdicts, "MEETS_VIRTUAL_INTEGRITY") {
        DeviceIntegrity::MeetsVirtual
    } else {
        DeviceIntegrity::Unknown
    }
}

fn has_verdict(device_verdicts: &[String], verdict: &str) -> bool {
    device_verdicts.iter().any(|v| v == verdict)
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_lower_encodes_bytes() {
        assert_eq!(hex_lower(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }

    #[test]
    fn dbgstat_serializes_registered_names() {
        let json = serde_json::to_string(&DbgStat::DisabledSinceBoot).unwrap();
        assert_eq!(json, "\"disabled-since-boot\"");
        assert_eq!(
            serde_json::to_string(&DbgStat::DisabledFullyAndPermanently).unwrap(),
            "\"disabled-fully-and-permanently\""
        );
    }
}
