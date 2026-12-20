//! EAT / EAR mapping tests: pure claim/trustworthiness mapping, JSON + CBOR
//! round-trips, and the verifier appraisal integration. No real Apple/Google
//! data.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use kairotopos_attestation::{
    AppIntegrity, DbgStat, DeviceIntegrity, EarAppraisal, EatClaims, HardwareAuthenticity,
    PlayIntegrityClaims, PlayIntegrityVerifier, StaticTrustAnchors, TrustworthinessVector,
};
use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use p256::SecretKey;
use rand::rngs::OsRng;
use serde_json::{json, Value};

const PACKAGE: &str = "com.kairotopos.app";
const NOW_MS: i64 = 1_000_000;

fn claims(app_verdict: &str, device_verdicts: &[&str]) -> PlayIntegrityClaims {
    PlayIntegrityClaims {
        request_hash: "rh-abc".to_string(),
        package_name: PACKAGE.to_string(),
        timestamp_ms: NOW_MS,
        app_verdict: app_verdict.to_string(),
        device_verdicts: device_verdicts.iter().map(|v| v.to_string()).collect(),
    }
}

fn key_pair() -> (SigningKey, Vec<u8>) {
    let secret = SecretKey::random(&mut OsRng);
    let signing_key = SigningKey::from(secret);
    let public_key = signing_key.verifying_key().to_sec1_bytes().to_vec();
    (signing_key, public_key)
}

fn make_jws(signing_key: &SigningKey, kid: &str, payload: &Value) -> String {
    let header = json!({"alg": "ES256", "kid": kid});
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

fn valid_payload(request_hash: &str) -> Value {
    json!({
        "requestDetails": {
            "requestHash": request_hash,
            "requestPackageName": PACKAGE,
            "timestampMillis": NOW_MS
        },
        "appIntegrity": { "appRecognitionVerdict": "PLAY_RECOGNIZED" },
        "deviceIntegrity": { "deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"] }
    })
}

// ---------------------------------------------------------------------------
// EAT claims
// ---------------------------------------------------------------------------

#[test]
fn eat_mapping_roundtrips() {
    // Play Integrity: no per-install identifier; nonce is the server-side binding;
    // strong integrity maps dbgstat + secboot; OEM claims stay absent.
    let pi = EatClaims::from_play_integrity(
        &claims("PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"]),
        "rh-abc",
    );
    assert_eq!(pi.ueid, None);
    assert_eq!(pi.nonce.as_deref(), Some("rh-abc"));
    assert_eq!(pi.dbgstat, Some(DbgStat::Disabled));
    assert_eq!(pi.secboot, Some(true));
    assert_eq!(pi.oemid, None);
    assert_eq!(pi.hwmodel, None);
    assert_eq!(pi.oemboot, None);

    let json = pi.to_json().unwrap();
    let value: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["eat_nonce"], "rh-abc");
    assert!(value.get("nonce").is_none(), "RFC 9711 name is eat_nonce");
    assert_eq!(value["dbgstat"], "disabled");
    assert_eq!(value["secboot"], true);
    assert!(value.get("ueid").is_none());
    assert_eq!(EatClaims::from_json(&json).unwrap(), pi);
    assert_eq!(EatClaims::from_cbor(&pi.to_cbor().unwrap()).unwrap(), pi);

    // App Attest: keyId -> ueid (per app-install), clientDataHash -> eat_nonce
    // (hex), and no device/boot/OEM claims.
    let client_data_hash = [0xabu8; 32];
    let aa = EatClaims::from_app_attest("key-123", &client_data_hash);
    assert_eq!(aa.ueid.as_deref(), Some("key-123"));
    let nonce = aa.nonce.clone().unwrap();
    assert_eq!(nonce.len(), 64);
    assert!(nonce.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(aa.dbgstat, None);
    assert_eq!(aa.secboot, None);
    assert_eq!(aa.oemid, None);
    assert_eq!(aa.hwmodel, None);
    assert_eq!(aa.oemboot, None);
    assert_eq!(EatClaims::from_json(&aa.to_json().unwrap()).unwrap(), aa);
    assert_eq!(EatClaims::from_cbor(&aa.to_cbor().unwrap()).unwrap(), aa);

    // `nonce` is accepted as a deserialization alias for `eat_nonce`.
    let alias: EatClaims = serde_json::from_str(r#"{"nonce":"legacy"}"#).unwrap();
    assert_eq!(alias.nonce.as_deref(), Some("legacy"));
}

#[test]
fn eat_claims_omit_unreported_and_never_synthesize_negative_states() {
    // App Attest reports only ueid + eat_nonce.
    let aa = EatClaims::from_app_attest("key-1", &[0u8; 32]);
    let value: Value = serde_json::to_value(&aa).unwrap();
    assert_eq!(value.as_object().unwrap().len(), 2);
    assert!(value.get("dbgstat").is_none());
    assert!(value.get("secboot").is_none());

    // Basic integrity alone does not report debug state or verified boot:
    // both claims stay absent (None), never a synthesized `false`.
    let basic = EatClaims::from_play_integrity(
        &claims("PLAY_RECOGNIZED", &["MEETS_BASIC_INTEGRITY"]),
        "rh-abc",
    );
    assert_eq!(basic.dbgstat, None);
    assert_eq!(basic.secboot, None);

    // Device integrity reports verified boot but not debug state.
    let device = EatClaims::from_play_integrity(
        &claims("PLAY_RECOGNIZED", &["MEETS_DEVICE_INTEGRITY"]),
        "rh-abc",
    );
    assert_eq!(device.secboot, Some(true));
    assert_eq!(device.dbgstat, None);

    // Only strong integrity implies debug facilities are disabled.
    let strong = EatClaims::from_play_integrity(
        &claims("PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"]),
        "rh-abc",
    );
    assert_eq!(strong.dbgstat, Some(DbgStat::Disabled));
}

// ---------------------------------------------------------------------------
// EAR appraisal
// ---------------------------------------------------------------------------

#[test]
fn ear_trustworthiness_vector_reflects_verdict() {
    let strong = claims(
        "PLAY_RECOGNIZED",
        &["MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"],
    );

    // A passing verification reports positive trustworthiness.
    let pass = EarAppraisal::from_play_integrity(&strong, "rh-abc", &EvidenceVerdict::Pass);
    let result = &pass.attestation_result;
    assert!(result.verified);
    assert_eq!(result.reason, None);
    assert_eq!(
        result.trustworthiness.app_integrity,
        AppIntegrity::Recognized
    );
    assert_eq!(
        result.trustworthiness.device_integrity,
        DeviceIntegrity::MeetsStrong
    );
    assert_eq!(
        result.trustworthiness.hardware_authentic,
        HardwareAuthenticity::PlayIntegrity
    );
    assert_eq!(
        result.claims.as_ref().unwrap().nonce.as_deref(),
        Some("rh-abc")
    );

    // The device dimension picks the strongest reported verdict.
    let device = EarAppraisal::from_play_integrity(
        &claims("PLAY_RECOGNIZED", &["MEETS_DEVICE_INTEGRITY"]),
        "rh-abc",
        &EvidenceVerdict::Pass,
    );
    assert_eq!(
        device.attestation_result.trustworthiness.device_integrity,
        DeviceIntegrity::MeetsDevice
    );
    let basic = EarAppraisal::from_play_integrity(
        &claims("PLAY_RECOGNIZED", &["MEETS_BASIC_INTEGRITY"]),
        "rh-abc",
        &EvidenceVerdict::Pass,
    );
    assert_eq!(
        basic.attestation_result.trustworthiness.device_integrity,
        DeviceIntegrity::MeetsBasic
    );
    let virtual_env = EarAppraisal::from_play_integrity(
        &claims("PLAY_RECOGNIZED", &["MEETS_VIRTUAL_INTEGRITY"]),
        "rh-abc",
        &EvidenceVerdict::Pass,
    );
    assert_eq!(
        virtual_env
            .attestation_result
            .trustworthiness
            .device_integrity,
        DeviceIntegrity::MeetsVirtual
    );
    let no_device = EarAppraisal::from_play_integrity(
        &claims("PLAY_RECOGNIZED", &[]),
        "rh-abc",
        &EvidenceVerdict::Pass,
    );
    assert_eq!(
        no_device
            .attestation_result
            .trustworthiness
            .device_integrity,
        DeviceIntegrity::Unknown
    );
    let unrecognized = EarAppraisal::from_play_integrity(
        &claims("PLAY_UNRECOGNIZED_VERSION", &["MEETS_DEVICE_INTEGRITY"]),
        "rh-abc",
        &EvidenceVerdict::Pass,
    );
    assert_eq!(
        unrecognized
            .attestation_result
            .trustworthiness
            .app_integrity,
        AppIntegrity::Unrecognized
    );

    // The same strong evidence, but a failing verdict, must not report positive
    // trust: the vector is all-unknown and `verified` is false.
    let fail = EarAppraisal::from_play_integrity(
        &strong,
        "rh-abc",
        &EvidenceVerdict::Fail("Play Integrity requestHash mismatch".to_string()),
    );
    let result = &fail.attestation_result;
    assert!(!result.verified);
    assert_eq!(
        result.reason.as_deref(),
        Some("Play Integrity requestHash mismatch")
    );
    assert_eq!(result.trustworthiness, TrustworthinessVector::unknown());
    // Evidence vocabulary is still attached (it is not the verdict).
    assert_eq!(result.claims.as_ref().unwrap().secboot, Some(true));

    // App Attest: app integrity + root, no device-integrity verdict.
    let aa = EarAppraisal::from_app_attest("key-1", &[1u8; 32], &EvidenceVerdict::Pass);
    assert!(aa.attestation_result.verified);
    assert_eq!(
        aa.attestation_result.trustworthiness.app_integrity,
        AppIntegrity::Recognized
    );
    assert_eq!(
        aa.attestation_result.trustworthiness.device_integrity,
        DeviceIntegrity::Unknown
    );
    assert_eq!(
        aa.attestation_result.trustworthiness.hardware_authentic,
        HardwareAuthenticity::AppAttest
    );
    assert_eq!(
        aa.attestation_result
            .claims
            .as_ref()
            .unwrap()
            .ueid
            .as_deref(),
        Some("key-1")
    );

    let aa_fail = EarAppraisal::from_app_attest(
        "key-1",
        &[1u8; 32],
        &EvidenceVerdict::Fail("assertion signature verification failed".to_string()),
    );
    assert!(!aa_fail.attestation_result.verified);
    assert_eq!(
        aa_fail.attestation_result.trustworthiness,
        TrustworthinessVector::unknown()
    );

    // NotApplicable is never a verified appraisal.
    let na = EarAppraisal::from_app_attest("key-1", &[1u8; 32], &EvidenceVerdict::NotApplicable);
    assert!(!na.attestation_result.verified);
    assert!(na.attestation_result.reason.is_some());
}

#[test]
fn ear_appraisal_roundtrips_json_and_cbor() {
    let strong = claims("PLAY_RECOGNIZED", &["MEETS_STRONG_INTEGRITY"]);
    let appraisal = EarAppraisal::from_play_integrity(&strong, "rh-abc", &EvidenceVerdict::Pass);

    let json = appraisal.to_json().unwrap();
    let value: Value = serde_json::from_str(&json).unwrap();
    let result = &value["attestation-result"];
    assert_eq!(result["app-integrity"], "recognized");
    assert_eq!(result["device-integrity"], "meets-strong");
    assert_eq!(result["hardware-authentic"], "play-integrity");
    assert_eq!(result["verified"], true);
    assert!(result.get("reason").is_none(), "pass has no reason");
    assert_eq!(result["claims"]["eat_nonce"], "rh-abc");
    assert_eq!(result["claims"]["dbgstat"], "disabled");

    assert_eq!(EarAppraisal::from_json(&json).unwrap(), appraisal);
    assert_eq!(
        EarAppraisal::from_cbor(&appraisal.to_cbor().unwrap()).unwrap(),
        appraisal
    );
}

#[test]
fn unverified_appraisal_never_claims_trust() {
    let appraisal = EarAppraisal::unverified("Play Integrity JWS: malformed");
    assert!(!appraisal.attestation_result.verified);
    assert_eq!(
        appraisal.attestation_result.trustworthiness,
        TrustworthinessVector::unknown()
    );
    assert!(appraisal.attestation_result.claims.is_none());
    assert_eq!(
        appraisal.attestation_result.reason.as_deref(),
        Some("Play Integrity JWS: malformed")
    );

    let json = appraisal.to_json().unwrap();
    let value: Value = serde_json::from_str(&json).unwrap();
    assert!(value["attestation-result"].get("claims").is_none());
    assert_eq!(value["attestation-result"]["verified"], false);
    assert_eq!(value["attestation-result"]["app-integrity"], "unknown");
    assert_eq!(EarAppraisal::from_json(&json).unwrap(), appraisal);
    assert_eq!(
        EarAppraisal::from_cbor(&appraisal.to_cbor().unwrap()).unwrap(),
        appraisal
    );
}

// ---------------------------------------------------------------------------
// Verifier integration: appraisal from a real verification path
// ---------------------------------------------------------------------------

fn verifier(public_key: Vec<u8>) -> PlayIntegrityVerifier {
    let anchors = Arc::new(StaticTrustAnchors::new().with_google_key("kid-1", public_key));
    PlayIntegrityVerifier::new(anchors, PACKAGE).with_now_ms(Some(NOW_MS))
}

#[test]
fn play_integrity_verifier_appraisal_reports_pass_and_failure() {
    let (signing_key, public_key) = key_pair();
    let verifier = verifier(public_key);
    let request_hash = "server-recomputed-request-hash";
    let jws = make_jws(&signing_key, "kid-1", &valid_payload(request_hash));

    // Passing verification -> verified appraisal with mapped EAT claims.
    let appraisal = verifier.verify_response_appraisal(&jws, request_hash);
    let result = &appraisal.attestation_result;
    assert!(result.verified);
    assert_eq!(result.reason, None);
    assert_eq!(
        result.trustworthiness.app_integrity,
        AppIntegrity::Recognized
    );
    assert_eq!(
        result.trustworthiness.device_integrity,
        DeviceIntegrity::MeetsDevice
    );
    assert_eq!(
        result.trustworthiness.hardware_authentic,
        HardwareAuthenticity::PlayIntegrity
    );
    let claims = result.claims.as_ref().unwrap();
    assert_eq!(claims.nonce.as_deref(), Some(request_hash));
    assert_eq!(claims.secboot, Some(true));
    assert_eq!(claims.ueid, None);

    // Claims are also available directly, and only on success.
    let claims = verifier.verify_response_claims(&jws, request_hash).unwrap();
    assert_eq!(claims.app_verdict, "PLAY_RECOGNIZED");
    assert!(verifier.verify_response_claims(&jws, "other").is_err());

    // Wrong binding: verified=false, all-unknown vector, reason set.
    let failed = verifier.verify_response_appraisal(&jws, "other-request-hash");
    let result = &failed.attestation_result;
    assert!(!result.verified);
    assert!(result
        .reason
        .as_deref()
        .unwrap_or_default()
        .contains("requestHash"));
    assert_eq!(result.trustworthiness, TrustworthinessVector::unknown());
    assert!(result.claims.is_some());

    // Unparseable JWS: verified=false, no claims, reason set.
    let garbage = verifier.verify_response_appraisal("not-a-jws", request_hash);
    assert!(!garbage.attestation_result.verified);
    assert!(garbage.attestation_result.claims.is_none());
    assert_eq!(
        garbage.attestation_result.trustworthiness,
        TrustworthinessVector::unknown()
    );
    assert!(garbage.attestation_result.reason.is_some());

    // A JWS signed by an unknown key is unverified even though its claims map to
    // positive verdict strings: the appraisal must not report positive trust.
    let (other_key, _) = key_pair();
    let forged = make_jws(&other_key, "kid-1", &valid_payload(request_hash));
    let forged_appraisal = verifier.verify_response_appraisal(&forged, request_hash);
    assert!(!forged_appraisal.attestation_result.verified);
    assert_eq!(
        forged_appraisal.attestation_result.trustworthiness,
        TrustworthinessVector::unknown()
    );
    assert!(forged_appraisal.attestation_result.claims.is_some());

    // `EvidenceVerifier::verify` (challenge-only path) still returns Pass as
    // before — the refactor did not change verdict behaviour.
    let mut evidence_raw = std::collections::BTreeMap::new();
    evidence_raw.insert(
        "assertion".to_string(),
        Value::String(URL_SAFE_NO_PAD.encode(jws.as_bytes())),
    );
    let evidence = kairotopos_core::types::PresenceEvidence {
        provider_id: "tee-attest".to_string(),
        kind: kairotopos_core::types::EvidenceKind::TeeAttest,
        challenge_id: "challenge-1".to_string(),
        nonce: "nonce-0123456789".to_string(),
        collected_at: 0,
        confidence: 0.0,
        raw: Some(evidence_raw),
        anti_spoof: None,
    };
    let challenge = kairotopos_core::types::PresenceChallenge {
        id: "challenge-1".to_string(),
        nonce: "nonce-0123456789".to_string(),
        issued_at: 0,
        expires_at: 1,
        audience: None,
        geo: None,
        metadata: None,
    };
    let expected = PlayIntegrityVerifier::request_hash_for(&challenge);
    let jws = make_jws(&signing_key, "kid-1", &valid_payload(&expected));
    let evidence = {
        let mut raw = evidence.raw.clone().unwrap();
        raw.insert(
            "assertion".to_string(),
            Value::String(URL_SAFE_NO_PAD.encode(jws.as_bytes())),
        );
        kairotopos_core::types::PresenceEvidence {
            raw: Some(raw),
            ..evidence
        }
    };
    assert_eq!(
        verifier.verify(&evidence, &challenge),
        EvidenceVerdict::Pass
    );
}
