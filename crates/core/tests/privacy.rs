//! Privacy redaction tests (docs/PRIVACY.md §4.3).

use std::collections::BTreeMap;

use serde_json::Value;

use kairotopos_core::canonicalize_payload;
use kairotopos_core::policy::{policy_hash, Policy, Rule};
use kairotopos_core::privacy::{
    field_action, redact_contributions, redact_evidence, resolve_profile, FieldAction,
    PrivacyProfile,
};
use kairotopos_core::types::{
    Contribution, EvaluationResult, EvidenceKind, PresenceChallenge, PresenceDecision,
    PresenceEvidence, PresencePayload, PAYLOAD_SCHEMA,
};

fn raw(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

fn evidence(provider_id: &str, raw: BTreeMap<String, Value>) -> PresenceEvidence {
    PresenceEvidence {
        provider_id: provider_id.to_string(),
        kind: EvidenceKind::Custom,
        challenge_id: "c".to_string(),
        nonce: "nonce-0123456789".to_string(),
        collected_at: 0,
        confidence: 0.5,
        raw: Some(raw),
        anti_spoof: None,
    }
}

fn kept(evidence: &PresenceEvidence, field: &str) -> bool {
    evidence
        .raw
        .as_ref()
        .is_some_and(|raw| raw.contains_key(field))
}

#[test]
fn minimal_drops_source_ip_cell_id_uid_peer_id() {
    let ip = evidence(
        "ip-net",
        raw(&[
            ("source_ip", Value::from("10.0.0.1")),
            ("asn", Value::from(64512)),
        ]),
    );
    let cellular = evidence(
        "cellular",
        raw(&[
            ("serving_cell_id", Value::from(12345)),
            ("serving_lac_tac", Value::from(6789)),
        ]),
    );
    let nfc = evidence("nfc", raw(&[("uid_hex", Value::from("04a1b2c3d4e5f6"))]));
    let uwb = evidence("uwb", raw(&[("peer_id", Value::from("peer-1"))]));

    assert!(!kept(
        &redact_evidence(&ip, PrivacyProfile::Minimal),
        "source_ip"
    ));
    assert!(!kept(
        &redact_evidence(&cellular, PrivacyProfile::Minimal),
        "serving_cell_id"
    ));
    assert!(!kept(
        &redact_evidence(&cellular, PrivacyProfile::Minimal),
        "serving_lac_tac"
    ));
    assert!(!kept(
        &redact_evidence(&nfc, PrivacyProfile::Minimal),
        "uid_hex"
    ));
    assert!(!kept(
        &redact_evidence(&uwb, PrivacyProfile::Minimal),
        "peer_id"
    ));
}

#[test]
fn minimal_keeps_zk_proof_and_tee_assertion() {
    let zk = evidence(
        "zk-location",
        raw(&[
            ("proof", Value::from("proof-bytes")),
            ("scheme", Value::from("groth16")),
            ("vk_id", Value::from("vk-1")),
            ("nonce_hash", Value::from("nh")),
            ("polygon_hash", Value::from("ph")),
        ]),
    );
    let tee = evidence(
        "tee-attest",
        raw(&[
            ("key_id", Value::from("key-1")),
            ("assertion", Value::from("assertion-bytes")),
        ]),
    );
    for ev in [&zk, &tee] {
        let redacted = redact_evidence(ev, PrivacyProfile::Minimal);
        assert_eq!(redacted.raw.as_ref().unwrap(), ev.raw.as_ref().unwrap());
    }
}

#[test]
fn minimal_keeps_summary_counts_and_booleans() {
    let ev = evidence(
        "p2p-witness",
        raw(&[
            ("threshold_k", Value::from(3)),
            ("peers_discovered", Value::from(7)),
            ("valid_proofs", Value::from(5)),
        ]),
    );
    let redacted = redact_evidence(&ev, PrivacyProfile::Minimal);
    assert_eq!(redacted.raw, ev.raw);
}

#[test]
fn minimal_keeps_qr_and_p2p_hook_required_material() {
    // The QR scan proof and the counted witness proofs are exactly what the
    // server re-verifies, so Minimal must keep them (unlike the counts, which
    // are only summaries).
    let qr = evidence(
        "qr-dynamic",
        raw(&[
            ("qr_v", Value::from(1)),
            ("qr_challenge_id", Value::from("c-1")),
            ("qr_nonce", Value::from("nonce-0123456789")),
            ("qr_totp", Value::from("123456")),
            ("qr_issued_at", Value::from(1_700_000_000_000u64)),
            ("qr_issuer", Value::from("kiosk-7")),
        ]),
    );
    let p2p = evidence(
        "p2p-witness",
        raw(&[
            ("threshold_k", Value::from(2)),
            ("proofs", Value::Array(vec![Value::from("proof")])),
        ]),
    );

    let qr_redacted = redact_evidence(&qr, PrivacyProfile::Minimal);
    assert_eq!(qr_redacted.raw, qr.raw);
    let p2p_redacted = redact_evidence(&p2p, PrivacyProfile::Minimal);
    assert_eq!(p2p_redacted.raw, p2p.raw);
}

#[test]
fn standard_keeps_asn_and_scores_drops_precise_identifiers() {
    let ip = evidence(
        "ip-net",
        raw(&[
            ("source_ip", Value::from("10.0.0.1")),
            ("asn", Value::from(64512)),
        ]),
    );
    let cv = evidence(
        "cv",
        raw(&[
            ("bbox", Value::from(vec![1, 2, 3, 4])),
            ("liveness_score", Value::from(0.95)),
            ("cosine_similarity", Value::from(0.9)),
        ]),
    );
    let uwb = evidence("uwb", raw(&[("peer_id", Value::from("peer-1"))]));

    let ip_redacted = redact_evidence(&ip, PrivacyProfile::Standard);
    assert!(!kept(&ip_redacted, "source_ip"));
    assert!(kept(&ip_redacted, "asn"));

    let cv_redacted = redact_evidence(&cv, PrivacyProfile::Standard);
    assert!(kept(&cv_redacted, "liveness_score"));
    assert!(kept(&cv_redacted, "cosine_similarity"));

    let uwb_redacted = redact_evidence(&uwb, PrivacyProfile::Standard);
    assert!(!kept(&uwb_redacted, "peer_id"));
}

#[test]
fn audit_keeps_everything() {
    let ev = evidence(
        "ip-net",
        raw(&[
            ("source_ip", Value::from("10.0.0.1")),
            ("asn", Value::from(64512)),
        ]),
    );
    let redacted = redact_evidence(&ev, PrivacyProfile::Audit);
    assert_eq!(redacted.raw, ev.raw);
}

#[test]
fn redaction_is_deterministic_and_jcs_canonical() {
    let ev = evidence(
        "ip-net",
        raw(&[
            ("source_ip", Value::from("10.0.0.1")),
            ("asn", Value::from(64512)),
        ]),
    );
    let a = redact_evidence(&ev, PrivacyProfile::Minimal);
    let b = redact_evidence(&ev, PrivacyProfile::Minimal);
    assert_eq!(a, b);

    let contribution = Contribution {
        provider_id: "ip-net".to_string(),
        weight: 1.0,
        confidence: 0.5,
        evidence: Some(ev),
        skipped_reason: None,
    };
    let mut result = EvaluationResult {
        policy_id: "p".to_string(),
        decision: PresenceDecision::Accepted,
        confidence: 0.5,
        threshold: 0.5,
        contributions: vec![contribution],
        degraded: false,
        reason: String::new(),
    };
    redact_contributions(&mut result, PrivacyProfile::Minimal);
    let payload = PresencePayload {
        schema: PAYLOAD_SCHEMA.to_string(),
        challenge: PresenceChallenge {
            id: "c".to_string(),
            nonce: "nonce-0123456789".to_string(),
            issued_at: 1,
            expires_at: 2,
            audience: None,
            geo: None,
            metadata: None,
        },
        result,
        issued_at: 1,
        expires_at: 2,
    };
    let c1 = canonicalize_payload(&payload).unwrap();
    let c2 = canonicalize_payload(&payload).unwrap();
    assert_eq!(c1, c2);
}

#[test]
fn redaction_preserves_confidence_and_decision() {
    let ev = evidence("ip-net", raw(&[("source_ip", Value::from("10.0.0.1"))]));
    let redacted = redact_evidence(&ev, PrivacyProfile::Minimal);
    assert_eq!(redacted.confidence, ev.confidence);
    assert_eq!(redacted.kind, ev.kind);
    assert_eq!(redacted.provider_id, ev.provider_id);
}

#[test]
fn signed_payload_after_redaction_contains_no_pii() {
    let mut result = EvaluationResult {
        policy_id: "p".to_string(),
        decision: PresenceDecision::Accepted,
        confidence: 0.5,
        threshold: 0.5,
        contributions: vec![
            Contribution {
                provider_id: "ip-net".to_string(),
                weight: 1.0,
                confidence: 0.5,
                evidence: Some(evidence(
                    "ip-net",
                    raw(&[("source_ip", Value::from("10.0.0.1"))]),
                )),
                skipped_reason: None,
            },
            Contribution {
                provider_id: "nfc".to_string(),
                weight: 1.0,
                confidence: 0.5,
                evidence: Some(evidence(
                    "nfc",
                    raw(&[("uid_hex", Value::from("04a1b2c3d4e5f6"))]),
                )),
                skipped_reason: None,
            },
        ],
        degraded: false,
        reason: String::new(),
    };
    redact_contributions(&mut result, PrivacyProfile::Minimal);
    let payload = PresencePayload {
        schema: PAYLOAD_SCHEMA.to_string(),
        challenge: PresenceChallenge {
            id: "c".to_string(),
            nonce: "nonce-0123456789".to_string(),
            issued_at: 1,
            expires_at: 2,
            audience: None,
            geo: None,
            metadata: None,
        },
        result,
        issued_at: 1,
        expires_at: 2,
    };
    let canonical = canonicalize_payload(&payload).unwrap();
    assert!(!canonical.contains("10.0.0.1"));
    assert!(!canonical.contains("04a1b2c3d4e5f6"));
}

#[test]
fn server_reverifies_zk_and_tee_after_minimal_redaction() {
    // The hook-required crypto material survives Minimal redaction, so the
    // server-side zk / tee-attest hooks still have their inputs.
    let zk = evidence(
        "zk-location",
        raw(&[
            ("proof", Value::from("proof-bytes")),
            ("vk_id", Value::from("vk-1")),
        ]),
    );
    let tee = evidence(
        "tee-attest",
        raw(&[
            ("key_id", Value::from("key-1")),
            ("assertion", Value::from("assertion-bytes")),
        ]),
    );
    let zk_redacted = redact_evidence(&zk, PrivacyProfile::Minimal);
    let tee_redacted = redact_evidence(&tee, PrivacyProfile::Minimal);
    assert!(kept(&zk_redacted, "proof"));
    assert!(kept(&zk_redacted, "vk_id"));
    assert!(kept(&tee_redacted, "key_id"));
    assert!(kept(&tee_redacted, "assertion"));
}

#[test]
fn field_action_table_has_no_unclassified_provider_fields() {
    // Every sensitive field in docs/PRIVACY.md §1 is explicitly classified: it is
    // dropped in Minimal (or explicitly kept as hook-required), and kept in Audit.
    let sensitive: &[(&str, &str)] = &[
        ("ip-net", "source_ip"),
        ("ip-net", "asn"),
        ("cellular", "serving_cell_id"),
        ("cellular", "serving_lac_tac"),
        ("nfc", "uid_hex"),
        ("uwb", "peer_id"),
        ("tee-attest", "key_id"),
        ("tee-attest", "assertion"),
        ("zk-location", "proof"),
        ("zk-location", "scheme"),
        ("zk-location", "vk_id"),
        ("zk-location", "nonce_hash"),
        ("zk-location", "polygon_hash"),
        ("cv", "bbox"),
        ("cv", "liveness_score"),
        ("cv", "cosine_similarity"),
        ("cv", "vps_map_id"),
        ("nfc", "sdm_mac"),
        ("nfc", "read_counter"),
        ("nfc", "sdm_key_no"),
        ("qr-dynamic", "qr_totp"),
        ("qr-dynamic", "qr_issued_at"),
        ("qr-dynamic", "qr_issuer"),
        ("qr-dynamic", "qr_v"),
        ("qr-dynamic", "qr_challenge_id"),
        ("qr-dynamic", "qr_nonce"),
        ("p2p-witness", "proofs"),
    ];
    for (provider, field) in sensitive {
        assert_eq!(
            field_action(provider, field, PrivacyProfile::Audit),
            FieldAction::Keep,
            "{provider}.{field} must be kept in Audit"
        );
        // In Minimal, every sensitive field is either dropped or hook-required.
        // It must never silently fall through to the default Keep for a field
        // that is actually sensitive.
        let minimal = field_action(provider, field, PrivacyProfile::Minimal);
        assert!(
            minimal == FieldAction::Drop || is_hook_required(provider, field),
            "{provider}.{field} is unclassified in Minimal"
        );
    }
}

fn is_hook_required(provider: &str, field: &str) -> bool {
    matches!(
        (provider, field),
        ("tee-attest", "key_id")
            | ("tee-attest", "assertion")
            | ("zk-location", "proof")
            | ("zk-location", "scheme")
            | ("zk-location", "vk_id")
            | ("zk-location", "nonce_hash")
            | ("zk-location", "polygon_hash")
            | ("nfc", "sdm_mac")
            | ("nfc", "read_counter")
            | ("nfc", "sdm_key_no")
            | ("qr-dynamic", "qr_totp")
            | ("qr-dynamic", "qr_issued_at")
            | ("qr-dynamic", "qr_issuer")
            | ("qr-dynamic", "qr_v")
            | ("qr-dynamic", "qr_challenge_id")
            | ("qr-dynamic", "qr_nonce")
            | ("p2p-witness", "proofs")
    )
}

#[test]
fn policy_hash_binds_privacy_profile() {
    let base = || Policy {
        id: "p".to_string(),
        rule: Rule::provider("gnss"),
        threshold: Some(0.5),
        fallbacks: vec![],
        min_contributors: None,
        privacy_profile: None,
        require_distance_bounded: false,
    };
    let minimal = base();
    let audit = Policy {
        privacy_profile: Some(PrivacyProfile::Audit),
        require_distance_bounded: false,
        ..base()
    };
    assert_ne!(policy_hash(&minimal).unwrap(), policy_hash(&audit).unwrap());
    // resolve_profile defaults None → Minimal.
    assert_eq!(resolve_profile(None), PrivacyProfile::Minimal);
}

#[test]
fn require_distance_bounded_changes_policy_hash() {
    let base = || Policy {
        id: "p".to_string(),
        rule: Rule::provider("gnss"),
        threshold: Some(0.5),
        fallbacks: vec![],
        min_contributors: None,
        privacy_profile: None,
        require_distance_bounded: false,
    };
    let gated = Policy {
        require_distance_bounded: true,
        ..base()
    };
    assert_ne!(policy_hash(&gated).unwrap(), policy_hash(&base()).unwrap());
}

#[test]
fn unknown_provider_field_defaults_to_drop() {
    // A field a future provider adds without updating the table is dropped
    // under Minimal (default-deny), kept from Standard up.
    let ev = evidence("future-provider", raw(&[("secret_blob", Value::from("x"))]));
    assert!(!kept(
        &redact_evidence(&ev, PrivacyProfile::Minimal),
        "secret_blob"
    ));
    assert!(kept(
        &redact_evidence(&ev, PrivacyProfile::Standard),
        "secret_blob"
    ));
    assert!(kept(
        &redact_evidence(&ev, PrivacyProfile::Audit),
        "secret_blob"
    ));
    // Defensive: precise coordinates are dropped even though no bundled
    // provider emits them into raw.
    let gnss = evidence(
        "gnss",
        raw(&[
            ("latitude", Value::from(55.75)),
            ("longitude", Value::from(37.62)),
            ("accuracy_m", Value::from(5.0)),
        ]),
    );
    let redacted = redact_evidence(&gnss, PrivacyProfile::Minimal);
    assert!(!kept(&redacted, "latitude"));
    assert!(!kept(&redacted, "longitude"));
    // "accuracy_m" is not on the allowlist either → default-deny.
    assert!(!kept(&redacted, "accuracy_m"));

    // Coordinate field names are precise identifiers regardless of provider id:
    // a non-gnss provider that starts emitting `latitude` is dropped from
    // Standard too.
    let cellular = evidence("cellular", raw(&[("latitude", Value::from(55.75))]));
    assert!(!kept(
        &redact_evidence(&cellular, PrivacyProfile::Standard),
        "latitude"
    ));
}

#[test]
fn standard_keeps_coarse_and_unknown_fields_but_drops_precise_identifiers() {
    let ip = evidence(
        "ip-net",
        raw(&[
            ("source_ip", Value::from("10.0.0.1")),
            ("asn", Value::from(64512)),
            ("future_metric", Value::from(7)),
        ]),
    );
    let r = redact_evidence(&ip, PrivacyProfile::Standard);
    assert!(!kept(&r, "source_ip"));
    assert!(kept(&r, "asn"));
    assert!(kept(&r, "future_metric"));

    let cv = evidence(
        "cv",
        raw(&[
            ("bbox", Value::from(vec![1, 2, 3, 4])),
            ("vps_position", Value::from("x")),
        ]),
    );
    let rc = redact_evidence(&cv, PrivacyProfile::Standard);
    assert!(kept(&rc, "bbox"));
    assert!(kept(&rc, "vps_position"));
}

#[test]
fn redact_evidence_without_raw_is_identity() {
    let mut ev = evidence("gnss", BTreeMap::new());
    ev.raw = None;
    let redacted = redact_evidence(&ev, PrivacyProfile::Minimal);
    assert_eq!(redacted, ev);
}

#[test]
fn redact_contributions_skips_none_evidence() {
    let mut result = EvaluationResult {
        policy_id: "p".to_string(),
        decision: PresenceDecision::Accepted,
        confidence: 0.5,
        threshold: 0.5,
        contributions: vec![Contribution {
            provider_id: "gnss".to_string(),
            weight: 1.0,
            confidence: 0.0,
            evidence: None,
            skipped_reason: Some("skipped".to_string()),
        }],
        degraded: false,
        reason: String::new(),
    };
    redact_contributions(&mut result, PrivacyProfile::Minimal);
    assert!(result.contributions[0].evidence.is_none());
    assert_eq!(
        result.contributions[0].skipped_reason.as_deref(),
        Some("skipped")
    );
}

#[test]
fn minimal_keeps_nfc_uid_only_when_sdm_mac_is_present() {
    // The SDM verifier needs the UID (the MAC covers UID || read counter), so
    // `uid_hex` is kept when the evidence carries an SDM MAC...
    let with_sdm = evidence(
        "nfc",
        raw(&[
            ("uid_hex", Value::from("04a1b2c3d4e5f6")),
            ("read_counter", Value::from(7)),
            ("sdm_key_no", Value::from(1)),
            ("sdm_mac", Value::from("0011223344556677")),
        ]),
    );
    let redacted = redact_evidence(&with_sdm, PrivacyProfile::Minimal);
    assert!(kept(&redacted, "uid_hex"));
    assert!(kept(&redacted, "sdm_mac"));
    assert!(kept(&redacted, "read_counter"));
    assert!(kept(&redacted, "sdm_key_no"));

    // ...but without an SDM MAC the UID is still dropped in Minimal/Standard.
    let plain = evidence("nfc", raw(&[("uid_hex", Value::from("04a1b2c3d4e5f6"))]));
    assert!(!kept(
        &redact_evidence(&plain, PrivacyProfile::Minimal),
        "uid_hex"
    ));
    assert!(!kept(
        &redact_evidence(&plain, PrivacyProfile::Standard),
        "uid_hex"
    ));
}
