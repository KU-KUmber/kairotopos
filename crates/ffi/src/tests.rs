//! Unit tests for the FFI mirror conversions, exported operations, and the
//! `*Source` callback bridges (GNSS, BLE, Wi-Fi, UWB, NFC, TEE attestation,
//! ultrasonic, and biometric).

use std::sync::{Arc, Mutex};

use kairotopos_core::challenge::DEFAULT_CHALLENGE_TTL_MS;
use kairotopos_core::policy::Rule as CoreRule;
use kairotopos_core::signer::Ed25519Signer;
use kairotopos_core::types as core;

use super::*;

const NOW: u64 = 1_800_000_000_000;
const CHALLENGE_TTL_MS: u64 = 60_000;
const SECRET_KEY: [u8; 32] = [7u8; 32];

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn sample_geo() -> GeoHint {
    GeoHint {
        center: Some(GeoPoint {
            latitude: 55.7558,
            longitude: 37.6173,
        }),
        radius_meters: Some(150.0),
        polygon: None,
    }
}

fn sample_metadata_json() -> String {
    r#"{"kiosk":"A-12","attempt":2,"flags":["a","b"]}"#.to_string()
}

fn build_challenge() -> PresenceChallenge {
    create_challenge(
        Some("kiosk-7".to_string()),
        Some(sample_geo()),
        Some(sample_metadata_json()),
        Some(CHALLENGE_TTL_MS),
        Some(NOW),
    )
    .expect("sample challenge should be valid")
}

fn make_evidence(
    challenge: &PresenceChallenge,
    provider_id: &str,
    kind: EvidenceKind,
    confidence: f64,
) -> PresenceEvidence {
    PresenceEvidence {
        provider_id: provider_id.to_string(),
        kind,
        challenge_id: challenge.id.clone(),
        nonce: challenge.nonce.clone(),
        collected_at: NOW,
        confidence,
        // Key-sorted, matching the canonical serialization of the core BTreeMap.
        raw_json: Some(r#"{"accuracy_m":5.0,"satellites":9}"#.to_string()),
        anti_spoof: Some(AntiSpoofSignals {
            mock_location_detected: Some(false),
            velocity_anomaly: None,
            replay_detected: None,
            timestamp_delta_ms: Some(12),
            ..AntiSpoofSignals::default()
        }),
    }
}

fn accepted_policy_document() -> String {
    r#"{
      "id": "kiosk-entry",
      "rule": { "type": "all", "rules": [
        { "type": "provider", "provider_id": "gnss" },
        { "type": "any", "rules": [
          { "type": "provider", "provider_id": "qr-dynamic" },
          { "type": "provider", "provider_id": "ble" }
        ] }
      ] },
      "threshold": 0.6,
      "fallbacks": ["qr-dynamic"],
      "min_contributors": 1
    }"#
    .to_string()
}

fn accepted_result(challenge: &PresenceChallenge) -> EvaluationResult {
    let policy = policy_from_json(accepted_policy_document()).unwrap();
    let evidence = vec![
        make_evidence(challenge, "gnss", EvidenceKind::Gnss, 0.9),
        make_evidence(challenge, "ble", EvidenceKind::Ble, 0.7),
    ];
    evaluate_policy(policy, evidence, false).unwrap()
}

fn accepted_payload() -> PresencePayload {
    let challenge = build_challenge();
    let result = accepted_result(&challenge);
    create_payload(challenge, result, NOW, Some(30_000)).unwrap()
}

fn public_key_for(secret: &[u8; 32]) -> Vec<u8> {
    Ed25519Signer::from_secret(secret, None)
        .public_key_bytes()
        .to_vec()
}

// ---------------------------------------------------------------------------
// Original scaffold exports (unchanged behaviour)
// ---------------------------------------------------------------------------

#[test]
fn totp_rejects_invalid_base32_without_panicking() {
    assert!(totp("!!!not-base32!!!".to_string(), 1_000, 6).is_err());
}

#[test]
fn totp_rejects_out_of_range_digits_without_panicking() {
    // "Hello!" in base32.
    assert!(totp("JBSWY3DPEHPK3PXP".to_string(), 1_000, 10).is_err());
}

#[test]
fn check_totp_rejects_invalid_base32_without_panicking() {
    assert!(check_totp(
        "000000".to_string(),
        "!!!not-base32!!!".to_string(),
        1_000,
        6,
        1
    )
    .is_err());
}

#[test]
fn check_totp_rejects_an_unbounded_window() {
    // A huge window would mean billions of HMAC evaluations (a DoS vector); it
    // must be rejected before any secret is decoded or any token is checked.
    for window in [MAX_TOTP_WINDOW + 1, u32::MAX] {
        let result = check_totp(
            "000000".to_string(),
            "JBSWY3DPEHPK3PXP".to_string(),
            1_000,
            6,
            window,
        );
        assert!(
            result.is_err(),
            "window {window} must be rejected as out of bounds"
        );
    }
    // A window at the boundary is accepted (no error from the bound itself).
    assert!(check_totp(
        "000000".to_string(),
        "JBSWY3DPEHPK3PXP".to_string(),
        1_000,
        6,
        MAX_TOTP_WINDOW,
    )
    .is_ok());
}

#[test]
fn totp_generates_a_token_for_valid_input() {
    let token = totp("JBSWY3DPEHPK3PXP".to_string(), 59, 8).unwrap();
    assert_eq!(token.len(), 8);
}

#[test]
fn legacy_new_challenge_still_returns_the_trimmed_record() {
    let challenge = new_challenge().expect("new_challenge");
    assert!(!challenge.id.is_empty());
    assert!(challenge.nonce.len() >= 12);
    assert!(challenge.expires_at > challenge.issued_at);
    assert!(challenge.audience.is_none());
}

// ---------------------------------------------------------------------------
// Geography
// ---------------------------------------------------------------------------

#[test]
fn geo_point_round_trips_and_rejects_invalid_coordinates() {
    let point = GeoPoint {
        latitude: 55.7558,
        longitude: 37.6173,
    };
    let core_point = point.to_core().unwrap();
    assert_eq!(
        core_point,
        core::GeoPoint {
            latitude: 55.7558,
            longitude: 37.6173,
        }
    );
    assert_eq!(GeoPoint::from_core(&core_point).unwrap(), point);
    assert!(GeoPoint {
        latitude: 90.0,
        longitude: 180.0
    }
    .to_core()
    .is_ok());
    assert!(GeoPoint {
        latitude: -90.0,
        longitude: -180.0
    }
    .to_core()
    .is_ok());

    let invalid = [
        GeoPoint {
            latitude: 90.0001,
            longitude: 0.0,
        },
        GeoPoint {
            latitude: -90.0001,
            longitude: 0.0,
        },
        GeoPoint {
            latitude: 0.0,
            longitude: 180.0001,
        },
        GeoPoint {
            latitude: 0.0,
            longitude: -180.0001,
        },
        GeoPoint {
            latitude: f64::NAN,
            longitude: 0.0,
        },
        GeoPoint {
            latitude: 0.0,
            longitude: f64::INFINITY,
        },
    ];
    for point in invalid {
        assert!(
            matches!(point.to_core(), Err(FfiError::InvalidGeo(_))),
            "expected InvalidGeo for {point:?}"
        );
    }
    let bad_core = core::GeoPoint {
        latitude: f64::NAN,
        longitude: 0.0,
    };
    assert!(matches!(
        GeoPoint::from_core(&bad_core),
        Err(FfiError::InvalidGeo(_))
    ));
}

#[test]
fn geo_hint_round_trips_and_validates_polygon_and_radius() {
    let hint = GeoHint {
        center: Some(GeoPoint {
            latitude: 55.75,
            longitude: 37.62,
        }),
        radius_meters: Some(120.0),
        polygon: Some(vec![
            GeoPoint {
                latitude: 55.750,
                longitude: 37.610,
            },
            GeoPoint {
                latitude: 55.760,
                longitude: 37.610,
            },
            GeoPoint {
                latitude: 55.760,
                longitude: 37.630,
            },
        ]),
    };
    let core_hint = hint.to_core().unwrap();
    assert_eq!(GeoHint::from_core(&core_hint).unwrap(), hint);
    assert_eq!(
        GeoHint::default().to_core().unwrap(),
        core::GeoHint::default()
    );
    assert!(GeoHint {
        radius_meters: Some(0.0),
        ..GeoHint::default()
    }
    .to_core()
    .is_ok());

    let too_few_vertices = GeoHint {
        polygon: Some(vec![
            GeoPoint {
                latitude: 0.0,
                longitude: 0.0,
            },
            GeoPoint {
                latitude: 1.0,
                longitude: 1.0,
            },
        ]),
        ..GeoHint::default()
    };
    assert!(matches!(
        too_few_vertices.to_core(),
        Err(FfiError::InvalidGeo(_))
    ));
    assert!(matches!(
        GeoHint {
            radius_meters: Some(-1.0),
            ..GeoHint::default()
        }
        .to_core(),
        Err(FfiError::InvalidGeo(_))
    ));
    assert!(matches!(
        GeoHint {
            radius_meters: Some(f64::NAN),
            ..GeoHint::default()
        }
        .to_core(),
        Err(FfiError::InvalidGeo(_))
    ));
    assert!(matches!(
        GeoHint {
            center: Some(GeoPoint {
                latitude: 91.0,
                longitude: 0.0,
            }),
            ..GeoHint::default()
        }
        .to_core(),
        Err(FfiError::InvalidGeo(_))
    ));

    // A core hint with an invalid polygon is also rejected on the way out.
    let bad_core = core::GeoHint {
        polygon: Some(vec![core::GeoPoint {
            latitude: 0.0,
            longitude: 0.0,
        }]),
        ..core::GeoHint::default()
    };
    assert!(matches!(
        GeoHint::from_core(&bad_core),
        Err(FfiError::InvalidGeo(_))
    ));
}

// ---------------------------------------------------------------------------
// Challenge
// ---------------------------------------------------------------------------

#[test]
fn create_challenge_includes_geo_and_metadata() {
    let challenge = build_challenge();
    assert_eq!(challenge.audience.as_deref(), Some("kiosk-7"));
    assert_eq!(challenge.issued_at, NOW);
    assert_eq!(challenge.expires_at, NOW + CHALLENGE_TTL_MS);
    assert_eq!(challenge.geo, Some(sample_geo()));

    let metadata: serde_json::Value =
        serde_json::from_str(challenge.metadata_json.as_deref().unwrap()).unwrap();
    assert_eq!(metadata["kiosk"], "A-12");
    assert_eq!(metadata["attempt"], 2);
    assert_eq!(metadata["flags"][1], "b");

    let core_challenge = challenge.to_core().unwrap();
    assert_eq!(core_challenge.id, challenge.id);
    assert_eq!(core_challenge.metadata.as_ref().unwrap()["kiosk"], "A-12");
    assert_eq!(core_challenge.geo, Some(sample_geo().to_core().unwrap()));
    assert_eq!(
        PresenceChallenge::from_core(&core_challenge).unwrap(),
        challenge
    );

    validate_challenge(challenge.clone(), NOW).unwrap();
    validate_challenge(challenge.clone(), NOW + CHALLENGE_TTL_MS).unwrap();
    assert!(matches!(
        validate_challenge(challenge.clone(), NOW + CHALLENGE_TTL_MS + 1),
        Err(FfiError::InvalidChallenge(_))
    ));
    // Issued in the future beyond the 5 s clock skew.
    assert!(matches!(
        validate_challenge(challenge, NOW - 6_000),
        Err(FfiError::InvalidChallenge(_))
    ));
}

#[test]
fn create_challenge_defaults_and_canonical_metadata() {
    let challenge = create_challenge(None, None, None, None, Some(NOW)).unwrap();
    assert_eq!(challenge.issued_at, NOW);
    assert_eq!(challenge.expires_at, NOW + DEFAULT_CHALLENGE_TTL_MS);
    assert!(challenge.audience.is_none());
    assert!(challenge.geo.is_none());
    assert!(challenge.metadata_json.is_none());
    assert!(!challenge.id.is_empty());
    assert!(challenge.nonce.len() >= 12);

    // Metadata is stored in a BTreeMap, so the emitted JSON is key-sorted.
    let ordered = create_challenge(
        None,
        None,
        Some(r#"{"z":1,"a":"two"}"#.to_string()),
        None,
        Some(NOW),
    )
    .unwrap();
    assert_eq!(
        ordered.metadata_json.as_deref(),
        Some(r#"{"a":"two","z":1}"#)
    );
}

#[test]
fn create_challenge_and_validate_challenge_reject_bad_input() {
    assert!(matches!(
        create_challenge(None, None, Some("[]".into()), None, Some(NOW)),
        Err(FfiError::InvalidMetadata(_))
    ));
    assert!(matches!(
        create_challenge(None, None, Some("not json".into()), None, Some(NOW)),
        Err(FfiError::InvalidMetadata(_))
    ));
    assert!(matches!(
        create_challenge(None, None, Some("\"text\"".into()), None, Some(NOW)),
        Err(FfiError::InvalidMetadata(_))
    ));
    assert!(matches!(
        create_challenge(None, None, None, Some(0), Some(NOW)),
        Err(FfiError::InvalidChallenge(_))
    ));
    assert!(matches!(
        create_challenge(
            None,
            Some(GeoHint {
                radius_meters: Some(-5.0),
                ..GeoHint::default()
            }),
            None,
            None,
            Some(NOW)
        ),
        Err(FfiError::InvalidGeo(_))
    ));

    let mut short_nonce = build_challenge();
    short_nonce.nonce = "short".to_string();
    assert!(matches!(
        validate_challenge(short_nonce, NOW),
        Err(FfiError::InvalidChallenge(_))
    ));

    let mut empty_id = build_challenge();
    empty_id.id = String::new();
    assert!(matches!(
        validate_challenge(empty_id, NOW),
        Err(FfiError::InvalidChallenge(_))
    ));

    let mut bad_metadata = build_challenge();
    bad_metadata.metadata_json = Some("[1,2,3]".to_string());
    assert!(matches!(
        bad_metadata.to_core(),
        Err(FfiError::InvalidMetadata(_))
    ));
}

// ---------------------------------------------------------------------------
// Enums and evidence
// ---------------------------------------------------------------------------

#[test]
fn evidence_kind_and_decision_round_trip_every_variant() {
    let all_kinds = [
        EvidenceKind::Gnss,
        EvidenceKind::Ble,
        EvidenceKind::Wifi,
        EvidenceKind::Uwb,
        EvidenceKind::Nfc,
        EvidenceKind::Cellular,
        EvidenceKind::IpNet,
        EvidenceKind::Ultrasonic,
        EvidenceKind::Qr,
        EvidenceKind::Vlc,
        EvidenceKind::Cv,
        EvidenceKind::Imu,
        EvidenceKind::Baro,
        EvidenceKind::Ambient,
        EvidenceKind::P2pWitness,
        EvidenceKind::TeeAttest,
        EvidenceKind::Biometric,
        EvidenceKind::ZkLocation,
        EvidenceKind::Custom,
    ];
    // Keep this in sync with `kairotopos_core::types::EvidenceKind`; the
    // exhaustive `match` in the conversions fails to compile if a core variant
    // is added without a mirror.
    let all_core_kinds = [
        core::EvidenceKind::Gnss,
        core::EvidenceKind::Ble,
        core::EvidenceKind::Wifi,
        core::EvidenceKind::Uwb,
        core::EvidenceKind::Nfc,
        core::EvidenceKind::Cellular,
        core::EvidenceKind::IpNet,
        core::EvidenceKind::Ultrasonic,
        core::EvidenceKind::Qr,
        core::EvidenceKind::Vlc,
        core::EvidenceKind::Cv,
        core::EvidenceKind::Imu,
        core::EvidenceKind::Baro,
        core::EvidenceKind::Ambient,
        core::EvidenceKind::P2pWitness,
        core::EvidenceKind::TeeAttest,
        core::EvidenceKind::Biometric,
        core::EvidenceKind::ZkLocation,
        core::EvidenceKind::Custom,
    ];
    assert_eq!(all_kinds.len(), all_core_kinds.len());
    for (mirror, core_kind) in all_kinds.into_iter().zip(all_core_kinds) {
        let converted: core::EvidenceKind = mirror.into();
        assert_eq!(converted, core_kind);
        assert_eq!(EvidenceKind::from(core_kind), mirror);
    }

    for decision in [
        PresenceDecision::Accepted,
        PresenceDecision::Rejected,
        PresenceDecision::Insufficient,
    ] {
        let converted: core::PresenceDecision = decision.into();
        assert_eq!(PresenceDecision::from(converted), decision);
    }
    assert_eq!(
        PresenceDecision::from(core::PresenceDecision::Accepted),
        PresenceDecision::Accepted
    );
    assert_eq!(
        PresenceDecision::from(core::PresenceDecision::Rejected),
        PresenceDecision::Rejected
    );
    assert_eq!(
        PresenceDecision::from(core::PresenceDecision::Insufficient),
        PresenceDecision::Insufficient
    );
}

#[test]
fn evidence_round_trips_with_raw_json_and_anti_spoof() {
    let challenge = build_challenge();
    let evidence = make_evidence(&challenge, "gnss", EvidenceKind::Gnss, 0.81);

    let core_evidence = evidence.to_core().unwrap();
    assert_eq!(core_evidence.kind, core::EvidenceKind::Gnss);
    assert_eq!(core_evidence.provider_id, "gnss");
    assert_eq!(core_evidence.challenge_id, challenge.id);
    assert_eq!(core_evidence.nonce, challenge.nonce);
    assert_eq!(core_evidence.raw.as_ref().unwrap()["satellites"], 9);
    assert_eq!(
        core_evidence
            .anti_spoof
            .as_ref()
            .unwrap()
            .timestamp_delta_ms,
        Some(12)
    );
    assert_eq!(
        PresenceEvidence::from_core(&core_evidence).unwrap(),
        evidence
    );

    // Evidence without optional raw/anti-spoof fields round-trips too.
    let plain = PresenceEvidence {
        raw_json: None,
        anti_spoof: None,
        ..evidence.clone()
    };
    let plain_core = plain.to_core().unwrap();
    assert!(plain_core.raw.is_none());
    assert!(plain_core.anti_spoof.is_none());
    assert_eq!(PresenceEvidence::from_core(&plain_core).unwrap(), plain);

    let mut bad_confidence = evidence.clone();
    bad_confidence.confidence = 1.01;
    assert!(matches!(
        bad_confidence.to_core(),
        Err(FfiError::InvalidEvidence(_))
    ));
    bad_confidence.confidence = f64::NAN;
    assert!(matches!(
        bad_confidence.to_core(),
        Err(FfiError::InvalidEvidence(_))
    ));

    let mut bad_raw = evidence.clone();
    bad_raw.raw_json = Some("[1,2]".to_string());
    assert!(matches!(
        bad_raw.to_core(),
        Err(FfiError::InvalidEvidence(_))
    ));

    let mut bad_provider = evidence.clone();
    bad_provider.provider_id = String::new();
    assert!(matches!(
        bad_provider.to_core(),
        Err(FfiError::InvalidEvidence(_))
    ));

    // Core -> FFI also refuses to let an out-of-range confidence cross.
    let mut bad_core = core_evidence.clone();
    bad_core.confidence = 2.0;
    assert!(matches!(
        PresenceEvidence::from_core(&bad_core),
        Err(FfiError::InvalidEvidence(_))
    ));
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

#[test]
fn policy_json_covers_every_rule_kind_and_round_trips() {
    let document = r#"{
      "id": "all-rules",
      "rule": {
        "type": "threshold",
        "threshold": 0.5,
        "rule": {
          "type": "weighted",
          "entries": [
            {
              "rule": { "type": "provider", "provider_id": "gnss", "weight": 2.0 },
              "weight": 0.7
            },
            {
              "rule": { "type": "any", "rules": [
                { "type": "provider", "provider_id": "ble" },
                { "type": "provider", "provider_id": "qr-dynamic" }
              ] },
              "weight": 0.3
            }
          ]
        }
      },
      "threshold": 0.55,
      "fallbacks": ["qr-dynamic", "ble"],
      "min_contributors": 1
    }"#;
    let policy = policy_from_json(document.to_string()).unwrap();
    assert_eq!(policy.id, "all-rules");
    assert_eq!(policy.threshold, Some(0.55));
    assert_eq!(policy.fallbacks, vec!["qr-dynamic", "ble"]);
    assert_eq!(policy.min_contributors, Some(1));

    let core_policy = policy.to_core().unwrap();
    assert_eq!(core_policy.id, "all-rules");
    assert_eq!(core_policy.threshold, Some(0.55));
    assert_eq!(core_policy.fallbacks, vec!["qr-dynamic", "ble"]);
    assert_eq!(core_policy.min_contributors, Some(1));

    let CoreRule::Threshold { threshold, rule } = &core_policy.rule else {
        panic!("expected a threshold rule, got {:?}", core_policy.rule);
    };
    assert_eq!(*threshold, 0.5);
    let CoreRule::Weighted(entries) = rule.as_ref() else {
        panic!("expected a weighted rule, got {rule:?}");
    };
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].weight, Some(0.7));
    let CoreRule::Provider(provider) = &entries[0].rule else {
        panic!("expected a provider rule, got {:?}", entries[0].rule);
    };
    assert_eq!(provider.provider_id, "gnss");
    assert_eq!(provider.weight, Some(2.0));
    assert_eq!(entries[1].weight, Some(0.3));
    let CoreRule::Any(any_rules) = &entries[1].rule else {
        panic!("expected an any rule, got {:?}", entries[1].rule);
    };
    assert_eq!(any_rules.len(), 2);
    assert!(matches!(&any_rules[0], CoreRule::Provider(p) if p.provider_id == "ble"));
    assert!(matches!(&any_rules[1], CoreRule::Provider(p) if p.provider_id == "qr-dynamic"));

    // Whole-document JSON round-trip is stable.
    let json = policy_to_json(policy.clone()).unwrap();
    let reparsed = policy_from_json(json.clone()).unwrap();
    assert_eq!(reparsed, policy);
    assert_eq!(policy_to_json(reparsed).unwrap(), json);

    // Core <-> mirror round-trip.
    let from_core = Policy::from_core(&core_policy).unwrap();
    assert_eq!(from_core.to_core().unwrap(), core_policy);
    assert_eq!(from_core, policy);

    // Optional fields may be omitted (and `null` is accepted as absent).
    let minimal = policy_from_json(
        r#"{"id":"minimal","rule":{"type":"provider","provider_id":"gnss"}}"#.to_string(),
    )
    .unwrap();
    assert_eq!(minimal.threshold, None);
    assert!(minimal.fallbacks.is_empty());
    assert_eq!(minimal.min_contributors, None);
    let core_minimal = minimal.to_core().unwrap();
    assert_eq!(core_minimal.threshold, None);
    assert!(core_minimal.min_contributors.is_none());
    let with_null = policy_from_json(
        r#"{"id":"nulls","rule":{"type":"provider","provider_id":"gnss"},"threshold":null,"fallbacks":[],"min_contributors":null}"#
            .to_string(),
    )
    .unwrap();
    assert_eq!(with_null.threshold, None);
    assert_eq!(with_null.min_contributors, None);
}

#[test]
fn policy_json_rejects_invalid_documents() {
    let invalid_documents = [
        // Unknown rule type.
        r#"{"id":"p","rule":{"type":"xor","rules":[]}}"#,
        // Missing required rule.
        r#"{"id":"p"}"#,
        // Unknown top-level field.
        r#"{"id":"p","rule":{"type":"provider","provider_id":"gnss"},"extra":true}"#,
        // Unknown field on a rule variant.
        r#"{"id":"p","rule":{"type":"provider","provider_id":"gnss","bogus":1}}"#,
        // Unknown field on a weighted entry.
        r#"{"id":"p","rule":{"type":"weighted","entries":[{"rule":{"type":"provider","provider_id":"gnss"},"extra":1}]}}"#,
        // Empty provider id (and whitespace-only).
        r#"{"id":"p","rule":{"type":"provider","provider_id":""}}"#,
        r#"{"id":"p","rule":{"type":"provider","provider_id":"  "}}"#,
        // Negative / non-finite weights.
        r#"{"id":"p","rule":{"type":"provider","provider_id":"gnss","weight":-1}}"#,
        r#"{"id":"p","rule":{"type":"weighted","entries":[{"rule":{"type":"provider","provider_id":"gnss"},"weight":-0.5}]}}"#,
        // Out-of-range thresholds.
        r#"{"id":"p","rule":{"type":"provider","provider_id":"gnss"},"threshold":1.5}"#,
        r#"{"id":"p","rule":{"type":"threshold","threshold":-0.1,"rule":{"type":"provider","provider_id":"gnss"}}}"#,
        // Empty ids / fallbacks.
        r#"{"id":"","rule":{"type":"provider","provider_id":"gnss"}}"#,
        r#"{"id":"p","rule":{"type":"provider","provider_id":"gnss"},"fallbacks":[""]}"#,
        // Not an object / trailing garbage / wrong JSON type for a field.
        r#"[]"#,
        r#"{"id":"p","rule":{"type":"provider","provider_id":"gnss"}} trailing"#,
        r#"{"id":"p","rule":{"type":"provider","provider_id":"gnss"},"fallbacks":"gnss"}"#,
    ];
    for document in invalid_documents {
        assert!(
            matches!(
                policy_from_json(document.to_string()),
                Err(FfiError::InvalidPolicy(_))
            ),
            "expected InvalidPolicy for {document}"
        );
    }

    // A record built by hand with a malformed rule tree is also rejected.
    let bad_rule = Policy {
        id: "p".to_string(),
        rule_json: r#"{"type":"nope"}"#.to_string(),
        threshold: None,
        fallbacks: Vec::new(),
        min_contributors: None,
    };
    assert!(matches!(
        bad_rule.to_core(),
        Err(FfiError::InvalidPolicy(_))
    ));

    let bad_threshold = Policy {
        id: "p".to_string(),
        rule_json: r#"{"type":"provider","provider_id":"gnss"}"#.to_string(),
        threshold: Some(2.0),
        fallbacks: Vec::new(),
        min_contributors: None,
    };
    assert!(matches!(
        bad_threshold.to_core(),
        Err(FfiError::InvalidPolicy(_))
    ));
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

#[test]
fn evaluate_policy_fuses_evidence_signals_degraded_and_missing_providers() {
    let challenge = build_challenge();
    let policy = policy_from_json(accepted_policy_document()).unwrap();
    let evidence = vec![
        make_evidence(&challenge, "gnss", EvidenceKind::Gnss, 0.9),
        make_evidence(&challenge, "ble", EvidenceKind::Ble, 0.7),
    ];

    // all(gnss 0.9, any(ble 0.7, qr-dynamic missing 0.0)) = min(0.9, 0.7) = 0.7.
    let result = evaluate_policy(policy.clone(), evidence.clone(), false).unwrap();
    assert_eq!(result.decision, PresenceDecision::Accepted);
    assert!((result.confidence - 0.7).abs() < 1e-9);
    assert_eq!(result.threshold, 0.6);
    assert_eq!(result.policy_id, "kiosk-entry");
    assert!(!result.degraded);
    assert_eq!(result.contributions.len(), 3);
    assert!(result.contributions.iter().any(|contribution| {
        contribution.provider_id == "qr-dynamic"
            && contribution.evidence.is_none()
            && contribution.skipped_reason.is_some()
    }));
    assert!(result
        .contributions
        .iter()
        .any(|contribution| contribution.provider_id == "gnss" && contribution.evidence.is_some()));

    // Round-trip the evaluation result through the core type.
    let core_result = result.to_core().unwrap();
    assert_eq!(EvaluationResult::from_core(&core_result).unwrap(), result);

    // The degraded flag is propagated.
    let degraded = evaluate_policy(policy.clone(), evidence.clone(), true).unwrap();
    assert!(degraded.degraded);
    assert_eq!(degraded.decision, PresenceDecision::Accepted);

    // Only GNSS contributes: any(...) = 0.0 в†’ the `all` fails.
    let only_gnss = evaluate_policy(policy.clone(), vec![evidence[0].clone()], false).unwrap();
    assert_eq!(only_gnss.decision, PresenceDecision::Rejected);
    assert_eq!(only_gnss.confidence, 0.0);

    // Duplicate provider ids are ambiguous в†’ rejected.
    let duplicate = evaluate_policy(
        policy.clone(),
        vec![evidence[0].clone(), evidence[0].clone()],
        false,
    )
    .unwrap_err();
    assert!(matches!(duplicate, FfiError::InvalidEvidence(_)));

    // Out-of-range evidence confidence is rejected at the boundary, not clamped.
    let mut bad_evidence = evidence[0].clone();
    bad_evidence.confidence = 1.5;
    assert!(matches!(
        evaluate_policy(policy.clone(), vec![bad_evidence], false),
        Err(FfiError::InvalidEvidence(_))
    ));

    // A min_contributors gate yields Insufficient when too few positive contributors exist.
    let gated = policy_from_json(
        r#"{"id":"gated","rule":{"type":"provider","provider_id":"gnss"},"threshold":0.5,"min_contributors":2}"#
            .to_string(),
    )
    .unwrap();
    let insufficient = evaluate_policy(gated, vec![evidence[0].clone()], false).unwrap();
    assert_eq!(insufficient.decision, PresenceDecision::Insufficient);
}

// ---------------------------------------------------------------------------
// Payload construction, signing, verification
// ---------------------------------------------------------------------------

#[test]
fn create_payload_caps_expiry_and_rejects_stale_challenges() {
    let challenge = build_challenge();
    let result = accepted_result(&challenge);

    // A TTL longer than the remaining challenge lifetime is capped by the challenge expiry.
    let long_ttl = create_payload(challenge.clone(), result.clone(), NOW, Some(999_999)).unwrap();
    assert_eq!(long_ttl.expires_at, challenge.expires_at);
    assert_eq!(long_ttl.issued_at, NOW);

    // The core default attestation TTL is 30 s.
    let default_ttl = create_payload(challenge.clone(), result.clone(), NOW, None).unwrap();
    assert_eq!(default_ttl.expires_at, NOW + 30_000);

    // Zero TTL is accepted by the core (expires immediately) and does not panic.
    let zero_ttl = create_payload(challenge.clone(), result.clone(), NOW, Some(0)).unwrap();
    assert_eq!(zero_ttl.expires_at, NOW);

    // An expired challenge is rejected before a payload is produced.
    let stale = create_payload(
        challenge.clone(),
        result.clone(),
        NOW + CHALLENGE_TTL_MS + 1,
        None,
    )
    .unwrap_err();
    assert!(matches!(stale, FfiError::InvalidChallenge(_)));

    // An out-of-range evaluation value is rejected at the boundary.
    let mut bad_result = result;
    bad_result.confidence = 1.5;
    assert!(matches!(
        create_payload(challenge, bad_result, NOW, None),
        Err(FfiError::InvalidEvaluation(_))
    ));
}

#[test]
fn sign_and_verify_round_trip_through_ffi_types() {
    let challenge = build_challenge();
    let policy = policy_from_json(accepted_policy_document()).unwrap();
    let evidence = vec![
        make_evidence(&challenge, "gnss", EvidenceKind::Gnss, 0.9),
        make_evidence(&challenge, "ble", EvidenceKind::Ble, 0.7),
    ];
    let result = evaluate_policy(policy, evidence, false).unwrap();
    let payload = create_payload(challenge.clone(), result, NOW, Some(30_000)).unwrap();
    assert_eq!(payload.schema, "kairotopos.attestation/v2");
    assert_eq!(payload.issued_at, NOW);
    assert_eq!(payload.expires_at, NOW + 30_000);
    assert_eq!(payload.challenge, challenge);

    // Payload core round-trip.
    let core_payload = payload.to_core().unwrap();
    assert_eq!(PresencePayload::from_core(&core_payload).unwrap(), payload);

    let public_key = public_key_for(&SECRET_KEY);
    let envelope = sign_payload(
        payload.clone(),
        SECRET_KEY.to_vec(),
        Some("key-1".to_string()),
    )
    .unwrap();
    assert_eq!(envelope.algorithm, "Ed25519");
    assert_eq!(envelope.key_id.as_deref(), Some("key-1"));
    assert!(!envelope.signature.is_empty());
    assert_eq!(envelope.payload, payload);

    // Envelope core round-trip.
    let core_envelope = envelope.to_core().unwrap();
    assert_eq!(
        SignedPresencePayload::from_core(&core_envelope).unwrap(),
        envelope
    );

    assert!(verify_signed_payload(envelope.clone(), public_key.clone()).unwrap());

    // Tampering with a numeric result field invalidates the signature.
    let mut tampered_result = envelope.clone();
    tampered_result.payload.result.confidence = 0.71;
    assert!(!verify_signed_payload(tampered_result, public_key.clone()).unwrap());

    // Tampering with the challenge metadata (still valid JSON) also invalidates it.
    let mut tampered_challenge = envelope.clone();
    tampered_challenge.payload.challenge.metadata_json =
        Some(r#"{"attempt":2,"flags":["a","b"],"kiosk":"B-13"}"#.to_string());
    assert!(!verify_signed_payload(tampered_challenge, public_key.clone()).unwrap());

    // A non-Ed25519 algorithm label is rejected even though the bytes would verify.
    let mut relabelled = envelope.clone();
    relabelled.algorithm = "RSA".to_string();
    assert!(!verify_signed_payload(relabelled, public_key.clone()).unwrap());

    // `key_id` is a lookup hint and is not covered by the signature (core behaviour).
    let mut rekeyed = envelope.clone();
    rekeyed.key_id = Some("other-key".to_string());
    assert!(verify_signed_payload(rekeyed, public_key.clone()).unwrap());

    // A different public key does not verify.
    let other_secret = [9u8; 32];
    let other_public = public_key_for(&other_secret);
    assert!(!verify_signed_payload(envelope.clone(), other_public.clone()).unwrap());

    // Signing with a different key fails against the original public key but
    // verifies against its own.
    let wrong_signer = sign_payload(payload, other_secret.to_vec(), None).unwrap();
    assert!(!verify_signed_payload(wrong_signer.clone(), public_key.clone()).unwrap());
    assert!(verify_signed_payload(wrong_signer, other_public).unwrap());

    // Malformed key/signature material is an error, not a silent `false`.
    assert!(matches!(
        verify_signed_payload(envelope.clone(), vec![0u8; 31]),
        Err(FfiError::InvalidKey(_))
    ));
    let mut bad_signature = envelope.clone();
    bad_signature.signature = "!!!not-base64!!!".to_string();
    assert!(matches!(
        verify_signed_payload(bad_signature, public_key.clone()),
        Err(FfiError::Verification(_))
    ));
    let mut short_signature = envelope;
    short_signature.signature = "AAAA".to_string();
    assert!(matches!(
        verify_signed_payload(short_signature, public_key),
        Err(FfiError::Verification(_))
    ));
}

#[test]
fn sign_payload_validates_key_length_and_payload_fields() {
    let payload = accepted_payload();

    assert!(matches!(
        sign_payload(payload.clone(), vec![1u8; 31], None),
        Err(FfiError::InvalidKey(_))
    ));
    assert!(matches!(
        sign_payload(payload.clone(), vec![1u8; 33], None),
        Err(FfiError::InvalidKey(_))
    ));

    let mut bad_schema = payload.clone();
    bad_schema.schema = String::new();
    assert!(matches!(
        sign_payload(bad_schema, SECRET_KEY.to_vec(), None),
        Err(FfiError::InvalidPayload(_))
    ));

    let mut bad_payload = payload;
    bad_payload.result.confidence = f64::NAN;
    assert!(matches!(
        sign_payload(bad_payload, SECRET_KEY.to_vec(), None),
        Err(FfiError::InvalidEvaluation(_))
    ));

    // A signed envelope with an empty signature/algorithm cannot be converted.
    let good_envelope = sign_payload(accepted_payload(), SECRET_KEY.to_vec(), None).unwrap();
    let mut empty_algorithm = good_envelope.clone();
    empty_algorithm.algorithm = String::new();
    assert!(matches!(
        empty_algorithm.to_core(),
        Err(FfiError::InvalidPayload(_))
    ));
    let mut empty_signature = good_envelope;
    empty_signature.signature = String::new();
    assert!(matches!(
        empty_signature.to_core(),
        Err(FfiError::InvalidPayload(_))
    ));
}

#[test]
fn generated_keypair_signs_and_verifies() {
    let keypair = generate_signing_keypair();
    assert_eq!(keypair.secret_key.len(), 32);
    assert_eq!(keypair.public_key.len(), 32);

    let envelope = sign_payload(accepted_payload(), keypair.secret_key.clone(), None).unwrap();
    assert!(verify_signed_payload(envelope, keypair.public_key.clone()).unwrap());

    // The public key matches the secret key.
    let secret: [u8; 32] = keypair.secret_key.as_slice().try_into().unwrap();
    assert_eq!(public_key_for(&secret), keypair.public_key);

    // Fresh key material is random.
    let another = generate_signing_keypair();
    assert_ne!(keypair.secret_key, another.secret_key);
    assert_ne!(keypair.public_key, another.public_key);
}

#[test]
fn validate_challenge_rejects_expiry_at_or_before_issue() {
    let mut challenge = build_challenge();
    challenge.expires_at = challenge.issued_at;
    assert!(matches!(
        validate_challenge(challenge.clone(), NOW),
        Err(FfiError::InvalidChallenge(_))
    ));
    challenge.expires_at = challenge.issued_at - 1;
    assert!(matches!(
        validate_challenge(challenge, NOW),
        Err(FfiError::InvalidChallenge(_))
    ));
}

#[test]
fn contribution_rejects_non_finite_weight_and_confidence() {
    let base = Contribution {
        provider_id: "gnss".to_string(),
        weight: 1.0,
        confidence: 0.9,
        evidence: None,
        skipped_reason: None,
    };
    assert!(base.to_core().is_ok());

    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let nan_weight = Contribution {
            weight: bad,
            ..base.clone()
        };
        assert!(
            matches!(nan_weight.to_core(), Err(FfiError::InvalidEvaluation(_))),
            "weight {bad} must be rejected"
        );
        let nan_confidence = Contribution {
            confidence: bad,
            ..base.clone()
        };
        assert!(
            matches!(
                nan_confidence.to_core(),
                Err(FfiError::InvalidEvaluation(_))
            ),
            "confidence {bad} must be rejected"
        );
    }
}

// ---------------------------------------------------------------------------
// GNSS callback bridge
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockGnssSource {
    fix: GnssFix,
    recent: Vec<GnssFix>,
    available: bool,
    current_fix_error: Option<String>,
}

impl MockGnssSource {
    fn healthy() -> Self {
        Self {
            fix: gnss_fix(55.7558, 37.6173, 5.0, false),
            recent: Vec::new(),
            available: true,
            current_fix_error: None,
        }
    }
}

impl GnssSourceCallback for MockGnssSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport {
            available: self.available,
            reason: if self.available {
                None
            } else {
                Some("gnss disabled".to_string())
            },
            requires_permissions: true,
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport {
            granted: true,
            missing: Vec::new(),
            permanently_denied: false,
        }
    }

    fn current_fix(&self) -> Result<GnssFix, FfiError> {
        match &self.current_fix_error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.fix.clone()),
        }
    }

    fn recent_fixes(&self, _window_ms: u64) -> Vec<GnssFix> {
        self.recent.clone()
    }
}

fn gnss_fix(latitude: f64, longitude: f64, accuracy_m: f64, is_mocked: bool) -> GnssFix {
    GnssFix {
        latitude,
        longitude,
        altitude_m: Some(150.0),
        horizontal_accuracy_m: accuracy_m,
        speed_mps: Some(0.0),
        bearing_deg: Some(0.0),
        utc_time_ms: NOW,
        satellites_used: 8,
        is_mocked,
        osnma_authenticated: None,
        constellation_count: None,
        mean_cn0_dbhz: None,
    }
}

#[test]
fn gnss_callback_bridge_runs_the_provider_over_a_native_source() {
    let challenge = build_challenge();
    let source = MockGnssSource::healthy();

    let availability = gnss_check_availability(Box::new(source.clone()));
    assert!(availability.available);
    assert_eq!(availability.reason, None);
    assert!(availability.requires_permissions);

    let permissions = gnss_request_permissions(Box::new(source.clone()));
    assert!(permissions.granted);
    assert!(permissions.missing.is_empty());
    assert!(!permissions.permanently_denied);

    let unavailable = MockGnssSource {
        available: false,
        ..source.clone()
    };
    let report = gnss_check_availability(Box::new(unavailable));
    assert!(!report.available);
    assert_eq!(report.reason.as_deref(), Some("gnss disabled"));

    let evidence = gnss_verify(Box::new(source), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.provider_id, "gnss");
    assert_eq!(evidence.kind, EvidenceKind::Gnss);
    assert_eq!(evidence.challenge_id, challenge.id);
    assert_eq!(evidence.nonce, challenge.nonce);
    assert_eq!(evidence.collected_at, NOW);
    // Confidence = base 0.45 * accuracy factor (1 - 5/50) * satellite factor (8/8) = 0.405.
    assert!(
        (evidence.confidence - 0.405).abs() < 1e-9,
        "unexpected confidence {}",
        evidence.confidence
    );
    assert!(evidence.anti_spoof.is_none());
}

#[test]
fn gnss_callback_bridge_is_fail_closed_for_rejected_claims() {
    let challenge = build_challenge();

    // OS-reported mock location в†’ confidence 0 plus the anti-spoof flag.
    let mocked = MockGnssSource {
        fix: gnss_fix(55.7558, 37.6173, 5.0, true),
        ..MockGnssSource::healthy()
    };
    let evidence = gnss_verify(Box::new(mocked), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().mock_location_detected,
        Some(true)
    );

    // A fix outside the 150 m geofence в†’ confidence 0, not an error.
    let far = MockGnssSource {
        fix: gnss_fix(55.7600, 37.6173, 5.0, false),
        ..MockGnssSource::healthy()
    };
    let evidence = gnss_verify(Box::new(far), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.confidence, 0.0);

    // Invalid coordinates from the callback are rejected by the provider's
    // fail-closed structural check (not a panic, and not an adapter error).
    let invalid = MockGnssSource {
        fix: gnss_fix(f64::NAN, 37.6173, 5.0, false),
        ..MockGnssSource::healthy()
    };
    let evidence = gnss_verify(Box::new(invalid), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.confidence, 0.0);

    // An operational source failure (current_fix Err) propagates as a provider error.
    let failing = MockGnssSource {
        current_fix_error: Some("location services disabled".to_string()),
        ..MockGnssSource::healthy()
    };
    let error = gnss_verify(Box::new(failing), challenge.clone(), Some(NOW)).unwrap_err();
    match error {
        FfiError::Provider(message) => {
            assert!(
                message.contains("location services disabled"),
                "unexpected provider error: {message}"
            );
        }
        other => panic!("expected a provider error, got {other:?}"),
    }

    // An expired challenge is rejected before the callback is consulted.
    assert!(matches!(
        gnss_verify(
            Box::new(MockGnssSource::healthy()),
            challenge,
            Some(NOW + CHALLENGE_TTL_MS + 1)
        ),
        Err(FfiError::InvalidChallenge(_))
    ));
}

#[test]
fn gnss_callback_bridge_rejects_nan_accuracy_and_out_of_wgs84() {
    let challenge = build_challenge();

    // A non-finite horizontal accuracy is a verification rejection, not an error.
    let nan_accuracy = MockGnssSource {
        fix: gnss_fix(55.7558, 37.6173, f64::NAN, false),
        ..MockGnssSource::healthy()
    };
    let evidence = gnss_verify(Box::new(nan_accuracy), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.confidence, 0.0);

    // Out-of-WGS84 coordinates fail the provider's structural sanity check.
    for (lat, lon) in [
        (91.0, 37.6173),
        (55.7558, 181.0),
        (-91.0, 0.0),
        (0.0, -181.0),
    ] {
        let oob = MockGnssSource {
            fix: gnss_fix(lat, lon, 5.0, false),
            ..MockGnssSource::healthy()
        };
        let evidence = gnss_verify(Box::new(oob), challenge.clone(), Some(NOW)).unwrap();
        assert_eq!(evidence.confidence, 0.0, "({lat}, {lon}) must fail closed");
    }
}

#[test]
fn gnss_callback_bridge_flags_velocity_anomaly() {
    let challenge = build_challenge();
    // Current fix is inside the geofence and clean; the recent fixes imply a
    // teleport (~11 km in one second) and trip the velocity check.
    let earlier = GnssFix {
        utc_time_ms: NOW - 1_000,
        ..gnss_fix(55.7558, 37.6173, 5.0, false)
    };
    let teleported = gnss_fix(55.8558, 37.6173, 5.0, false);
    let source = MockGnssSource {
        fix: gnss_fix(55.7558, 37.6173, 5.0, false),
        recent: vec![earlier, teleported],
        ..MockGnssSource::healthy()
    };
    let evidence = gnss_verify(Box::new(source), challenge, Some(NOW)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().velocity_anomaly,
        Some(true)
    );
}

// ---------------------------------------------------------------------------
// Shared helpers for the non-GNSS callback bridges
// ---------------------------------------------------------------------------

/// Parse `PresenceEvidence::raw_json` as a JSON object for assertions.
fn evidence_raw(evidence: &PresenceEvidence) -> serde_json::Value {
    let raw = evidence
        .raw_json
        .as_deref()
        .expect("evidence should carry raw_json");
    serde_json::from_str(raw).expect("raw_json should be valid JSON")
}

/// Assert that `evidence` is a zero-confidence rejection carrying `reason` in
/// `raw["rejection_reason"]`.
fn assert_rejection(evidence: &PresenceEvidence, reason: &str) {
    assert_eq!(
        evidence.confidence, 0.0,
        "expected a zero-confidence rejection ({reason})"
    );
    let raw = evidence_raw(evidence);
    assert_eq!(
        raw.get("rejection_reason")
            .and_then(serde_json::Value::as_str),
        Some(reason),
        "unexpected raw evidence: {raw}"
    );
}

/// Assert that `result` is an `FfiError::Provider` whose message contains
/// `needle`.
fn assert_provider_error(result: Result<PresenceEvidence, FfiError>, needle: &str) {
    match result {
        Err(FfiError::Provider(message)) => assert!(
            message.contains(needle),
            "unexpected provider error: {message}"
        ),
        other => panic!("expected a provider error containing {needle:?}, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// BLE callback bridge
// ---------------------------------------------------------------------------

const BLE_ADDRESS: [u8; 6] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01];
const BLE_UUID: [u8; 16] = [0x11; 16];

#[derive(Clone)]
struct MockBleSource {
    advertisements: Vec<BleAdvertisement>,
    gatt_response: Option<Vec<u8>>,
    scan_error: Option<String>,
    gatt_error: Option<String>,
    available: bool,
    scan_timeouts: Arc<Mutex<Vec<u64>>>,
    gatt_calls: Arc<Mutex<u32>>,
}

impl MockBleSource {
    fn with_ads(advertisements: Vec<BleAdvertisement>) -> Self {
        Self {
            advertisements,
            gatt_response: None,
            scan_error: None,
            gatt_error: None,
            available: true,
            scan_timeouts: Arc::new(Mutex::new(Vec::new())),
            gatt_calls: Arc::new(Mutex::new(0)),
        }
    }
}

impl BleSourceCallback for MockBleSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport {
            available: self.available,
            reason: if self.available {
                None
            } else {
                Some("bluetooth disabled".to_string())
            },
            requires_permissions: true,
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport {
            granted: true,
            missing: Vec::new(),
            permanently_denied: false,
        }
    }

    fn scan(&self, timeout_ms: u64) -> Result<Vec<BleAdvertisement>, FfiError> {
        self.scan_timeouts.lock().unwrap().push(timeout_ms);
        match &self.scan_error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.advertisements.clone()),
        }
    }

    fn gatt_challenge(
        &self,
        _address: Vec<u8>,
        _challenge: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, FfiError> {
        *self.gatt_calls.lock().unwrap() += 1;
        match &self.gatt_error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.gatt_response.clone()),
        }
    }
}

/// A trustworthy-looking advertisement: RSSI -50 dBm at tx power -40 dBm gives
/// `10^(10/20) = 3.162 m`, inside the default 5 m proximity threshold.
fn ble_advertisement(
    rssi_dbm: i32,
    tx_power_dbm: Option<i32>,
    scanned_at_ms: u64,
) -> BleAdvertisement {
    BleAdvertisement {
        address: BLE_ADDRESS.to_vec(),
        rssi_dbm,
        tx_power_dbm,
        service_uuids: Vec::new(),
        manufacturer_data: None,
        ibeacon: None,
        eddystone_uid: None,
        scanned_at_ms,
    }
}

/// Expected confidence for a clean advertisement at the default thresholds:
/// `base * (1 - 10^0.5 / 5)`.
fn ble_expected_confidence(base: f64) -> f64 {
    base * (1.0 - 10f64.powf(0.5) / 5.0)
}

fn ble_config_with_trusted_uuid() -> BleProviderConfig {
    BleProviderConfig {
        trusted_uuids: vec![BLE_UUID.to_vec()],
        ..BleProviderConfig::default()
    }
}

#[test]
fn ble_callback_bridge_runs_the_provider_over_a_native_source() {
    let challenge = build_challenge();
    let mut advertisement = ble_advertisement(-50, Some(-40), NOW);
    advertisement.ibeacon = Some(Ibeacon {
        uuid: BLE_UUID.to_vec(),
        major: 1,
        minor: 2,
    });
    let source = MockBleSource::with_ads(vec![advertisement]);

    // Availability / permissions forward through the adapter.
    assert!(ble_check_availability(Box::new(source.clone())).available);
    let permissions = ble_request_permissions(Box::new(source.clone()));
    assert!(permissions.granted);
    assert!(permissions.missing.is_empty());
    assert!(!permissions.permanently_denied);
    let unavailable = MockBleSource {
        available: false,
        ..source.clone()
    };
    let report = ble_check_availability(Box::new(unavailable));
    assert!(!report.available);
    assert_eq!(report.reason.as_deref(), Some("bluetooth disabled"));

    // The default configuration enrolls no trust anchors: fail closed.
    let evidence = ble_verify(Box::new(source.clone()), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.provider_id, "ble");
    assert_eq!(evidence.kind, EvidenceKind::Ble);
    assert_eq!(evidence.challenge_id, challenge.id);
    assert_eq!(evidence.nonce, challenge.nonce);
    assert_eq!(evidence.collected_at, NOW);
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());

    // The provider always asks for its 5 s scan window.
    assert_eq!(*source.scan_timeouts.lock().unwrap(), vec![5_000]);

    // With the iBeacon UUID enrolled, the passive path accepts at the cap.
    let evidence = ble_verify_with_config(
        Box::new(source.clone()),
        ble_config_with_trusted_uuid(),
        None,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.provider_id, "ble");
    assert_eq!(evidence.kind, EvidenceKind::Ble);
    assert_eq!(evidence.collected_at, NOW);
    let expected = ble_expected_confidence(0.45);
    assert!(
        (evidence.confidence - expected).abs() < 1e-9,
        "unexpected confidence {} (expected {expected})",
        evidence.confidence
    );
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );
    // No secret в†’ passive path: GATT is never consulted.
    assert_eq!(*source.gatt_calls.lock().unwrap(), 0);

    // An expired challenge is rejected before the callback is consulted.
    assert!(matches!(
        ble_verify(
            Box::new(source),
            challenge,
            Some(NOW + CHALLENGE_TTL_MS + 1)
        ),
        Err(FfiError::InvalidChallenge(_))
    ));
}

#[test]
fn ble_callback_bridge_gatt_challenge_response_can_accept() {
    let challenge = build_challenge();
    let secret = b"ble-shared-secret".to_vec();
    let expected_response = kairotopos_provider_ble::gatt_challenge_response(
        &secret,
        challenge.nonce.as_bytes(),
        &BLE_ADDRESS,
    );
    let advertisement = ble_advertisement(-50, Some(-40), NOW);
    let mut source = MockBleSource::with_ads(vec![advertisement]);
    source.gatt_response = Some(expected_response);

    let config = BleProviderConfig {
        trusted_addresses: vec![BLE_ADDRESS.to_vec()],
        ..BleProviderConfig::default()
    };
    let evidence = ble_verify_with_config(
        Box::new(source.clone()),
        config.clone(),
        Some(secret.clone()),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    let expected = ble_expected_confidence(0.45);
    assert!(
        (evidence.confidence - expected).abs() < 1e-9,
        "unexpected confidence {} (expected {expected})",
        evidence.confidence
    );
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );
    assert_eq!(*source.gatt_calls.lock().unwrap(), 1);

    // A wrong GATT response is a replay/rejection, not an operational error.
    source.gatt_response = Some(vec![0u8; 32]);
    let evidence = ble_verify_with_config(
        Box::new(source.clone()),
        config.clone(),
        Some(secret),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().replay_detected,
        Some(true)
    );

    // A GATT callback Err is an operational failure and propagates.
    source.gatt_error = Some("gatt write failed".to_string());
    assert_provider_error(
        ble_verify_with_config(
            Box::new(source),
            config,
            Some(b"ble-shared-secret".to_vec()),
            challenge,
            Some(NOW),
        ),
        "gatt write failed",
    );
}

#[test]
fn ble_callback_bridge_fails_closed_for_rejected_advertisements() {
    let challenge = build_challenge();
    let config = ble_config_with_trusted_uuid();

    // Trusted beacon, but stale (older than the 10 s default).
    let stale = ble_advertisement(-50, Some(-40), NOW - 20_000);
    let evidence = ble_verify_with_config(
        Box::new(MockBleSource::with_ads(vec![stale])),
        config.clone(),
        None,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.confidence, 0.0);

    // Trusted beacon, but far away: 10^((в€’40 в€’ в€’80)/20) = 100 m > 5 m.
    let far = ble_advertisement(-80, Some(-40), NOW);
    let evidence = ble_verify_with_config(
        Box::new(MockBleSource::with_ads(vec![far])),
        config.clone(),
        None,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.confidence, 0.0);

    // Trusted beacon without a transmit-power reading: skipped, not an error.
    let no_tx_power = ble_advertisement(-50, None, NOW);
    let evidence = ble_verify_with_config(
        Box::new(MockBleSource::with_ads(vec![no_tx_power])),
        config.clone(),
        None,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.confidence, 0.0);

    // Correct advertisement with no enrolled trust anchor: ignored.
    let mut ibeacon_ad = ble_advertisement(-50, Some(-40), NOW);
    ibeacon_ad.ibeacon = Some(Ibeacon {
        uuid: BLE_UUID.to_vec(),
        major: 1,
        minor: 2,
    });
    let evidence = ble_verify_with_config(
        Box::new(MockBleSource::with_ads(vec![ibeacon_ad])),
        BleProviderConfig::default(),
        None,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.confidence, 0.0);

    // An operational scan failure propagates as a provider error.
    let mut failing = MockBleSource::with_ads(Vec::new());
    failing.scan_error = Some("scan failed".to_string());
    assert_provider_error(
        ble_verify(Box::new(failing), challenge, Some(NOW)),
        "scan failed",
    );
}

#[test]
fn ble_channel_sounding_is_native_rust_only_and_maps_fail_closed_over_ffi() {
    use kairotopos_provider_ble::BleProviderConfig as CoreBleProviderConfig;
    use kairotopos_provider_ble::BleRangingSecurity as CoreBleRangingSecurity;

    // The callback interface has no Channel Sounding method, so the FFI mirror
    // does not expose the variant. A core config that selects Channel Sounding
    // must degrade fail-closed to the relay-vulnerable GATT path, never to a
    // fabricated distance-bounded claim.
    let core = CoreBleProviderConfig {
        ranging_security: CoreBleRangingSecurity::ChannelSounding,
        base_confidence: 0.9,
        ..CoreBleProviderConfig::default()
    };
    let mirrored = BleProviderConfig::from_core(&core);
    assert_eq!(
        mirrored.ranging_security,
        BleRangingSecurity::GattChallengeResponse
    );
    assert_eq!(
        mirrored.to_core().ranging_security,
        CoreBleRangingSecurity::GattChallengeResponse
    );

    assert_eq!(
        BleRangingSecurity::Passive.to_core(),
        CoreBleRangingSecurity::Passive
    );
    assert_eq!(
        BleRangingSecurity::GattChallengeResponse.to_core(),
        CoreBleRangingSecurity::GattChallengeResponse
    );
}

// ---------------------------------------------------------------------------
// Wi-Fi callback bridge
// ---------------------------------------------------------------------------

const WIFI_BSSIDS: [[u8; 6]; 3] = [
    [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
    [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
    [0x02, 0x00, 0x00, 0x00, 0x00, 0x03],
];

#[derive(Clone)]
struct MockWifiSource {
    aps: Vec<WifiAp>,
    range_distance: Option<WifiRange>,
    scan_error: Option<String>,
    range_error: Option<String>,
    available: bool,
    range_calls: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MockWifiSource {
    fn with_aps(aps: Vec<WifiAp>) -> Self {
        Self {
            aps,
            range_distance: None,
            scan_error: None,
            range_error: None,
            available: true,
            range_calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl WifiSourceCallback for MockWifiSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport {
            available: self.available,
            reason: if self.available {
                None
            } else {
                Some("wifi disabled".to_string())
            },
            requires_permissions: true,
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport {
            granted: true,
            missing: Vec::new(),
            permanently_denied: false,
        }
    }

    fn scan(&self) -> Result<Vec<WifiAp>, FfiError> {
        match &self.scan_error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.aps.clone()),
        }
    }

    fn range(&self, bssid: Vec<u8>) -> Result<Option<WifiRange>, FfiError> {
        self.range_calls.lock().unwrap().push(bssid);
        match &self.range_error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.range_distance),
        }
    }
}

fn wifi_ap(bssid: [u8; 6], rssi_dbm: i32, rtt_distance_m: Option<f64>) -> WifiAp {
    WifiAp {
        bssid: bssid.to_vec(),
        ssid: Some("kiosk-wifi".to_string()),
        rssi_dbm,
        frequency_mhz: 5_180,
        rtt_distance_m,
        rtt_stddev_m: Some(0.2),
        rtt_security: None,
    }
}

fn wifi_config() -> WifiProviderConfig {
    WifiProviderConfig {
        trusted_bssids: WIFI_BSSIDS.iter().map(|bssid| bssid.to_vec()).collect(),
        ..WifiProviderConfig::default()
    }
}

#[test]
fn wifi_callback_bridge_runs_the_provider_over_a_native_source() {
    let challenge = build_challenge();

    // Three trusted APs at RSSI -40 dBm в†’ 1 m, corroborated by RTT 1 m.
    let aps = WIFI_BSSIDS
        .iter()
        .map(|bssid| wifi_ap(*bssid, -40, Some(1.0)))
        .collect();
    let source = MockWifiSource::with_aps(aps);

    assert!(wifi_check_availability(Box::new(source.clone())).available);
    assert!(wifi_request_permissions(Box::new(source.clone())).granted);

    // Default configuration enrolls no trusted BSSID: fail closed.
    let evidence = wifi_verify(Box::new(source.clone()), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.provider_id, "wifi");
    assert_eq!(evidence.kind, EvidenceKind::Wifi);
    assert_eq!(evidence.collected_at, NOW);
    assert_eq!(evidence.confidence, 0.0);

    // RTT-corroborated clean scan в†’ full configured base confidence.
    let evidence = wifi_verify_with_config(
        Box::new(source.clone()),
        wifi_config(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.provider_id, "wifi");
    assert_eq!(evidence.kind, EvidenceKind::Wifi);
    assert_eq!(evidence.collected_at, NOW);
    assert!(
        (evidence.confidence - 0.45).abs() < 1e-9,
        "unexpected confidence {}",
        evidence.confidence
    );
    // In-scan RTT is preferred: the active `range` callback is not consulted.
    assert!(source.range_calls.lock().unwrap().is_empty());

    // RSSI-only observations (no in-scan RTT, active range unresolved) are
    // capped at 0.45 and every trusted AP is actively ranged.
    let rssi_only = WIFI_BSSIDS
        .iter()
        .map(|bssid| wifi_ap(*bssid, -40, None))
        .collect();
    let source = MockWifiSource::with_aps(rssi_only);
    let evidence = wifi_verify_with_config(
        Box::new(source.clone()),
        wifi_config(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert!(
        (evidence.confidence - 0.45).abs() < 1e-9,
        "unexpected confidence {}",
        evidence.confidence
    );
    assert_eq!(source.range_calls.lock().unwrap().len(), 3);

    // An expired challenge is rejected before the callback is consulted.
    assert!(matches!(
        wifi_verify(
            Box::new(source),
            challenge,
            Some(NOW + CHALLENGE_TTL_MS + 1)
        ),
        Err(FfiError::InvalidChallenge(_))
    ));
}

#[test]
fn wifi_callback_bridge_detects_relay_and_amplifier() {
    let challenge = build_challenge();

    // RSSI says 1 m, RTT says 40 m в†’ 39 m disagreement > 15 m default.
    let relayed = WIFI_BSSIDS
        .iter()
        .map(|bssid| wifi_ap(*bssid, -40, Some(40.0)))
        .collect();
    let evidence = wifi_verify_with_config(
        Box::new(MockWifiSource::with_aps(relayed)),
        wifi_config(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        evidence_raw(&evidence).get("relay_detected"),
        Some(&serde_json::Value::Bool(true))
    );

    // Every observed AP at/above -30 dBm trips the amplifier heuristic.
    let amplified = WIFI_BSSIDS
        .iter()
        .map(|bssid| wifi_ap(*bssid, -20, Some(1.0)))
        .collect();
    let evidence = wifi_verify_with_config(
        Box::new(MockWifiSource::with_aps(amplified)),
        wifi_config(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        evidence_raw(&evidence).get("amplifier_detected"),
        Some(&serde_json::Value::Bool(true))
    );

    // Fewer than `min_independent_aps` (default 3) trusted APs: rejected.
    let too_few = WIFI_BSSIDS[..2]
        .iter()
        .map(|bssid| wifi_ap(*bssid, -40, Some(1.0)))
        .collect();
    let evidence = wifi_verify_with_config(
        Box::new(MockWifiSource::with_aps(too_few)),
        wifi_config(),
        challenge,
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn wifi_callback_bridge_propagates_operational_errors() {
    let challenge = build_challenge();

    let mut scan_failing = MockWifiSource::with_aps(Vec::new());
    scan_failing.scan_error = Some("scan failed".to_string());
    assert_provider_error(
        wifi_verify(Box::new(scan_failing), challenge.clone(), Some(NOW)),
        "scan failed",
    );

    // Active ranging is only reached when a trusted AP has no in-scan RTT.
    let aps = WIFI_BSSIDS
        .iter()
        .map(|bssid| wifi_ap(*bssid, -40, None))
        .collect();
    let mut range_failing = MockWifiSource::with_aps(aps);
    range_failing.range_error = Some("rtt failed".to_string());
    assert_provider_error(
        wifi_verify_with_config(Box::new(range_failing), wifi_config(), challenge, Some(NOW)),
        "rtt failed",
    );
}

// ---------------------------------------------------------------------------
// UWB callback bridge
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockUwbSource {
    range: UwbRange,
    range_error: Option<String>,
    secure_error: Option<String>,
    available: bool,
    range_once_calls: Arc<Mutex<u32>>,
    secure_session_calls: Arc<Mutex<u32>>,
}

impl MockUwbSource {
    fn with_range(range: UwbRange) -> Self {
        Self {
            range,
            range_error: None,
            secure_error: None,
            available: true,
            range_once_calls: Arc::new(Mutex::new(0)),
            secure_session_calls: Arc::new(Mutex::new(0)),
        }
    }
}

impl UwbSourceCallback for MockUwbSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport {
            available: self.available,
            reason: if self.available {
                None
            } else {
                Some("uwb disabled".to_string())
            },
            requires_permissions: true,
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport {
            granted: true,
            missing: Vec::new(),
            permanently_denied: false,
        }
    }

    fn range_once(&self, _peer_id: String) -> Result<UwbRange, FfiError> {
        *self.range_once_calls.lock().unwrap() += 1;
        match &self.range_error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.range.clone()),
        }
    }

    fn start_secure_session(
        &self,
        _peer_id: String,
        _nonce: Vec<u8>,
    ) -> Result<UwbRange, FfiError> {
        *self.secure_session_calls.lock().unwrap() += 1;
        match &self.secure_error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.range.clone()),
        }
    }
}

fn uwb_range() -> UwbRange {
    UwbRange {
        peer_id: "tag-1".to_string(),
        distance_m: 1.0,
        azimuth_deg: Some(10.0),
        elevation_deg: Some(0.0),
        distance_stddev_m: 0.1,
        session_token: vec![0xAA, 0xBB],
        measured_at_ms: NOW,
    }
}

fn uwb_provisioned_config() -> UwbProviderConfig {
    UwbProviderConfig {
        security_mode: UwbSecurityMode::ProvisionedSts,
        ..UwbProviderConfig::default()
    }
}

#[test]
fn uwb_callback_bridge_runs_the_provider_over_a_native_source() {
    let challenge = build_challenge();
    let source = MockUwbSource::with_range(uwb_range());

    assert!(uwb_check_availability(Box::new(source.clone())).available);
    assert!(uwb_request_permissions(Box::new(source.clone())).granted);

    // Default configuration: secure session required, but the conservative
    // ApplicationToken mode caps a clean range at 0.45.
    let evidence = uwb_verify(Box::new(source.clone()), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.provider_id, "uwb");
    assert_eq!(evidence.kind, EvidenceKind::Uwb);
    assert_eq!(evidence.collected_at, NOW);
    assert!(
        (evidence.confidence - 0.45).abs() < 1e-9,
        "unexpected confidence {}",
        evidence.confidence
    );
    let anti_spoof = evidence.anti_spoof.as_ref().unwrap();
    assert_eq!(anti_spoof.distance_bounded, Some(false));
    assert_eq!(anti_spoof.relay_detected, Some(false));
    assert_eq!(*source.secure_session_calls.lock().unwrap(), 1);
    assert_eq!(*source.range_once_calls.lock().unwrap(), 0);
    let raw = evidence_raw(&evidence);
    assert_eq!(
        raw.get("peer_id").and_then(serde_json::Value::as_str),
        Some("tag-1")
    );

    // Provisioned STS opt-in: the only mode that may reach full confidence.
    let evidence = uwb_verify_with_config(
        Box::new(source.clone()),
        uwb_provisioned_config(),
        None,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert!(
        (evidence.confidence - 0.95).abs() < 1e-9,
        "unexpected confidence {}",
        evidence.confidence
    );
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(true)
    );

    // An explicit peer override that disagrees with the returned range fails
    // closed as peer confusion.
    let mut mismatched = MockUwbSource::with_range(uwb_range());
    mismatched.range.peer_id = "tag-2".to_string();
    let evidence = uwb_verify_with_config(
        Box::new(mismatched),
        UwbProviderConfig::default(),
        Some("tag-1".to_string()),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_rejection(&evidence, "peer_mismatch");

    // An expired challenge is rejected before the callback is consulted.
    assert!(matches!(
        uwb_verify(
            Box::new(source),
            challenge,
            Some(NOW + CHALLENGE_TTL_MS + 1)
        ),
        Err(FfiError::InvalidChallenge(_))
    ));
}

#[test]
fn uwb_callback_bridge_fails_closed_for_rejected_ranges() {
    let challenge = build_challenge();

    // Missing secure-session token в†’ replay rejection.
    let mut tokenless = MockUwbSource::with_range(uwb_range());
    tokenless.range.session_token = Vec::new();
    let evidence = uwb_verify(Box::new(tokenless), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "insecure_session");
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().replay_detected,
        Some(true)
    );

    // Stale range (older than the 5 s default).
    let mut stale = MockUwbSource::with_range(uwb_range());
    stale.range.measured_at_ms = NOW - 6_000;
    let evidence = uwb_verify(Box::new(stale), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "stale_range");
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().replay_detected,
        Some(true)
    );

    // Non-finite distance is malformed, not an error.
    let mut malformed = MockUwbSource::with_range(uwb_range());
    malformed.range.distance_m = f64::NAN;
    let evidence = uwb_verify(Box::new(malformed), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "malformed_range");

    // Too far (default max 5 m).
    let mut far = MockUwbSource::with_range(uwb_range());
    far.range.distance_m = 6.0;
    let evidence = uwb_verify(Box::new(far), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "distance_exceeded");

    // Azimuth sector: 10В° is inside [-45В°, 45В°]; 90В° is outside.
    let sector_config = UwbProviderConfig {
        allowed_azimuth_deg: Some(UwbAzimuthSector {
            min_deg: -45.0,
            max_deg: 45.0,
        }),
        ..UwbProviderConfig::default()
    };
    let inside = uwb_source_with_azimuth(10.0);
    let evidence = uwb_verify_with_config(
        Box::new(inside),
        sector_config.clone(),
        None,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert!((evidence.confidence - 0.45).abs() < 1e-9);

    let outside = uwb_source_with_azimuth(90.0);
    let evidence = uwb_verify_with_config(
        Box::new(outside),
        sector_config,
        None,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_rejection(&evidence, "azimuth_outside_sector");

    // Explicitly allowing insecure ranging uses range_once and discounts the
    // confidence to base * 0.4 = 0.38.
    let insecure_config = UwbProviderConfig {
        require_secure_session: false,
        ..UwbProviderConfig::default()
    };
    let mut insecure = MockUwbSource::with_range(uwb_range());
    insecure.range.session_token = Vec::new();
    let evidence = uwb_verify_with_config(
        Box::new(insecure.clone()),
        insecure_config,
        None,
        challenge,
        Some(NOW),
    )
    .unwrap();
    assert!(
        (evidence.confidence - 0.38).abs() < 1e-9,
        "unexpected confidence {}",
        evidence.confidence
    );
    assert_eq!(*insecure.range_once_calls.lock().unwrap(), 1);
    assert_eq!(*insecure.secure_session_calls.lock().unwrap(), 0);
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().distance_bounded,
        Some(false)
    );
}

/// Mock source whose range reports the given azimuth.
fn uwb_source_with_azimuth(azimuth_deg: f64) -> MockUwbSource {
    let mut source = MockUwbSource::with_range(uwb_range());
    source.range.azimuth_deg = Some(azimuth_deg);
    source
}

#[test]
fn uwb_callback_bridge_propagates_operational_errors() {
    let challenge = build_challenge();

    let mut secure_failing = MockUwbSource::with_range(uwb_range());
    secure_failing.secure_error = Some("session failed".to_string());
    assert_provider_error(
        uwb_verify(Box::new(secure_failing), challenge.clone(), Some(NOW)),
        "session failed",
    );

    let insecure_config = UwbProviderConfig {
        require_secure_session: false,
        ..UwbProviderConfig::default()
    };
    let mut range_failing = MockUwbSource::with_range(uwb_range());
    range_failing.range_error = Some("ranging failed".to_string());
    assert_provider_error(
        uwb_verify_with_config(
            Box::new(range_failing),
            insecure_config,
            None,
            challenge,
            Some(NOW),
        ),
        "ranging failed",
    );
}

// ---------------------------------------------------------------------------
// NFC callback bridge
// ---------------------------------------------------------------------------

const NFC_UID: [u8; 7] = [0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6];
const NFC_HMAC_KEY: &[u8] = b"nfc-shared-hmac-key";

fn nfc_tag(challenge: &PresenceChallenge, counter: u32) -> NfcTag {
    let mut payload = b"kairotopos:".to_vec();
    payload.extend_from_slice(challenge.nonce.as_bytes());
    NfcTag {
        uid: NFC_UID.to_vec(),
        ndef_payload: Some(payload),
        hmac_message: None,
        read_counter: Some(counter),
        read_at_ms: NOW,
    }
}

#[derive(Clone)]
struct MockNfcSource {
    tag: NfcTag,
    hmac_response: Option<Vec<u8>>,
    read_error: Option<String>,
    hmac_error: Option<String>,
    available: bool,
    hmac_calls: Arc<Mutex<u32>>,
}

impl MockNfcSource {
    fn with_tag(tag: NfcTag) -> Self {
        Self {
            tag,
            hmac_response: None,
            read_error: None,
            hmac_error: None,
            available: true,
            hmac_calls: Arc::new(Mutex::new(0)),
        }
    }
}

impl NfcSourceCallback for MockNfcSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport {
            available: self.available,
            reason: if self.available {
                None
            } else {
                Some("nfc disabled".to_string())
            },
            requires_permissions: true,
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport {
            granted: true,
            missing: Vec::new(),
            permanently_denied: false,
        }
    }

    fn read_tag(&self) -> Result<NfcTag, FfiError> {
        match &self.read_error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.tag.clone()),
        }
    }

    fn read_challenge_hmac(&self, _uid: Vec<u8>, _challenge: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        *self.hmac_calls.lock().unwrap() += 1;
        match &self.hmac_error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.hmac_response.clone().unwrap_or_default()),
        }
    }
}

fn nfc_config() -> NfcProviderConfig {
    NfcProviderConfig {
        trusted_uids: vec![NFC_UID.to_vec()],
        ..NfcProviderConfig::default()
    }
}

#[test]
fn nfc_callback_bridge_runs_the_provider_over_a_native_source() {
    let challenge = build_challenge();
    let source = MockNfcSource::with_tag(nfc_tag(&challenge, 1));

    assert!(nfc_check_availability(Box::new(source.clone())).available);
    assert!(nfc_request_permissions(Box::new(source.clone())).granted);

    // Default configuration enrolls no trusted UID: fail closed.
    let evidence = nfc_verify(Box::new(source.clone()), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.provider_id, "nfc");
    assert_eq!(evidence.kind, EvidenceKind::Nfc);
    assert_eq!(evidence.collected_at, NOW);
    assert_rejection(&evidence, "untrusted_uid");
    assert!(evidence.anti_spoof.is_none());

    // Enrolled UID, fresh read, matching NDEF nonce, counter 1 в†’ accepted.
    let evidence = nfc_verify_with_config(
        Box::new(source.clone()),
        nfc_config(),
        None,
        Vec::new(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.provider_id, "nfc");
    assert_eq!(evidence.kind, EvidenceKind::Nfc);
    assert_eq!(evidence.collected_at, NOW);
    assert!(
        (evidence.confidence - 0.95).abs() < 1e-9,
        "unexpected confidence {}",
        evidence.confidence
    );
    assert!(evidence.anti_spoof.is_none());
    let raw = evidence_raw(&evidence);
    assert_eq!(
        raw.get("uid_hex").and_then(serde_json::Value::as_str),
        Some("04a1b2c3d4e5f6")
    );
    assert_eq!(raw.get("read_counter"), Some(&serde_json::json!(1_u32)));
    assert_eq!(
        raw.get("ndef_nonce_matched"),
        Some(&serde_json::Value::Bool(true))
    );
    assert_eq!(
        raw.get("hmac_keyed_check"),
        Some(&serde_json::Value::Bool(false))
    );
    // No HMAC key configured: `read_challenge_hmac` is never consulted.
    assert_eq!(*source.hmac_calls.lock().unwrap(), 0);

    // Persisted watermark: counter 8 > 7 is acceptedвЂ¦
    let ahead = MockNfcSource::with_tag(nfc_tag(&challenge, 8));
    let evidence = nfc_verify_with_config(
        Box::new(ahead),
        nfc_config(),
        None,
        vec![NfcCounterWatermark {
            uid: NFC_UID.to_vec(),
            counter: 7,
        }],
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert!((evidence.confidence - 0.95).abs() < 1e-9);

    // вЂ¦while counter 7 is a replay (not strictly greater than the watermark).
    let replayed = MockNfcSource::with_tag(nfc_tag(&challenge, 7));
    let evidence = nfc_verify_with_config(
        Box::new(replayed),
        nfc_config(),
        None,
        vec![NfcCounterWatermark {
            uid: NFC_UID.to_vec(),
            counter: 7,
        }],
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_rejection(&evidence, "read_counter_replayed");
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().replay_detected,
        Some(true)
    );

    // Keyed custom-HMAC path: correct response is acceptedвЂ¦
    let expected_hmac = kairotopos_provider_nfc::challenge_hmac_response(
        NFC_HMAC_KEY,
        &NFC_UID,
        challenge.nonce.as_bytes(),
    );
    let mut keyed = MockNfcSource::with_tag(nfc_tag(&challenge, 1));
    keyed.hmac_response = Some(expected_hmac);
    let evidence = nfc_verify_with_config(
        Box::new(keyed.clone()),
        nfc_config(),
        Some(NFC_HMAC_KEY.to_vec()),
        Vec::new(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert!((evidence.confidence - 0.95).abs() < 1e-9);
    let raw = evidence_raw(&evidence);
    assert_eq!(
        raw.get("hmac_verified"),
        Some(&serde_json::Value::Bool(true))
    );
    assert_eq!(*keyed.hmac_calls.lock().unwrap(), 1);

    // вЂ¦and a wrong response fails closed.
    keyed.hmac_response = Some(vec![0u8; 32]);
    let evidence = nfc_verify_with_config(
        Box::new(keyed),
        nfc_config(),
        Some(NFC_HMAC_KEY.to_vec()),
        Vec::new(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_rejection(&evidence, "hmac_mismatch");
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().replay_detected,
        Some(true)
    );

    // An expired challenge is rejected before the callback is consulted.
    assert!(matches!(
        nfc_verify(
            Box::new(source),
            challenge,
            Some(NOW + CHALLENGE_TTL_MS + 1)
        ),
        Err(FfiError::InvalidChallenge(_))
    ));
}

#[test]
fn nfc_callback_bridge_fails_closed_for_rejected_reads() {
    let challenge = build_challenge();

    // Stale read (older than the 10 s default).
    let mut stale = MockNfcSource::with_tag(nfc_tag(&challenge, 1));
    stale.tag.read_at_ms = NOW - 20_000;
    let evidence = nfc_verify_with_config(
        Box::new(stale),
        nfc_config(),
        None,
        Vec::new(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_rejection(&evidence, "stale_read");
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().replay_detected,
        Some(true)
    );

    // Missing read counter.
    let mut no_counter = MockNfcSource::with_tag(nfc_tag(&challenge, 1));
    no_counter.tag.read_counter = None;
    let evidence = nfc_verify_with_config(
        Box::new(no_counter),
        nfc_config(),
        None,
        Vec::new(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_rejection(&evidence, "missing_read_counter");

    // NDEF payload that does not contain the challenge nonce.
    let mut wrong_nonce = MockNfcSource::with_tag(nfc_tag(&challenge, 1));
    wrong_nonce.tag.ndef_payload = Some(b"kairotopos:not-the-challenge-nonce".to_vec());
    let evidence = nfc_verify_with_config(
        Box::new(wrong_nonce),
        nfc_config(),
        None,
        Vec::new(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_rejection(&evidence, "ndef_nonce_mismatch");

    // Missing NDEF payload.
    let mut no_payload = MockNfcSource::with_tag(nfc_tag(&challenge, 1));
    no_payload.tag.ndef_payload = None;
    let evidence = nfc_verify_with_config(
        Box::new(no_payload),
        nfc_config(),
        None,
        Vec::new(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_rejection(&evidence, "missing_ndef_payload");

    // Empty UID.
    let mut empty_uid = MockNfcSource::with_tag(nfc_tag(&challenge, 1));
    empty_uid.tag.uid = Vec::new();
    let evidence = nfc_verify_with_config(
        Box::new(empty_uid),
        nfc_config(),
        None,
        Vec::new(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_rejection(&evidence, "empty_uid");

    // Operational read failure propagates.
    let mut read_failing = MockNfcSource::with_tag(nfc_tag(&challenge, 1));
    read_failing.read_error = Some("tag read failed".to_string());
    assert_provider_error(
        nfc_verify_with_config(
            Box::new(read_failing),
            nfc_config(),
            None,
            Vec::new(),
            challenge.clone(),
            Some(NOW),
        ),
        "tag read failed",
    );

    // Operational HMAC-request failure propagates.
    let mut hmac_failing = MockNfcSource::with_tag(nfc_tag(&challenge, 1));
    hmac_failing.hmac_error = Some("hmac exchange failed".to_string());
    assert_provider_error(
        nfc_verify_with_config(
            Box::new(hmac_failing),
            nfc_config(),
            Some(NFC_HMAC_KEY.to_vec()),
            Vec::new(),
            challenge,
            Some(NOW),
        ),
        "hmac exchange failed",
    );
}

// ---------------------------------------------------------------------------
// TEE attestation callback bridge
// ---------------------------------------------------------------------------

fn attestation_result(challenge: &PresenceChallenge) -> AttestationResult {
    AttestationResult {
        platform: AttestPlatform::AppleAppAttest,
        key_id: "key-1".to_string(),
        nonce: challenge.nonce.as_bytes().to_vec(),
        assertion: vec![0x01, 0x02, 0x03],
        t_ms: NOW,
    }
}

#[derive(Clone)]
struct MockTeeAttestSource {
    result: AttestationResult,
    error: Option<String>,
    available: bool,
}

impl MockTeeAttestSource {
    fn with_result(result: AttestationResult) -> Self {
        Self {
            result,
            error: None,
            available: true,
        }
    }
}

impl TeeAttestSourceCallback for MockTeeAttestSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport {
            available: self.available,
            reason: if self.available {
                None
            } else {
                Some("attestation unavailable".to_string())
            },
            requires_permissions: false,
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport {
            granted: true,
            missing: Vec::new(),
            permanently_denied: false,
        }
    }

    fn attest(&self, _nonce: Vec<u8>) -> Result<AttestationResult, FfiError> {
        match &self.error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.result.clone()),
        }
    }
}

#[test]
fn tee_attest_callback_bridge_runs_the_provider_over_a_native_source() {
    let challenge = build_challenge();
    let source = MockTeeAttestSource::with_result(attestation_result(&challenge));

    assert!(tee_attest_check_availability(Box::new(source.clone())).available);
    assert!(tee_attest_request_permissions(Box::new(source.clone())).granted);

    // Default configuration: accepted attestation at base_confidence 0.0.
    let evidence =
        tee_attest_verify(Box::new(source.clone()), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.provider_id, "tee-attest");
    assert_eq!(evidence.kind, EvidenceKind::TeeAttest);
    assert_eq!(evidence.challenge_id, challenge.id);
    assert_eq!(evidence.nonce, challenge.nonce);
    assert_eq!(evidence.collected_at, NOW);
    assert_eq!(evidence.confidence, 0.0);
    let raw = evidence_raw(&evidence);
    assert_eq!(
        raw.get("platform").and_then(serde_json::Value::as_str),
        Some("apple_app_attest")
    );
    assert_eq!(
        raw.get("key_id").and_then(serde_json::Value::as_str),
        Some("key-1")
    );
    // base64url (no padding) of [0x01, 0x02, 0x03].
    assert_eq!(
        raw.get("assertion").and_then(serde_json::Value::as_str),
        Some("AQID")
    );
    assert_eq!(raw.get("t_ms"), Some(&serde_json::json!(NOW)));
    assert_eq!(raw.get("age_ms"), Some(&serde_json::json!(0)));
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().attestation_verified,
        Some(false)
    );

    // Explicit base_confidence up to the 0.49 ceiling is accepted.
    let config = TeeAttestProviderConfig {
        base_confidence: 0.49,
        ..TeeAttestProviderConfig::default()
    };
    let evidence = tee_attest_verify_with_config(
        Box::new(source.clone()),
        config.clone(),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert!((evidence.confidence - 0.49).abs() < 1e-9);

    // A base_confidence above the ceiling is clamped to 0.49 by the provider.
    let over_ceiling = TeeAttestProviderConfig {
        base_confidence: 0.9,
        ..TeeAttestProviderConfig::default()
    };
    let evidence = tee_attest_verify_with_config(
        Box::new(source.clone()),
        over_ceiling,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert!((evidence.confidence - 0.49).abs() < 1e-9);

    // A platform outside the allowlist is rejected.
    let apple_only = TeeAttestProviderConfig {
        allowed_platforms: vec![AttestPlatform::GooglePlayIntegrity],
        ..TeeAttestProviderConfig::default()
    };
    let evidence = tee_attest_verify_with_config(
        Box::new(source.clone()),
        apple_only,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_rejection(&evidence, "platform_not_allowed");

    // An expired challenge is rejected before the callback is consulted.
    assert!(matches!(
        tee_attest_verify(
            Box::new(source),
            challenge,
            Some(NOW + CHALLENGE_TTL_MS + 1)
        ),
        Err(FfiError::InvalidChallenge(_))
    ));
}

#[test]
fn tee_attest_callback_bridge_fails_closed_for_rejected_attestations() {
    let challenge = build_challenge();

    // Attestation over a different nonce.
    let mut wrong_nonce = MockTeeAttestSource::with_result(attestation_result(&challenge));
    wrong_nonce.result.nonce = b"a-different-nonce-value".to_vec();
    let evidence = tee_attest_verify(Box::new(wrong_nonce), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "nonce_mismatch");
    let anti_spoof = evidence.anti_spoof.as_ref().unwrap();
    assert_eq!(anti_spoof.replay_detected, Some(true));
    assert_eq!(anti_spoof.timestamp_delta_ms, Some(0));

    // Stale attestation (older than the 30 s default).
    let mut stale = MockTeeAttestSource::with_result(attestation_result(&challenge));
    stale.result.t_ms = NOW - 40_000;
    let evidence = tee_attest_verify(Box::new(stale), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "stale_attestation");
    let anti_spoof = evidence.anti_spoof.as_ref().unwrap();
    assert_eq!(anti_spoof.replay_detected, Some(true));
    assert_eq!(anti_spoof.timestamp_delta_ms, Some(40_000));

    // Future attestation beyond the allowed clock skew.
    let mut future = MockTeeAttestSource::with_result(attestation_result(&challenge));
    future.result.t_ms = NOW + 10_000;
    let evidence = tee_attest_verify(Box::new(future), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "future_attestation");

    // Blank key id.
    let mut blank_key = MockTeeAttestSource::with_result(attestation_result(&challenge));
    blank_key.result.key_id = "   ".to_string();
    let evidence = tee_attest_verify(Box::new(blank_key), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "empty_key_id");

    // Empty assertion.
    let mut empty_assertion = MockTeeAttestSource::with_result(attestation_result(&challenge));
    empty_assertion.result.assertion = Vec::new();
    let evidence =
        tee_attest_verify(Box::new(empty_assertion), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "empty_assertion");

    // Oversized assertion (over 64 KiB).
    let mut huge_assertion = MockTeeAttestSource::with_result(attestation_result(&challenge));
    huge_assertion.result.assertion = vec![0u8; 64 * 1024 + 1];
    let evidence =
        tee_attest_verify(Box::new(huge_assertion), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "assertion_too_large");

    // Operational attestation failure propagates.
    let mut failing = MockTeeAttestSource::with_result(attestation_result(&challenge));
    failing.error = Some("attestation service unavailable".to_string());
    assert_provider_error(
        tee_attest_verify(Box::new(failing), challenge, Some(NOW)),
        "attestation service unavailable",
    );
}

// ---------------------------------------------------------------------------
// Ultrasonic callback bridge
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockUltrasonicSource {
    capture: AudioFrames,
    capture_error: Option<String>,
    play_error: Option<String>,
    available: bool,
    capture_durations: Arc<Mutex<Vec<u64>>>,
    play_calls: Arc<Mutex<Vec<(u32, usize)>>>,
}

impl MockUltrasonicSource {
    fn with_capture(capture: AudioFrames) -> Self {
        Self {
            capture,
            capture_error: None,
            play_error: None,
            available: true,
            capture_durations: Arc::new(Mutex::new(Vec::new())),
            play_calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl UltrasonicSourceCallback for MockUltrasonicSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport {
            available: self.available,
            reason: if self.available {
                None
            } else {
                Some("microphone unavailable".to_string())
            },
            requires_permissions: true,
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport {
            granted: true,
            missing: Vec::new(),
            permanently_denied: false,
        }
    }

    fn play(&self, samples: Vec<i16>, sample_rate_hz: u32) -> Result<(), FfiError> {
        self.play_calls
            .lock()
            .unwrap()
            .push((sample_rate_hz, samples.len()));
        match &self.play_error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(()),
        }
    }

    fn capture(&self, duration_ms: u64) -> Result<AudioFrames, FfiError> {
        self.capture_durations.lock().unwrap().push(duration_ms);
        match &self.capture_error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.capture.clone()),
        }
    }
}

/// Encode `nonce` with the provider's default codec and wrap it in a capture
/// stamped `captured_at_ms`.
fn ultrasonic_capture(nonce: &str, captured_at_ms: u64) -> AudioFrames {
    let samples = kairotopos_provider_ultrasonic::encode_nonce(
        nonce,
        &kairotopos_provider_ultrasonic::UltrasonicProviderConfig::default(),
    )
    .expect("nonce should fit the default frame");
    AudioFrames {
        samples,
        sample_rate_hz: kairotopos_provider_ultrasonic::DEFAULT_SAMPLE_RATE_HZ,
        captured_at_ms,
    }
}

#[test]
fn ultrasonic_callback_bridge_runs_the_provider_over_a_native_source() {
    let challenge = build_challenge();
    let capture = ultrasonic_capture(&challenge.nonce, NOW);
    let sample_count = capture.samples.len();
    let source = MockUltrasonicSource::with_capture(capture);

    assert!(ultrasonic_check_availability(Box::new(source.clone())).available);
    assert!(ultrasonic_request_permissions(Box::new(source.clone())).granted);

    // Default configuration: a capture carrying the challenge nonce is accepted.
    let evidence =
        ultrasonic_verify(Box::new(source.clone()), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.provider_id, "ultrasonic");
    assert_eq!(evidence.kind, EvidenceKind::Ultrasonic);
    assert_eq!(evidence.collected_at, NOW);
    assert!(
        (evidence.confidence - 0.45).abs() < 1e-9,
        "unexpected confidence {}",
        evidence.confidence
    );
    let anti_spoof = evidence.anti_spoof.as_ref().unwrap();
    assert_eq!(anti_spoof.replay_detected, Some(false));
    let raw = evidence_raw(&evidence);
    assert_eq!(
        raw.get("tone_frequency_hz"),
        Some(&serde_json::json!(20_000))
    );
    assert_eq!(
        raw.get("sample_count"),
        Some(&serde_json::json!(sample_count))
    );
    // The provider captured with its default 2 s window and never played.
    assert_eq!(*source.capture_durations.lock().unwrap(), vec![2_000]);
    assert!(source.play_calls.lock().unwrap().is_empty());

    // Explicit base_confidence is honoured.
    let config = UltrasonicProviderConfig {
        base_confidence: 0.3,
        ..UltrasonicProviderConfig::default()
    };
    let evidence = ultrasonic_verify_with_config(
        Box::new(source.clone()),
        config,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert!((evidence.confidence - 0.3).abs() < 1e-9);

    // Emitting side: `ultrasonic_play_nonce` encodes and plays, never captures.
    let player = MockUltrasonicSource::with_capture(ultrasonic_capture("unused", NOW));
    ultrasonic_play_nonce(Box::new(player.clone()), challenge.nonce.clone()).unwrap();
    let play_calls = player.play_calls.lock().unwrap().clone();
    assert_eq!(play_calls, vec![(48_000, sample_count)]);
    assert!(player.capture_durations.lock().unwrap().is_empty());

    // A nonce that cannot be framed is reported as an error, not a panic.
    let player = MockUltrasonicSource::with_capture(ultrasonic_capture("unused", NOW));
    assert!(matches!(
        ultrasonic_play_nonce(Box::new(player), String::new()),
        Err(FfiError::Provider(_))
    ));

    // Operational speaker failure propagates.
    let mut player = MockUltrasonicSource::with_capture(ultrasonic_capture("unused", NOW));
    player.play_error = Some("speaker unavailable".to_string());
    match ultrasonic_play_nonce(Box::new(player), challenge.nonce.clone()) {
        Err(FfiError::Provider(message)) => {
            assert!(message.contains("speaker unavailable"), "{message}")
        }
        other => panic!("expected a provider error, got {other:?}"),
    }

    // An expired challenge is rejected before the callback is consulted.
    assert!(matches!(
        ultrasonic_verify(
            Box::new(source),
            challenge,
            Some(NOW + CHALLENGE_TTL_MS + 1)
        ),
        Err(FfiError::InvalidChallenge(_))
    ));
}

#[test]
fn ultrasonic_callback_bridge_fails_closed_for_rejected_captures() {
    let challenge = build_challenge();

    // A capture carrying a different nonce is a replay mismatch.
    let wrong_nonce =
        MockUltrasonicSource::with_capture(ultrasonic_capture("different-nonce-123456", NOW));
    let evidence = ultrasonic_verify(Box::new(wrong_nonce), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "nonce_mismatch");
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().replay_detected,
        Some(true)
    );

    // Stale capture (older than the 5 s default).
    let mut stale = MockUltrasonicSource::with_capture(ultrasonic_capture(&challenge.nonce, NOW));
    stale.capture.captured_at_ms = NOW - 6_000;
    let evidence = ultrasonic_verify(Box::new(stale), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "stale_capture");
    assert_eq!(
        evidence.anti_spoof.as_ref().unwrap().replay_detected,
        Some(true)
    );

    // Capture timestamped implausibly far in the future.
    let mut future = MockUltrasonicSource::with_capture(ultrasonic_capture(&challenge.nonce, NOW));
    future.capture.captured_at_ms = NOW + 10_000;
    let evidence = ultrasonic_verify(Box::new(future), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "capture_from_future");

    // Empty audio block is structurally invalid.
    let mut empty = MockUltrasonicSource::with_capture(ultrasonic_capture(&challenge.nonce, NOW));
    empty.capture.samples = Vec::new();
    let evidence = ultrasonic_verify(Box::new(empty), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "invalid_audio");
    assert!(evidence.anti_spoof.is_none());

    // Silent audio of the right shape: no signal detected.
    let mut silent = MockUltrasonicSource::with_capture(ultrasonic_capture(&challenge.nonce, NOW));
    silent.capture.samples = vec![0i16; 96_000];
    let evidence = ultrasonic_verify(Box::new(silent), challenge.clone(), Some(NOW)).unwrap();
    assert_rejection(&evidence, "signal_not_detected");

    // Operational capture failure propagates.
    let mut capture_failing =
        MockUltrasonicSource::with_capture(ultrasonic_capture(&challenge.nonce, NOW));
    capture_failing.capture_error = Some("microphone unavailable".to_string());
    assert_provider_error(
        ultrasonic_verify(Box::new(capture_failing), challenge, Some(NOW)),
        "microphone unavailable",
    );
}

// ---------------------------------------------------------------------------
// Biometric callback bridge
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockBiometricSource {
    result: BiometricResult,
    error: Option<String>,
    available: bool,
    reasons: Arc<Mutex<Vec<String>>>,
}

impl MockBiometricSource {
    fn with_result(result: BiometricResult) -> Self {
        Self {
            result,
            error: None,
            available: true,
            reasons: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl BiometricSourceCallback for MockBiometricSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport {
            available: self.available,
            reason: if self.available {
                None
            } else {
                Some("biometric scanner unavailable".to_string())
            },
            requires_permissions: false,
        }
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport {
            granted: true,
            missing: Vec::new(),
            permanently_denied: false,
        }
    }

    fn authenticate(&self, reason: String) -> Result<BiometricResult, FfiError> {
        self.reasons.lock().unwrap().push(reason);
        match &self.error {
            Some(message) => Err(FfiError::Provider(message.clone())),
            None => Ok(self.result.clone()),
        }
    }
}

fn biometric_success(modality: BiometricModality, t_ms: u64) -> BiometricResult {
    BiometricResult {
        success: true,
        modality,
        t_ms,
    }
}

#[test]
fn biometric_callback_bridge_runs_the_provider_over_a_native_source() {
    let challenge = build_challenge();
    let source =
        MockBiometricSource::with_result(biometric_success(BiometricModality::FaceId, NOW));

    assert!(biometric_check_availability(Box::new(source.clone())).available);
    assert!(biometric_request_permissions(Box::new(source.clone())).granted);

    // Default configuration: explicit success at the 0.45 ownership ceiling.
    let evidence =
        biometric_verify(Box::new(source.clone()), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.provider_id, "biometric");
    assert_eq!(evidence.kind, EvidenceKind::Biometric);
    assert_eq!(evidence.challenge_id, challenge.id);
    assert_eq!(evidence.nonce, challenge.nonce);
    assert_eq!(evidence.collected_at, NOW);
    assert!(
        (evidence.confidence - 0.45).abs() < 1e-9,
        "unexpected confidence {}",
        evidence.confidence
    );
    assert!(evidence.anti_spoof.is_none());
    assert_eq!(
        *source.reasons.lock().unwrap(),
        vec![kairotopos_provider_biometric::DEFAULT_AUTHENTICATION_REASON.to_string()]
    );

    // Explicit config + custom prompt reason and ownership factor.
    let config = BiometricProviderConfig {
        allowed_modalities: vec![BiometricModality::FaceId],
        base_confidence: 0.6,
        ..BiometricProviderConfig::default()
    };
    let evidence = biometric_verify_with_config(
        Box::new(source.clone()),
        config,
        Some("Confirm kiosk check-in".to_string()),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert!((evidence.confidence - 0.6).abs() < 1e-9);
    assert_eq!(
        *source.reasons.lock().unwrap(),
        vec![
            kairotopos_provider_biometric::DEFAULT_AUTHENTICATION_REASON.to_string(),
            "Confirm kiosk check-in".to_string()
        ]
    );

    // A disallowed modality is rejected by the provider.
    let touch_only = BiometricProviderConfig {
        allowed_modalities: vec![BiometricModality::TouchId],
        ..BiometricProviderConfig::default()
    };
    let evidence = biometric_verify_with_config(
        Box::new(source.clone()),
        touch_only,
        None,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());

    // An empty allowlist fails closed rather than widening to the defaults.
    let empty_allowlist = BiometricProviderConfig {
        allowed_modalities: Vec::new(),
        ..BiometricProviderConfig::default()
    };
    let evidence = biometric_verify_with_config(
        Box::new(source.clone()),
        empty_allowlist,
        None,
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.confidence, 0.0);

    // An expired challenge is rejected before the callback is consulted.
    let calls_before = source.reasons.lock().unwrap().len();
    assert!(matches!(
        biometric_verify(
            Box::new(source.clone()),
            challenge,
            Some(NOW + CHALLENGE_TTL_MS + 1)
        ),
        Err(FfiError::InvalidChallenge(_))
    ));
    assert_eq!(source.reasons.lock().unwrap().len(), calls_before);
}

#[test]
fn biometric_callback_bridge_fails_closed_for_rejected_verdicts() {
    let challenge = build_challenge();

    // Failed or cancelled prompt: explicit success == false.
    let failed = BiometricResult {
        success: false,
        modality: BiometricModality::FaceId,
        t_ms: NOW,
    };
    let evidence = biometric_verify(
        Box::new(MockBiometricSource::with_result(failed)),
        challenge.clone(),
        Some(NOW),
    )
    .unwrap();
    assert_eq!(evidence.confidence, 0.0);
    assert!(evidence.anti_spoof.is_none());

    // Stale verdict (older than the 30 s default).
    let stale = MockBiometricSource::with_result(biometric_success(
        BiometricModality::TouchId,
        NOW - 40_000,
    ));
    let evidence = biometric_verify(Box::new(stale), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let anti_spoof = evidence.anti_spoof.as_ref().unwrap();
    assert_eq!(anti_spoof.replay_detected, Some(true));
    assert_eq!(anti_spoof.timestamp_delta_ms, Some(40_000));

    // Future verdict (provider clock is pinned to NOW).
    let future = MockBiometricSource::with_result(biometric_success(
        BiometricModality::AndroidBiometric,
        NOW + 1_000,
    ));
    let evidence = biometric_verify(Box::new(future), challenge.clone(), Some(NOW)).unwrap();
    assert_eq!(evidence.confidence, 0.0);
    let anti_spoof = evidence.anti_spoof.as_ref().unwrap();
    assert_eq!(anti_spoof.timestamp_delta_ms, Some(-1_000));
    assert_eq!(anti_spoof.replay_detected, None);

    // Operational prompt failure propagates.
    let mut failing =
        MockBiometricSource::with_result(biometric_success(BiometricModality::FaceId, NOW));
    failing.error = Some("biometric prompt unavailable".to_string());
    assert_provider_error(
        biometric_verify(Box::new(failing), challenge, Some(NOW)),
        "biometric prompt unavailable",
    );
}
