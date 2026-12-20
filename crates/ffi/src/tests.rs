//! Unit tests for the FFI mirror conversions, exported operations, and the
//! GNSS callback bridge.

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

    // Only GNSS contributes: any(...) = 0.0 → the `all` fails.
    let only_gnss = evaluate_policy(policy.clone(), vec![evidence[0].clone()], false).unwrap();
    assert_eq!(only_gnss.decision, PresenceDecision::Rejected);
    assert_eq!(only_gnss.confidence, 0.0);

    // Duplicate provider ids are ambiguous → rejected.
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

    // OS-reported mock location → confidence 0 plus the anti-spoof flag.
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

    // A fix outside the 150 m geofence → confidence 0, not an error.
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
