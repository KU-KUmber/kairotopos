//! CAMARA DLV adapter tests against a mock `HttpTransport` (no live operator).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use kairotopos_camara::{
    CamaraDlvConfig, CamaraDlvSource, HttpResponse, HttpTransport, PhoneNumberResolver,
};
use kairotopos_core::evidence::CorroborationSource;
use kairotopos_core::types::{
    EvidenceKind, GeoHint, GeoPoint, PresenceChallenge, PresenceEvidence,
};

const TOKEN_URL: &str = "https://auth.example/token";
const BASE_URL: &str = "https://op.example/location-verification/v0";

struct MockTransport {
    responses: Mutex<VecDeque<HttpResponse>>,
    requests: Mutex<Vec<(String, String)>>,
}

impl MockTransport {
    fn new(responses: Vec<HttpResponse>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn token_requests(&self) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(url, _)| url == TOKEN_URL)
            .count()
    }
}

impl HttpTransport for MockTransport {
    fn post_json(
        &self,
        url: &str,
        _headers: &[(&str, &str)],
        body: &str,
    ) -> kairotopos_core::Result<HttpResponse> {
        self.requests
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string()));
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| kairotopos_core::Error::Verification("no canned response".to_string()))
    }
}

fn token_response(token: &str, expires_in: u64) -> HttpResponse {
    HttpResponse {
        status: 200,
        body: serde_json::json!({ "access_token": token, "expires_in": expires_in })
            .to_string()
            .into_bytes(),
    }
}

fn verdict_response(verdict: &str) -> HttpResponse {
    HttpResponse {
        status: 200,
        body: serde_json::json!({
            "verificationResult": verdict,
            "lastLocationTime": "2026-12-20T09:10:00Z"
        })
        .to_string()
        .into_bytes(),
    }
}

fn config() -> CamaraDlvConfig {
    CamaraDlvConfig {
        base_url: BASE_URL.to_string(),
        token_url: TOKEN_URL.to_string(),
        client_id: "cid".to_string(),
        client_secret: "secret".to_string(),
        ..CamaraDlvConfig::default()
    }
}

fn resolver() -> Arc<PhoneNumberResolver> {
    Arc::new(|subject: &str| (subject == "alice").then(|| "+34600000000".to_string()))
}

fn challenge() -> PresenceChallenge {
    PresenceChallenge {
        id: "c".to_string(),
        nonce: "nonce-0123456789".to_string(),
        issued_at: 0,
        expires_at: 1_000_000,
        audience: None,
        geo: Some(GeoHint {
            center: Some(GeoPoint {
                latitude: 40.4,
                longitude: -3.7,
            }),
            radius_meters: Some(2000.0),
            polygon: None,
        }),
        metadata: None,
    }
}

fn source(transport: Arc<MockTransport>) -> CamaraDlvSource {
    CamaraDlvSource::new(transport, config(), resolver()).with_now_ms(0)
}

fn collect(source: &CamaraDlvSource) -> kairotopos_core::Result<Option<PresenceEvidence>> {
    source.collect("alice", "action", "aud", &challenge())
}

fn ok_confidence(evidence: Option<PresenceEvidence>) -> f64 {
    evidence.expect("evidence").confidence
}

#[test]
fn true_verdict_maps_to_high_confidence() {
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok", 3600),
        verdict_response("TRUE"),
    ]));
    let src = source(transport);
    let evidence = collect(&src).unwrap().unwrap();
    assert_eq!(evidence.kind, EvidenceKind::NetworkLocation);
    assert_eq!(evidence.provider_id, "camara-dlv");
    assert_eq!(evidence.confidence, 0.75);
    assert_eq!(
        evidence.raw.as_ref().unwrap()["verification_result"],
        serde_json::Value::String("TRUE".to_string())
    );
}

#[test]
fn partial_verdict_below_threshold() {
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok", 3600),
        verdict_response("PARTIAL"),
    ]));
    let src = source(transport);
    let evidence = collect(&src).unwrap().unwrap();
    assert_eq!(evidence.confidence, 0.40);
    assert!(evidence.confidence < 0.5);
}

#[test]
fn unknown_verdict_yields_no_evidence() {
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok", 3600),
        verdict_response("UNKNOWN"),
    ]));
    let src = source(transport);
    assert!(collect(&src).unwrap().is_none());
}

#[test]
fn false_verdict_yields_zero_confidence() {
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok", 3600),
        verdict_response("FALSE"),
    ]));
    let src = source(transport);
    let evidence = collect(&src).unwrap().unwrap();
    assert_eq!(evidence.confidence, 0.0);
}

#[test]
fn missing_msisdn_yields_no_evidence() {
    let transport = Arc::new(MockTransport::new(vec![]));
    let src = source(transport);
    let result = src.collect("bob", "action", "aud", &challenge()).unwrap();
    assert!(result.is_none());
}

#[test]
fn no_geofence_yields_no_evidence() {
    let transport = Arc::new(MockTransport::new(vec![]));
    let src = source(transport);
    let mut ch = challenge();
    ch.geo = None;
    assert!(src
        .collect("alice", "action", "aud", &ch)
        .unwrap()
        .is_none());
}

#[test]
fn oauth_error_fails_closed() {
    // The token endpoint returns 401 → Err.
    let transport = Arc::new(MockTransport::new(vec![HttpResponse {
        status: 401,
        body: Vec::new(),
    }]));
    let src = source(transport);
    assert!(collect(&src).is_err());
}

#[test]
fn non_200_status_fails_closed() {
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok", 3600),
        HttpResponse {
            status: 500,
            body: Vec::new(),
        },
    ]));
    let src = source(transport);
    assert!(collect(&src).is_err());
}

#[test]
fn malformed_json_fails_closed() {
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok", 3600),
        HttpResponse {
            status: 200,
            body: b"not json".to_vec(),
        },
    ]));
    let src = source(transport);
    assert!(collect(&src).is_err());
}

#[test]
fn unknown_verdict_string_fails_closed() {
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok", 3600),
        verdict_response("MAYBE"),
    ]));
    let src = source(transport);
    assert!(collect(&src).is_err());
}

#[test]
fn token_not_refreshed_before_expiry() {
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok-1", 3600),
        verdict_response("TRUE"),
        verdict_response("TRUE"),
    ]));
    let src = source(transport.clone());
    assert_eq!(ok_confidence(collect(&src).unwrap()), 0.75);
    assert_eq!(ok_confidence(collect(&src).unwrap()), 0.75);
    // Only one token request for two verifies (cache hit).
    assert_eq!(transport.token_requests(), 1);
}

#[test]
fn token_is_cached_and_refreshed_on_expiry() {
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok-1", 3600),
        verdict_response("TRUE"),
        // Expired → refetch.
        token_response("tok-2", 3600),
        verdict_response("TRUE"),
    ]));
    let src = source(transport.clone());
    assert_eq!(ok_confidence(collect(&src).unwrap()), 0.75);
    // Advance past expiry + skew (3600s * 1000ms).
    src.set_now_ms(3_600_000 + 30_000);
    assert_eq!(ok_confidence(collect(&src).unwrap()), 0.75);
    assert_eq!(transport.token_requests(), 2);
}

#[test]
fn server_sourced_evidence_keeps_its_confidence() {
    // A `TRUE` verdict is server-computed confidence 0.75, never zeroed as a
    // client hint. (The server admits it directly; the assertion here is that
    // the produced evidence carries the confidence the server trusts.)
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok", 3600),
        verdict_response("TRUE"),
    ]));
    let src = source(transport);
    let evidence = collect(&src).unwrap().unwrap();
    assert_eq!(evidence.confidence, 0.75);
}

#[test]
fn last_location_time_is_attached_for_audit() {
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok", 3600),
        verdict_response("TRUE"),
    ]));
    let src = source(transport);
    let evidence = collect(&src).unwrap().unwrap();
    assert_eq!(
        evidence.raw.as_ref().unwrap()["last_location_time"],
        serde_json::Value::String("2026-12-20T09:10:00Z".to_string())
    );
}

#[test]
fn polygon_geofence_is_supported() {
    let transport = Arc::new(MockTransport::new(vec![
        token_response("tok", 3600),
        verdict_response("TRUE"),
    ]));
    let src = source(transport);
    let mut ch = challenge();
    ch.geo = Some(GeoHint {
        center: None,
        radius_meters: None,
        polygon: Some(vec![
            GeoPoint {
                latitude: 0.0,
                longitude: 0.0,
            },
            GeoPoint {
                latitude: 0.0,
                longitude: 1.0,
            },
            GeoPoint {
                latitude: 1.0,
                longitude: 1.0,
            },
        ]),
    });
    let evidence = src.collect("alice", "action", "aud", &ch).unwrap().unwrap();
    assert_eq!(evidence.confidence, 0.75);
}
