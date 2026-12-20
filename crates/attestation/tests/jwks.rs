//! Play Integrity JWKS rotation tests: `JwksProvider` / `CachingJwks` cache,
//! TTL, unknown-`kid` refresh and fail-closed behaviour, with factory-generated
//! test keys. No real Google data or network.

use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use kairotopos_attestation::{
    CachingJwks, GoogleKeySet, JwksProvider, PlayIntegrityVerifier, StaticJwks, StaticTrustAnchors,
};
use kairotopos_core::evidence::EvidenceVerdict;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use p256::SecretKey;
use rand::rngs::OsRng;
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::{Keypair, SignatureEncoding};
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::Sha256;

const PACKAGE: &str = "com.kairotopos.app";
const NOW_MS: i64 = 1_000_000;
const REQUEST_HASH: &str = "request-hash-1";
/// Initial value of the controllable JWKS cache clock.
const INITIAL_CLOCK_MS: i64 = 100_000;

fn key_pair() -> (SigningKey, Vec<u8>) {
    let secret = SecretKey::random(&mut OsRng);
    let signing_key = SigningKey::from(secret);
    let public_key = signing_key.verifying_key().to_sec1_bytes().to_vec();
    (signing_key, public_key)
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

/// Sign an ES256 JWS with a `kid` header.
fn make_jws(signing_key: &SigningKey, kid: &str, request_hash: &str) -> String {
    let header = json!({"alg": "ES256", "kid": kid});
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap());
    let payload_b64 =
        URL_SAFE_NO_PAD.encode(serde_json::to_string(&valid_payload(request_hash)).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

/// A JWKS fetch closure backed by controllable state: what the next fetch
/// returns, how many fetches happened, and a clock for TTL/cooldown tests.
struct JwksHarness {
    clock: Arc<AtomicI64>,
    fetches: Arc<AtomicUsize>,
    current: Arc<Mutex<Result<GoogleKeySet, String>>>,
}

impl JwksHarness {
    fn new(initial: Result<GoogleKeySet, String>) -> Self {
        Self {
            clock: Arc::new(AtomicI64::new(INITIAL_CLOCK_MS)),
            fetches: Arc::new(AtomicUsize::new(0)),
            current: Arc::new(Mutex::new(initial)),
        }
    }

    fn provider(&self, ttl_ms: i64, min_refresh_ms: i64) -> CachingJwks {
        let current = Arc::clone(&self.current);
        let fetches = Arc::clone(&self.fetches);
        let clock = Arc::clone(&self.clock);
        CachingJwks::new(move || {
            fetches.fetch_add(1, Ordering::SeqCst);
            current
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        })
        .with_ttl_ms(ttl_ms)
        .with_min_refresh_interval_ms(min_refresh_ms)
        .with_clock(move || Ok(clock.load(Ordering::SeqCst)))
    }

    fn set(&self, result: Result<GoogleKeySet, String>) {
        *self
            .current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = result;
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }

    fn advance(&self, delta_ms: i64) {
        self.clock.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

fn jwks_verifier(jwks: Arc<dyn JwksProvider>) -> PlayIntegrityVerifier {
    PlayIntegrityVerifier::new(Arc::new(StaticTrustAnchors::new()), PACKAGE)
        .with_now_ms(Some(NOW_MS))
        .with_jwks(jwks)
}

fn is_fail(verdict: &EvidenceVerdict) -> bool {
    matches!(verdict, EvidenceVerdict::Fail(_))
}

fn fail_reason(verdict: EvidenceVerdict) -> String {
    match verdict {
        EvidenceVerdict::Fail(reason) => reason,
        other => panic!("expected Fail, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Provider/caching unit behaviour
// ---------------------------------------------------------------------------

#[test]
fn static_jwks_serves_pinned_snapshot() {
    let (_, public_key) = key_pair();
    let jwks = StaticJwks::new().with_p256_key("kid-1", public_key.clone());
    assert_eq!(jwks.key_set().len(), 1);
    let current = jwks.current_keys().unwrap();
    assert_eq!(current.p256_keys(), &[("kid-1".to_string(), public_key)]);
    // `refresh_keys` defaults to the same immutable snapshot.
    assert_eq!(jwks.refresh_keys().unwrap(), current);
    assert!(StaticJwks::new().current_keys().unwrap().is_empty());
}

#[test]
fn caching_jwks_fetches_once_per_ttl_window() {
    let (_, public_key) = key_pair();
    let harness = JwksHarness::new(Ok(
        GoogleKeySet::new().with_p256_key("kid-a", public_key.clone())
    ));
    let jwks = harness.provider(10_000, 60_000);

    // First read fetches; a second read inside the TTL is served from cache.
    assert_eq!(jwks.current_keys().unwrap().len(), 1);
    assert_eq!(jwks.current_keys().unwrap().p256_keys()[0].0, "kid-a");
    assert_eq!(harness.fetches(), 1);

    // Still inside the TTL (exactly `ttl - 1` ms later).
    harness.advance(9_999);
    assert_eq!(jwks.current_keys().unwrap().len(), 1);
    assert_eq!(harness.fetches(), 1);

    // At the TTL boundary the cache is expired and a new fetch happens.
    harness.advance(1);
    assert_eq!(jwks.current_keys().unwrap().len(), 1);
    assert_eq!(harness.fetches(), 2);
}

#[test]
fn caching_jwks_does_not_serve_stale_keys_after_expiry_when_fetch_fails() {
    let (_, public_key) = key_pair();
    let harness = JwksHarness::new(Ok(GoogleKeySet::new().with_p256_key("kid-a", public_key)));
    let jwks = harness.provider(10_000, 60_000);
    assert!(jwks.current_keys().is_ok());
    assert_eq!(harness.fetches(), 1);

    // The refresh now fails, and the cached snapshot is past its TTL: the cache
    // must fail closed rather than keep serving stale keys.
    harness.set(Err("503 Service Unavailable".to_string()));
    harness.advance(10_000);
    let error = jwks.current_keys().unwrap_err();
    assert!(error.contains("fetch failed"), "{error}");
    assert_eq!(harness.fetches(), 2);

    // A forced refresh past the TTL also fails closed.
    let error = jwks.refresh_keys().unwrap_err();
    assert!(error.contains("refresh failed"), "{error}");
}

// ---------------------------------------------------------------------------
// PlayIntegrityVerifier + JWKS
// ---------------------------------------------------------------------------

#[test]
fn jwks_rotation_supplies_new_kid_and_retires_old() {
    let (key_a, pub_a) = key_pair();
    let (key_b, pub_b) = key_pair();
    let harness = JwksHarness::new(Ok(GoogleKeySet::new().with_p256_key("kid-a", pub_a.clone())));
    let verifier = jwks_verifier(Arc::new(harness.provider(60_000, 0)));

    // Initial key from the first fetch.
    let jws_a = make_jws(&key_a, "kid-a", REQUEST_HASH);
    assert_eq!(
        verifier.verify_response(&jws_a, REQUEST_HASH),
        EvidenceVerdict::Pass
    );
    assert_eq!(harness.fetches(), 1);

    // Google rotates: a new kid appears and the old key is retired.
    harness.set(Ok(GoogleKeySet::new().with_p256_key("kid-b", pub_b)));
    let jws_b = make_jws(&key_b, "kid-b", REQUEST_HASH);
    // The unknown kid forces a refresh, which supplies the rotated key.
    assert_eq!(
        verifier.verify_response(&jws_b, REQUEST_HASH),
        EvidenceVerdict::Pass
    );
    assert_eq!(harness.fetches(), 2);

    // The retired kid no longer verifies (refresh succeeds but still lacks it).
    let stale_a = make_jws(&key_a, "kid-a", REQUEST_HASH);
    let reason = fail_reason(verifier.verify_response(&stale_a, REQUEST_HASH));
    assert!(reason.contains("kid-a"), "{reason}");
    assert_eq!(harness.fetches(), 3);

    // The new kid with a signature from the old key must fail: a kid match is
    // not enough, the signature must verify against the key the kid selects.
    let wrong_signature = make_jws(&key_a, "kid-b", REQUEST_HASH);
    let reason = fail_reason(verifier.verify_response(&wrong_signature, REQUEST_HASH));
    assert!(reason.contains("signature verification failed"), "{reason}");
}

#[test]
fn play_integrity_unknown_kid_fails_closed() {
    let (key_a, pub_a) = key_pair();
    let harness = JwksHarness::new(Ok(GoogleKeySet::new().with_p256_key("kid-a", pub_a)));
    let verifier = jwks_verifier(Arc::new(harness.provider(60_000, 0)));

    // Signed by the right key, but the header names a kid the JWKS never had.
    let jws = make_jws(&key_a, "kid-unknown", REQUEST_HASH);
    let reason = fail_reason(verifier.verify_response(&jws, REQUEST_HASH));
    assert!(reason.contains("kid-unknown"), "{reason}");
    // One initial fetch + one rotation refresh; the unknown kid is not accepted.
    assert_eq!(harness.fetches(), 2);
}

#[test]
fn jwks_empty_key_set_fails_closed() {
    let (key, _) = key_pair();
    let harness = JwksHarness::new(Ok(GoogleKeySet::new()));
    let verifier = jwks_verifier(Arc::new(harness.provider(60_000, 0)));

    // Empty snapshot + unknown kid: the refresh returns empty too -> reject.
    let jws = make_jws(&key, "kid-a", REQUEST_HASH);
    assert!(is_fail(&verifier.verify_response(&jws, REQUEST_HASH)));
    assert_eq!(harness.fetches(), 2);

    // Empty snapshot + no kid: nothing to try, no refresh, reject.
    let jws_no_kid = make_jws(&key, "", REQUEST_HASH);
    assert!(is_fail(
        &verifier.verify_response(&jws_no_kid, REQUEST_HASH)
    ));
    assert_eq!(harness.fetches(), 2);

    // An empty `StaticJwks` is likewise fail-closed.
    let static_empty = jwks_verifier(Arc::new(StaticJwks::new()));
    assert!(is_fail(&static_empty.verify_response(&jws, REQUEST_HASH)));
}

#[test]
fn jwks_refresh_after_empty_snapshot_supplies_rotated_keys() {
    let (key_b, pub_b) = key_pair();
    let responses = Arc::new(Mutex::new(vec![
        Ok(GoogleKeySet::new()),
        Ok(GoogleKeySet::new().with_p256_key("kid-b", pub_b)),
    ]));
    let calls = Arc::new(AtomicUsize::new(0));
    let jwks = CachingJwks::new({
        let responses = Arc::clone(&responses);
        let calls = Arc::clone(&calls);
        move || {
            let index = calls.fetch_add(1, Ordering::SeqCst);
            let responses = responses
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            responses[index.min(responses.len() - 1)].clone()
        }
    })
    .with_now_ms(Some(INITIAL_CLOCK_MS))
    .with_min_refresh_interval_ms(0);
    let verifier = jwks_verifier(Arc::new(jwks));

    // First fetch returns an empty set; the unknown kid triggers a refresh that
    // returns the rotated key, so the token verifies. Had the refresh stayed
    // empty, the verifier would have failed closed (see the test above).
    let jws = make_jws(&key_b, "kid-b", REQUEST_HASH);
    assert_eq!(
        verifier.verify_response(&jws, REQUEST_HASH),
        EvidenceVerdict::Pass
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn jwks_fetch_failure_fails_closed_without_pinned_keys() {
    let (key, _) = key_pair();
    let harness = JwksHarness::new(Err("503 Service Unavailable".to_string()));
    let verifier = jwks_verifier(Arc::new(harness.provider(60_000, 0)));

    let jws = make_jws(&key, "kid-a", REQUEST_HASH);
    let reason = fail_reason(verifier.verify_response(&jws, REQUEST_HASH));
    assert!(reason.contains("JWKS unavailable"), "{reason}");
    assert!(reason.contains("503"), "{reason}");
    // No pinned keys and no fetch: nothing was verified.
    assert_eq!(harness.fetches(), 1);
}

#[test]
fn jwks_existing_token_keeps_working_until_ttl_then_fails_closed_on_fetch_error() {
    let (key, pub_key) = key_pair();
    let harness = JwksHarness::new(Ok(GoogleKeySet::new().with_p256_key("kid-a", pub_key)));
    let verifier = jwks_verifier(Arc::new(harness.provider(10_000, 60_000)));
    let jws = make_jws(&key, "kid-a", REQUEST_HASH);

    // Warm the cache: fetch #1.
    assert_eq!(
        verifier.verify_response(&jws, REQUEST_HASH),
        EvidenceVerdict::Pass
    );
    assert_eq!(harness.fetches(), 1);

    // The JWKS endpoint starts failing, but the cached snapshot is still fresh.
    harness.set(Err("timeout".to_string()));
    harness.advance(9_999);
    assert_eq!(
        verifier.verify_response(&jws, REQUEST_HASH),
        EvidenceVerdict::Pass
    );
    assert_eq!(harness.fetches(), 1);

    // Past the TTL the fetch is retried; it fails and there is no pinned
    // fallback, so even the previously valid token is rejected (fail-closed).
    harness.advance(1);
    let reason = fail_reason(verifier.verify_response(&jws, REQUEST_HASH));
    assert!(reason.contains("fetch failed"), "{reason}");
    assert_eq!(harness.fetches(), 2);
}

#[test]
fn jwks_unknown_kid_refresh_is_rate_limited() {
    let (key_a, pub_a) = key_pair();
    let (key_x, _) = key_pair();
    let harness = JwksHarness::new(Ok(GoogleKeySet::new().with_p256_key("kid-a", pub_a)));
    // Long TTL (10 min) so only the refresh cooldown (60 s) is exercised.
    let verifier = jwks_verifier(Arc::new(harness.provider(600_000, 60_000)));
    let jws_a = make_jws(&key_a, "kid-a", REQUEST_HASH);

    // Initial fetch: #1.
    assert_eq!(
        verifier.verify_response(&jws_a, REQUEST_HASH),
        EvidenceVerdict::Pass
    );
    assert_eq!(harness.fetches(), 1);

    // First unknown kid: forced refresh #2, still unknown -> reject.
    let bogus_x = make_jws(&key_x, "kid-x", REQUEST_HASH);
    assert!(is_fail(&verifier.verify_response(&bogus_x, REQUEST_HASH)));
    assert_eq!(harness.fetches(), 2);

    // A second unknown kid inside the cooldown reuses the snapshot: no fetch.
    let bogus_y = make_jws(&key_x, "kid-y", REQUEST_HASH);
    assert!(is_fail(&verifier.verify_response(&bogus_y, REQUEST_HASH)));
    assert_eq!(harness.fetches(), 2);

    // Known kids still verify from the cached snapshot while rate-limited.
    assert_eq!(
        verifier.verify_response(&jws_a, REQUEST_HASH),
        EvidenceVerdict::Pass
    );
    assert_eq!(harness.fetches(), 2);

    // After the cooldown another unknown kid is allowed to trigger a refresh.
    harness.advance(60_000);
    assert!(is_fail(&verifier.verify_response(&bogus_x, REQUEST_HASH)));
    assert_eq!(harness.fetches(), 3);
}

#[test]
fn pinned_keys_still_verify_alongside_jwks_and_when_jwks_fails() {
    let (key_a, pub_a) = key_pair();
    let (key_b, pub_b) = key_pair();
    let (key_other, _) = key_pair();

    // Pinned key A; JWKS down. The pinned key keeps working (offline fallback)...
    let harness = JwksHarness::new(Err("network down".to_string()));
    let anchors = Arc::new(StaticTrustAnchors::new().with_google_key("pinned-kid", pub_a.clone()));
    let verifier = PlayIntegrityVerifier::new(anchors, PACKAGE)
        .with_now_ms(Some(NOW_MS))
        .with_jwks(Arc::new(harness.provider(60_000, 0)));

    let jws_pinned = make_jws(&key_a, "pinned-kid", REQUEST_HASH);
    assert_eq!(
        verifier.verify_response(&jws_pinned, REQUEST_HASH),
        EvidenceVerdict::Pass
    );

    // ...while an unknown kid cannot be checked and fails closed.
    let jws_unknown = make_jws(&key_other, "other-kid", REQUEST_HASH);
    let reason = fail_reason(verifier.verify_response(&jws_unknown, REQUEST_HASH));
    assert!(reason.contains("JWKS unavailable"), "{reason}");

    // With JWKS healthy, pinned keys and rotated JWKS keys both verify.
    let harness = JwksHarness::new(Ok(GoogleKeySet::new().with_p256_key("kid-b", pub_b)));
    let anchors = Arc::new(StaticTrustAnchors::new().with_google_key("pinned-kid", pub_a.clone()));
    let verifier = PlayIntegrityVerifier::new(anchors, PACKAGE)
        .with_now_ms(Some(NOW_MS))
        .with_jwks(Arc::new(harness.provider(60_000, 0)));
    let jws_pinned = make_jws(&key_a, "pinned-kid", REQUEST_HASH);
    let jws_rotated = make_jws(&key_b, "kid-b", REQUEST_HASH);
    assert_eq!(
        verifier.verify_response(&jws_pinned, REQUEST_HASH),
        EvidenceVerdict::Pass
    );
    assert_eq!(
        verifier.verify_response(&jws_rotated, REQUEST_HASH),
        EvidenceVerdict::Pass
    );
}

#[test]
fn static_jwks_verifies_es256_and_rs256_keys() {
    // ES256 through `StaticJwks`.
    let (ec_key, ec_public) = key_pair();
    let ec_verifier = jwks_verifier(Arc::new(StaticJwks::new().with_p256_key("ec-1", ec_public)));
    let ec_jws = make_jws(&ec_key, "ec-1", REQUEST_HASH);
    assert_eq!(
        ec_verifier.verify_response(&ec_jws, REQUEST_HASH),
        EvidenceVerdict::Pass
    );

    // RS256 through `StaticJwks`.
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let signing_key = RsaSigningKey::<Sha256>::new(private_key);
    let public_key_der = signing_key
        .verifying_key()
        .to_pkcs1_der()
        .unwrap()
        .as_bytes()
        .to_vec();
    let rsa_verifier = jwks_verifier(Arc::new(
        StaticJwks::new().with_rsa_key("rsa-1", public_key_der),
    ));

    let payload = valid_payload(REQUEST_HASH);
    let header = json!({"alg": "RS256", "kid": "rsa-1"});
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature: rsa::pkcs1v15::Signature = signing_key.sign(signing_input.as_bytes());
    let rsa_jws = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_vec())
    );
    assert_eq!(
        rsa_verifier.verify_response(&rsa_jws, REQUEST_HASH),
        EvidenceVerdict::Pass
    );

    // An RSA token cannot be verified with an ES256-only JWKS snapshot.
    let rsa_only_wrong_alg = jwks_verifier(Arc::new(
        StaticJwks::new().with_p256_key("rsa-1", key_pair().1),
    ));
    assert!(is_fail(
        &rsa_only_wrong_alg.verify_response(&rsa_jws, REQUEST_HASH)
    ));
}

#[test]
fn rate_limited_refresh_does_not_serve_expired_snapshot() {
    let (_key_a, pub_a) = key_pair();
    let harness = JwksHarness::new(Ok(GoogleKeySet::new().with_p256_key("kid-a", pub_a)));
    // Short TTL (10 s), long refresh cooldown (60 s).
    let jwks = harness.provider(10_000, 60_000);

    // Initial fill: fetch #1, snapshot stored at t0.
    assert_eq!(jwks.current_keys().unwrap().len(), 1);
    assert_eq!(harness.fetches(), 1);

    // A forced refresh inside the cooldown is allowed once (fetch #2) and
    // records last_refresh_ms = t0.
    assert_eq!(jwks.refresh_keys().unwrap().len(), 1);
    assert_eq!(harness.fetches(), 2);

    // Advance past the TTL but still inside the 60 s refresh cooldown.
    harness.advance(20_000);
    // The rate-limited refresh must NOT serve the expired snapshot.
    let err = jwks.refresh_keys().unwrap_err();
    assert!(err.contains("rate-limited"), "{err}");
    assert_eq!(harness.fetches(), 2);
}
