use std::sync::{Arc, Mutex};

use kairotopos_core::challenge::{ChallengeBuilder, ALLOWED_CLOCK_SKEW_MS};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, PresenceProvider};
use kairotopos_core::types::{EvidenceKind, PresenceChallenge, PresenceEvidence};
use kairotopos_core::{Error, Result};
use kairotopos_provider_nfc::{
    challenge_hmac_response, NfcPresenceProvider, NfcProviderConfig, NfcSource, NfcTag,
};

const NOW_MS: u64 = 1_000_000;
const UID: [u8; 7] = [0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6];
const OTHER_UID: [u8; 7] = [0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
const HMAC_KEY: &[u8] = b"test-hmac-key-0123456789abcdef";

fn uid() -> Vec<u8> {
    UID.to_vec()
}

fn challenge() -> PresenceChallenge {
    ChallengeBuilder::new().now_ms(NOW_MS).build().unwrap()
}

fn ndef_containing(nonce: &str) -> Option<Vec<u8>> {
    Some(format!("kairotopos:nfc:v1:{nonce}").into_bytes())
}

fn tag_with(uid: &[u8], nonce: &str, counter: u32) -> NfcTag {
    NfcTag {
        uid: uid.to_vec(),
        ndef_payload: ndef_containing(nonce),
        hmac_message: None,
        read_counter: Some(counter),
        read_at_ms: NOW_MS,
    }
}

fn tag(nonce: &str) -> NfcTag {
    tag_with(&UID, nonce, 1)
}

fn trusted_config() -> NfcProviderConfig {
    NfcProviderConfig {
        trusted_uids: vec![uid()],
        ..NfcProviderConfig::default()
    }
}

fn raw_str<'a>(evidence: &'a PresenceEvidence, key: &str) -> Option<&'a str> {
    evidence.raw.as_ref()?.get(key)?.as_str()
}

fn raw_u64(evidence: &PresenceEvidence, key: &str) -> Option<u64> {
    evidence.raw.as_ref()?.get(key)?.as_u64()
}

fn raw_bool(evidence: &PresenceEvidence, key: &str) -> Option<bool> {
    evidence.raw.as_ref()?.get(key)?.as_bool()
}

fn assert_rejected(evidence: &PresenceEvidence, reason: &str, replay: bool) {
    assert_eq!(evidence.provider_id, "nfc");
    assert_eq!(evidence.kind, EvidenceKind::Nfc);
    assert_eq!(evidence.confidence, 0.0);
    assert_eq!(
        raw_str(evidence, "rejection_reason"),
        Some(reason),
        "unexpected rejection reason (raw: {:?})",
        evidence.raw
    );
    if replay {
        let anti_spoof = evidence
            .anti_spoof
            .as_ref()
            .expect("replay rejection must carry anti-spoof signals");
        assert_eq!(anti_spoof.replay_detected, Some(true));
    } else {
        assert!(
            evidence.anti_spoof.is_none(),
            "non-replay rejection must not set anti-spoof flags: {:?}",
            evidence.anti_spoof
        );
    }
}

/// Configurable mock of the native NFC stack.
struct MockNfcSource {
    tag: Mutex<Option<NfcTag>>,
    hmac_reply: Mutex<Option<Vec<u8>>>,
    hmac_calls: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    availability: Mutex<AvailabilityReport>,
    permissions: Mutex<PermissionReport>,
}

impl MockNfcSource {
    fn new(tag: NfcTag) -> Self {
        Self {
            tag: Mutex::new(Some(tag)),
            hmac_reply: Mutex::new(None),
            hmac_calls: Mutex::new(Vec::new()),
            availability: Mutex::new(AvailabilityReport::available()),
            permissions: Mutex::new(PermissionReport::granted()),
        }
    }

    fn set_tag(&self, tag: NfcTag) {
        *self.tag.lock().unwrap() = Some(tag);
    }

    fn clear_tag(&self) {
        *self.tag.lock().unwrap() = None;
    }

    fn set_hmac_reply(&self, reply: Vec<u8>) {
        *self.hmac_reply.lock().unwrap() = Some(reply);
    }

    fn set_availability(&self, report: AvailabilityReport) {
        *self.availability.lock().unwrap() = report;
    }

    fn set_permissions(&self, report: PermissionReport) {
        *self.permissions.lock().unwrap() = report;
    }

    fn hmac_calls(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.hmac_calls.lock().unwrap().clone()
    }
}

impl NfcSource for MockNfcSource {
    fn check_availability(&self) -> AvailabilityReport {
        self.availability.lock().unwrap().clone()
    }

    fn request_permissions(&self) -> PermissionReport {
        self.permissions.lock().unwrap().clone()
    }

    fn read_tag(&self) -> Result<NfcTag> {
        self.tag
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| Error::Provider("nfc".to_string(), "no tag presented".to_string()))
    }

    fn read_challenge_hmac(&self, uid: Vec<u8>, challenge: Vec<u8>) -> Result<Vec<u8>> {
        self.hmac_calls.lock().unwrap().push((uid, challenge));
        self.hmac_reply
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| Error::Provider("nfc".to_string(), "hmac read failed".to_string()))
    }
}

fn build_provider(source: &Arc<MockNfcSource>, config: NfcProviderConfig) -> NfcPresenceProvider {
    NfcPresenceProvider::new(source.clone())
        .with_config(config)
        .with_now_ms(NOW_MS)
}

fn default_provider(source: &Arc<MockNfcSource>) -> NfcPresenceProvider {
    build_provider(source, trusted_config())
}

fn tagged_provider(nonce: &str) -> (Arc<MockNfcSource>, NfcPresenceProvider) {
    let source = Arc::new(MockNfcSource::new(tag(nonce)));
    let provider = default_provider(&source);
    (source, provider)
}

// ---------------------------------------------------------------------------
// Happy path and NDEF nonce binding
// ---------------------------------------------------------------------------

#[test]
fn accepts_trusted_uid_with_matching_ndef_nonce() {
    let challenge = challenge();
    let (source, provider) = tagged_provider(&challenge.nonce);

    let evidence = provider.verify(&challenge).unwrap();

    assert_eq!(evidence.provider_id, "nfc");
    assert_eq!(evidence.kind, EvidenceKind::Nfc);
    assert_eq!(evidence.challenge_id, challenge.id);
    assert_eq!(evidence.nonce, challenge.nonce);
    assert_eq!(evidence.collected_at, NOW_MS);
    assert!((evidence.confidence - 0.95).abs() < 1e-12);
    assert!(evidence.anti_spoof.is_none());

    assert_eq!(raw_str(&evidence, "uid_hex"), Some("04a1b2c3d4e5f6"));
    assert_eq!(raw_u64(&evidence, "read_counter"), Some(1));
    assert_eq!(raw_u64(&evidence, "read_at_ms"), Some(NOW_MS));
    assert_eq!(raw_u64(&evidence, "read_age_ms"), Some(0));
    assert_eq!(raw_bool(&evidence, "ndef_payload_present"), Some(true));
    assert_eq!(raw_bool(&evidence, "ndef_nonce_required"), Some(true));
    assert_eq!(raw_bool(&evidence, "ndef_nonce_matched"), Some(true));
    assert_eq!(raw_bool(&evidence, "hmac_message_present"), Some(false));
    assert_eq!(raw_bool(&evidence, "hmac_keyed_check"), Some(false));
    assert_eq!(raw_bool(&evidence, "hmac_verified"), None);
    assert_eq!(raw_str(&evidence, "rejection_reason"), None);

    assert_eq!(provider.last_accepted_counter(&uid()), Some(1));
    assert!(source.hmac_calls().is_empty());
}

#[test]
fn accepts_nonce_anywhere_in_ndef_payload() {
    let challenge = challenge();
    let offsets = [
        ("", ""),
        ("prefix-", "-suffix"),
        ("urn:nfc:ext:kairotopos:", ""),
        ("record-header-bytes", ""),
    ];
    for (prefix, suffix) in offsets {
        let mut t = tag(&challenge.nonce);
        t.ndef_payload = Some(format!("{prefix}{}{suffix}", challenge.nonce).into_bytes());
        let source = Arc::new(MockNfcSource::new(t));
        let provider = default_provider(&source);
        let evidence = provider.verify(&challenge).unwrap();
        assert!(
            evidence.confidence > 0.0,
            "nonce with prefix {prefix:?} should be accepted"
        );
    }
}

#[test]
fn rejects_wrong_ndef_nonce() {
    let challenge = challenge();
    // The payload echoes a stale, different nonce (a replayed NDEF payload).
    let (source, provider) = tagged_provider("some-other-nonce-value");

    let evidence = provider.verify(&challenge).unwrap();

    assert_rejected(&evidence, "ndef_nonce_mismatch", true);
    assert_eq!(raw_bool(&evidence, "ndef_payload_present"), Some(true));
    assert_eq!(provider.last_accepted_counter(&uid()), None);
    assert!(source.hmac_calls().is_empty());
}

#[test]
fn rejects_missing_ndef_payload_when_nonce_required() {
    let challenge = challenge();
    let mut t = tag(&challenge.nonce);
    t.ndef_payload = None;
    let source = Arc::new(MockNfcSource::new(t));
    let provider = default_provider(&source);

    let evidence = provider.verify(&challenge).unwrap();

    assert_rejected(&evidence, "missing_ndef_payload", true);
    assert_eq!(raw_bool(&evidence, "ndef_payload_present"), Some(false));
}

#[test]
fn ndef_nonce_binding_can_be_disabled_explicitly() {
    let challenge = challenge();
    let mut t = tag(&challenge.nonce);
    t.ndef_payload = None;
    let source = Arc::new(MockNfcSource::new(t));
    let config = NfcProviderConfig {
        require_ndef_nonce: false,
        ..trusted_config()
    };
    let provider = build_provider(&source, config);

    let evidence = provider.verify(&challenge).unwrap();

    assert!(evidence.confidence > 0.0);
    assert_eq!(raw_bool(&evidence, "ndef_nonce_required"), Some(false));
    assert_eq!(raw_bool(&evidence, "ndef_nonce_matched"), None);
    assert_eq!(raw_bool(&evidence, "ndef_payload_present"), Some(false));
}

#[test]
fn rejects_short_challenge_nonce_when_binding_required() {
    let mut challenge = challenge();
    challenge.nonce = "short".to_string();
    // The payload trivially contains the short nonce; it must still be rejected.
    let source = Arc::new(MockNfcSource::new(tag("short")));
    let provider = default_provider(&source);

    let evidence = provider.verify(&challenge).unwrap();

    assert_rejected(&evidence, "challenge_nonce_too_short", false);
    assert_eq!(provider.last_accepted_counter(&uid()), None);
}

#[test]
fn rejects_empty_challenge_nonce() {
    let mut challenge = challenge();
    challenge.nonce = String::new();
    let source = Arc::new(MockNfcSource::new(tag("")));
    let provider = default_provider(&source);

    let evidence = provider.verify(&challenge).unwrap();

    assert_rejected(&evidence, "empty_challenge_nonce", false);
}

// ---------------------------------------------------------------------------
// Trust anchor
// ---------------------------------------------------------------------------

#[test]
fn rejects_untrusted_uid() {
    let challenge = challenge();
    let source = Arc::new(MockNfcSource::new(tag_with(
        &OTHER_UID,
        &challenge.nonce,
        1,
    )));
    let provider = default_provider(&source);

    let evidence = provider.verify(&challenge).unwrap();

    assert_rejected(&evidence, "untrusted_uid", false);
    assert_eq!(raw_str(&evidence, "uid_hex"), Some("04112233445566"));
    assert_eq!(provider.last_accepted_counter(&OTHER_UID), None);
    assert!(source.hmac_calls().is_empty());
}

#[test]
fn empty_trusted_list_rejects_every_tag() {
    let challenge = challenge();
    let source = Arc::new(MockNfcSource::new(tag(&challenge.nonce)));
    let config = NfcProviderConfig::default();
    assert!(config.trusted_uids.is_empty());
    assert!(config.validate().is_ok());
    let provider = build_provider(&source, config);

    let evidence = provider.verify(&challenge).unwrap();

    assert_rejected(&evidence, "untrusted_uid", false);
    assert_eq!(provider.last_accepted_counter(&uid()), None);
}

#[test]
fn rejects_empty_uid_even_if_config_lists_one() {
    let challenge = challenge();
    let mut t = tag(&challenge.nonce);
    t.uid = Vec::new();
    let source = Arc::new(MockNfcSource::new(t));
    let config = NfcProviderConfig {
        trusted_uids: vec![Vec::new(), uid()],
        ..NfcProviderConfig::default()
    };
    let provider = build_provider(&source, config);

    let evidence = provider.verify(&challenge).unwrap();

    // Structural sanity runs before trust matching, and `sanitized()` drops the
    // empty trust entry as a second line of defence.
    assert_rejected(&evidence, "empty_uid", false);
    assert_eq!(raw_str(&evidence, "uid_hex"), Some(""));
}

// ---------------------------------------------------------------------------
// Freshness
// ---------------------------------------------------------------------------

#[test]
fn rejects_stale_read() {
    let challenge = challenge();
    let mut stale = tag(&challenge.nonce);
    stale.read_at_ms = NOW_MS - NfcProviderConfig::default().max_read_age_ms - 1;
    let source = Arc::new(MockNfcSource::new(stale));
    let provider = default_provider(&source);

    let evidence = provider.verify(&challenge).unwrap();

    assert_rejected(&evidence, "stale_read", true);
    assert_eq!(raw_u64(&evidence, "read_age_ms"), Some(10_001));
    assert_eq!(provider.last_accepted_counter(&uid()), None);
}

#[test]
fn accepts_read_at_max_age_boundary_and_rejects_one_ms_later() {
    let config = NfcProviderConfig {
        max_read_age_ms: 500,
        ..trusted_config()
    };

    let first = challenge();
    let mut on_boundary = tag(&first.nonce);
    on_boundary.read_at_ms = NOW_MS - 500;
    let source = Arc::new(MockNfcSource::new(on_boundary));
    let provider = build_provider(&source, config.clone());
    let evidence = provider.verify(&first).unwrap();
    assert!(evidence.confidence > 0.0);
    assert_eq!(raw_u64(&evidence, "read_age_ms"), Some(500));

    let second = challenge();
    let mut stale = tag(&second.nonce);
    stale.read_at_ms = NOW_MS - 501;
    source.set_tag(stale);
    // Fresh provider so the counter watermark cannot interfere.
    let provider = build_provider(&source, config);
    let evidence = provider.verify(&second).unwrap();
    assert_rejected(&evidence, "stale_read", true);
    assert_eq!(raw_u64(&evidence, "read_age_ms"), Some(501));
}

#[test]
fn rejects_read_from_the_future_beyond_clock_skew() {
    let challenge = challenge();
    let mut future = tag(&challenge.nonce);
    future.read_at_ms = NOW_MS + ALLOWED_CLOCK_SKEW_MS + 1;
    let source = Arc::new(MockNfcSource::new(future));
    let provider = default_provider(&source);

    let evidence = provider.verify(&challenge).unwrap();

    assert_rejected(&evidence, "read_in_future", true);
    assert_eq!(provider.last_accepted_counter(&uid()), None);
}

#[test]
fn tolerates_read_timestamp_within_clock_skew() {
    let challenge = challenge();
    let mut ahead = tag(&challenge.nonce);
    ahead.read_at_ms = NOW_MS + ALLOWED_CLOCK_SKEW_MS;
    let source = Arc::new(MockNfcSource::new(ahead));
    let provider = default_provider(&source);

    let evidence = provider.verify(&challenge).unwrap();

    assert!(evidence.confidence > 0.0);
    assert_eq!(raw_u64(&evidence, "read_age_ms"), Some(0));
}

// ---------------------------------------------------------------------------
// NTAG 424 DNA read counter anti-replay
// ---------------------------------------------------------------------------

#[test]
fn rejects_missing_read_counter() {
    let challenge = challenge();
    let mut t = tag(&challenge.nonce);
    t.read_counter = None;
    let source = Arc::new(MockNfcSource::new(t));
    let provider = default_provider(&source);

    let evidence = provider.verify(&challenge).unwrap();

    assert_rejected(&evidence, "missing_read_counter", true);
    assert_eq!(raw_u64(&evidence, "read_counter"), None);
    assert_eq!(provider.last_accepted_counter(&uid()), None);
}

#[test]
fn rejects_replayed_read_counter() {
    let challenge = challenge();
    let (source, provider) = tagged_provider(&challenge.nonce);

    let first = provider.verify(&challenge).unwrap();
    assert!(first.confidence > 0.0);

    // The exact same tag read presented again carries the same counter.
    let evidence = provider.verify(&challenge).unwrap();

    assert_rejected(&evidence, "read_counter_replayed", true);
    assert_eq!(raw_u64(&evidence, "read_counter"), Some(1));
    assert_eq!(provider.last_accepted_counter(&uid()), Some(1));
    assert!(source.hmac_calls().is_empty());
}

#[test]
fn accepts_strictly_increasing_read_counter() {
    let first = challenge();
    let (source, provider) = tagged_provider(&first.nonce);
    assert!(provider.verify(&first).unwrap().confidence > 0.0);

    let second = challenge();
    source.set_tag(tag_with(&UID, &second.nonce, 2));
    let evidence = provider.verify(&second).unwrap();

    assert!(evidence.confidence > 0.0);
    assert_eq!(raw_u64(&evidence, "read_counter"), Some(2));
    assert_eq!(provider.last_accepted_counter(&uid()), Some(2));
}

#[test]
fn rejects_lower_read_counter() {
    let first = challenge();
    let source = Arc::new(MockNfcSource::new(tag_with(&UID, &first.nonce, 5)));
    let provider = default_provider(&source);
    assert!(provider.verify(&first).unwrap().confidence > 0.0);

    let second = challenge();
    source.set_tag(tag_with(&UID, &second.nonce, 4));
    let evidence = provider.verify(&second).unwrap();

    assert_rejected(&evidence, "read_counter_replayed", true);
    assert_eq!(provider.last_accepted_counter(&uid()), Some(5));
}

#[test]
fn read_counter_watermark_is_tracked_per_uid() {
    let first = challenge();
    let source = Arc::new(MockNfcSource::new(tag(&first.nonce)));
    let config = NfcProviderConfig {
        trusted_uids: vec![uid(), OTHER_UID.to_vec()],
        ..NfcProviderConfig::default()
    };
    let provider = build_provider(&source, config);
    assert!(provider.verify(&first).unwrap().confidence > 0.0);

    // Another enrolled tag may start its own counter at the same value.
    let second = challenge();
    source.set_tag(tag_with(&OTHER_UID, &second.nonce, 1));
    assert!(provider.verify(&second).unwrap().confidence > 0.0);
    assert_eq!(provider.last_accepted_counter(&uid()), Some(1));
    assert_eq!(provider.last_accepted_counter(&OTHER_UID), Some(1));

    // The first tag's watermark is unaffected by the second tag's reads.
    let third = challenge();
    source.set_tag(tag_with(&UID, &third.nonce, 0));
    let evidence = provider.verify(&third).unwrap();
    assert_rejected(&evidence, "read_counter_replayed", true);
}

#[test]
fn rejected_tap_does_not_advance_counter_watermark() {
    let challenge = challenge();
    let mut bad = tag_with(&UID, "wrong-nonce-value", 7);
    bad.read_counter = Some(7);
    let source = Arc::new(MockNfcSource::new(bad));
    let provider = default_provider(&source);
    assert_rejected(
        &provider.verify(&challenge).unwrap(),
        "ndef_nonce_mismatch",
        true,
    );
    assert_eq!(provider.last_accepted_counter(&uid()), None);

    // A failed (possibly attacker-supplied) read must not push the watermark
    // forward and lock out the genuine tag at the same counter.
    source.set_tag(tag_with(&UID, &challenge.nonce, 7));
    assert!(provider.verify(&challenge).unwrap().confidence > 0.0);
    assert_eq!(provider.last_accepted_counter(&uid()), Some(7));
}

#[test]
fn seeded_watermark_rejects_replay_across_provider_instances() {
    let first = challenge();
    let source = Arc::new(MockNfcSource::new(tag_with(&UID, &first.nonce, 10)));

    // A restarted process restores the last accepted counter from storage.
    let seeded = default_provider(&source).with_last_accepted_counter(uid(), 10);
    assert_eq!(seeded.last_accepted_counter(&uid()), Some(10));
    assert_rejected(
        &seeded.verify(&first).unwrap(),
        "read_counter_replayed",
        true,
    );

    // A higher counter is accepted and becomes the new watermark.
    let next = challenge();
    source.set_tag(tag_with(&UID, &next.nonce, 11));
    let seeded = default_provider(&source).with_last_accepted_counter(uid(), 10);
    assert!(seeded.verify(&next).unwrap().confidence > 0.0);
    assert_eq!(seeded.last_accepted_counter(&uid()), Some(11));

    // Seeding a lower value never lowers an existing watermark.
    let lowered = default_provider(&source)
        .with_last_accepted_counter(uid(), 20)
        .with_last_accepted_counter(uid(), 10);
    assert_eq!(lowered.last_accepted_counter(&uid()), Some(20));
    assert_rejected(
        &lowered.verify(&next).unwrap(),
        "read_counter_replayed",
        true,
    );
}

// ---------------------------------------------------------------------------
// Optional keyed custom-HMAC check (provider-level HMAC-SHA256, not NTAG AES-CMAC SDM)
// ---------------------------------------------------------------------------

#[test]
fn accepts_valid_keyed_challenge_hmac_response() {
    let challenge = challenge();
    let (source, provider) = tagged_provider(&challenge.nonce);
    source.set_hmac_reply(challenge_hmac_response(
        HMAC_KEY,
        &uid(),
        challenge.nonce.as_bytes(),
    ));
    let provider = provider.with_hmac_key(HMAC_KEY.to_vec());

    let evidence = provider.verify(&challenge).unwrap();

    assert!((evidence.confidence - 0.95).abs() < 1e-12);
    assert_eq!(raw_bool(&evidence, "hmac_keyed_check"), Some(true));
    assert_eq!(raw_bool(&evidence, "hmac_verified"), Some(true));
    let calls = source.hmac_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, uid());
    assert_eq!(calls[0].1, challenge.nonce.as_bytes().to_vec());
}

#[test]
fn rejects_keyed_challenge_hmac_response_bound_to_wrong_uid_or_key() {
    let challenge = challenge();
    let wrong_responses = [
        // Correct UID and nonce, but produced under a different key.
        challenge_hmac_response(b"another-hmac-key", &uid(), challenge.nonce.as_bytes()),
        // Correct key, but bound to the wrong UID.
        challenge_hmac_response(HMAC_KEY, &OTHER_UID, challenge.nonce.as_bytes()),
        // Correct key, but bound to a different challenge nonce.
        challenge_hmac_response(HMAC_KEY, &uid(), b"a-different-challenge-nonce"),
        // Empty / truncated response.
        Vec::new(),
    ];

    for (index, response) in wrong_responses.into_iter().enumerate() {
        let source = Arc::new(MockNfcSource::new(tag(&challenge.nonce)));
        source.set_hmac_reply(response);
        let provider = default_provider(&source).with_hmac_key(HMAC_KEY.to_vec());
        let evidence = provider.verify(&challenge).unwrap();
        assert_rejected(&evidence, "hmac_mismatch", true);
        assert_eq!(
            provider.last_accepted_counter(&uid()),
            None,
            "case {index}: failed HMAC check must not advance the counter"
        );
        assert_eq!(source.hmac_calls().len(), 1, "case {index}");
    }
}

#[test]
fn unkeyed_hmac_message_is_informational_only() {
    let challenge = challenge();
    let mut t = tag(&challenge.nonce);
    t.hmac_message = Some(b"unverified hmac material".to_vec());
    let source = Arc::new(MockNfcSource::new(t));
    let provider = default_provider(&source);

    let evidence = provider.verify(&challenge).unwrap();

    // Without a key the HMAC field is never read or cryptographically trusted;
    // the tap is accepted on UID + nonce + counter alone. Confidence comes from
    // those checks, not from the unverified HMAC bytes.
    assert!(evidence.confidence > 0.0);
    assert_eq!(raw_bool(&evidence, "hmac_message_present"), Some(true));
    assert_eq!(raw_bool(&evidence, "hmac_keyed_check"), Some(false));
    assert_eq!(raw_bool(&evidence, "hmac_verified"), None);
    assert!(source.hmac_calls().is_empty());
}

#[test]
fn empty_hmac_key_disables_keyed_check() {
    let challenge = challenge();
    let (source, provider) = tagged_provider(&challenge.nonce);
    let provider = provider.with_hmac_key(Vec::new());

    let evidence = provider.verify(&challenge).unwrap();

    assert!(evidence.confidence > 0.0);
    assert_eq!(raw_bool(&evidence, "hmac_keyed_check"), Some(false));
    assert!(source.hmac_calls().is_empty());
}

#[test]
fn challenge_hmac_response_binds_uid_key_and_challenge() {
    let challenge = challenge();
    let valid = challenge_hmac_response(HMAC_KEY, &uid(), challenge.nonce.as_bytes());

    assert_eq!(valid.len(), 32);
    assert_eq!(
        valid,
        challenge_hmac_response(HMAC_KEY, &uid(), challenge.nonce.as_bytes())
    );
    assert_ne!(
        valid,
        challenge_hmac_response(b"another-hmac-key", &uid(), challenge.nonce.as_bytes())
    );
    assert_ne!(
        valid,
        challenge_hmac_response(HMAC_KEY, &OTHER_UID, challenge.nonce.as_bytes())
    );
    assert_ne!(
        valid,
        challenge_hmac_response(HMAC_KEY, &uid(), b"a-different-challenge-nonce")
    );
    // Different key lengths are fine, but an empty key is not used by the
    // provider; the helper still computes a deterministic HMAC for any key.
    assert_ne!(
        challenge_hmac_response(&[], &uid(), challenge.nonce.as_bytes()),
        valid
    );
}

// ---------------------------------------------------------------------------
// Error handling, sensor delegation, and configuration
// ---------------------------------------------------------------------------

#[test]
fn read_tag_error_propagates() {
    let source = Arc::new(MockNfcSource::new(tag("unused")));
    source.clear_tag();
    let provider = default_provider(&source);

    let error = provider.verify(&challenge()).unwrap_err();

    assert!(matches!(error, Error::Provider(id, _) if id == "nfc"));
}

#[test]
fn read_challenge_hmac_error_propagates_when_keyed_check_enabled() {
    let challenge = challenge();
    let (source, provider) = tagged_provider(&challenge.nonce);
    // No HMAC reply configured: the source fails operationally.
    let provider = provider.with_hmac_key(HMAC_KEY.to_vec());

    let error = provider.verify(&challenge).unwrap_err();

    assert!(matches!(error, Error::Provider(id, _) if id == "nfc"));
    let calls = source.hmac_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, uid());
    assert_eq!(calls[0].1, challenge.nonce.as_bytes().to_vec());
    // The counter must not be committed for an inconclusive read.
    assert_eq!(provider.last_accepted_counter(&uid()), None);
}

#[test]
fn id_and_sensor_reports_delegate_to_source() {
    let source = Arc::new(MockNfcSource::new(tag("unused")));
    let unavailable = AvailabilityReport::unavailable("NFC is disabled");
    source.set_availability(unavailable.clone());
    let denied = PermissionReport {
        granted: false,
        missing: vec!["nfc".to_string()],
        permanently_denied: true,
    };
    source.set_permissions(denied.clone());
    let provider = default_provider(&source);

    assert_eq!(provider.id(), "nfc");
    assert_eq!(provider.check_availability(), unavailable);
    assert_eq!(provider.request_permissions(), denied);
}

#[test]
fn default_config_is_valid_and_fail_closed() {
    let config = NfcProviderConfig::default();

    assert!(config.validate().is_ok());
    assert!(config.trusted_uids.is_empty());
    assert_eq!(config.base_confidence, 0.95);
    assert_eq!(config.max_read_age_ms, 10_000);
    assert!(config.require_ndef_nonce);
}

#[test]
fn validate_rejects_invalid_config() {
    let nan = NfcProviderConfig {
        base_confidence: f64::NAN,
        ..NfcProviderConfig::default()
    };
    assert!(nan.validate().is_err());

    let infinite = NfcProviderConfig {
        base_confidence: f64::INFINITY,
        ..NfcProviderConfig::default()
    };
    assert!(infinite.validate().is_err());

    let high = NfcProviderConfig {
        base_confidence: 1.5,
        ..NfcProviderConfig::default()
    };
    assert!(high.validate().is_err());

    let negative = NfcProviderConfig {
        base_confidence: -0.1,
        ..NfcProviderConfig::default()
    };
    assert!(negative.validate().is_err());

    let empty_entry = NfcProviderConfig {
        trusted_uids: vec![uid(), Vec::new()],
        ..NfcProviderConfig::default()
    };
    assert!(empty_entry.validate().is_err());
}

#[test]
fn sanitized_config_clamps_confidence_and_drops_empty_uids() {
    let config = NfcProviderConfig {
        trusted_uids: vec![uid(), Vec::new()],
        base_confidence: f64::NAN,
        max_read_age_ms: 250,
        require_ndef_nonce: false,
    };
    let sanitized = config.sanitized();
    assert_eq!(sanitized.trusted_uids, vec![uid()]);
    assert_eq!(sanitized.base_confidence, 0.95);
    assert_eq!(sanitized.max_read_age_ms, 250);
    assert!(!sanitized.require_ndef_nonce);

    let clamped_high = NfcProviderConfig {
        base_confidence: 2.0,
        ..NfcProviderConfig::default()
    }
    .sanitized();
    assert_eq!(clamped_high.base_confidence, 1.0);

    let clamped_low = NfcProviderConfig {
        base_confidence: -1.0,
        ..NfcProviderConfig::default()
    }
    .sanitized();
    assert_eq!(clamped_low.base_confidence, 0.0);
}

#[test]
fn provider_sanitizes_invalid_confidence_on_construction() {
    let challenge = challenge();

    let source = Arc::new(MockNfcSource::new(tag(&challenge.nonce)));
    let config = NfcProviderConfig {
        base_confidence: f64::NAN,
        ..trusted_config()
    };
    let provider = build_provider(&source, config);
    let evidence = provider.verify(&challenge).unwrap();
    assert!(evidence.confidence.is_finite());
    assert!((evidence.confidence - 0.95).abs() < 1e-12);

    let source = Arc::new(MockNfcSource::new(tag(&challenge.nonce)));
    let config = NfcProviderConfig {
        base_confidence: 7.5,
        ..trusted_config()
    };
    let provider = build_provider(&source, config);
    assert_eq!(provider.verify(&challenge).unwrap().confidence, 1.0);
}
