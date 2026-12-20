//! Runnable end-to-end quickstart for Kairotopos.
//!
//! Run it with `cargo run -p kairotopos-examples`. The crate uses only mock,
//! native-free inputs and a deterministic clock, so it works on every platform
//! without GPS hardware, network access or OS permission prompts:
//!
//! 1. the server registers a policy, issues a single-use challenge and builds a
//!    [`ServerVerifier`];
//! 2. the client collects GNSS evidence inside the challenge's geofence with
//!    [`GnssPresenceProvider`], evaluates the policy with [`PresenceVerifier`]
//!    and signs the resulting payload with Ed25519;
//! 3. the server verifies the envelope and accepts it;
//! 4. replay, a tampered payload/signature and below-threshold evidence are
//!    each rejected.
//!
//! See `docs/QUICKSTART.md` for the step-by-step walkthrough, the expected
//! output and the production caveats. [`run`] returns a [`QuickstartReport`]
//! with every outcome so tests can assert on them.

use std::sync::Arc;

use kairotopos_core::evidence::{EvidenceVerdict, EvidenceVerifier};
use kairotopos_core::policy::{policy_hash, Policy, Rule};
use kairotopos_core::provider::{AvailabilityReport, PermissionReport, ProviderRegistry};
use kairotopos_core::signer::Ed25519Signer;
use kairotopos_core::types::{
    EvaluationResult, EvidenceKind, GeoHint, GeoPoint, PresenceChallenge, PresenceEvidence,
    ProviderId,
};
use kairotopos_core::verifier::PresenceVerifier;
use kairotopos_core::{Error, Result};
use kairotopos_provider_gnss::{GnssFix, GnssPresenceProvider, GnssSource};
use kairotopos_verifier::{
    ChallengeIssuer, ChallengeStore, InMemoryChallengeStore, PolicyRegistry,
    ServerVerificationResult, ServerVerifier, SingleKeyRegistry, VerifyContext,
    POLICY_ID_METADATA_KEY,
};

/// Deterministic wall-clock instant used for every `now_ms` in the quickstart
/// (2027-01-15T08:00:00Z). A real deployment omits the `with_now_ms` /
/// `now_ms` overrides so the crates read the system clock.
pub const NOW_MS: u64 = 1_800_000_000_000;

/// Relying party the challenge is bound to (anti cross-RP replay).
pub const AUDIENCE: &str = "kiosk-7";
/// Account / device that must prove presence.
pub const SUBJECT: &str = "alice";
/// Action being authorized.
pub const ACTION: &str = "enter";

/// Venue centre that the demo geofence is drawn around (Zurich, CH).
pub const VENUE_LATITUDE: f64 = 47.3769;
/// Venue longitude.
pub const VENUE_LONGITUDE: f64 = 8.5417;
/// Radius of the demo geofence, in metres.
pub const GEOFENCE_RADIUS_M: f64 = 75.0;
/// Lifetime of the issued challenge, in milliseconds.
pub const CHALLENGE_TTL_MS: u64 = 60_000;
/// Accept threshold of the GNSS-only demo policy.
///
/// The GNSS provider defaults to a `0.45` confidence ceiling and a clean fix
/// here scores `0.405`. The threshold is lowered to `0.35` so that a single
/// factor can demonstrate the accept path; production policies should fuse
/// GNSS with a stronger modality or a server-side corroboration source.
pub const DEMO_THRESHOLD: f64 = 0.35;
/// Confidence of the clean 5 m-accuracy, 8-satellite fix (`0.45 * (1 - 5/50)`).
pub const CLEAN_FIX_CONFIDENCE: f64 = 0.405;
/// Confidence of the low-accuracy 45 m fix (`0.45 * (1 - 45/50)`), below the
/// demo threshold.
pub const LOW_ACCURACY_CONFIDENCE: f64 = 0.045;

/// Everything the quickstart observed, returned so callers and tests can assert
/// on the happy path and on every rejection path.
#[derive(Debug)]
pub struct QuickstartReport {
    /// Canonical SHA-256 hash of the registered policy (binds the challenge).
    pub policy_hash: [u8; 32],
    /// What the client's `PresenceVerifier` concluded (advisory).
    pub client_accepted: EvaluationResult,
    /// Server verdict for the valid envelope: `Accepted`.
    pub accepted: ServerVerificationResult,
    /// Server verdict for the same envelope sent a second time: replay.
    pub replay: ServerVerificationResult,
    /// Server verdict after mutating the payload following signing.
    pub tampered_payload: ServerVerificationResult,
    /// Server verdict after flipping a character of the signature.
    pub tampered_signature: ServerVerificationResult,
    /// Server verdict for the untouched envelope after the two tampered tries.
    pub retry_after_tamper: ServerVerificationResult,
    /// Client verdict for a genuine but low-accuracy fix: below threshold.
    pub client_rejected: EvaluationResult,
    /// Server verdict for that validly signed, below-threshold payload.
    pub server_rejected: ServerVerificationResult,
}

/// The GNSS-only policy used by the quickstart.
pub fn demo_policy() -> Policy {
    Policy {
        id: "kiosk-enter".to_string(),
        rule: Rule::provider("gnss"),
        threshold: Some(DEMO_THRESHOLD),
        fallbacks: Vec::new(),
        min_contributors: Some(1),
        privacy_profile: None,
        require_distance_bounded: false,
    }
}

/// The geofence attached to the challenge and enforced by the GNSS provider.
pub fn demo_geofence() -> GeoHint {
    GeoHint {
        center: Some(GeoPoint {
            latitude: VENUE_LATITUDE,
            longitude: VENUE_LONGITUDE,
        }),
        radius_meters: Some(GEOFENCE_RADIUS_M),
        polygon: None,
    }
}

/// Deterministic, in-process [`GnssSource`]: no GPS hardware, no OS permission
/// prompts and no network calls are involved.
#[derive(Debug, Clone)]
pub struct MockGnssSource {
    /// The single fix this source reports.
    pub fix: GnssFix,
}

impl MockGnssSource {
    /// A clean fix inside the geofence: 8 satellites, 5 m accuracy, not mocked.
    pub fn inside_geofence() -> Self {
        Self { fix: demo_fix(5.0) }
    }

    /// A genuine, non-mocked fix inside the geofence, but with only 45 m
    /// accuracy. It passes the provider's quality gates and still lands below
    /// the policy threshold.
    pub fn low_accuracy() -> Self {
        Self {
            fix: demo_fix(45.0),
        }
    }

    /// A fix the OS reports as mocked. The provider zeroes its confidence and
    /// flags `mock_location_detected`; the demo evidence hook refuses it.
    pub fn mocked() -> Self {
        let mut source = Self::inside_geofence();
        source.fix.is_mocked = true;
        source
    }
}

fn demo_fix(horizontal_accuracy_m: f64) -> GnssFix {
    GnssFix {
        latitude: 47.376_95,
        longitude: 8.541_75,
        altitude_m: Some(408.0),
        horizontal_accuracy_m,
        speed_mps: Some(0.0),
        bearing_deg: None,
        utc_time_ms: NOW_MS,
        satellites_used: 8,
        is_mocked: false,
        osnma_authenticated: Some(true),
        constellation_count: Some(4),
        mean_cn0_dbhz: Some(42.0),
    }
}

impl GnssSource for MockGnssSource {
    fn check_availability(&self) -> AvailabilityReport {
        AvailabilityReport::available()
    }

    fn request_permissions(&self) -> PermissionReport {
        PermissionReport::granted()
    }

    fn current_fix(&self) -> Result<GnssFix> {
        Ok(self.fix.clone())
    }

    fn recent_fixes(&self, _window_ms: u64) -> Vec<GnssFix> {
        // Only one static fix exists, so there is no trajectory for the
        // provider's velocity-anomaly gate to analyse.
        vec![self.fix.clone()]
    }
}

/// The server-side evidence hook the quickstart registers for `gnss`.
///
/// GNSS coordinates are self-asserted, so the workspace ships no cryptographic
/// `gnss` hook. This demo hook re-checks only what the server can check without
/// trusting the coordinates: the evidence is GNSS evidence, is bound to the
/// issued challenge (id + nonce), was collected inside the challenge window,
/// carries a finite confidence in `[0, 1]`, and was not flagged as mocked. It
/// still admits the client-computed confidence, so it is **not** a substitute
/// for a hardware-attested or independently corroborated source — see
/// "What this demo does not prove" in `docs/QUICKSTART.md`.
#[derive(Debug, Default)]
pub struct DemoGnssEvidenceVerifier;

impl EvidenceVerifier for DemoGnssEvidenceVerifier {
    fn provider_id(&self) -> ProviderId {
        "gnss".to_string()
    }

    fn verify(
        &self,
        evidence: &PresenceEvidence,
        challenge: &PresenceChallenge,
    ) -> EvidenceVerdict {
        if evidence.kind != EvidenceKind::Gnss {
            return EvidenceVerdict::Fail(format!("unexpected evidence kind: {:?}", evidence.kind));
        }
        if evidence.challenge_id != challenge.id || evidence.nonce != challenge.nonce {
            return EvidenceVerdict::Fail("evidence is not bound to this challenge".to_string());
        }
        if evidence.collected_at < challenge.issued_at
            || evidence.collected_at > challenge.expires_at
        {
            return EvidenceVerdict::Fail(
                "evidence was collected outside the challenge window".to_string(),
            );
        }
        if !evidence.confidence.is_finite() || !(0.0..=1.0).contains(&evidence.confidence) {
            return EvidenceVerdict::Fail("evidence confidence is outside [0, 1]".to_string());
        }
        let mocked = evidence
            .anti_spoof
            .as_ref()
            .and_then(|signals| signals.mock_location_detected)
            .unwrap_or(false);
        if mocked {
            return EvidenceVerdict::Fail("the provider flagged this fix as mocked".to_string());
        }
        EvidenceVerdict::Pass
    }
}

/// Server-side state for the demo: one registered policy, an in-memory challenge
/// store, an issuer and the authoritative verifier.
struct DemoServer {
    policy: Policy,
    policy_hash: [u8; 32],
    store: Arc<InMemoryChallengeStore>,
    issuer: ChallengeIssuer,
    verifier: ServerVerifier,
}

impl DemoServer {
    fn start(signer: &Ed25519Signer) -> Result<Self> {
        let policy = demo_policy();
        let policy_hash = policy_hash(&policy)?;

        // Only policies registered here can be issued or evaluated.
        let mut policies = PolicyRegistry::new();
        policies.register(policy.clone());

        // Demo-only: an in-memory, single-process store. Production deployments
        // need a shared, durable ChallengeStore with atomic compare-and-set
        // `consume` semantics.
        let store = Arc::new(InMemoryChallengeStore::new());
        let issuer = ChallengeIssuer::new(store.clone()).with_now_ms(NOW_MS);

        // Demo-only static key mapping. Production key registries are backed by
        // enrolment / hardware attestation.
        let keys = Arc::new(SingleKeyRegistry::new(SUBJECT, signer.public_key_bytes()));

        let verifier = ServerVerifier::new(store.clone(), keys, policies)
            .with_evidence_verifier(Arc::new(DemoGnssEvidenceVerifier))
            .with_now_ms(NOW_MS);

        Ok(Self {
            policy,
            policy_hash,
            store,
            issuer,
            verifier,
        })
    }

    /// Ask the issuer for a fresh challenge bound to the demo policy, the
    /// geofence, the subject, the action and the audience.
    fn issue(&self) -> Result<PresenceChallenge> {
        self.issuer.issue(
            SUBJECT,
            ACTION,
            &self.policy.id,
            self.policy_hash,
            AUDIENCE,
            Some(demo_geofence()),
            Some(CHALLENGE_TTL_MS),
        )
    }
}

fn verify_context() -> VerifyContext {
    VerifyContext {
        expected_audience: AUDIENCE.to_string(),
        subject: SUBJECT.to_string(),
        action: ACTION.to_string(),
    }
}

/// Build a client-side [`PresenceVerifier`] with one GNSS provider backed by a
/// scripted source, injecting the same deterministic clock.
fn client_with(source: MockGnssSource) -> PresenceVerifier {
    let mut registry = ProviderRegistry::new();
    registry.register(GnssPresenceProvider::new(Arc::new(source)).with_now_ms(NOW_MS));
    PresenceVerifier::new(registry)
}

/// Flip the first base64url character of a signature to a different valid
/// character, keeping its length (and therefore its decoded byte length) intact.
fn tamper_signature(signature: &str) -> String {
    let mut chars: Vec<char> = signature.chars().collect();
    if let Some(first) = chars.first_mut() {
        *first = if *first == 'A' { 'B' } else { 'A' };
    }
    chars.into_iter().collect()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn print_field(label: &str, value: impl std::fmt::Display) {
    println!("    {label:<18}: {value}");
}

fn print_fix(fix: &GnssFix) {
    print_field(
        "fix",
        format!(
            "({:.6}, {:.6}), accuracy {:.0} m, {} satellites, mocked={}",
            fix.latitude,
            fix.longitude,
            fix.horizontal_accuracy_m,
            fix.satellites_used,
            fix.is_mocked
        ),
    );
}

fn print_server_result(result: &ServerVerificationResult) {
    print_field("valid", result.valid);
    print_field("decision", format!("{:?}", result.decision));
    print_field("confidence", format!("{:.3}", result.confidence));
    let evidence = if result.evidence_status.is_empty() {
        "none".to_string()
    } else {
        result
            .evidence_status
            .iter()
            .map(|status| format!("{}={:?}", status.provider_id, status.verdict))
            .collect::<Vec<_>>()
            .join(", ")
    };
    print_field("evidence", evidence);
    print_field("reason", result.reason.as_deref().unwrap_or("-"));
}

fn heading(step: &str, title: &str) {
    println!();
    println!("[{step}] {title}");
}

/// Run the full quickstart, print every step and return the outcomes.
///
/// Challenge ids, nonces and signatures are freshly random on each run; every
/// timestamp is pinned to [`NOW_MS`], so all time-dependent values are
/// deterministic.
pub fn run() -> Result<QuickstartReport> {
    println!("Kairotopos quickstart: proof of presence, end to end");
    println!("deterministic clock now_ms = {NOW_MS}");

    // -- 1. Server setup -----------------------------------------------------
    heading(
        "1",
        "Server: register the policy and build the authoritative verifier",
    );
    let signer = Ed25519Signer::generate(None);
    let server = DemoServer::start(&signer)?;
    print_field(
        "policy",
        format!(
            "{} (gnss only, threshold {:.2}, min_contributors 1)",
            server.policy.id, DEMO_THRESHOLD
        ),
    );
    print_field("policy hash", hex(&server.policy_hash));
    print_field("evidence hook", "gnss -> DemoGnssEvidenceVerifier");
    print_field(
        "key registry",
        format!("Ed25519 public key enrolled for subject '{SUBJECT}'"),
    );
    print_field(
        "verifier",
        "allow_degraded=false, allow_unverified_hints=false",
    );

    // -- 2. Issue a challenge ------------------------------------------------
    heading(
        "2",
        "Server: issue a single-use challenge and store the server-side record",
    );
    let challenge = server.issue()?;
    let record = server.store.get(&challenge.id)?.ok_or_else(|| {
        Error::Verification("the issued challenge was not found in the store".to_string())
    })?;
    print_field("challenge id", &challenge.id);
    print_field("nonce", &challenge.nonce);
    print_field("audience", challenge.audience.as_deref().unwrap_or("-"));
    print_field(
        "geofence",
        format!(
            "centre ({VENUE_LATITUDE:.6}, {VENUE_LONGITUDE:.6}), radius {GEOFENCE_RADIUS_M:.0} m"
        ),
    );
    print_field("issued_at", challenge.issued_at);
    print_field("expires_at", challenge.expires_at);
    print_field(
        "stored record",
        format!(
            "subject={} action={} policy={} consumed={}",
            record.subject, record.action, record.policy_id, record.consumed
        ),
    );
    let advertised = challenge
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get(POLICY_ID_METADATA_KEY))
        .and_then(|value| value.as_str());
    if advertised != Some(server.policy.id.as_str()) {
        return Err(Error::Verification(format!(
            "challenge advertised policy {advertised:?}, expected {:?}",
            server.policy.id
        )));
    }
    print_field(
        "policy_id metadata",
        format!("{advertised:?} -> the client runs that policy"),
    );

    // -- 3. Client evidence and policy evaluation ----------------------------
    heading(
        "3",
        "Client: collect GNSS evidence inside the geofence and evaluate the policy",
    );
    let source = MockGnssSource::inside_geofence();
    print_fix(&source.fix);
    let client = client_with(source);
    let payload = client.verify(&server.policy, &challenge, NOW_MS, None)?;
    let client_accepted = payload.result.clone();
    print_field("provider", "gnss (available; permissions granted)");
    print_field(
        "confidence",
        format!(
            "{:.3} (threshold {:.2})",
            client_accepted.confidence, client_accepted.threshold
        ),
    );
    print_field("decision", format!("{:?}", client_accepted.decision));
    print_field("reason", &client_accepted.reason);

    // -- 4. Sign the payload --------------------------------------------------
    heading("4", "Client: sign the canonical payload with Ed25519");
    let envelope = signer.sign_payload(&payload)?;
    let signature_prefix: String = envelope.signature.chars().take(12).collect();
    print_field("schema", &envelope.payload.schema);
    print_field(
        "algorithm",
        format!("{} over RFC 8785 JCS canonical JSON", envelope.algorithm),
    );
    print_field(
        "signature",
        format!(
            "{signature_prefix}... ({} base64url chars)",
            envelope.signature.chars().count()
        ),
    );
    print_field("payload expires_at", envelope.payload.expires_at);

    // -- 5. Server verifies ---------------------------------------------------
    heading(
        "5",
        "Server: verify the signed envelope (signature, challenge, nonce, bindings, evidence, policy)",
    );
    let accepted = server.verifier.verify(&envelope, &verify_context())?;
    print_server_result(&accepted);
    println!(
        "    -> accepted: the server re-evaluated its own policy; the client result was advisory"
    );

    // -- 6. Replay ------------------------------------------------------------
    heading("6", "Negative path: replay the exact same envelope");
    let replay = server.verifier.verify(&envelope, &verify_context())?;
    print_server_result(&replay);
    println!("    -> the challenge nonce is single-use, so the second use is rejected as a replay");

    // -- 7. Tampering ---------------------------------------------------------
    heading(
        "7",
        "Negative path: tampered payload and tampered signature (fresh challenge)",
    );
    let challenge = server.issue()?;
    print_field("fresh challenge", &challenge.id);
    let payload = client.verify(&server.policy, &challenge, NOW_MS, None)?;
    let envelope = signer.sign_payload(&payload)?;

    let mut tampered_payload = envelope.clone();
    let original_confidence = tampered_payload.payload.result.confidence;
    tampered_payload.payload.result.confidence = 1.0;
    println!(
        "    a) payload mutated after signing: result.confidence {original_confidence:.3} -> 1.000"
    );
    let tampered_payload_result = server
        .verifier
        .verify(&tampered_payload, &verify_context())?;
    print_server_result(&tampered_payload_result);

    let mut tampered_signature = envelope.clone();
    tampered_signature.signature = tamper_signature(&tampered_signature.signature);
    println!("    b) first base64url character of envelope.signature flipped");
    let tampered_signature_result = server
        .verifier
        .verify(&tampered_signature, &verify_context())?;
    print_server_result(&tampered_signature_result);

    println!("    c) original envelope, same challenge");
    let retry_after_tamper = server.verifier.verify(&envelope, &verify_context())?;
    print_server_result(&retry_after_tamper);
    println!(
        "    -> bad signatures are rejected before the nonce is consumed, so (c) still succeeds"
    );

    // -- 8. Policy rejection ---------------------------------------------------
    heading(
        "8",
        "Negative path: evidence below the policy threshold (fresh challenge)",
    );
    let challenge = server.issue()?;
    print_field("fresh challenge", &challenge.id);
    let low_source = MockGnssSource::low_accuracy();
    print_fix(&low_source.fix);
    let low_client = client_with(low_source);
    let payload = low_client.verify(&server.policy, &challenge, NOW_MS, None)?;
    let client_rejected = payload.result.clone();
    print_field(
        "client result",
        format!(
            "{:?} at confidence {:.3} (threshold {:.2})",
            client_rejected.decision, client_rejected.confidence, client_rejected.threshold
        ),
    );
    print_field("client reason", &client_rejected.reason);
    let envelope = signer.sign_payload(&payload)?;
    let server_rejected = server.verifier.verify(&envelope, &verify_context())?;
    print_server_result(&server_rejected);
    println!(
        "    -> the signature is valid, but a valid signature cannot make a failing policy pass"
    );

    println!();
    println!(
        "Quickstart complete: accepted on the happy path; replay, tampering and below-threshold evidence were rejected."
    );

    Ok(QuickstartReport {
        policy_hash: server.policy_hash,
        client_accepted,
        accepted,
        replay,
        tampered_payload: tampered_payload_result,
        tampered_signature: tampered_signature_result,
        retry_after_tamper,
        client_rejected,
        server_rejected,
    })
}
