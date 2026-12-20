//! Stateful, server-authoritative verification.
//!
//! The server owns the challenge lifecycle and the policy, consumes nonces
//! exactly once, binds `audience`/`subject`/`action`/policy, re-verifies the
//! evidence it can check cryptographically, and re-evaluates the server-side
//! policy over that evidence. The client's `EvaluationResult` is advisory and
//! auditable only.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use kairotopos_core::challenge::{system_time_ms, validate_challenge};
use kairotopos_core::evidence::{
    CorroborationSource, EvidenceStatus, EvidenceVerdict, EvidenceVerifier,
};
use kairotopos_core::policy::PolicyEngine;
use kairotopos_core::signer::{Ed25519Verifier, ED25519_ALGORITHM};
use kairotopos_core::types::{
    PresenceDecision, PresenceEvidence, ProviderId, SignedPresencePayload, PAYLOAD_SCHEMA,
};
use kairotopos_core::{Error, Result};

use crate::policy_registry::PolicyRegistry;
use crate::store::ChallengeStore;

/// What the relying party's endpoint asserts about this verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyContext {
    /// The audience the challenge must have been issued for (anti cross-RP).
    pub expected_audience: String,
    /// The subject (device/account) that must have produced the payload.
    pub subject: String,
    /// The action the challenge must have been issued for.
    pub action: String,
}

/// Authoritative outcome of a server-side verification.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerVerificationResult {
    pub valid: bool,
    pub decision: PresenceDecision,
    pub confidence: f64,
    pub reason: Option<String>,
    /// Per-provider evidence hook outcome (empty before the evidence step).
    pub evidence_status: Vec<EvidenceStatus>,
}

/// Resolves a subject's Ed25519 public key.
///
/// P0-2 will make this attestation-backed; for now it is an operator-maintained
/// mapping.
pub trait KeyRegistry: Send + Sync {
    fn public_key(&self, subject: &str) -> Result<Option<[u8; 32]>>;
}

/// A fixed public key for a single subject (tests / single-tenant MVP).
#[derive(Debug, Clone)]
pub struct SingleKeyRegistry {
    subject: String,
    public_key: [u8; 32],
}

impl SingleKeyRegistry {
    pub fn new(subject: impl Into<String>, public_key: [u8; 32]) -> Self {
        Self {
            subject: subject.into(),
            public_key,
        }
    }
}

impl KeyRegistry for SingleKeyRegistry {
    fn public_key(&self, subject: &str) -> Result<Option<[u8; 32]>> {
        Ok((subject == self.subject).then_some(self.public_key))
    }
}

/// A multi-subject registry backed by a map (tests / multi-tenant).
#[derive(Debug, Clone, Default)]
pub struct MapKeyRegistry {
    keys: HashMap<String, [u8; 32]>,
}

impl MapKeyRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(mut self, subject: impl Into<String>, key: [u8; 32]) -> Self {
        self.keys.insert(subject.into(), key);
        self
    }
}

impl KeyRegistry for MapKeyRegistry {
    fn public_key(&self, subject: &str) -> Result<Option<[u8; 32]>> {
        Ok(self.keys.get(subject).copied())
    }
}

/// The stateful, server-authoritative verifier.
pub struct ServerVerifier {
    store: Arc<dyn ChallengeStore>,
    keys: Arc<dyn KeyRegistry>,
    policies: PolicyRegistry,
    evidence_verifiers: HashMap<ProviderId, Arc<dyn EvidenceVerifier>>,
    corroboration_sources: Vec<Arc<dyn CorroborationSource>>,
    engine: PolicyEngine,
    max_clock_skew_ms: u64,
    allow_degraded: bool,
    /// Whether unverifiable client hints (providers without a registered hook)
    /// may contribute their client-asserted confidence. Off by default: the
    /// server zeroes their confidence, so they cannot satisfy a policy alone.
    allow_unverified_hints: bool,
    now_ms: Option<u64>,
}

impl ServerVerifier {
    pub fn new(
        store: Arc<dyn ChallengeStore>,
        keys: Arc<dyn KeyRegistry>,
        policies: PolicyRegistry,
    ) -> Self {
        Self {
            store,
            keys,
            policies,
            evidence_verifiers: HashMap::new(),
            corroboration_sources: Vec::new(),
            engine: PolicyEngine::new(),
            max_clock_skew_ms: 0,
            allow_degraded: false,
            allow_unverified_hints: false,
            now_ms: None,
        }
    }

    /// Register a server-side evidence re-verification hook for a provider id.
    ///
    /// The hook map is empty by default, so every unregistered provider is
    /// [`EvidenceVerdict::NotApplicable`] and — because unverified client hints
    /// are not authoritative — its confidence is zeroed unless
    /// [`Self::with_allow_unverified_hints`] opts in. Register a hook for every
    /// provider whose evidence the server can re-check cryptographically.
    pub fn with_evidence_verifier(mut self, verifier: Arc<dyn EvidenceVerifier>) -> Self {
        self.evidence_verifiers
            .insert(verifier.provider_id(), verifier);
        self
    }

    /// Register a server-side corroboration source (e.g. CAMARA DLV). Its
    /// evidence is injected between re-verification and re-evaluation with the
    /// server-computed confidence — it is never treated as an unverified client
    /// hint.
    pub fn with_corroboration_source(mut self, source: Arc<dyn CorroborationSource>) -> Self {
        self.corroboration_sources.push(source);
        self
    }

    /// Extra tolerance added to every expiry check, in milliseconds.
    pub fn with_max_clock_skew_ms(mut self, value: u64) -> Self {
        self.max_clock_skew_ms = value;
        self
    }

    /// Opt in to accepting degraded verifications (off by default).
    pub fn with_allow_degraded(mut self, value: bool) -> Self {
        self.allow_degraded = value;
        self
    }

    /// Opt in to letting unverified client hints (no hook) keep their
    /// client-asserted confidence. Off by default for fail-closed behavior.
    pub fn with_allow_unverified_hints(mut self, value: bool) -> Self {
        self.allow_unverified_hints = value;
        self
    }

    /// Override the current time for deterministic tests.
    pub fn with_now_ms(mut self, value: u64) -> Self {
        self.now_ms = Some(value);
        self
    }

    fn now(&self) -> Result<u64> {
        match self.now_ms {
            Some(ms) => Ok(ms),
            None => system_time_ms(),
        }
    }

    /// Run the full 12-step server-authoritative verification.
    ///
    /// Any `Err` must be treated as a rejection, like a
    /// [`ServerVerificationResult { valid: false, .. }`].
    pub fn verify(
        &self,
        envelope: &SignedPresencePayload,
        ctx: &VerifyContext,
    ) -> Result<ServerVerificationResult> {
        let now = self.now()?;

        // 1. Signature — before any state mutation, so a garbage signature
        //    cannot burn a nonce.
        if envelope.algorithm != ED25519_ALGORITHM {
            return Ok(rejected(format!(
                "unsupported algorithm: {}",
                envelope.algorithm
            )));
        }
        let Some(public_key) = self.keys.public_key(&ctx.subject)? else {
            return Ok(rejected(format!("unknown subject: {}", ctx.subject)));
        };
        let verifier = Ed25519Verifier::from_public(&public_key)
            .map_err(|e| Error::Verification(e.to_string()))?;
        if !verifier.verify_payload(envelope)? {
            return Ok(rejected("signature verification failed".to_string()));
        }

        let payload = &envelope.payload;

        // 2. Schema.
        if payload.schema != PAYLOAD_SCHEMA {
            return Ok(rejected(format!("unsupported schema: {}", payload.schema)));
        }

        // 3. Challenge lookup (self-minted or foreign challenge ⇒ reject).
        let Some(record) = self.store.get(&payload.challenge.id)? else {
            return Ok(rejected(
                "unknown challenge (not issued by this server)".to_string(),
            ));
        };

        // 3b. The payload must echo exactly the challenge that was issued. The
        //     client (who owns the signing key) could otherwise swap nonce /
        //     issued_at / expires_at / audience / geo / metadata to bypass the
        //     TTL, the geofence, or the cross-RP binding.
        if payload.challenge != record.challenge {
            return Ok(rejected("challenge mismatch".to_string()));
        }

        // 4. Nonce consume (atomic single-use). From here on the challenge is
        //    burned even if a later step fails (single-use semantics).
        if !self.store.consume(&payload.challenge.id)? {
            return Ok(rejected("replay: challenge already consumed".to_string()));
        }

        // 5. Freshness, checked against the *stored* challenge (authoritative),
        //    not the payload's copy.
        if let Err(e) = validate_challenge(&record.challenge, now) {
            return Ok(rejected(format!("invalid challenge: {e}")));
        }
        if now > payload.expires_at.saturating_add(self.max_clock_skew_ms) {
            return Ok(rejected("payload expired".to_string()));
        }
        if now > record.expires_at.saturating_add(self.max_clock_skew_ms) {
            return Ok(rejected("challenge expired".to_string()));
        }

        // 6. Audience binding (anti cross-RP replay), against the stored value.
        if record.challenge.audience.as_deref() != Some(ctx.expected_audience.as_str()) {
            return Ok(rejected("audience mismatch".to_string()));
        }

        // 7. Subject / action binding.
        if record.subject != ctx.subject {
            return Ok(rejected("subject mismatch".to_string()));
        }
        if record.action != ctx.action {
            return Ok(rejected("action mismatch".to_string()));
        }

        // 8. Policy binding: allowlist + hash (anti policy swap).
        let Some(server_policy) = self.policies.get(&record.policy_id) else {
            return Ok(rejected(format!(
                "policy not in allowlist: {}",
                record.policy_id
            )));
        };
        let Some(registered_hash) = self.policies.hash(&record.policy_id) else {
            return Ok(rejected(format!(
                "policy hash unavailable for {}",
                record.policy_id
            )));
        };
        if registered_hash != record.policy_hash {
            return Ok(rejected(
                "policy hash mismatch (policy was swapped)".to_string(),
            ));
        }

        // 9. Evidence re-verification. `Pass` admits the evidence with its
        //    provider-computed confidence. `Fail` drops it and records the
        //    reason. `NotApplicable` (no hook) is admitted with its confidence
        //    zeroed unless `allow_unverified_hints` opts in — an unverified
        //    client hint must never be the basis of an accept on its own.
        let mut evidence_status = Vec::new();
        let mut evidence: HashMap<ProviderId, PresenceEvidence> = HashMap::new();
        let mut errors: HashMap<ProviderId, String> = HashMap::new();
        let mut seen: HashSet<ProviderId> = HashSet::new();
        for contribution in &payload.result.contributions {
            let Some(item) = &contribution.evidence else {
                continue;
            };
            if !seen.insert(item.provider_id.clone()) {
                return Ok(rejected(format!(
                    "duplicate evidence for provider_id '{}'",
                    item.provider_id
                )));
            }
            let verdict = match self.evidence_verifiers.get(&item.provider_id) {
                Some(hook) => hook.verify_with_payload(item, &payload.challenge, payload),
                None => EvidenceVerdict::NotApplicable,
            };
            match &verdict {
                EvidenceVerdict::Pass => {
                    evidence.insert(item.provider_id.clone(), item.clone());
                }
                EvidenceVerdict::NotApplicable => {
                    if self.allow_unverified_hints {
                        evidence.insert(item.provider_id.clone(), item.clone());
                    } else {
                        let mut zeroed = item.clone();
                        zeroed.confidence = 0.0;
                        evidence.insert(item.provider_id.clone(), zeroed);
                    }
                }
                EvidenceVerdict::Fail(reason) => {
                    errors.insert(
                        item.provider_id.clone(),
                        format!("evidence re-verification failed: {reason}"),
                    );
                }
            }
            evidence_status.push(EvidenceStatus {
                provider_id: item.provider_id.clone(),
                verdict,
            });
        }

        // 9b. Server-side corroboration: query independent network data and
        //     insert it with its server-computed confidence. It is not a client
        //     hint, so it is never zeroed. A source failure leaves the factor
        //     absent (fail-closed: a policy that requires it will fail).
        for source in &self.corroboration_sources {
            match source.collect(
                &ctx.subject,
                &ctx.action,
                &ctx.expected_audience,
                &payload.challenge,
            ) {
                Ok(Some(corroboration)) => {
                    evidence.insert(corroboration.provider_id.clone(), corroboration);
                }
                Ok(None) => {}
                Err(_) => {}
            }
        }

        // 10. Server policy re-evaluation (authoritative). Missing providers
        //     carry their hook-failure reason in `skipped_reason`.
        let result = self.engine.evaluate_with_errors(
            server_policy,
            &evidence,
            &errors,
            payload.result.degraded,
        );

        // 11. Degraded handling. Degradation can be client-reported
        //     (`payload.result.degraded`) or server-detected (a policy-referenced
        //     provider missing from the re-verified evidence map).
        let missing_provider = result
            .contributions
            .iter()
            .any(|contribution| contribution.evidence.is_none());
        let degraded = payload.result.degraded || missing_provider;
        if degraded && !self.allow_degraded {
            return Ok(ServerVerificationResult {
                valid: false,
                decision: PresenceDecision::Rejected,
                confidence: result.confidence,
                reason: Some("degraded verification is not allowed".to_string()),
                evidence_status,
            });
        }

        // 12. Decision check — the server's decision is authoritative; the
        //     client's `payload.result.decision` is never consulted.
        if result.decision != PresenceDecision::Accepted {
            return Ok(ServerVerificationResult {
                valid: false,
                decision: result.decision,
                confidence: result.confidence,
                reason: Some("server policy rejected".to_string()),
                evidence_status,
            });
        }

        Ok(ServerVerificationResult {
            valid: true,
            decision: result.decision,
            confidence: result.confidence,
            reason: None,
            evidence_status,
        })
    }
}

fn rejected(reason: String) -> ServerVerificationResult {
    ServerVerificationResult {
        valid: false,
        decision: PresenceDecision::Rejected,
        confidence: 0.0,
        reason: Some(reason),
        evidence_status: Vec::new(),
    }
}
