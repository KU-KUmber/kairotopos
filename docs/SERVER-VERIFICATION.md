# Server-Authoritative Verification (P0-1) — Design

Design for the stateful, server-authoritative verification layer that closes
the gap described in [`docs/RESEARCH.md` §7](./RESEARCH.md#7-prioritised-action-list)
(**P0-1**) and §6.2. Today the server verifies *who signed* and *that the client
said `Accepted`* — nothing more. This document specifies a server that owns the
challenge lifecycle and the policy, consumes nonces exactly once, binds
`audience`/`subject`/`action`/policy, and re-evaluates evidence it has itself
re-verified.

Companion docs: [`ARCHITECTURE.md`](../ARCHITECTURE.md) (domain model, fail-closed
rules), [`docs/ZK-LOCATION.md`](./ZK-LOCATION.md) + the implemented
`ZkLocationVerifier` ([`crates/provider-zk-location/src/verifier.rs`](../crates/provider-zk-location/src/verifier.rs)),
[`docs/RESEARCH.md`](./RESEARCH.md). Reference code being extended:
[`crates/verifier/src/lib.rs`](../crates/verifier/src/lib.rs),
[`crates/core/src/{policy,challenge,signer,provider}.rs`](../crates/core/src/policy.rs).

> **Status note.** `PresencePayloadVerifier` is stateless and self-referential:
> it checks algorithm, signature, schema, `validate_challenge`, expiry, and
> `decision == Accepted` (`crates/verifier/src/lib.rs:61-128`). It never checks
> that the challenge was *issued by this server*, is *unused*, or matches the
> expected `audience`, and it trusts the device-computed `result.decision`. This
> design is **additive**: it introduces new types and a new `ServerVerifier`
> without changing the existing `PresencePayloadVerifier` public API (§5).

---

## 1. Trust model

The **server is authoritative**; the device is untrusted. The client's
`EvaluationResult` (decision + confidence) is *advisory and auditable only* —
the server recomputes it. The server:

1. **Issues** every challenge and **stores** it before sending it out. A payload
   whose `challenge.id` is not in the store is a self-minted challenge → reject.
2. **Consumes** the nonce exactly once, atomically. A second use is a replay →
   reject (even if the signature is valid and the challenge unexpired).
3. **Binds** the challenge to `audience`, `subject`, `action`, and a
   `policy_id`/`policy_hash`, so a captured payload cannot be replayed to
   another relying party, another account, or under a weaker policy.
4. **Re-verifies** the evidence it can check cryptographically (§3) and
   **re-evaluates** the server-side policy over that evidence with
   `PolicyEngine` (§4). The client's `result.decision` is never taken at face
   value.
5. **Fails closed** on `degraded` by default (§4.4).

Server-side state per challenge (`ChallengeRecord`):

```rust
pub struct ChallengeRecord {
    pub challenge: PresenceChallenge, // id, nonce, issued_at, expires_at, audience, geo, metadata
    pub subject: String,              // who must prove presence (device/account id)
    pub action: String,               // the action being authorized
    pub policy_id: String,            // server-chosen policy (allowlisted)
    pub policy_hash: [u8; 32],        // hash of the canonical policy (anti-swap)
    pub consumed: bool,               // single-use flag
    pub issued_at: TimestampMs,
    pub expires_at: TimestampMs,
}
```

`subject`/`action` are **server-side** and do not live in `PresenceChallenge`
(that struct stays unchanged); they are recorded when the challenge is issued
and compared at verify time against what the relying party's endpoint supplies.
The client learns which policy to run via `challenge.metadata["policy_id"]`
(and, optionally, the serialized policy), set at issue time.

---

## 2. API

### 2.1 `ChallengeStore` (trait + in-memory impl)

```rust
pub trait ChallengeStore: Send + Sync {
    /// Persist a freshly issued challenge. Fails if the id already exists.
    fn insert(&self, record: ChallengeRecord) -> Result<()>;
    /// Look up a challenge by id (unknown id ⇒ None, not an error).
    fn get(&self, challenge_id: &str) -> Result<Option<ChallengeRecord>>;
    /// Atomically mark a challenge consumed.
    /// Ok(true)  = this call performed the consume,
    /// Ok(false) = already consumed (replay),
    /// Err(_)    = store failure (fail closed upstream).
    fn consume(&self, challenge_id: &str) -> Result<bool>;
    /// Remove records past `expires_at`; returns how many were removed.
    fn prune_expired(&self, now_ms: u64) -> usize;
}

pub struct InMemoryChallengeStore { /* Mutex<HashMap<String, ChallengeRecord>> */ }
```

`consume` is a compare-and-set under the store's lock: it reads the record,
and only if `consumed == false` sets it to `true` and returns `Ok(true)`. This
is the replay/race primitive (see the concurrency test in §6).

### 2.2 `ChallengeIssuer`

```rust
pub struct ChallengeIssuer {
    store: Arc<dyn ChallengeStore>,
    now_ms: Option<u64>,
}

impl ChallengeIssuer {
    /// Build + store a fresh single-use challenge; returns it for the client.
    pub fn issue(&self, subject: &str, action: &str,
                 policy_id: &str, policy_hash: [u8; 32],
                 audience: &str, geo: Option<GeoHint>,
                 ttl_ms: Option<u64>) -> Result<PresenceChallenge>;
}
```

`issue` uses `ChallengeBuilder` (with `audience`), embeds `policy_id` into
`challenge.metadata`, computes `expires_at`, inserts the `ChallengeRecord` with
`consumed: false`, and returns the challenge.

### 2.3 `ServerVerifier` and the full verify flow

```rust
pub struct VerifyContext {
    pub expected_audience: String,
    pub subject: String,
    pub action: String,
}

pub struct ServerVerificationResult {
    pub valid: bool,
    pub decision: PresenceDecision,
    pub confidence: f64,
    pub reason: Option<String>,
    pub evidence_status: Vec<EvidenceStatus>, // per-provider hook outcome
}

pub struct ServerVerifier {
    store: Arc<dyn ChallengeStore>,
    keys: Arc<dyn KeyRegistry>,                 // subject/key_id → Ed25519 public key
    policies: PolicyRegistry,                   // policy_id → Policy (allowlist)
    evidence_verifiers: HashMap<ProviderId, Arc<dyn EvidenceVerifier>>,
    engine: PolicyEngine,
    max_clock_skew_ms: u64,
    allow_degraded: bool,                        // default false
    now_ms: Option<u64>,
}

impl ServerVerifier {
    pub fn verify(&self, envelope: &SignedPresencePayload,
                  ctx: &VerifyContext) -> Result<ServerVerificationResult>;
}
```

**Order of operations (fail-closed; the first failure short-circuits):**

1. **Signature** — resolve the subject's public key via `keys`, then
   `Ed25519Verifier::verify_payload` (already strict,
   [`crates/core/src/signer.rs`](../crates/core/src/signer.rs)). This happens
   *before* any state mutation so a garbage signature cannot burn a nonce.
2. **Schema** — `payload.schema == PAYLOAD_SCHEMA`.
3. **Challenge lookup** — `store.get(payload.challenge.id)`; `None` ⇒
   "unknown challenge" (self-minted or from another server).
4. **Nonce consume (atomic)** — `store.consume(id)`; `Ok(false)` ⇒ "replay".
   From here on the challenge is burned even if a later step fails (single-use
   semantics), which is the correct fail-closed behavior.
5. **Freshness** — `validate_challenge(&payload.challenge, now)` plus payload
   `expires_at` and challenge `expires_at`, each with `max_clock_skew_ms`
   (reuse the constants in [`crates/core/src/challenge.rs`](../crates/core/src/challenge.rs)).
6. **Audience binding** — `payload.challenge.audience == ctx.expected_audience`
   (rejects cross-RP replay).
7. **Subject / action binding** — `record.subject == ctx.subject` and
   `record.action == ctx.action`.
8. **Policy binding** — `record.policy_id` must be in the `PolicyRegistry`
   allowlist; `record.policy_hash` must equal the registry policy's hash; the
   client's `payload.result.policy_id` is compared for audit only.
9. **Evidence re-verification** — for each contribution with `evidence: Some`,
   run the registered `EvidenceVerifier` for that provider (§3). Any `Fail`
   invalidates that evidence.
10. **Server policy re-evaluation** — rebuild the evidence map
    `HashMap<ProviderId, PresenceEvidence>` from
    `payload.result.contributions` (those whose hook passed) and call
    `PolicyEngine::evaluate(server_policy, evidence, degraded)`.
11. **Degraded handling** — if `payload.result.degraded` is true (or the server
    detects a required provider is missing) and `!allow_degraded`, reject.
12. **Decision check** — `server_decision == Accepted`. The client's
    `payload.result.decision` is **not** consulted.

**KeyRegistry** (minimal, P0-2 will make this attestation-backed):

```rust
pub trait KeyRegistry: Send + Sync {
    fn public_key(&self, subject: &str) -> Result<Option<[u8; 32]>>;
}
// SingleKeyRegistry — a fixed key for one subject (tests / single-tenant MVP).
```

---

## 3. Server-side evidence re-verification hooks

### 3.1 The hook contract

Defined in `kairotopos-core` (it only references core types), so provider crates
can implement it **without** a dependency cycle and `kairotopos-verifier`
consumes it generically without pulling heavy provider deps:

```rust
// core/src/evidence.rs (new)
pub enum EvidenceVerdict {
    Pass,
    Fail(String),        // reason
    NotApplicable,       // no hook needed for this provider
}

pub trait EvidenceVerifier: Send + Sync {
    fn provider_id(&self) -> ProviderId;
    fn verify(&self, evidence: &PresenceEvidence,
              challenge: &PresenceChallenge) -> EvidenceVerdict;
}
```

A `Fail` verdict means: that provider's evidence is dropped (confidence 0) for
the server's policy evaluation. This is how the server refuses to accept
evidence it cannot check.

### 3.2 Concrete hooks (MVP + stubs)

| Provider | Hook | Status / what it does |
| --- | --- | --- |
| `zk-location` | `ZkLocationVerifier` adapter | **Wire now.** `provider-zk-location` implements `EvidenceVerifier` (delegates to [`ZkLocationVerifier::verify_evidence`](../crates/provider-zk-location/src/verifier.rs)); server re-checks the Groth16 proof against the polygon + nonce binding. This closes `RESEARCH.md` §6.16. |
| `tee-attest` | `TeeAttestEvidenceVerifier` | **Stub interface + TODO** (full App Attest / Play Integrity verification is P0-2, `L`). The hook shape and `EvidenceStatus` plumbing exist; the impl is filled later. Until then, `tee-attest` evidence yields `Fail("unverifiable")`, so it cannot satisfy a server policy. |
| `qr-dynamic` | TOTP re-check | Re-verify the TOTP token server-side **if** the evidence carries it and the server holds the shared secret. Optional; the QR flow's strength is already client-side TOTP + nonce binding. |
| `nfc` | `NfcSdmEvidenceVerifier` | **Stub + TODO** — real NTAG 424 DNA AES-CMAC (P0-6), server-side key custody. |
| `p2p-witness` | witness signature re-check | Re-verify each witness Ed25519 signature against enrolled witness keys. |

### 3.3 What is re-verifiable vs. not

- **Re-verifiable (server checks cryptographically):** ZK proofs, Ed25519/MAC
  signatures, NTAG 424 DNA SDM MACs, attestation assertions (once P0-2 lands),
  TOTP tokens.
- **Not re-verifiable (untrusted client hints — never the basis of an accept):**
  `confidence`, `liveness_score`, `cosine_similarity`, RSSI-derived distances,
  `is_mocked`, velocity/anomaly flags. These stay as `AntiSpoofSignals`/scores
  but the server policy must not rely on them alone.

**Key custody caveat:** hooks need server-side secrets/keys (ZK verifying key per
`vk_id`, NTAG key, witness public keys, TOTP secret). That is operational
state, loaded by the operator, never from the client.

---

## 4. Policy

### 4.1 `policy_id` allowlist

```rust
pub struct PolicyRegistry {
    policies: HashMap<String, Policy>,
}
impl PolicyRegistry {
    pub fn register(&mut self, policy: Policy) -> &mut Self;
    pub fn get(&self, id: &str) -> Option<&Policy>;
    pub fn hash(&self, id: &str) -> Option<[u8; 32]>; // canonical policy hash
}
```

The server only ever evaluates a policy that is **registered** (allowlisted).
`policy_hash` (SHA-256 over a deterministic policy serialization, §5.2) is
stored at issue time and checked at verify time, so neither the client nor a
later server reconfiguration can silently swap the policy under a challenge.

### 4.2 Server re-evaluation

Reuse the pure [`PolicyEngine`](../crates/core/src/policy.rs) unchanged:

```rust
let evidence: HashMap<ProviderId, PresenceEvidence> = /* rebuilt from contributions */;
let result = engine.evaluate(&server_policy, &evidence, degraded);
```

The server's `result.decision`/`confidence` are the authoritative outcome; the
payload's `result` is preserved only for auditing.

### 4.3 Client learns the policy at issue time

The `ChallengeIssuer` writes `policy_id` (and optionally the serialized policy)
into `challenge.metadata` so the client runs *exactly* the server's policy and
collects the evidence the server will later require. The `policy_hash` binding
makes a mismatched client-side policy detectable.

### 4.4 `degraded` is rejected by default

An attacker can force degradation (deny a permission → the client falls back to
a weaker provider). Therefore `allow_degraded = false` by default: any
`payload.result.degraded`, or any required provider missing from the evidence
map (surfaced via `PolicyEngine::evaluate_with_errors`), rejects. Opt-in
`allow_degraded` is an explicit per-verifier configuration, not a policy field.

---

## 5. Changes to `kairotopos-verifier` / `kairotopos-core` and compatibility

### 5.1 `kairotopos-core` (additive only)

| Change | Type | Notes |
| --- | --- | --- |
| `EvidenceVerifier`, `EvidenceVerdict`, `EvidenceStatus` | new `evidence.rs` module | small, pure contract over core types; exported from `lib.rs` |
| `#[derive(Serialize)]` on `Policy`, `Rule`, `WeightedEntry`, `ProviderRule` | derive-only | enables `policy_hash`; no behavior change |
| `policy_hash(policy) -> [u8; 32]` | new fn | SHA-256 over `serde_json::to_string(&policy)`; **must be migrated to RFC 8785 JCS with P0-3** (flag this coupling) |

No existing core type, field, or signature changes; all current tests keep
passing.

### 5.2 `kairotopos-verifier` (new modules alongside `lib.rs`)

| Module | Contents |
| --- | --- |
| `store.rs` | `ChallengeStore`, `InMemoryChallengeStore`, `ChallengeRecord` |
| `issue.rs` | `ChallengeIssuer` |
| `server.rs` | `ServerVerifier`, `VerifyContext`, `ServerVerificationResult`, `KeyRegistry` + `SingleKeyRegistry` |
| `policy_registry.rs` | `PolicyRegistry` |
| `hooks/` | ZK adapter wiring + `TeeAttestEvidenceVerifier`/`NfcSdmEvidenceVerifier`/`p2p` stubs |

Dependency note: `kairotopos-verifier` does **not** add `provider-zk-location`
as a dependency. Instead, `provider-zk-location` implements the core
`EvidenceVerifier` trait, and the **application** injects
`Arc::new(ZkLocationVerifier)` into the `ServerVerifier`'s hook map. This keeps
arkworks out of the verifier crate and avoids a cycle.

### 5.3 `provider-zk-location`

Adds `impl EvidenceVerifier for ZkLocationVerifier` (delegating to
`verify_evidence`) and a convenience `Arc<dyn EvidenceVerifier>` constructor.
No other change.

### 5.4 Backward compatibility

- `PresencePayloadVerifier` and `TotpVerifier` are **unchanged** — existing
  callers, tests, and the README example continue to work (stateless
  "signature + freshness + decision" check).
- `ServerVerifier` is **new**; adopters migrate by swapping
  `PresencePayloadVerifier::verify` for `ServerVerifier::verify`, which
  internally can reuse `PresencePayloadVerifier` for the signature/schema/freshness
  portion if desired.
- The old check remains appropriate only for offline/legacy scenarios and must
  be documented as *not* authoritative (see §6.2 doc phase).

---

## 6. Implementation plan & tests

### 6.1 Phases

| Phase | Deliverable | Gate |
| --- | --- | --- |
| **0 — store** | `ChallengeStore` + `InMemoryChallengeStore` + `ChallengeRecord` + `ChallengeIssuer` | store unit tests green |
| **1 — server verifier (no hooks)** | `ServerVerifier` with signature → lookup → consume → freshness → audience/subject/action/policy binding → server re-eval → decision; `KeyRegistry`, `PolicyRegistry` | flow tests green |
| **2 — evidence hooks** | `EvidenceVerifier` in core; wire `ZkLocationVerifier`; TEE/NFC stubs | forged/replayed ZK proof rejected server-side |
| **3 — degraded + policy-hash hardening** | `allow_degraded=false` default; `policy_hash` + `Policy` serde | degraded/policy-mismatch tests green |
| **4 — doc + (later) real hooks** | update README/`PROVIDERS.md`; real TEE attestation (P0-2) + NFC SDM (P0-6) hooks | P0-2/P0-6 |

### 6.2 Named tests

**Store / issue:**
- `insert_then_get_roundtrips`
- `insert_duplicate_id_rejected`
- `get_unknown_id_returns_none`
- `consume_returns_true_once_then_false`
- `consume_missing_id_fails_closed`
- `prune_expired_removes_only_expired`
- `consume_is_atomic_under_concurrency` (N threads, exactly one `Ok(true)`)

**Server verifier flow:**
- `rejects_unknown_challenge_not_in_store` (self-minted)
- `accepts_valid_payload_then_rejects_replay`
- `rejects_second_use_of_same_nonce`
- `rejects_tampered_signature`
- `rejects_wrong_algorithm_or_schema`
- `rejects_expired_challenge`
- `rejects_wrong_audience` (cross-RP replay)
- `rejects_wrong_subject`
- `rejects_wrong_action`
- `rejects_policy_not_in_allowlist`
- `rejects_policy_hash_mismatch`
- `rejects_when_server_policy_rejects_even_if_client_said_accepted` (the xPoint case: server is authoritative)
- `accepts_when_server_policy_accepts_and_client_agrees`
- `rejects_degraded_by_default`
- `accepts_degraded_when_allow_degraded_true`
- `rejects_missing_required_provider`
- `garbage_signature_does_not_burn_nonce` (signature fails before consume)

**Evidence hooks:**
- `accepts_zk_evidence_passing_hook`
- `rejects_zk_evidence_failing_hook` (forged proof)
- `rejects_replayed_zk_proof` (nonce rebind)
- `tee_attest_evidence_is_unverifiable_until_hook_implemented` (stub → `Fail`)
- `unknown_provider_evidence_is_not_applicable`

**Property / regression (tester):**
- nonce consumption race under load; replay of a captured (still-unexpired)
  payload; audience/subject swap; policy downgrade attempt.
