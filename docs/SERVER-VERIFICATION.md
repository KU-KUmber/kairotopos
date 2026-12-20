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
>
> **Implementation status (current).** The stateful [`ServerVerifier`](../crates/verifier/src/server.rs)
> and the 12-step flow below are implemented. Real evidence hooks exist for
> `zk-location` (`ZkLocationVerifier`), `nfc` (`SdmVerifier`), `qr-dynamic`
> (`QrTotpEvidenceVerifier`) and `p2p-witness` (`P2pWitnessEvidenceVerifier`);
> they live in the provider crates and are injected by the application (see
> §3.2 and §3.4). `tee-attest` still has a fail-closed
> `TeeAttestEvidenceVerifier` placeholder in `hooks.rs` (the real
> `AppAttestVerifier` / `PlayIntegrityVerifier` live in `kairotopos-attestation`).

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

### 3.2 Concrete hooks (implemented + remaining placeholders)

| Provider | Hook | Status / what it does |
| --- | --- | --- |
| `zk-location` | `ZkLocationVerifier` | **Wired.** `provider-zk-location` implements `EvidenceVerifier` (delegates to [`ZkLocationVerifier::verify_evidence`](../crates/provider-zk-location/src/verifier.rs)); server re-checks the Groth16 proof against the polygon + nonce binding. This closes `RESEARCH.md` §6.16. |
| `tee-attest` | `TeeAttestEvidenceVerifier` (stub in `hooks.rs`); `AppAttestVerifier` / `PlayIntegrityVerifier` in `kairotopos-attestation` | **Stub placeholder + real verifiers in the attestation crate** (P0-2). The hook shape and `EvidenceStatus` plumbing exist; the `hooks.rs` placeholder yields `Fail("unverifiable")` until the application injects a real verifier, so unwired `tee-attest` evidence cannot satisfy a server policy. |
| `qr-dynamic` | `QrTotpEvidenceVerifier` | **Implemented** in `kairotopos-provider-qr-dynamic` (re-exported at the crate root). Re-reads the scanned QR proof from `evidence.raw` (`qr_v`, `qr_challenge_id`, `qr_nonce`, `qr_totp`, `qr_issued_at`, `qr_issuer`), binds it to the challenge id/nonce, enforces scan age + freshness against `evidence.collected_at` and the verifier clock, and re-checks the TOTP at `evidence.collected_at` with the server-held shared secret. The client supplies the scan via `QrPresenceProvider::with_scanned_payload`; `challenge.metadata["qrPayload"]` remains only as a legacy path. See §3.4.1. |
| `nfc` | `SdmVerifier` in `kairotopos-provider-nfc`; `NfcSdmEvidenceVerifier` placeholder in `hooks.rs` | **Implemented in the provider crate** — real NTAG 424 DNA AES-CMAC over `UID ‖ SDM Read Counter` (P0-6), with server-side key custody via `SdmVerifier::with_key`. The `hooks.rs` stub stays as a fail-closed placeholder for deployments that have not injected `SdmVerifier`. |
| `p2p-witness` | `P2pWitnessEvidenceVerifier` | **Implemented** in `kairotopos-provider-p2p-witness` (re-exported at the crate root). Re-verifies each counted witness proof in `evidence.raw["proofs"]`: Ed25519 signature over the challenge nonce, enrolled trust list, freshness (`max_proof_age_ms`, `max_future_skew_ms`), dedupe by witness key, and quorum `threshold_k`. Client-asserted counts are ignored. See §3.4.2. |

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

### 3.4 Hook-required evidence encodings (`raw`)

The QR and P2P hooks re-verify material the client carries in
`PresenceEvidence.raw`. Those fields are **hook-required** in
[`crates/core/src/privacy.rs`](../crates/core/src/privacy.rs) (always kept in
`Minimal`; see [`docs/PRIVACY.md`](./PRIVACY.md)). Anything else the client
asserts — `confidence`, `anti_spoof`, and the P2P counters — is advisory and is
not what the hook decides on.

#### 3.4.1 `qr-dynamic`: scanned QR proof in `evidence.raw`

The QR payload is generated by the display side
([`QrPresenceProvider::create_challenge_payload`](../crates/provider-qr-dynamic/src/lib.rs))
and scanned by the prover. The prover feeds the raw JSON string to the provider
through `QrPresenceProvider::with_scanned_payload(...)`; the provider parses it
and writes the proof fields into `raw` (it also still reads the legacy
`challenge.metadata["qrPayload"]`, but that mutates the challenge and is
rejected by `ServerVerifier`'s exact-challenge check, step 3b). Nothing about
the scan is placed in the server-issued challenge: the prover must not receive
the code it is supposed to scan.

| `raw` key | JSON type | Meaning |
| --- | --- | --- |
| `qr_v` | number | QR payload schema version (currently `1`) |
| `qr_challenge_id` | string | challenge id the QR was generated for |
| `qr_nonce` | string | challenge nonce the QR was generated for |
| `qr_totp` | string | TOTP token at the QR's `issued_at` |
| `qr_issued_at` | number | QR generation time, Unix ms |
| `qr_issuer` | string (optional) | issuer label, present only when configured |

`QrTotpEvidenceVerifier` (config: `secret`, `digits`, `step_seconds`, `window`,
`max_scan_age_ms`, injectable `now_ms`) re-verifies, in order:

1. `provider_id == "qr-dynamic"`, `kind == Qr`, and `evidence.challenge_id` /
   `evidence.nonce` equal the challenge;
2. `qr_v == 1`, `qr_challenge_id` / `qr_nonce` equal the challenge (a scan of
   another challenge is a cross-challenge replay), and `qr_issuer` is a string
   when present;
3. `qr_issued_at <= evidence.collected_at`, scan age
   `collected_at - qr_issued_at <= max_scan_age_ms` (default 60 s), and
   `evidence.collected_at` within `[now - max_scan_age_ms, now + ALLOWED_CLOCK_SKEW_MS]`
   so an old scan cannot be re-dated as a fresh one;
4. the TOTP is valid for the shared secret at `evidence.collected_at`
   (`verify_totp` with the configured digits / step / window).

Any failure is `Fail(reason)`; on `Pass` the evidence's provider-computed
confidence is admitted. The TOTP secret is shared between the display and the
server and stays server-side. Note the TOTP token is **time-bound, not
challenge-bound**: the payload's `challenge_id`, `nonce` and `issued_at` are
not covered by the TOTP, so a client that already holds a currently valid token
could pair it with crafted binding fields. The re-check still rejects
recorded/old scans and records for other challenges, and requires a token valid
at the claimed scan time within the freshness window; a stronger per-challenge
binding would require deriving the TOTP key from the challenge nonce (not done
here). Physical proximity therefore still rests on the display being local and
the shared secret staying server-side.

#### 3.4.2 `p2p-witness`: counted witness proofs in `evidence.raw["proofs"]`

The client provider persists the **counted (valid) proofs** — one per distinct
trusted witness key it accepted, in acceptance order — as `raw["proofs"]`:

```json
[
  {
    "witness_device_id": "witness-a",
    "witness_public_key": "<64 lowercase hex chars: 32-byte Ed25519 key>",
    "signature": "<128 lowercase hex chars: 64-byte Ed25519 signature>",
    "t_ms": 1700000000000
  }
]
```

The signature is an Ed25519 signature over
[`witness_signing_message(witness_device_id, challenge_nonce, t_ms)`](../crates/provider-p2p-witness/src/lib.rs)
(domain-separated, length-prefixed). The provider never stores proofs that
failed classification: rejected (untrusted / stale / future / bad signature)
and duplicate proofs stay only in the counters. Decode/encode helpers are
`encode_raw_proofs` / `decode_raw_proofs`; the decoder is bounded to
`MAX_RAW_PROOFS` (256) entries so a hostile payload cannot force unbounded
signature work.

`P2pWitnessEvidenceVerifier` (config: `trusted_witnesses`, `threshold_k`,
`max_proof_age_ms`, `max_future_skew_ms`, injectable `now_ms`) re-verifies, in
order:

1. `provider_id == "p2p-witness"`, `kind == P2pWitness`, and
   `evidence.challenge_id` / `evidence.nonce` equal the challenge;
2. `raw["proofs"]` exists, decodes cleanly, and is bounded;
3. for every proof: non-empty `witness_device_id`, key enrolled in the trust
   list, `t_ms` not more than `max_future_skew_ms` in the future and not older
   than `max_proof_age_ms`, and a valid Ed25519 signature over
   `challenge.nonce`;
4. at least `threshold_k` **distinct** trusted witness keys were counted
   (duplicate keys count once).

Any failure is `Fail(reason)`. The counters (`valid_proofs`, `threshold_k`, …)
are never consulted for the verdict: a payload that claims `valid_proofs: 9`
with an empty proof list fails, and a valid proof list passes even if the
counters are forged low. The trusted keys and quorum policy are operator
configuration. Witnesses are still self-asserted devices; this hook re-checks
their signatures, not that they are physically co-located (collusion / Sybil
remains a policy and trust-list concern).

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
| `hooks.rs` | Fail-closed placeholder stubs only (`TeeAttestEvidenceVerifier`, `NfcSdmEvidenceVerifier`). The real hooks for `zk-location`, `nfc`, `qr-dynamic` and `p2p-witness` live in their provider crates and are injected by the application. |

Dependency note: `kairotopos-verifier` does **not** add provider crates as
dependencies. Instead, each provider crate implements the core
`EvidenceVerifier` trait, and the **application** injects the verifier into the
`ServerVerifier`'s hook map, e.g. `Arc::new(ZkLocationVerifier)`,
`Arc::new(SdmVerifier)`, `Arc::new(QrTotpEvidenceVerifier::new(secret))`, or
`Arc::new(P2pWitnessEvidenceVerifier::new(config))`. This keeps arkworks out of
the verifier crate and avoids a dependency cycle.

### 5.3 `provider-zk-location`

Adds `impl EvidenceVerifier for ZkLocationVerifier` (delegating to
`verify_evidence`) and a convenience `Arc<dyn EvidenceVerifier>` constructor.
No other change.

### 5.4 `provider-qr-dynamic` and `provider-p2p-witness`

- **`provider-qr-dynamic`** — adds `QrPresenceProvider::with_scanned_payload`
  (the legacy `challenge.metadata["qrPayload"]` read remains for backward
  compatibility), writes the scanned proof into `evidence.raw` under the
  `qr_*` keys, and adds `QrTotpEvidenceVerifier`
  (`new(secret)`, `.digits`, `.step_seconds`, `.window`, `.max_scan_age_ms`,
  `.now_ms`, `verify_evidence`) implementing `EvidenceVerifier`. The
  `QrTotpEvidenceVerifier` stub is removed from `verifier::hooks` and the
  verifier crate's re-exports; it is exported from the provider crate root.
- **`provider-p2p-witness`** — writes the counted (valid) proofs into
  `evidence.raw["proofs"]` via `encode_raw_proofs` (decoded by
  `decode_raw_proofs`), and adds `P2pWitnessEvidenceConfig` +
  `P2pWitnessEvidenceVerifier` (`new(config)`, `from_trusted_keys`,
  `with_now_ms`, `verify_evidence`) implementing `EvidenceVerifier`. The
  `P2pWitnessEvidenceVerifier` stub is removed from `verifier::hooks` and the
  verifier crate's re-exports; it is exported from the provider crate root.
- Neither addition makes `kairotopos-verifier` depend on a provider crate: the
  application imports the verifier type from the provider crate and injects it
  with `ServerVerifier::with_evidence_verifier(Arc::new(...))`.
- `kairotopos-core::privacy` marks the new fields hook-required (always kept in
  `Minimal`): `qr_v`, `qr_challenge_id`, `qr_nonce`, `qr_totp`, `qr_issued_at`,
  `qr_issuer`, and `proofs`.

### 5.5 Backward compatibility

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
| **2b — QR + P2P hooks** | scanned-QR proof in `evidence.raw` + `QrTotpEvidenceVerifier`; counted witness proofs in `evidence.raw["proofs"]` + `P2pWitnessEvidenceVerifier`; no QR/P2P stubs remain | QR/P2P end-to-end, tampered/replay tests green |
| **3 — degraded + policy-hash hardening** | `allow_degraded=false` default; `policy_hash` + `Policy` serde | degraded/policy-mismatch tests green |
| **4 — doc + remaining hooks** | update README/`PROVIDERS.md`; TEE attestation verifiers in `kairotopos-attestation` (P0-2) + NFC SDM `SdmVerifier` in `provider-nfc` (P0-6) — both injected; `hooks.rs` placeholders stay fail-closed | P0-2/P0-6 |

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
- `nfc_and_tee_stubs_fail_closed` (the remaining fail-closed placeholders)
- `unknown_provider_evidence_is_not_applicable`

**`qr-dynamic` hook** (`crates/provider-qr-dynamic/tests/verifier.rs`,
`crates/verifier/tests/qr_p2p_reverification.rs`):
- `valid_qr_evidence_passes_server_reverification`
- `tampered_totp_token_fails`, `wrong_challenge_nonce_in_raw_fails`
- `replayed_qr_evidence_for_another_challenge_fails`
- `stale_scan_age_fails`, `future_qr_issued_at_fails`,
  `evidence_collected_too_long_ago_fails`
- `missing_or_malformed_raw_fails_closed`, `wrong_provider_kind_or_evidence_binding_fails`
- `minimal_redaction_keeps_the_qr_proof_and_it_still_passes`
- `server_accepts_qr_scan_delivered_through_evidence_not_metadata` (no metadata
  mutation; replay of the same envelope rejected)
- `server_rejects_qr_scan_with_tampered_totp`,
  `server_rejects_qr_scan_that_is_too_old`,
  `server_rejects_qr_scan_scanned_for_another_challenge`
- `client_added_qr_metadata_still_fails_the_exact_challenge_check`

**`p2p-witness` hook** (`crates/provider-p2p-witness/tests/verifier.rs`,
`crates/verifier/tests/qr_p2p_reverification.rs`):
- `valid_provider_evidence_passes_server_reverification`
- `tampered_signature_fails`, `wrong_nonce_fails`, `untrusted_key_fails`,
  `stale_proof_fails`, `future_proof_fails_but_clock_skew_is_tolerated`
- `quorum_not_met_fails`,
  `duplicate_witness_key_counts_once_and_cannot_reach_quorum`
- `client_asserted_counts_alone_are_not_trusted`
- `missing_or_malformed_raw_fails_closed`, `wrong_provider_kind_or_evidence_binding_fails`
- `config_validation_and_sanitization_fail_closed`
- `minimal_redaction_keeps_proofs_and_they_still_verify`
- `server_accepts_p2p_policy_with_reverified_quorum` (replay rejected),
  `server_accepts_p2p_evidence_after_minimal_redaction`
- `server_rejects_p2p_evidence_with_tampered_signature`,
  `server_rejects_p2p_evidence_signed_for_another_nonce`,
  `server_rejects_p2p_evidence_with_untrusted_witness`,
  `server_rejects_p2p_evidence_below_its_own_quorum_or_without_proofs`

**Property / regression (tester):**
- nonce consumption race under load; replay of a captured (still-unexpired)
  payload; audience/subject swap; policy downgrade attempt.
