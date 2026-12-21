# Kairotopos — Next Roadmap (v0.1.1 → v0.2)

Plan for the next iteration of Kairotopos after the `0.1.1` release
(`main @ 3383fbf`). It turns the owner's ten open questions into concrete,
prioritised workstreams. It does **not** repeat the history in
[`PLANNING.md`](./PLANNING.md) (all M0–M11 shipped) or the research backlog in
[`RESEARCH.md`](./RESEARCH.md) §7; it sequences the work that makes Kairotopos
usable by **real pilots**.

**Current state (verified).** 25 crates (18 providers + `core`, `geo`, `totp`,
`attestation`, `camara`, `verifier`, `ffi`), 762 passing tests, full Swift/Kotlin
bindings (uniffi 0.33, 8 `*Source` bridges), `0.1.1` published on crates.io
([`docs/PUBLISHING.md`](./PUBLISHING.md)). P0-1…P0-8 are done; P1-4 (CAMARA) and
P1-8 (privacy) have docs + partial code; P1-9 (H3 ZK) is evaluated-deferred.

---

## 1. Goal & principles

**Goal.** Make the *security boundary* (the server) and the *authoring/consuming
experience* (policy, result, ops) good enough that a pilot can deploy Kairotopos
and answer "was this subject really present?" with an auditable, not-a-single-number
answer — without changing the public API.

**Principles (non-negotiable).**

1. **Determinism & auditability first.** Confidence/calibration stays explicit and
   explainable; no black-box ML in the accept path. A decision must be traceable to
   a per-provider ledger.
2. **Do not break the public API.** `PresenceProvider`, `Policy`/`Rule`,
   `PresenceEvidence`, `SignedPresencePayload` are stable. Changes are additive
   (new fields/structs), and `PolicyEngine`/`ServerVerifier` stay deterministic.
3. **Sync core, no tokio.** Providers and the core stay synchronous; async/online
   work lives behind traits (`HttpTransport`, `ChallengeStore`) implemented by the
   operator (locked decision, [`PLANNING.md`](./PLANNING.md)).
4. **Server is authoritative.** Never trust `payload.result` — neither its `decision`
   **nor its per-provider `confidence`**. The `ServerVerifier` re-verifies evidence,
   clamps confidence to server-side ceilings, and re-evaluates the policy
   (`docs/SERVER-VERIFICATION.md`) as the single accept path.
5. **Prioritise what real pilots need**: server-computed confidence, structured
   result, rate limits, resilience, and the two attestation blockers — before breadth
   features.

---

## 2. Workstreams

Priorities: **P0** = pilot-blocking, next 2 weeks · **P1** = next month ·
**P2** = later / on-trigger. Sizes: **S** ≈ days, **M** ≈ 1–2 weeks, **L** ≈ multi-week.

### W0 — Server-computed confidence (authoritative ceilings) · P0 · S/M

**Essence.** **Security gap (lead-verified in `crates/verifier/src/server.rs`).** On
`EvidenceVerdict::Pass` the server inserts the client's `PresenceEvidence` unchanged
(`Pass => evidence.insert(item.provider_id, item.clone())`), so a client can ship a
*valid* proof (ZK / TOTP / witness Ed25519 / NFC SDM MAC) with an **inflated
`confidence`** (e.g. `1.0` instead of `0.45`): the hook re-checks the **fact**, not the
**number**. The server must own the number. **Additive fix (no API break):** a
per-provider **confidence-ceiling table** on `ServerVerifier` (operator-configurable,
defaulting to the known caps — zk `0.45`, tee-attest `0.49`, nfc `0.45`, p2p-witness
`0.45`, qr `1.0`, …), applied on `Pass` as `min(client_confidence, ceiling)`. Optional
richer hook: a defaulted `fn effective_confidence(&self, client: f64) -> f64` on
`EvidenceVerifier` for evidence-derived caps. (`EvidenceVerdict::Pass` stays a unit
variant — changing it to carry a confidence is a breaking change on the published
`0.1.1`.)

**Acceptance.**
- `ServerVerifier` clamps every `Pass` confidence to its provider ceiling; a payload
  whose evidence says `confidence: 1.0` evaluates at the ceiling, not `1.0`.
- Ceilings are operator-configurable and documented per provider; unconfigured
  providers fail closed (default ceiling `0.0`).
- The ceiling applies **only to client-sourced evidence admitted via `Pass`**;
  `NotApplicable` still zeroes, and server-sourced corroboration (CAMARA, W12) keeps
  its server-computed confidence.
- Tests: inflate-confidence payloads → server confidence capped; forged/excessive
  confidence never satisfies a policy.

**Crates/files:** `crates/verifier/src/server.rs`, `crates/core/src/evidence.rs`,
`crates/verifier/tests/server.rs`.
**Roles:** coder, security, tester.

### W1 — Adaptive policy authoring & provider selection (owner Q1) · P1 · M

**Essence.** Today a `Policy`/`Rule` is static Rust (`crates/core/src/policy.rs`).
Add: policy-from-JSON (serde), a small template library ("front-door", "venue-tap",
"high-assurance"), and a server-side `PolicyResolver` that selects providers from a
**platform capability matrix** (which sensors the device/OS actually has) so a policy
can "adapt to each project" deterministically — manual first, auto-suggested later.
Add a deterministic **auto-policy / per-project tuning** path: weights and thresholds
recalibrated from collected statistics, **explainable and auditable, never a black box**
(see W2).

**Acceptance.**
- `Policy` ↔ JSON round-trip (`serde_json`), validated, with error messages.
- A `policy templates` module (≥3 named templates) and a `PolicyResolver::suggest(capabilities) -> Policy` that is pure + unit-tested.
- The resolver never emits a policy that passes on self-asserted evidence alone (respect `<0.5` caps).

**Crates/files:** `crates/core/src/policy.rs` (serde already present),
`crates/verifier/src/policy_registry.rs`; new `crates/core/src/policy_resolve.rs` (or `crates/policy`).
**Roles:** architect, coder, tester, documenter.

### W2 — Confidence calibration & scoring stats (owner Q2) · P1 · M

**Essence.** Move from hand-tuned `Weighted`/`Threshold` + hard caps to **empirical
calibration**: per-project weights tuned against collected statistics, with an
offline, deterministic calibration tool (logistic/isotonic over provider verdicts),
and a server-side **stats collection** path (decision, per-provider pass/fail,
confidence) feeding it. Explicitly *not* a black box.

**Acceptance.**
- A `CalibrationSet` (provider verdict → ground truth) + `calibrate()` returning per-provider weights, fully offline.
- Server collects anonymised stats (opt-in) into a pluggable `StatsSink`.
- Calibration output is reproducible and documented; weights stay auditable.

**Crates/files:** `crates/core/src/policy.rs` (weights), `crates/verifier/src/server.rs` (stats hook), new `tools/calibrate` or a `kairotopos-calibration` crate.
**Roles:** researcher, coder, tester.

### W3 — Structured result: factor ledger / evidence vector (owner Q3) · P0 · M

**Essence.** The owner wants "which providers passed / how many / spoof-difficulty",
not one `confidence`. Extend the authoritative `ServerVerificationResult` with a
**factor ledger**: per-provider `{ provider_id, kind, verdict, confidence, distance_bounded,
server_reverified, spoof_difficulty_class }` plus a `requirements_met: Vec<String>`.
Keep `confidence` (clients depend on it) but make the ledger the primary output.
The `confidence` in each entry is the **server-computed** value (from W0), not the
client's — the ledger is the authoritative, tamper-evident audit of *what* was verified
and *at what assurance*.

**Acceptance.**
- `ServerVerificationResult.factor_ledger: Vec<FactorEntry>` populated from the hook verdicts + policy contributions.
- `spoof_difficulty_class` computed deterministically (e.g. `server_reverified` > `distance_bounded` > `challenge_response` > `self_asserted`).
- `requirements_met` derived from `Policy` (required providers, `min_contributors`, `distance_bounded`).
- Round-trip/JSON tests; `PresencePayload` unchanged.

**Crates/files:** `crates/core/src/types.rs` (new `FactorEntry`), `crates/verifier/src/server.rs` (`ServerVerificationResult`), `crates/core/src/evidence.rs`.
**Roles:** architect, coder, tester.

### W4 — Performance, benchmarks, rate limiting, distributed store (owner Q4) · P0 · L

**Essence.** Establish baselines and protect the server. Add **criterion benchmarks**
(Ed25519 verify, `ServerVerifier::verify` end-to-end, ZK verify, `InMemoryChallengeStore`
consume under contention), a **`RateLimiter`** (token/leaky bucket, per subject/IP)
with **multi-tenant isolation** (per-tenant key/policy/rate budgets), **anti-DoS** gates
on `ServerVerifier`, and a **`RedisChallengeStore`** (behind a `redis` feature,
operator-injected) so single-use nonces survive a multi-instance deploy.

**Acceptance.**
- `benches/` with published baseline numbers in a README table (incl. release build).
- `RateLimiter` + a `with_rate_limiter` hook on `ServerVerifier`; rejects over-limit with a structured reason; unit-tested.
- `RedisChallengeStore` implements `ChallengeStore` (insert/get/consume atomic via `SET NX`/`GETSET` or a Lua script), TTL eviction; mocked in tests, `redis` behind a feature flag.
- No `tokio`/`redis` in the core; only as optional verifier features.

**Crates/files:** `crates/verifier/src/{server,store}.rs`, new `crates/verifier/src/rate_limit.rs`, `crates/verifier/benches/`, `Cargo.toml` (optional `redis`).
**Roles:** coder, tester, researcher.

### W5 — Resilience, idempotency & retry (owner Q5) · P1 · M

**Essence.** Handle lost/corrupt challenges and nonces, make consume idempotent and
replay-safe, define retry/again semantics, tighten TTL edges, and document
bad-network client behavior. Replace crash-lossy in-memory state with an optional
persistent/redis store (ties into W4).

**Acceptance.**
- `consume` is exactly-once (replay returns a distinct `reason`, never re-accepts).
- A `challenge_corrupted` / malformed-nonce path is fail-closed and returns a typed `Error`.
- Retry semantics documented: a client may re-`POST` the *same* signed payload idempotently; a *new* challenge requires a new nonce (no reuse).
- TTL boundary tests (expiry == now, skew window) and a store-persistence test.

**Crates/files:** `crates/verifier/src/{store,server}.rs`, `crates/core/src/challenge.rs`, `docs/QUICKSTART.md` (client guidance).
**Roles:** coder, tester, documenter.

### W6 — Security hardening: attestation gaps, audit, revocation, fuzzing (owner Q6) · P0 · L

**Essence.** Close the two known attestation blockers, add an audit log, wire
revocation, and extend fuzzing. Per [`docs/ATTESTATION-BREADTH.md`](./ATTESTATION-BREADTH.md)
and [`docs/RELEASE.md`](./RELEASE.md) Known limitations.

- **6a** App Attest **RSA** certificate-chain verification (currently fail-closed — Apple's intermediate/root are RSA-signed) and Play Integrity **RS256/JWKS**.
- **6b** `RevocationList` + `retire`/`rotate` on `AttestedKeyRegistry` (key lifecycle), DeviceCheck risk-metric cap.
- **6c** Structured **audit log** (who/what/decision/factors/timestamps) with a pluggable `AuditSink`, on by default.
- **6d** Extend `proptest`/fuzz targets (payload tamper, nonce/replay, attestation binding, ZK forged/replayed proof) — base targets exist in `crates/core/tests/proptest.rs`.

**Acceptance.**
- App Attest chain with RSA intermediate verifies; forged RSA signature rejects; Play Integrity RS256 verifies; unknown `kid` fails closed.
- `is_revoked(key_id)` gates both `ServerVerifier` key resolution and `AppAttestVerifier`.
- Audit events emitted for accept/reject/replay with full factor ledger; no PII by default (reuse `docs/PRIVACY.md`).
- Fuzz targets run under `cargo test --workspace` or a nightly fuzz job, with a seeded corpus.

**Crates/files:** `crates/attestation/src/{appattest,play_integrity,keystore}.rs`, `crates/verifier/src/{server,hooks}.rs`, new `crates/verifier/src/audit.rs`, `crates/core/tests/proptest.rs`.
**Roles:** security, coder, tester.

### W7 — Hardware key binding "out of the box" (owner Q7) · P1 · L

**Essence.** Ship native key generation + attestation so a pilot gets a
hardware-bound signing key without hand-rolling it: Android Keystore StrongBox /
TEE with **Key Attestation**, iOS Secure Enclave (P-256), plus the server verifier
(`AndroidKeyAttestationVerifier`) and docs. Builds on `crates/attestation` +
`docs/ATTESTATION.md`.

**Acceptance.**
- New FFI bridges: `generate_hw_key(challenge) -> (key_id, public_key, attestation_chain)` for Android/iOS.
- `AndroidKeyAttestationVerifier` (ASN.1 KeyMint extension: `keymasterSecurityLevel`, `verifiedBootState`, `attestationChallenge`) implemented + fixture-tested.
- Docs: "how to get a hardware-bound key" per platform; rejects software-backed keys.

**Crates/files:** `crates/ffi/`, `crates/attestation/src/key_attestation.rs` (new), `docs/ATTESTATION-BREADTH.md`, `docs/BINDINGS.md`.
**Roles:** ffi, coder, documenter.

### W8 — Offline / third-party relay / self-host (owner Q8) · P2 · L

**Essence.** Support verification without a direct client↔server link: store-and-forward
payloads, a trusted intermediary/relay, and a self-hosted local server. Define how
challenge TTL is extended/refreshed through a relay without breaking single-use
semantics, and keep the payload confidential (reuse `docs/PRIVACY.md`).

**Acceptance.**
- A spec + example for store-and-forward (signed payload relayed by a trusted party; nonce consumed by the *authoritative* server, not the relay).
- A `Relay` trust model doc (what the relay may/may not do; it never re-issues challenges).
- TTL policy: challenge TTL is server-issued; relays may not extend it; offline capture needs a longer-TTL challenge issued explicitly.
- Confidentiality: redacted payload (privacy profile) is what crosses third parties.

**Crates/files:** `crates/verifier` (no change unless needed), `examples/`, new `docs/OFFLINE-RELAY.md`.
**Roles:** architect, coder, security, documenter.

### W9 — Cross-platform matrix & native completeness (owner Q9) · P1 · L

**Essence.** Publish a platform capability matrix (iOS/Android/desktop × App Attest /
Play Integrity / Key Attestation × UWB/BLE-CS/Wi-Fi modes) and close the remaining
native gaps: the **BLE Channel Sounding** driver + UniFFI callback bridge (contract is
done, native driver is the gap — `docs/RELEASE.md`), Apple NearbyInteraction, Android 16
`RangingManager` (UWB/BLE_CS/Wi-Fi NAN RTT).

**Acceptance.**
- A `docs/PLATFORMS.md` matrix with per-factor "available / relay-resistant / attestation" columns, kept in sync with `docs/SECURE-RANGING.md`.
- BLE CS native driver + FFI bridge end-to-end (report `distance_bounded = Some(true)` only for authenticated CS).
- Remaining `*Source` bridges documented as native/stubbed in `docs/BINDINGS.md`.

**Crates/files:** `crates/ffi/`, `crates/provider-ble/`, `crates/provider-uwb/`, `docs/SECURE-RANGING.md`, new `docs/PLATFORMS.md`.
**Roles:** ffi, researcher, documenter.

### W10 — GNSS hardening + raw measurement (P1-3) · P1 · M–L

**Essence.** GNSS `is_mocked`/velocity checks are a speed bump (`docs/RESEARCH.md` §6.8).
Add raw-measurement consistency (pseudorange residual, Doppler vs speed, C/N0, clock
drift, multi-constellation) and an optional Galileo OSNMA pass-through, behind a
`GnssSource` extension — Android-first, since iOS does not expose raw GNSS.

**Acceptance.**
- `GnssMeasurement` fields on `GnssSource` (optional) + a pure-logic consistency scorer.
- `osnma_status` pass-through flag; a doc stating it authenticates *data*, not position.
- Tests with synthetic measurement vectors (consistent vs spoofed).

**Crates/files:** `crates/provider-gnss/src/lib.rs`, new `crates/provider-gnss/src/raw.rs`.
**Roles:** coder, researcher, tester.

### W11 — CV / PAD policy (P1-6) + biometric preference · P1 · M

**Essence.** CV "liveness" is not certified PAD (`docs/RESEARCH.md` §3.4/§6.11).
Adopt ISO/IEC 30107-3 vocabulary, add `injection_detected` handling, and document
that platform biometrics (`provider-biometric`) is the hardware-assured "who".

**Acceptance.**
- `AntiSpoofSignals.liveness_passed` / `injection_detected` (fields already exist) are emitted with honest semantics; CV evidence is labelled "local face match, not certified PAD".
- Docs in `SECURITY-MODEL.md`/`PROVIDERS.md`; no confidence change without a certified PAD source.

**Crates/files:** `crates/provider-cv/src/lib.rs`, `crates/core/src/types.rs` (no new fields needed), `docs/SECURITY-MODEL.md`.
**Roles:** security, coder, documenter.

### W12 — Operator transports (online HTTP) · P0 · M

**Essence.** The remaining online seams have traits but no HTTP impl
(`docs/RELEASE.md` Known limitations): Google JWKS fetch, Apple DeviceCheck
`attestationData` (+ risk metric), CAMARA DLV HTTP. Implement them **behind the
existing `HttpTransport`/`TrustAnchorProvider` traits** so the core stays tokio-free.

**Acceptance.**
- `OnlineTrustAnchors` (JWKS fetch + cache + pin fallback, fail-closed on miss) and a `DeviceCheckClient` (receipt exchange).
- `CamaraDlvSource` ships with a working `HttpTransport` adapter (mocked in tests).
- All HTTP behind `reqwest` **feature flags**; offline/static paths remain the default.

**Crates/files:** `crates/attestation/src/trust.rs`, `crates/camara/`, `crates/verifier` (optional).
**Roles:** coder, tester.

### W13 — More providers/modes + P2 backlog (owner Q10) · P2 · varies

**Essence.** The deferred/optional items: H3 ZK membership (re-open only on a trigger —
`docs/H3-ZK.md` §4.2), p2p-witness hardening (P2-1), COSE/CWT/EAT interop (P2-2),
UWB/802.15.4ab advances (P2-3), NIST/eIDAS compliance mapping (P2-4), lunar-parallax
research (P2-5), telemetry/threat-intel loop (P2-6). Track, do not schedule en masse.

**Acceptance.** Each is gated by its own go/no-go (see the referenced docs); none
block v0.2.

**Crates/files:** `docs/H3-ZK.md`, `docs/RESEARCH.md` §7 P2, `docs/CAMARA.md`.
**Roles:** researcher, security.

---

## 3. Waves

### Wave 1 — next 2 weeks (pilot-blocking P0)

| Order | Workstream | Why first |
| --- | --- | --- |
| 0 | **W0** server-computed confidence | closes the "client sets the number" gap — foundation for W3 |
| 1 | **W6a** attestation RSA/RS256 gaps | production attestation is fail-closed without them |
| 2 | **W3** factor ledger | the owner's top ask; unblocks audit + pilots |
| 3 | **W4** benchmarks + `RateLimiter` + multi-tenant anti-DoS | every pilot needs a protected server; baselines first |
| 4 | **W12** operator transports | unblocks online attestation + CAMARA |
| 5 | **W5** idempotency/resilience quick wins | cheap, hardens the accept path |

### Wave 2 — next month (P1)

`W1` (policy JSON/templates) → `W2` (calibration) → `W6b/c/d` (revocation, audit, fuzzing)
→ `W4` (Redis store) → `W7` (HW key binding) → `W9` (platform matrix + BLE CS driver)
→ `W10` (GNSS raw) → `W11` (CV PAD).

### Wave 3 — later / on-trigger (P2)

`W8` (offline/relay) and `W13` (H3 reopen, P2 backlog). Re-open H3 only if a trigger
in `docs/H3-ZK.md` §4.2 fires.

---

## 4. Owner question → task matrix

| Owner question | Workstream(s) |
| --- | --- |
| Q1 adaptive policies / provider selection | W1 |
| Q2 confidence / weights / calibration / stats | W2 (+ W3) |
| Q3 result not one number | W3 |
| Q4 performance / threads / rate limit / Redis | W4 (+ W12) |
| Q5 resilience / retry / idempotency / TTL / crashes | W5 (+ W4 store) |
| Q6 security gaps / audit / rotation / fuzzing | W6 |
| Q7 hardware key binding out-of-the-box | W7 |
| Q8 offline / relay / self-host | W8 |
| Q9 cross-platform matrix | W9 |
| Q10 more providers / P1–P2 / H3 / CAMARA / ranging | W10, W11, W12, W13 |
| Lead finding — client-inflated `confidence` on `Pass` | **W0** (+ W3 ledger uses it) |

---

## 5. Risks & what NOT to do

**Risks.**
- **API churn.** Every workstream that touches `core` risks breaking the published
  `0.1.1` surface. Mitigate: additive-only changes; `FactorEntry`/`RateLimiter`/
  `RevocationList` are new types.
- **Attestation completeness illusion.** RSA/RS256 are easy to *think* done and hard
  to get right against real Apple/Google material — use fixtures + negative tests,
  never "best effort".
- **Calibration overreach.** Turning confidence into a black box erodes the
  determinism/audit principle; keep it explicit and reproducible.
- **Distributed state.** A Redis store that is not exactly-once undermines the
  single-use nonce guarantee; `consume` must be atomic server-side (Lua/`GETSET`).

**Do NOT.**
- Do not make core async or add tokio (locked decision).
- Do not ship bare H3 cell membership as a location proof (weaker than the shipped
  circuit — `docs/H3-ZK.md` §4.1).
- Do not let any self-asserted factor pass a policy alone (keep `<0.5` caps).
- Do not claim CV PAD without ISO/IEC 30107-3; prefer platform biometrics.
- Do not let the client's `result.decision`/`confidence` be authoritative.
- Do not re-publish to crates.io piecemeal — follow `docs/PUBLISHING.md` ordering.

---

## 6. Doc links (current state of truth)

- Roadmap/backlog: [`RESEARCH.md`](./RESEARCH.md) §7 (P0/P1/P2) · [`PLANNING.md`](./PLANNING.md)
- Next iteration: [`ROADMAP-NEXT.md`](./ROADMAP-NEXT.md) · research addendum [`RESEARCH-NEXT.md`](./RESEARCH-NEXT.md) (risk scoring, standards, HW keys, offline, capacity, retry, ranging)
- Security model (what we can/can't prove): [`SECURITY-MODEL.md`](./SECURITY-MODEL.md) §5
- Server: [`SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md) · [`CAMARA.md`](./CAMARA.md)
- Attestation: [`ATTESTATION.md`](./ATTESTATION.md) · [`ATTESTATION-BREADTH.md`](./ATTESTATION-BREADTH.md)
- Ranging: [`SECURE-RANGING.md`](./SECURE-RANGING.md) · Privacy: [`PRIVACY.md`](./PRIVACY.md)
- ZK: [`ZK-LOCATION.md`](./ZK-LOCATION.md) · [`H3-ZK.md`](./H3-ZK.md)
- Release/ops: [`RELEASE.md`](./RELEASE.md) · [`PUBLISHING.md`](./PUBLISHING.md) · [`BINDINGS.md`](./BINDINGS.md)
- Providers/quickstart: [`PROVIDERS.md`](./PROVIDERS.md) · [`QUICKSTART.md`](./QUICKSTART.md)
