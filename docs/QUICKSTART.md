# Quickstart: run a presence proof end to end

This guide walks through the runnable [`examples/quickstart`](../examples/quickstart)
crate (`kairotopos-examples`). In one command it takes a proof of presence from
challenge to accepted verdict using only mock, native-free inputs — a scripted
GNSS fix inside a geofence, an in-memory challenge store and a deterministic
clock — and then drives the replay, tamper and policy-rejection paths.

The example calls the same public API your application calls, so it doubles as
a reference for wiring a client and a server together.

## Prerequisites

- Rust **1.87 or newer** (the workspace `rust-version`) with Cargo. Check with
  `rustc --version` and `cargo --version`.
- A checkout of this repository. Run every command from the repository root.
- **Nothing else**: no GPS, no network at runtime, no OS permission prompts and
  no API keys. The first build downloads the crates pinned in `Cargo.lock`.

On Windows PowerShell, put Cargo on `PATH` first:

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
```

## Run it

```bash
cargo run -p kairotopos-examples
```

The first invocation compiles the dependencies; later runs start immediately.
The program exits with code `0` and prints the following.

## Expected output

Challenge ids, nonces and signatures are freshly random on every run; they are
shown as `<uuid>`, `<22-character base64url nonce>` and `<random-prefix>` below.
Every other value — including the policy hash and every verdict — is pinned to
`NOW_MS = 1800000000000` and is repeatable byte for byte.

```text
Kairotopos quickstart: proof of presence, end to end
deterministic clock now_ms = 1800000000000

[1] Server: register the policy and build the authoritative verifier
    policy            : kiosk-enter (gnss only, threshold 0.35, min_contributors 1)
    policy hash       : d4c207e274ae7df6454f78ac1532c71087e0dae12fbc3d2c1d1e9af8f854515b
    evidence hook     : gnss -> DemoGnssEvidenceVerifier
    key registry      : Ed25519 public key enrolled for subject 'alice'
    verifier          : allow_degraded=false, allow_unverified_hints=false

[2] Server: issue a single-use challenge and store the server-side record
    challenge id      : <uuid>
    nonce             : <22-character base64url nonce>
    audience          : kiosk-7
    geofence          : centre (47.376900, 8.541700), radius 75 m
    issued_at         : 1800000000000
    expires_at        : 1800000060000
    stored record     : subject=alice action=enter policy=kiosk-enter consumed=false
    policy_id metadata: Some("kiosk-enter") -> the client runs that policy

[3] Client: collect GNSS evidence inside the geofence and evaluate the policy
    fix               : (47.376950, 8.541750), accuracy 5 m, 8 satellites, mocked=false
    provider          : gnss (available; permissions granted)
    confidence        : 0.405 (threshold 0.35)
    decision          : Accepted
    reason            : accepted with confidence 0.405 >= 0.35 using 1 provider(s)

[4] Client: sign the canonical payload with Ed25519
    schema            : kairotopos.attestation/v2
    algorithm         : Ed25519 over RFC 8785 JCS canonical JSON
    signature         : <random-prefix>... (86 base64url chars)
    payload expires_at: 1800000030000

[5] Server: verify the signed envelope (signature, challenge, nonce, bindings, evidence, policy)
    valid             : true
    decision          : Accepted
    confidence        : 0.405
    evidence          : gnss=Pass
    reason            : -
    -> accepted: the server re-evaluated its own policy; the client result was advisory

[6] Negative path: replay the exact same envelope
    valid             : false
    decision          : Rejected
    confidence        : 0.000
    evidence          : none
    reason            : replay: challenge already consumed
    -> the challenge nonce is single-use, so the second use is rejected as a replay

[7] Negative path: tampered payload and tampered signature (fresh challenge)
    fresh challenge   : <uuid>
    a) payload mutated after signing: result.confidence 0.405 -> 1.000
    valid             : false
    decision          : Rejected
    confidence        : 0.000
    evidence          : none
    reason            : signature verification failed
    b) first base64url character of envelope.signature flipped
    valid             : false
    decision          : Rejected
    confidence        : 0.000
    evidence          : none
    reason            : signature verification failed
    c) original envelope, same challenge
    valid             : true
    decision          : Accepted
    confidence        : 0.405
    evidence          : gnss=Pass
    reason            : -
    -> bad signatures are rejected before the nonce is consumed, so (c) still succeeds

[8] Negative path: evidence below the policy threshold (fresh challenge)
    fresh challenge   : <uuid>
    fix               : (47.376950, 8.541750), accuracy 45 m, 8 satellites, mocked=false
    client result     : Rejected at confidence 0.045 (threshold 0.35)
    client reason     : rejected: confidence 0.045 < 0.35
    valid             : false
    decision          : Rejected
    confidence        : 0.045
    evidence          : gnss=Pass
    reason            : server policy rejected
    -> the signature is valid, but a valid signature cannot make a failing policy pass

Quickstart complete: accepted on the happy path; replay, tampering and below-threshold evidence were rejected.
```

Summary of the paths the run exercises:

| Step | Path | Client decision | Server `valid` / decision | Server reason |
| --- | --- | --- | --- | --- |
| 5 | clean fix inside the geofence | Accepted (0.405) | `true` / Accepted (0.405) | — |
| 6 | replay of the accepted envelope | — | `false` / Rejected | `replay: challenge already consumed` |
| 7a | payload changed after signing | — | `false` / Rejected | `signature verification failed` |
| 7b | one signature character flipped | — | `false` / Rejected | `signature verification failed` |
| 7c | original envelope after 7a and 7b | — | `true` / Accepted (0.405) | — |
| 8 | 45 m-accuracy fix, below threshold | Rejected (0.045) | `false` / Rejected (0.045) | `server policy rejected` |

## What happens at each step

The whole scenario lives in
[`examples/quickstart/src/lib.rs`](../examples/quickstart/src/lib.rs); `src/main.rs`
is only a thin entry point that runs it and maps an error to a non-zero exit
code.

### 1. Server setup — policy, store, issuer, verifier

- `demo_policy()` registers **`kiosk-enter`**: one `Rule::provider("gnss")` leaf,
  accept threshold `0.35`, one required contributor, no fallbacks.
- `PolicyRegistry` is the server's allowlist. `policy_hash(&policy)` is the
  SHA-256 of the policy's RFC 8785 JCS serialization and is bound to the
  challenge at issue time. The printed hash is the same on every run because the
  policy is fixed.
- `InMemoryChallengeStore` holds the single-use challenge records for this
  single-process demo.
- `ChallengeIssuer` is pinned to `NOW_MS = 1_800_000_000_000`
  (2027-01-15T08:00:00Z) via `with_now_ms`, so expiry checks are deterministic.
- `SingleKeyRegistry` maps the subject `alice` to the Ed25519 public key of the
  client signer generated at the top of `run()`.
- `ServerVerifier` keeps its fail-closed defaults — `allow_degraded = false` and
  `allow_unverified_hints = false` — and is given the `DemoGnssEvidenceVerifier`
  evidence hook (see step 5) plus the same pinned clock.

### 2. Server issues and stores a single-use challenge

`ChallengeIssuer::issue(subject, action, policy_id, policy_hash, audience, geo,
ttl)` builds the challenge and inserts the server-side `ChallengeRecord` before
returning it. The challenge carries:

- a random UUID `id` and a fresh 16-byte nonce (22 base64url characters);
- `audience = "kiosk-7"` (anti cross-relying-party replay);
- the **geofence** `GeoHint` — centre `47.376900, 8.541700`, radius `75 m` — that
  the GNSS provider will enforce;
- `issued_at` / `expires_at` with a 60 s TTL;
- `metadata["policy_id"] = "kiosk-enter"` so the client knows which policy to
  run.

`subject`, `action`, `policy_id` and `policy_hash` stay server-side in the
record (`consumed=false`); the client only learns the policy id.

### 3. Client collects GNSS evidence and evaluates the policy

- `MockGnssSource` implements `GnssSource` — the same interface the native/FFI
  layer would implement. It returns one scripted fix: `(47.376950, 8.541750)`,
  **5 m** horizontal accuracy, **8** satellites, `is_mocked = false`, and the
  client-provided quality hints OSNMA-authenticated, 4 constellations and
  42 dB-Hz mean C/N0.
- `GnssPresenceProvider` (registered in a `ProviderRegistry` and pinned to
  `NOW_MS`) checks, in order: coordinate sanity, the OS mock-location flag, the
  challenge geofence (haversine distance), satellite count (≥ 4), accuracy
  (≤ 50 m), fix age (≤ 30 s) and velocity anomaly. The fix passes every gate.
- Its confidence is the base ceiling `0.45` scaled by the quality factors:
  `0.45 × (1 − 5/50) × (8/8) × 1.0 × 1.0 × 1.0 = 0.405`. (The last three factors
  come from the constellation count, C/N0 and OSNMA hints; they can only lower
  the ceiling, never raise it.)
- `PresenceVerifier::verify(&policy, &challenge, NOW_MS, None)` validates the
  challenge, runs every provider referenced by the policy, folds the evidence
  through the `PolicyEngine` and returns a `PresencePayload` whose
  `EvaluationResult` is `Accepted` at `0.405 ≥ 0.35`. The payload's
  `expires_at` is `min(challenge.expires_at, now + 30 s)`.
- The client checks that the challenge advertises the policy id it is about to
  run. This result is **advisory**: the server never relies on it.

### 4. Client signs the payload

`Ed25519Signer::sign_payload` canonicalizes the payload as RFC 8785 JCS JSON,
signs those bytes with Ed25519 and wraps the result in a
`SignedPresencePayload` (`algorithm = "Ed25519"`, optional `key_id`, base64url
signature — 64 bytes, 86 characters). Any later change to the payload changes
the canonical bytes and invalidates the signature. The demo generates a fresh
key pair with `Ed25519Signer::generate(None)`; production keys should be
hardware-backed and attested (see [Before you ship](#before-you-ship)).

### 5. Server verifies and accepts

`ServerVerifier::verify(&envelope, &ctx)` runs its checks in a fixed,
fail-closed order: Ed25519 signature → schema → stored-challenge lookup → exact
challenge echo → **atomic nonce consume** → stored freshness/expiry → audience →
subject/action → policy allowlist and hash → evidence re-verification hook →
server-side policy re-evaluation → degraded check → server decision.

- The `DemoGnssEvidenceVerifier` hook re-checks the things this server can check
  without trusting the coordinates: the evidence is GNSS evidence, is bound to
  the issued challenge id and nonce, was collected inside the challenge window,
  has a finite confidence in `[0, 1]`, and was not flagged as mocked. It returns
  `Pass`, so the evidence is admitted with its `0.405` confidence.
- `PolicyEngine` re-evaluates the server's own registered policy over the
  admitted evidence: `0.405 ≥ 0.35` → `Accepted`. The client's
  `result.decision` was never consulted.
- The hook status is surfaced in `evidence_status` (`gnss=Pass`); `valid` is
  `true` and `reason` is `None`.

By default, evidence from a provider **without** a registered hook is admitted
with its confidence zeroed (`allow_unverified_hints = false`), so a GNSS-only
policy would be rejected if the hook were absent. Likewise, failed or missing
evidence triggers the `allow_degraded = false` rejection.

### 6. Negative path: replay

The same envelope is passed to `verify` a second time. Its signature, schema,
lookup and challenge echo all still pass, but `ChallengeStore::consume` returns
`Ok(false)` because the nonce was already consumed in step 5. The server returns
`valid = false`, `decision = Rejected`, `confidence = 0.000` and
`reason = "replay: challenge already consumed"`, with no evidence re-checked.
The challenge is still inside its 60 s TTL — single-use is enforced by the
store, not only by expiry.

### 7. Negative path: tampered payload and tampered signature

The consumed challenge cannot be reused, so the example asks the issuer for a
fresh one and builds a new valid envelope. It then tries two forgeries against
that same challenge:

- **7a** mutates `payload.result.confidence` from `0.405` to `1.000` after
  signing. The canonical bytes no longer match the signature.
- **7b** flips the first base64url character of `envelope.signature` (keeping its
  length and therefore its decoded 64-byte size).

Both fail at the very first check with `signature verification failed`. Because
the signature is checked **before** the nonce is consumed, the two bad copies
did not burn the challenge: **7c** sends the original, untouched envelope and is
accepted. This ordering also means an attacker cannot deny service by replaying
garbage signatures.

### 8. Negative path: evidence below the policy threshold

A third challenge is issued, this time answered by `MockGnssSource::low_accuracy()`:
the same venue fix but with **45 m** accuracy. It is inside the geofence and not
mocked, and 45 m is still within the provider's 50 m quality gate, so the
provider emits a low-but-nonzero confidence: `0.45 × (1 − 45/50) = 0.045`.

- The client's `PresenceVerifier` decides `Rejected` (`0.045 < 0.35`) and the
  payload is still signed and sent.
- The server's signature check passes, and the evidence hook also returns `Pass`
  (the evidence is well-formed and bound to the challenge). But the server's own
  `PolicyEngine` sees `0.045 < 0.35`, so `verify` returns `valid = false`,
  `decision = Rejected`, `confidence = 0.045` and
  `reason = "server policy rejected"`.

A valid signature proves **who** signed a payload and that it was not altered;
it does not make a failing policy pass.

### Also covered: a mocked fix

The tests additionally exercise `MockGnssSource::mocked()`. The GNSS provider
itself scores a mocked fix `0.0` and sets `anti_spoof.mock_location_detected`;
the demo evidence hook then returns `Fail("the provider flagged this fix as
mocked")`, so the evidence is dropped and the server refuses the degraded
verification. Run the tests to see it.

## Test it

```bash
cargo test -p kairotopos-examples
```

The integration test [`examples/quickstart/tests/quickstart.rs`](../examples/quickstart/tests/quickstart.rs)
calls `run()` and asserts on the returned `QuickstartReport`:

- `happy_path_is_accepted_and_replay_is_rejected` — the policy hash matches, the
  client is `Accepted` at `0.405`, the server re-verifies GNSS with `Pass` and
  accepts at the same confidence, and the second use of the envelope is a replay
  rejection with `confidence = 0.0`.
- `tampered_payload_and_signature_are_rejected_without_burning_the_nonce` — both
  forgeries fail with a signature reason, and the original envelope is still
  accepted.
- `below_threshold_evidence_is_rejected_by_client_and_server` — a low-accuracy
  fix is `Rejected` on both sides even though the hook passes and the signature
  is valid.
- `mocked_fix_scores_zero_and_is_refused_by_the_evidence_hook` — the provider
  zeroes a mocked fix and the hook refuses it.

The tests are also picked up by `cargo test --workspace`, and the example is
built by `cargo clippy --workspace --all-targets`.

## Adapt it in your app

The example is written to be copied. Below is a condensed version of its flow
with the mock pieces replaced by placeholders for your own `GnssSource` and
`EvidenceVerifier` implementations. Inside a function returning
`kairotopos_core::Result<()>`:

```rust
use std::sync::Arc;

use kairotopos_core::challenge::system_time_ms;
use kairotopos_core::policy::{policy_hash, Policy, Rule};
use kairotopos_core::provider::ProviderRegistry;
use kairotopos_core::signer::Ed25519Signer;
use kairotopos_core::types::{GeoHint, GeoPoint, PresenceDecision};
use kairotopos_core::verifier::PresenceVerifier;
use kairotopos_provider_gnss::GnssPresenceProvider;
use kairotopos_verifier::{
    ChallengeIssuer, InMemoryChallengeStore, PolicyRegistry, ServerVerifier, SingleKeyRegistry,
    VerifyContext,
};

// ---- SERVER: configure once ------------------------------------------------
let policy = Policy {
    id: "kiosk-enter".into(),
    rule: Rule::provider("gnss"),
    threshold: Some(0.35), // GNSS alone is weak — see "Before you ship"
    fallbacks: vec![],
    min_contributors: Some(1),
    privacy_profile: None,
    require_distance_bounded: false,
};
let policy_hash = policy_hash(&policy)?;
let mut policies = PolicyRegistry::new();
policies.register(policy.clone());

let store = Arc::new(InMemoryChallengeStore::new()); // use a durable store in production
let issuer = ChallengeIssuer::new(store.clone());

// The device's public key, enrolled server-side for the subject. In this
// single-process sketch the "device" signer is created here; on a real system
// the private key never leaves the client's keystore/attestation hardware.
let device_signer = Ed25519Signer::generate(None);
let server = ServerVerifier::new(
    store.clone(),
    Arc::new(SingleKeyRegistry::new(
        "alice",
        device_signer.public_key_bytes(),
    )),
    policies,
)
// Without a hook, unverified evidence has its confidence zeroed.
.with_evidence_verifier(Arc::new(MyGnssEvidenceVerifier));

// ---- SERVER: issue a challenge ---------------------------------------------
let challenge = issuer.issue(
    "alice",
    "enter",
    &policy.id,
    policy_hash,
    "kiosk-7", // audience
    Some(GeoHint {
        center: Some(GeoPoint { latitude: 47.3769, longitude: 8.5417 }),
        radius_meters: Some(75.0),
        polygon: None,
    }),
    Some(60_000), // challenge TTL, ms
)?;

// ---- CLIENT: run the advertised policy, then sign --------------------------
let mut providers = ProviderRegistry::new();
providers.register(GnssPresenceProvider::new(Arc::new(MyGnssSource))); // your GnssSource
let client = PresenceVerifier::new(providers);
let payload = client.verify(&policy, &challenge, system_time_ms()?, None)?;
let envelope = device_signer.sign_payload(&payload)?;

// ---- SERVER: authoritative verification (e.g. in a request handler) --------
let ctx = VerifyContext {
    expected_audience: "kiosk-7".into(),
    subject: "alice".into(),
    action: "enter".into(),
};
let outcome = server.verify(&envelope, &ctx)?;
if !(outcome.valid && outcome.decision == PresenceDecision::Accepted) {
    eprintln!(
        "rejected: {}",
        outcome.reason.as_deref().unwrap_or("no reason given")
    );
    return Ok(());
}
println!("accepted with confidence {:.3}", outcome.confidence);
```

Notes for adapting it:

- `MyGnssSource` is the bridge your native/FFI layer supplies for
  `GnssSource` (`check_availability`, `request_permissions`, `current_fix`,
  `recent_fixes`); `MyGnssEvidenceVerifier` is the server's `EvidenceVerifier`
  hook for the evidence you can actually re-check. The placeholder names are
  not defined in this snippet; the runnable versions, including the mock hook,
  are in [`examples/quickstart/src/lib.rs`](../examples/quickstart/src/lib.rs).
- Omit the `with_now_ms` / `now_ms` overrides in production so the crates read
  the system clock; they exist only so demos and tests are deterministic.
- The client should pick the policy whose id the challenge advertises in
  `metadata["policy_id"]` (the example checks this and errors on a mismatch).
- Pick the production evidence hooks that fit your policy: for example
  `ZkLocationVerifier` (`kairotopos-provider-zk-location`),
  `QrTotpEvidenceVerifier` (`kairotopos-provider-qr-dynamic`),
  `P2pWitnessEvidenceVerifier` (`kairotopos-provider-p2p-witness`),
  `SdmVerifier` (`kairotopos-provider-nfc`), or `AppAttestVerifier` /
  `PlayIntegrityVerifier` (`kairotopos-attestation`). A provider with no hook
  contributes zero confidence unless you explicitly opt into unverified hints;
  see [`SERVER-VERIFICATION.md`](SERVER-VERIFICATION.md) for the hook wiring and
  each provider's configuration.
- `ChallengeStore` is a trait: use a shared, durable implementation whose
  `consume` is an atomic compare-and-set when more than one server process can
  verify the same challenge. `InMemoryChallengeStore` and `SingleKeyRegistry`
  are single-process demo stand-ins.

## Before you ship

The quickstart is a working integration demo, not a production security
configuration. Keep these points in mind:

- **GNSS alone is a self-asserted location claim.** The provider's default
  confidence ceiling is `0.45` precisely so a clean fix cannot pass the default
  `0.5` policy threshold alone. This demo lowers the policy threshold to `0.35`
  so a single factor can show the accept path. For real access decisions, fuse
  GNSS with a stronger modality (dynamic QR/TOTP, BLE GATT challenge-response,
  NFC, UWB secure ranging, ZK location) and/or a server-side corroboration
  source such as CAMARA, or require hardware attestation. See
  [`PROVIDERS.md`](PROVIDERS.md), [`SECURITY-MODEL.md`](SECURITY-MODEL.md),
  [`SECURE-RANGING.md`](SECURE-RANGING.md), [`ZK-LOCATION.md`](ZK-LOCATION.md)
  and [`CAMARA.md`](CAMARA.md).
- **`DemoGnssEvidenceVerifier` is not a cryptographic hook.** It checks evidence
  kind, challenge id + nonce binding, collection window, confidence range and
  the mock-location flag — it cannot prove the coordinates or the geofence, and
  it admits the client-computed GNSS confidence. It exists to show where an
  `EvidenceVerifier` plugs in. Do not copy it as a trust decision; write hooks
  that re-verify signatures, proofs or attestations, and rely on
  `allow_unverified_hints = false` (the default) for everything else.
- **Keys and state are demo-grade.** `Ed25519Signer::generate` and
  `SingleKeyRegistry` are replaced by enrolled, ideally hardware-attested keys
  in production ([`ATTESTATION.md`](ATTESTATION.md)); the in-memory challenge
  store is replaced by shared durable state with atomic consume. Key rotation
  and revocation belong in your `KeyRegistry`.
- **Signing is not transport security.** The example moves the signed envelope
  in-process. A real deployment still needs TLS and endpoint authentication;
  the signature, audience/subject/action bindings, short TTL and single-use
  nonce protect against tampering and replay of the payload itself.
- **`raw` evidence may be redacted.** `PresenceVerifier` applies the policy's
  privacy profile to evidence `raw` before signing (default: `Minimal`); see
  [`PRIVACY.md`](PRIVACY.md) before relying on raw fields server-side.

## Where to go next

- [`examples/quickstart/src/lib.rs`](../examples/quickstart/src/lib.rs) — the
  full, commented scenario (server setup, client, hook, all four negative paths).
- [`examples/quickstart/tests/quickstart.rs`](../examples/quickstart/tests/quickstart.rs)
  — the end-to-end assertions.
- [`../README.md`](../README.md) — project overview, crate table, build/test
  commands and the QR / multi-factor snippets.
- [`SERVER-VERIFICATION.md`](SERVER-VERIFICATION.md) — design of the stateful
  `ServerVerifier`, the 12-step verify order, `ChallengeStore`, `PolicyRegistry`
  and the evidence-hook contract.
- [`PROVIDERS.md`](PROVIDERS.md) — per-provider APIs, source traits, confidence
  ceilings and anti-spoof signals (including the GNSS details used here).
- [`SECURITY-MODEL.md`](SECURITY-MODEL.md) — normative threat model and what
  each factor does and does not prove.
- [`../ARCHITECTURE.md`](../ARCHITECTURE.md) — crate layout, data flow and
  fail-closed rules.
- [`../crates/verifier/src/hooks.rs`](../crates/verifier/src/hooks.rs) and
  [`../crates/verifier/src/server.rs`](../crates/verifier/src/server.rs) — the
  fail-closed placeholder hooks and the `ServerVerifier` implementation. The
  real provider hooks (ZK location, QR TOTP, p2p witnesses, NFC SDM, attestation)
  live in their provider crates and implement the core `EvidenceVerifier` trait.
- `cargo doc --workspace --no-deps --open` — API documentation for every crate.
