# Kairotopos — Code Architecture

Single source of truth for the **code** of the Kairotopos workspace. This
document describes how the crates are laid out, what the domain model and trait
contracts are, how data flows end-to-end, and the rules every provider must
follow. The *roadmap and build order* live in [`PLANNING.md`](./PLANNING.md);
per-provider details live in [`docs/PROVIDERS.md`](./docs/PROVIDERS.md).

> **Status note.** The workspace contains **25 crates** — 18 providers
> (`provider-*`), plus `core`, `geo`, `totp`, `attestation`, `camara`,
> `verifier` and `ffi` — with 762 passing tests. `provider-gnss` remains the
> reference implementation of the injectable-`*Source` pattern described below.
> Server-side evidence re-verification and the stateful `ServerVerifier` are
> documented in [`docs/SERVER-VERIFICATION.md`](./docs/SERVER-VERIFICATION.md).

---

## 1. Crate layout & dependency graph

### 1.1 Directory map

```text
kairotopos/
├── Cargo.toml                 # workspace members + shared dependency versions
├── bindings/                  # generated Swift/Kotlin (uniffi 0.33)
│   ├── swift/
│   └── kotlin/
├── docs/                      # design & reference docs
└── crates/
    ├── core/                  # platform-agnostic kernel (no hardware, no tokio)
    │   ├── src/{lib,types,error,challenge,provider,policy,verifier,payload,signer,util,evidence,privacy}.rs
    │   └── tests/{challenge,policy,signer,verifier}.rs
    ├── geo/                   # pure geospatial math shared by providers
    │   └── src/lib.rs, tests/geo.rs
    ├── totp/                  # RFC 6238/4226 TOTP/HOTP + base32 (no Kairotopos deps)
    │   └── src/lib.rs, tests/totp.rs
    ├── provider-qr-dynamic/   # ✅ dynamic QR + TOTP provider
    ├── provider-gnss/         # ✅ GNSS provider (reference *Source pattern)
    ├── provider-ble/          # ✅ BLE: iBeacon/Eddystone + GATT challenge-response
    ├── provider-wifi/         # ✅ Wi-Fi: BSSID + RSSI path-loss + 802.11mc RTT
    ├── provider-ip-net/       # ✅ IP/network egress (ASN, RTT)
    ├── provider-cellular/     # ✅ Cellular: trusted cell + timing advance
    ├── provider-baro/         # ✅ barometric altitude
    ├── provider-imu/          # ✅ step counting + motion gate
    ├── provider-ambient/      # ✅ noise/light/temperature cross-check
    ├── provider-uwb/          # ✅ UWB ToF + azimuth, secure ranging
    ├── provider-nfc/          # ✅ NFC tap, NDEF nonce + read counter
    ├── provider-ultrasonic/   # ✅ 18–22 kHz OOK nonce channel
    ├── provider-vlc/          # ✅ visible light code
    ├── provider-cv/           # ✅ face match + liveness + VPS
    ├── provider-p2p-witness/  # ✅ Ed25519 co-presence quorum
    ├── provider-tee-attest/   # ✅ App Attest / Play Integrity integrity factor
    ├── provider-biometric/    # ✅ OS device-ownership factor
    ├── provider-zk-location/  # ✅ Groth16 geofence-membership proof
    ├── attestation/           # ✅ server-side App Attest / Play Integrity verification
    ├── camara/                # ✅ CAMARA DLV corroboration adapter
    ├── verifier/              # stateful server verifier (challenge store + policy + evidence)
    └── ffi/                   # uniffi 0.33 → Swift / Kotlin, 8 *Source bridges
```

### 1.2 Dependency graph

Arrows point **from a crate to what it depends on**.

```mermaid
flowchart LR
    subgraph L0["Layer 0 — foundation"]
        CORE["kairotopos-core"]
        TOTP["kairotopos-totp (standalone)"]
    end
    subgraph L1["Layer 1 — shared math"]
        GEO["kairotopos-geo"]
    end
    subgraph L2["Layer 2 — providers"]
        QR["kairotopos-provider-qr-dynamic"]
        GNSS["kairotopos-provider-gnss"]
        FUTURE["kairotopos-provider-{ble,wifi,uwb,…}"]
    end
    subgraph L2b["Layer 2 — consumers"]
        VER["kairotopos-verifier (server)"]
        FFI["kairotopos-ffi (bindings)"]
    end

    GEO --> CORE
    QR --> CORE
    QR --> TOTP
    GNSS --> CORE
    GNSS --> GEO
    FUTURE --> CORE
    FUTURE -.-> GEO
    FUTURE -.-> TOTP
    VER --> CORE
    VER --> TOTP
    FFI --> CORE
    FFI --> TOTP
```

**Rules enforced by this graph:**

- `kairotopos-core` is the root: it has **no** dependency on any other
  Kairotopos crate. It is platform-agnostic and free of a runtime/tokio
  (locked decision in [`PLANNING.md`](./PLANNING.md#decisions-locked)).
- `kairotopos-totp` is **standalone**: it has no Kairotopos dependencies, so it
  is reusable by the server verifier without pulling the client core.
- `kairotopos-geo` depends only on `core` (for `GeoPoint`). It holds the
  deterministic math (Haversine, geofencing, RSSI path-loss, altitude) so
  providers do not reimplement it. See [`crates/geo/src/lib.rs`](./crates/geo/src/lib.rs).
- Providers (`kairotopos-provider-*`) depend on `core` plus, as needed, `geo`
  and/or `totp`. They are **pure logic**: no OS, no hardware, no `ffi`
  dependency. The *production* sensor access lives in native Swift/Kotlin code
  that implements the provider's `*Source` trait.
- `kairotopos-verifier` (server side) depends on `core` + `totp`; it hosts the
  stateful `ServerVerifier` (challenge store, policy registry, evidence hooks).
- `kairotopos-attestation` (server side) depends on `core` (+ crypto crates):
  App Attest / Play Integrity verification, X.509 chains, EAT/EAR mapping,
  JWKS rotation, and the DeviceCheck seam.
- `kairotopos-camara` (server side) depends on `core`: a `CorroborationSource`
  adapter for CAMARA Device Location Verification.
- `kairotopos-ffi` depends on `core` + `totp` + the provider crates it bridges
  (GNSS, BLE, Wi-Fi, UWB, NFC, tee-attest, ultrasonic, biometric) on uniffi
  0.33 (see §6).

The workspace manifest is [`Cargo.toml`](./Cargo.toml); shared dependency
versions are declared once under `[workspace.dependencies]` (serde,
serde_json, thiserror, base64, ed25519-dalek, rand, hmac, sha1, sha2, uuid,
uniffi 0.33).

---

## 2. Domain model & trait contracts

All domain types are declared in [`crates/core/src/types.rs`](./crates/core/src/types.rs)
and re-exported from [`crates/core/src/lib.rs`](./crates/core/src/lib.rs).

### 2.1 Core type aliases

```rust
pub type Nonce = String;       // single-use, unpredictable
pub type ChallengeId = String; // UUIDv4
pub type ProviderId = String;  // e.g. "gnss", "qr-dynamic"
pub type TimestampMs = u64;    // Unix milliseconds
```

### 2.2 Domain value types

| Type | Fields (summary) | Purpose |
| --- | --- | --- |
| `GeoPoint` | `latitude`, `longitude` (f64, WGS84) | a point |
| `GeoHint` | `center`, `radius_meters`, `polygon` (all `Option`) | optional geofence on a challenge |
| `PresenceChallenge` | `id`, `nonce`, `issued_at`, `expires_at`, `audience`, `geo`, `metadata` | fresh, single-use request |
| `AntiSpoofSignals` | `mock_location_detected`, `velocity_anomaly`, `replay_detected`, `timestamp_delta_ms` (all `Option`) | provider-optional anti-spoof flags |
| `PresenceEvidence` | `provider_id`, `kind`, `challenge_id`, `nonce`, `collected_at`, `confidence`, `raw`, `anti_spoof` | one provider's contribution |
| `EvaluationResult` | `policy_id`, `decision`, `confidence`, `threshold`, `contributions`, `degraded`, `reason` | policy outcome |
| `PresencePayload` | `schema`, `challenge`, `result`, `issued_at`, `expires_at` | signable attestation |
| `SignedPresencePayload` | `payload`, `algorithm`, `key_id`, `signature` | payload + Ed25519 signature |

Enums: `EvidenceKind` (one variant per provider plus `NetworkLocation` for
server-side corroboration, e.g. `Gnss`, `Ble`, `Qr`, `Custom`, …),
`PresenceDecision` (`Accepted` / `Rejected` / `Insufficient`).

`PAYLOAD_SCHEMA = "kairotopos.attestation/v1"` identifies the attestation
format.

### 2.3 `PresenceProvider` — the universal contract

[`crates/core/src/provider.rs`](./crates/core/src/provider.rs)

```rust
pub trait PresenceProvider: Send + Sync {
    fn id(&self) -> ProviderId;
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence>;
}
```

- `id()` is the stable string a `Rule::provider(...)` references.
- `check_availability()` / `request_permissions()` are **delegated to the
  provider's `*Source`** (see §2.5) for hardware providers; pure-software
  providers (QR) return `AvailabilityReport::available()` /
  `PermissionReport::granted()` directly.
- `verify()` returns `Result<PresenceEvidence>`. See §4 for the fail-closed
  contract (rejection ⇒ `Ok(evidence { confidence: 0.0 })`, not `Err`).

`ProviderRegistry` (`HashMap<ProviderId, Arc<dyn PresenceProvider>>`) collects
providers by id and is consumed by `PresenceVerifier`.

### 2.4 Policy model & engine

[`crates/core/src/policy.rs`](./crates/core/src/policy.rs)

```rust
pub enum Rule {
    Provider(ProviderRule),            // leaf, optional weight
    All(Vec<Rule>),                    // AND  → min confidence (weakest link)
    Any(Vec<Rule>),                    // OR   → max confidence (strongest)
    Weighted(Vec<WeightedEntry>),      // weighted mean
    Threshold { threshold: f64, rule: Box<Rule> }, // hard gate, zeroes weak child
}

pub struct Policy {
    pub id: String,
    pub rule: Rule,
    pub threshold: Option<f64>,        // default 0.5
    pub fallbacks: Vec<ProviderId>,    // ordered substitutions
    pub min_contributors: Option<usize>,
}
```

`PolicyEngine::evaluate(policy, evidence, degraded) -> EvaluationResult` is a
**pure function**: it folds the evidence map through the rule tree, clamps every
confidence to `[0, 1]` (NaN → `0.0`), and emits `Accepted` when
`confidence >= threshold` **and** `min_contributors` is satisfied.

### 2.5 The injectable `*Source` pattern (canonical)

The **reference implementation** is [`crates/provider-gnss/src/lib.rs`](./crates/provider-gnss/src/lib.rs).
A `*Source` trait is the seam between pure logic (the provider crate) and the
native layer. It carries **both** the sensor reads **and** the
availability/permission delegation:

```rust
pub trait GnssSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    fn current_fix(&self) -> Result<GnssFix>;
    fn recent_fixes(&self, window_ms: u64) -> Vec<GnssFix>;
}

pub struct GnssPresenceProvider {
    source: Arc<dyn GnssSource>,
    config: GnssProviderConfig,     // tunable thresholds + Default
    now_ms: Option<u64>,            // deterministic-clock injection for tests
}
```

Conventions every provider must follow (see also §5):

- Hold the source as `Arc<dyn *Source>` and delegate `check_availability` /
  `request_permissions` to it.
- Expose a `*ProviderConfig` struct with `Default` so thresholds are tunable.
- Expose `with_now_ms(..)` / `now_ms(..)` so `verify` is deterministic in tests.
- Reading structs (e.g. `GnssFix`) use **FFI-mappable field types only** (§5.3).

### 2.6 Signing & challenge construction

- [`crates/core/src/signer.rs`](./crates/core/src/signer.rs) — `Ed25519Signer`
  (`generate`, `from_secret`, `sign_payload`, `public_key_bytes`) and
  `Ed25519Verifier` (`from_public`, `verify_payload`). Algorithm id:
  `ED25519_ALGORITHM = "Ed25519"`.
- [`crates/core/src/challenge.rs`](./crates/core/src/challenge.rs) —
  `ChallengeBuilder` (fluent: `audience`, `geo`, `ttl_ms`, `metadata`,
  `now_ms`) and `validate_challenge` (nonce length, expiry > issue, clock-skew
  window). `create_challenge_id()` is a UUIDv4.

### 2.7 Server-side evidence contracts & privacy

[`crates/core/src/evidence.rs`](./crates/core/src/evidence.rs) defines the two
server-side contracts:

- `EvidenceVerifier` — re-checks client evidence the server can verify
  cryptographically (ZK proofs, attestation assertions, MACs). Its
  `verify_with_payload(..)` overload lets hooks bind attestation to the full
  canonical payload (App Attest `clientDataHash` / Play Integrity `requestHash`),
  not just the challenge nonce.
- `CorroborationSource` — produces **new** server-authored evidence the client
  never saw (e.g. operator network data). The `camara` crate implements it; the
  `ServerVerifier` queries it between evidence re-verification and policy
  re-evaluation and admits its result with server-computed confidence.

[`crates/core/src/privacy.rs`](./crates/core/src/privacy.rs) exposes
`PrivacyProfile` / `FieldAction` and `redact_evidence` / `redact_contributions`
for limiting what the signed payload leaks (see
[`docs/PRIVACY.md`](./docs/PRIVACY.md)). The `attestation` crate's
[`eat`](./crates/attestation/src/eat.rs) module maps verification outcomes to
EAT/EAR-shaped claims (see [`docs/ATTESTATION.md`](./docs/ATTESTATION.md)).

---

## 3. End-to-end data flow (concrete types)

```
                backend                         client (Rust core)                        server
                   │                                    │                                    │
1. issue           │  ChallengeBuilder::build()          │                                    │
   PresenceChallenge│─────────────────────────────▶ PresenceChallenge                        │
                   │                                    │                                    │
2. run providers   │                                    │  PresenceVerifier::verify(          │
                   │                                    │    policy, challenge, now, ttl)     │
                   │                                    │  ── for each provider id ──▶        │
                   │                                    │      PresenceProvider::verify(challenge)
                   │                                    │      → Result<PresenceEvidence>      │
                   │                                    │  ── HashMap<ProviderId, PresenceEvidence>
                   │                                    │  ── PolicyEngine::evaluate(...)      │
                   │                                    │      → EvaluationResult              │
                   │                                    │  → PresencePayload                   │
3. sign            │                                    │  Ed25519Signer::sign_payload(payload)│
                   │                                    │  → SignedPresencePayload            │
4. transmit        │──────────────────────────────────────────────────────────────────────────▶│
5. verify          │                                    │                                    │ PresencePayloadVerifier::verify(envelope)
                   │                                    │                                    │  → VerificationResult { valid, reason }
```

Concrete signatures that anchor the flow:

```rust
// core/src/verifier.rs
impl PresenceVerifier {
    pub fn verify(&self, policy: &Policy, challenge: &PresenceChallenge,
                  now_ms: u64, attestation_ttl_ms: Option<u64>)
        -> Result<PresencePayload>;
}

// core/src/signer.rs
impl Ed25519Signer {
    pub fn sign_payload(&self, payload: &PresencePayload)
        -> Result<SignedPresencePayload>;
}

// verifier/src/lib.rs
impl PresencePayloadVerifier {
    pub fn verify(&self, envelope: &SignedPresencePayload)
        -> Result<VerificationResult>;
}
```

**Step details:**

1. **Challenge.** The backend builds a `PresenceChallenge` with a random nonce
   and short TTL (default 60 s). `validate_challenge` enforces structure and
   freshness before anything runs.
2. **Collect.** `PresenceVerifier::verify` walks the policy rule tree, collects
   the referenced provider ids, runs each available provider
   (`run_provider`), and substitutes `policy.fallbacks` when a provider is
   unavailable — marking the run `degraded`. Evidence is keyed by `ProviderId`.
3. **Fuse.** `PolicyEngine::evaluate` folds the evidence into a single
   `confidence ∈ [0,1]` and a `PresenceDecision`.
4. **Sign.** The `PresencePayload` is serialized canonically (§7.1) and signed
   with Ed25519; the signature is base64url-encoded into
   `SignedPresencePayload.signature`.
5. **Server-verify.** The stateless `PresencePayloadVerifier::verify` checks
   signature → schema → payload/challenge expiry → `decision == Accepted`. The
   **authoritative** path is the stateful `ServerVerifier` (signature →
   stored-challenge lookup → single-use nonce consume → audience/subject/action/
   policy binding → evidence re-verification → server policy re-evaluation); see
   [`docs/SERVER-VERIFICATION.md`](./docs/SERVER-VERIFICATION.md).

---

## 4. Error strategy & fail-closed rules

Error type: [`crates/core/src/error.rs`](./crates/core/src/error.rs)

```rust
pub enum Error {
    InvalidChallenge(String),
    Provider(String, String),   // (provider_id, message)
    Signing(String),
    Verification(String),
    InvalidConfidence(f64),
    Serialization(String),
}
pub type Result<T> = std::result::Result<T, Error>;
```

**Fail-closed rules (normative):**

1. **A provider's `verify` must return `Err` only for operational failure**
   (e.g. the underlying `Source` I/O call failed). Every *verification*
   rejection is expressed as `Ok(PresenceEvidence { confidence: 0.0, .. })`,
   optionally with `anti_spoof` signals set. See
   [`crates/provider-gnss/src/lib.rs`](./crates/provider-gnss/src/lib.rs)
   (invalid coordinates → `Ok(confidence 0.0)`) and
   [`crates/provider-qr-dynamic/src/lib.rs`](./crates/provider-qr-dynamic/src/lib.rs)
   (parse failure → `Ok(confidence 0.0)`). This keeps "sensor rejected the
   claim" distinct from "sensor is broken".
2. **Unknown/missing evidence is zero.** `PolicyEngine` treats a provider with
   no evidence as `confidence 0.0` and records a `skipped_reason`; `Any`/`All`
   over an empty set are `0.0`; NaN confidence is clamped to `0.0`.
3. **Challenge validation fails closed.** `validate_challenge` returns
   `Err(InvalidChallenge)` (not `Ok`) for a missing/short nonce, expiry ≤ issue,
   future issuance beyond clock skew, or expiry; `PresenceVerifier` propagates
   it, so no provider runs on a bad challenge.
4. **Server verify is fail-closed.** Any order-of-checks failure in
   `PresencePayloadVerifier::verify` yields `valid: false`.
5. **Confidence is always normalized.** Providers and the engine clamp every
   confidence to `[0.0, 1.0]`; `Error::InvalidConfidence` exists for callers
   that pass an out-of-range value.

---

## 5. Provider framework — adding a new provider

A new provider `foo` means a new crate `kairotopos-provider-foo` and, at most,
one new `EvidenceKind` variant (already present for most roadmap sensors).

### 5.1 Checklist

1. **Create the crate** `crates/provider-foo/` and add it to the workspace
   `members` in [`Cargo.toml`](./Cargo.toml). Depend on `kairotopos-core`
   plus `kairotopos-geo` / `kairotopos-totp` only if needed.
2. **Define reading struct(s)** with FFI-mappable field types (§5.3).
3. **Define the `*Source` trait** mirroring `GnssSource`: `Send + Sync`, with
   `check_availability()`, `request_permissions()`, and the sensor reads the
   verification needs. The native/FFI layer implements it; the provider crate
   never touches the OS.
4. **Implement `PresenceProvider`**:
   - `id()` → a stable `&str` (`"foo"`).
   - `check_availability()` / `request_permissions()` → delegate to the source.
   - `verify()` → read from the source, apply anti-spoof checks in a fixed,
     deterministic order (structural sanity → OS spoof flags → geofence →
     quality thresholds → anomaly → confidence), and return `Ok(evidence)`.
5. **Compute confidence** in `[0,1]` and set `anti_spoof` flags per §7.4.
6. **Add a config struct** with `Default` for thresholds, and `with_now_ms`
   for deterministic tests.
7. **Write unit tests** with a `Mock*Source` implementing the trait
   (see [`crates/provider-gnss/tests/provider.rs`](./crates/provider-gnss/tests/provider.rs)).
8. **Register** the provider in a `ProviderRegistry` at the call site (the
   example in [`README.md`](./README.md) shows the registry/verifier wiring).

### 5.2 Injection pattern (canonical shape)

```rust
pub struct FooPresenceProvider {
    source: Arc<dyn FooSource>,
    config: FooProviderConfig,
    now_ms: Option<u64>,
}

impl FooPresenceProvider {
    pub fn new(source: Arc<dyn FooSource>) -> Self { /* defaults */ }
    pub fn with_config(mut self, c: FooProviderConfig) -> Self { /* .. */ }
    pub fn with_now_ms(mut self, now_ms: u64) -> Self { /* .. */ }
}
```

This makes `verify` synchronous, deterministic, and trivially testable while
the native implementation of `FooSource` lives entirely outside the crate.

### 5.3 FFI-mappable structure rules (non-negotiable)

Because reading structs must cross into Swift/Kotlin via uniffi, they must use
only mappable shapes **from the first commit**:

1. Fixed-size byte arrays → `Vec<u8>` (e.g. MAC, BSSID, UID, public key) — **not** `[u8; N]`.
2. **No tuples** — use named struct fields.
3. Primitives (`bool`, `u8/u16/u32/u64`, `i32`, `f64`), `String`,
   `Option<T>`, `Vec<T>`, and `HashMap<String, T>` are mappable.
4. `serde_json::Value` is **not** directly mappable: for `metadata`, pass a
   `String` (JSON) across the boundary and parse on the Rust side.
5. Enums with payloads map to `uniffi::Enum` with associated fields; simple
   fieldless enums map to `uniffi::Enum` without data.
6. Never let `f64::NAN` cross the boundary — validate/normalize first (the
   `*Provider` already clamps confidence and rejects non-finite inputs).
7. Records destined for FFI derive `uniffi::Record`; provider-internal structs
   stay `Debug + Clone + PartialEq`.

`GnssFix` in [`crates/provider-gnss/src/lib.rs`](./crates/provider-gnss/src/lib.rs)
already complies (primitives + `Option<f64>`/`Option` fields only).

---

## 6. FFI domain mapping & callback bridges

Bindings: [`crates/ffi/src/lib.rs`](./crates/ffi/src/lib.rs), uniffi **0.33**
(proc-macro mode). The crate maps the full core domain and exports **8
`*Source` callback bridges** (GNSS, BLE, Wi-Fi, UWB, NFC, tee-attest,
ultrasonic, biometric), each with a `*_verify` plus a `*_verify_with_config`
variant, in addition to the domain operations (`create_challenge`,
`evaluate_policy`, `sign_payload`, …) and the legacy scaffold exports. The
generated Swift/Kotlin sources are checked in under `bindings/swift` and
`bindings/kotlin`; see [`crates/ffi/README.md`](./crates/ffi/README.md) and
[`docs/BINDINGS.md`](./docs/BINDINGS.md).

### 6.1 Implemented mapping

| Rust type | uniffi mapping |
| --- | --- |
| `PresenceChallenge` | `#[uniffi::Record]` (`geo`, `metadata` as `metadata_json` string) |
| `GeoPoint`, `GeoHint` | records (`Vec<GeoPoint>` for polygon) |
| `PresenceEvidence` | record (`raw` → `raw_json`, `anti_spoof` optional) |
| `AntiSpoofSignals` | record (all-`Option` fields) |
| `EvaluationResult`, `Contribution`, `PresencePayload`, `SignedPresencePayload` | records |
| `PresenceDecision`, `EvidenceKind` | fieldless enums (all variants) |
| `Error` | rich `FfiError` enum (variant + detail string), not the flat `{ code, message }` originally sketched |

### 6.2 Source-trait bridge mechanism (implemented)

uniffi does not export Rust traits directly, so each provider's `*Source` has a
`#[uniffi::export(callback_interface)]` mirror (`GnssSourceCallback`,
`BleSourceCallback`, `WifiSourceCallback`, `UwbSourceCallback`,
`NfcSourceCallback`, `TeeAttestSourceCallback`, `UltrasonicSourceCallback`,
`BiometricSourceCallback`) plus a thin `Callback*Source` adapter. Swift/Kotlin
implement the callback over the real OS APIs; the adapter implements the
provider's `*Source` trait, and the exported `*_verify` / `*_verify_with_config`
functions run the unmodified provider over it. This keeps providers pure-logic
while letting the native side own hardware access.

### 6.3 Guidelines

- Map `metadata: BTreeMap<String, Value>` as a JSON `String` on the wire (rule
  §5.3.4), parse/validate on the Rust side.
- Keep FFI records a mirror of the Rust domain, not a divergent subset (the
  trimmed `Challenge` record is now a **legacy** export; new code uses the full
  `PresenceChallenge` mirror).
- The FFI crate stays a **binding layer**: it must not contain verification
  logic, which belongs in `core` and the providers.

---

## 7. Cross-cutting aspects

### 7.1 Signature canonicalization

[`crates/core/src/payload.rs`](./crates/core/src/payload.rs) +
[`crates/core/src/signer.rs`](./crates/core/src/signer.rs) +
[`crates/core/src/util.rs`](./crates/core/src/util.rs)

- `canonicalize_payload` is `serde_json::to_string(&PresencePayload)` — deterministic
  because fields serialize in declaration order and maps are `BTreeMap` (sorted keys).
- `Ed25519Signer::sign_payload` signs those exact bytes with Ed25519
  (`ed25519-dalek`), then base64url-encodes (`URL_SAFE_NO_PAD`) the signature.
- The server re-canonicalizes and re-verifies, so **any** field tampering
  invalidates the signature.

### 7.2 Clock handling

[`crates/core/src/challenge.rs`](./crates/core/src/challenge.rs) +
[`crates/core/src/verifier.rs`](./crates/core/src/verifier.rs)

- Single clock source: `system_time_ms()` (Unix ms). No provider reads the wall
  clock directly; each provider has a `now_ms` override for deterministic tests.
- Tolerances: `ALLOWED_CLOCK_SKEW_MS = 5_000`, `DEFAULT_CHALLENGE_TTL_MS = 60_000`,
  `DEFAULT_ATTESTATION_TTL_MS = 30_000`.
- `validate_challenge` allows future issuance only within skew and rejects
  expiry; `PresencePayloadVerifier` applies `max_clock_skew_ms` to both payload
  and challenge expiry checks.

### 7.3 Confidence model

- Confidence is a `f64` in `[0, 1]`; the policy threshold defaults to `0.5`.
- Per-provider confidence is **provider-computed** and may be `< 1.0` by design
  for intrinsically weak claims. `provider-gnss` caps at
  `base_confidence = 0.9` and scales by accuracy and satellite count, so a
  clean GNSS fix never reaches full proof on its own.
- The engine combines confidences: `All` = min, `Any` = max, `Weighted` =
  weighted mean, `Threshold` = hard gate, all clamped to `[0,1]` (NaN → 0).
- `min_contributors` forces `Insufficient` when too few providers contribute
  positive evidence, preventing a single weak-but-positive sensor from passing.

### 7.4 Anti-spoof taxonomy

Structured signals live in `AntiSpoofSignals`
([`crates/core/src/types.rs`](./crates/core/src/types.rs)):

| Field | Meaning | Providers that set it |
| --- | --- | --- |
| `mock_location_detected` | OS reported a mocked location | gnss, cellular |
| `velocity_anomaly` | implied speed exceeds physical bound | gnss, (imu, baro analog) |
| `replay_detected` | stale/replayed challenge-response | qr-dynamic, ble-gatt, ultrasonic, vlc, nfc-dna |
| `timestamp_delta_ms` | observed latency vs expected | qr-dynamic, ble-gatt |

Provider-specific raw data (fingerprints, RTT, attestation objects, distances)
goes into `PresenceEvidence.raw` (`BTreeMap<String, Value>`), keeping the
structured flags small and the raw payload extensible. Additional structured
flags (e.g. relay, liveness) are added to `AntiSpoofSignals` as needed, in a
single place, so the taxonomy stays centralized.

**Anti-spoof ordering principle.** A provider applies checks in a fixed order —
structural sanity → OS-reported spoof flags → spatial constraints → quality →
anomaly — and short-circuits to `confidence 0.0` with the relevant signal set.
This makes the failure *reason* observable in the evidence instead of collapsing
everything to "rejected".
