# kairotopos-ffi

uniffi-rs (proc-macro mode, `uniffi` 0.28) bindings that expose the Kairotopos
core to Swift and Kotlin.

This crate is a **binding layer**: it maps the `kairotopos-core` domain to
FFI-safe records/enums, validates untrusted input at the boundary, calls into
the core, and maps results back. It contains no verification logic of its own
and performs no file or network I/O. Full server-side payload checks
(`kairotopos-verifier`) are not reimplemented here.

Module layout:

| File | Contents |
| --- | --- |
| `src/lib.rs` | crate docs, `uniffi::setup_scaffolding!()`, re-exports, legacy scaffold exports (`Challenge`, `new_challenge`, `totp`, `check_totp`) |
| `src/error.rs` | `FfiError` (all errors thrown across the boundary) |
| `src/mirror.rs` | FFI-safe domain mirrors + validated `to_core()`/`from_core()` conversions |
| `src/policy.rs` | `Policy` record, rule-tree JSON codec, whole-policy JSON schema |
| `src/api.rs` | exported operations (challenge, evaluation, payload, signing, policy JSON) |
| `src/gnss.rs` | GNSS `*Source` callback bridge (`GnssSourceCallback`, adapter, exports) |
| `src/tests.rs` | unit tests (conversions, JSON, sign/verify, callback bridge) |

## Types

Mirrors keep the core field names, except where uniffi cannot map a value
directly:

| FFI type | `kairotopos-core` type | Notes |
| --- | --- | --- |
| `GeoPoint`, `GeoHint` | `types::{GeoPoint, GeoHint}` | validated WGS84 bounds / radius / polygon (≥ 3 vertices) |
| `PresenceChallenge` | `types::PresenceChallenge` | `metadata` → **`metadata_json`** (JSON object string, optional); `geo` optional |
| `EvidenceKind` | `types::EvidenceKind` | fieldless enum, all 19 variants mapped 1:1 |
| `PresenceDecision` | `types::PresenceDecision` | fieldless enum (`Accepted` / `Rejected` / `Insufficient`) |
| `AntiSpoofSignals` | `types::AntiSpoofSignals` | lossless |
| `PresenceEvidence` | `types::PresenceEvidence` | `raw` → **`raw_json`** (JSON object string, optional) |
| `Contribution`, `EvaluationResult` | `types::{Contribution, EvaluationResult}` | validated confidence/threshold/weights |
| `PresencePayload`, `SignedPresencePayload` | `types::*` | full round-trip |
| `Policy` | `policy::Policy` | scalar fields typed; recursive rule tree as JSON in **`rule_json`** |
| `SigningKeypair` | — (helper) | 32-byte `secret_key` + `public_key` |
| `GnssFix` | `provider-gnss::GnssFix` | lossless mirror for the callback bridge |
| `AvailabilityReport`, `PermissionReport` | `core::provider::{AvailabilityReport, PermissionReport}` | lossless mirrors for the callback bridge |
| `Challenge` | — (legacy) | original trimmed scaffold record, kept unchanged |

Every fallible mirror has `to_core()` / `from_core()` conversions returning
`Result<_, FfiError>`. `from_core()` re-validates, so a `NaN`/`inf` can never
cross the boundary. The one deliberate exception is `GnssFix`: it is mapped
losslessly and the GNSS provider applies its fail-closed checks (invalid
coordinates / non-finite accuracy → `Ok(evidence { confidence: 0.0 })`;
`is_mocked` → zero confidence + `anti_spoof.mock_location_detected = true`).
Mapping those to adapter errors would turn verification rejections into
operational failures.

### JSON-encoded fields

* `PresenceChallenge.metadata_json`: a JSON **object** string for the core
  `BTreeMap<String, Value>`, e.g. `{"kiosk":"A-12","attempt":2}`. `None` means
  absent. Any other JSON shape (array, string, number, bad JSON) is rejected
  with `FfiError::InvalidMetadata`. Output is key-sorted (BTreeMap), so it is
  deterministic.
* `PresenceEvidence.raw_json`: same encoding for the core `raw` map; invalid
  values are rejected with `FfiError::InvalidEvidence`.
* `Policy.rule_json`: JSON rule tree (see below).

## Exported operations

| Function | Purpose |
| --- | --- |
| `create_challenge(audience, geo, metadata_json, ttl_ms, now_ms)` | build a fresh challenge (UUIDv4 id, random nonce) with optional geofence/metadata/TTL/clock override; validates it before returning |
| `validate_challenge(challenge, now_ms)` | core structural + freshness validation (nonce ≥ 12 bytes, `expires_at > issued_at`, not future beyond 5 s skew, not expired) |
| `evaluate_policy(policy, evidence, degraded)` | `PolicyEngine::evaluate` over already-collected evidence (duplicate provider ids rejected; missing evidence = zero) |
| `create_payload(challenge, result, now_ms, attestation_ttl_ms)` | assemble a signable payload: validates the challenge at `now_ms`, sets `schema = PAYLOAD_SCHEMA`, `issued_at = now_ms`, `expires_at = min(challenge.expires_at, now_ms + ttl)` (ttl defaults to 30 000 ms, like `PresenceVerifier`) |
| `sign_payload(payload, secret_key, key_id)` | Ed25519-sign with a 32-byte secret seed; returns `algorithm = "Ed25519"` + base64url signature |
| `verify_signed_payload(envelope, public_key)` | `Ok(true)` iff `algorithm == "Ed25519"` and the Ed25519 signature verifies; `Ok(false)` for wrong key/tampered payload/other algorithm label; `Err` for malformed signature or key |
| `generate_signing_keypair()` | fresh 32-byte Ed25519 keypair from the core OS CSPRNG |
| `policy_from_json(policy_json)` / `policy_to_json(policy)` | validate/parse and serialize whole-policy JSON documents |
| `gnss_check_availability(callback)` / `gnss_request_permissions(callback)` / `gnss_verify(callback, challenge, now_ms)` | GNSS callback bridge (below) |
| `new_challenge()`, `totp(...)`, `check_totp(...)` | original scaffold exports, unchanged |

End-to-end flow (all FS-free/network-free):

```text
let challenge = create_challenge(Some("kiosk-7"), Some(geo), Some(metadataJson), None, Some(now))?;
let evidence  = vec![gnssEvidence, bleEvidence];
let policy    = policy_from_json(policyJson)?;          // or build a Policy record by hand
let result    = evaluate_policy(policy, evidence, false)?;
let payload   = create_payload(challenge, result, now, Some(30_000))?;
let envelope  = sign_payload(payload, secretKey32, Some("key-1".into()))?;
let valid     = verify_signed_payload(envelope, publicKey32)?;
```

**`verify_signed_payload` is a signature check only.** It does not check the
payload `schema`, payload/challenge expiry, challenge structure, or that the
decision is `Accepted`; those belong to `kairotopos-verifier`'s
`PresencePayloadVerifier`. `key_id` is a lookup hint and is not covered by the
signature (same as the core); the verifier selects the public key by `key_id`
itself.

## Policy JSON

`Rule` is a recursive tree, so instead of recursive uniffi enums the FFI
`Policy` record keeps the scalar fields typed (`id`, `threshold`, `fallbacks`,
`min_contributors`) and carries the tree as a JSON string in `rule_json`.
`policy_from_json` / `policy_to_json` handle a whole-policy document. Full
schema and examples live in the rustdoc of [`src/policy.rs`](src/policy.rs)
(`cargo doc -p kairotopos-ffi --open`).

Rule node shapes (`"type"` tag, unknown fields/types rejected):

```json
{ "type": "provider", "provider_id": "gnss" }
{ "type": "provider", "provider_id": "gnss", "weight": 1.5 }
{ "type": "all", "rules": [ /* ... */ ] }
{ "type": "any", "rules": [ /* ... */ ] }
{ "type": "weighted", "entries": [
    { "rule": { "type": "provider", "provider_id": "gnss" }, "weight": 0.7 },
    { "rule": { "type": "provider", "provider_id": "qr-dynamic" }, "weight": 0.3 }
] }
{ "type": "threshold", "threshold": 0.8, "rule": { "type": "provider", "provider_id": "gnss" } }
```

Whole-policy document:

```json
{
  "id": "kiosk-entry",
  "rule": { "type": "all", "rules": [
    { "type": "provider", "provider_id": "gnss" },
    { "type": "any", "rules": [
      { "type": "provider", "provider_id": "qr-dynamic" },
      { "type": "provider", "provider_id": "ble" }
    ] }
  ] },
  "threshold": 0.6,
  "fallbacks": ["qr-dynamic"],
  "min_contributors": 1
}
```

`threshold`, `fallbacks`, `min_contributors` are optional; `threshold: null`,
`fallbacks: []`, `min_contributors: null` are accepted as "unset".

Policy validation: non-empty `id`; `threshold` finite in `[0, 1]`; every
fallback and `provider_id` non-empty; every weight finite and `>= 0`; every
`threshold` rule threshold finite in `[0, 1]`; `min_contributors` must fit in
`u32`; unknown JSON fields and rule types are rejected. Empty `rules`/`entries`
are accepted and evaluate fail-closed (0.0). `min_contributors: Some(0)` is
accepted by the core (same as no minimum).

## GNSS `*Source` callback bridge

uniffi cannot export Rust traits. The bridge pattern, implemented for the
reference provider:

```text
Swift/Kotlin (CLLocationManager / FusedLocationProvider)
    implements GnssSourceCallback            #[uniffi::export(callback_interface)]
            │  uniffi callback vtable
            ▼
CallbackGnssSource : kairotopos_provider_gnss::GnssSource   (Rust adapter)
            │
            ▼
GnssPresenceProvider (pure logic: geofence, mock/velocity/quality checks)
```

`GnssSourceCallback` mirrors `kairotopos_provider_gnss::GnssSource`:

```rust
fn check_availability(&self) -> AvailabilityReport;
fn request_permissions(&self) -> PermissionReport;
fn current_fix(&self) -> Result<GnssFix, FfiError>;
fn recent_fixes(&self, window_ms: u64) -> Vec<GnssFix>;
```

* `current_fix()` should return `Err` only for an **operational** failure
  (sensor unavailable, permission revoked, I/O error). A merely invalid fix
  (bad coordinates, mocked, stale) is returned as a `GnssFix`; the provider
  turns it into `Ok(evidence { confidence: 0.0 })` (with the relevant
  anti-spoof signal) per the core fail-closed contract.
  In generated bindings, Swift throws `FfiError.<Variant>(...)`; Kotlin throws
  the generated `FfiException.<Variant>(...)` subclass (e.g.
  `FfiException.Provider("...")`).
* `gnss_verify(callback, challenge, now_ms)` validates the challenge at
  `now_ms` (system clock when `None`), then runs the unmodified
  `GnssPresenceProvider` with its default configuration and its `now_ms` pinned
  to that value. It returns `Err` only for operational/challenge failures.
* `gnss_check_availability` / `gnss_request_permissions` forward to the
  callback through the same adapter.
* `GnssFix` values are passed through losslessly; the provider rejects invalid
  coordinates/accuracy itself. `recent_fixes` entries are passed through as-is.

The same template applies to future providers: declare a callback interface
with FFI-safe reading mirrors, adapt it to the provider's `*Source` trait, and
export a thin verify function. Not yet exposed: custom `GnssProviderConfig`
tuning and a generic `ProviderRegistry` bridge.

## Validation summary

* **Geo**: latitude finite in `[-90, 90]`, longitude finite in `[-180, 180]`,
  `radius_meters` finite and `>= 0`, polygon has at least 3 vertices. `0`
  radius and an empty `GeoHint` are allowed.
* **Challenge** (`to_core`): non-empty `id` and `nonce`; geo/metadata valid.
  Freshness/nonce-length/expiry are checked by `validate_challenge`,
  `create_challenge`, and `create_payload`.
* **Evidence**: non-empty `provider_id`, `challenge_id`, `nonce`; confidence
  finite in `[0, 1]` (out-of-range values are rejected, not clamped);
  `raw_json` must be a JSON object. Duplicate `provider_id` in
  `evaluate_policy` is rejected.
* **EvaluationResult**: non-empty `policy_id`; confidence and threshold finite
  in `[0, 1]`; contribution `provider_id` non-empty, weight finite `>= 0`,
  confidence finite in `[0, 1]`.
* **Payload**: non-empty `schema`; nested challenge/result valid.
* **Envelope**: non-empty `algorithm` and `signature`; nested payload valid.
* **Keys**: secret/public keys must be exactly 32 bytes. Never log or persist
  the secret key (the FFI API takes/returns raw bytes; platform secure storage
  is the caller's responsibility).

## Legacy scaffold compatibility

The original exports keep their exact signatures and behaviour:

* `new_challenge() -> Challenge` — trimmed record (`id`, `nonce`, `issued_at`,
  `expires_at`, `audience`; no `geo`/`metadata`), 60 s TTL, system clock.
* `totp(...)`, `check_totp(...)` — unchanged.
* `FfiError::InvalidSecret` / `FfiError::InvalidTotp` — unchanged.

New code should use `create_challenge` + `PresenceChallenge` (full mirror,
including geo and metadata) and `validate_challenge`. `Challenge` remains as a
legacy record so existing bindings keep working; no field was removed or
changed.

`FfiError` was extended with additive variants: `InvalidChallenge`,
`InvalidGeo`, `InvalidMetadata`, `InvalidEvidence`, `InvalidPolicy`,
`InvalidEvaluation`, `InvalidPayload`, `InvalidKey`, `Signing`,
`Verification`, `Serialization`, `Provider`, `Core`. It remains a rich uniffi
error enum (variant + detail string) rather than the flat
`{ code, message }` record sketched in `ARCHITECTURE.md` §6.1, because that is
what the existing scaffold already exported and it keeps the original variants
source-compatible. Swift/Kotlin get a typed error per variant.

## Dependencies / architecture note

`crates/ffi/Cargo.toml` adds `serde`, `serde_json`, and a path dependency on
`kairotopos-provider-gnss` (needed for the callback bridge). The root
`Cargo.toml` is untouched; `Cargo.lock` records the new edges of
`kairotopos-ffi` only. `ARCHITECTURE.md`'s dependency graph (`FFI → CORE, TOTP`)
should be read as `FFI → CORE, TOTP, provider-gnss` for this bridge.

## Checks

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cargo fmt -p kairotopos-ffi
cargo clippy -p kairotopos-ffi --all-targets -- -D warnings
cargo test -p kairotopos-ffi
```

Binding generation (library mode, `uniffi` 0.28.3) was validated against the
built cdylib: Kotlin (`kairotopos_ffi.kt`) and Swift (`kairotopos_ffi.swift` +
header/modulemap) bindings are generated successfully, including the
`GnssSourceCallback` protocol/vtable and the rich `FfiError` enum.
