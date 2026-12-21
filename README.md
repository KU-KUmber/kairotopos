# Kairotopos

[![CI](https://github.com/KU-KUmber/kairotopos/actions/workflows/ci.yml/badge.svg)](https://github.com/KU-KUmber/kairotopos/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Rust 1.87+](https://img.shields.io/badge/rust-1.87%2B-orange.svg)](./Cargo.toml)
[![crates.io](https://img.shields.io/crates/v/kairotopos-core?label=crates.io)](https://crates.io/crates/kairotopos-core)
[![Release](https://img.shields.io/github/v/release/KU-KUmber/kairotopos?label=release)](https://github.com/KU-KUmber/kairotopos/releases)

Multi-factor **Proof of Presence (PoP)** for the mobile device ecosystem —
written in **Rust**, with native **Swift** and **Kotlin** bindings generated
by [uniffi-rs](https://mozilla.github.io/uniffi-rs/).

Kairotopos gives applications a single, hardware-agnostic abstraction for
verifying that a *subject is physically present at a given point in space*. It
fuses heterogeneous hardware and network sensors behind a uniform
`PresenceProvider` trait and a pluggable **Policy Engine** (Sensor Fusion).

**Use cases:** attendance in universities and offices; delivery and visit
confirmation for couriers; fintech anti-fraud (detecting location spoofing and
relay attacks); event check-ins; gaming/betting geo-compliance; field-service
and audit verification.

> **Status:** complete — 25 crates (18 providers + `core`, `geo`, `totp`,
> `attestation`, `camara`, `verifier`, `ffi`) + the `examples/quickstart` example,
> 762 passing tests, and full Swift/Kotlin bindings (uniffi 0.33, 8 `*Source`
> bridges). Per-provider API details live in
> [`docs/PROVIDERS.md`](./docs/PROVIDERS.md); the server model is in
> [`docs/SERVER-VERIFICATION.md`](./docs/SERVER-VERIFICATION.md).

## Quickstart

Run the complete proof-of-presence flow in one command — the server issues a
challenge, a GNSS-backed client proves presence inside a geofence and signs the
payload, the server accepts it, and replay, tampering and a policy rejection are
each rejected. No hardware, network or API keys are required:

```bash
cargo run -p kairotopos-examples
```

The runnable crate is [`examples/quickstart`](./examples/quickstart); the
walkthrough, expected output and an adaptable code snippet are in
[`docs/QUICKSTART.md`](./docs/QUICKSTART.md). For building, testing and the QR /
multi-factor snippets, see [Build, test & code examples](#build-test--code-examples).

## Why Proof of Presence?

Location *claims* are easy to fake: a device can report any coordinate, and a
screenshot of an app is trivial to forward. Presence *proofs* are hard to fake
because they require the subject to be, right now, at a place and to answer a
**fresh cryptographic challenge** that cannot be replayed:

- Every verification is bound to a **nonce** and a short-lived
  **challenge-response** exchange.
- Evidence is combined from **independent sensor modalities**, so defeating one
  sensor is not enough.
- The result is an **Ed25519-signed `PresencePayload`** that a backend can
  verify without trusting the client.

## Architecture

The repository is a **Cargo workspace**. Each provider is an independent crate,
so applications pull in only the sensors they need and keep their binary free of
heavy, unused dependencies.

```mermaid
flowchart LR
    subgraph CLIENT["Rust core (Cargo workspace)"]
        CORE["kairotopos-core<br/>PresenceProvider · PolicyEngine<br/>PresenceVerifier · Ed25519Signer"]
        QR["kairotopos-provider-qr-dynamic<br/>(TOTP + nonce)"]
        FFI["kairotopos-ffi<br/>(uniffi-rs → Swift / Kotlin)"]
    end

    SENSORS["Hardware / OS sensors"]
    SERVER["kairotopos-verifier<br/>(payload + TOTP)"]

    CORE --> QR
    CORE --> FFI
    FFI -->|Swift / Kotlin| SENSORS
    CORE -- "SignedPresencePayload" --> SERVER
```

### Crates

| Crate | Description | Status |
| --- | --- | --- |
| [`kairotopos-core`](./crates/core) | Domain types, `PresenceProvider` trait, `PolicyEngine`, `PresenceVerifier`, Ed25519 signing | ✅ implemented |
| [`kairotopos-geo`](./crates/geo) | Pure geospatial math: Haversine, geofencing, RSSI distance, altitude | ✅ implemented |
| [`kairotopos-totp`](./crates/totp) | RFC 6238 TOTP/HOTP and base32 primitives | ✅ implemented |
| [`kairotopos-provider-qr-dynamic`](./crates/provider-qr-dynamic) | Dynamic QR + TOTP presence provider (anti-replay) | ✅ implemented |
| [`kairotopos-provider-gnss`](./crates/provider-gnss) | GNSS: geofencing, mock-location and velocity-anomaly checks | ✅ implemented |
| [`kairotopos-provider-ble`](./crates/provider-ble) | BLE: iBeacon/Eddystone, RSSI distance, GATT challenge-response, Channel Sounding | ✅ implemented |
| [`kairotopos-provider-wifi`](./crates/provider-wifi) | Wi-Fi: BSSID matching, RSSI path-loss, 802.11mc RTT | ✅ implemented |
| [`kairotopos-provider-ip-net`](./crates/provider-ip-net) | IP/network egress: ASN, RTT, datacenter/VPN detection | ✅ implemented |
| [`kairotopos-provider-cellular`](./crates/provider-cellular) | Cellular: trusted cell + timing-advance distance | ✅ implemented |
| [`kairotopos-provider-baro`](./crates/provider-baro) | Barometric altitude: pressure band + altitude-jump detection | ✅ implemented |
| [`kairotopos-provider-imu`](./crates/provider-imu) | IMU: step counting + motion-variance gate | ✅ implemented |
| [`kairotopos-provider-ambient`](./crates/provider-ambient) | Ambient: noise/light/temperature cross-check | ✅ implemented |
| [`kairotopos-provider-uwb`](./crates/provider-uwb) | UWB: ToF distance + azimuth, secure-session relay protection | ✅ implemented |
| [`kairotopos-provider-nfc`](./crates/provider-nfc) | NFC: near-field tap, NDEF nonce + read counter | ✅ implemented |
| [`kairotopos-provider-ultrasonic`](./crates/provider-ultrasonic) | Ultrasonic: 18–22 kHz OOK nonce channel | ✅ implemented |
| [`kairotopos-provider-vlc`](./crates/provider-vlc) | VLC: light-code (OOK/Manchester) via camera | ✅ implemented |
| [`kairotopos-provider-cv`](./crates/provider-cv) | CV: local face match + liveness gate + optional VPS (not certified PAD) | ✅ implemented |
| [`kairotopos-provider-p2p-witness`](./crates/provider-p2p-witness) | P2P: Ed25519-signed co-presence quorum | ✅ implemented |
| [`kairotopos-provider-tee-attest`](./crates/provider-tee-attest) | TEE: App Attest / Play Integrity (integrity factor) | ✅ implemented |
| [`kairotopos-provider-biometric`](./crates/provider-biometric) | Biometric: OS device-ownership factor | ✅ implemented |
| [`kairotopos-provider-zk-location`](./crates/provider-zk-location) | ZK: Groth16 geofence-membership proof (server re-verified) | ✅ implemented |
| [`kairotopos-verifier`](./crates/verifier) | Stateful server verifier: challenge store + policy + evidence re-verification | ✅ implemented |
| [`kairotopos-attestation`](./crates/attestation) | Hardware attestation (App Attest + Play Integrity): X.509 chain, EAT/EAR, JWKS, DeviceCheck | ✅ implemented |
| [`kairotopos-camara`](./crates/camara) | CAMARA Device Location Verification adapter (server-side corroboration) | ✅ implemented |
| [`kairotopos-ffi`](./crates/ffi) | uniffi-rs 0.33 bindings: full domain mapping + 8 `*Source` callback bridges | ✅ implemented |

`kairotopos-ffi` maps the full core domain (challenge, policy, evidence, payload,
signing) on **uniffi 0.33** and adds **8 `*Source` callback bridges** — GNSS,
BLE, Wi-Fi, UWB, NFC, tee-attest, ultrasonic, biometric — see
[`crates/ffi/README.md`](./crates/ffi/README.md) for the exported operations and
the JSON encodings (`metadata_json`, `raw_json`, `rule_json`). The generated
Swift/Kotlin sources are checked in under [`bindings/swift`](./bindings/swift)
and [`bindings/kotlin`](./bindings/kotlin); see [`docs/BINDINGS.md`](./docs/BINDINGS.md).

`kairotopos-verifier` also ships a **stateful, server-authoritative**
[`ServerVerifier`](./crates/verifier/src/server.rs): it issues challenges into a
[`ChallengeStore`](./crates/verifier/src/store.rs) and consumes each nonce exactly
once (issue → consume), requires the payload's challenge to equal the stored
record, re-verifies the evidence it can check cryptographically (a provider with
no registered hook yields `EvidenceVerdict::NotApplicable` and its confidence is
zeroed fail-closed unless `allow_unverified_hints` opts in), re-evaluates the
server-side policy from a
[`PolicyRegistry`](./crates/verifier/src/policy_registry.rs), and rejects
`degraded` verifications by default. See
[`docs/SERVER-VERIFICATION.md`](./docs/SERVER-VERIFICATION.md),
[`docs/RESEARCH.md`](./docs/RESEARCH.md), and
[`docs/SECURITY-MODEL.md`](./docs/SECURITY-MODEL.md).

### Data flow

1. The **backend** issues a `PresenceChallenge` (id, nonce, expiry, optional geofence).
2. The **client** runs every provider referenced by a `Policy` through the
   `PresenceVerifier`. Unavailable sensors are replaced by fallback providers
   (graceful degradation).
3. The `PolicyEngine` folds per-provider `PresenceEvidence` into a single
   confidence score in `[0, 1]` using `AND`, `OR`, `weighted` and `threshold` rules.
4. The result is wrapped into a `PresencePayload`, signed with **Ed25519**, and
   sent to the server.
5. The **server** re-verifies authoritatively via the stateful
   `kairotopos-verifier::ServerVerifier` (signature → stored-challenge lookup →
   single-use nonce consume → audience/subject/action/policy binding → evidence
   re-verification → server-side policy re-evaluation).

## Build, test & code examples

```bash
cargo build --workspace --release
cargo test --workspace
```

Add the crates you need to your `Cargo.toml`:

```toml
[dependencies]
kairotopos-core = "0.1"
kairotopos-provider-qr-dynamic = "0.1"
```

### Example: QR-based presence proof

```rust
use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::policy::{Policy, Rule};
use kairotopos_core::provider::{PresenceProvider, ProviderRegistry};
use kairotopos_core::verifier::PresenceVerifier;
use kairotopos_provider_qr_dynamic::QrPresenceProvider;

// 1. Shared TOTP secret (base32), per checkpoint.
let secret = kairotopos_totp::base32_decode("JBSWY3DPEHPK3PXP")?;

// 2. The backend issues a challenge; the checkpoint renders it as a dynamic QR.
let challenge = ChallengeBuilder::new().ttl_ms(60_000).build()?;
let qr = QrPresenceProvider::new(secret.clone());
let scanned = qr.create_challenge_payload(&challenge)?; // encode into a QR

// 3. The prover scans the QR. The scanned payload travels as evidence
//    (`with_scanned_payload`), so the challenge itself is never modified —
//    which is what the server-authoritative flow requires.
let mut registry = ProviderRegistry::new();
registry.register(QrPresenceProvider::new(secret).with_scanned_payload(scanned));
let verifier = PresenceVerifier::new(registry);

// 4. Evaluate the policy.
let policy = Policy {
    id: "qr-only".into(),
    rule: Rule::provider("qr-dynamic"),
    threshold: None,
    fallbacks: vec![],
    min_contributors: None,
    privacy_profile: None,
    require_distance_bounded: false,
};
let payload = verifier.verify(&policy, &challenge, now_ms(), None)?;
assert_eq!(payload.result.decision, PresenceDecision::Accepted);
```

### Example: multi-factor policy with graceful degradation

```rust
use kairotopos_core::policy::{Policy, Rule, WeightedEntry};

let policy = Policy {
    id: "front-door".into(),
    // BLE proximity AND at least one weighted location source.
    rule: Rule::All(vec![
        Rule::provider("ble"),
        Rule::Weighted(vec![
            WeightedEntry { rule: Rule::provider("gnss"), weight: Some(2.0) },
            WeightedEntry { rule: Rule::provider("wifi"), weight: Some(1.0) },
        ]),
    ]),
    threshold: Some(0.7),
    // If GNSS is disabled by the OS, fall back to Wi-Fi.
    fallbacks: vec!["wifi".to_string()],
    min_contributors: None,
    privacy_profile: None,
    require_distance_bounded: false,
};
```

### Example: server-side verification (authoritative)

```rust
use std::sync::Arc;

use kairotopos_core::policy::policy_hash;
use kairotopos_core::signer::Ed25519Signer;
use kairotopos_verifier::{
    ChallengeIssuer, InMemoryChallengeStore, PolicyRegistry, ServerVerifier, SingleKeyRegistry,
    VerifyContext,
};

// Server setup: the policy allow-list, the single-use challenge store and the
// subject → public-key registry all live on the server.
let signer = Ed25519Signer::generate(None);
let mut policies = PolicyRegistry::new();
policies.register(policy.clone());
let policy_hash = policy_hash(&policy)?;
let store = Arc::new(InMemoryChallengeStore::new());
let issuer = ChallengeIssuer::new(store.clone());
let keys = Arc::new(SingleKeyRegistry::new("alice", signer.public_key_bytes()));
let server = ServerVerifier::new(store, keys, policies);

// Server issues a single-use challenge bound to subject/action/policy/audience.
let challenge = issuer.issue(
    "alice", "enter", &policy.id, policy_hash, "kiosk-7", None, Some(60_000),
)?;

// Client: run the providers and sign the resulting payload.
let payload = client_verifier.verify(&policy, &challenge, now_ms(), None)?;
let envelope = signer.sign_payload(&payload)?;

// Server: authoritative verification — signature, stored challenge, single-use
// nonce consume, audience/subject/action/policy binding, evidence hooks and
// server-side policy re-evaluation.
let ctx = VerifyContext {
    expected_audience: "kiosk-7".into(),
    subject: "alice".into(),
    action: "enter".into(),
};
let result = server.verify(&envelope, &ctx)?;
assert!(result.valid);
```

> The older `PresencePayloadVerifier` only checks signature, schema and expiry —
> it is **not** authoritative (no stored-challenge binding, no single-use nonce,
> no evidence re-verification). Prefer `ServerVerifier`; see
> [`docs/SERVER-VERIFICATION.md`](./docs/SERVER-VERIFICATION.md) and the runnable
> [`examples/quickstart`](./examples/quickstart).

## Core concepts

### `PresenceProvider`

The single contract every sensor plugin implements:

```rust
pub trait PresenceProvider: Send + Sync {
    fn id(&self) -> ProviderId;
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence>;
}
```

### Policy Engine

The engine evaluates a recursive rule tree over the collected evidence:

- `Rule::Provider` — a leaf referencing one provider.
- `Rule::All` — logical **AND** (weakest-link confidence).
- `Rule::Any` — logical **OR** (strongest contributor).
- `Rule::Weighted` — weighted average over children.
- `Rule::Threshold` — hard gate that zeroes out an insufficient child.

### Graceful degradation

When a provider referenced by a policy is unavailable (or blocked by the OS),
the `PresenceVerifier` substitutes the first available entry from `fallbacks`
and marks the result as `degraded`.

### Anti-spoofing primitives

- **Nonce / challenge-response** — every verification is bound to a fresh, single-use nonce.
- **Short TTL** — challenges and attestations expire in seconds, not minutes.
- **TOTP binding** — the QR provider embeds a time-based token so a forwarded
  screenshot cannot be replayed later.
- **Ed25519 canonical signing** — payloads are signed over a deterministic JSON
  serialization, so any tampering invalidates the signature.

## Provider roadmap

Legend: ✅ implemented. Every provider in the roadmap is implemented.

### 1. Radiofrequency & Network

- `provider-gnss` — GPS/GLONASS/Galileo, geofencing, ephemeris and `isMocked` spoofing checks. ✅
- `provider-ble` — iBeacon/Eddystone scanning, RSSI distance, GATT crypto challenge-response, BLE 6.x Channel Sounding. ✅
- `provider-wifi` — BSSID matching, radio fingerprinting, Wi-Fi RTT (802.11mc). ✅
- `provider-uwb` — Ultra-Wideband ToF distance/angle (±10 cm) with relay protection. ✅
- `provider-nfc` — ≤4 cm near-field, NDEF and NTAG 424 DNA crypto signatures. ✅
- `provider-cellular` — Cell ID / LAC-TAC triangulation and Timing Advance. ✅
- `provider-ip-net` — ASN/BGP, RTT to regional nodes, VPN/proxy detection. ✅

### 2. Audio & Visual

- `provider-ultrasonic` — inaudible 18–22 kHz codes via speaker/microphone. ✅
- `provider-qr-dynamic` — dynamic QR refreshed every few seconds via TOTP. ✅
- `provider-vlc` — Visible Light Communication (Li-Fi) via camera. ✅
- `provider-cv` — local face-embedding match, liveness threshold gate, visual localization (VPS); not a certified PAD — prefer platform biometrics for device ownership. ✅

### 3. Sensors & Environment

- `provider-imu` — accelerometer/gyro/magnetometer step and motion patterns. ✅
- `provider-baro` — barometer floor/altitude estimation. ✅
- `provider-ambient` — cross-checking ambient noise, light or temperature. ✅

### 4. Social, Hardware & Crypto

- `provider-p2p-witness` — mutual crypto presence proof from nearby trusted devices. ✅
- `provider-tee-attest` — Apple App Attest / Google Play Integrity attestation. ✅
- `provider-biometric` — local device ownership via fingerprint/FaceID. ✅
- `provider-zk-location` — zero-knowledge proof of being inside a polygon without revealing coordinates. ✅

## Documentation

- [`docs/PROVIDERS.md`](./docs/PROVIDERS.md) — per-provider API reference (source traits, config defaults, confidence ceilings, anti-spoof signals).
- [`docs/SERVER-VERIFICATION.md`](./docs/SERVER-VERIFICATION.md) — stateful, server-authoritative verifier (`ServerVerifier`, `ChallengeStore`, `PolicyRegistry`).
- [`docs/SECURITY-MODEL.md`](./docs/SECURITY-MODEL.md) — normative threat model & security claims.
- [`docs/ATTESTATION.md`](./docs/ATTESTATION.md) — hardware-bound signing + App Attest / Play Integrity verification.
- [`docs/ATTESTATION-BREADTH.md`](./docs/ATTESTATION-BREADTH.md) — attestation breadth: EAT/EAR, key rotation, OEM fallbacks.
- [`docs/PRIVACY.md`](./docs/PRIVACY.md) — privacy & redaction in the signed payload.
- [`docs/SECURE-RANGING.md`](./docs/SECURE-RANGING.md) — real distance bounding for UWB / Wi-Fi RTT / BLE.
- [`docs/CAMARA.md`](./docs/CAMARA.md) — CAMARA / GSMA Device Location Verification adapter.
- [`docs/H3-ZK.md`](./docs/H3-ZK.md) — H3-based ZK geofence-membership evaluation.
- [`docs/BINDINGS.md`](./docs/BINDINGS.md) — generated Swift/Kotlin bindings.
- [`docs/ZK-LOCATION.md`](./docs/ZK-LOCATION.md) — zk-location provider design & implementation.
- [`docs/RESEARCH.md`](./docs/RESEARCH.md) — technology landscape & action list.
- [`docs/ROADMAP-NEXT.md`](./docs/ROADMAP-NEXT.md) — next-iteration roadmap: workstreams W0–W13, waves, priorities, owner-question matrix.
- [`docs/RESEARCH-NEXT.md`](./docs/RESEARCH-NEXT.md) — research addendum: risk scoring, evidence-vector standards, hardware keys, offline, capacity, retry, ranging.
- [`docs/QUICKSTART.md`](./docs/QUICKSTART.md) — runnable quickstart walkthrough (`examples/quickstart`).
- [`docs/REPORT.ru.md`](./docs/REPORT.ru.md) — полный обзор-погружение (на русском, с English summary).
- [`docs/HABR.ru.md`](./docs/HABR.ru.md) — статья-разбор для Хабра (на русском, готова к публикации).
- [`docs/PUBLISHING.md`](./docs/PUBLISHING.md) — публикация крейтов на crates.io (порядок, лимиты, скрипт).

## Repository layout

```text
kairotopos/
├── .github/workflows/ci.yml
├── Cargo.toml            # workspace
├── rustfmt.toml
├── bindings/             # generated Swift/Kotlin (uniffi 0.33)
│   ├── swift/
│   └── kotlin/
├── docs/                 # design & reference docs
├── examples/             # runnable quickstart (kairotopos-examples)
├── scripts/              # gen-bindings, publish-crates
├── fuzz/                 # cargo-fuzz targets
└── crates/
    ├── core/                # platform-agnostic kernel
    ├── geo/                 # pure geospatial math
    ├── totp/                # RFC 6238 primitives
    ├── provider-qr-dynamic/
    ├── provider-gnss/       # reference *Source pattern
    ├── provider-ble/
    ├── provider-wifi/
    ├── provider-ip-net/
    ├── provider-cellular/
    ├── provider-baro/
    ├── provider-imu/
    ├── provider-ambient/
    ├── provider-uwb/
    ├── provider-nfc/
    ├── provider-ultrasonic/
    ├── provider-vlc/
    ├── provider-cv/
    ├── provider-p2p-witness/
    ├── provider-tee-attest/
    ├── provider-biometric/
    ├── provider-zk-location/  # Groth16 geofence proof
    ├── attestation/         # App Attest + Play Integrity verification
    ├── camara/              # CAMARA DLV adapter
    ├── verifier/            # server-side validation
    └── ffi/                 # uniffi-rs bindings
```

## Release

Release history lives in [`CHANGELOG.md`](./CHANGELOG.md); the tag/build/publish
checklist is in [`docs/RELEASE.md`](./docs/RELEASE.md). Library crates are
published on crates.io under `kairotopos-*` — see
[`docs/PUBLISHING.md`](./docs/PUBLISHING.md) for the dependency order, rate
limits and the resumable publish script.

## Development

```bash
cargo fmt --all --check        # formatting
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the full contribution guide.

## Security

Please report vulnerabilities privately — see [SECURITY.md](./SECURITY.md).

## License

[MIT](./LICENSE) © KU-KUmber and the Kairotopos contributors.
