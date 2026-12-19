# Providers — API reference

Reference for the **implemented** presence providers: `qr-dynamic` and `gnss`.
The architecture behind every provider (the `*Source` injection seam, the
confidence model, and the FFI-mappable struct rules) lives in
[`ARCHITECTURE.md`](../ARCHITECTURE.md); the build order lives in
[`PLANNING.md`](../PLANNING.md).

All providers implement the same contract from `kairotopos-core`:

```rust
pub trait PresenceProvider: Send + Sync {
    fn id(&self) -> ProviderId;                       // e.g. "gnss", "qr-dynamic"
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence>;
}
```

**Fail-closed rule:** a provider returns `Err` only for an operational failure
(the underlying sensor read failed). Every *verification* rejection is
`Ok(PresenceEvidence { confidence: 0.0, .. })`, so "sensor rejected the claim"
stays distinct from "sensor is broken".

---

## `qr-dynamic` — `kairotopos-provider-qr-dynamic`

Dynamic QR + TOTP. Proves presence by requiring the prover to scan a QR whose
payload carries a fresh TOTP token bound to the challenge nonce. Because the
token is cryptographically bound and short-lived, a forwarded screenshot cannot
be replayed later.

### Source trait

None. This provider is **pure software**: TOTP and JSON need no sensor, and the
camera scan is performed by the application layer. The scanned payload is fed
back through `challenge.metadata["qrPayload"]` as a JSON string (see the flow
below).

### Configuration

`QrPresenceProvider` uses a builder rather than a `Config` struct:

| Method | Type | Default | Meaning |
| --- | --- | --- | --- |
| `new(secret)` | `Vec<u8>` | — | shared TOTP secret (raw bytes, e.g. from `base32_decode`) |
| `.digits(v)` | `u32` | `6` | TOTP token length |
| `.step_seconds(v)` | `u64` | `30` | TOTP time-step period |
| `.window(v)` | `i64` | `1` | accepted time-step window (`±window`) |
| `.issuer(v)` | `impl Into<String>` | `None` | optional `issuer` string echoed in the QR payload |
| `.now_ms(v)` | `u64` | `None` | deterministic-clock override for tests |

### Flow

1. The verifier calls `create_challenge_payload(&challenge)`, which emits a
   `QrChallengePayload` JSON document (`v`, `challenge_id`, `nonce`, `totp`,
   `issued_at`, optional `issuer`) to display as a QR.
2. The prover scans it and the app writes the raw JSON back into
   `challenge.metadata["qrPayload"]`.
3. `verify` checks, in order: nonce + challenge-id binding, no future-issued
   payload, scan age ≤ `MAX_SCAN_AGE_MS` (60 s), then TOTP validity.

### Confidence model

- **Success → `1.0`.** A valid challenge-response QR is treated as full proof,
  so this provider can reach the top of the `[0, 1]` scale.
- **Any rejection → `0.0`** (fail-closed).

### Anti-spoof signals emitted

| Condition | Signals |
| --- | --- |
| Missing / unparseable `qrPayload` | `AntiSpoofSignals::default()` (all `None`), confidence `0.0` |
| Nonce or challenge-id mismatch | `replay_detected: Some(true)` |
| `issued_at` in the future | `replay_detected: Some(true)` |
| Scan age > 60 s | `replay_detected: Some(true)` |
| TOTP invalid | `replay_detected: Some(true)` |
| Valid scan | `replay_detected: Some(false)`, `timestamp_delta_ms: Some(scan_age_ms)` |

---

## `gnss` — `kairotopos-provider-gnss`

GNSS provider (the reference `*Source` implementation). Proves — *weakly* — that
the device is inside a geofence, and applies anti-spoof checks. A GNSS fix is a
**self-asserted location claim**, not a challenge-response proof, so this
provider defaults to a confidence ceiling below `1.0` and must be fused with a
stronger modality (QR / BLE-GATT / NFC) to reach high assurance.

### Source trait

The hardware abstraction the native/FFI layer implements:

```rust
pub trait GnssSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    fn current_fix(&self) -> Result<GnssFix>;
    fn recent_fixes(&self, window_ms: u64) -> Vec<GnssFix>;
}
```

The provider delegates `check_availability` / `request_permissions` straight to
the source and holds it as `Arc<dyn GnssSource>`.

### Reading struct — `GnssFix`

FFI-mappable by design (primitives + `Option` fields only):

```rust
pub struct GnssFix {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_m: Option<f64>,
    pub horizontal_accuracy_m: f64,   // 68% CEP, meters; finite and >= 0
    pub speed_mps: Option<f64>,
    pub bearing_deg: Option<f64>,
    pub utc_time_ms: u64,
    pub satellites_used: u8,
    pub is_mocked: bool,              // OS-reported mock-location flag
}
```

### Configuration — `GnssProviderConfig`

Implements `Default` and `validate()`; `with_config` sanitizes invalid fields to
their defaults so the provider can never emit non-finite confidence.

| Field | Default | Meaning |
| --- | --- | --- |
| `max_velocity_mps` | `250.0` | reject implied speed above this (m/s) |
| `min_satellites` | `4` | minimum satellites for a usable fix |
| `max_horizontal_accuracy_m` | `50.0` | reject fixes above this accuracy (m) |
| `max_fix_age_ms` | `30_000` | reject fixes older than this (ms) |
| `velocity_window_ms` | `10_000` | trailing window for velocity analysis |
| `base_confidence` | `0.9` | upper bound for a clean fix (`[0, 1]`) |

### Verification order

Structural sanity (coordinate/accuracy validity) → OS mock flag → geofence
(radius + polygon, all present constraints must hold) → quality thresholds
(satellites, accuracy, fix age) → velocity anomaly → confidence.

### Confidence model (caps below `1.0`)

A clean fix is scored as `base_confidence` (default `0.9`) scaled by two quality
factors, then clamped to `[0, 1]`:

```text
accuracy_factor  = 1 - clamp(horizontal_accuracy_m / max_horizontal_accuracy_m, 0, 1)
satellite_factor = clamp(satellites_used / 8, 0, 1)
confidence       = clamp(base_confidence * accuracy_factor * satellite_factor, 0, 1)
```

Because `accuracy_factor ≤ 1` and `satellite_factor ≤ 1`, the maximum is exactly
`base_confidence = 0.9` — GNSS never reaches full proof on its own, by design.
This is the concrete example of the **`< 1.0` confidence cap** for intrinsically
weak, self-asserted claims (contrast with `qr-dynamic`, which is
challenge-response and therefore may return `1.0`).

### Anti-spoof signals emitted

| Condition | Signals |
| --- | --- |
| `fix.is_mocked == true` | `mock_location_detected: Some(true)`, confidence `0.0` |
| Velocity anomaly over trailing window | `velocity_anomaly: Some(true)`, confidence `0.0` |
| Invalid coordinates/accuracy, geofence miss, or quality/age failure | confidence `0.0`, `anti_spoof: None` |
| Clean fix | confidence `> 0` (≤ `0.9`), `anti_spoof: None` |

---

## How to add a provider

Distilled from [`ARCHITECTURE.md` §5](../ARCHITECTURE.md#5-provider-framework--adding-a-new-provider).
A new provider `foo` means a new crate `kairotopos-provider-foo` and, at most,
one new `EvidenceKind` variant.

### Checklist

1. **Create the crate** `crates/provider-foo/`, add it to the workspace
   `members`, and depend on `kairotopos-core` (plus `kairotopos-geo` /
   `kairotopos-totp` only if needed).
2. **Define reading struct(s)** with FFI-mappable field types only.
3. **Define the `*Source` trait** mirroring `GnssSource`: `Send + Sync`, with
   `check_availability()`, `request_permissions()`, and the sensor reads the
   verification needs. The native/FFI layer implements it; the provider crate
   never touches the OS.
4. **Implement `PresenceProvider`**:
   - `id()` → a stable `&str` (`"foo"`).
   - `check_availability()` / `request_permissions()` → delegate to the source.
   - `verify()` → read from the source, apply anti-spoof checks in a fixed,
     deterministic order (structural sanity → OS spoof flags → spatial
     constraints → quality → anomaly → confidence), and return `Ok(evidence)`.
5. **Compute confidence** in `[0, 1]` and set `anti_spoof` flags. A
   self-asserted claim should cap its confidence below `1.0`; only
   challenge-response modalities may return `1.0`.
6. **Add a config struct** with `Default` for thresholds, and a
   `with_now_ms(..)` override for deterministic tests.
7. **Write unit tests** with a `Mock*Source` implementing the trait.
8. **Register** the provider in a `ProviderRegistry` at the call site.

### `*Source` injection pattern (canonical shape)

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

This keeps `verify` synchronous and deterministic while the native
implementation of `FooSource` lives entirely outside the crate.

### FFI-mappable struct rules (non-negotiable)

Reading structs must cross into Swift/Kotlin via uniffi from the first commit:

1. Fixed-size byte arrays → `Vec<u8>` (not `[u8; N]`).
2. **No tuples** — use named struct fields.
3. Primitives (`bool`, `u8/u16/u32/u64`, `i32`, `f64`), `String`, `Option<T>`,
   `Vec<T>`, and `HashMap<String, T>` are mappable.
4. `serde_json::Value` is **not** mappable: pass `metadata` as a JSON `String`
   and parse on the Rust side.
5. Enums with payloads map to `uniffi::Enum` with associated fields; fieldless
   enums map to `uniffi::Enum` without data.
6. Never let `f64::NAN` cross the boundary — validate/normalize first.
7. Records destined for FFI derive `uniffi::Record`; provider-internal structs
   stay `Debug + Clone + PartialEq`.
