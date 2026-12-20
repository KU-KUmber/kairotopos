# kairotopos-ffi

uniffi-rs (proc-macro mode, `uniffi` 0.33, locked to 0.33.0) bindings that
expose the Kairotopos core to Swift and Kotlin.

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
| `src/bridge.rs` | shared bridge types/helpers (`AvailabilityReport`, `PermissionReport`, challenge validation, error mapping) |
| `src/gnss.rs` | GNSS `*Source` callback bridge (`GnssSourceCallback`, adapter, exports) |
| `src/ble.rs` | BLE `*Source` callback bridge (`BleSourceCallback`, adapter, config mirror, exports) |
| `src/wifi.rs` | Wi-Fi `*Source` callback bridge (`WifiSourceCallback`, adapter, config mirror, exports) |
| `src/uwb.rs` | UWB `*Source` callback bridge (`UwbSourceCallback`, adapter, config mirror, exports) |
| `src/nfc.rs` | NFC `*Source` callback bridge (`NfcSourceCallback`, adapter, config mirror, exports) |
| `src/tee_attest.rs` | TEE attestation `*Source` callback bridge (`TeeAttestSourceCallback`, adapter, config mirror, exports) |
| `src/ultrasonic.rs` | Ultrasonic `*Source` callback bridge (`UltrasonicSourceCallback`, adapter, config mirror, emit + verify exports) |
| `src/biometric.rs` | Biometric `*Source` callback bridge (`BiometricSourceCallback`, adapter, config mirror, exports) |
| `src/tests.rs` | unit tests (conversions, JSON, sign/verify, all callback bridges) |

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
| `AvailabilityReport`, `PermissionReport` | `core::provider::{AvailabilityReport, PermissionReport}` | lossless mirrors shared by all callback bridges |
| `GnssFix` | `provider-gnss::GnssFix` | lossless reading mirror for the GNSS bridge |
| `BleAdvertisement`, `Ibeacon`, `EddystoneUid` | `provider-ble::*` | lossless reading mirrors for the BLE bridge |
| `WifiAp` | `provider-wifi::WifiAp` | lossless reading mirror for the Wi-Fi bridge |
| `UwbRange`, `UwbSecurityMode`, `UwbAzimuthSector` | `provider-uwb::*` (`UwbAzimuthSector` mirrors the `(f64, f64)` tuple) | lossless reading mirrors for the UWB bridge |
| `NfcTag`, `NfcCounterWatermark` | `provider-nfc::NfcTag` / helper | lossless reading mirror + seeded per-UID high-water mark |
| `AttestationResult`, `AttestPlatform` | `provider-tee-attest::*` | lossless reading mirrors for the tee-attest bridge |
| `AudioFrames` | `provider-ultrasonic::AudioFrames` | lossless reading mirror for the ultrasonic bridge |
| `BiometricResult`, `BiometricModality` | `provider-biometric::*` | lossless reading mirrors for the biometric bridge |
| `BleProviderConfig`, `WifiProviderConfig`, `UwbProviderConfig`, `NfcProviderConfig`, `TeeAttestProviderConfig`, `UltrasonicProviderConfig`, `BiometricProviderConfig` | provider `*ProviderConfig` types | lossless configuration mirrors for the `*_verify_with_config` variants |
| `Challenge` | — (legacy) | original trimmed scaffold record, kept unchanged |

Every fallible mirror has `to_core()` / `from_core()` conversions returning
`Result<_, FfiError>`. `from_core()` re-validates, so a `NaN`/`inf` can never
cross the boundary. The deliberate exceptions are the callback-bridge
**reading** and **configuration** mirrors listed above: they are mapped
losslessly and the provider applies its fail-closed checks (for example invalid
GNSS coordinates / non-finite accuracy → `Ok(evidence { confidence: 0.0 })`;
`is_mocked` → zero confidence + `anti_spoof.mock_location_detected = true`).
Mapping those to adapter errors would turn verification rejections into
operational failures. Configuration mirrors are passed to the provider's
`with_config`, which sanitizes invalid values to defaults.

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
| `ble_check_availability` / `ble_request_permissions` / `ble_verify` / `ble_verify_with_config(callback, config, challenge_secret, challenge, now_ms)` | BLE callback bridge |
| `wifi_check_availability` / `wifi_request_permissions` / `wifi_verify` / `wifi_verify_with_config(callback, config, challenge, now_ms)` | Wi-Fi callback bridge |
| `uwb_check_availability` / `uwb_request_permissions` / `uwb_verify` / `uwb_verify_with_config(callback, config, peer_id, challenge, now_ms)` | UWB callback bridge |
| `nfc_check_availability` / `nfc_request_permissions` / `nfc_verify` / `nfc_verify_with_config(callback, config, hmac_key, last_accepted_counters, challenge, now_ms)` | NFC callback bridge |
| `tee_attest_check_availability` / `tee_attest_request_permissions` / `tee_attest_verify` / `tee_attest_verify_with_config(callback, config, challenge, now_ms)` | TEE attestation callback bridge |
| `ultrasonic_check_availability` / `ultrasonic_request_permissions` / `ultrasonic_verify` / `ultrasonic_verify_with_config(callback, config, challenge, now_ms)` / `ultrasonic_play_nonce` / `ultrasonic_play_nonce_with_config` | Ultrasonic callback bridge (capture + emit) |
| `biometric_check_availability` / `biometric_request_permissions` / `biometric_verify` / `biometric_verify_with_config(callback, config, reason, challenge, now_ms)` | Biometric callback bridge |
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

## Native `*Source` callback bridges

uniffi cannot export Rust traits. Each provider's `*Source` trait therefore gets
a callback bridge: a `#[uniffi::export(callback_interface)]` trait with the same
methods using FFI-safe mirrors, a `Callback*Source` Rust adapter that implements
the provider's real `*Source` trait, and exported functions that run the
unmodified provider over the callback. The pattern (shown for the reference GNSS
bridge):

```text
Swift/Kotlin (CLLocationManager / FusedLocationProvider, CoreBluetooth, ...)
    implements <Provider>SourceCallback       #[uniffi::export(callback_interface)]
            │  uniffi callback vtable
            ▼
Callback<Provider>Source : kairotopos_provider_<...>::<Provider>Source   (Rust adapter)
            │
            ▼
<Provider>PresenceProvider (pure logic: validation + anti-spoof checks)
```

### Capability matrix

| Provider id | Callback trait | Adapter | Exports | Config mirror |
| --- | --- | --- | --- | --- |
| `gnss` | `GnssSourceCallback` | `CallbackGnssSource` | `gnss_check_availability`, `gnss_request_permissions`, `gnss_verify` | — (default config only) |
| `ble` | `BleSourceCallback` | `CallbackBleSource` | `ble_check_availability`, `ble_request_permissions`, `ble_verify`, `ble_verify_with_config` | `BleProviderConfig` |
| `wifi` | `WifiSourceCallback` | `CallbackWifiSource` | `wifi_check_availability`, `wifi_request_permissions`, `wifi_verify`, `wifi_verify_with_config` | `WifiProviderConfig` |
| `uwb` | `UwbSourceCallback` | `CallbackUwbSource` | `uwb_check_availability`, `uwb_request_permissions`, `uwb_verify`, `uwb_verify_with_config` | `UwbProviderConfig` |
| `nfc` | `NfcSourceCallback` | `CallbackNfcSource` | `nfc_check_availability`, `nfc_request_permissions`, `nfc_verify`, `nfc_verify_with_config` | `NfcProviderConfig` |
| `tee-attest` | `TeeAttestSourceCallback` | `CallbackTeeAttestSource` | `tee_attest_check_availability`, `tee_attest_request_permissions`, `tee_attest_verify`, `tee_attest_verify_with_config` | `TeeAttestProviderConfig` |
| `ultrasonic` | `UltrasonicSourceCallback` | `CallbackUltrasonicSource` | `ultrasonic_check_availability`, `ultrasonic_request_permissions`, `ultrasonic_verify`, `ultrasonic_verify_with_config`, `ultrasonic_play_nonce`, `ultrasonic_play_nonce_with_config` | `UltrasonicProviderConfig` |
| `biometric` | `BiometricSourceCallback` | `CallbackBiometricSource` | `biometric_check_availability`, `biometric_request_permissions`, `biometric_verify`, `biometric_verify_with_config` | `BiometricProviderConfig` |

Not bridged in this crate: `qr-dynamic` (pure data; no `*Source` trait),
`ip-net`, `cellular`, `baro`, `imu`, `ambient`, `vlc`, `cv`, `p2p-witness`, and
`zk-location`. Evidence from those paths is still fused through
`evaluate_policy`; a generic `ProviderRegistry` bridge remains future work.

Platform gaps (RESEARCH §6.14) are the native layer's responsibility: iOS has no
public Wi-Fi RTT (so `WifiSourceCallback::range` should return `Ok(None)` and
RSSI-only evidence stays capped at 0.45); Play Integrity is unavailable on
HMS/AOSP devices; UWB on iOS is restricted to NearbyInteraction sessions. The
bridge transports the native verdict; it cannot manufacture platform capability.

### Shared semantics

Every `*_verify(callback, challenge, now_ms)` (and every
`*_verify_with_config`):

* converts the challenge mirror, validates it with `validate_challenge` at
  `now_ms` (system clock when `None`), pins the provider's clock to that value,
  and runs it with the default configuration;
* returns `Ok(PresenceEvidence)` for every completed verification. A rejected
  claim is `Ok(evidence { confidence: 0.0, .. })`, with `raw_json` /
  `anti_spoof` carrying the provider's diagnostics;
* returns `Err` only for operational failures: an invalid/expired challenge
  (`InvalidChallenge`, before any callback is consulted), a system clock error,
  or a callback `Err`. A callback `Err` becomes `Error::Provider` →
  `FfiError::Provider("provider: detail")` (e.g. `"ble: scan failed"`);
* passes callback readings through losslessly. Invalid, mocked, stale, replayed
  or out-of-range *data* is never turned into an adapter error — the provider
  applies its own fail-closed checks.

In generated bindings, Swift throws `FfiError.<Variant>(...)`; Kotlin throws the
generated `FfiException.<Variant>(...)` subclass (e.g.
`FfiException.Provider("...")`). `*_check_availability` /
`*_request_permissions` forward to the callback through the same adapter and
return the `AvailabilityReport` / `PermissionReport` mirrors.

`*_verify_with_config` passes the config mirror to the provider's `with_config`,
which **sanitizes** invalid values to defaults (the providers' Rust `validate()`
is not exposed). The BLE, Wi-Fi, NFC and TEE-attest default configurations
enroll no trust anchors / award no positive confidence, so their plain
`*_verify` calls can only return zero-confidence evidence; use the config
variants to enroll anchors.

### GNSS (`gnss`)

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
* `gnss_verify(callback, challenge, now_ms)` validates the challenge at
  `now_ms` (system clock when `None`), then runs the unmodified
  `GnssPresenceProvider` with its default configuration and its `now_ms` pinned
  to that value. It returns `Err` only for operational/challenge failures.
* `gnss_check_availability` / `gnss_request_permissions` forward to the
  callback through the same adapter.
* `GnssFix` values are passed through losslessly; the provider rejects invalid
  coordinates/accuracy itself. `recent_fixes` entries are passed through as-is.
* Custom `GnssProviderConfig` tuning is not exposed.

### BLE (`ble`)

`BleSourceCallback`: `check_availability()`, `request_permissions()`,
`scan(timeout_ms) -> Result<Vec<BleAdvertisement>, FfiError>`,
`gatt_challenge(address, challenge) -> Result<Option<Vec<u8>>, FfiError>`.

* `scan` returns the advertisements observed; the provider always passes its
  fixed 5 000 ms scan window. An empty list is data (zero confidence).
* `gatt_challenge` is called only when a non-empty `challenge_secret` is passed
  to `ble_verify_with_config` and a trusted beacon is fresh and in range.
  `Ok(None)` = the beacon has no GATT challenge-response service → passive path;
  `Ok(Some(response))` must equal
  `gatt_challenge_response(secret, challenge_nonce, address)` (HMAC-SHA256);
  the provider also enforces `gatt_latency_ms`. `Err` is an operational failure.
* Defaults: no trust anchors → zero confidence. `challenge_secret: None` keeps
  the provider passive (capped at `passive_confidence_cap` = 0.45); with a
  secret, a GATT-verified beacon reaches `base_confidence` (0.9).
* Native side: CoreBluetooth (iOS); `BluetoothLeScanner` + GATT (Android).

### Wi-Fi (`wifi`)

`WifiSourceCallback`: `check_availability()`, `request_permissions()`,
`scan() -> Result<Vec<WifiAp>, FfiError>`,
`range(bssid) -> Result<Option<f64>, FfiError>`.

* `scan` returns the visible APs; `range` is called only for a trusted AP that
  carried no in-scan `rtt_distance_m`, and returns `Ok(None)` when 802.11mc RTT
  is unsupported or did not resolve.
* Config mirrors `WifiProviderConfig` (`min_independent_aps` is a `u32` on the
  wire). With RTT corroboration the confidence is `base_confidence` (0.85);
  RSSI-only evidence is capped at 0.45. Relay (`raw["relay_detected"]`) and
  amplifier (`raw["amplifier_detected"]`) heuristics reject with 0 confidence.
* Native side: Android `WifiManager` scan + `WifiRttManager` (802.11mc) on
  supported devices; iOS has no public Wi-Fi RTT.

### UWB (`uwb`)

`UwbSourceCallback`: `check_availability()`, `request_permissions()`,
`range_once(peer_id) -> Result<UwbRange, FfiError>`,
`start_secure_session(peer_id, nonce) -> Result<UwbRange, FfiError>`.

* Default configuration requires a secure session (calls
  `start_secure_session` with the challenge nonce bytes) and uses the
  conservative `UwbSecurityMode::ApplicationToken` mode: a clean range tops out
  at 0.45 and reports `anti_spoof.distance_bounded = Some(false)`. An empty
  `session_token` is rejected as a replay (`raw["rejection_reason"] =
  "insecure_session"`).
* `uwb_verify_with_config` mirrors `UwbProviderConfig` (including
  `UwbSecurityMode::ProvisionedSts`, the only distance-bounded mode, and
  `UwbAzimuthSector`) and accepts an optional `peer_id` override. Without an
  override the peer comes from challenge metadata `uwb_peer_id` / `peer_id`,
  else the empty peer id (native default/bonded peer).
* Native side: AndroidX UWB / Android 16 `RangingManager` (provisioned STS);
  Apple NearbyInteraction (not a PHY-level distance-bound source — keep
  `ApplicationToken` unless the native layer can genuinely assert
  `ProvisionedSts`).

### NFC (`nfc`)

`NfcSourceCallback`: `check_availability()`, `request_permissions()`,
`read_tag() -> Result<NfcTag, FfiError>`,
`read_challenge_hmac(uid, challenge) -> Result<Vec<u8>, FfiError>`.

* `read_tag` returns the presented tag (UID, optional raw NDEF payload,
  optional informational `hmac_message`, read counter, read time); `Err` means
  no tag presented / reader I/O error.
* The provider requires the NDEF payload to contain the challenge nonce (UTF-8)
  by default, a read counter strictly above the per-UID watermark, and a fresh
  read. `read_challenge_hmac` is called only when `hmac_key` is passed; the
  response must equal `challenge_hmac_response(key, uid, nonce)` (HMAC-SHA256;
  **not** NTAG 424 DNA AES-CMAC SDM — real SDM verification stays server-side in
  `kairotopos_provider_nfc::SdmVerifier`).
* **Replay watermark caveat:** each bridge call creates a fresh provider, so the
  in-memory high-water mark is discarded on return. `last_accepted_counters`
  seeds it for the call; a caller that wants cross-call replay protection must
  persist the last accepted counter natively and pass it in next time. A
  stateful session handle would be an additive extension.
* Native side: CoreNFC (iOS); Android NFC reader mode. The terminal writes the
  nonce into the tag NDEF payload (or provisions a matching payload).

### TEE attestation (`tee-attest`)

`TeeAttestSourceCallback`: `check_availability()`, `request_permissions()`,
`attest(nonce) -> Result<AttestationResult, FfiError>`.

* `attest` receives exactly `challenge.nonce.as_bytes()`; the returned
  `AttestationResult::nonce` must echo those bytes unchanged. The opaque
  `assertion` is preserved (base64url, no padding) in `raw_json` for the server.
  `Err` only for operational failures (hardware/network/service).
* The default `base_confidence` is **0.0** and the provider clamps it to at most
  **0.49**: a well-formed attestation is returned as zero-confidence evidence.
  Use `tee_attest_verify_with_config` to raise the ceiling (still < 0.5). Full
  App Attest / Play Integrity cryptography is verified server-side by
  `kairotopos-attestation` / the verifier, not in this crate.
* Native side: App Attest (iOS), Play Integrity (Android). Devices without GMS
  (HMS/AOSP) cannot produce a Play Integrity result; there is no Huawei Safety
  Detect bridge — the native callback must return `Err` or let the platform be
  rejected.

### Ultrasonic (`ultrasonic`)

`UltrasonicSourceCallback`: `check_availability()`, `request_permissions()`,
`play(samples, sample_rate_hz) -> Result<(), FfiError>`,
`capture(duration_ms) -> Result<AudioFrames, FfiError>`.

* `ultrasonic_verify` (defaults: 20 kHz carrier, 8 ms symbols, 2 s capture, 5 s
  freshness, `base_confidence = 0.45`) captures PCM and decodes it; it **never
  calls `play`**. A capture carrying the challenge nonce passes; malformed,
  stale, too quiet/noisy, or wrong-nonce captures fail closed with
  `raw["rejection_reason"]` and, for freshness/nonce failures,
  `replay_detected`.
* Emitting side: `ultrasonic_play_nonce(callback, nonce)` and
  `ultrasonic_play_nonce_with_config(callback, config, nonce)` encode the nonce
  into the OOK frame and send it through `play`, so a verifier terminal does not
  need to reimplement the codec in Swift/Kotlin.
* Native side: AVAudioEngine (iOS) / AudioRecord (Android), 18–22 kHz.

### Biometric (`biometric`)

`BiometricSourceCallback`: `check_availability()`, `request_permissions()`,
`authenticate(reason) -> Result<BiometricResult, FfiError>`.

* `authenticate` shows the OS prompt and returns its verdict. A failed or
  cancelled prompt is `Ok(BiometricResult { success: false, .. })` (data → zero
  confidence); `Err` is only for "no usable verdict" (scanner unavailable,
  prompt could not be shown).
* An accepted verdict is capped at `base_confidence` (default 0.45): biometrics
  prove **device ownership**, not location. The provider ignores
  `challenge.geo`. Liveness/PAD is delegated to the OS biometric stack.
* `biometric_verify_with_config` mirrors `BiometricProviderConfig`
  (`allowed_modalities`, `max_result_age_ms`, `base_confidence`) and accepts an
  optional prompt reason (`reason: None` keeps the provider default). An empty
  allowlist fails closed.
* Native side: LocalAuthentication — Face ID / Touch ID (iOS); Android
  `BiometricPrompt`.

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

`crates/ffi/Cargo.toml` adds `serde`, `serde_json`, and path dependencies on
the seven provider crates that own the bridged `*Source` traits
(`provider-ble`, `provider-wifi`, `provider-uwb`, `provider-nfc`,
`provider-tee-attest`, `provider-ultrasonic`, `provider-biometric`, plus the
original `provider-gnss`). No provider-crate logic was changed for the bridges;
the workspace `uniffi` version in the root `Cargo.toml` is the only root
manifest change. `Cargo.lock` records the new edges of `kairotopos-ffi` and the
uniffi 0.33.0 dependency set. `ARCHITECTURE.md`'s dependency graph
(`FFI → CORE, TOTP`) should be read as `FFI → CORE, TOTP, provider-*` for the
bridges.

## Checks

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cargo fmt -p kairotopos-ffi
cargo clippy -p kairotopos-ffi --all-targets -- -D warnings
cargo test -p kairotopos-ffi
```

Workspace gate: `cargo fmt --all`, `cargo clippy --workspace --all-targets --
-D warnings`, `cargo test --workspace` (all green; the FFI crate carries the
bridge + conversion tests).

`uniffi` was upgraded from 0.28 to **0.33.0** (latest on crates.io at the time
of the change). The existing proc-macro surface (`#[uniffi::export]`,
`#[uniffi::export(callback_interface)]`, `#[derive(uniffi::Record/Enum/Error)]`,
`uniffi::setup_scaffolding!()`) compiled unchanged, so no migration code was
needed. In 0.33 the bindgen CLI lives in the `uniffi` crate behind the `cli`
feature (the `uniffi_bindgen` crate is a library and has no binary):

```powershell
cargo install uniffi --version 0.33.0 --features cli --locked
cargo build -p kairotopos-ffi --lib
uniffi-bindgen generate --library target/debug/kairotopos_ffi.dll --language kotlin --out-dir bindings/kotlin
uniffi-bindgen generate --library target/debug/kairotopos_ffi.dll --language swift --out-dir bindings/swift
```

Validated against the built `kairotopos_ffi.dll` with `uniffi-bindgen` 0.33.0
(library mode): Kotlin (`uniffi/kairotopos_ffi/kairotopos_ffi.kt`) and Swift
(`kairotopos_ffi.swift` + `kairotopos_ffiFFI.h` / modulemap) bindings generate
successfully. The generated Swift protocols and Kotlin interfaces include
`GnssSourceCallback`, `BleSourceCallback`, `WifiSourceCallback`,
`UwbSourceCallback`, `NfcSourceCallback`, `TeeAttestSourceCallback`,
`UltrasonicSourceCallback`, `BiometricSourceCallback`, and the generated
functions include every `*Verify` / `*VerifyWithConfig` / `ultrasonicPlayNonce*`
export plus the rich `FfiError` enum. (`ktlint` / `swift-format` were not
installed, so uniffi only warned that it could not auto-format the generated
sources.)
