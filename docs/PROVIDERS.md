# Providers — API reference

Reference for every implemented presence provider (including `zk-location`).
The architecture behind each provider (the `*Source` injection seam, the
confidence model, the FFI-mappable struct rules) lives in
[`ARCHITECTURE.md`](../ARCHITECTURE.md); the build order lives in
[`PLANNING.md`](../PLANNING.md). Server-side evidence re-verification and the
stateful verifier are covered in
[`SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md); see also
[`RESEARCH.md`](./RESEARCH.md) and [`SECURITY-MODEL.md`](./SECURITY-MODEL.md).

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

## Confidence-ceiling quick reference

Challenge-response / authenticated modalities may reach a high (or full)
ceiling; self-asserted sensor claims are capped well below `1.0` by design.

| Provider | Nature | Confidence ceiling |
| --- | --- | --- |
| `qr-dynamic` | challenge-response (TOTP + nonce) | `1.0` (full proof) |
| `gnss` | self-asserted location | `base_confidence = 0.45`, scaled down |
| `ble` (passive) | self-asserted proximity | `passive_confidence_cap = 0.45` |
| `ble` (GATT) | challenge-response (secret possession, relayable) | `0.45` (capped, not `base_confidence`) |
| `ble` (Channel Sounding) | authenticated PBR + RTT, only with a valid measurement | `base_confidence = 0.9` (fallback: `0.45`) |
| `wifi` (RSSI-only) | self-asserted proximity | `RSSI_ONLY_CONFIDENCE_CAP = 0.45` |
| `wifi` (unauthenticated FTM / RSSI / NAN RTT) | self-asserted ranging (relayable) | capped at `0.45` |
| `wifi` (SecureFtm80211az / Wi-Fi PD) | authenticated distance-bounded ranging (per measurement) | up to `base_confidence` (`0.45` default) |
| `ip-net` | self-asserted network context | `base_confidence = 0.45` |
| `cellular` (with TA) | self-asserted cell identity | `base_confidence = 0.45` |
| `cellular` (no TA) | self-asserted cell identity | `0.2` |
| `baro` | self-asserted altitude | `base_confidence = 0.45` |
| `imu` | self-asserted motion | `base_confidence = 0.45` |
| `ambient` | self-asserted environment | `base_confidence = 0.4` |
| `uwb` (secure session) | challenge-bound ranging | `base_confidence = 0.95` |
| `uwb` (insecure) | self-asserted ranging | `0.95 × 0.4 = 0.38` |
| `nfc` | challenge-response (near-field) | `base_confidence = 0.95` |
| `ultrasonic` | challenge-response (self-reported) | `base_confidence = 0.45` |
| `vlc` | challenge-response (self-reported) | `base_confidence = 0.45` |
| `cv` | self-asserted local face match (not certified PAD) | `base_confidence = 0.45` |
| `p2p-witness` | challenge-response (quorum) | `base_confidence = 0.85` |
| `tee-attest` | integrity factor | `base_confidence = 0.0` (hard cap `0.49`) |
| `biometric` | device ownership | `base_confidence = 0.45` |
| `zk-location` | self-asserted geofence membership | `base_confidence = 0.45` (server re-verified) |

Every `*ProviderConfig` implements `Default` plus `validate()`; `with_config`
sanitizes invalid fields to safe defaults, so a provider can never emit
non-finite or out-of-range confidence.

### Server-side re-verification (authoritative)

The client's per-provider evidence (confidence, scores, flags) is advisory. The
stateful [`ServerVerifier`](../crates/verifier/src/server.rs) is authoritative:
it issues challenges into a [`ChallengeStore`](../crates/verifier/src/store.rs)
and consumes each nonce exactly once (issue → consume), requires the payload's
challenge to equal the stored record, re-verifies the evidence it can check
cryptographically (a provider with no registered hook yields
`EvidenceVerdict::NotApplicable` and its confidence is zeroed fail-closed unless
`allow_unverified_hints` opts in), re-evaluates the policy from a
[`PolicyRegistry`](../crates/verifier/src/policy_registry.rs), and rejects
`degraded` verifications by default. See
[`SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md).

Real `EvidenceVerifier` hooks live in the provider crates and are injected by
the application: `ZkLocationVerifier` (`zk-location`), `SdmVerifier` (`nfc`),
`QrTotpEvidenceVerifier` (`qr-dynamic`) and `P2pWitnessEvidenceVerifier`
(`p2p-witness`). Real TEE verifiers live in `kairotopos-attestation`. The
`kairotopos-verifier::hooks` placeholders for `tee-attest` and `nfc` fail
closed until a real verifier is injected. The evidence-side `raw` encodings the
hooks re-check (and which are hook-required under `Minimal`) are documented in
[`SERVER-VERIFICATION.md` §3.4](./SERVER-VERIFICATION.md#34-hook-required-evidence-encodings-raw).

---

## Wave 1 — core providers

### `qr-dynamic` — `kairotopos-provider-qr-dynamic`

Dynamic QR + TOTP. Proves presence by requiring the prover to scan a QR whose
payload carries a fresh TOTP token bound to the challenge nonce.

- **Source**: none — pure software. Hand the scanned JSON string to
  `QrPresenceProvider::with_scanned_payload(scanned)` (preferred: the proof
  travels in `evidence.raw`, the challenge is not mutated, so
  `ServerVerifier`'s exact-challenge check passes). The legacy
  `challenge.metadata["qrPayload"]` is still read for backward compatibility,
  but it mutates the challenge and is rejected by `ServerVerifier`.
- **Config (builder)**: `new(secret: Vec<u8>)`; `.digits` `6`, `.step_seconds`
  `30`, `.window` `1`, `.issuer` `None`, `.with_scanned_payload(..)`,
  `.now_ms` `None`.
- **Proof material (`raw`, hook-required)**: `qr_v` (`1`), `qr_challenge_id`,
  `qr_nonce`, `qr_totp`, `qr_issued_at`, optional `qr_issuer`. Written whenever
  the scan parses, even if it is rejected, so the server can reproduce the
  failure.
- **Confidence**: `1.0` on a valid challenge-response scan; `0.0` otherwise.
- **Anti-spoof**: `replay_detected: Some(true)` on nonce/id mismatch,
  unsupported payload version, future `issued_at`, scan age > `MAX_SCAN_AGE_MS`
  (60 s), or invalid TOTP. On success: `replay_detected: Some(false)`,
  `timestamp_delta_ms: Some(scan_age_ms)`.
- **Server re-verification**: `QrTotpEvidenceVerifier` (same crate; builder
  config `secret`, `.digits`/`.step_seconds`/`.window`,
  `.max_scan_age_ms`, `.now_ms`) re-reads `raw`, re-checks the challenge
  id/nonce binding, scan age, freshness against the verifier clock, and the
  TOTP at `evidence.collected_at`. Register with
  `ServerVerifier::with_evidence_verifier(Arc::new(QrTotpEvidenceVerifier::new(secret)))`.
  The TOTP is time-bound, not challenge-bound — see
  [`SERVER-VERIFICATION.md` §3.4.1](./SERVER-VERIFICATION.md#341-qr-dynamic-scanned-qr-proof-in-evidenceraw).

### `gnss` — `kairotopos-provider-gnss`

GNSS provider (the reference `*Source` implementation). Proves — weakly — that
the device is inside a geofence.

- **Source**: `GnssSource` — `current_fix() -> GnssFix`,
  `recent_fixes(window_ms) -> Vec<GnssFix>`.
- **Config**: `max_velocity_mps` `250.0`, `min_satellites` `4`,
  `max_horizontal_accuracy_m` `50.0`, `max_fix_age_ms` `30_000`,
  `velocity_window_ms` `10_000`, `base_confidence` `0.45`.
- **Confidence**: `base_confidence × accuracy_factor × satellite_factor ×
  constellation_factor × cn0_factor × osnma_factor`, clamped to `[0,1]` — never
  reaches `1.0`. `GnssFix` also carries **client hints** `osnma_authenticated`,
  `constellation_count` and `mean_cn0_dbhz`; a hint can only lower confidence
  (an OSNMA-unauthenticated fix gets × 0.5), never raise the ceiling.
- **Anti-spoof**: `mock_location_detected: Some(true)` when `is_mocked`;
  `velocity_anomaly: Some(true)` on the trailing-window velocity check. The
  OSNMA/constellation/C/N0 hints are echoed into `raw` for server re-verification.

### `ble` — `kairotopos-provider-ble`

iBeacon/Eddystone scanning + RSSI distance, an optional GATT HMAC-SHA256
challenge-response (secret possession only), and BLE 6.x Channel Sounding (PBR
+ RTT) as the real distance-bound path.

- **Source**: `BleSource` — `scan(timeout_ms)`, `gatt_challenge(address, challenge)`,
  `channel_sounding(address, challenge) -> Option<ChannelSoundingMeasurement>`
  (default `Ok(None)`; native-Rust only — the UniFFI callback bridge exposes
  scanning and GATT only).
- **Config**: `proximity_threshold_m` `5.0`, `path_loss_exponent` `2.0`,
  `trusted_uuids`/`trusted_addresses` `[]`, `max_scan_age_ms` `10_000`,
  `gatt_latency_ms` `1_000`, `passive_confidence_cap` `0.45`,
  `ranging_security` `GattChallengeResponse` (`Passive` | `GattChallengeResponse`
  | `ChannelSounding`), `base_confidence` `0.9`.
- **Confidence**:
  - passive = `passive_confidence_cap × proximity` (≤ `0.45`);
  - GATT-verified = `min(base_confidence, 0.45) × proximity` (≤ `0.45`; a relay
    adds well under the latency budget, so GATT is not a distance bound);
  - Channel Sounding with a valid authenticated measurement =
    `base_confidence × proximity` (≤ `0.9`, using the measured distance);
    `None`, unauthenticated, `NaN`/negative, or implausible (> 150 m)
    measurements fall back fail-closed to the GATT/passive path (≤ `0.45`).
- **Anti-spoof**: `distance_bounded = Some(true)` only for a valid authenticated
  Channel Sounding measurement; every other path (including Channel Sounding
  fallbacks) reports `Some(false)`. GATT latency over budget →
  `timestamp_delta_ms`; wrong response → `replay_detected: Some(true)`.
  `distance_bounded` is a client-side claim; only an attested payload makes it
  meaningful.
- **FFI**: the `BleRangingSecurity` mirror has `Passive` and
  `GattChallengeResponse` only; a core `ChannelSounding` selection maps
  fail-closed to `GattChallengeResponse` until a native CS callback exists.

### `wifi` — `kairotopos-provider-wifi`

BSSID matching + RSSI path-loss distance, with 802.11mc RTT corroboration.

- **Source**: `WifiSource` — `scan()`, `range(bssid) -> Option<WifiRange>`, where
  `WifiRange { distance_m, security }` reports the **actual** ranging mode of the
  measurement (`WifiAp.rtt_security: Option<WifiRangingSecurity>`).
- **Config**: `trusted_bssids` `[]`, `proximity_threshold_m` `50.0`,
  `path_loss_exponent` `3.0`, `min_independent_aps` `3`, `max_rtt_distance_m`
  `50.0`, `rssi_rtt_disagreement_m` `15.0`, `ranging_security`
  `FtmUnauthenticated` (`RssiOnly` | `FtmUnauthenticated` | `SecureFtm80211az` |
  `WifiPd` | `NanRtt`), `base_confidence` `0.45`.
- **Confidence**: only authenticated distance-bounded modes (`SecureFtm80211az`,
  `WifiPd`) reach `base_confidence` (`0.45` default) — and only when the
  measurement actually reports that mode; unauthenticated FTM, NAN RTT and
  RSSI-only are capped at `0.45`. `distance_bounded = Some(true)` only for a
  distance-bounded **actual** measurement mode (never from config alone).
- **Anti-spoof**: `anti_spoof.distance_bounded` is set from the actual mode;
  amplifier heuristic and RSSI/RTT relay disagreement are recorded in `raw`
  (`"amplifier_detected"`, `"relay_detected"`). `distance_bounded` is a
  client-side claim; only an attested payload makes it meaningful.

### `ip-net` — `kairotopos-provider-ip-net`

IP/network egress heuristic: source IP, ASN, and RTT to regional nodes.

- **Source**: `IpNetSource` — `probe(regional_nodes) -> NetProbe`.
- **Config**: `max_regional_rtt_ms` `150`, `max_rtt_variance_ms` `50.0`,
  `flag_datacenter_asn` `true`, `min_rtt_samples` `3`, `base_confidence` `0.45`.
- **Confidence**: `base_confidence × latency_factor × spread_factor`, capped at
  `0.45`.
- **Anti-spoof**: datacenter ASN / missing ASN / RTT anomalies are recorded in
  `raw` (`"datacenter_asn_detected"`, `"missing_asn"`, …); `anti_spoof` `None`.

### `cellular` — `kairotopos-provider-cellular`

Trusted serving-cell identity + timing-advance (TA) distance bound.

- **Source**: `CellularSource` — `serving_cell() -> CellTower`,
  `neighbor_cells()` (reserved).
- **Config**: `trusted_cells` `[]`, `timing_advance_distance_factor_m` `550.0`,
  `max_ta_distance_m` `35_000.0`, `min_signal_dbm` `-100`,
  `base_confidence` `0.45`.
- **Confidence**: with a TA value = `base_confidence` (`0.45`); without a TA
  (`timing_advance == None`) = `NO_TIMING_ADVANCE_CONFIDENCE` (`0.2`).
- **Anti-spoof**: rejections recorded in `raw` (`"rejection_reason"`:
  `untrusted_cell`, `ta_distance_exceeded`, `weak_signal`); `anti_spoof` `None`.

### `baro` — `kairotopos-provider-baro`

Barometric-altitude claim via the hypsometric formula.

- **Source**: `BaroSource` — `read_pressure()`, `read_pressure_history(window_ms)`.
- **Config**: `sea_level_hpa` `1013.25`, `expected_altitude_min_m` `-500.0`,
  `expected_altitude_max_m` `9000.0`, `max_altitude_jump_m` `100.0`,
  `history_window_ms` `10_000`, `base_confidence` `0.45`.
- **Confidence**: `base_confidence` (`0.45`) on an accepted reading.
- **Anti-spoof**: `velocity_anomaly: Some(true)` on an implausible altitude jump
  over the trailing window.

### `imu` — `kairotopos-provider-imu`

Accelerometer step counting + a motion-vs-static variance gate.

- **Source**: `ImuSource` — `sample(duration_ms, rate_hz)`.
- **Config**: `step_count_target` `0`, `step_detection_threshold_g` `1.2`,
  `min_motion_variance` `0.001`, `step_count_tolerance` `0.25`,
  `sample_duration_ms` `10_000`, `sample_rate_hz` `50`, `base_confidence` `0.45`.
- **Confidence**: `base_confidence × match_factor` (≤ `0.45`).
- **Anti-spoof**: `velocity_anomaly: Some(true)` when the motion/static state
  contradicts the target, or the step count strays beyond tolerance.

### `ambient` — `kairotopos-provider-ambient`

Cross-checks self-reported noise / light / temperature against configured ranges.

- **Source**: `AmbientSource` — `read()`, `read_history(window_ms)`.
- **Config**: `noise_db_min/max`, `light_lux_min/max`, `temperature_c_min/max`
  all `None` (disabled by default); `base_confidence` `0.4`.
- **Confidence**: `base_confidence` (`0.4`) on an in-range reading.
- **Anti-spoof**: none (`anti_spoof` `None`).

---

## Wave 2 — providers

### `uwb` — `kairotopos-provider-uwb`

Ultra-Wideband ToF distance (±10 cm) + direction-of-arrival, with secure-session
relay protection.

- **Source**: `UwbSource` — `range_once(peer_id)`,
  `start_secure_session(peer_id, nonce)`.
- **Config**: `max_distance_m` `5.0`, `max_stddev_m` `0.25`,
  `require_secure_session` `true`, `allowed_azimuth_deg` `None`,
  `max_range_age_ms` `5_000`, `base_confidence` `0.95`.
- **Confidence**: secure session = `base_confidence` (`0.95`); explicitly
  allowed insecure range = `base_confidence × 0.4` (`0.38`).
- **Anti-spoof**: `replay_detected: Some(true)` on a missing secure-session
  token, or a stale/future range; peer mismatch, distance/stddev/azimuth
  rejections carry `raw["rejection_reason"]`.

### `nfc` — `kairotopos-provider-nfc`

Near-field tap (≤ 4 cm) with NDEF nonce binding and a per-UID anti-replay
read counter.

- **Source**: `NfcSource` — `read_tag()`, `read_sun(uid, challenge)`.
- **Config**: `trusted_uids` `[]`, `base_confidence` `0.95`,
  `max_read_age_ms` `10_000`, `require_ndef_nonce` `true`. Optional
  `with_sun_key` (provider-level HMAC-SHA256, **not** NTAG 424 DNA AES-CMAC).
- **Confidence**: `base_confidence` (`0.95`) for a fully verified tap.
- **Anti-spoof**: `replay_detected: Some(true)` on freshness failures, a
  missing/replayed read counter, or an NDEF nonce mismatch.

### `ultrasonic` — `kairotopos-provider-ultrasonic`

Carries the challenge nonce over an inaudible 18–22 kHz on-off-keyed audio code.

- **Source**: `UltrasonicSource` — `play(samples, rate)`,
  `capture(duration_ms)`. Emitting is `play_challenge`/`play_nonce` (verify never
  plays).
- **Config**: `frequency_hz` `20_000`, `symbol_duration_ms` `8`,
  `capture_duration_ms` `2_000`, `max_capture_age_ms` `5_000`,
  `base_confidence` `0.45`, `snr_threshold` `6.0`, `min_band_power` `1e-5`.
- **Confidence**: `base_confidence` (`0.45`) for a valid in-band challenge code.
- **Anti-spoof**: `replay_detected: Some(true)` + `timestamp_delta_ms` on a
  stale/future capture or nonce mismatch; signal-quality rejections carry
  `raw["rejection_reason"]`.

### `vlc` — `kairotopos-provider-vlc`

Visible Light Communication: demodulates an OOK or Manchester luminance code
captured by the camera.

- **Source**: `VlcSource` — `capture_frames(duration_ms)`.
- **Config**: `symbol_rate_hz` `6`, `min_frame_rate_hz` `30`,
  `max_capture_age_ms` `5_000`, `base_confidence` `0.45`.
- **Confidence**: `base_confidence` (`0.45`) for a decoded challenge nonce.
- **Anti-spoof**: `replay_detected: Some(true)` on a stale/future capture or a
  well-formed frame carrying a different nonce; undecodable noise rejects
  without a flag.

### `cv` — `kairotopos-provider-cv`

Face-embedding **local match** + optional visual localization (VPS), with a
client-side liveness threshold gate and a capture-layer injection verdict.
**Not a certified PAD** and **not server-re-verifiable** — the server sees a
client hint only.

- **Scope / PAD vocabulary (ISO/IEC 30107-1/-3)**: the crate uses
  *presentation attack*, *PAI species*, *APCER* (attack presentations accepted
  as bona fide) and *BPCER* (bona fide presentations rejected) so a local score
  is not confused with a tested PAD mechanism. It reports **no APCER/BPCER and
  no PAD testing level** (levels such as iBeta Level 1/2 are lab-defined by
  attacker effort and must be named with the tested PAI species and threshold).
  A PAD claim needs an independent ISO/IEC 30107-3 evaluation of the real
  capture + model stack. Digital **injection** (virtual camera / synthetic
  stream) is not a presentation attack and is not visible to the liveness
  score; it requires capture-pipeline integrity at the source. **CV is
  local-match only** — for "the device owner is present" prefer `biometric`
  (Face ID / `BiometricPrompt` `BIOMETRIC_STRONG`).
- **Source**: `CvSource` — `capture_face()`, `localize_scene(map_id)`.
- **Config**: `reference_embedding` `[]` (no default — must enroll),
  `min_cosine_similarity` `0.8`, `min_liveness_score` `0.8`,
  `allowed_position`/`position_radius_m` `None` (VPS disabled),
  `max_capture_age_ms` `5_000`, `base_confidence` `0.45`,
  `require_injection_check` `false` (set `true` to reject captures with no
  injection verdict).
- **Confidence**: `base_confidence` (`0.45`) on an accepted local match.
- **Anti-spoof**: `replay_detected: Some(true)` on a stale/future capture or a
  liveness score below threshold; `injection_detected: Some(true)` +
  `liveness_passed: Some(false)` on an injected capture
  (`raw["reason"] = "injection_detected"`), which is rejected before any other
  check. `None` stays "not reported", never "clean"
  (`raw["reason"] = "injection_check_missing"` when `require_injection_check`
  is set). On accept, `anti_spoof` carries `liveness_passed: Some(true)` and
  the source's `injection_detected` verdict (`Some(false)` only if reported).
  Rejections carry `raw["reason"]`.
- **What it reveals**: `raw` holds `liveness_score`, `injection_detected`,
  `captured_at_ms`, `bbox`, `embedding_len`, `cosine_similarity` + thresholds,
  and the VPS map/position/orientation/confidence/distance when VPS runs. The
  embedding is never copied. When VPS is configured the localized position is
  part of the signed evidence.

### `p2p-witness` — `kairotopos-provider-p2p-witness`

Co-presence quorum: collects Ed25519-signed confirmations from trusted nearby
devices.

- **Source**: `WitnessSource` — `discover_peers()`, `exchange(peer_id, my_proof)`.
- **Config**: `trusted_witnesses` `[]`, `threshold_k` `2`,
  `max_proof_age_ms` `30_000`, `base_confidence` `0.85`.
- **Confidence**: `base_confidence` (`0.85`) only when at least `threshold_k`
  distinct trusted witnesses produce a valid, fresh, nonce-bound proof.
- **Anti-spoof**: `replay_detected: Some(true)` when any proof was stale or
  failed signature verification; per-reason counters in `raw`.
- **Proof material (`raw`, hook-required)**: `proofs` — a JSON array of the
  counted (valid) proofs, one per distinct trusted witness key:
  `{ witness_device_id, witness_public_key: <64 hex>, signature: <128 hex>, t_ms }`.
  Encode/decode with `encode_raw_proofs` / `decode_raw_proofs`; the decoder is
  bounded to `MAX_RAW_PROOFS` (256) entries. Rejected and duplicate proofs are
  only counted, never stored. (The witness device id and public key are stable
  identifiers — see [`PRIVACY.md`](./PRIVACY.md).)
- **Server re-verification**: `P2pWitnessEvidenceVerifier` (same crate;
  `P2pWitnessEvidenceConfig { trusted_witnesses, threshold_k,
  max_proof_age_ms, max_future_skew_ms }`, `.with_now_ms`) re-verifies every
  proof's Ed25519 signature over the challenge nonce, the trust list,
  freshness, dedupe by witness key, and the quorum. Client-asserted counters
  are ignored. Register with
  `ServerVerifier::with_evidence_verifier(Arc::new(P2pWitnessEvidenceVerifier::new(config)))`.

### `tee-attest` — `kairotopos-provider-tee-attest`

Hardware-backed integrity attestation (Apple App Attest / Google Play Integrity).
An **integrity factor**, not a location sensor — never sufficient alone.

- **Source**: `TeeAttestSource` — `attest(nonce) -> AttestationResult`.
- **Config**: `allowed_platforms` `[AppleAppAttest, GooglePlayIntegrity]`,
  `max_attestation_age_ms` `30_000`, `base_confidence` `0.0` (hard cap
  `MAX_BASE_CONFIDENCE = 0.49`, strictly below the `0.5` policy threshold).
- **Confidence**: `base_confidence` — default `0.0` (the platform verdict is
  **not** verified client-side); may be raised up to `0.49`.
- **Anti-spoof**: `replay_detected: Some(true)` + `timestamp_delta_ms` on a
  nonce mismatch or stale/future attestation; `raw` preserves
  `platform`/`key_id`/`assertion` (base64url) for server-side verification.

### `biometric` — `kairotopos-provider-biometric`

OS biometric scanner (Face ID / Touch ID / `BiometricPrompt`) device-ownership
factor.

- **Source**: `BiometricSource` — `authenticate(reason) -> BiometricResult`.
- **Config**: `allowed_modalities` `[FaceId, TouchId, AndroidBiometric]`,
  `max_result_age_ms` `30_000`, `base_confidence` `0.45`.
- **Confidence**: `base_confidence` (`0.45`) on an explicit, fresh, allowed
  success.
- **Anti-spoof**: `replay_detected: Some(true)` + `timestamp_delta_ms` on a
  stale result; `timestamp_delta_ms` on a future-timestamped result. No nonce
  binding (the spec-level `BiometricResult` carries no nonce/signature).

### `zk-location` — `kairotopos-provider-zk-location`

Zero-knowledge geofence-membership proof (Groth16 over BLS12-381). Proves a
point is inside a polygon without revealing it; the witness is self-asserted, so
the proof must be server re-verified and fused with a challenge-response factor.

- **Source**: `ZkLocationSource` — `honest_location()`, `witness()` (a thin
  adapter over `GnssSource`, forwarding `is_mocked` / accuracy).
- **Config**: `coordinate_scale` `100` (cm), `max_polygon_vertices` `64`,
  `base_confidence` `0.45` (hard cap `MAX_BASE_CONFIDENCE`), `vk_id`
  `"zk-loc-v1"`, `prover_threads` `1`, `max_horizontal_accuracy_m` `50.0`.
- **Confidence**: `base_confidence` (`0.45`) on a valid proof. Proof is 192
  bytes compressed; the fixed-shape circuit has 660 R1CS constraints and 386
  public inputs (~190 ms prove / ~75 ms verify, debug).
- **Anti-spoof**: `mock_location_detected: Some(true)` on a mocked witness
  (rejected before proving); membership rejections carry
  `raw["rejection_reason"]`. The challenge-binding hash `H` is a public input,
  so a proof cannot be replayed against another challenge. Server-side
  [`ZkLocationVerifier`](../crates/provider-zk-location/src/verifier.rs)
  implements `EvidenceVerifier`. See [`ZK-LOCATION.md`](./ZK-LOCATION.md).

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
