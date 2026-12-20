# HANDOFF — session checkpoint

Date: 2026-12-20 (day 2). Everything is pushed to `main`.

## Current state — main @ 8a1acc9, 473 tests green

- Full gate: `cargo fmt --all --check` ✓ · `cargo clippy --workspace --all-targets -- -D warnings` ✓ ·
  `cargo test --workspace` ✓ (473 passed) · `cargo build --workspace --release` ✓.
- **All 18 providers implemented & validated**: qr-dynamic, gnss, ble, wifi, ip-net, cellular,
  baro, imu, ambient, uwb, nfc, ultrasonic, vlc, cv, p2p-witness, tee-attest, biometric, zk-location.
- **FFI domain mapping** implemented + validated (`crates/ffi`: mirrors, policy codec, sign/verify,
  GNSS callback bridge, README).
- **Research**: `docs/RESEARCH.md` (~840 lines, 265 links) + `docs/ZK-LOCATION.md` design.
- Wave-2 + zk/FFI validator findings applied (confidence caps ≤0.45, tee-attest 0, VLC duration,
  UWB/CV freshness, polygon_hash signed-zero, new_challenge Result, TOTP window bound, tests).

## Next — research P0 (in progress)

- `planner` is designing `docs/SERVER-VERIFICATION.md`: stateful server-authoritative verification
  (ChallengeStore issue→consume, nonce/audience/policy binding, server-side evidence re-verification
  hooks incl. ZkLocationVerifier, policy re-evaluation, degraded handling).
- After the design: implement it in `crates/verifier` (+ `core`) with a coder, tests, validation.

## Remaining P0/P1 from docs/RESEARCH.md

- Hardware-bound signing key + server-side App Attest / Play Integrity verification.
- JCS (RFC 8785) / COSE_Sign1 canonicalization instead of ad-hoc serde_json.
- Confidence recalibration: GNSS 0.9, UWB 0.95 / NFC 0.95 claims; add structured signals
  (relay_detected, distance_bounded, attestation_verified, liveness, injection).
- UWB real STS session binding; NFC NTAG 424 DNA AES-CMAC (currently custom HMAC-SHA256).
- FFI source bridges for providers other than GNSS (template exists).
