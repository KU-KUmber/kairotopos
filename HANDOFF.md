# HANDOFF — session checkpoint

Date: 2026-12-20 (day 2). Everything is pushed to `main`; release tag `v0.1.0`.

## State — 713 tests green

- Gate: `cargo fmt --all --check` ✓ · `cargo clippy --workspace --all-targets -- -D warnings` ✓ ·
  `cargo test --workspace` ✓ (713 passed) · `cargo build --workspace --release` ✓. CI green.
- 25 crates: 18 providers + core, geo, totp, attestation, camara, verifier, ffi.
- Committed Swift/Kotlin bindings (uniffi 0.33), `CHANGELOG.md`, `docs/RELEASE.md`.

## Done — research P0 (all) + P1 (all) + validation rounds

- P0-1..P0-8 all closed.
- P1-1/1a/1b/1c secure-ranging · P1-3 GNSS hardening · P1-4 CAMARA adapter ·
  P1-5 attestation breadth (RSA chain, RS256, revocation/rotation, EAT/EAR, JWKS rotation,
  DeviceCheck receipt seam) · P1-6 CV/PAD · P1-7 FFI (uniffi 0.33 + 8 bridges) ·
  P1-8 privacy pass · P1-10 proptest/fuzz · P1-9 evaluated → deferred.
- **P1-2 BLE Channel Sounding**: provider-side contract —
  `BleSource::channel_sounding -> ChannelSoundingMeasurement { distance_m, authenticated }`,
  `BleRangingSecurity::ChannelSounding` restored; `distance_bounded = Some(true)` + full
  confidence only for a valid authenticated measurement, otherwise fail-closed 0.45.
  Native `BLE_CS` driver + UniFFI callback remain (FFI maps ChannelSounding fail-closed).
- Validation fixes: BLE/WiFi `distance_bounded` honesty (per-measurement `WifiRange`),
  CAMARA OAuth percent-encoding + single-flight, X.509 validity + basicConstraints/keyUsage,
  **privacy `Minimal` default-deny allowlist** (gobal coordinate names; name-only safe list
  documented), JWKS rate-limit no stale snapshot.

## Remaining / deferred (non-Rust / online)

- Native BLE Channel Sounding driver + UniFFI callback.
- Operator-side transports: HTTP clients for JWKS / Apple attestationData, offline PKCS#7
  receipt parsing (traits/seams exist in `crates/attestation` and `crates/camara`).
- P1-9 H3-ZK prototype — deferred per `docs/H3-ZK.md`.
- No crates.io publication (GitHub only by agreement).
