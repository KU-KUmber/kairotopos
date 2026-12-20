# HANDOFF — session checkpoint

Date: 2026-12-20 (day 2). Everything is pushed to `main` at `ac5bb3e`.

## State — 701 tests green

- Gate: `cargo fmt --all --check` ✓ · `cargo clippy --workspace --all-targets -- -D warnings` ✓ ·
  `cargo test --workspace` ✓ (701 passed) · `cargo build --workspace --release` ✓.
- 25 crates: 18 providers + core, geo, totp, attestation, camara, verifier, ffi.

## Done — research P0 (all) + P1 (all codeable) + P1 validation round

- P0-1..P0-8 all closed.
- P1-1/1a/1b/1c secure-ranging · P1-3 GNSS hardening · P1-4 CAMARA adapter ·
  P1-5 attestation breadth (RSA chain, RS256, revocation/rotation, EAT/EAR, JWKS rotation,
  DeviceCheck receipt seam) · P1-6 CV/PAD · P1-7 FFI (uniffi 0.33 + 8 bridges + committed
  Swift/Kotlin bindings) · P1-8 privacy pass · P1-10 proptest/fuzz · P1-9 evaluated → deferred.
- P1 validation fixes: BLE/WiFi `distance_bounded` honesty (WiFi per-measurement `WifiRange`,
  BLE ChannelSounding removed fail-closed), CAMARA OAuth percent-encoding + single-flight,
  X.509 validity + basicConstraints/keyUsage, **privacy `Minimal` default-deny allowlist**,
  JWKS rate-limit no stale snapshot.

## Remaining / deferred

- P1-2 BLE Channel Sounding — native part (pure-Rust side done; mode removed until native exists).
- Operator-side transports: HTTP clients for JWKS / Apple attestationData, offline PKCS#7
  receipt parsing (traits/seams exist in `crates/attestation` and `crates/camara`).
- P1-9 H3-ZK prototype — deferred per `docs/H3-ZK.md`.
- No crates.io publication (GitHub only by agreement).
- Note: subagent quota was exhausted (`ACCOUNT_QUOTA`) during the last round; the privacy
  allowlist / X.509 / JWKS fixes were done by the lead directly.
