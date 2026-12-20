# HANDOFF — session checkpoint

Date: 2026-12-20 (day 2). Everything is pushed to `main` at `5701c0f`.

## State — 605 tests green

- Gate: `cargo fmt --all --check` ✓ · `cargo clippy --workspace --all-targets -- -D warnings` ✓ ·
  `cargo test --workspace` ✓ (605 passed) · `cargo build --workspace --release` ✓.
- 18 providers + FFI (uniffi 0.33) + stateful server verifier + attestation crate.
- CI on GitHub Actions (fmt, clippy, test, release build).

## Done — research P0 (all)

P0-1 server stateful verifier · P0-2 kairotopos-attestation · P0-3 JCS v2 · P0-4 confidence ·
P0-5 UWB security mode · P0-6 NFC NTAG 424 DNA SDM · P0-7 docs sync · P0-8 SECURITY-MODEL.

## Done — research P1 (so far)

- **P1-7** FFI completeness: uniffi 0.28→0.33; Swift/Kotlin `*Source` bridges for
  BLE, Wi-Fi, UWB, NFC, tee-attest, ultrasonic, biometric (+ GNSS) — 8 bridges;
  `crates/ffi/README.md` capability matrix.
- **P1-10** property-based tests (`proptest`) in core/totp + `fuzz/` targets (canonicalize,
  policy_hash, policy_eval) + adversarial coverage.

## In progress (this round)

- **P1-8** privacy pass design → `docs/PRIVACY.md` (`planner`).
- **P1-3** GNSS hardening (`coder`).
- **P1-6** CV/PAD policy (`coder-cvpad`).

## Remaining P1

P1-1 secure-ranging strategy · P1-2 BLE rework (Channel Sounding) · P1-4 CAMARA adapter ·
P1-5 attestation breadth · P1-9 H3 ZK.
