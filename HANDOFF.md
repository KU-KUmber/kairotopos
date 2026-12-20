# HANDOFF — session checkpoint

Date: 2026-12-20 (day 2). Everything is pushed to `main` at `50c6604`.

## State — 617 tests green

- Gate: `cargo fmt --all --check` ✓ · `cargo clippy --workspace --all-targets -- -D warnings` ✓ ·
  `cargo test --workspace` ✓ (617 passed) · `cargo build --workspace --release` ✓.
- CI green on GitHub Actions.

## Done — research P0 (all) + P1

- P0-1..P0-8 all closed (server verifier, attestation, JCS v2, confidence, UWB mode, NFC SDM, docs, SECURITY-MODEL).
- **P1-7** FFI: uniffi 0.33 + 8 `*Source` bridges (GNSS, BLE, Wi-Fi, UWB, NFC, tee-attest, ultrasonic, biometric).
- **P1-10** proptest suite + cargo-fuzz targets.
- **P1-3** GNSS hardening: OSNMA pass-through, constellation_count, mean_cn0_dbhz factors.
- **P1-6** CV/PAD policy: injection_detected, require_injection_check, ISO/IEC 30107-3 vocabulary.
- **P1-8 design** `docs/PRIVACY.md` (PrivacyProfile Minimal/Standard/Audit, redact_evidence) — impl in progress.

## In progress

- `coder` → P1-8 privacy pass implementation (core/src/privacy.rs, Policy.privacy_profile, redact in PresenceVerifier).
- `planner` → P1-1 secure-ranging strategy → `docs/SECURE-RANGING.md`.

## Remaining P1

P1-1 secure ranging · P1-2 BLE rework · P1-4 CAMARA adapter · P1-5 attestation breadth · P1-9 H3 ZK.
