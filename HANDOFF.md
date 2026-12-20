# HANDOFF — session checkpoint

Date: 2026-12-20 (day 2). Everything is pushed to `main` at `587bcf9`.

## State — 628 tests green

- Gate: `cargo fmt --all --check` ✓ · `cargo clippy --workspace --all-targets -- -D warnings` ✓ ·
  `cargo test --workspace` ✓ (628 passed) · `cargo build --workspace --release` ✓.
- CI green on GitHub Actions.

## Done — research P0 (all) + P1

- P0-1..P0-8 all closed.
- P1-7 FFI (uniffi 0.33 + 8 bridges) · P1-10 proptest+fuzz · P1-3 GNSS hardening ·
  P1-6 CV/PAD · P1-8 privacy pass (PrivacyProfile + redact_evidence) ·
  P1-1 secure-ranging strategy (`docs/SECURE-RANGING.md`).

## In progress (next round)

- `coder` → P1-1a/1b: WiFi recalibration (`WifiRangingSecurity`, FTM cap) + BLE honesty/BLE rework.
- `planner` → P1-4 CAMARA / GSMA Open Gateway adapter design → `docs/CAMARA.md`.

## Remaining P1

P1-5 attestation breadth (revocation/rotation, EAT/EAR) · P1-9 H3-based ZK · P1-2 BLE rework.
