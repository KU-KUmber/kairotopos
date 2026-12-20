# HANDOFF — session checkpoint

Date: 2026-12-20 (day 2). Everything is pushed to `main` at `3e5ccbd`.

## State — 656 tests green

- Gate: `cargo fmt --all --check` ✓ · `cargo clippy --workspace --all-targets -- -D warnings` ✓ ·
  `cargo test --workspace` ✓ (656 passed) · `cargo build --workspace --release` ✓.
- CI green on GitHub Actions.

## Done — research P0 (all) + P1 (almost all)

- P0-1..P0-8 all closed.
- P1-1 secure-ranging strategy · P1-1a/1b WiFi/BLE ranging security · P1-3 GNSS hardening ·
  P1-4 CAMARA adapter · P1-5 attestation breadth (RSA chain, RS256, revocation/rotation) ·
  P1-6 CV/PAD · P1-7 FFI (uniffi 0.33 + 8 bridges) · P1-8 privacy pass · P1-10 proptest+fuzz.
- P1-9 H3-ZK evaluated → deferred (`docs/H3-ZK.md`); EAT/EAR mapping deferred.

## In progress

- **P1-1c** `Policy.require_distance_bounded` (coder).

## Remaining

- P1-2 BLE rework — Channel Sounding requires native (pure-Rust part done via P1-1b).
- Deferred: EAT/EAR mapping, Play Integrity JWKS rotation, DeviceCheck receipt online.
