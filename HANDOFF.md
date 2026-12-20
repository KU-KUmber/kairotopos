# HANDOFF — session checkpoint

Date: 2026-12-20 (day 2). Everything is pushed to `main` at `72181af`.

## State — 534 tests green

- Gate: `cargo fmt --all --check` ✓ · `cargo clippy --workspace --all-targets -- -D warnings` ✓ ·
  `cargo test --workspace` ✓ (534 passed) · `cargo build --workspace --release` ✓.
- 18 providers + FFI + stateful server verifier implemented & validated.

## Done — research P0

- **P0-1** stateful server-authoritative verification (`docs/SERVER-VERIFICATION.md`).
- **P0-3** RFC 8785 JCS canonicalization, payload schema v2 (`docs/RESEARCH.md`, `crates/core/tests/canonical.rs`).
- **P0-4** confidence recalibration (GNSS 0.45) + structured `AntiSpoofSignals`.
- **P0-5** UWB honest: `UwbSecurityMode` (only `ProvisionedSts` → 0.95; app/static → ≤0.45), `distance_bounded`.
- **P0-6** NFC real NTAG 424 DNA SDM (AES-128-CMAC) `SdmVerifier` + honest terminology (HMAC ≠ SUN).
- **P0-7** docs synced (Groth16 design), **P0-8** `docs/SECURITY-MODEL.md`.
- Archived design docs: `docs/RESEARCH.md`, `docs/SERVER-VERIFICATION.md`, `docs/ZK-LOCATION.md`,
  `docs/SECURITY-MODEL.md`, `ARCHITECTURE.md`, `PLANNING.md`, `TEAM.md`, `docs/PROVIDERS.md`.

## In progress

- **P0-2** hardware-bound signing key + server-side App Attest / Play Integrity verification —
  planner designing `docs/ATTESTATION.md`.

## Remaining

- P0-2 implementation (App Attest CBOR/assertion + Play Integrity JWS verification modules,
  key_id pinning, clientDataHash/requestHash binding).
- P1 items from `docs/RESEARCH.md` §7; FFI bridges for providers other than GNSS.
