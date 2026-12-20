# HANDOFF — session checkpoint

Date: 2026-12-20 (day 2). Everything is pushed to `main` at `ff3a679`.

## State — 576 tests green

- Gate: `cargo fmt --all --check` ✓ · `cargo clippy --workspace --all-targets -- -D warnings` ✓ ·
  `cargo test --workspace` ✓ (576 passed) · `cargo build --workspace --release` ✓.
- 18 providers + FFI + stateful server verifier + attestation verification crate.

## Completed — research P0 (closed)

- **P0-1** stateful server-authoritative verification (`ServerVerifier`, `ChallengeStore`,
  `challenge == record`, `NotApplicable` fail-closed, `PolicyRegistry`, `degraded` reject).
- **P0-2** `kairotopos-attestation`: App Attest (CBOR, X.509 chain to pinned Apple root,
  nonce-extension, ECDSA-P256 assertion, counter, `verify_attestation` → register key) +
  Play Integrity (JWS ES256, requestHash, verdicts, freshness fail-closed) + `AttestedKeyRegistry`.
  Payload-bound `clientDataHash`/`requestHash` (via `EvidenceVerifier::verify_with_payload`).
  `docs/ATTESTATION.md`. Still deferred: RSA chain elements fail-closed, DeviceCheck receipt,
  Play Integrity RS256/JWKS.
- **P0-3** RFC 8785 JCS canonicalization, payload schema v2, cross-language vector.
- **P0-4** confidence recalibration (GNSS 0.45) + structured `AntiSpoofSignals`.
- **P0-5** UWB honest: `UwbSecurityMode` (only `ProvisionedSts` → 0.95; app/static → ≤0.45).
- **P0-6** NFC real NTAG 424 DNA SDM (AES-128-CMAC) `SdmVerifier` + honest terminology.
- **P0-7** docs synced (Groth16 design), **P0-8** `docs/SECURITY-MODEL.md`.

## Remaining (post-P0)

- P1 items from `docs/RESEARCH.md` §7.
- FFI source bridges for providers other than GNSS.
- Attestation deferred: RSA cert-chain elements (fail-closed), DeviceCheck receipt, RS256/JWKS.
