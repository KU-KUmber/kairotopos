# HANDOFF — session checkpoint

Date: 2026-12-20 (day 2). Everything is pushed to `main`; releases `v0.1.0` and `v0.1.1`.

## State — 762 tests green

- Gate: `cargo fmt --all --check` ✓ · `cargo clippy --workspace --all-targets -- -D warnings` ✓ ·
  `cargo test --workspace` ✓ (762 passed, 98 suites, 1 ignored) ·
  `cargo build --workspace --release` ✓ · CI green.
- 25 library crates (18 providers + core, geo, totp, attestation, camara, verifier, ffi)
  + `examples/quickstart` (`kairotopos-examples`) = 26 workspace members.
- Committed Swift/Kotlin bindings (uniffi 0.33), `CHANGELOG.md`, `docs/RELEASE.md`,
  `docs/QUICKSTART.md`, `docs/REPORT.ru.md`.

## Done — research P0 (all) + P1 (all) + validation + releases

- P0-1..P0-8 all closed; P1-1..P1-10 all done (P1-9 evaluated → deferred).
- v0.1.0: full provider suite, stateful `ServerVerifier`, attestation crate, CAMARA,
  FFI + bindings, privacy pass, JCS v2, etc.
- v0.1.1 (post-release):
  - **qr-dynamic** real server-side re-verification: `QrPresenceProvider::with_scanned_payload`
    (scan is evidence-side, challenge not mutated), `qr_*` proof fields in `evidence.raw`,
    `QrTotpEvidenceVerifier`.
  - **p2p-witness** real server-side re-verification: counted proofs in
    `evidence.raw["proofs"]`, `P2pWitnessEvidenceVerifier` (Ed25519 over challenge nonce,
    freshness, dedupe, quorum; client counts ignored).
  - **NFC SDM privacy fix**: `uid_hex` kept under `Minimal` only when `sdm_mac` is present.
  - **Quickstart**: `examples/quickstart` (`cargo run -p kairotopos-examples`) +
    `docs/QUICKSTART.md`; **onboarding report** `docs/REPORT.ru.md`.
  - `hooks.rs` keeps only fail-closed `TeeAttestEvidenceVerifier` / `NfcSdmEvidenceVerifier`
    placeholders; real `SdmVerifier` / `AppAttestVerifier` / `PlayIntegrityVerifier` are injected.

## Remaining / deferred (non-Rust / online)

- Native BLE Channel Sounding driver + UniFFI callback (provider-side contract exists).
- Operator-side transports: HTTP clients for JWKS / Apple attestationData, offline PKCS#7
  receipt parsing (traits/seams exist in `crates/attestation` and `crates/camara`).
- P1-9 H3-ZK prototype — deferred per `docs/H3-ZK.md`.
- No crates.io publication (GitHub only by agreement).
