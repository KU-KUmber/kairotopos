# Changelog

All notable changes to the Kairotopos project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] — 2026-12-20

Follow-up to 0.1.0: closes the last server-side re-verification gaps, adds a
runnable quickstart and a Russian onboarding report.

### Added

- **Server-side re-verification for `qr-dynamic`** — `QrPresenceProvider::with_scanned_payload`
  (the scanned QR payload is now evidence-side; the challenge is never mutated),
  QR proof material in `evidence.raw` (`qr_v`, `qr_challenge_id`, `qr_nonce`,
  `qr_totp`, `qr_issued_at`, `qr_issuer` — hook-required in `Minimal`), and
  `QrTotpEvidenceVerifier` re-checking challenge/nonce binding, scan age and TOTP.
- **Server-side re-verification for `p2p-witness`** — counted proofs in
  `evidence.raw["proofs"]` (hex-encoded witness keys/signatures) and
  `P2pWitnessEvidenceVerifier` (trusted keys, freshness, dedupe, Ed25519 signature
  over the challenge nonce, quorum); client-asserted counts are ignored.
- **Quickstart** — runnable `examples/quickstart` (`cargo run -p kairotopos-examples`)
  + `docs/QUICKSTART.md`; `kairotopos-examples` workspace crate with 4 integration tests.
- **Onboarding report** — `docs/REPORT.ru.md` (Russian, English summary at the end).
- **crates.io publication** — all 25 library crates published as `kairotopos-*` `0.1.1`
  (dependency-ordered, rate-limit-aware `scripts/publish-crates.ps1`, `docs/PUBLISHING.md`).

### Fixed

- **NFC SDM / privacy**: `uid_hex` is now kept under `Minimal` **only when** the
  evidence carries `sdm_mac` (the MAC covers `UID ‖ counter`); otherwise it is
  still dropped. Previously the `SdmVerifier` hook could not pass after `Minimal`
  redaction.
- `hooks.rs` now keeps only the fail-closed `TeeAttestEvidenceVerifier` /
  `NfcSdmEvidenceVerifier` placeholders; `QrTotpEvidenceVerifier` and
  `P2pWitnessEvidenceVerifier` are real verifiers exported by their provider crates.

### Changed

- Docs synchronized (`REPORT`, `SECURITY-MODEL`, `RELEASE`, `PRIVACY`, `PROVIDERS`,
  `SERVER-VERIFICATION`): 762 passing tests (98 suites), 25 library crates +
  the quickstart example.

## [0.1.0] — 2026-12-20

Initial release: a multi-factor **Proof of Presence (PoP)** SDK in Rust with
Swift/Kotlin bindings — 25 crates, 18 presence providers, a stateful
server-authoritative verifier, hardware attestation, and CAMARA network
corroboration (713 passing tests).

### Added

- **Workspace** — 25 crates: 18 providers (`qr-dynamic`, `gnss`, `ble`, `wifi`,
  `ip-net`, `cellular`, `baro`, `imu`, `ambient`, `uwb`, `nfc`, `ultrasonic`,
  `vlc`, `cv`, `p2p-witness`, `tee-attest`, `biometric`, `zk-location`) plus
  `core`, `geo`, `totp`, `verifier`, `attestation`, `camara`, `ffi`.
- **Core** — `PresenceProvider` contract, `PolicyEngine` (`All` / `Any` /
  `Weighted` / `Threshold`), `PresenceVerifier` orchestrator, Ed25519 signing,
  RFC 6238 TOTP/HOTP, `geo` math (Haversine, geofencing, RSSI path-loss,
  altitude), and a `PrivacyProfile` / redaction layer.
- **Stateful server verifier** (`kairotopos-verifier`) — `ServerVerifier` with a
  `ChallengeStore` (issue → single-use consume), challenge binding
  (`audience` / `subject` / `action` / `policy_hash`), `PolicyRegistry`
  allowlist, evidence re-verification hooks, and `degraded` rejected by default.
- **Hardware attestation** (`kairotopos-attestation`) — App Attest + Play
  Integrity verification: CBOR/JWS parsing, X.509 chain validation (ECDSA and
  RSA-SHA256), EAT/EAR mapping, JWKS rotation, and a DeviceCheck receipt seam.
- **CAMARA adapter** (`kairotopos-camara`) — GSMA Open Gateway Device Location
  Verification as a server-side `CorroborationSource`.
- **Server-side evidence contracts** — `EvidenceVerifier` (with
  `verify_with_payload`) and `CorroborationSource` in `core`.
- **FFI** — uniffi 0.33 with **8 `*Source` callback bridges** (GNSS, BLE,
  Wi-Fi, UWB, NFC, tee-attest, ultrasonic, biometric) and committed Swift/Kotlin
  bindings under `bindings/`.
- **BLE Channel Sounding** — provider-side `BleRangingSecurity::ChannelSounding`
  and `BleSource::channel_sounding` (`ChannelSoundingMeasurement { distance_m,
  authenticated }`): `distance_bounded = Some(true)` only for valid authenticated
  measurements (`0..=150` m); otherwise a fail-closed fallback to passive/GATT at
  `0.45`.

### Security

Research P0 (P0-1…P0-8) is closed; see `docs/RESEARCH.md` §7 and
`docs/SECURITY-MODEL.md`.

- **P0-1** — server-authoritative verification (challenge store, single-use
  nonce consume, server-side policy re-evaluation).
- **P0-2** — hardware-bound signing key bound to the payload via App Attest
  `clientDataHash` / Play Integrity `requestHash`.
- **P0-3** — standards-based canonicalization: RFC 8785 JCS (`serde_jcs`),
  schema `kairotopos.attestation/v2`, cross-language test vectors.
- **P0-4** — confidence recalibration (GNSS cap `0.9` → `0.45`; self-asserted
  sensors capped ≤ `0.45`) and structured spoof signals (`relay_detected`,
  `distance_bounded`, `attestation_verified`, `liveness_passed`,
  `injection_detected`).
- **P0-5** — UWB honesty: `security_mode` (Static/Provisioned/P-STS) and
  `distance_bounded` evidence.
- **P0-6** — NFC NTAG 424 DNA SDM (AES-CMAC) server-side `SdmVerifier`.
- **P0-7** — zk-location: Groth16/BLS12-381 fixed-shape circuit,
  `ZkLocationVerifier` wired into the server, docs synced.
- **P0-8** — threat model written down in `docs/SECURITY-MODEL.md`.
- **Privacy** — `PrivacyProfile` with a default-deny `Minimal` allowlist and
  payload redaction (`docs/PRIVACY.md`).

### Changed

- **Breaking** — `PAYLOAD_SCHEMA` bumped to `"kairotopos.attestation/v2"`
  (RFC 8785 JCS canonicalization; `v1` signatures are not valid under `v2`).
- **Breaking** — `Policy` gained `privacy_profile` and `require_distance_bounded`
  fields.
- **Breaking** — `AntiSpoofSignals` extended with `relay_detected`,
  `distance_bounded`, `attestation_verified`, `liveness_passed`, and
  `injection_detected`.
- Confidence ceilings recalibrated for self-asserted sensors (GNSS `0.9` →
  `0.45`; `baro`/`imu`/`ip-net`/`cellular`/BLE-passive/Wi-Fi RSSI-only `0.45`;
  `ambient` `0.4`).
- `FfiError` is a rich uniffi error enum (variant + detail), not the flat
  `{ code, message }` record originally sketched.
- `new_challenge()` FFI export now returns `Result` instead of panicking.

### Docs

- [`docs/PROVIDERS.md`](docs/PROVIDERS.md), [`docs/SERVER-VERIFICATION.md`](docs/SERVER-VERIFICATION.md),
  [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md), [`docs/ATTESTATION.md`](docs/ATTESTATION.md),
  [`docs/ATTESTATION-BREADTH.md`](docs/ATTESTATION-BREADTH.md), [`docs/PRIVACY.md`](docs/PRIVACY.md),
  [`docs/SECURE-RANGING.md`](docs/SECURE-RANGING.md), [`docs/CAMARA.md`](docs/CAMARA.md),
  [`docs/H3-ZK.md`](docs/H3-ZK.md), [`docs/BINDINGS.md`](docs/BINDINGS.md),
  [`docs/ZK-LOCATION.md`](docs/ZK-LOCATION.md), [`docs/RESEARCH.md`](docs/RESEARCH.md).

[0.1.1]: https://github.com/KU-KUmber/kairotopos/releases/tag/v0.1.1
[0.1.0]: https://github.com/KU-KUmber/kairotopos/releases/tag/v0.1.0
