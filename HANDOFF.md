# HANDOFF — session checkpoint

Date: 2026-12-20 (day 2). Everything is pushed to `main`.

## Current state — main @ 7115752, 425 tests green

- Full gate: `cargo fmt --all --check` ✓ · `cargo clippy --workspace --all-targets -- -D warnings` ✓ ·
  `cargo test --workspace` ✓ (425 passed) · `cargo build --workspace --release` ✓.
- **17 providers implemented** (all except `zk-location`):
  qr-dynamic, gnss, ble, wifi, ip-net, cellular, baro, imu, ambient,
  uwb, nfc, ultrasonic, vlc, cv, p2p-witness, tee-attest, biometric.
- **Wave-2 validated** (reviewer/security/tester) + fix batch applied (confidence caps ≤0.45,
  tee-attest default confidence 0, VLC duration fix, UWB/CV freshness, p2p threshold_k≥2, …).
- **FFI domain mapping implemented** (`crates/ffi`: uniffi mirrors for Challenge/Evidence/Payload/
  Policy, conversions, sign/verify, GNSS callback bridge; legacy `new_challenge`/`totp`/`check_totp` kept).
- **`docs/ZK-LOCATION.md`** — design for the last provider.

## In progress (this session)

- `coder-zk` → implementing `crates/provider-zk-location` (PLONK/BLS12-381 via arkworks, per design).
- `documenter` → updating `README.md` + `docs/PROVIDERS.md` for wave 2 + FFI.

## Next

1. Integrate `provider-zk-location` + docs → full gate → commit/push.
2. Review/validate `zk-location` + the FFI domain mapping (reviewer/security/tester).
3. Remaining design follow-ups: server-side evidence re-verification (verifier crate),
   `min_contributors` semantics, server-side IP/VPN verdict, NTAG 424 DNA AES-CMAC, FFI source
   bridges for other providers (only GNSS bridge exists).
