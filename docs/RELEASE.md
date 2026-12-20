# Release checklist

Checklist for cutting a Kairotopos release (current version: `0.1.1`).

## Pre-release gate

All four must pass before tagging. Run from the workspace root:

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cargo fmt --all --check                                  # formatting
cargo clippy --workspace --all-targets -- -D warnings    # lint, warnings denied
cargo test --workspace                                   # 762 tests at 0.1.1
cargo build --workspace --release                        # release cdylib + rlibs
```

The runnable quickstart example should also build and run clean:

```bash
cargo run -p kairotopos-examples
```

## Regenerate bindings

The generated Swift/Kotlin sources are **committed** under `bindings/`. Whenever
the `crates/ffi` export surface changes, regenerate them and refresh the digests
in [`docs/BINDINGS.md`](./BINDINGS.md):

```powershell
./scripts/gen-bindings.ps1    # Windows (PowerShell)
# or
./scripts/gen-bindings.sh     # macOS / Linux
```

`docs/BINDINGS.md` documents provenance (uniffi 0.33.0, `--no-format`, hashes of
the four generated files) and how to reproduce the checked-in artifacts
byte-for-byte.

## Tag & GitHub release

1. Update [`CHANGELOG.md`](../CHANGELOG.md) (the `[0.1.1]` section) and the
   `README.md` status line if they are stale.
2. Tag and push: `git tag v0.1.1 && git push origin v0.1.1`.
3. Create a GitHub release from the tag, pasting the relevant `CHANGELOG.md`
   section as the release notes.

## Not done (by agreement)

- **No crates.io publication** — GitHub-only for now.
- No npm / other package-registry publication.

## Known limitations & deferred

- **P1-2 BLE Channel Sounding** — the provider-side contract is done
  (`BleSource::channel_sounding` → `ChannelSoundingMeasurement { distance_m,
  authenticated }`, `BleRangingSecurity::ChannelSounding`), reporting
  `distance_bounded = Some(true)` only for valid authenticated measurements and
  falling back fail-closed to passive/GATT at `0.45`. The native BLE_CS driver
  and the UniFFI callback bridge remain.
- **Operator-side transports** — HTTP clients for Google JWKS and Apple
  DeviceCheck `attestationData`, and offline PKCS#7/ASN.1 receipt parsing. The
  traits/seams exist in `crates/attestation` and `crates/camara`; only the HTTP
  implementations are deferred.
- `qr-dynamic` (`QrTotpEvidenceVerifier`) and `p2p-witness`
  (`P2pWitnessEvidenceVerifier`) now have real server-side verifiers that the
  application injects into the hook map. `tee-attest` and `nfc` still ship
  fail-closed `hooks.rs` placeholders (`TeeAttestEvidenceVerifier` /
  `NfcSdmEvidenceVerifier`); the real verifiers (`AppAttestVerifier` /
  `PlayIntegrityVerifier`, `SdmVerifier`) exist and must be injected by the
  operator.
- **P1-9 H3-based ZK membership** — evaluated and deferred (see
  [`docs/H3-ZK.md`](./H3-ZK.md)).
- **CV is not a certified PAD** — it is a local face match with a liveness
  threshold; prefer platform biometrics for device ownership.
