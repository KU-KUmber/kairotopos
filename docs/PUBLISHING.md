# Publishing to crates.io

Kairotopos is a 25-crate workspace; every library crate is published under the
`kairotopos-*` name at the workspace version (`0.1.1` at the time of writing).
`kairotopos-examples` (`examples/quickstart`) is `publish = false` and is never
uploaded.

## Published crates

| Layer | Crates |
| --- | --- |
| Core | `kairotopos-core`, `kairotopos-geo`, `kairotopos-totp` |
| Providers | `kairotopos-provider-{qr-dynamic, gnss, ble, wifi, ip-net, cellular, baro, imu, ambient, uwb, nfc, ultrasonic, vlc, cv, p2p-witness, tee-attest, biometric, zk-location}` |
| Server | `kairotopos-verifier`, `kairotopos-attestation`, `kairotopos-camara` |
| Bindings | `kairotopos-ffi` (uniffi — Swift/Kotlin) |

All crates carry `description`, `keywords`, `categories`, `license = "MIT"`,
`repository` and `authors` metadata (inherited from `[workspace.package]` /
`[workspace.dependencies]`).

## Dependency order

The publish script uses this order (dependents after their dependencies):

```
core → geo → totp
→ provider-qr-dynamic → provider-p2p-witness → provider-zk-location
→ provider-gnss → provider-ble → … → provider-biometric
→ attestation → camara → verifier → ffi
```

`verifier` additionally has dev-dependencies on `provider-qr-dynamic`,
`provider-p2p-witness` and `provider-zk-location`; `ffi` depends on 8 bridged
providers plus `core` and `totp`. The full ordered list lives in
[`scripts/publish-crates.ps1`](../scripts/publish-crates.ps1).

## Rate limits (why the first release takes a few hours)

crates.io limits **brand-new crate names** to a burst of **5 crates**, then at
most **1 new crate per 10 minutes** per account
(<https://crates.io/docs/rate-limits>). Published *versions* of existing crates
get a burst of 30, then 1 per minute.

The script therefore publishes sequentially, backs off on HTTP 429 (sleeps
`-RateLimitSleepSeconds`, default 600 s) and is **resumable** — crates already
published are skipped, so a partial run can be continued with `-From`:

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
$env:CARGO_REGISTRY_TOKEN = '<token>'       # crates.io API token (publish scope)
pwsh scripts/publish-crates.ps1              # publishes everything, paced
pwsh scripts/publish-crates.ps1 -From kairotopos-verifier
pwsh scripts/publish-crates.ps1 -DryRun      # cargo publish --dry-run only
```

Log file: `%TEMP%\kairotopos-publish.log` (override with `-LogPath`).

Pre-flight checklist:

1. `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
   `cargo test --workspace`, `cargo build --workspace --release`.
2. `cargo publish -p kairotopos-core --dry-run` (package + verify builds cleanly).
3. Clean git tree (cargo refuses to publish from a dirty tree unless `--allow-dirty`).
4. Token: `cargo login <token>` or `CARGO_REGISTRY_TOKEN` env var.

## First release (done)

The first crates.io publication is `0.1.1` (the v0.1.0 GitHub release predates
the metadata/`version` fields needed for `cargo publish`). All **25** library
crates are live on crates.io at `0.1.1`; because of the new-crate burst limit
the script ran paced over a few hours (resumable, logged to
`%TEMP%\kairotopos-publish.log`).

## Later releases

1. Bump `version` in the root `Cargo.toml` `[workspace.package]` and the
   `version = "..."` pins on the workspace path-dependencies
   (`kairotopos-* = { path = "...", version = "..." }` in the root manifest,
   `crates/ffi/Cargo.toml` and `crates/verifier/Cargo.toml` dev-dependencies).
2. Update `CHANGELOG.md`, tag `vX.Y.Z`, push, create the GitHub release.
3. Run `powershell scripts/publish-crates.ps1` — for existing crates the limit is
   a 30-version burst then 1 per minute, so a full release is quick.

Not published (by agreement): `kairotopos-examples`; no npm/Maven packaging yet
(Swift/Kotlin bindings are generated under `bindings/` and can be packaged by
the consumer — see [`docs/BINDINGS.md`](./BINDINGS.md)).
