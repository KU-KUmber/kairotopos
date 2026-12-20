# Swift & Kotlin bindings

[`kairotopos-ffi`](../crates/ffi/README.md) exposes the Kairotopos SDK to Swift
and Kotlin through [uniffi-rs](https://mozilla.github.io/uniffi-rs/) 0.33. The
generated sources are checked in under [`bindings/`](../bindings) so a native
app can consume the SDK without running the code generator.

**These are generated files: do not edit them by hand.** Change the exported
surface in [`crates/ffi`](../crates/ffi) and re-run
[`scripts/gen-bindings.ps1`](../scripts/gen-bindings.ps1) or
[`scripts/gen-bindings.sh`](../scripts/gen-bindings.sh). API semantics,
validation rules, callback contracts and policy JSON are documented in
[`crates/ffi/README.md`](../crates/ffi/README.md); this document covers the
generated artifacts — what is in them, how to use them, and how to regenerate
them reproducibly.

## Generated artifacts

| File | Bytes | SHA-256 (first 16) | Contents |
| --- | ---: | --- | --- |
| [`bindings/kotlin/uniffi/kairotopos_ffi/kairotopos_ffi.kt`](../bindings/kotlin/uniffi/kairotopos_ffi/kairotopos_ffi.kt) | 293,290 | `14c92c325bdbe695` | Kotlin bindings, package `uniffi.kairotopos_ffi` (JNA-based; JVM + Android) |
| [`bindings/swift/kairotopos_ffi.swift`](../bindings/swift/kairotopos_ffi.swift) | 288,485 | `41f013d6b5de4992` | Swift API: records, enums, `FfiError`, functions, callback protocols |
| [`bindings/swift/kairotopos_ffiFFI.h`](../bindings/swift/kairotopos_ffiFFI.h) | 71,100 | `ac493a76fe6930d2` | C header for the low-level uniffi scaffolding symbols |
| [`bindings/swift/kairotopos_ffiFFI.modulemap`](../bindings/swift/kairotopos_ffiFFI.modulemap) | 144 | `3ce428622fd4cd59` | Clang module map exposing the header as module `kairotopos_ffiFFI` |

**Total: 4 files, 653,019 bytes (637.7 KiB).**

Full digests of the checked-in generation:

```text
14c92c325bdbe69523a837ec355404d03108985191b5366e28db6c78b4fc3f1b  bindings/kotlin/uniffi/kairotopos_ffi/kairotopos_ffi.kt
41f013d6b5de49923b0d142af15abd021647a5266917b24940d65a8d579d9b19  bindings/swift/kairotopos_ffi.swift
ac493a76fe6930d247ca9fb0cf2720b1560a1e6d08c43bb86addfa3443f95341  bindings/swift/kairotopos_ffiFFI.h
3ce428622fd4cd59cc14688c785c586f1b7eedb573594ac7a58214d5c4056665  bindings/swift/kairotopos_ffiFFI.modulemap
```

### Provenance

* **Generator:** `uniffi-bindgen` 0.33.0 (the CLI in the `uniffi` crate behind the
  `cli` feature). Rust dependency `uniffi` 0.33.0, as locked in
  [`Cargo.lock`](../Cargo.lock). The bindings embed UniFFI bindings **contract
  version 33** and per-function/type checksums, which the native library checks
  at initialization.
* **Input:** the release cdylib built with `cargo build -p kairotopos-ffi
  --release` on the host used for this generation (`x86_64-pc-windows-msvc`,
  rustc 1.100.1): `target/release/kairotopos_ffi.dll` (1,431,552 bytes,
  SHA-256 `8edd5c7a184f0223a15f06d73926c1eb551d0107940721c2ae5ce305013f442b`).
  The DLL is a local build artifact and is **not** committed (it lives under
  git-ignored `target/`); a rebuild can produce a different binary hash without
  changing the generated sources.
* **Flags:** `--no-format`, so output does not depend on whether `ktlint` /
  `swift-format` are installed. Re-running either script reproduces the four
  files byte-for-byte (verified by hash across repeated runs of both scripts).

The generated sources are platform-neutral for a given uniffi version: the host
DLL only carries the export metadata, and both scripts pick the host library
automatically (`kairotopos_ffi.dll`, `libkairotopos_ffi.so`,
`libkairotopos_ffi.dylib`).

## What the bindings contain

The bindings cover the complete exported surface of `kairotopos-ffi`:

* **45 exported functions** — 9 domain operations, 3 legacy scaffold exports and
  33 callback-bridge exports.
* **8 callback interfaces** — `GnssSourceCallback`, `BleSourceCallback`,
  `WifiSourceCallback`, `UwbSourceCallback`, `NfcSourceCallback`,
  `TeeAttestSourceCallback`, `UltrasonicSourceCallback`,
  `BiometricSourceCallback` (identical names in Swift and Kotlin).
* **40 records and enums** — 33 records and 7 enums (listed below).
* **`FfiError`** with all **15 variants**, mapped to a typed Swift error enum and
  a sealed Kotlin exception hierarchy.

### Functions

| Group | Swift / Kotlin names (Rust `snake_case` converted to `camelCase`) |
| --- | --- |
| Core domain (9) | `createChallenge`, `validateChallenge`, `evaluatePolicy`, `createPayload`, `signPayload`, `verifySignedPayload`, `generateSigningKeypair`, `policyFromJson`, `policyToJson` |
| Legacy scaffold (3) | `newChallenge`, `totp`, `checkTotp` |
| GNSS (3) | `gnssCheckAvailability`, `gnssRequestPermissions`, `gnssVerify` |
| BLE (4) | `bleCheckAvailability`, `bleRequestPermissions`, `bleVerify`, `bleVerifyWithConfig` |
| Wi-Fi (4) | `wifiCheckAvailability`, `wifiRequestPermissions`, `wifiVerify`, `wifiVerifyWithConfig` |
| UWB (4) | `uwbCheckAvailability`, `uwbRequestPermissions`, `uwbVerify`, `uwbVerifyWithConfig` |
| NFC (4) | `nfcCheckAvailability`, `nfcRequestPermissions`, `nfcVerify`, `nfcVerifyWithConfig` |
| TEE attestation (4) | `teeAttestCheckAvailability`, `teeAttestRequestPermissions`, `teeAttestVerify`, `teeAttestVerifyWithConfig` |
| Ultrasonic (6) | `ultrasonicCheckAvailability`, `ultrasonicRequestPermissions`, `ultrasonicVerify`, `ultrasonicVerifyWithConfig`, `ultrasonicPlayNonce`, `ultrasonicPlayNonceWithConfig` |
| Biometric (4) | `biometricCheckAvailability`, `biometricRequestPermissions`, `biometricVerify`, `biometricVerifyWithConfig` |

### Types

* **Records (33):** `AntiSpoofSignals`, `AttestationResult`, `AudioFrames`,
  `AvailabilityReport`, `BiometricProviderConfig`, `BiometricResult`,
  `BleAdvertisement`, `BleProviderConfig`, `Challenge`, `Contribution`,
  `EddystoneUid`, `EvaluationResult`, `GeoHint`, `GeoPoint`, `GnssFix`,
  `Ibeacon`, `NfcCounterWatermark`, `NfcProviderConfig`, `NfcTag`,
  `PermissionReport`, `Policy`, `PresenceChallenge`, `PresenceEvidence`,
  `PresencePayload`, `SignedPresencePayload`, `SigningKeypair`,
  `TeeAttestProviderConfig`, `UltrasonicProviderConfig`, `UwbAzimuthSector`,
  `UwbProviderConfig`, `UwbRange`, `WifiAp`, `WifiProviderConfig`.
* **Enums (7):** `AttestPlatform`, `BiometricModality`, `BleRangingSecurity`,
  `EvidenceKind`, `PresenceDecision`, `UwbSecurityMode`, `WifiRangingSecurity`.
* **Errors (15 variants):** `InvalidSecret`, `InvalidTotp`, `InvalidChallenge`,
  `InvalidGeo`, `InvalidMetadata`, `InvalidEvidence`, `InvalidPolicy`,
  `InvalidEvaluation`, `InvalidPayload`, `InvalidKey`, `Signing`,
  `Verification`, `Serialization`, `Provider`, `Core` — each carries one
  human-readable detail string (`v1` in Kotlin).

Record field names and variants are mirrored from Rust (see the mirror tables in
[`crates/ffi/README.md`](../crates/ffi/README.md)); JSON-encoded fields such as
`metadataJson`, `rawJson` and `Policy.ruleJson` stay plain JSON strings.

### Naming and type mapping

| Rust | Swift | Kotlin |
| --- | --- | --- |
| `create_challenge` | `createChallenge` | `createChallenge` |
| `gnss_verify_with_config` | `gnssVerifyWithConfig` | `gnssVerifyWithConfig` |
| `now_ms: Option<u64>` | `nowMs: UInt64?` | `nowMs: ULong?` |
| `secret_key: Vec<u8>` | `secretKey: Data` | `secretKey: ByteArray` |
| enum variant `EvidenceKind::Gnss` | `EvidenceKind.gnss` | `EvidenceKind.GNSS` |
| `FfiError::Provider(String)` | `FfiError.Provider(String)` (a Swift `Error`) | `FfiException.Provider(val v1: String)` |

* Function names are `camelCase` in both languages; record/enum type names are
  unchanged. Enum *entries* are `lowerCamelCase` in Swift and
  `UPPER_SNAKE_CASE` in Kotlin.
* Rust `Option<T>` becomes `T?`; `Vec<u8>` becomes `Data` (Swift) / `ByteArray`
  (Kotlin); `u64` becomes `UInt64` / `ULong`.
* Fallible functions are `throws` in Swift and annotated `@Throws(FfiException::class)`
  in Kotlin. In Swift catch `FfiError`; in Kotlin catch `FfiException` and match
  on its subclasses (`FfiException.Provider`, `FfiException.InvalidChallenge`, …).
* Callback interfaces returning a Rust `Result` must report operational failures
  by throwing the generated error type from the native implementation:
  `FfiError.<Variant>(...)` in Swift, `FfiException.<Variant>(...)` in Kotlin
  (e.g. GNSS `currentFix()`). Other thrown exceptions surface as unexpected
  errors, not as typed `FfiError` variants. Callback methods and their contracts
  are documented in [`crates/ffi/README.md`](../crates/ffi/README.md) and the
  generated declarations repeat the Rust doc comments.

## Using the bindings

The bindings are raw generated sources: no Gradle/Xcode project, Swift package,
XCFramework, AAR or Maven artifact ships in this repository. You need to add the
generated files to a native project and provide the matching native library and
its runtime dependencies.

### Kotlin

1. Copy
   [`uniffi/kairotopos_ffi/kairotopos_ffi.kt`](../bindings/kotlin/uniffi/kairotopos_ffi/kairotopos_ffi.kt)
   into a Kotlin source root (package `uniffi.kairotopos_ffi`; for Android:
   `src/main/kotlin/uniffi/kairotopos_ffi/kairotopos_ffi.kt`).
2. Add JNA. The generated file imports `com.sun.jna.*` and loads the library
   with JNA direct mapping (`Native.register`). The UniFFI manual requires JNA
   5.12.0 or newer; use a current 5.x release
   ([manual](https://github.com/mozilla/uniffi-rs/blob/main/docs/manual/src/kotlin/gradle.md)).
   On Android use the `@aar` variant, e.g.
   `implementation("net.java.dev.jna:jna:5.18.1@aar")`; on a desktop JVM use
   `net.java.dev.jna:jna`.
3. Provide the native library named `kairotopos_ffi`:
   * **Android:** cross-compile `kairotopos-ffi` for each target ABI and ship
     `libkairotopos_ffi.so` in `src/main/jniLibs/<abi>/` (for example
     `arm64-v8a`, `armeabi-v7a`, `x86_64`). The Rust target and NDK linker setup
     are outside this repository's scripts.
   * **Desktop JVM (smoke testing):** point `jna.library.path` at the directory
     containing the host release library, e.g. `-Djna.library.path=target/release`
     on Windows. On Windows that is `kairotopos_ffi.dll`, on Linux
     `libkairotopos_ffi.so`, on macOS `libkairotopos_ffi.dylib`.
   * The generated loader also honours
     `-Duniffi.component.kairotopos_ffi.libraryOverride=/absolute/path/to/lib`.

```kotlin
import uniffi.kairotopos_ffi.*

fun signPresence(gnssCallback: GnssSourceCallback, policyJson: String): Boolean {
    val keys = generateSigningKeypair()
    return try {
        val challenge = createChallenge(
            audience = "kiosk-7",
            geo = null,
            metadataJson = null,
            ttlMs = null,
            nowMs = null,
        )
        val evidence = gnssVerify(gnssCallback, challenge, null)
        val policy = policyFromJson(policyJson)
        val result = evaluatePolicy(policy, listOf(evidence), false)
        val payload = createPayload(
            challenge,
            result,
            System.currentTimeMillis().toULong(),
            null,
        )
        val envelope = signPayload(payload, keys.secretKey, "key-1")
        verifySignedPayload(envelope, keys.publicKey)
    } catch (e: FfiException) {
        // Typed failure: e is e.g. FfiException.InvalidChallenge, FfiException.Provider, ...
        false
    }
}
```

`gnssCallback` is your implementation of the generated `GnssSourceCallback`
interface (wrapping `FusedLocationProviderClient` / `CLLocationManager`, etc.).
The same pattern applies to the other seven `*SourceCallback` interfaces and
their `*Verify` / `*VerifyWithConfig` functions.

### Swift

1. Add [`kairotopos_ffi.swift`](../bindings/swift/kairotopos_ffi.swift) to a
   Swift target.
2. Make the C module `kairotopos_ffiFFI` visible to that target. The generated
   [`kairotopos_ffiFFI.modulemap`](../bindings/swift/kairotopos_ffiFFI.modulemap)
   declares `module kairotopos_ffiFFI { header "kairotopos_ffiFFI.h" ... }`, and
   the Swift file imports it behind `#if canImport(kairotopos_ffiFFI)`. Add
   [`kairotopos_ffiFFI.h`](../bindings/swift/kairotopos_ffiFFI.h) together with
   the module map to the target's include/module-map setup (for SwiftPM, a C
   target with the header and a `module.modulemap` in its include directory; in
   Xcode, put the header and module map on the target's include/header search
   paths, e.g. via a custom module map build setting). The generated module map
   contains `use "Darwin"`, so it targets Apple platforms (iOS/macOS).
3. Link the matching native library for the Apple target. `kairotopos-ffi` is a
   `staticlib` and a `cdylib`; build it with the appropriate Rust target, e.g.
   `cargo build -p kairotopos-ffi --release --target aarch64-apple-ios` for an
   iOS device static library `libkairotopos_ffi.a`, or
   `--target aarch64-apple-darwin` for macOS. The Windows DLL in `target/release`
   cannot be used on Apple platforms. Cross-compiling for Apple targets is
   outside this repository's scripts.

```swift
func signPresence(gnss: GnssSourceCallback, policyJson: String) -> Bool {
    let keys = generateSigningKeypair()
    do {
        let challenge = try createChallenge(
            audience: "kiosk-7",
            geo: nil,
            metadataJson: nil,
            ttlMs: nil,
            nowMs: nil
        )
        let evidence = try gnssVerify(callback: gnss, challenge: challenge, nowMs: nil)
        let policy = try policyFromJson(policyJson: policyJson)
        let result = try evaluatePolicy(policy: policy, evidence: [evidence], degraded: false)
        let payload = try createPayload(
            challenge: challenge,
            result: result,
            nowMs: UInt64(Date().timeIntervalSince1970 * 1000),
            attestationTtlMs: nil
        )
        let envelope = try signPayload(payload: payload, secretKey: keys.secretKey, keyId: "key-1")
        return try verifySignedPayload(envelope: envelope, publicKey: keys.publicKey)
    } catch let error as FfiError {
        // Typed failure, e.g. .InvalidChallenge("...") or .Provider("ble: scan failed").
        return false
    } catch {
        return false
    }
}
```

`gnss` is your `GnssSourceCallback` implementation. Note that the generated
callback protocols inherit `AnyObject, Sendable`, so implementations must be
safe to call from whichever thread runs the bridging call.

### Behaviour worth knowing before you integrate

* **What the FFI exposes is the whole SDK surface.** The bindings call the
  `kairotopos-ffi` operations, which wrap the core, provider and TOTP crates.
  Server-side verification (`kairotopos-verifier`), attestation server checks,
  the NFC SDM verifier and network/clock services are **not** part of the FFI.
  `verifySignedPayload` checks the Ed25519 signature only (not schema,
  expiry, challenge validity or the `Accepted` decision); see
  [`crates/ffi/README.md`](../crates/ffi/README.md).
* **Native sensor work stays native.** Each `*Verify` takes a callback interface
  that you implement with platform APIs. The Rust provider does validation and
  anti-spoof scoring; the callback supplies readings/permissions/verdicts.
  Unbridged provider ids (for example `qr-dynamic`) have no callback interface —
  their evidence can still be passed to `evaluatePolicy`.
* **Rejected claim vs operational failure.** `*Verify*` returns `Ok` evidence
  with `confidence == 0.0` for a rejected or missing claim; it throws only for
  operational failures (invalid/expired challenge, clock error, or a callback
  throwing `FfiError`/`FfiException`). See the provider sections in
  [`crates/ffi/README.md`](../crates/ffi/README.md).
* **Calls are synchronous and some are slow.** There is no async runtime in the
  bindings. `bleVerify*` runs a 5 s scan window, `ultrasonicVerify*` captures
  2 s of audio, and other providers may scan/prompt; call these off the UI
  thread. Callbacks are invoked synchronously on the calling thread.
* **Key material is raw bytes at this boundary.** `generateSigningKeypair`
  returns the 32-byte secret/public keys in a `SigningKeypair`, and `signPayload`
  takes the secret key as raw bytes; store and protect the secret key with the
  platform keystore (Keychain / Android Keystore) and never log it.
* **Contract/checksum lockstep.** UniFFI checks the bindings contract version
  (33) and function/type checksums when the library is loaded. A binding/library
  mismatch fails at initialization (contract-version or checksum error); always
  rebuild the native library for the target after changing `crates/ffi` or
  upgrading uniffi.

## Regenerating the bindings

### Prerequisites

* Rust toolchain with `cargo` (`cargo build` of the workspace is enough; the
  scripts add `%USERPROFILE%\.cargo\bin` / `$HOME/.cargo/bin` to `PATH` for
  convenience).
* `uniffi-bindgen` **0.33.0** (exactly; the scripts refuse any other version and
  tell you how to install it):

  ```bash
  cargo install uniffi --version 0.33.0 --features cli --locked
  ```

  The binary is named `uniffi-bindgen`; the old `uniffi_bindgen` crate has no
  binary and must not be installed for this. (See the
  [`crates/ffi/README.md`](../crates/ffi/README.md) Checks section for the same
  install command.)

### One command (recommended)

From anywhere in the repository:

```powershell
# Windows PowerShell 5.1 / PowerShell 7
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/gen-bindings.ps1
```

```bash
# Git Bash, Linux, macOS, WSL
bash scripts/gen-bindings.sh
# or, after chmod +x (Git may need `git update-index --chmod=+x scripts/gen-bindings.sh`)
./scripts/gen-bindings.sh
```

Both scripts do the same thing and exit non-zero on failure:

1. Resolve the repository root from the script location and prepend the cargo
   bin directory to `PATH`.
2. Check that `uniffi-bindgen` is on `PATH` and that `--version` is 0.33.0.
3. `cargo build -p kairotopos-ffi --release`.
4. Pick the host release library (`.dll` / `.so` / `.dylib`).
5. Delete and recreate `bindings/kotlin/` and `bindings/swift/`, so removed
   exports/types cannot leave stale generated files behind.
6. Run `uniffi-bindgen generate <lib> --language kotlin --out-dir bindings/kotlin --no-format`
   and `--language swift --out-dir bindings/swift --no-format`.
7. Verify the four expected files exist and print their byte sizes and total.

Environment overrides: `UNIFFI_BINDGEN` (path or name of the generator binary)
and `CARGO` (path or name of cargo). Use them when the tools are installed
outside `PATH`.

### Manual equivalent

The scripts are thin wrappers around these commands; run them from the
repository root. The library path is passed as the positional `<SOURCE>`
(`--library` still works but is deprecated in the 0.33 CLI). `--no-format` is
what keeps the output reproducible.

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cargo build -p kairotopos-ffi --release
uniffi-bindgen generate target/release/kairotopos_ffi.dll --language kotlin --out-dir bindings/kotlin --no-format
uniffi-bindgen generate target/release/kairotopos_ffi.dll --language swift --out-dir bindings/swift --no-format
```

```bash
# Linux: target/release/libkairotopos_ffi.so   macOS: target/release/libkairotopos_ffi.dylib
cargo build -p kairotopos-ffi --release
uniffi-bindgen generate target/release/libkairotopos_ffi.so --language kotlin --out-dir bindings/kotlin --no-format
uniffi-bindgen generate target/release/libkairotopos_ffi.so --language swift --out-dir bindings/swift --no-format
```

### When to regenerate and how to check

* Regenerate in the same change whenever you add/remove/rename an exported
  function, record, enum, error variant or callback interface in
  [`crates/ffi`](../crates/ffi), or when you upgrade `uniffi` /
  `uniffi-bindgen`. Bump the pinned `0.33.0` in both scripts, this document and
  the `uniffi` dependency together, then regenerate.
* To confirm the committed bindings are current, run the script and check that
  `git status --short bindings` is empty (or `git diff --exit-code -- bindings`).
  Output is deterministic: no timestamps or host paths are embedded, and
  formatting is disabled.
* Do not hand-merge generated files. Resolve conflicts by regenerating from the
  merged Rust source.

## Caveats and current limits

* **Not compiled here.** This workspace has no Kotlin/JVM/Android or
  Swift/Xcode toolchain installed (no `kotlinc`, `java`, `swiftc`, Gradle or
  Xcode), and CI ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml))
  runs only Rust checks (`fmt`, `clippy`, `test`, release build). The Kotlin and
  Swift sources are therefore validated structurally, not by compiling them:
  `uniffi-bindgen` 0.33.0 exits 0, every `#[uniffi::export]` function (45), all
  8 callback interfaces, the 40 record/enum types and all 15 `FfiError` variants
  are present in both languages, and regeneration is byte-identical. Compiling
  them in an actual Android/iOS project is the first integration step and may
  require project-specific module-map/JNA/linker setup as described above.
* **No native packaging.** There is no Gradle/Maven, SwiftPM/Xcode project,
  XCFramework, AAR or Apple framework in the repository, and no Kotlin/Swift
  compile check in CI yet. `bindings/` is only the generated source layer.
* **Native library is not committed.** `target/` is git-ignored; every consumer
  must build or ship the release library for its platform/ABI (and keep it in
  contract-version lockstep with these bindings). The checked-in Swift module map
  is Apple-oriented (`use "Darwin"`); the Kotlin bindings target JVM/Android via
  JNA. Cross-compilation of the Rust library for Android/iOS is out of scope for
  the scripts.
* **Formatting is deliberately skipped.** `ktlint` and `swift-format` are
  optional and were not installed for this generation, so uniffi's formatter
  hook was disabled with `--no-format`. The sources are valid unformatted
  output; running a formatter would create a large environment-dependent diff.
  If you want formatted bindings, add a formatter and a fixed invocation for it,
  and regenerate once for all contributors.
* **Generated-code stability is not an API promise.** uniffi may change helper
  code between versions; treat the generated files as build artifacts of the
  pinned generator. Upgrading uniffi requires regenerating and re-validating the
  native projects.
* **Only the FFI surface, no server checks.** See "Behaviour worth knowing"
  above and [`crates/ffi/README.md`](../crates/ffi/README.md). In particular
  `verifySignedPayload` is a signature check only, and there is no
  `kairotopos-verifier` equivalent in these bindings.
* **Older docs.** [`CONTRIBUTING.md`](../CONTRIBUTING.md) still shows the
  pre-0.33 FFI snippet (`cargo install uniffi_bindgen` and a
  `libkairotopos_ffi.so` path); the scripts and commands in this document are
  the current, reproducible procedure.

## Related documents

* [`crates/ffi/README.md`](../crates/ffi/README.md) — the binding layer API:
  mirrors, validation, exported operations, per-provider callback semantics,
  policy JSON.
* [`docs/PROVIDERS.md`](PROVIDERS.md) — provider behaviour and anti-spoof
  expectations behind the callback bridges.
* [`SECURITY.md`](../SECURITY.md) — reporting and key-handling guidance.
