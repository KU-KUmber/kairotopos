# Kairotopos fuzz targets (cargo-fuzz)

Coverage-guided fuzzing for the pure-logic core, complementary to the
`proptest` property tests in `crates/core/tests/proptest.rs` and
`crates/totp/tests/proptest.rs`.

This directory is **not** part of the workspace and requires the **nightly**
toolchain (`cargo-fuzz` uses `-Z sanitizer`).

## Setup

```sh
# one-time: install cargo-fuzz (needs nightly)
cargo install cargo-fuzz
rustup toolchain install nightly
```

## Run a target

```sh
cd fuzz
cargo +nightly fuzz run canonicalize     # fuzz canonicalization fixed-point + base64url
cargo +nightly fuzz run policy_hash      # fuzz policy_hash determinism / no-panic
cargo +nightly fuzz run policy_eval      # fuzz policy engine confidence bounds
```

Each target asserts a crash-free invariant (fixed-point canonicalization,
deterministic hashing, confidence ∈ [0,1]); a panic or failed `assert!` surfaces
as a libFuzzer crash with a minimized reproducer.

## Targets

| Target        | Invariant                                                                 |
| ------------- | ------------------------------------------------------------------------- |
| `canonicalize`| JCS canonicalization is a fixed point; base64url decode never panics      |
| `policy_hash` | `policy_hash` is deterministic and never panics on arbitrary `Policy`     |
| `policy_eval` | `PolicyEngine::evaluate` confidence stays within `[0,1]` and is finite    |
