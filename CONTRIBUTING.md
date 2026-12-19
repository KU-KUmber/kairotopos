# Contributing

Thanks for your interest in Kairotopos. This document describes how to set up
the repository and land a change.

## Getting started

Requirements: a recent stable **Rust** toolchain (install via
[rustup](https://rustup.rs)).

```bash
git clone https://github.com/KU-KUmber/kairotopos.git
cd kairotopos
cargo build --workspace
```

## Development loop

```bash
cargo fmt --all                           # format
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
```

## Adding a provider

1. Create `crates/provider-<name>` with a `Cargo.toml` and `src/lib.rs`.
2. Implement the `PresenceProvider` trait from `kairotopos-core`.
3. Register the crate in the workspace `Cargo.toml` `members` list.
4. Keep the provider **independent**: never import platform/hardware code into
   `kairotopos-core`. Hardware access belongs to the provider crate (or, for
   native sensors, to the `kairotopos-ffi` binding layer).

## Style guide

- **Rust**, stable, with `rustfmt` and `clippy -D warnings` enforced by CI.
- **Doc comments** on all public APIs (English).
- **Conventional Commits** for commit messages:
  `feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`.

## FFI bindings

Native bindings are generated from `kairotopos-ffi` with uniffi-rs:

```bash
cargo install uniffi_bindgen
cargo build -p kairotopos-ffi --release
uniffi-bindgen generate --library target/release/libkairotopos_ffi.so \
    --language kotlin --out-dir bindings/kotlin
uniffi-bindgen generate --library target/release/libkairotopos_ffi.so \
    --language swift --out-dir bindings/swift
```

## Pull requests

- Open a PR against `main`.
- Add or update unit tests for any behavioral change.
- Ensure `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`
  and `cargo test --workspace` pass.

## Code of conduct

All participants are expected to follow the
[Contributor Covenant](./CODE_OF_CONDUCT.md).
