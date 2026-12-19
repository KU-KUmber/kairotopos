# Security Policy

## Reporting a vulnerability

This project deals with presence attestation and anti-spoofing. Please **do not
open a public issue** for security vulnerabilities.

Report issues privately to the maintainers. Include:

- A clear description of the vulnerability.
- A minimal reproduction or proof of concept, if available.
- The affected crates and versions.

You will receive an acknowledgement and a timeline for a fix.

## Supported versions

Only the latest release on `main` is supported. Pre-1.0 releases receive
security fixes on a best-effort basis.

## Security model

The SDK is designed around several explicit assumptions:

- Ed25519 private keys live only on the client device; the server verifier holds
  only the corresponding public key.
- TOTP seeds are shared only between the client application and the trusted
  server verifier.
- `PresencePayload` integrity relies on Ed25519 over a deterministic canonical
  serialization.
- Providers are **not** trusted individually; the `PolicyEngine` combines
  independent evidence, and each provider reports anti-spoofing signals.
- Hardware sensor readings are advisory and must be correlated with other
  modalities to reach an `ACCEPTED` decision.
