# Security Policy

## Reporting a vulnerability

This project deals with presence attestation and anti-spoofing. Please **do not
open a public issue** for security vulnerabilities.

Report issues privately to the maintainers. Include:

- A clear description of the vulnerability.
- A minimal reproduction or proof of concept, if available.
- The affected packages and versions.

You will receive an acknowledgement and a timeline for a fix.

## Supported versions

Only the latest release on `main` is supported. Pre-1.0 releases receive
security fixes on a best-effort basis.

## Security model

The SDK is designed around several explicit assumptions:

- The shared secrets (HMAC key, TOTP seed) are held only by the client
  application and the trusted server verifier.
- `PresencePayload` integrity relies on the configured `PayloadSigner`.
- Providers are **not** trusted individually; the `PolicyEngine` combines
  independent evidence, and each provider reports anti-spoofing signals.
- Hardware sensor readings are advisory and must be correlated with other
  modalities to reach an `ACCEPTED` decision.
