# Omni Presence SDK

Multi-factor **Proof of Presence (PoP)** for the modern device ecosystem.

The Omni Presence SDK gives applications a single, hardware-agnostic abstraction
for verifying that a _subject is physically present at a given point in space_.
It fuses heterogeneous hardware and network sensors — GPS/GNSS, BLE beacons,
Wi-Fi, dynamic QR codes, NFC and (optionally) computer vision — behind a
uniform `PresenceProvider` interface and a pluggable **Policy Engine**.

> **Status:** early MVP. `core`, `totp`, `provider-qr` and `server-verifier` are
> implemented and tested. The remaining hardware providers are on the roadmap
> (see [Roadmap](#roadmap)).

## Why Proof of Presence?

Location _claims_ are easy to fake: a device can report any coordinate, and a
screenshot of an app is trivial to forward. Presence _proofs_ are hard to fake
because they require the subject to be, right now, at a place and to answer a
**fresh cryptographic challenge** that cannot be replayed:

- Every verification is bound to a **nonce** and a short-lived
  **challenge-response** exchange.
- Evidence is combined from **independent sensor modalities** (Sensor Fusion),
  so defeating one sensor is not enough.
- The result is a **signed `PresencePayload`** that a backend can verify
  without trusting the client.

## Architecture

The repository is a **pnpm-workspace monorepo**. Each provider is an independent
package, so applications pull in only the sensors they need and keep their
bundle free of heavy, unused dependencies.

```mermaid
flowchart LR
    subgraph CLIENT["Client (monorepo)"]
        CORE["@omni-presence/core<br/>PresenceProvider · PolicyEngine<br/>PresenceVerifier · PayloadSigner"]
        QR["provider-qr<br/>(TOTP + nonce)"]
        GNSS["provider-gnss"]
        BLE["provider-ble"]
        WIFI["provider-wifi"]
        NFC["provider-nfc"]
        CV["provider-cv"]
    end

    SENSORS["Hardware / OS sensors"]
    VERIFIER["server-verifier<br/>(payload + TOTP)"]

    CORE --> QR & GNSS & BLE & WIFI & NFC & CV
    QR & GNSS & BLE & WIFI & NFC & CV --> SENSORS
    CORE -- "SignedPresencePayload" --> VERIFIER
```

### Packages

| Package                                                        | Description                                                                                    | Status         |
| -------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- | -------------- |
| [`@omni-presence/core`](./packages/core)                       | Domain types, `PresenceProvider` contract, `PolicyEngine`, `PresenceVerifier`, payload signing | ✅ implemented |
| [`@omni-presence/totp`](./packages/totp)                       | RFC 6238 TOTP/HOTP and base32 primitives (shared by QR + server)                               | ✅ implemented |
| [`@omni-presence/provider-qr`](./packages/provider-qr)         | Dynamic QR + TOTP presence provider (anti-replay)                                              | ✅ implemented |
| [`@omni-presence/server-verifier`](./packages/server-verifier) | Server-side validation of `PresencePayload` and TOTP                                           | ✅ implemented |
| `@omni-presence/provider-gnss`                                 | Geofencing + anti-spoofing (mock-location, velocity anomaly)                                   | 🗺️ planned     |
| `@omni-presence/provider-ble`                                  | iBeacon / Eddystone scanning + RSSI distance                                                   | 🗺️ planned     |
| `@omni-presence/provider-wifi`                                 | BSSID match + Wi-Fi RTT (802.11mc)                                                             | 🗺️ planned     |
| `@omni-presence/provider-nfc`                                  | NDEF read/write for near-field proof                                                           | 🗺️ planned     |
| `@omni-presence/provider-cv`                                   | Face embedding + liveness (PAD) — heavy module                                                 | 🗺️ planned     |

### Data flow

1. The **backend** issues a `PresenceChallenge` (id, nonce, expiry, optional geofence).
2. The **client** runs every provider referenced by a `Policy` through the
   `PresenceVerifier`. Unavailable sensors are replaced by fallback providers
   (graceful degradation).
3. The `PolicyEngine` folds per-provider `PresenceEvidence` into a single
   `ConfidenceScore ∈ [0, 1]` using `AND`, `OR`, `weighted` and `threshold` rules.
4. The result is wrapped into a `PresencePayload`, signed, and sent to the server.
5. The **server** verifies the signature, freshness, and decision via
   `@omni-presence/server-verifier`.

## Quick start

```bash
pnpm install
pnpm build
pnpm test
```

Install the packages you need:

```bash
pnpm add @omni-presence/core @omni-presence/provider-qr
```

### Example: QR-based presence proof

```ts
import { ProviderRegistry, PresenceVerifier, createChallenge } from '@omni-presence/core';
import { QrPresenceProvider } from '@omni-presence/provider-qr';

// 1. The shared TOTP secret (base32). Keep it secret, per checkpoint.
const secret = 'JBSWY3DPEHPK3PXP';

// 2. Register providers and build the verifier.
const registry = new ProviderRegistry().register(new QrPresenceProvider({ secret }));
const verifier = new PresenceVerifier(registry);

// 3. Backend issues a challenge; the checkpoint displays the QR.
const challenge = createChallenge({ ttlMs: 60_000 });
const qr = new QrPresenceProvider({ secret });
const qrPayload = await qr.createChallengePayload(challenge); // encode this into a QR

// 4. Client scans the QR and verifies. In a real app, `scanned` comes from the
//    camera; here we feed the payload back directly.
const scanned = { ...challenge, metadata: { qrPayload } };

const payload = await verifier.verify(
  { id: 'qr-only', rule: { type: 'provider', providerId: 'qr' } },
  scanned,
);

console.log(payload.result.decision); // "ACCEPTED"
console.log(payload.result.confidence); // 1
```

### Example: multi-factor policy with graceful degradation

```ts
import { PresenceVerifier, ProviderRegistry } from '@omni-presence/core';

const policy = {
  id: 'front-door',
  // Require BLE beacon proximity AND at least one location source,
  // with an overall confidence threshold of 0.7.
  rule: {
    type: 'all',
    rules: [
      { type: 'provider', providerId: 'ble' },
      {
        type: 'weighted',
        entries: [
          { rule: { type: 'provider', providerId: 'gnss' }, weight: 2 },
          { rule: { type: 'provider', providerId: 'wifi' }, weight: 1 },
        ],
      },
    ],
  },
  threshold: 0.7,
  // If GNSS is disabled by the OS, fall back to Wi-Fi.
  fallbacks: ['wifi'],
};

const payload = await new PresenceVerifier(registry).verify(policy, challenge);
// payload.result.degraded === true when a fallback was used
```

### Example: server-side verification

```ts
import { HmacSha256Signer, signPayload } from '@omni-presence/core';
import { PresencePayloadVerifier } from '@omni-presence/server-verifier';

const secret = 'shared-secret';

// Client: sign the payload before sending.
const signed = await signPayload(new HmacSha256Signer(secret), payload);

// Server: verify integrity and freshness.
const result = await new PresencePayloadVerifier(secret).verify(signed);
console.log(result.valid); // true
```

## Core concepts

### `PresenceProvider`

The single contract every sensor plugin implements:

```ts
interface PresenceProvider {
  readonly id: ProviderId;
  checkAvailability(): AvailabilityReport | Promise<AvailabilityReport>;
  requestPermissions(): PermissionReport | Promise<PermissionReport>;
  verify(challenge: PresenceChallenge): PresenceEvidence | Promise<PresenceEvidence>;
}
```

### Policy Engine

The engine evaluates a recursive rule tree over the collected evidence:

- `provider` — a leaf referencing one provider.
- `all` — logical **AND** (weakest-link confidence).
- `any` — logical **OR** (strongest contributor).
- `weighted` — weighted average over children.
- `threshold` — hard gate that zeroes out an insufficient child.

The result is a `ConfidenceScore` in `[0, 1]` together with an `ACCEPTED`,
`REJECTED` or `INSUFFICIENT` decision.

### Graceful degradation

When a provider referenced by a policy is unavailable (or blocked by the OS),
the `PresenceVerifier` substitutes the first available entry from `fallbacks`
and marks the result as `degraded`, so a weak but still-secure combination can
keep working instead of failing hard.

### Anti-spoofing primitives

- **Nonce / challenge-response** — every verification is bound to a fresh, single-use nonce.
- **Short TTL** — challenges and attestations expire in seconds, not minutes.
- **TOTP binding** — the QR provider embeds a time-based token so a forwarded
  screenshot cannot be replayed later.
- **Canonical signing** — payloads are signed over a deterministic JSON
  serialization, so any tampering invalidates the signature.

## Repository layout

```text
omni-presence-sdk/
├── .github/workflows/ci.yml
├── packages/
│   ├── core/               # platform-agnostic kernel
│   ├── totp/               # RFC 6238 primitives
│   ├── provider-qr/        # dynamic QR + TOTP provider
│   └── server-verifier/    # server-side validation
├── tsconfig.base.json
├── vitest.config.ts
└── eslint.config.mjs
```

## Development

```bash
pnpm install          # install dependencies
pnpm typecheck        # strict TypeScript check across the monorepo
pnpm lint             # ESLint
pnpm test             # Vitest (all packages)
pnpm build            # tsup builds (ESM + CJS + types)
pnpm format           # Prettier
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the full contribution guide.

## Roadmap

- `provider-gnss` — geofence (radius/polygon) + mock-location and velocity anomaly detection.
- `provider-ble` — iBeacon/Eddystone scanning, UUID/Major/Minor filtering, RSSI distance.
- `provider-wifi` — BSSID matching and Wi-Fi RTT (IEEE 802.11mc).
- `provider-nfc` — NDEF read/write for near-field proof.
- `provider-cv` — face embedding and liveness (PAD), shipped as an optional heavy module.
- Asymmetric signing (Ed25519) via the `PayloadSigner` extension point.
- Playback/replay ledger on the server verifier (nonce store).

## Security

Please report vulnerabilities privately — see [SECURITY.md](./SECURITY.md).

## License

[MIT](./LICENSE) © KU-KUmber and the Omni Presence SDK contributors.
