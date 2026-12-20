# Kairotopos — Work Plan

Multi-factor Proof of Presence (PoP) SDK: Rust core + Swift/Kotlin bindings (uniffi-rs).

## Status

- ✅ **Complete** — all milestones M0–M11 shipped: 25 crates (18 providers +
  `core`, `geo`, `totp`, `attestation`, `camara`, `verifier`, `ffi`), 762
  passing tests, full Swift/Kotlin bindings (uniffi 0.33, 8 `*Source` bridges).

## Architecture principle

Every provider is split into two layers so the verification logic stays pure,
deterministic and unit-testable, while hardware access lives at the edge:

1. **Pure-logic crate** (`kairotopos-provider-<name>`) — the anti-spoof and
   verification math (geofencing, RSSI distance, BSSID matching, TOTP, …).
2. **Injectable `*Source` trait** — the provider consumes sensor readings through
   a trait that the native layer (or `kairotopos-ffi`) implements. The core stays
   synchronous and free of a runtime/tokio.

## Decisions (locked)

- **Async model**: sync core + injectable `*Source` traits (native layer/FFI implements the trait; no tokio in core).
- **FFI domain mapping**: done in parallel with providers.
- **Cadence**: one provider at a time, in roadmap order.

## Milestones (build order)

| # | Milestone | Kind | Notes | Status |
| --- | --- | --- | --- | --- |
| M1 | Provider framework + decisions | — | lock async model, `*Source` pattern, FFI timing | ✅ |
| M2 | `provider-gnss` | pure-logic + `GnssSource` | geofence (radius/polygon), `isMocked`, velocity anomaly | ✅ |
| M3 | `provider-ble` | logic + `BleSource` | iBeacon/Eddystone parse, RSSI distance, GATT challenge-response | ✅ |
| M4 | `provider-wifi` | logic + `WifiSource` | BSSID match, fingerprint, Wi-Fi RTT | ✅ |
| M5 | `provider-uwb` | native | ToF distance/angle, relay protection | ✅ |
| M6 | `provider-nfc` | native | NDEF + NTAG 424 DNA | ✅ |
| M7 | `provider-cellular` | native | Cell ID / LAC-TAC / Timing Advance | ✅ |
| M8 | `provider-ip-net` | logic | ASN/BGP, RTT, VPN/proxy detection | ✅ |
| M9 | audio & visual | native | ultrasonic, vlc, cv | ✅ |
| M10 | sensors & environment | native | imu, baro, ambient | ✅ |
| M11 | social/hardware/crypto | mixed | p2p-witness, tee-attest, biometric, zk-location | ✅ |

Post-milestone additions (tracked as P0/P1 in [`docs/RESEARCH.md`](./docs/RESEARCH.md)):
`attestation` (App Attest + Play Integrity, P0-2), `camara` (CAMARA DLV, P1-4),
and the 8-bridge `ffi` + generated bindings ([`docs/BINDINGS.md`](./docs/BINDINGS.md)).

## Roles (subagents)

- **planner** — breaks the roadmap into concrete tasks, dependencies and write-scopes.
- **security** — threat model (STRIDE) + per-provider anti-spoof requirements.
- **reviewer** — code review of the Rust core.
- **tester** — test strategy, adversarial cases, property-based/fuzz targets.
