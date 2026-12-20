# Secure-Ranging Provider Strategy (P1-1) — Design

Strategy for making Kairotopos' proximity factors use **real distance bounding**
instead of relayable "challenge-response" or raw RSSI. This is
[`docs/RESEARCH.md`](./RESEARCH.md) §7 **P1-1** (and the groundwork for **P1-2**
BLE rework), grounded in §2.2 / §2.4 / §3.2 and
[`docs/SECURITY-MODEL.md`](./SECURITY-MODEL.md) §4.1.

Reference code: [`crates/provider-uwb/src/lib.rs`](../crates/provider-uwb/src/lib.rs),
[`crates/provider-wifi/src/lib.rs`](../crates/provider-wifi/src/lib.rs),
[`crates/provider-ble/src/lib.rs`](../crates/provider-ble/src/lib.rs),
[`crates/core/src/types.rs`](../crates/core/src/types.rs)
(`AntiSpoofSignals.distance_bounded` / `relay_detected`).

> **Status note.** The provider-side taxonomy is in place: `uwb` has
> `UwbSecurityMode { ApplicationToken, StaticSts, ProvisionedSts }` (only
> `ProvisionedSts` reports `distance_bounded = Some(true)` and reaches
> `base_confidence = 0.95`), `wifi` has `WifiRangingSecurity` with a
> per-measurement `WifiRange`, and `ble` has `BleRangingSecurity` with a real
> `BleSource::channel_sounding` contract. In every case
> `distance_bounded = Some(true)` is tied to what the source actually reports
> for that measurement (a secure-session token, per-measurement security mode,
> or an authenticated CS measurement), never to a confidence setting alone;
> relayable paths stay capped at `0.45`. What remains is the *native* work:
> provisioning STS, secure FTM/Wi-Fi PD, and an Android 16 `RangingManager`
> `BLE_CS` implementation (plus a UniFFI callback for Channel Sounding; the
> FFI mirror is GATT/passive only). The claim is only trustworthy when the
> payload is attested (P0-2).

---

## 1. Which ranging technologies are actually available (and their limits)

The only primitives that close relay attacks are **timed challenge-response
whose round-trip time bounds distance**, plus a cryptographic channel that
defeats distance-reduction:

| Primitive | Where it lives | What it gives | Relay-resistance | Reality check |
| --- | --- | --- | --- | --- |
| **UWB provisioned STS** (IEEE 802.15.4z + FiRa 4.1) | AndroidX UWB `CONFIG_PROVISIONED_*` (Android 14+), Android 16 `RangingManager` | distance ±10 cm + AoA | ✅ per-session keys defeat relay | OEM/hardware support varies; Apple does **not** expose it to apps |
| **UWB static STS** | AndroidX UWB `CONFIG_STATIC` | distance | ❌ replay/relay-vulnerable | legacy mode, keep only for compat |
| **Apple NearbyInteraction UWB** | iPhone 11+ (U1/U2), `NISession` / `NINearbyAccessoryConfiguration` | distance + direction | ✅ but **Apple-controlled**, opaque to the app | no raw authenticated distance; iPhone-to-iPhone or certified accessory |
| **BLE 6.x Channel Sounding** | Android 16 `RangingManager` `BLE_CS`; iOS 27+ accessories | PBR distance ±20 cm + RTT cross-check | ⚠️ strong but young; NADM-based detection reported bypassable | hardware only from ~2025 devices; no standard distance algorithm |
| **Wi-Fi FTM (802.11mc)** | Android 9+ `WifiRttManager` | RTT distance | ❌ full distance manipulation (Schepers et al. 2021) | keep as fallback only, demote confidence |
| **Wi-Fi secure FTM (802.11az)** | Android 15 NTB ranging | RTT distance, authenticated | ⚠️ only with correct AP infra (misconfig = unauthenticated) | limited commodity support |
| **Wi-Fi Proximity Detection (Wi-Fi PD)** | Android 17 (API 37) `RangingManager` `WIFI_PD` | high-integrity distance | ✅ (new) | little independent analysis yet |
| **Wi-Fi NAN RTT** | Android 16 `RangingManager` | P2P distance | ⚠️ depends on pairing/security | no iOS |
| **BLE RSSI / passive** | both platforms | proximity hint | ❌ | spoofable/amplifiable |
| **BLE GATT challenge-response** | both platforms | possession of a shared secret | ❌ **not distance-bounded** (relayable) | latency ≠ distance |

**Bottom line.** The 2026 platform surface is **Android-first**: Android 16
`RangingManager` unifies UWB, BLE CS, Wi-Fi NAN RTT (and Android 17 adds Wi-Fi
PD), while Apple exposes only NearbyInteraction (UWB / BLE-CS accessories) with
STS internals opaque to the app. There is **no mature Rust crate for any of
these** — they stay native behind `*Source` traits (RESEARCH §5.2).

---

## 2. Matrix — platform × technology × maturity × output

| Platform | Technology | Maturity (Dec 2026) | Output | Relay-resistant? |
| --- | --- | --- | --- | --- |
| Android 14+ | UWB provisioned STS | shipping (FiRa 4.1) | distance + AoA | ✅ |
| Android 14+ | UWB static STS | legacy | distance | ❌ |
| Android 16 | BLE Channel Sounding | emerging (6.0/6.x) | distance (±20 cm) | ⚠️ |
| Android 16 | Wi-Fi NAN RTT | shipping | distance | ⚠️ |
| Android 17 | Wi-Fi PD | new (2025) | distance | ✅ |
| Android 15 | Wi-Fi 802.11az NTB | emerging | distance | ⚠️ (config-dependent) |
| Android 9+ | Wi-Fi 802.11mc FTM | legacy | distance | ❌ |
| iOS 13+ | BLE passive / GATT | shipping | proximity hint / secret possession | ❌ |
| iOS 14+ | NearbyInteraction UWB | shipping | distance + direction | ✅ (Apple-opaque) |
| iOS 27+ | NearbyInteraction BLE-CS accessory | emerging | distance | ✅ (Apple-opaque) |

---

## 3. How to integrate into the architecture

### 3.1 One taxonomy: `security_mode` + `distance_bounded`

`AntiSpoofSignals.distance_bounded: Option<bool>` already exists
([`crates/core/src/types.rs`](../crates/core/src/types.rs)); `relay_detected`
too. Each ranging provider adds a **`*Security` enum** mirroring UWB's:

```rust
// provider-uwb (done)
pub enum UwbSecurityMode { ApplicationToken, StaticSts, ProvisionedSts }

// provider-wifi (NEW)
pub enum WifiRangingSecurity {
    RssiOnly,             // passive RSSI → distance estimate
    FtmUnauthenticated,   // 802.11mc FTM (relayable)
    SecureFtm80211az,     // authenticated FTM (infra-dependent)
    WifiPd,               // Wi-Fi Proximity Detection (high-integrity)
    NanRtt,               // Wi-Fi NAN RTT (P2P)
}

// provider-ble (NEW)
pub enum BleRangingSecurity {
    Passive,               // RSSI proximity hint
    GattChallengeResponse, // shared-secret possession (NOT a distance bound)
    ChannelSounding,       // BLE 6.x PBR + RTT
}
```

Each variant maps to `distance_bounded` and a **confidence ceiling**:

| Mode | `distance_bounded` | Confidence ceiling |
| --- | --- | --- |
| `ProvisionedSts` / `WifiPd` / `SecureFtm80211az` | `Some(true)` | full `base_confidence` |
| `ChannelSounding` | `Some(true)` **only with a valid authenticated CS measurement**; otherwise the fallback reports `Some(false)` | full `base_confidence` on success, `0.45` on fallback |
| `StaticSts` / `FtmUnauthenticated` / `NanRtt` / `GattChallengeResponse` | `Some(false)` | `0.45` |
| `ApplicationToken` / `RssiOnly` / `Passive` | `Some(false)` | `0.45` (or lower) |
| Apple NearbyInteraction | `Some(true)` **only under attestation** (P0-2) | moderate (`0.45`–`0.7`) |

BLE Channel Sounding is gated on the measurement, not on configuration.
`BleSource::channel_sounding` returns a `ChannelSoundingMeasurement`
(`distance_m` + `authenticated`); the provider reports
`distance_bounded = Some(true)` and allows `base_confidence × proximity` only
for a valid authenticated measurement (finite, non-negative, at most 150 m).
`Ok(None)`, an unauthenticated reading, `NaN`/negative/implausible distances,
or an operational absence of CS all fall back fail-closed to the GATT/passive
path: capped at `0.45`, `distance_bounded = Some(false)`. Channel Sounding is
native-Rust only for now; the FFI mirror maps a core `ChannelSounding` config
fail-closed to `GattChallengeResponse`.

### 3.2 Providers to modify

1. **`provider-uwb`** — logic done (P0-5). Add a `PlatformOpaque` variant for
   Apple NI ("the platform performed secure ranging, the app cannot verify it"),
   and wire the native layer to AndroidX UWB P-STS + FiRa 4.1 / Apple NI.
2. **`provider-wifi`** — add `ranging_security` to `WifiAp` + `WifiProviderConfig`;
   **lower `base_confidence` for unauthenticated FTM** (today 0.85,
   [`provider-wifi/src/lib.rs`](../crates/provider-wifi/src/lib.rs): default
   `base_confidence = 0.85` — RESEARCH §6.7 calls this too high). RSSI-only stays
   0.45; reserve ≥0.7 for `SecureFtm80211az`/`WifiPd`. Document **no iOS Wi-Fi RTT**.
3. **`provider-ble`** — **provider-side Channel Sounding contract in place**:
   `BleSource::channel_sounding` returns a `ChannelSoundingMeasurement`; only a
   valid authenticated measurement reports `distance_bounded = Some(true)` and
   reaches `base_confidence`, otherwise the provider falls back fail-closed to
   the GATT/passive path (capped at `0.45`, `distance_bounded = Some(false)`).
   Still native work: an Android 16 `RangingManager` `BLE_CS` implementation
   and a UniFFI callback for it (the FFI mirror exposes only `Passive` and
   `GattChallengeResponse`, mapping core `ChannelSounding` fail-closed). GATT
   latency proves freshness, not distance, and is not an anti-relay signal;
   requiring LE Secure Connections + bonded identity for GATT remains open.
   Eddystone is legacy-only (discontinued).

### 3.3 Server side: `distance_bounded` is a *claim*, not a re-verifiable fact

There is **no cryptographic `EvidenceVerifier` hook for a distance** — a distance
is a client-asserted measurement; the STS exchange happened on-device and the
server cannot recompute it. The server can only:

1. **Require it at the policy level** — add `require_distance_bounded: Option<bool>`
   to `Policy` (checked by `PolicyEngine` after evaluation, like `min_contributors`),
   so a policy can demand at least one `distance_bounded == true` factor.
2. **Cross-check consistency** — reject a claimed distance that contradicts the
   challenge geofence / expected region (server knows the expected point).
3. **Bind to attestation (P0-2)** — a modified app can lie about `security_mode`,
   so a `distance_bounded = true` claim is only trustworthy if the *payload* is
   signed by an attested hardware key and the app/device integrity verdict passes.
   **This is the load-bearing dependency: P1-1's relay resistance is empty
   without P0-2.**

Optional future extension (research, not MVP): expose the UWB STS session as a
verifiable transcript/commitment the server can re-check; no standard exists
today.

---

## 4. Static STS / app-level token (already P0-5) and honest docs

The `uwb` provider already implements the honest treatment. Extend the same
wording to wi-fi and ble and to the public docs:

- **App-level token** (`UwbSecurityMode::ApplicationToken`, any `session_token`
  that the app itself minted) is **not** secure ranging — it is self-asserted.
- **Static STS** is a PHY-layer scramble but has **no per-session key**, so it
  defeats distance-reduction, **not** replay/relay. Never call it relay-resistant.
- **Only provisioned STS** (FiRa 4.1 / AndroidX `CONFIG_PROVISIONED_*`) is
  relay-resistant; award `distance_bounded = Some(true)` **only** there.
- **Apple NearbyInteraction** is genuinely secure ranging, but Apple owns the STS
  keys, so the app cannot independently prove it — label it `PlatformOpaque` and
  treat it as distance-bounded **only when the payload is attested** (P0-2).

Doc updates (in [`SECURITY-MODEL.md`](./SECURITY-MODEL.md) §4.1 and
[`PROVIDERS.md`](./PROVIDERS.md)): replace "challenge-response over an untimed
channel proves proximity" with the per-provider matrix from §2, and state plainly
which factors are distance-bounded vs relayable.

---

## 5. Priorities and plan

| Phase | Work | Gate / dependency |
| --- | --- | --- |
| **P1-1a — taxonomy + wifi recalibration** | add `WifiRangingSecurity`; demote unauthenticated FTM (`base_confidence` 0.85 → 0.45); add `distance_bounded` to wifi evidence | provider-wifi tests green (RESEARCH §6.7) |
| **P1-1b — ble honesty** | add `BleRangingSecurity`; relabel GATT latency (freshness, not anti-relay); require LE Secure Connections + bonded identity; remove Eddystone | overlaps **P1-2** BLE rework |
| **P1-1c — policy + server** | add `Policy.require_distance_bounded`; server cross-checks distance vs geofence; document that `distance_bounded` is attestation-gated | depends on P0-2 for the *claim* to be meaningful |
| **P1-1d — native/FFI** | AndroidX UWB `CONFIG_PROVISIONED_*` + FiRa 4.1; Android 16 `RangingManager` (UWB, `BLE_CS`, Wi-Fi NAN RTT); Apple `NearbyInteraction` (UWB + BLE-CS accessory) | `uniffi` upgrade (P1-7), native capability matrix |
| **P1-2 — BLE rework** | BLE 6.x Channel Sounding (PBR + RTT) as the real distance-bound path; demote passive RSSI; bonded GATT. **Provider-side CS contract done** (`BleSource::channel_sounding`, authenticated-measurement gating, fail-closed fallback); native `BLE_CS`, its UniFFI callback, and bonded GATT remain | follows P1-1b |
| **P1-5 — attestation breadth** | the trust anchor for `distance_bounded` | P0-2 already scoped |

**Order rationale.** Do the **pure-logic recalibration first** (P1-1a/b) — it is
cheap, testable, and honest about what current hardware proves. The native
surface (P1-1d) is platform work that only matters once the taxonomy is in place
and attestation (P0-2) makes the `distance_bounded` flag trustworthy. BLE
Channel Sounding (P1-2) is the highest-value *new* primitive and slots in after
the BLE honesty pass.
