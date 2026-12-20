# Kairotopos — Security Model & Threat Model

> **Status / purpose.** This document states, in one place, what Kairotopos can
> and cannot prove about "physical presence", the assumptions under which it is
> safe to rely on the result, and the boundary between what the client asserts
> and what the server verifies. It is **normative**: if another document makes a
> stronger claim than this one, this document wins.
>
> **Snapshot.** Written as P0-8 (see [`RESEARCH.md`](./RESEARCH.md) §7). Aligns
> with [`SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md),
> [`ZK-LOCATION.md`](./ZK-LOCATION.md), and the current
> [`crates/verifier`](../crates/verifier) +
> [`crates/provider-zk-location`](../crates/provider-zk-location). Where code and
> this document disagree, treat the code as the source of truth for *what runs
> today* and this document as the source of truth for *what the project claims*.

---

## 1. One sentence

Kairotopos fuses many **self-asserted** sensor observations with a small set of
**server-re-verifiable** cryptographic proofs into an Ed25519-signed
`PresencePayload`, but it **does not, by itself, prove that a human is physically
present**. It proves *"a device that holds signing key K produced evidence E in
response to challenge C"*, and the strength of that statement is entirely
determined by **which parts of E the server can independently re-verify**.

---

## 2. Assumptions and trust boundaries

### 2.1 Roles

| Party | Holds | Trust |
| --- | --- | --- |
| Prover (client app / device) | Ed25519 signing key, sensors, ZK proving key | **Untrusted** |
| Server (verifier / relying party) | challenge store, policy allowlist, verification keys and secrets | **Authoritative** |
| Setup authority | Groth16 ceremony randomness (zk), NTAG 424 DNA keys, witness public keys | Trusted once, at ceremony/provisioning time |

### 2.2 What the client signs — and what that proves

The device signs `PresencePayload` (the `challenge` + `result` + `issued_at` /
`expires_at`) with an Ed25519 key it holds. That signature proves exactly two
things:

1. **Integrity in transit** — the payload was not modified after signing, and
2. **Key possession** — the signer held the private key.

It proves **nothing** about the truth of the evidence or the `decision`, because
the same untrusted device both *computes* the `EvaluationResult` and *holds* the
key. A modified/compromised app can emit `decision = Accepted` for any evidence,
or none at all. This is the single most important boundary in the system and the
reason the server must not trust `payload.result`:

> *"You can't rely on your app's logic to perform security checks on itself,
> because a compromised app can falsify the results."* — Apple, App Attest
> documentation ([source](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)).

The commercial analogue that got this right (Octet) signs a device-side verdict
with a Secure Enclave / StrongBox key and ships the attestation chain so a
relying party can verify it offline ([Octet](https://octetproof.com/)). Kairotopos'
`provider-tee-attest` heads in that direction but the attestation is **not yet
bound to the payload or the signing key** (P0-2); see §3.2 and §5.

### 2.3 The server is authoritative (`ServerVerifier`)

The stateful [`ServerVerifier`](../crates/verifier/src/server.rs) is the security
boundary. It does **not** trust the client's `decision`/`confidence`; it owns the
challenge lifecycle and the policy and recomputes the outcome. The authoritative
flow, in order (each failure short-circuits):

1. **Signature** against the subject's registered public key (before any state
   mutation, so a garbage signature cannot burn a nonce),
2. **Schema** `== PAYLOAD_SCHEMA`,
3. **Challenge lookup** — `payload.challenge.id` must exist in the server's
   store (a self-minted or foreign challenge is rejected),
4. **Nonce consume (atomic, single-use)** — a second use is a replay,
5. **Freshness** — challenge structure + payload/challenge expiry (± clock skew),
6. **Audience binding** — anti cross-RP replay,
7. **Subject / action binding** — the challenge must have been issued for the
   subject and action the relying party now asserts,
8. **Policy binding** — `policy_id` must be in the allowlist and the stored
   `policy_hash` must equal the registered policy's hash (anti policy swap),
9. **Evidence re-verification** — run the registered `EvidenceVerifier` per
   provider (§3.1),
10. **Server policy re-evaluation** over the re-verified evidence map,
11. **Degraded handling** — rejected by default,
12. **Decision** — the **server's** `Accepted` is authoritative; the client's
    `payload.result.decision` is never consulted.

See [`SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md) §2.3 for the full
specification.

### 2.4 Key custody and resolution

The server resolves the subject's Ed25519 public key through a `KeyRegistry`
(`subject → [u8; 32]`). Today this is an **operator-maintained mapping**
(`SingleKeyRegistry` / `MapKeyRegistry`), **not** an attestation-backed binding.
That means the trust in "the signer is really device X" currently rests entirely
on the operator having provisioned the right key for the right subject. Making
this key hardware-bound (Android Key Attestation / Secure Enclave-backed App
Attest key, with the attestation covering `challenge ‖ evidence`) is **P0-2** and
a required step before the payload can be called a strong proof
([App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity),
[Play Integrity](https://developer.android.com/google/play/integrity/overview)).

### 2.5 The legacy stateless verifier is *not* authoritative

`PresencePayloadVerifier` (`crates/verifier/src/lib.rs`) remains for backward
compatibility and checks only algorithm, signature, schema, challenge structure,
freshness and `decision == Accepted`. It is **self-referential** — it verifies
that the device signed "Accepted", nothing more. Do not use it for any security
decision. Adopt `ServerVerifier` instead.

---

## 3. What the server re-verifies — and what it does not

### 3.1 `EvidenceVerifier` hooks

The server re-checks evidence only through the
[`EvidenceVerifier`](../crates/core/src/evidence.rs) hook contract. Each
registered hook returns one of:

| Verdict | Meaning | Effect on server evaluation |
| --- | --- | --- |
| `Pass` | The evidence re-verified cryptographically. | Admitted. |
| `Fail(reason)` | The evidence failed / cannot be verified. | **Dropped** (confidence 0 for the server's evaluation). |
| `NotApplicable` | No hook is registered for this provider. | Admitted **as an untrusted client hint** — see below. |

Concrete status today:

| Provider | Hook status | Server re-check |
| --- | --- | --- |
| `zk-location` | **Wired** (application injects `ZkLocationVerifier`). | Re-checks the Groth16 proof against the polygon + nonce binding. |
| `tee-attest` | Real `AppAttestVerifier` / `PlayIntegrityVerifier` (`kairotopos-attestation`) must be injected; `hooks.rs` keeps a fail-closed placeholder. | X.509 chain + nonce/payload binding + assertion/JWS signature + counter (+ DeviceCheck). |
| `nfc` | Real `SdmVerifier` (`provider-nfc`) must be injected; `hooks.rs` keeps a fail-closed placeholder. | NTAG 424 DNA SDM AES-CMAC over PICCData (UID ‖ read counter). |
| `p2p-witness` | **Wired** (application injects `P2pWitnessEvidenceVerifier`). | Re-checks Ed25519 witness signatures over the challenge nonce, freshness, dedupe, quorum; client counts ignored. |
| `qr-dynamic` | **Wired** (application injects `QrTotpEvidenceVerifier`). | Re-checks challenge/nonce binding, scan age and TOTP from `evidence.raw`. |
| all others (gnss, ble, wifi, uwb, cellular, ip-net, ultrasonic, vlc, cv, imu, baro, ambient, biometric) | **No hook** → `NotApplicable`. | **Never re-verified** — admitted as client hints. |

**The critical rule.** `NotApplicable` evidence carries the **client's own
`confidence`** into the server's policy re-evaluation; the server does not
independently derive it. Therefore a server policy **must never accept on
self-asserted evidence alone**. The only mechanisms enforcing this are (a) the
low confidence ceilings on self-asserted providers (§3.3), which keep them below
the default `0.5` accept threshold, and (b) policy authoring that always fuses a
self-asserted provider with a server-re-verifiable one (zk-location, qr-dynamic
and p2p-witness verifiers are real and injected; tee-attest and nfc verifiers
exist and are wired when injected). This is a *policy-level* guarantee, not a
hard code gate — treat it as such.

### 3.2 Self-asserted vs hardware-rooted evidence

| Class | Examples | Server can re-verify? | Meaning today |
| --- | --- | --- | --- |
| **Server-re-verifiable (cryptographic)** | zk-location Groth16 proof; App Attest/Play Integrity assertion; NTAG 424 DNA SDM MAC; witness Ed25519 signatures; QR TOTP | Yes (when a hook is registered) | Can be the basis of an accept. |
| **Self-asserted** | GNSS coordinates + `is_mocked`, RSSI/BSSID/cell/IP observations, IMU/baro/ambient readings, CV face match + liveness, biometric `success`, UWB distance/token, ultrasonic/VLC code reception | **No** | Untrusted client hints; corroboration only, never the sole basis of an accept. |

Two things make a signal *self-asserted*: it is produced by the untrusted client,
and there is no independent server-side way to recompute it. A ZK proof is
server-re-verifiable *despite* being produced by the client, because the server
can re-check the proof against the public statement. A GNSS fix is not, because
"the device reports a coordinate" has no server-side check (without operator
network data — see CAMARA Device Location Verification in
[`RESEARCH.md`](./RESEARCH.md) §4).

### 3.3 The confidence contract

- Confidence is a `f64 ∈ [0, 1]`; the policy accept threshold defaults to `0.5`.
- **Self-asserted providers are capped below `0.5`** (`zk-location` `0.45`,
  `tee-attest` `0.49`, and the wave-1/wave-2 providers are being recalibrated
  toward the same rule). This is what keeps a fabricated self-asserted reading
  from satisfying a default single-factor policy on its own.
- Confidence is **provider-computed and client-controlled**; the server clamps
  but does not independently measure it. A high confidence on a self-asserted
  provider is still a self-asserted number.

---

## 4. Threat model and caveats

### 4.1 Relay attacks — challenge-response ≠ proximity

A challenge-response over an **untimed channel** (BLE GATT, NFC, QR/TOTP,
ultrasonic, VLC) proves that *something* answered the challenge, not that it is
nearby: the response can be relayed over any fast link. Only **distance
bounding / secure ranging** — a timed challenge-response whose round-trip time
bounds the physical distance — closes relay
([Brands & Chaum 1993](https://link.springer.com/chapter/10.1007/3-540-48285-7_30),
[Francillon et al. 2011](https://www.research-collection.ethz.ch/bitstream/handle/20.500.11850/42365/eth-4572-01.pdf)).

**Kairotopos today does not implement distance bounding.** The `uwb` provider's
"secure session" is an application-level token (`has_secure_session()` is a
non-empty check), **not** PHY-level STS secure ranging. Real relay-resistant
primitives are 802.15.4z provisioned-STS UWB / FiRa 4.1, BLE 6.x Channel
Sounding RTT, and correctly-configured 802.11az/bk secure FTM — all of which are
platform/native work, not yet wired. Wi-Fi FTM (802.11mc) is **not** secure:
commodity hardware can manipulate distance ([Schepers et al., WiSec 2021](https://dl.acm.org/doi/10.1145/3448300.3467828)).

### 4.2 Collusion and Sybil (p2p-witness)

A witness quorum assumes the witnesses are independent and physically co-located.
Neither is enforced: witnesses can run on emulators or remote servers, can
collude, or can all be operated by one party. Until witness keys are
server-provisioned, attested, and (ideally) mutually distance-bounded, `p2p-witness`
is **corroboration, not proof** (see [`RESEARCH.md`](./RESEARCH.md) §3.6).

### 4.3 Trusted setup (zk-location)

`zk-location` uses **Groth16 over BLS12-381**, which requires a **circuit-specific
trusted setup**. Whoever observes the setup randomness can forge proofs. The
in-process `ZkProver::setup` / `setup_with_seed` helpers are for development and
tests only; production must run a multi-party ceremony, persist and custody the
keys, and pin the circuit version via `vk_id`
([`ZK-LOCATION.md`](./ZK-LOCATION.md), [`provider-zk-location`](../crates/provider-zk-location/src/proof.rs)).
A compromised setup invalidates the entire `zk-location` factor.

### 4.4 GNSS / mock-location flags are a speed bump

`isMock` / `isSimulatedBySoftware` flags are trivially defeated (root/LSPosed
tooling; third-party spoofers reported unflagged on iOS 18). A "velocity anomaly"
bound only catches teleportation, not a smooth walking-pace spoof. Self-asserted
coordinates are spoofable; credible GNSS hardening (raw-measurement consistency,
Galileo OSNMA) is future work, not current behavior
([`RESEARCH.md`](./RESEARCH.md) §3.1, §6.8).

### 4.5 Presentation and injection attacks (CV / biometric)

`provider-cv`'s liveness/cosine thresholds are client-chosen thresholds over
client-computed scores — a UX gate, not a certified PAD verdict. Digital
**injection** (a synthetic video stream fed into the capture pipeline) bypasses
"screen replay" liveness entirely ([NIST IFPC 2025](https://pages.nist.gov/ifpc/2025/presentations/09.pdf)).
Any PAD claim must be backed by ISO/IEC 30107-3 testing. Platform biometrics
(Face ID / `BiometricPrompt` with `BIOMETRIC_STRONG`) are the only hardware-assured
"who is holding the device" signal a third-party app can obtain — and even then
the app only gets success/failure, not an embedding.

`provider-cv` consumes a capture-layer injection verdict
(`FaceObservation::injection_detected`) and rejects `Some(true)` fail-closed
before any other check; it cannot detect a virtual camera itself, and `None`
means "not reported", never "clean". Set
`CvProviderConfig::require_injection_check` to reject `None` as well. The
resulting `liveness_passed` / `injection_detected` flags remain client-set
hints, and no APCER/BPCER or PAD testing level is claimed.

### 4.6 Privacy — the ZK promise is per-factor, not global

`zk-location` proves membership without revealing the coordinate. Other providers
still put coordinates / BSSIDs / distances into `PresenceEvidence.raw`, and the
signed payload is visible to anyone who receives it. The library as a whole does
**not** currently provide a "no coordinates leave the device" guarantee; treat
privacy as per-policy configuration (P1-8).

---

## 5. What Kairotopos does NOT promise

Kairotopos **does not**, in its current form, promise any of the following:

1. **Truthfulness of the location.** The prover may invent any coordinate /
   point inside the geofence. ZK hides the coordinate; it does not make it
   honest.
2. **Relay resistance by default.** Only provisioned-STS UWB, BLE Channel
   Sounding and authenticated Wi-Fi ranging modes claim `distance_bounded` — and
   that claim is client-asserted unless the payload is backed by a hardware-attested
   key. BLE GATT / NFC / QR / ultrasonic / VLC challenge-response is relayable.
3. **Hardware-rooted identity.** The Ed25519 signing key is software-held unless
   the deployment binds it to hardware attestation (P0-2): the verifiers exist in
   `kairotopos-attestation` (App Attest, Play Integrity, Android Key Attestation
   path) but client-side key binding and wiring are operator work.
4. **Server verification of every factor.** Real re-verification hooks exist for
   zk-location, qr-dynamic, p2p-witness, nfc (`SdmVerifier`) and tee-attest
   (`AppAttestVerifier` / `PlayIntegrityVerifier`), but they must be injected into
   `ServerVerifier`; without a hook the evidence is an untrusted client hint (zeroed
   fail-closed by default), and every passive sensor stays a client hint.
5. **Independence of witnesses.** p2p-witness does not prevent collusion or Sybil.
6. **Certified PAD / injection detection.** CV "liveness" is not ISO/IEC 30107-3
   tested.
7. **Full standards envelope.** Signatures are over RFC 8785 JCS (schema v2) with
   cross-language vectors, but no COSE/CWT envelope or formal EAT conformance is
   claimed; `EAT/EAR` is a mapping only.
8. **A privacy guarantee.** zk-location hides the coordinate and `Minimal`
   redaction is default-deny, but redaction is client-cooperative (a modified
   client can re-insert PII) and the server still sees the transport IP.

**If a policy must rely on any of the above, Kairotopos is the wrong tool until
the corresponding P0/P1 item is implemented.**

---

## 6. Presence is a risk signal, not an authentication factor

Per [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html),
geolocation/IP information is a **fraud indicator**: using it *"does not impact
or change the AAL of a transaction or substitute for an authentication factor."*

Kairotopos output should be consumed the same way: a positive presence verdict is
a **risk / step-up signal** that can raise the assurance of a decision **alongside**
a real authentication factor (possession, knowledge, inherence), never a
replacement for it. A "proof of presence" that is not bound to a hardware-backed
authenticator, replay-resistant challenge, and a server-authoritative policy is
only a *location claim with a signature*.

The three claims Kairotopos makes are intentionally scoped to the vocabulary of
[`RESEARCH.md`](./RESEARCH.md) §1:

1. **Device integrity** — "a genuine app on a genuine, unmodified device"
   (attestation; says nothing about where).
2. **Location claim** — "the device's location source reports P" (self-asserted
   unless hardware-authenticated).
3. **Physical proximity** — "the subject is within distance d, right now"
   (requires distance-bounded ranging or a trusted local channel; **never** a raw
   coordinate alone).

Only claim 3 is "presence", and it is the one Kairotopos is currently weakest at.

---

## 7. Sources

Primary sources are catalogued in [`RESEARCH.md`](./RESEARCH.md) §9. The most
load-bearing for this model:

- **NIST SP 800-63B-4** — [geolocation is a fraud indicator, not a factor](https://pages.nist.gov/800-63-4/sp800-63b.html).
- **Apple App Attest** — [a compromised app falsifies its own checks](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity); [fraud-risk metric](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk).
- **Google Play Integrity** — [verdicts](https://developer.android.com/google/play/integrity/verdicts); [requestHash binding](https://developer.android.com/google/play/integrity/overview).
- **Schepers et al., WiSec 2021** — [Wi-Fi FTM distance manipulation](https://dl.acm.org/doi/10.1145/3448300.3467828).
- **IEEE 802.15.4z / FiRa Core 4.1** — [secure ranging analysis](https://ieeexplore.ieee.org/document/10646848); [FiRa Core 4.1](https://www.firaconsortium.org/news/press-releases/2026/10/fira-consortium-launches-core-4-1-specifications-and-enhanced).
- **NXP AN12196** — [NTAG 424 DNA SDM](https://www.nxp.com.cn/docs/en/application-note/AN12196.pdf) (tag authentication + tap freshness, not reader proximity).
- **ZKLP, IEEE S&P 2025** — [ZK hides the coordinate, not its honesty](https://discovery.ucl.ac.uk/id/eprint/10211442/).
- **Brands & Chaum 1993** and **Francillon et al. 2011** — distance bounding and practical relay.
- **NIST IFPC 2025** — [digital injection attacks](https://pages.nist.gov/ifpc/2025/presentations/09.pdf).
- **ISO/IEC 30107-3** — presentation-attack detection testing.
- **Octet** — [hardware-key + attestation-chain benchmark](https://octetproof.com/); **xPoint** — [a signed verdict is worthless if the backend never enforces it](https://shinobi.security/resources/blogs/betting-on-compliance-controls).
- **GSMA/CAMARA Device Location Verification** — [operator-side presence as an independent corroborating factor](https://open-gateway.gsma.com/docs/device-location-verification).

Internal cross-references: [`RESEARCH.md`](./RESEARCH.md) ·
[`SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md) ·
[`ZK-LOCATION.md`](./ZK-LOCATION.md) ·
[`ARCHITECTURE.md`](../ARCHITECTURE.md).
