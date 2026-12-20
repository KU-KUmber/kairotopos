# Attestation Breadth (P1-5) — Design

Design for widening Kairotopos' attestation coverage beyond the current
App Attest + Play Integrity MVP: EAT/EAR/V-PEA alignment, key
rotation/revocation lifecycle, Huawei/OEM fallbacks, and closing the two
known-verification gaps. This is [`docs/RESEARCH.md`](./RESEARCH.md) §7 **P1-5**
(plus §2.1, §2.3, §6.14), building on [`docs/ATTESTATION.md`](./ATTESTATION.md).

Reference code: [`crates/attestation/src/*.rs`](../crates/attestation/src/lib.rs)
(`appattest`, `play_integrity`, `keystore`, `trust`, `verifier`).

> **Status note — two load-bearing gaps to close first.** The MVP is honest but
> not yet production-complete for either platform:
> 1. **App Attest chain verification fails closed on RSA.** `verify_cert_signature`
>    only implements ECDSA-SHA256 chain elements; Apple's intermediate/root are
>    RSA-signed, so the recursive chain walk rejects them
>    ([`appattest.rs`](../crates/attestation/src/appattest.rs): RSA branch is
>    `Err("RSA certificate signature verification is not implemented (fail-closed)")`).
>    Real App Attest production verification is blocked until **RSA cert
>    signature verification** lands.
> 2. **Play Integrity only supports ES256.** `verify_response` rejects any `alg`
>    other than `ES256`; Google also signs `RS256`, and JWKS rotation is deferred
>    ([`play_integrity.rs`](../crates/attestation/src/play_integrity.rs),
>    [`trust.rs`](../crates/attestation/src/trust.rs)).

---

## 1. EAT / EAR / V-PEA mapping

RATS roles (RFC 9334): the **device is the Attester**, the **Kairotopos server
is the Verifier** (and Relying Party). Keep **Evidence** (the raw assertion the
client shipped) separate from the **Attestation Result** (the server's appraisal)
— the server never mixes its verdict into the signed payload.

- **EAT (RFC 9711, CWT/CBOR)** — the *evidence* vocabulary our `tee-attest`
  evidence maps onto:

| EAT claim | Kairotopos source | Notes |
| --- | --- | --- |
| `ueid` (or `key_id`) | `raw.key_id` (App Attest keyId) | per-app-install, **not** per-device — App Attest keys do not survive reinstall |
| `nonce` / binding | `clientDataHash` / `requestHash` | recomputed server-side over the JCS-canonical payload |
| `dbgstat` / `secboot` | Play Integrity `deviceIntegrity` verdicts | `MEETS_DEVICE_INTEGRITY` ≈ verified boot; `MEETS_STRONG_INTEGRITY` ≈ strong |
| `oemid` / `hwmodel` / `oemboot` | *(not exposed by App Attest / Play Integrity)* | Android **Key Attestation** does expose boot state + security level — fill this from there |
| `loc` / `origination` | *(none — attestation is integrity-only)* | location is a *separate* factor (zk-location, GNSS) |

- **EAR (draft-ietf-rats-ear-02)** — the server's `EvidenceVerdict` becomes an
  appraisal with a **trustworthiness vector (AR4SI-style)**, e.g.:

```json
{ "attestation-result": {
    "app-integrity": "recognized",       // PLAY_RECOGNIZED
    "device-integrity": "meets-strong",  // MEETS_DEVICE_INTEGRITY | STRONG
    "hardware-authentic": "app-attest",  // which root produced it
    "verified": true, "reason": "..." } }
```

- **V-PEA (draft-ietf-rats-verifiable-proof-of-environment-01)** — the
  **WHAT + WHERE** binding is exactly Kairotopos' two-layer model: Layer B
  (attestation = platform/workload integrity) **⊕** the zk-location ZKP
  (WHERE, privacy-preserving). Align terminology so Kairotopos can be described
  as a V-PEA-shaped evidence structure; **mapping, not full conformance** is the
  goal (RESEARCH §2.1).

**Deliverable:** a `kairotopos-attestation` function that serializes a verified
verdict as an EAR-shaped JSON/CBOR object (`serde`/`ciborium`/`coset`), consumed
by the server, never signed by the client.

---

## 2. Attestation revocation / rotation lifecycle

### 2.1 `key_id` lifecycle (App Attest / Android Keystore)

- App Attest keys are **per-app-install**: reinstall/migration/restore ⇒ a brand
  new `keyId` and a new attestation. The `AppAttestKeyStore` counter is per-`keyId`,
  so a new key restarts at counter 0 — correct, but must be coupled to the risk
  metric (§3.2) to detect reinstall-farming.
- **Rotation** = "new attestation ⇒ new `keyId` ⇒ register ⇒ retire old `keyId`".
  `AttestedKeyRegistry::register` already refuses to re-pin an existing `keyId`
  ([`keystore.rs`](../crates/attestation/src/keystore.rs)); add `retire(key_id)`
  and a `subject → set<keyId>` index so old keys can be retired atomically.

### 2.2 Revocation list

Extend `AttestedKeyRegistry` (or add a sibling `RevocationList`) with:

```rust
pub trait RevocationList: Send + Sync {
    fn revoke(&self, key_id: &str, reason: &str) -> Result<(), String>;
    fn is_revoked(&self, key_id: &str) -> bool;
}
```

`ServerVerifier` consults it in the key-resolution step (subject → key) and the
`AppAttestVerifier` consults it before accepting an assertion. Revocation
triggers: operator decision, `counter` regression, DeviceCheck risk-threshold
crossing, Play Integrity `deviceRecall`, or a rotated-out key.

### 2.3 `vk_id` lifecycle (zk — separate concern)

`vk_id` is the **Groth16 circuit-version** identifier, not a device key: rotation
= a new trusted-setup ceremony ⇒ a new `vk_id` pinned in the verifier
([`docs/ZK-LOCATION.md`](./ZK-LOCATION.md), [`provider-zk-location`](../crates/provider-zk-location/src/proof.rs)).
Keep this lifecycle distinct from attestation keys — they rotate on unrelated
schedules (circuit upgrade vs app reinstall).

---

## 3. Platform breadth

### 3.1 Play Integrity — standard vs classic

Use **standard** requests only (`StandardIntegrityTokenProvider` with
`setRequestHash`): low-latency, `requestHash = SHA256(challenge ‖ evidence)`,
hardware-backed verdicts on Android 13+. The deprecated **classic** flow adds
nothing Kairotopos needs and is not wired. The current `PlayIntegrityVerifier`
already models this; add the optional verdicts it does not yet read:
`accountDetails.appLicensingVerdict`, `appAccessRiskVerdict`, `playProtectVerdict`,
`deviceRecall`, `environmentDetails`.

### 3.2 App Attest + DeviceCheck risk metric

Add a DeviceCheck **fraud-risk** signal (unique attested keys per device over
30 days, via `DCDevice`/DeviceCheck API) as a *server-side* anti-abuse input:
cap key re-registrations per subject/device, and flag account farms. This is an
**online** call (DeviceCheck API) and operator-owned.

### 3.3 Huawei Safety Detect / SysIntegrity fallback (HMS)

For HMS-only devices (no GMS), `checkSysIntegrity(nonce)` → **JWS**. Reuse the
existing JWS parsing (`parse_jws`) and add a `HuaweiSysIntegrityVerifier` that
checks the nonce binding + `basicIntegrity`/`deviceId` verdicts, keyed by a new
`raw["platform"] = "huawei_sys_integrity"`. Treat it as **lower assurance** than
Play Integrity (different root, weaker device binding).

### 3.4 OEM-specific (Android Key Attestation, Samsung Knox, …)

The signing-key hardware-binding path (§3.2 of
[`ATTESTATION.md`](./ATTESTATION.md)) needs an **Android Key Attestation**
verifier: parse the KeyMint/Keymaster ASN.1 attestation extension
(`attestationChallenge`, `keymasterSecurityLevel` ∈ {TEE, StrongBox},
`rootOfTrust.verifiedBootState`, `purpose`/`algorithm`). Pluggable platform
verifiers are selected by `raw["platform"]` — add `android_key_attestation`,
`huawei_sys_integrity`, and leave room for OEM roots via `TrustAnchorProvider`.

---

## 4. Pure-Rust now vs native/online

### 4.1 Pure Rust — do now (no platform, no live services)

| Work | Where |
| --- | --- |
| **RSA-SHA256 certificate signature verification** (closes the App Attest chain gap) | `appattest.rs::verify_cert_signature` — `rsa`/`ring` |
| **RS256 JWS verification** + key rotation support (closes the Play Integrity gap) | `play_integrity.rs` / `trust.rs` — `rsa`/`ring` |
| EAT/EAR serialization (CWT via `coset`/`ciborium`, or JSON) | new `eat.rs` / `ear.rs` |
| `RevocationList` + `retire`/`rotate` on `AttestedKeyRegistry` | `keystore.rs` |
| Android Key Attestation ASN.1 extension parse + `x509-parser` | new `key_attestation.rs` |
| Huawei SysIntegrity JWS parse (reuse `parse_jws`) | new `huawei.rs` |

### 4.2 Native (FFI, `TeeAttestSource`)

- Generating the attestation/assertion: `DCAppAttestService`, Play Integrity SDK,
  Huawei Safety Detect SDK, Android Keystore `getCertificateChain`.
- The Rust side stays byte-in/byte-out as today
  ([`provider-tee-attest`](../crates/provider-tee-attest/src/lib.rs)).

### 4.3 Online (operator / feature-gated)

- Apple DeviceCheck receipt exchange + **fraud-risk metric**.
- Google JWKS fetch (replace/augment pinned keys; fail-closed on miss).
- Huawei SysIntegrity verdict (online, if not fully offline-verifiable).

---

## 5. Implementation plan & tests

| Phase | Work | Gate |
| --- | --- | --- |
| **0 — close the gaps** | RSA cert-chain verify (App Attest) + RS256/JWKS (Play Integrity) | fixture chains (incl. RSA intermediate/root) verify; forged chain rejects |
| **1 — EAT/EAR** | `eat.rs`/`ear.rs` mapping + serialization | round-trip + vector tests |
| **2 — lifecycle** | `RevocationList`, `retire`/`rotate`, risk-metric cap | revoked key rejected; rotation accepted; reinstall re-registers cleanly |
| **3 — breadth** | `AndroidKeyAttestationVerifier`, `HuaweiSysIntegrityVerifier`, extra Play Integrity verdicts | per-platform fixture tests |
| **4 — online** | DeviceCheck risk metric + JWKS fetch (feature-gated) | mocked-HTTP tests |

**Named tests (fixture-driven, no live Apple/Google/Huawei):**
- `appattest_chain_with_rsa_intermediate_verifies` (the current blocker)
- `appattest_chain_forged_rsa_signature_rejected`
- `play_integrity_rs256_verifies`
- `play_integrity_unknown_kid_fails_closed`
- `eat_mapping_roundtrips`
- `ear_trustworthiness_vector_reflects_verdict`
- `revoked_key_is_rejected`
- `rotation_retires_old_key_and_accepts_new`
- `reinstall_counter_reset_is_per_key_not_global`
- `devicecheck_risk_metric_caps_reregistration`
- `android_key_attestation_rejects_software_backed_key`
- `huawei_sys_integrity_verifies_and_binds_nonce`

**Honest boundary (unchanged from `ATTESTATION.md`):** attestation is an
*integrity* factor (capped `< 0.5`), never a presence proof; `tee-attest` stays
an `EvidenceVerifier` that returns `Pass` only when a full chain + binding +
verdict check succeeds.
