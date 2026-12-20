# Hardware-Bound Signing Key & Attestation Verification (P0-2) — Design

Design for binding Kairotopos' signing to **hardware-backed keys** and verifying
**Apple App Attest** / **Google Play Integrity** server-side, so a payload stops
meaning merely "a device that holds key K signed this" and starts meaning "a
genuine app on genuine hardware, whose hardware-bound key attested this exact
challenge and evidence, signed this".

Companion docs: [`docs/RESEARCH.md`](./RESEARCH.md) (§7 P0-2, §6.1, §6.4),
[`docs/SECURITY-MODEL.md`](./SECURITY-MODEL.md) (§2.2, §2.4),
[`docs/SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md). Reference code:
[`crates/core/src/signer.rs`](../crates/core/src/signer.rs),
[`crates/core/src/evidence.rs`](../crates/core/src/evidence.rs),
[`crates/verifier/src/server.rs`](../crates/verifier/src/server.rs),
[`crates/verifier/src/hooks.rs`](../crates/verifier/src/hooks.rs),
[`crates/provider-tee-attest/src/lib.rs`](../crates/provider-tee-attest/src/lib.rs).

> **Status note.** P0-1 already gave us the stateful `ServerVerifier` (signature
> → challenge lookup → nonce consume → freshness → audience/subject/action →
> policy → evidence hooks → re-eval → decision) and an operator-maintained
> `KeyRegistry` (`subject → [u8; 32]`). P0-3 already moved canonicalization to
> RFC 8785 JCS (`PAYLOAD_SCHEMA = "kairotopos.attestation/v2"`). What is **still
> missing** is exactly this document: the `tee-attest` hook is a stub that
> returns `EvidenceVerdict::Fail` (`crates/verifier/src/hooks.rs:25-41`), the
> `Ed25519Signer`'s `key_id` is optional and unverified, and
> `AntiSpoofSignals::attestation_verified` is set `Some(false)` client-side and
> never set `true` authoritatively.

---

## 1. Trust model — why an app-managed Ed25519 key is insufficient

The current `Ed25519Signer` holds its key in ordinary process memory
([`crates/core/src/signer.rs`](../crates/core/src/signer.rs)). That key proves
only **integrity in transit** and **key possession** — and both are trivially
satisfied by a modified app, which can emit `decision = Accepted` for any
evidence and sign it. Three deficiencies to close:

1. **Key is extractable / replacable.** Software-held Ed25519 seeds can be
   lifted or re-issued by a repackaged app. A hardware-bound key (Secure
   Enclave / Android Keystore with StrongBox/TEE backing) cannot be exported and
   cannot be impersonated by another app.
2. **The signature is not bound to "this genuine app on this unmodified
   device".** Only platform attestation (App Attest / Play Integrity) proves the
   app identity + device integrity, and only if the attestation is bound to the
   *exact* challenge and evidence it accompanies (App Attest `clientDataHash`,
   Play Integrity `requestHash`).
3. **`key_id` is decorative.** `SignedPresencePayload.key_id` is optional and
   never checked. Without pinning `key_id → attested public key`, an attacker
   with any valid key can sign.

### 1.1 Two-layer model

```
Layer A — payload signature (Ed25519)           proves: integrity + key possession
Layer B — hardware attestation (App Attest /     proves: genuine app + genuine hardware,
          Play Integrity + Key Attestation)      AND binds to this exact payload
```

`A` alone is insufficient; `B` alone does not sign the payload. The security
comes from **binding** `B` to `A`'s message: the attestation covers
`H = SHA256(canonical payload)` (or `SHA256(challenge ‖ evidence)`), so a valid
`B` for a *different* payload is rejected. `H` is reproducible cross-language
because canonicalization is now RFC 8785 JCS
([`crates/core/src/payload.rs`](../crates/core/src/payload.rs)).

### 1.2 Key-binding semantics (what the server learns)

| Fact | Source | Server check |
| --- | --- | --- |
| `subject` holds a valid Ed25519 key | payload signature | `KeyRegistry` → `Ed25519Verifier` (already in `ServerVerifier`) |
| that key is hardware-bound | App Attest assertion / Android Key Attestation | chain + nonce + counter (iOS), ASN.1 attestation ext (Android) |
| app is genuine, device unmodified | App Attest / Play Integrity verdict | cert chain / JWS + verdicts |
| attestation is for *this* payload | `clientDataHash` / `requestHash` | `H == recomputed` |

---

## 2. Apple App Attest

Two artifacts: an **attestation** (key registration, once per key) and
**assertions** (per challenge, repeatedly).

### 2.1 Attestation object (CBOR, from `DCAppAttestService.attestKey(_:clientDataHash:)`)

```text
{ "fmt": "apple-appattest",
  "attStmt": { "x5c": [ credCert, intermediate ], "receipt": <bytes> },
  "authData": <bytes> }          // rpIdHash(32) | flags(1) | counter(4)
```

`clientDataHash` is a 32-byte SHA-256 the app computes. Server verification:

1. **Chain** — validate `x5c[0]` (credential cert) up to the **Apple App
   Attestation Root CA G3** (pinned trust anchor).
2. **Nonce binding** — the credential cert's **nonce extension
   `1.2.840.113635.100.8.2`** must equal `clientDataHash`.
3. **authData** — `rpIdHash == SHA256("<teamID>.<bundleID>")`, `counter == 0`,
   the `aaguid` is the App Attest marker, and `credentialId` matches the
   returned `keyId` (base64url).
4. **Receipt** — the `receipt` (Apple-signed) attests the app id and counter.
   Verify it either **online** via the DeviceCheck API
   (`POST https://data.appattest.apple.com/v1/attestationData`) or
   **offline** by parsing Apple's receipt signature (Apple recommends the online
   exchange; offline parsing is the fallback and must be pinned to the same root).
5. **Store** `keyId → (attested public key, counter = 0)`.

### 2.2 Assertion (CBOR, from `DCAppAttestService.generateAssertion(_:clientDataHash:)`)

```text
{ "signature": <bytes>, "authenticatorData": <bytes> }   // rpIdHash | flags | counter
```

Server verification (per challenge):

1. Look up the `keyId` → attested public key (P-256).
2. Recompute `clientDataHash = SHA256(canonical payload)` and check the
   assertion's authenticator-data `rpIdHash` matches the app id.
3. Verify the **ECDSA-P256** signature over
   `authenticatorData ‖ clientDataHash` with the attested public key.
4. **Counter monotonicity** — the authenticator-data `counter` must be strictly
   greater than the last stored counter (anti-replay of assertions); persist it.

**Note on the signing key.** App Attest keys are **not** general-purpose signing
keys — Apple restricts them to `generateAssertion`. So the App Attest key cannot
sign the `PresencePayload` directly. On iOS, Layer A is still an app-managed (or
Secure Enclave P-256) Ed25519/ECDSA key; Layer B binds it by asserting over
`H = SHA256(canonical payload)`. This is the correct App Attest model and must be
stated plainly (do not claim the App Attest key signs the payload).

---

## 3. Google Play Integrity (+ Android Key Attestation)

### 3.1 Play Integrity (device + app integrity)

Standard request with `setRequestHash(requestHash)`, where
`requestHash = SHA256(challenge ‖ evidence)` (the server fixes the exact
preimage and recomputes it). The response is a **JWS** (compact, `ES256`/`RS256`)
signed by Google:

```text
header  { "alg": "ES256", "kid": "<key id>" }
payload {
  "requestDetails": {
    "requestPackageName": "...", "timestampMillis": ..., "requestHash": "..."
  },
  "appIntegrity": { "appRecognitionVerdict": "PLAY_RECOGNIZED", ... },
  "deviceIntegrity": { "deviceRecognitionVerdict": [ "MEETS_DEVICE_INTEGRITY", ... ] },
  "accountDetails": { "appLicensingVerdict": "LICENSED" }, ...
}
```

Server verification:

1. **Parse JWS**, look up `kid` in Google's key set, verify the signature.
2. **Request binding** — `requestPackageName == expected package`,
   `requestHash == recomputed SHA256`, `timestampMillis` within skew (freshness).
3. **App integrity** — `appRecognitionVerdict == PLAY_RECOGNIZED`.
4. **Device integrity** — require a minimum verdict per policy:
   `MEETS_DEVICE_INTEGRITY` (hardware-backed verified boot) or
   `MEETS_STRONG_INTEGRITY`; treat `MEETS_BASIC_INTEGRITY` as low assurance and
   reject `MEETS_VIRTUAL_INTEGRITY` (emulator) for sensitive actions.
5. **Optionally** `accountDetails.appLicensingVerdict`, `appAccessRiskVerdict`,
   `playProtectVerdict`.

**Keys & caching.** Google's signing keys are fetched from the Play Integrity key
servers and **cached** with a short TTL + a pinned fallback; key rotation must
not fail open (a fetch failure → reject, or use the pinned last-known key only
if still within its validity window).

### 3.2 Android Key Attestation (binds the *signing* key to hardware)

Play Integrity attests *integrity*, not the signing key. For Layer A to be
hardware-bound on Android, generate the Ed25519/ECDSA signing key in the Android
Keystore with `KeyGenParameterSpec.setAttestationChallenge(byte[])`; the returned
**key attestation certificate chain** (KeyMint/Keymaster ASN.1 extension) lets
the server check:

- `attestationChallenge` matches the challenge,
- `keymasterSecurityLevel` ∈ `{ TrustedEnvironment, StrongBox }` (hardware-backed),
- `attestationSecurityLevel`, `rootOfTrust.verifiedBootState` (Verified), and
  `purpose`/`algorithm` match the payload signing usage.

This is a third verification path next to App Attest / Play Integrity, used only
to prove the **payload signing key** is hardware-resident (Android's answer to
what App Attest's assertion does on iOS).

---

## 4. Rust modules & types

### 4.1 New crate `kairotopos-attestation`

Attestation verification has heavy deps (`ciborium`, `x509-parser`, `p256`,
possibly `reqwest` for online calls) that should not bloat `kairotopos-verifier`.
A dedicated crate keeps the server verifier light and mirrors how
`provider-zk-location` ships its `ZkLocationVerifier`. It implements the existing
[`EvidenceVerifier`](../crates/core/src/evidence.rs) contract for `"tee-attest"`.

```text
crates/attestation/
├── src/lib.rs
├── src/appattest/{mod,attestation,assertion,receipt}.rs   # CBOR parse + verify
├── src/play_integrity/{mod,jws,verdict}.rs                # JWS parse + verify
├── src/keystore.rs          # AppAttestKeyStore: keyId → (pubkey, counter)
├── src/trust.rs             # TrustAnchorProvider (pluggable roots/keys)
├── src/verifier.rs          # AppAttestVerifier, PlayIntegrityVerifier
└── tests/{fixtures,appattest,play_integrity}.rs
```

### 4.2 Key types & traits

```rust
// The evidence hook (already in core) that both verifiers implement.
impl EvidenceVerifier for AppAttestVerifier {
    fn provider_id(&self) -> ProviderId { "tee-attest".into() }
    fn verify(&self, evidence: &PresenceEvidence, challenge: &PresenceChallenge)
        -> EvidenceVerdict { /* §2 */ }
}
impl EvidenceVerifier for PlayIntegrityVerifier { /* §3 */ }

/// Pluggable trust anchors — the offline/online seam.
pub trait TrustAnchorProvider: Send + Sync {
    fn apple_root_certs(&self) -> Result<Vec<Vec<u8>>>;          // DER
    fn google_keys(&self) -> Result<GoogleKeySet>;               // JWKS (cached)
}

/// Server-side key/counter state for App Attest keys.
pub trait AppAttestKeyStore: Send + Sync {
    fn register(&self, key_id: &str, public_key: &[u8], counter: u32) -> Result<()>;
    fn get(&self, key_id: &str) -> Result<Option<AppAttestKey>>; // pubkey + last counter
    fn bump_counter(&self, key_id: &str, counter: u32) -> Result<bool>; // monotonic
}
```

`AppAttestVerifier` and `PlayIntegrityVerifier` both consume `TrustAnchorProvider`
(pinned/offline or online) and return `EvidenceVerdict::Pass` only when the full
chain/binding/verdict check passes; otherwise `Fail(reason)`.

### 4.3 Offline vs online

| Component | Offline (pinned) | Online (fetch) |
| --- | --- | --- |
| Apple attestation chain + nonce + authData + counter | ✅ (embedded Apple root) | — |
| Apple receipt | ✅ parse Apple's signature (pinned root) | ✅ DeviceCheck `attestationData` (recommended) |
| Apple assertion signature | ✅ (stored attested pubkey) | — |
| Play Integrity JWS signature | ✅ (pinned/cached Google keys) | ✅ refresh JWKS with TTL + pin fallback |
| Play Integrity verdicts | ✅ (claims in the token) | — |

Default: **offline-first with pinned anchors**; online calls only to refresh
keys/receipts, and **fail closed** when a refresh fails and no valid pinned key
remains.

---

## 5. Key binding — `key_id` → attested public key, pinning, rotation, revocation

### 5.1 Extend `KeyRegistry` with attestation-backed resolution

The existing [`KeyRegistry`](../crates/verifier/src/server.rs) is
operator-maintained (`subject → [u8; 32]`). Add an **attested** variant that the
attestation flow populates:

```rust
pub trait AttestedKeyRegistry: Send + Sync {
    /// Resolve the subject's payload-signing public key (from Android Key
    /// Attestation registration, or operator provisioning on iOS).
    fn signing_key(&self, subject: &str) -> Result<Option<[u8; 32]>>;
    /// The pinned App Attest keyId for this subject (iOS).
    fn appattest_key_id(&self, subject: &str) -> Result<Option<String>>;
}
```

### 5.2 Pinning rules

- `SignedPresencePayload.key_id` becomes **mandatory** for attested subjects and
  must equal the pinned `key_id`; a mismatch or absence is a rejection.
- The pinned `key_id` is bound to the **attested public key** at first
  registration; the server never trusts a `key_id` that has not been registered
  by a verified attestation.
- `H = SHA256(canonical payload)` binds the attestation to the payload; because
  canonicalization is JCS (P0-3), this is reproducible across languages.

### 5.3 Rotation & revocation

- **Rotation** — a new App Attest key (new `keyId`, new attestation) re-registers
  the subject; the old `keyId` is retired. App Attest keys do **not** survive
  reinstall/migration/restore, so a new `keyId` is expected after reinstall — use
  Apple's **DeviceCheck fraud-risk metric** (unique attested keys per device /
  30 days) as a signal to cap re-registrations and flag abuse.
- **Revocation** — server deletes the `key_id` entry (or the whole subject). A
  payload signed by a revoked key fails signature resolution.
- **Counter state** — a regression in the App Attest assertion counter (or a
  replayed assertion) is a hard reject and should also mark the `keyId` for
  review.

---

## 6. MVP plan, tests (fixtures), limitations

### 6.1 Phases

| Phase | Deliverable | Gate |
| --- | --- | --- |
| **0 — parse (pure Rust)** | `ciborium` App Attest attestation/assertion parse; `x509-parser` chain + nonce-ext; JWS parse + `p256`/`rsa` verify; `AppAttestKeyStore` counter | parser unit tests on fixture vectors |
| **1 — verifiers** | `AppAttestVerifier`, `PlayIntegrityVerifier` implementing `EvidenceVerifier`; `TrustAnchorProvider` (pinned + online) | fixture end-to-end: valid → `Pass`, forged → `Fail` |
| **2 — key binding** | `AttestedKeyRegistry`; mandatory `key_id` pinning; wire into `ServerVerifier` via the existing hook map | binding tests green |
| **3 — online** | DeviceCheck receipt exchange + Google JWKS fetch/cache (feature-gated `reqwest`) | online tests mocked; cache/rotation tests |
| **4 — native side** | `TeeAttestSource` already exists; document/emit the `kind` discriminator + attestation object on registration | FFI contract doc + provider change |

### 6.2 Required `provider-tee-attest` change (designed, not implemented here)

The current `AttestationResult.assertion` is a single opaque blob
([`crates/provider-tee-attest/src/lib.rs`](../crates/provider-tee-attest/src/lib.rs)).
The server needs to distinguish **registration** (attestation object) from
**per-challenge assertion** and, for Android, the key-attestation chain. Add a
`kind` field to `raw` (`"attestation"` | `"assertion"` | `"key_attestation"`)
and, for attestations, carry the full CBOR `x5c` + receipt. The server
recomputes `clientDataHash`/`requestHash` itself from the payload; it never
trusts a client-supplied hash.

### 6.3 Named tests (fixture-driven — no live Apple/Google)

- `parses_appattest_attestation_cbor`
- `verifies_attestation_chain_to_pinned_apple_root`
- `rejects_attestation_with_wrong_nonce_extension`
- `rejects_attestation_with_wrong_rpid_hash`
- `verifies_assertion_signature_with_attested_key`
- `rejects_assertion_with_stale_counter` (replay)
- `rejects_assertion_over_different_client_data_hash` (payload swap)
- `parses_play_integrity_jws_and_verifies_signature`
- `rejects_play_integrity_wrong_request_hash`
- `rejects_play_integrity_unrecognized_app`
- `rejects_play_integrity_basic_integrity_only` (policy requires MEETS_DEVICE_INTEGRITY)
- `rejects_expired_timestamp`
- `rejects_unknown_kid_after_cache_miss` (fail closed on key fetch)
- `key_registry_pins_key_id_and_rejects_mismatch`
- `counter_regression_marks_key_for_review`
- `tee_attest_evidence_passes_hook_end_to_end` (fixture attestation + assertion + payload)

Fixtures: pre-generated (offline) App Attest attestation/assertion and Play
Integrity JWS with **known** test keys, stored as base64/hex in `tests/fixtures/`
— Apple/Google never need to be reached in CI.

### 6.4 Limitations (stated honestly)

- **Attestation ≠ location.** App Attest / Play Integrity prove *app + device
  integrity*, never *where*. `tee-attest` stays an integrity factor capped below
  `0.5` (`provider-tee-attest` enforces `MAX_BASE_CONFIDENCE = 0.49`).
- **iOS signing key is not the App Attest key** (Apple restricts App Attest keys
  to assertions) — the payload is still signed by an app-managed key on iOS; the
  hardware binding is indirect via `clientDataHash`.
- **Google keys / Apple receipts need online refresh**, which we fail closed on.
- **Reinstall / key rotation** resets App Attest identity; DeviceCheck risk
  metric mitigates, not eliminates, account-farming.
- **No App Attest / Play Integrity on HMS/AOSP** — a no-attestation low-assurance
  mode is a separate (P1-5) decision.

---

## 7. What is pure Rust now vs native/secrets

### 7.1 Pure Rust — do now (no platform, no secrets)

| Work | Crates |
| --- | --- |
| CBOR decode of App Attest attestation/assertion | `ciborium` |
| X.509 chain parse + verify + nonce-ext `1.2.840.113635.100.8.2` | `x509-parser`, `p256` (or `ring`) |
| ECDSA-P256 assertion signature verify | `p256` |
| JWS parse + ES256/RS256 verify | `jsonwebtoken`/`p256`/`rsa`, or manual |
| `clientDataHash` / `requestHash` = `SHA256(...)` | `sha2` (already a workspace dep) |
| Counter monotonicity, verdict-string comparison, `key_id` pinning | std |
| `AppAttestKeyStore` / `TrustAnchorProvider` in-memory impls | std |

### 7.2 Native (FFI, `TeeAttestSource`)

- iOS: `DCAppAttestService.attestKey` / `generateAssertion` (Secure Enclave).
- Android: Play Integrity `StandardIntegrityTokenProvider` call; Android Keystore
  key generation + `getCertificateChain` (key attestation).
- The Rust side only receives opaque bytes + `key_id` + `t_ms`, exactly as
  [`TeeAttestSource`](../crates/provider-tee-attest/src/lib.rs) already specifies.

### 7.3 Online / secrets (operator or feature-gated)

- Apple receipt exchange (DeviceCheck `attestationData`) — online.
- Google JWKS fetch + cache — online (pinnable).
- Apple root cert + Google keys — **public** (no secret), pinned offline.
- No private secrets are needed to *verify*; the only secret-adjacent material is
  the operator's choice of pinned roots/keys (custody, not cryptography).

**Bottom line.** Everything in §7.1 can be built and tested today against
fixtures; the `tee-attest` hook switches from `Fail` to real `Pass`/`Fail` once
`kairotopos-attestation` lands, without changing the `ServerVerifier` or the
provider's pure-logic crate.
