# CAMARA / GSMA Open Gateway Adapter (P1-4) — Design

Design for integrating **GSMA Open Gateway / CAMARA Device Location
Verification** as an independent, **server-side** corroborating factor for
Kairotopos. This is [`docs/RESEARCH.md`](./RESEARCH.md) §7 **P1-4** (and §4, the
competitor/adjacent-products table that introduced it). It is a *network-side*
"is this MSISDN inside this area?" check the operator answers — a trust root
**independent of the device's self-asserted sensors**.

Companion docs: [`docs/SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md) (the
server flow it plugs into), [`docs/SECURITY-MODEL.md`](./SECURITY-MODEL.md).
Reference code: [`crates/core/src/evidence.rs`](../crates/core/src/evidence.rs)
(`EvidenceVerifier`), [`crates/verifier/src/server.rs`](../crates/verifier/src/server.rs)
(`ServerVerifier`), [`crates/verifier/src/hooks.rs`](../crates/verifier/src/hooks.rs)
(the stub pattern).

> **Key architectural distinction.** CAMARA is **not** an `EvidenceVerifier`.
> `EvidenceVerifier::verify(&PresenceEvidence, &PresenceChallenge) -> EvidenceVerdict`
> *re-checks evidence the client already emitted*. CAMARA is a **server-side
> evidence source**: the server itself queries the operator and *creates* new
> evidence that was never in the signed payload. It therefore needs a small new
> trait (`CorroborationSource`), not a re-use of `EvidenceVerifier`.

---

## 1. What CAMARA DLV / GSMA Open Gateway is

GSMA Open Gateway exposes operator network capabilities through **CAMARA** APIs;
the one that matters here is **Device Location Verification (DLV)**.

- **Purpose.** Answer "is this phone number (MSISDN) inside this area right
  now?", using *operator network data* (cell, registration) — **without GPS and
  without returning exact coordinates**.
- **API.** `POST {baseUrl}/verify` (CAMARA DLV v1.0.0). Request carries the
  device identifier and an area + freshness bound; response is a coarse verdict:

```json
// request
{ "device": { "phoneNumber": "+34600000000" },
  "area": { "areaType": "CIRCLE", "center": { "latitude": 40.4, "longitude": -3.7 },
            "radius": 2000 },
  "maxAge": 120 }

// response
{ "verificationResult": "TRUE",   // TRUE | FALSE | PARTIAL | UNKNOWN
  "lastLocationTime": "2026-12-20T09:10:00Z" }
```

- **Verdict semantics.** `TRUE` = operator data places the device inside the
  area; `FALSE` = outside; `PARTIAL` = partially matches (e.g. cell overlap);
  `UNKNOWN` = insufficient data. `lastLocationTime` is the freshness anchor.
- **Auth.** OAuth2 — either **three-legged OIDC** (the user explicitly consents
  to this one check) or **client credentials** with operator-managed consent.
- **Consent / privacy.** The operator only ever returns a boolean-ish verdict,
  never coordinates — privacy by design. But the check is **consent-gated**: the
  adapter must be able to *prove* consent (attach the OIDC token or rely on the
  operator's consent ledger), and must not call the API for a subject who has not
  consented.
- **Coverage / cost.** Operator-dependent, coarse (cell/wifi resolution), and a
  paid, quota-limited API. Feature-phone friendly (no app needed), which is its
  differentiator.

---

## 2. Integration as a server-side corroborating factor

### 2.1 New contract: `CorroborationSource` (in `core`)

Put it in [`crates/core/src/evidence.rs`](../crates/core/src/evidence.rs) next to
`EvidenceVerifier`, so the `camara` crate can implement it and
`kairotopos-verifier` can consume it without a dependency cycle:

```rust
/// A server-side, independent evidence source (e.g. operator network data).
/// Unlike [`EvidenceVerifier`], this *produces* evidence the client never saw.
pub trait CorroborationSource: Send + Sync {
    /// Stable provider id referenced by `Rule::provider(..)`, e.g. "camara-dlv".
    fn provider_id(&self) -> ProviderId;
    /// Collect a fresh piece of server-authored evidence for this verification.
    /// `Ok(None)` = "no corroboration available" (not an error).
    fn collect(&self, ctx: &VerifyContext, challenge: &PresenceChallenge)
        -> Result<Option<PresenceEvidence>>;
}
```

`VerifyContext` (subject/action/audience) lives in `kairotopos-verifier`; to
avoid `core → verifier`, the trait takes the raw pieces (`subject`, `action`,
`audience`) or a minimal `&VerifyContext`-like struct in `core`. Simplest: pass
`subject: &str, action: &str, audience: &str`.

### 2.2 Where it runs in `ServerVerifier`

`ServerVerifier::verify` gains a list of `Arc<dyn CorroborationSource>`. After
step 9 (evidence re-verification) and **before** step 10 (policy re-evaluation),
it runs each source and inserts any returned evidence into the server's evidence
map:

```rust
// server.rs (pseudocode)
let mut corroboration = self.corroboration_sources.iter()
    .filter_map(|s| match s.collect(subject, action, audience, &payload.challenge) {
        Ok(Some(ev)) => Some(ev),
        Ok(None) => None,
        Err(e) => { /* record failure; fail-closed for policies that require it */ None }
    });
evidence.extend(corroboration.map(|e| (e.provider_id.clone(), e)));
```

Server-sourced evidence is **admitted with its server-computed confidence** — it
must **not** go through the "unverified client hint ⇒ zero confidence" path
(`ServerVerifier::with_allow_unverified_hints`), because it is *not* a client
hint; the server trusts its own query.

### 2.3 `EvidenceKind` and confidence

- Add one `EvidenceKind` variant: `NetworkLocation` (additive, no schema impact —
  it is only ever produced server-side).
- Confidence mapping (server-authored, not client-controlled):

| Verdict | Confidence | Meaning |
| --- | --- | --- |
| `TRUE` | `0.75` | strong, but coarse (cell/wifi resolution) — corroboration, not a precise fix |
| `PARTIAL` | `0.40` | below the `0.5` threshold → cannot satisfy a policy alone |
| `UNKNOWN` | `0.0` (or `Ok(None)`) | no signal |
| `FALSE` | `0.0` + negative signal | operator places device *outside* → strong negative corroboration |
| HTTP/auth/malformed error | `Ok(None)` + fail-closed | the policy simply cannot count on this factor |

`FALSE` is a **negative** signal: a policy that requires `camara-dlv` will fail;
a policy that treats it as a veto can use a `Rule::Threshold`/`All` shape. It is
*not* an automatic global reject (operator data is coarse and time-lagged).

### 2.4 Payload relationship

CAMARA evidence is **never in the signed payload** — the payload was signed by
the client before the server ever queried the operator. The CAMARA contribution
appears only in the server's **authoritative** `EvaluationResult` (returned in
`ServerVerificationResult`), never in `SignedPresencePayload`. No schema/JCS
change, no client change.

**Policy note.** The server policy may reference `Rule::provider("camara-dlv")`
as a leaf. The client-side `PresenceVerifier` has no such provider registered, so
it contributes `0` client-side (advisory); the server then injects the real
CAMARA evidence and re-evaluates — the authoritative result is correct. This
works with the existing `Rule`/`PolicyEngine` unchanged (no new `Rule` variant).

---

## 3. Rust design

### 3.1 New crate `kairotopos-camara`

Depends on `kairotopos-core` only (for `EvidenceKind`, `PresenceEvidence`,
`PresenceChallenge`, `GeoHint`, `Error`, and the `CorroborationSource` trait).
No `tokio`/`reqwest` dependency: HTTP is behind a trait.

```text
crates/camara/
├── src/lib.rs
├── src/transport.rs   # HttpTransport trait (runtime-agnostic)
├── src/auth.rs        # OAuth2 client-credentials token acquisition + cache
├── src/verify.rs      # CamaraDlvSource: build request, parse verdict, map confidence
└── tests/{mock,verdicts}.rs
```

### 3.2 Runtime-agnostic HTTP + auth

```rust
pub struct HttpResponse { pub status: u16, pub body: Vec<u8> }

pub trait HttpTransport: Send + Sync {
    fn post_json(&self, url: &str, headers: &[(&str, &str)], body: &str)
        -> Result<HttpResponse>;
}
```

The operator supplies `HttpTransport` (reqwest+tokio, a blocking client, or a
test mock). `CamaraDlvSource` only calls `post_json`.

```rust
pub struct CamaraDlvConfig {
    pub base_url: String,             // operator / Open Gateway aggregator endpoint
    pub token_url: String,            // OAuth2 token endpoint
    pub client_id: String,            // server-to-server credentials (NOT on device)
    pub client_secret: String,
    pub phone_number_resolver: Arc<dyn Fn(&str) -> Option<String>>, // subject -> MSISDN
    pub max_age_minutes: u32,         // freshness bound
    pub timeout_ms: u64,
    pub true_confidence: f64,         // default 0.75
    pub partial_confidence: f64,      // default 0.40
}

pub struct CamaraDlvSource {
    transport: Arc<dyn HttpTransport>,
    config: CamaraDlvConfig,
    token_cache: Mutex<Option<CachedToken>>, // (access_token, expires_at)
    now_ms: Option<u64>,                     // deterministic tests
}
```

### 3.3 Flow, cache, errors (fail-closed)

1. Resolve `subject → MSISDN`; `None` ⇒ `Ok(None)` (no corroboration — the
   server may not even know the number).
2. Acquire an OAuth access token (cache until `expires_at − skew`; refresh on
   401/expiry). Token fetch failure ⇒ `Err` ⇒ fail-closed (factor unavailable).
3. `POST /verify` with `phoneNumber` + `area` (built from
   `challenge.geo` circle/polygon) + `maxAge`.
4. Parse: non-200 ⇒ `Err`; malformed JSON ⇒ `Err`; unknown verdict ⇒ `Err`.
5. Map verdict → confidence (§2.3); attach `lastLocationTime` to
   `raw` for audit.
6. **Fail-closed everywhere:** any transport/auth/parse error yields `Err`
   (surfaced as "corroboration unavailable"), never a fabricated `TRUE`.

---

## 4. Security / privacy caveats & tests

### 4.1 Caveats

1. **Consent is mandatory.** Never query a subject who has not consented
   (three-legged OIDC or operator consent ledger). The adapter must attach proof
   of consent or rely on the operator's gate; without it, this is a privacy
   violation.
2. **Server-to-server credentials only.** `client_id`/`client_secret` and the
   MSISDN resolver live server-side; nothing here ships to the device.
3. **Coarse + time-lagged.** The verdict is cell/wifi-resolution and
   `lastLocationTime` may lag; a `FALSE` is a strong-but-imperfect negative, a
   `TRUE` is a corroboration, not a precise fix. Never present it as a presence
   *proof*.
4. **Fail-closed on operator outage.** A DLV outage must not let a policy that
   requires `camara-dlv` pass — the factor is simply absent, so the policy fails.
5. **Don't cache the verdict.** Cache only the OAuth token (and respect its
   expiry); the location verdict is one-shot and must not be replayed across
   challenges.
6. **No coordinates.** The API returns a verdict, not a location — this is the
   privacy property to preserve; do not add reverse-lookup or enrichment.
7. **Cost / rate limits.** Respect operator quotas; a quota error is a fail-closed
   outage, not a retry storm.

### 4.2 Named tests (mock `HttpTransport`, no live operator)

- `true_verdict_maps_to_high_confidence`
- `partial_verdict_below_threshold`
- `unknown_verdict_yields_no_evidence`
- `false_verdict_yields_zero_confidence`
- `missing_msisdn_yields_no_evidence`
- `oauth_error_fails_closed`
- `non_200_status_fails_closed`
- `malformed_json_fails_closed`
- `unknown_verdict_string_fails_closed`
- `token_is_cached_and_refreshed_on_expiry`
- `token_not_refreshed_before_expiry`
- `verdict_injected_into_server_policy_evaluation` (requires `camara-dlv` ⇒ accepted)
- `verdict_absent_when_fails_closed` (requires `camara-dlv` ⇒ rejected)
- `verdict_never_appears_in_signed_payload`
- `server_sourced_evidence_keeps_its_confidence` (not zeroed as a client hint)

---

## 5. Implementation plan

| Phase | Work | Gate |
| --- | --- | --- |
| **0 — core contract** | add `CorroborationSource` to `core::evidence`; add `EvidenceKind::NetworkLocation`; add `ServerVerifier::with_corroboration_source` + injection step | core/verifier unit tests green |
| **1 — camara crate** | `HttpTransport`, `CamaraDlvConfig`, `CamaraDlvSource`, OAuth token cache, verdict→confidence mapping | mock-HTTP tests green |
| **2 — server wiring** | app injects `CamaraDlvSource` into `ServerVerifier`; policy references `camara-dlv`; negative-signal handling for `FALSE` | end-to-end server tests green |
| **3 — ops/doc** | consent ledger hook, `SECURITY-MODEL.md` + `PROVIDERS.md` entries, MNO/cost guidance | doc review |

**Follow-up (P1-5 / P1-4 stretch):** operator IP intelligence and MNO location
can later reuse the same `CorroborationSource` seam (`ip-intel`, `mno-location`)
without touching `ServerVerifier`.
