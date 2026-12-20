# Privacy Pass (P1-8) — Design

Design for limiting what Kairotopos leaks in its signed `PresencePayload`, per
[`docs/RESEARCH.md`](./RESEARCH.md) §7 **P1-8** and §6.15, and
[`docs/SECURITY-MODEL.md`](./SECURITY-MODEL.md) §4.6. The signed payload is a
**portable credential**: in a self-hosted online model only the server reads it,
but in an offline / third-party-verifier model (Octet-style) any relying party
that receives the payload can inspect every byte. Privacy is therefore a
property of **what goes into `PresenceEvidence.raw` before signing**.

Companion docs: [`docs/SECURITY-MODEL.md`](./SECURITY-MODEL.md) ·
[`docs/SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md) ·
[`docs/ZK-LOCATION.md`](./ZK-LOCATION.md). Reference code:
[`crates/core/src/types.rs`](../crates/core/src/types.rs) (`PresenceEvidence.raw`
is `BTreeMap<String, serde_json::Value>`),
[`crates/core/src/verifier.rs`](../crates/core/src/verifier.rs) (payload
assembly), and the provider crates listed below.

> **Status note.** The `RESEARCH.md` §6.15 snapshot ("GNSS/zk evidence may contain
> coordinates … Wi-Fi BSSIDs") is **already stale**: a pass over the current
> providers shows `gnss`, `ble`, `wifi`, `imu`, `baro`, `ambient`, `biometric`,
> `vlc` all emit `raw: None` (or boolean-only flags), and `cv` deliberately does
> **not** copy the face embedding (`provider-cv/src/lib.rs:826`). The
> server-re-verifiable `qr-dynamic` and `p2p-witness` providers now emit
> hook-required proof material into `raw` (§1); it is kept in `Minimal` on
> purpose and shipped in the signed payload. What still leaks is a small,
> precise set (§1). This document targets exactly that residue.

---

## 1. What each provider reveals today (the signed `raw`)

| Provider | `raw` contents | Sensitive? |
| --- | --- | --- |
| `gnss`, `ble`, `wifi`, `imu`, `baro`, `ambient`, `biometric`, `vlc` | `None` (wifi: boolean flags only) | **No** — nothing to redact |
| `qr-dynamic` | `qr_v`, `qr_challenge_id`, `qr_nonce`, `qr_totp`, `qr_issued_at`, optional `qr_issuer` | **No PII** — scanned-QR proof material; **hook-required** (kept in `Minimal`; see below) |
| `zk-location` | `scheme`, `proof`, `vk_id`, `nonce_hash`, `polygon_hash` | **No coordinates** — already proof-only (the model to emulate) |
| `p2p-witness` | counts (`threshold_k`, `peers_discovered`, `valid_proofs`, `rejected_*`) + **`proofs`**: counted witness proofs `{ witness_device_id, witness_public_key, signature, t_ms }` | **Stable identifiers** — witness device ids + Ed25519 public keys; **hook-required** (kept in `Minimal` because the server re-verifies the signatures) |
| `cv` | `liveness_score`, `captured_at_ms`, `bbox`, `embedding_len`, `cosine_similarity`, `vps_map_id` | Low (no embedding) — `bbox`/scores are biometric-adjacent |
| `ultrasonic` | `sample_count`, `snr_db`, `band_power`, `crc_valid`, `frame_offset_samples`, `decoded_nonce` | Low (`decoded_nonce` echoes the challenge nonce) |
| `cellular` | `serving_cell_id`, `serving_lac_tac`, `timing_advance`, `ta_distance_m`, `signal_dbm` | **Yes** — cell identity ⇒ coarse location |
| `ip-net` | **`source_ip`**, `asn`, `is_datacenter_asn`, `rtt_mean_ms`, `rtt_spread_ms` | **Yes** — `source_ip` is full IP (PII/location) |
| `nfc` | **`uid_hex`**, `read_counter`, `sdm_mac`, `sdm_key_no`, `ndef_nonce_matched`, `hmac_verified` | **Yes** — tag UID (stable identifier) |
| `uwb` | **`peer_id`**, `distance_m`, `azimuth_deg`, `elevation_deg` | **Yes** — `peer_id` (stable device identifier) |
| `tee-attest` | **`key_id`**, **`assertion`**, `platform`, `t_ms`, `age_ms` | **Yes** — stable key identifier + attestation material |

**The residue to fix:** `source_ip`, `asn`, `serving_cell_id`/`serving_lac_tac`,
`uid_hex`, `peer_id`, `key_id`, `assertion`, plus (low) `bbox` and CV scores.
The newer `p2p-witness` `proofs` list also carries stable witness device ids and
public keys; it is not droppable while the server hook re-checks the quorum,
so it is classified hook-required and disclosed here (a truncated list would
make the proof unverifiable). The `qr_*` fields are short-lived proof material
with no PII.

---

## 2. Privacy profiles

A **per-policy** knob (the server-authoritative `Policy` already flows to the
client via `challenge.metadata["policy_id"]`, see
[`SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md) §4.3). Add:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyProfile {
    /// Strip every field with no cryptographic purpose. Default-deny: keep only
    /// what a wired server re-verification hook needs + explicitly allow-listed
    /// non-identifying summaries; anything else (including unknown fields) is
    /// dropped. DEFAULT.
    Minimal,
    /// Keep coarse/derived fields (ASN, distances, counters, scores) but still
    /// drop precise identifiers (IP, cell id, UID, peer id).
    Standard,
    /// Keep everything the provider emitted. Diagnostics only; never the default.
    Audit,
}
```

`Policy` gains `pub privacy_profile: Option<PrivacyProfile>` (defaults to
`Minimal`). It is **not** part of the signed payload (§4.2), but it *is* part of
`policy_hash`, so the profile is cryptographically bound to the issued challenge.

### 2.1 Redaction rules

A pure transform over `PresenceEvidence.raw` keyed by `(provider_id, field)`:

| Field | Action in `Minimal` | `Standard` | `Audit` | Why |
| --- | --- | --- | --- | --- |
| `source_ip` | drop | drop | keep | full IP = PII; the server sees the IP from the TCP connection anyway |
| `asn` | drop | keep | keep | coarse (ISP-level) |
| `serving_cell_id`, `serving_lac_tac` | drop | drop | keep | cell identity ⇒ coarse location; no server hook verifies it |
| `uid_hex`, `peer_id` | drop (`uid_hex` is kept when `sdm_mac` is present) | drop | keep | stable identifiers; `SdmVerifier` needs `uid_hex` together with the MAC |
| `key_id`, `assertion` | **keep** | keep | keep | hook-required (attestation verification needs them) |
| `proof`, `scheme`, `vk_id`, `nonce_hash`, `polygon_hash` | **keep** | keep | keep | hook-required (ZK proof) |
| `sdm_mac`, `read_counter`, `sdm_key_no` (+ `uid_hex` **only when `sdm_mac` is present**) | **keep** | keep | keep | hook-required (SDM MAC covers UID‖counter) |
| `qr_v`, `qr_challenge_id`, `qr_nonce`, `qr_totp`, `qr_issued_at`, `qr_issuer` | **keep** | keep | keep | hook-required (`QrTotpEvidenceVerifier` re-checks binding, age, TOTP) |
| `proofs` (p2p-witness) | **keep** | keep | keep | hook-required (`P2pWitnessEvidenceVerifier` re-checks witness signatures/quorum) |
| `bbox`, `liveness_score`, `cosine_similarity`, `vps_map_id` | drop | keep | keep | biometric-adjacent; no hook |
| counts, booleans, distances, `snr_db`, `rtt_*`, `timing_advance` | keep | keep | keep | non-identifying summary |
| any unknown / unclassified field | **drop** | keep | keep | **default-deny** under `Minimal` |

`Minimal` is **default-deny**: the table is an allow-list. Only hook-required
fields and the explicitly allow-listed non-identifying summaries
(`SAFE_SUMMARY_FIELDS` in `crates/core/src/privacy.rs`) survive; any field that
is not classified — e.g. a new field added by a future provider without
updating the table — is **dropped**. `Standard` drops only the precise
identifiers (and keeps coarse/derived and unknown fields); `Audit` keeps
everything. Precise coordinates (`latitude`, `longitude`, `altitude_m`, …) are
classified defensively as precise identifiers **regardless of the provider id**
even though the bundled providers do not emit them into `raw`. The
safe-summary allowlist is matched **by field name only** (provider-agnostic,
because summaries such as `reason`, `distance_m`, `t_ms` are shared across
providers): do not reuse those names for identifying data.

### 2.2 What always remains (for audit)

Even in `Minimal`, the payload still carries: `provider_id`, `EvidenceKind`,
`challenge_id`, `nonce`, `collected_at`, `confidence`, the `AntiSpoofSignals`
booleans, the hook-required crypto material, and summary counts/booleans. This
is the audit floor — enough for the server to re-verify and re-evaluate, and for
a third party to see *which* factors contributed, without PII.
The QR scan proof (`qr_*`) and the counted witness proofs (`proofs`) are part
of this hook-required material: the server cannot re-check them if they are
redacted.

---

## 3. Retention guidance

**Do not persist** (delete after verification + a short audit window):

- `source_ip` / `asn` beyond what server-side IP intelligence needs (the server
  may keep the *verdict*, not the raw IP, unless legally required).
- `uid_hex`, `serving_cell_id`/`lac_tac`, `peer_id` — identifiers with no audit
  value once the decision is recorded.
- `bbox`, `liveness_score`, `cosine_similarity` — biometric-adjacent data.
- The `assertion` blob (attestation material) — keep only until the attestation
  verdict is computed; store the verdict + `key_id`, not the cert chain.

**Keep, minimized:** the decision, `confidence`, `policy_id`, `challenge_id`,
timestamps, and hook verdicts (`EvidenceStatus`), bounded by the challenge TTL
(already `DEFAULT_CHALLENGE_TTL_MS = 60_000`). Any longer retention is an
explicit operator choice with a data-minimisation rationale.

**Never store:** raw coordinates (already absent from `raw`), face embeddings
(already absent from `raw`), raw sensor streams (ultrasonic samples, IMU traces —
never emitted), and the ZK witness point (never leaves the device).

---

## 4. Concrete code plan

### 4.1 New `core/src/privacy.rs` (pure, testable)

```rust
pub enum FieldAction { Keep, Drop }
pub fn redact_evidence(evidence: &PresenceEvidence, profile: PrivacyProfile)
    -> PresenceEvidence;                       // clones with raw filtered
pub fn redact_contributions(result: &mut EvaluationResult, profile: PrivacyProfile);
pub fn field_action(provider_id: &str, field: &str, profile: PrivacyProfile)
    -> FieldAction;                            // the §2.1 table, as data
```

Called from [`PresenceVerifier::verify`](../crates/core/src/verifier.rs) **after**
evidence collection and **before** building the `PresencePayload`. Because
redaction only filters `raw`, `confidence` and the decision are unaffected.

### 4.2 Schema / JCS impact

- **No schema bump.** Dropping keys from the `BTreeMap<String, Value>` in `raw`
  is shape-preserving; JCS canonicalization (`PAYLOAD_SCHEMA = v2`) still applies.
- **`privacy_profile` lives on `Policy`, not in the payload**, so the signed
  bytes are unchanged in shape. The only ripple: adding the field changes
  `policy_hash`, so already-issued challenges (short-TTL, single-use) are simply
  re-issued — no migration.
- **No `policy_hash` drift** in practice: `Policy` derives `Serialize`; the new
  field serializes deterministically under JCS like everything else.

### 4.3 Named tests

- `minimal_drops_source_ip_cell_id_uid_peer_id`
- `minimal_keeps_zk_proof_and_tee_assertion` (hook-required preserved)
- `minimal_keeps_summary_counts_and_booleans`
- `standard_keeps_asn_and_scores_drops_precise_identifiers`
- `audit_keeps_everything`
- `redaction_is_deterministic_and_jcs_canonical`
- `redaction_preserves_confidence_and_decision`
- `signed_payload_after_redaction_contains_no_pii` (scan canonical JSON)
- `server_reverifies_zk_and_tee_after_minimal_redaction` (hooks still `Pass`)
- `minimal_keeps_qr_and_p2p_hook_required_material` (the `qr_*` fields and
  `p2p-witness` `proofs` survive `Minimal`; the QR/P2P verifier tests also
  re-verify minimally-redacted evidence and expect `Pass`)
- `field_action_table_has_no_unclassified_provider_fields` (every `raw.insert` key is classified)

### 4.4 Ordering with the server

`ServerVerifier` (§[SERVER-VERIFICATION.md](./SERVER-VERIFICATION.md)) is
unchanged: it reads whatever survived redaction, re-verifies the hook-required
fields, and re-evaluates. A `Minimal`-redacted payload still satisfies the same
policy, because only non-hook fields were dropped.

---

## 5. Limitations — what is NOT promised

1. **Redaction is client-cooperative, not enforced.** A malicious/modified client
   can put PII back into `raw` and sign it. `Minimal` guarantees "a compliant
   client emits no PII", **not** "the payload cannot contain PII". (Hard
   enforcement would require the server to reject unknown `raw` keys — a
   stricter follow-up, P2.)
2. **Hook-required crypto material still ships.** `zk` proof, `tee-attest`
   `assertion`+`key_id`, and (once wired) `nfc` `sdm_mac`+`uid` must remain for
   server re-verification, so a third-party recipient of the payload still sees
   those. `qr-dynamic` now always ships the short-lived scanned proof
   (`qr_*`: challenge id/nonce, TOTP token, issuance time, optional issuer) and
   `p2p-witness` ships the counted witness proofs `proofs`, including witness
   device ids and Ed25519 public keys. Only `zk-location` gives a genuine
   "coordinate never leaves the device" guarantee; attestation/NFC and witness
   proofs inherently bind to stable key/tag/witness identifiers.
3. **Privacy ≠ anonymity.** `subject`, `key_id`, `challenge_id`, `collected_at`,
   and the challenge binding remain, and identify *which subject* proved presence.
4. **The server still sees the IP at the transport layer** regardless of `raw`
   redaction; server-side IP intelligence is out of scope here (RESEARCH §6.17).
5. **No per-field disclosure to arbitrary third parties yet.** Profiles are
   coarse (whole-provider/whole-field); per-credential selective disclosure
   (SD-JWT VC / OpenID4VP) is P2-2, not this pass.
