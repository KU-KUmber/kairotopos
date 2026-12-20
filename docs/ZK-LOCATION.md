# ZK-Location Provider — Design Document

Design for `kairotopos-provider-zk-location`: a zero-knowledge proof that a
self-claimed point lies inside a public geofence polygon, **without revealing
the point**. This is the last unimplemented provider (see
[`HANDOFF.md`](../HANDOFF.md)) and the hardest: it needs a ZK proof system and a
circuit, and it does **not** fit the current client-only verification model
unchanged.

Companion docs: [`ARCHITECTURE.md`](../ARCHITECTURE.md) (provider framework,
fail-closed rules, confidence model), [`docs/PROVIDERS.md`](./PROVIDERS.md)
(implemented-provider reference + `*Source` conventions),
[`PLANNING.md`](../PLANNING.md) (milestone M11). The reference provider pattern
this design must follow is
[`crates/provider-gnss/src/lib.rs`](../crates/provider-gnss/src/lib.rs).

---

## 1. What is proved, and the trust model

### 1.1 The statement

Given

- a **public** geofence polygon `G = (v₀, …, v_{n-1})` — already carried to the
  prover in `challenge.geo.polygon` (`GeoHint` in
  [`crates/core/src/types.rs`](../crates/core/src/types.rs)) — and
- a **secret** point `P = (lat, lon)` held by the prover,

the prover generates a proof π of the statement:

> **∃ P : `inside(G, P)` ∧ `H = H(nonce ‖ challenge_id ‖ issued_at)`**

where `H` is a hash binding the proof to one fresh challenge. The verifier
checks π against public inputs `(G, H)` and learns **only** the boolean "inside"
— never `P`.

### 1.2 Trust model — the central caveat

**ZK hides the coordinate; it does not make the coordinate honest.** The prover
is free to *invent* any `P` inside `G` (e.g. the polygon centroid) and produce a
valid proof for it. The ZK layer therefore provides **privacy** and
**non-malleability**, but the statement "the device is physically at `P`" is
still only as strong as the source that produced `P` (today: GNSS, which is
itself a self-asserted, spoofable claim — see
[`crates/provider-gnss/src/lib.rs`](../crates/provider-gnss/src/lib.rs)).

Consequences that drive the whole design:

1. **ZK-location is a privacy-preserving *geofence-membership attestation*, not a
   presence proof on its own.** It must be fused (in a `Policy`) with a
   challenge-response modality (QR / BLE-GATT / NFC / ultrasonic) that actually
   constrains physical presence.
2. **Its confidence must be capped below `1.0`**, exactly like GNSS, because the
   witness is self-asserted (see §4.4 and
   [`ARCHITECTURE.md` §7.3](../ARCHITECTURE.md#73-confidence-model)).
3. **The proof is only meaningful if the *server* verifies it.** The client can
   trivially generate a valid proof for a fabricated point, so a client-side
   "proof generated ⇒ confidence 1.0" is meaningless without server-side
   re-verification. This requires extending `kairotopos-verifier` (see §6.6).

### 1.3 Roles

| Party | Holds | Trust |
| --- | --- | --- |
| Prover (client device) | secret `P`, proving key `pk` | untrusted |
| Verifier (backend) | public `G`, `H`, verifying key `vk` | trusted |
| Setup authority | universal SRS (PLONK) or circuit CRS (Groth16) | trusted once, at ceremony time |

---

## 2. Proof-system choice

| System | Proof size | Verify | Setup | Rust crate | Verdict |
| --- | --- | --- | --- | --- | --- |
| **PLONK** | ~400–500 B (BLS12-381) | few ms | **universal** SRS, reusable | `ark-plonk`, `halo2_proofs` | ✅ **primary** |
| **Groth16** | ~128 B | ~3 pairings, fastest | **circuit-specific** trusted setup | `ark-groth16`, `bellman` | ⚠️ later optimization |
| Bulletproofs | ~700 B+ | **O(n)** linear — slow for big circuits | transparent | `bulletproofs`, `ark-r1cs-std` | ❌ reject |
| STARK | tens of KB | heavy | transparent | `winterfell`, `plonky2` | ❌ reject |

**Recommendation: PLONK over BLS12-381 via the `arkworks` stack.**

Rationale:

- **Universal setup is the decisive factor.** The circuit size varies with
  polygon vertex count `n`. PLONK needs *one* universal SRS (powers-of-tau)
  reusable for every `n` up to a bound; Groth16 needs a **separate trusted
  setup per circuit** (i.e. per vertex count / coordinate scale), which is an
  ongoing ceremony + toxic-waste management burden for a crate that will ship
  many circuit shapes.
- **Verification is cheap and constant** (a few ms of pairings/MSM), which is
  what a server verifying many attestations needs.
- **`ark-r1cs-std` gives mature comparison/bits gadgets** (`ComparatorGadget`,
  signed-integer gadgets in `bits`/`cmp`), which the point-in-polygon circuit
  depends on (§3). `ark-plonk` consumes the same constraint system, so switching
  to `ark-groth16` later is a drop-in if proof size becomes the bottleneck.

**Concrete crates:** `ark-ff`, `ark-ec`, `ark-bls12-381`, `ark-r1cs-std`,
`ark-plonk` (+ `ark-serialize`/`ark-relations`/`ark-std` transitively). Keep
`ark-groth16` behind a feature flag for the size/speed tradeoff. Alternative
implementation if `arkworks` proves awkward on mobile: `halo2` (zcash), which is
also PLONK-ish (UltraPLONK + lookups) with a reusable KZG SRS.

**Curve note:** BLS12-381 is the arkworks default and fine for server-side
verification. If the proof ever needs on-chain (Ethereum) verification, switch
to BN254 (`ark-bn254`); not a requirement now.

---

## 3. Circuit for point-in-polygon

### 3.1 Why naive ray casting is the wrong circuit

The classic even-odd ray-casting algorithm
([`crates/geo/src/lib.rs`](../crates/geo/src/lib.rs), `point_in_polygon`) is
easy in ordinary Rust but painful as an arithmetic circuit:

1. **Division** — the ray/edge intercept `(x1-x0)*(y-y0)/(y1-y0) + x0` requires a
   field division, and `y1-y0 = 0` for horizontal edges makes it undefined;
   every horizontal edge needs a guarded branch.
2. **Fractional intercepts** — comparing `x < rational` in a field needs
   cross-multiplication plus a sign of `(y1-y0)` branch.
3. **Vertex/ray degeneracies** — a ray that grazes a vertex toggles the parity
   wrongly unless perturbed.

These branch-and-division structures explode constraint count and are easy to
get subtly wrong.

### 3.2 Recommended: triangulate, then OR over "point-in-triangle"

Because `G` is **public**, triangulate it **off-circuit** once (ear clipping for
any simple polygon) into `T = n-2` triangles. The circuit then has a *uniform*
shape independent of polygon topology:

```
inside(P, G) = OR over t ∈ triangles  of  in_triangle(P, t)
```

`in_triangle` is the "same side of all three edges" test, which needs **no
division** and **no branch**. For triangle `(A,B,C)` and point `P`, with the
signed cross product

```
cross(O,U,V) = (U.x - O.x)·(V.y - O.y) − (U.y - O.y)·(V.x - O.x)

d1 = cross(A,B,P),  d2 = cross(B,C,P),  d3 = cross(C,A,P)
has_neg = (d1 < 0) ∨ (d2 < 0) ∨ (d3 < 0)
has_pos = (d1 > 0) ∨ (d2 > 0) ∨ (d3 > 0)
in_triangle = ¬(has_neg ∧ has_pos)
```

This is orientation-agnostic and treats points exactly on an edge as inside.
Per triangle: **6 multiplications + 6 subtractions + 6 sign comparisons + 4
boolean ops**. Each comparison `d < 0` is a comparator gadget against a
two's-complement midpoint (see §3.3). Total circuit ≈ `T · O(1)` constraints —
for `n = 64` vertices (T = 62) that is on the order of a few thousand
constraints, comfortably provable on-device.

**Degenerate-triangle caveat:** ear clipping excludes zero-area ears; the
triangulation step must skip collinear vertices, and the verifier must
triangulate **identically** (deterministic, same vertex order).

### 3.3 Fixed-point quantization — the actual hard part

Field arithmetic is modular: a multiplication wraps `mod p`. For the comparisons
to be *exact* (not wraparound-forgeable), coordinates must be **range-checked
fixed-point integers**:

1. Project `G` and `P` to a **local planar grid** (equirectangular around the
   polygon centroid is sufficient at presence scale) in **integer centimeters**
   (scale `1e2`) or microdegrees (scale `1e6`).
2. Range-check every coordinate to `[0, 2^k)` with `2^k < √p` so that products
   in `cross(...)` cannot overflow. With BLS12-381 (`p ≈ 2^255`), `k ≤ 64` is
   safe; `k = 48`–`64` comfortably covers any geofence.
3. Interpret signedness via two's complement: `d < 0` ⇔ the top bit of `d`'s
   `k`-bit window is set. Use `ark-r1cs-std`'s `ComparatorGadget` (or a manual
   `ToBitsGadget` sign-bit extraction) against the midpoint `2^{k-1}`.

Precision loss is one grid unit (cm-scale) — negligible next to the meters of
GNSS error that already dominate the honest-location assumption.

---

## 4. API form

### 4.1 The witness source (`*Source` trait)

The prover's secret input is the honest location. It follows the canonical
`*Source` shape from
[`crates/provider-gnss/src/lib.rs`](../crates/provider-gnss/src/lib.rs):

```rust
pub trait ZkLocationSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    /// The claimed point (private witness). Typically delegated to a GNSS source.
    fn honest_location(&self) -> kairotopos_core::Result<GeoPoint>;
}
```

In practice this is a thin adapter over the existing `GnssSource` (reusing its
`is_mocked` / fix-quality checks as a pre-filter before proving).

### 4.2 Prover side (client, in the provider crate)

```rust
pub struct ZkLocationPresenceProvider {
    source: Arc<dyn ZkLocationSource>,
    prover: ZkProver,                 // holds proving key + circuit params
    config: ZkLocationProviderConfig,
    now_ms: Option<u64>,
}

impl PresenceProvider for ZkLocationPresenceProvider {
    fn id(&self) -> ProviderId { "zk-location".to_string() }
    // check_availability / request_permissions delegate to `source`.

    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence> {
        // 1. require challenge.geo.polygon (else fail-closed: confidence 0.0)
        // 2. read witness P; apply the GNSS-style honesty pre-filter (is_mocked, accuracy)
        // 3. triangulate polygon; build public inputs (vertices, H = hash(nonce‖id‖issued_at))
        // 4. prove: π = ZkProver::prove(pk, P, G, H)
        // 5. emit evidence:
        //    confidence = config.base_confidence   (success)  |  0.0 (any failure)
        //    raw = { "proof": π, "vk_id": config.vk_id, "polygon_hash": … }
    }
}
```

**Serialized proof type** (FFI-mappable per
[`ARCHITECTURE.md` §5.3](../ARCHITECTURE.md#53-ffi-mappable-structure-rules-non-negotiable)
— `Vec<u8>`, no fixed arrays, no tuples):

```rust
pub struct ZkProof {
    pub proof_bytes: Vec<u8>,   // canonical PLONK proof encoding
    pub vk_id: String,          // circuit version → verification key
    pub nonce_hash: Vec<u8>,    // public input H (binds to the challenge)
    pub polygon_hash: Vec<u8>,  // public input: commitment to G
}
```

### 4.3 Verifier side (server, in `kairotopos-verifier`)

```rust
pub struct ZkLocationVerifier {
    vk: ark_plonk::VerifyingKey,       // or a HashMap<vk_id, VerifyingKey>
}

impl ZkLocationVerifier {
    /// Verify π against the polygon and the challenge binding hash.
    pub fn verify_proof(&self, proof: &ZkProof,
                        polygon: &[GeoPoint], nonce_hash: &[u8]) -> bool;
}
```

This is **not** part of `PresenceProvider`; it is a server-side addition that
must be wired into payload verification (§6.6).

### 4.4 Configuration

Mirrors `GnssProviderConfig` (with `Default`, `validate()`, sanitized
`with_config`) from the reference provider:

| Field | Default | Meaning |
| --- | --- | --- |
| `coordinate_scale` | `1e2` (cm) | fixed-point grid resolution |
| `max_polygon_vertices` | `64` | circuit size cap; larger ⇒ pad or reject |
| `base_confidence` | `0.9` | **cap < 1.0** — witness is self-asserted |
| `vk_id` | `"zk-loc-v1"` | circuit version → verifying key |
| `prover_threads` | `1` | rayon parallelism for MSM (mobile = 1) |

### 4.5 Confidence & anti-spoof semantics

- **Proof generated** → `confidence = base_confidence` (`0.9`), `anti_spoof: None`.
- **Any failure** (missing polygon, no witness, mocked location, proof-gen error)
  → `confidence = 0.0` (fail-closed per
  [`ARCHITECTURE.md` §4](../ARCHITECTURE.md#4-error-strategy--fail-closed-rules)).
- Reuse the GNSS pre-filter so a **mocked** witness is caught before proving:
  `mock_location_detected: Some(true)` when the underlying source reports a mock.
- The proof itself is the anti-replay mechanism: because `H` (nonce binding) is
  a public input, a captured proof cannot be replayed against a different
  challenge. No new `AntiSpoofSignals` field is required.

---

## 5. Dependencies, size, performance

### 5.1 Dependencies

Workspace additions (heavy — this crate will dominate build time):

```toml
ark-ff, ark-ec, ark-bls12-381, ark-r1cs-std, ark-plonk
# optional, feature-gated:
ark-groth16
# existing workspace deps reused:
rand, serde, serde_json, kairotopos-core, kairotopos-geo
```

`kairotopos-geo` provides the *reference* `point_in_polygon` and
`haversine_m`, used in tests to cross-check the circuit against the honest
implementation, and for the planar projection helper.

### 5.2 Size & performance (order-of-magnitude; measure before shipping)

| Metric | Estimate |
| --- | --- |
| Proof size | PLONK ~400–500 B; Groth16 ~128 B |
| Proving time (mobile) | ~tens of ms at `n=8`; ~1–3 s at `n=64`; grows with `T = n-2` |
| Verifying time (server) | ~2–5 ms |
| Binary/bloat | arkworks adds large target footprint; keep behind a feature flag or isolate in this crate |

The asymmetry (expensive prove, cheap verify) is acceptable for PoP: one device
proves once per challenge; the server verifies many. Cap
`max_polygon_vertices` (default 64) so mobile proving stays bounded; polygons
larger than the cap are rejected fail-closed.

---

## 6. Limitations & security caveats

1. **Does not establish honesty of `P`.** The prover may fabricate any point
   inside `G`. ZK provides privacy + non-malleability, not truthfulness. Always
   fuse with a challenge-response modality in the `Policy`.
2. **Trusted/universal setup.** PLONK requires a universal SRS (Groth16 a
   per-circuit CRS). A compromised setup forges proofs. Document the ceremony,
   key custody, and revocation; never generate a circuit's keys ad hoc in
   production.
3. **Replay requires nonce binding.** Without `H = hash(nonce‖id‖issued_at)` as a
   public input, a captured proof is replayable. Nonce binding is mandatory, not
   optional.
4. **Polygon validity is a soundness precondition.** Self-intersecting or
   degenerate polygons break triangulation and can yield unsound membership. The
   verifier must validate "simple polygon" and reject otherwise, and both sides
   must triangulate **deterministically and identically**.
5. **Field wraparound.** A range-check failure lets a multiplication wrap `mod p`
   and forge a comparison. All coordinates and intermediates must be
   range-checked (`§3.3`); this is the most common ZK-circuit bug.
6. **Server must re-verify the proof.** The current
   [`crates/verifier/src/lib.rs`](../crates/verifier/src/lib.rs)
   (`PresencePayloadVerifier`) only checks signature, schema, freshness, and
   `decision == Accepted`; it does **not** re-verify evidence. ZK-location is
   meaningless until the server verifies `π` against `G` and `H`. This is the
   "server-side evidence re-verification" item flagged in
   [`HANDOFF.md`](../HANDOFF.md).
7. **Verification-key / circuit versioning.** `vk_id` must pin the exact circuit
   (curve, scale, max vertices, gadget version) to its `VerifyingKey`. A
   mismatched key must reject, not panic.
8. **Mock location defeats the witness.** Reuse the GNSS `is_mocked` pre-filter;
   a proof over a mocked point is a valid proof over a dishonest point.
9. **Quantization boundary.** A point within one grid unit of an edge can flip
   classification. Define on-edge policy (inside, by the §3.2 test) and document
   it as a known, bounded ambiguity.

---

## 7. Recommended MVP scope & phases

### 7.1 MVP scope (tight, shippable)

- PLONK over BLS12-381 (`ark-plonk`), universal SRS.
- Fixed-point cm grid, local planar projection, range-checked.
- Simple polygons only; `n ≤ 64`; ear-clipping triangulation off-circuit.
- Statement `∃P : inside(G,P) ∧ H = hash(nonce‖id‖issued_at)`.
- Client `kairotopos-provider-zk-location` (prover) + server `ZkLocationVerifier`.
- Nonce-bound proof in `PresenceEvidence.raw`; `vk_id` versioning.
- Tests (below) cross-check the circuit against `kairotopos-geo::point_in_polygon`.

### 7.2 Unit-test cases (named)

- `honest_proof_verifies_for_point_inside_polygon`
- `outside_point_proof_is_rejected` (prove a point outside; verify fails)
- `forged_proof_is_rejected` (tamper `proof_bytes`)
- `replay_with_different_nonce_is_rejected` (rebind nonce hash)
- `tampered_polygon_is_rejected` (change one vertex, re-verify)
- `point_on_edge_classified_inside`
- `degenerate_polygon_rejected_fail_closed`
- `self_intersecting_polygon_rejected`
- `mocked_witness_fails_closed_with_signal`
- `missing_polygon_fails_closed`
- `polygon_over_vertex_cap_rejected`
- `circuit_agrees_with_geo_point_in_polygon` (property: random points vs. reference)

### 7.3 Phase plan

| Phase | Deliverable | Gate |
| --- | --- | --- |
| **0 — spike** | ark-plonk hello-world; benchmark prove/verify at `n=8/32/64` on-device | measure proves MVP timing is acceptable |
| **1 — circuit** | fixed-point projection, range checks, in-triangle + OR circuit; deterministic triangulation | circuit passes §7.2 unit tests vs. `geo` |
| **2 — prover crate** | `kairotopos-provider-zk-location` with `ZkLocationSource`, config, tests | `cargo test` green, full gate |
| **3 — server verifier** | `ZkLocationVerifier` + wire into `PresencePayloadVerifier` evidence re-verification | server rejects forged/replayed proofs |
| **4 — hardening (later)** | Groth16 (size), larger `n`, batched/recursive verification, key ceremony doc | optional |

**Design fork to record:** ZK-location may ultimately serve better as a
*privacy transform over GNSS evidence* (a "privacy-preserving GNSS") than as a
standalone presence factor. The MVP keeps it a standalone provider so the
`*Source`/policy machinery stays uniform, but §1's honesty caveat is the reason
it must always be fused with challenge-response.
