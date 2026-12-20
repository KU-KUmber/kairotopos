# ZK-Location Provider — Design & Implementation

Zero-knowledge **geofence-membership** provider: proves that a claimed point lies
inside a public polygon **without revealing the point**. This is the last
provider on the roadmap and is now **implemented** in
[`crates/provider-zk-location`](../crates/provider-zk-location).

> **Status note / deviation.** The original design (below, "Deviations")
> recommended **PLONK** over BLS12-381 with a **universal SRS** and a
> `base_confidence` of `0.9`. The implemented crate uses **Groth16** over
> BLS12-381 (arkworks 0.6) with a **fixed-shape 64-slot circuit**, a
> **circuit-specific trusted setup**, and `base_confidence = 0.45`. The
> deviations are enumerated in §9.

Companion docs: [`ARCHITECTURE.md`](../ARCHITECTURE.md) (provider framework,
confidence model), [`docs/PROVIDERS.md`](./PROVIDERS.md) (provider reference),
[`docs/SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md) (where the
server-side verifier plugs in), [`docs/RESEARCH.md`](./RESEARCH.md) (§7 /
P0-7 flagged the PLONK→Groth16 pivot and the stale docs).

---

## 1. What is proved, and the trust model

### 1.1 The statement

For a **public** geofence polygon `G = (v₀, …, v_{n-1})` (carried in
`challenge.geo.polygon`) and a **secret** point `P = (lat, lon)`, the prover
produces a proof `π` of:

```text
∃ P : inside(G, P)  ∧  H = H(nonce ‖ challenge_id ‖ issued_at)
```

`H` is a domain-separated, length-prefixed SHA-256 hash
([`binding_hash`](../crates/provider-zk-location/src/binding.rs)) and a **public
input of the circuit**, so a captured proof cannot be replayed against a
different challenge. The verifier learns only the boolean "inside" — never `P`.

### 1.2 Trust model — the central caveat

**ZK hides the coordinate; it does not make the coordinate honest.** The prover
may invent any point inside `G` and prove membership for it. ZK-location is a
*privacy-preserving geofence-membership attestation*, **not** a presence proof
on its own — it must be fused in a `Policy` with a challenge-response modality
(QR / BLE-GATT / NFC / ultrasonic) that actually constrains physical presence.

Two consequences drive the design:

1. **Confidence is capped below `1.0`.** The witness is self-asserted, so
   `base_confidence` is capped at `MAX_BASE_CONFIDENCE = 0.45` (below the policy
   engine's default `0.5` threshold).
2. **The proof is only meaningful if the server re-verifies it.** The client can
   prove any fabricated point, so `ZkLocationVerifier` (server side) is
   mandatory, wired into `ServerVerifier`'s evidence hooks (§7).

### 1.3 Roles

| Party | Holds | Trust |
| --- | --- | --- |
| Prover (client) | secret `P`, proving key `pk` | untrusted |
| Verifier (server) | public `G`, `H`, verifying key `vk` (pinned to `vk_id`) | trusted |
| Setup authority | circuit-specific Groth16 CRS | trusted once, at ceremony time |

---

## 2. Proof system — Groth16 over BLS12-381

| Property | Value |
| --- | --- |
| System | Groth16 (SNARK) over the BLS12-381 curve |
| Crates | `ark-groth16` 0.6, `ark-bls12-381` 0.6 (`ark-snark` / `ark-serialize`) |
| `raw.scheme` | `"groth16-bls12-381"` |
| Proof size | 192 bytes compressed |
| Verification | constant-size pairing check (independent of `n`) |
| Setup | **circuit-specific** (not universal) |

The original design's `ark-plonk` is **not published on crates.io**, so the
implemented system is Groth16 — the design's own documented fallback for proof
size. Because the circuit is **fixed-shape** (§3), one key pair covers every
polygon up to 64 vertices, recovering the practical benefit the design wanted
from a universal SRS.

---

## 3. Circuit — fixed-shape, 64 triangle slots

The circuit has a **uniform shape independent of the polygon's vertex count**:

| Property | Value |
| --- | --- |
| Triangle slots | `TRIANGLE_SLOTS = 64` |
| Coordinate bits | `COORDINATE_BITS = 32` (`[0, 2^32)` grid range) |
| R1CS constraints | **660** |
| Public inputs | **386** (384 triangle-table coordinates + 2 hash limbs) |
| Witness | point `(x, y)` + secret triangle index `i` |

The prover selects **one** triangle of the deterministic triangulation in the
witness; the circuit checks membership in that triangle with exact,
wraparound-proof, bit-decomposed edge tests and binds the choice to the public
triangle table with a **64-to-1 multiplexer**. The table is padded with copies of
the last real triangle so every 6-bit index selects a real (non-degenerate,
counter-clockwise) triangle.

**Edge test without wraparound.** For a counter-clockwise triangle `(A, B, C)`:

```text
in_triangle  ⇔  cross(A,B,P) >= 0 ∧ cross(B,C,P) >= 0 ∧ cross(C,A,P) >= 0
```

Coordinates are range-checked to `[0, 2^32)`, so each cross product lies in
`(-2^65, 2^65)`. The circuit witnesses the shifted value `D = d + 2^65` and
bit-decomposes it into 66 bits; `2^66 < p`, so the decomposition is exact and
`d >= 0 ⇔ bit 65 of D = 1`. Points on an edge/vertex yield `D = 2^65` (top bit
set) and count as **inside**.

The polygon is **projected, validated, quantized and triangulated off-circuit**
in deterministic integer arithmetic ([`polygon.rs`](../crates/provider-zk-location/src/polygon.rs)):
equirectangular projection around the centroid, centimetre grid (default
`coordinate_scale = 100`), simple/non-degenerate validation (≤ 64 vertices),
and ear-clipping into `n - 2` strictly counter-clockwise triangles — the prover
and verifier derive the **same** table.

---

## 4. Trusted setup (circuit-specific)

Groth16 requires a **per-circuit trusted setup**. The crate provides:

- `ZkProver::setup(vk_id, params)` — in-process setup from the OS CSPRNG,
  discarding the toxic waste. **Development / tests / interoperability only.**
- `ZkProver::setup_with_seed(vk_id, params, seed)` — deterministic setup from a
  32-byte seed. **Tests only** (anyone with the seed can forge).
- `ZkProver::from_keys(vk_id, params, pk_bytes, vk_bytes)` — the **production
  path**: load ceremony-generated compressed keys and check that the embedded
  verifying key matches `vk_bytes` and has the fixed circuit's shape.

`ZkLocationVerifier::from_verifying_key_bytes(...)` is the server equivalent.
`vk_id` (default `"zk-loc-v1"`) pins curve, scale, vertex cap and circuit
version; the `vk_id → vk` mapping is an **operator trust boundary** (the shape
check does not cryptographically bind a `vk_id` to a specific ceremony key).

---

## 5. API

### 5.1 Witness source

```rust
pub trait ZkLocationSource: Send + Sync {
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    fn honest_location(&self) -> Result<GeoPoint>;   // private witness
    fn witness(&self) -> Result<ZkLocationWitness>;  // + is_mocked / accuracy
}

pub struct ZkLocationWitness {
    pub point: GeoPoint,
    pub is_mocked: bool,
    pub horizontal_accuracy_m: Option<f64>,
}
```

Typically a thin adapter over `GnssSource`, forwarding its `is_mocked` flag and
`horizontal_accuracy_m`.

### 5.2 Provider (prover side)

```rust
pub struct ZkLocationPresenceProvider {
    source: Arc<dyn ZkLocationSource>,
    prover: ZkProver,                 // holds pk + vk, pinned to a vk_id / params
    config: ZkLocationProviderConfig,
    now_ms: Option<u64>,
}
```

`verify` runs a fixed check order: polygon present → vertex cap → witness read →
structural sanity → `is_mocked` (reject with `mock_location_detected`) →
accuracy bound → membership pre-flight → `prove`. Legitimate rejections are
`Ok(confidence 0.0)` with `raw["rejection_reason"]`; `Err` is reserved for an
operational source/proving failure.

### 5.3 Configuration

| Field | Default | Meaning |
| --- | --- | --- |
| `coordinate_scale` | `100` (cm) | fixed-point grid resolution (must match the key) |
| `max_polygon_vertices` | `64` | circuit cap; larger ⇒ reject |
| `base_confidence` | `0.45` | **cap** — witness is self-asserted |
| `vk_id` | `"zk-loc-v1"` | circuit version → verifying key |
| `prover_threads` | `1` | MSM parallelism hint (informational) |
| `max_horizontal_accuracy_m` | `50.0` | witness pre-filter (GNSS-style) |

`validate()` rejects `base_confidence > 0.45`; `sanitized()` clamps it. The
provider's `with_config` also **aligns** `coordinate_scale`, `vk_id`, and the
vertex cap to the proving key, so a proof is never emitted for the wrong circuit.

### 5.4 Proof type

```rust
pub struct ZkProof {
    pub proof_bytes: Vec<u8>,  // 192-byte compressed Groth16 proof
    pub vk_id: String,
    pub nonce_hash: Vec<u8>,   // 32-byte challenge-binding H
    pub polygon_hash: Vec<u8>, // 32-byte commitment to the raw polygon + scale
}
```

Carried in `PresenceEvidence.raw` via `ZkProof::to_raw` /
`from_raw` (`scheme`, `proof` base64url, `vk_id`, `nonce_hash`/`polygon_hash`
hex).

### 5.5 Verifier (server side)

```rust
pub struct ZkLocationVerifier { /* vk pinned to vk_id + params */ }

impl ZkLocationVerifier {
    pub fn from_verifying_key_bytes(vk_id, params, vk_bytes) -> Result<Self>; // production
    pub fn verify_proof(&self, proof, polygon, nonce_hash) -> bool;
    pub fn verify_challenge_proof(&self, proof, challenge) -> bool;
    pub fn verify_evidence(&self, evidence, challenge) -> bool;
}
impl EvidenceVerifier for ZkLocationVerifier { /* provider_id() == "zk-location" */ }
```

The verifier **never trusts** the prover's `nonce_hash` / `polygon_hash`: it
rebuilds `H` from the challenge, re-validates / re-quantizes / re-triangulates
the polygon, and runs the pairing check against the pinned key. `ZkLocationVerifier`
lives in the provider crate (not the server crate) so the server can consume it
through the core `EvidenceVerifier` contract without a dependency cycle.

---

## 6. Confidence & anti-spoof semantics

- **Proof generated** → `confidence = base_confidence` (`0.45`, clamped to
  `MAX_BASE_CONFIDENCE`), `anti_spoof: None`, proof in `raw`.
- **`is_mocked`** → `confidence 0.0` + `mock_location_detected: Some(true)`
  (before any proving work).
- **Legitimate rejections** (missing/invalid polygon, witness outside the
  polygon or grid) → `confidence 0.0` + `raw["rejection_reason"]`.
- **Anti-replay** is the challenge-binding hash `H` as a public input, not a new
  `AntiSpoofSignals` field.

---

## 7. Server-side verification wiring

`ZkLocationVerifier` implements the core [`EvidenceVerifier`](../crates/core/src/evidence.rs)
contract (`Pass` / `Fail` / `NotApplicable`). An application injects it into the
stateful [`ServerVerifier`](../crates/verifier/src/server.rs) hook map via
`ServerVerifier::with_evidence_verifier(verifier.into_evidence_verifier())`, so
the server re-verifies the proof against the challenge it issued and re-evaluates
the policy over re-verified evidence. See
[`docs/SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md).

---

## 8. Performance (measured, debug build)

| Metric | Value |
| --- | --- |
| Proof size | 192 bytes compressed |
| Proving | ~190 ms (any polygon ≤ 64 vertices) |
| Verifying | ~75 ms |
| Constraints | 660 R1CS (constant in `n`) |

Both numbers are dominated by fixed-size MSM/pairing work, not polygon size;
release builds are substantially faster.

---

## 9. Deviations from the original design

| Design (original) | Implemented | Reason |
| --- | --- | --- |
| PLONK over BLS12-381 (`ark-plonk`) | **Groth16 over BLS12-381** (`ark-groth16`) | `ark-plonk` is not published on crates.io |
| Universal SRS (powers-of-tau) | **Circuit-specific trusted setup** | Groth16 is per-circuit; the fixed-shape circuit gives one key for all polygons ≤ 64 |
| Triangulate then OR over triangles | **Secret triangle selector + 64-to-1 multiplexer** | keeps the circuit at ~660 constraints, constant in `n` |
| `base_confidence = 0.9` | **`base_confidence = 0.45`** (`MAX_BASE_CONFIDENCE`) | self-asserted witness must not pass the default `0.5` threshold alone |
| Server verifier in `kairotopos-verifier` | `ZkLocationVerifier` in the **provider crate**, implementing core `EvidenceVerifier` | avoids a server→provider dependency cycle; injected via `ServerVerifier` hooks |

---

## 10. Security caveats

1. **Honesty of `P` is not established** (see §1.2). Always fuse with a
   challenge-response modality.
2. **Trusted setup.** A compromised Groth16 setup forges proofs. `setup` /
   `setup_with_seed` are dev-only; production must run a ceremony, persist and
   custody the keys, and load them with `from_keys` / `from_verifying_key_bytes`.
3. **Server must re-verify.** A client-side "proof generated ⇒ confidence" is
   meaningless without `ZkLocationVerifier`.
4. **Polygon validity is a soundness precondition.** Self-intersecting /
   degenerate polygons are rejected on both sides; both sides derive the
   triangle table with the same deterministic code.
5. **Field wraparound.** The 32-bit range checks + 66-bit bit-decomposition make
   the edge test exact and wraparound-proof.
6. **Groth16 proofs are malleable.** A proof can be re-randomized, so proofs do
   not identify their author and are not linkable; replay resistance comes from
   the challenge-binding hash `H` being a public input.
7. **`vk_id → vk` is an operator trust boundary.** The shape check does not bind
   a `vk_id` to a specific ceremony-generated key; the operator must load the
   correct key per `vk_id`.
8. **Mocked witnesses** are rejected before proving; a proof over a mocked point
   is still a proof over a dishonest point.
9. **Quantization boundary.** Classification happens on the integer grid; a
   point within one grid unit of an edge can flip classification. Points exactly
   on an edge or vertex are classified **inside**.

---

## 11. Verification tests

The integration tests cover the named cases from the original design: honest
proof, outside point, forged proof, replayed nonce, tampered polygon, on-edge
point, degenerate polygon, self-intersecting polygon, mocked witness, missing
polygon, vertex cap, and agreement with `kairotopos-geo::point_in_polygon`.
