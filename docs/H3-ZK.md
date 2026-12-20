# H3-based ZK membership — evaluation (P1-9)

**Status:** evaluation & recommendation · **Snapshot:** 2026-12-20 · **Author:** `researcher`
**Scope:** `docs/RESEARCH.md` P1-9, `docs/ZK-LOCATION.md`, `crates/provider-zk-location/src/*`.
**Write scope:** this file only. No code was changed and **no H3 prototype was built**:
every number for a hypothetical H3 circuit below is a design estimate and is labelled
as such. Measured numbers for the existing circuit come from the repository documents
and source (`docs/ZK-LOCATION.md` §8, `crates/provider-zk-location/src/proof.rs:12-18`).

---

## 0. Verdict (TL;DR)

**Do not replace the current 660-constraint Groth16 point-in-polygon circuit with
H3/Merkle membership now. Close P1-9 as *evaluated — deferred*, keep the current
`zk-location` implementation, and re-open only if a product trigger below fires.**

Four reasons:

1. **It is not an efficiency win.** The current circuit is already tiny: **660 R1CS
   constraints, 386 public inputs, 192-byte Groth16 proof**, one key for every
   polygon ≤ 64 vertices, ~190 ms prove / ~75 ms verify in the *debug* build
   (`docs/ZK-LOCATION.md` §3, §8). A Poseidon-Merkle H3 design needs a Merkle path of
   ~8–20 hashes: **≈2.3k–5.2k constraints (estimate, 3.5–8× current)**, a larger
   proving key, and probably 2.5–4× the proving time. Proof size stays 192 B. The
   only likely win is **verification** (public inputs drop from 386 to ~3–5), and
   that is unquantified and must be measured in release.
2. **It is not a security win — the cheap version is strictly weaker.** "Private H3
   cell + Merkle path" proves *"I know a cell that is in the committed set"*. It does
   **not** prove that the cell came from the prover's coordinates. The US patent
   application this idea comes from (US20260005865A1) explicitly has the circuit check that `c` *"is derived
   from the device's coordinates and the chosen grid system"* — that is the hard part,
   and for H3 it means putting projection/trigonometry (or IEEE-754 floating point)
   in-circuit. ZKLP spent a whole paper on that: 19.5k constraints and 0.26 s prove on
   a server-class machine. Skipping it would make the statement weaker than today's
   "∃ point P inside the polygon", not stronger.
3. **The product need is unproven.** Typical venues are a few dozen vertices; the
   existing circuit already handles ≤ 64 vertices *at constant cost*. Multi-polygon
   regions can be expressed as multiple proofs/policies today. Nothing on the roadmap
   asks for city-scale venue sets, resolution tiers, or ring-based proximity
   categories.
4. **Opportunity cost.** The remaining trust gaps are elsewhere — distance-bounded
   policy (`P1-1c`), BLE Channel Sounding (`P1-2`), attestation breadth (`P1-5`).
   H3 membership does nothing for the honesty caveat ("ZK hides the coordinate; it
   does not make the coordinate honest").

**Conditional SPIKE (2–4 days, optional):** only if a trigger fires (§4.2). If we do
it, build the **hybrid** variant — *"P is inside an H3 hexagon whose leaf is in the
committed venue set"* — not bare cell membership. Estimate ≈4.5k–6k constraints.
Treat bare membership as a measurement vehicle only, never as a shippable location
claim.

### At a glance

| | **Current (shipped)** point-in-polygon | **H3-Merkle, bare** (proposed idea) | **H3 hybrid** (P in hex + Merkle) | **ZKLP-style** (H3 geometry in-circuit) |
| --- | --- | --- | --- | --- |
| Statement | ∃ P: P ∈ polygon | ∃ c: c ∈ committed cell set | ∃ (P, c): P ∈ hex(c) ∧ c ∈ set | ∃ P: P inside H3 region/ring |
| Constraints | **660** (measured) | ≈2.3k–5.2k (est., depth 8–20) | ≈4.5k–6k (est.) | 19.5k FP32 / 25.5k FP64 (paper) |
| Public inputs | **386** (384 table coords + 2 hash limbs) | ≈3–5 (root + H limbs) | ≈4–8 | few (paper) |
| Proof size | **192 B** | 192 B | 192 B | Groth16 constant |
| Prove | ~190 ms (debug) | est. 2.5–4× current | est. 4–6× current | **0.26 s** FP32 / 0.32 s FP64 |
| Verify | ~75 ms (debug; 386-input MSM + pairings + polygon re-quantise) | est. lower (3–5-input MSM + pairings), unmeasured | similar to bare | ≈0.58 ms verify; ≈1.54 ms/peer, ≈470 peers/s |
| Region | 1 polygon, ≤ 64 vertices, 32-bit cm grid | any set of H3 cells, multi-polygon/holes, no vertex cap | same | H3 cells / rings, any resolution |
| Verifier input | polygon (≤ ~1.5 KB) + vk | signed registry root (32 B) + vk | signed registry root (+ leaf boundaries) + vk | region/ring params + vk |
| Changes trust story? | no (self-asserted witness) | no (weaker: no coordinate binding) | no (same honesty caveat, coordinate-bound) | no |
| Status | implemented & server-verified | not built | not built | research prototype (gnark, BN254) |

> **Doc note — two stale statements in `docs/RESEARCH.md` to patch (out of this
> file's write scope).** (1) §0 row 7 and §6.16 (written before the 12:37 sync) still
> say `docs/ZK-LOCATION.md` is stale on PLONK/0.9. It is **now synced**
> (`docs/ZK-LOCATION.md` §2–§4, §9): Groth16/BLS12-381, 660 constraints, 192 B,
> `base_confidence = 0.45`, circuit-specific setup. (2) §3.5 calls US20260005865A1 a
> "Google patent"; it is **not** — the applicant/inventor is Önder Leventoglu
> (CIRS); Google Patents is only the hosting site (see §5).

---

## 1. The idea: "private H3 cell + Merkle path to a committed venue set"

### 1.1 What H3 gives us

H3 is a hierarchical hexagonal discrete global grid: each hexagon has 7 children and
each pentagon 6 (5 hexagons + 1 pentagon); every resolution has **12 pentagons**
([H3 res table](https://h3geo.org/docs/core-library/restable/)). The numbers that
matter for a geofence set ([H3 res table](https://h3geo.org/docs/core-library/restable/)):

| Resolution | Avg edge | Avg hex area | Hexes per km² (avg) | ≈ cells for a 100 × 100 m venue | ≈ cells for 1 km² |
| --- | --- | --- | --- | --- | --- |
| 9 | 200.8 m | 0.105 km² | ≈ 9.5 | < 1 (too coarse) | ≈ 9.5 |
| 10 | 75.9 m | 0.0150 km² | ≈ 66 | ≈ 1 | ≈ 66 |
| 11 | 28.7 m | 0.00215 km² | ≈ 465 | ≈ 5 | ≈ 465 |
| 12 | 10.8 m | 307 m² | ≈ 3,257 | ≈ 33 | ≈ 3,257 |
| 13 | 4.1 m | 43.9 m² | ≈ 22,795 | ≈ 228 | ≈ 22,795 |

Distortion caveats (same source): at res ≥ 8 the **min/max hexagon area ratio is
≈1.99**, pentagons have ≈50 % of the average hexagon area, and cell edges at res 11
vary from ≈20 m to ≈32 m (res 12: ≈8–12 m). "Uniform resolution" therefore is not
"uniform ground distance".

### 1.2 Construction: venue → cell set → Merkle root

1. **Author the venue set offline.** Take the venue polygon(s) (and optional holes),
   choose `resolution r` and a containment mode, and produce a cell list with `h3o`
   (the `geom::ToCells` / `PolyfillConfig` API, e.g. `polygon.to_cells(PolyfillConfig::new(Resolution::…))`; `h3o` 0.11 exposes
   `geom::ContainmentMode = ContainsCentroid | ContainsBoundary | IntersectsBoundary |
   Covers`, [docs](https://docs.rs/h3o/0.11.1/h3o/geom/enum.ContainmentMode.html)).
2. **Canonicalise.** Sort cell IDs numerically, dedupe, and fix the set semantics
   (H3 version, resolution, containment mode, polygon order). The root must be
   reproducible byte-for-byte from the published venue description.
3. **Merkle tree.** `leaf = Poseidon(DOMAIN_LEAF ‖ cell_id)` and
   `node = Poseidon(DOMAIN_NODE ‖ left ‖ right)`; pad to a **fixed depth `D`** with a
   canonical dummy leaf so one circuit/key covers every venue set up to `2^D` cells.
   (Cell IDs are 64-bit; one field element each. Domain separation prevents
   leaf/node and cross-resolution/cross-venue confusion.)
4. **Publish a signed registry entry** `{venue_id, epoch, resolution, h3_version,
   containment_mode, root, tree_depth}` (compare the patent's "signed registry" and
   optional transparency log, [US20260005865A1](https://patents.google.com/patent/US20260005865A1)).
5. **Prove.** `c = latLngToCell(P, r)`; fetch the cell set (or path), build the path,
   and prove:
   `∃ (c, path): MerkleVerify(c, path, root) = 1 ∧ H = H(nonce ‖ challenge_id ‖ issued_at)`.
6. **Verify.** The verifier resolves the expected `(venue_id, epoch) → root` from its
   own registry copy, recomputes `H`, and runs the Groth16 check with public inputs
   `(root, H_lo, H_hi)` (optionally venue/epoch/resolution).

Size intuition (32-byte leaves/nodes): a res-11 venue of 465 cells is ≈15 KB of
leaves; res-12 3,257 cells ≈104 KB; res-13 22,795 cells ≈730 KB; a 1 km² res-10 set
of 66 cells is ≈2 KB. Shipping the set to the client (so it can build its own path
without telling a server which cell it is in) is cheap at normal venue resolutions.

### 1.3 The catch: bare membership vs. "cell derived from coordinates"

**Bare membership** (cheapest; what the one-line P1-9 wording describes) proves only
*"I know some cell in the committed set"*. A prover can pick **any** leaf — the
centroid of the largest cell, or a cell far from where they really are. This is the
same class of caveat as today (a prover can pick any point inside the polygon), but
it is *weaker*: today's circuit at least binds a point `P` to the polygon; bare
membership binds **no coordinate at all**. If the set is tight (the venue), the
practical honesty assumption is identical ("the witness is self-asserted"); if the
set is large (a city / ring), the claim degrades to "someone is somewhere in this
region".

**The patent-literal version** checks in-circuit that `c` *"is derived from the
device's coordinates and the chosen grid system"* ([US20260005865A1](https://patents.google.com/patent/US20260005865A1)).
For H3 that means the whole icosahedral projection / cell-index computation inside a
SNARK circuit. ZKLP notes that *"transforming a location described as latitude and
longitude to an index in a hexagonal grid system requires extensive use of
trigonometric operations"* and that they had to eliminate trig via identities and
nondeterministic programming ([ZKLP §I, §IV](https://arxiv.org/html/2404.14983v2)).
That is the expensive part (19.5k constraints with IEEE-754 floating point; a Go
`gnark` implementation) — a research project, not a P1 tweak.

**Practical options** (this is the real decision surface):

| Option | Statement | Circuit cost (est.) | Notes |
| --- | --- | --- | --- |
| **A. Bare Merkle** | ∃ c ∈ set | ≈2.3k–5.2k | Cheapest; no coordinate binding; fine only if the set is venue-sized and the honesty caveat is acceptable; matches P1-9 wording |
| **B. ZKLP-style H3 geometry** | ∃ P: P inside H3 region/ring | 19.5k (paper) | H3 in-circuit + IEEE-754 floats; needs gnark/float stack or a port; 0.26 s prove server-class |
| **C. Hybrid (recommended if any H3 work)** | ∃ (P, c): P ∈ hex(c) ∧ c ∈ set | ≈4.5k–6k | The venue registry publishes each cell's boundary in the leaf; circuit checks P ∈ hex with the current fixed-point edge-test machinery and Merkle-verifies the leaf. No H3 math in-circuit; registry is trusted for boundaries (deterministic h3o builder) |
| **D. Rectangular grid alternative** | ∃ P: P in committed geohash/quadkey cell | ≈2.5k–4k | If *in-circuit cell derivation* is wanted, a rectangular grid is simple arithmetic (floor/bit ops), no trig; loses H3's hexagons/hierarchy — consider before H3 |

Option C needs the leaf to commit to the boundary (e.g. `Poseidon(cell_id, x1..y6)` —
~4 Poseidon blocks for 7 field elements, ≈1k extra constraints), otherwise a prover
could invent a hexagon that contains P. That is why hybrid lands at ≈4.5k+.

### 1.4 Public inputs, binding and replay

- `root` **must come from the verifier's signed registry**, never from the prover.
  Bind it into the public statement; a prover-supplied root is a free pass to any
  superset set.
- Reuse the existing `H = SHA-256(DOMAIN ‖ nonce ‖ challenge_id ‖ issued_at)`
  (`binding.rs:31-45`) as the 2 public hash limbs, exactly as today. Optionally
  extend the domain with `venue_id ‖ epoch ‖ resolution ‖ root` so cross-venue /
  cross-epoch / cross-resolution replay is impossible even if the verifier forgets a
  check.
- **Resolution-downgrade attack:** a proof over a coarse cell set is valid for a
  larger area; the verifier's expected root (which encodes resolution) must be the
  one the policy requires. Never let the prover choose `r`, `ring`, or `epoch`.
- **Epochs** are registry/freshness, not per-challenge: the 60 s challenge nonce
  already handles replay. A stale root must be rejected via the expected epoch; the
  challenge (or policy) should pin `(venue_id, epoch)`.
- Optional **nullifier** (`Poseidon(secret, cell)`): enables rate limits / Sybil
  resistance, but links proofs from the same cell — a product trade-off, not needed
  for plain membership.
- The proof object would replace `polygon_hash` with `root` (+ `epoch`/`resolution`),
  keeping the `ZkProof` shape (`vk_id`, `nonce_hash`, 192-B `proof_bytes`).

### 1.5 "Offline venue set"

- **Benefit:** the verifier needs only a 32-byte root (from a cached/signed
  registry), not the polygon; proofs can be checked offline/third-party without
  re-quantising or triangulating anything. Clients can cache a venue set and build
  paths locally.
- **Costs:** a registry (signing, epochs, revocation, rollover, optional transparency
  log); set distribution and client caching; determinism pinning (H3 library version
  + resolution + containment mode); stale-root handling when a venue changes. Current
  challenges carry the polygon inline (~1 KB for 64 vertices), so there is no
  registry to run today — this is net-new operational surface.
- **Path privacy:** if a client fetches its Merkle path from a server, that server
  learns the cell. Prefer shipping the full cell set (cheap at res 11/12) or buckets
  of ≥ k cells; PIR is overkill. The SNARK proof itself hides `c` and the path.

---

## 2. Comparison with the current Groth16 point-in-polygon

### 2.1 Current baseline (observed in the repo — not estimates)

From `docs/ZK-LOCATION.md` §2, §3, §8 and the source:

| Property | Value | Source |
| --- | --- | --- |
| Proof system | Groth16 over BLS12-381 (`ark-groth16` 0.6) | `docs/ZK-LOCATION.md` §2 |
| Constraints | **660** R1CS, constant in polygon size | `circuit.rs:469` (`assert_eq!(…, 660)`) |
| Public inputs | **386** = 64 triangle slots × 6 coords + 2 hash limbs | `circuit.rs:65-68` |
| Proof size | **192 B** compressed | `docs/ZK-LOCATION.md` §2, §8 |
| Proving key | one key for all polygons with 3..=64 vertices (fixed shape) | `docs/ZK-LOCATION.md` §2–§4 |
| Witness | `(x, y)` in a 32-bit cm grid + secret triangle index (6 bits) | `circuit.rs:1-46` |
| Proving | **~190 ms** (debug build; "release substantially faster", no release/phone figures recorded) | `proof.rs:12-18`, `docs/ZK-LOCATION.md` §8 |
| Verifying | **~75 ms** (debug): 3 pairings + 386-input MSM + polygon re-validation/quantisation/triangulation | `docs/ZK-LOCATION.md` §8; `verifier.rs:139-189` |
| Binding | `H` = domain-separated SHA-256(nonce ‖ chall id ‖ issued_at); `polygon_hash` over raw f64 bits | `binding.rs:31-76` |
| Verifier wiring | `ZkLocationVerifier` implements `EvidenceVerifier`; server re-verifies; confidence 0.45 | `docs/ZK-LOCATION.md` §7; `verifier.rs:235-249` |
| Trusted setup | circuit-specific Groth16 ceremony; `vk_id → vk` operator trust boundary | `docs/ZK-LOCATION.md` §4, §10.7 |
| Region | single polygon, ≤ 64 vertices; ~1 KB in `challenge.geo.polygon` | `polygon.rs:31-48` |

Take-aways from the baseline: the **constraint count is already near the floor**
for a meaningful circuit; the **386 public inputs** are the unusual cost (a 386-point
G1 MSM per verify and a ~1 KB polygon per challenge); the **64-vertex cap** and
single-polygon shape are the only expressive limits.

### 2.2 H3-Merkle estimate (bare membership)

Assumptions (state them explicitly; re-measure in a spike):

- Poseidon over BLS12-381 `Fr`, rate 2 / `t = 3`, **≈200–300 R1CS constraints per
  hash** (Poseidon [USENIX Security 2021](https://www.usenix.org/system/files/sec21-grassi.pdf);
  Poseidon2 `t = 3` is cited at ≈240 gates per permutation; parameter/gadget choice
  moves this).
- A depth-`d` path = `d` internal hashes + 1 leaf hash = `d + 1` hashes; + ≈100–300
  constraints for public-input wiring / selectors / padding. **No H3 geometry and no
  range checks in-circuit.**
- Fixed depth `D` for all venues (one key), or a small set of depths (e.g. 8/12/16)
  with one key each — more keys/ceremonies.

| Tree depth | Max leaves | Set extent at res 11 | at res 12 | at res 13 | Hashes | **Est. constraints** |
| --- | --- | --- | --- | --- | --- | --- |
| 8 | 256 | ≈0.55 km² | ≈0.079 km² | ≈0.011 km² | 9 | ≈2.2k–2.5k |
| 12 | 4,096 | ≈8.8 km² | ≈1.26 km² | ≈0.18 km² | 13 | ≈3.1k–3.5k |
| 16 | 65,536 | ≈141 km² | ≈20 km² | ≈2.9 km² | 17 | ≈4.1k–4.5k |
| 20 | 1,048,576 | ≈2,250 km² | ≈322 km² | ≈46 km² | 21 | ≈5.1k–5.6k |

Extents are `leaves × average hex area`; real sets are irregular (distortion, holes,
pentagons), so treat them as order-of-magnitude.

Expected shifts vs. the current circuit:

- **Constraints:** ≈3.5× (depth 8) to ≈8× (depth 20) — mostly Poseidon. The proof
  stays **192 B** (Groth16, BLS12-381).
- **Public inputs:** 386 → **≈3–5** (`root`, `H_lo`, `H_hi`; optionally
  venue/epoch/resolution). This is the one structural win: verifier MSM shrinks by
  ~100×. Expect a faster verify, but **how much is unknown** because 3 pairings are
  fixed cost; measure in release before believing it (75 ms is a debug number).
- **Prove:** Groth16 proving is dominated by MSM over the proving-key query vectors,
  which scale with (constraints + public inputs). Current ≈ 660 + 386 = 1,046;
  depth-12 H3 ≈ 3.3k + ~5 → expect roughly **2.5–4× slower** (~0.5–0.7 s debug by
  extrapolation, likely tens–hundreds of ms in release on desktop; phone unknown).
  Client also builds/refreshes a Merkle tree (N Poseidon hashes for N cells — a few
  ms at 3k cells) unless cached.
- **Key size / memory:** roughly proportional; expect a several-× larger proving key
  and higher prover RAM. The current crate does not publish key sizes, so this is an
  unmeasured risk — record it in the spike plan.
- **Verifier logic:** simpler (root lookup + hash recompute + Groth16 check); no
  polygon validation, quantisation, triangulation, `polygon_hash`, or 64-vertex cap.

### 2.3 H3 hybrid estimate (the only H3 variant with a coordinate-bound statement)

Add to the bare Merkle circuit: *"P lies inside the chosen hexagon whose boundary
the leaf commits to"*. Using the current edge-test/bit-decomposition machinery, a
hexagon is 6 half-planes (or 4 triangles); the leaf absorbs `(cell_id, x1..y6)`.

- In-cell check: roughly the current triangle test × ~2 (six edges, no 64:1 table
  multiplexer) → ≈1.0k–1.5k.
- Leaf hash over 7 field elements: ≈4 Poseidon permutations → ≈1.0k.
- Merkle path depth 12: ≈3.1k; wiring ≈0.2k.
- **Total ≈4.5k–6k** (est.) → ~7–9× current constraints; proof still 192 B.
- This is the variant that keeps the current statement strength; anything less is a
  weaker claim than the shipped circuit.

### 2.4 What ZKLP's 0.26 s actually buys (and does not)

From the paper ([arXiv:2404.14983v2](https://arxiv.org/html/2404.14983v2),
[IACR ePrint 2024/1842](https://eprint.iacr.org/2024/1842),
[UCL record](https://discovery.ucl.ac.uk/id/eprint/10211442/),
[DOI 10.1109/SP61157.2025.00057](https://doi.org/10.1109/SP61157.2025.00057)):

- ZKLP makes **IEEE-754-compliant floating-point circuits** and uses **H3 hexagons**
  as the hierarchical region representation (varying granularity). It is about
  proving "inside a region / close to a cell", not about Merkle membership in a
  committed venue set. **The H3-hash/Merkle idea is a different, simpler construction**
  — the US patent application US20260005865A1 is its closer reference.
- Evaluation: FP32/Groth16 **19.5k constraints, 0.26 s proof**; FP64 **25.5k, 0.32 s**;
  proof generation stays < 1 s for Groth16; Plonk is slower (2.19–4.41 s). Verification
  cost ≈ 0.58 ms per proof; with distance computation ≈ 1.54 ms/peer → ≈ 470 peers/s.
  Measured on an **AWS `m6i.xlarge`** (3.5 GHz Xeon 8375C, 16 GB RAM), over **BN254**,
  with **gnark** + LogUp lookups. This is a **server-class, not a phone** measurement.
- Constraint count is constant regardless of resolution (their claim).
- Their own limitations section: the evaluation **does not** account for the
  cyber-physical gap — a malicious prover can falsify location; they sketch three
  mitigations in Appendix C. Exactly our caveat.

So: 0.26 s is *not* evidence that an H3 circuit is cheap on a phone, and it is not a
like-for-like number against our 190 ms **debug** build on a different curve, a
different statement, and a different codebase.

### 2.5 Apples-to-apples caveats (do not skip these)

| Difference | Current | H3 variants | ZKLP |
| --- | --- | --- | --- |
| Statement | point in polygon | cell-set membership (± point in hex) | point in H3 region / proximity |
| Curve | BLS12-381 (~128-bit) | BLS12-381 (recommended) | BN254 (lower margin) |
| Build | **debug** profile numbers only | unmeasured | release, server hardware |
| Hardware | this dev machine | unmeasured | m6i.xlarge, 4 vCPU |
| Implementation | Rust/arkworks | Rust/arkworks + Poseidon + h3o | Go/gnark |
| Set/region size | ≤ 64 vertices | up to 2^D cells | resolution-independent |

The only defensible comparison at present is **order-of-magnitude**: all three are
sub-second to prove; verification ranges from sub-millisecond (ZKLP, server hardware)
to tens of milliseconds (our debug build). The current circuit has the fewest
constraints, the most public inputs, and the simplest statement. **A release-mode,
same-machine, same-target benchmark is the first deliverable of any prototype** — not
an afterthought.

### 2.6 Where H3-Merkle could beat the current circuit

- **Public-input reduction** (386 → ~4): fewer verifier MSM points, smaller statement
  per proof; if release verification is a throughput bottleneck, this is the lever.
- **Unbounded regions**: multi-polygons, holes, > 64 vertices, whole campuses/cities;
  the current 64-vertex/32-bit-grid envelope is a real limit for some venues.
- **Compact commitments**: a 32-byte root instead of a ~1 KB polygon per challenge;
  useful for compact challenges, signed venue registries, and offline/third-party
  verification.
- **Resolution tiers** (coarse region vs. precise cell) as an explicit privacy knob;
  **ring sets** (`grid_disk` around a venue) enable proximity categories
  (inner/middle/outer/regional) — the patent's `ring_id` / `proximity_category`.
- **Ecosystem**: H3 is widely understood; `h3o` 0.11 is pure Rust
  ([docs](https://docs.rs/h3o/0.11.1/h3o/)); aligns with the ZKLP and patent-application direction.

### 2.7 Where it loses

- **No constraint or proving-time win**; likely 3.5–8× constraints and 2.5–4× prove.
- **Proving key / memory** grows roughly with constraints — a mobile concern.
- **Weaker statement** unless hybrid (C) or in-circuit H3 (B, research-grade).
- **New crypto surface**: Poseidon parameters for BLS12-381 `Fr` + a compatible
  in-circuit gadget (`ark-crypto-primitives` has a Poseidon sponge with
  `PoseidonDefaultConfig`; [`neptune`](https://docs.rs/crate/neptune/7.2.0) is an
  audited BLS12-381 Poseidon tuned for Filecoin — parameter/gadget compatibility
  must be verified, not assumed). A new circuit also means **a new trusted-setup
  ceremony** and a new `vk_id`.
- **New infrastructure**: registry, epochs, set builder, determinism pinning,
  distribution/caching, tests against JS/C/Go H3 builders.
- **Approximation**: the accepted region becomes a union of hexagons, not the exact
  polygon; boundary uncertainty is ~half a cell edge (res 11 ≈ 14 m, res 12 ≈ 5 m,
  res 13 ≈ 2 m) and cells overshoot/undershoot depending on containment mode.
- **Bare membership ignores the coordinate** — a regression in what is proved.

### 2.8 Measurement plan (if a spike is approved)

1. Release build, same machine, same target: current circuit (prove/verify, pk/vk
   sizes, peak RSS) vs. depth-8/12/16 Poseidon Merkle (bare) vs. hybrid.
2. One mid-range Android device and (if feasible) one iPhone: prove wall-clock,
   peak memory, proof bytes, verifying time. No phone numbers exist today for the
   *current* circuit either — get those first; they are useful regardless.
3. Set builder: `h3o` polygon → cells at res 10–13; measure set sizes for a 100 m ×
   100 m, 200 m × 200 m, 1 km² venue; verify cross-tool determinism (h3o vs h3-js).
4. Boundary semantics: accepted-area difference vs. the original polygon for each
   `ContainmentMode`; pick and document one (e.g. `ContainsCentroid` as today's
   "centroid policy", or `Covers` for no false rejects).
5. End-to-end: `EvidenceVerifier` plug-in, `raw` schema, server registry stub, replay
   tests (wrong root/epoch/resolution, wrong challenge), negative tests.
6. Go/no-go: e.g. **hybrid ≤ 6k constraints, phone prove ≤ 1.5 × current release
   prove, verify ≤ 0.5 × current release verify, pk ≤ 4 MB, set ≤ 150 KB at res 12**.
   (Thresholds are proposals — the lead should set them.)

---

## 3. Pros / cons

### 3.1 Privacy

- **Both** current and H3 designs hide the witness (point or cell + path) inside the
  SNARK; the verifier learns only "membership". The H3 cell itself must never leave
  the device outside the proof.
- H3 adds an explicit **granularity knob**: a res-11 cell is ~2,150 m² (≈29 m edge),
  res-12 ~307 m² (≈11 m), res-13 ~44 m² (≈4 m). Coarser = more privacy, less
  precision; the policy/venue chooses the resolution. The current polygon has no
  such built-in tier (precision is the polygon geometry + cm quantization).
- **Rings/proximity categories** (`ring_id`) would be public if revealed; the cell
  stays hidden. Combined with H3's hierarchy, one could prove membership at a coarse
  tier without revealing the fine cell — but only if the registry publishes roots
  per tier and the verifier accepts that tier.
- Proofs are unlinkable across challenges today because `H` (nonce-bound) is a public
  input and Groth16 proofs are re-randomisable (`docs/ZK-LOCATION.md` §10.6); the same
  holds for an H3 circuit. Adding a nullifier would change this — opt-in only.
- No privacy regression vs. current; no meaningful privacy gain either, except the
  resolution knob and the ability to keep the verifier's description of the region to
  a single 32-byte root.

### 3.2 Accuracy / geofence semantics

- H3 polygons are **digitised**: the accepted region is the union of selected cells.
  - `ContainsCentroid` (H3 default `polygonToCells`): cells whose centre is inside;
    overshoots **and** leaves gaps near the boundary; cheapest; adjacent polygons
    partition cleanly.
  - `ContainsBoundary`: only fully-contained cells; never overshoots, but leaves
    more of the polygon uncovered.
  - `IntersectsBoundary` / `Covers`: cover the whole polygon but overshoot and can
    assign a cell to two adjacent regions; `Covers` also handles a geometry smaller
    than one cell. (Semantics per
    [h3o `ContainmentMode`](https://docs.rs/h3o/0.11.1/h3o/geom/enum.ContainmentMode.html)
    and [H3 region docs](https://h3geo.org/docs/api/regions/).)
- There is **no mode that both guarantees "inside polygon ⇒ accepted" and "accepted
  ⇒ inside polygon"** at finite resolution. The current circuit's quantisation error
  is 1 cm; H3's is ~half a cell edge (metres). For a 10 m-accurate geofence choose
  res 12–13; for a venue-scale "are you on site" res 10–11 is fine.
- Cell areas vary ~2× (min/max) and pentagons are ≈half-size; 12 pentagons per
  resolution sit at icosahedron vertices. `gridDistance` can fail/return
  non-Euclidean hops near pentagons ([H3 traversal docs](https://h3geo.org/docs/api/traversal/)),
  so **ring sets should be built off the cell list (e.g. `grid_disk`), not assumed
  circular**; document that a "ring" is a hop count, not a radius.
- The accepted region must be published (or derivable) so users can appeal; today the
  polygon is explicit in the challenge.

### 3.3 H3 dependence

- Pin **H3 algorithm version, resolution, index type, containment mode, and builder
  code** in the registry entry; `h3o` 0.11 implements H3 v4.x. A venue root is only
  meaningful relative to that tuple.
- Index stability across H3 versions is intended but the *set* can still change with
  containment-mode or algorithm changes; treat any builder upgrade as a new epoch/root.
- Cross-language builds (h3o vs h3-js/C) must be verified bit-for-bit for the chosen
  cell list; otherwise a client using another binding builds a different path.
- `h3o` is pure Rust, WASM-friendly, no C dependency — a good fit for the client and
  the builder ([docs](https://docs.rs/h3o/0.11.1/h3o/)). It is optional today; H3
  would add a dependency only to the H3 provider/registry tooling, not to core.
- Pentagons, distortion and the "hop vs. metre" mismatch are intrinsic; they are
  manageable but must be documented rather than discovered by a customer.

### 3.4 Offline venue set

**Pros:** compact signed root; verifier and third-party auditors need no polygon;
client-side set caching; registry is the single source of truth; easy to host a
"venue list" or "region list"; ring/tier roots are just more registry entries.

**Cons:** new service + signing keys + epoch/revocation/rollover; stale-root and
availability problems for offline provers; distribution bandwidth at fine resolutions
(res 13 city sets: hundreds of KB–MB); path-fetch privacy (don't ask a server for your
path unless you accept it learns your cell); determinism discipline.

### 3.5 Statement honesty (unchanged, and must stay visible)

All variants remain **"self-asserted witness"**: ZK hides the coordinate, not its
honesty (`docs/ZK-LOCATION.md` §1.2, §10.1; ZKLP Appendix C). The 0.45 confidence cap
must stay for any H3 provider. H3 does not fix GNSS spoofing, mock locations,
device compromise or relay — it is a *privacy transform*, not an honesty mechanism.
If anything, bare membership makes the honesty caveat *more* important to state
because the proof no longer mentions a coordinate at all.

### 3.6 Engineering / operational complexity

| Work item | Bare H3 | Hybrid |
| --- | --- | --- |
| Poseidon over BLS12-381 + gadget + parameter audit | required | required |
| Merkle circuit + verifier + `vk_id` + new ceremony | required | required |
| H3 set builder + registry (signing, epochs, revocation) | required | required |
| Boundary publication per cell (leaf geometry) | — | required |
| In-cell hex test (reuse fixed-point machinery, no 64:1 table) | — | required |
| Client `h3o` path building, caching, set distribution | required | required |
| Server `EvidenceVerifier` + `raw` schema + tests | required | required |
| Estimated implementation | ~2–3 weeks | ~3–4 weeks (excl. audit) |
| New trusted setup ceremony | 1 | 1 |

### 3.7 Ecosystem / strategy

- H3 is a de-facto standard for hexagonal indexing (Uber, BigQuery/Snowflake, etc.);
  `h3o` is the Rust implementation. US20260005865A1 and ZKLP both use H3, so the
  direction is legible to partners/investors.
- A **venue registry with compact roots and resolution tiers** is a product surface
  the current per-challenge polygon cannot offer; "ring/proximity category" maps to
  the patent's proximity attestation flow and to ZKLP's P2P proximity use case.
- None of this differentiates on the trust axis (attestation, distance bounds,
  server-side enforcement) — which is where the remaining roadmap risk is.

---

## 4. Recommendation

### 4.1 Decision

1. **Keep the current `zk-location` (660-constraint Groth16 point-in-polygon) as the
   implementation.** It is cheaper, exact at cm scale, already server-verified, and
   its 64-vertex limit covers normal venues.
2. **Close P1-9 as "evaluated — deferred".** Do not schedule a replacement circuit.
3. **Do not ship bare cell membership as a location proof.** If H3 work ever ships,
   it must be the hybrid (or a ZKLP-style in-circuit derivation), with the same 0.45
   confidence cap and the same honesty caveat in the docs.
4. **Re-open only on a trigger** (§4.2), with a time-boxed spike (§4.3).

### 4.2 Triggers that would change this recommendation

- A customer/regulatory need for **regions larger or more complex than a 64-vertex
  single polygon** (multi-polygon campus, city district, holes), where splitting into
  multiple proofs/policies is unacceptable.
- A **venue registry / third-party or offline verification** requirement (Octet-style
  "anyone can verify offline", signed venue lists, cross-operator venue sharing).
- A product feature for **proximity tiers / rings** ("near", "at", "in region"),
  or **resolution-tiered privacy** (prove city, then park, then venue).
- Measured **verification cost** of the current 386 public inputs becomes a
  bottleneck in release/production (first measure it — 75 ms is debug).
- A decisive move by ZKLP / H3-style proofs in the market or by a partner.

### 4.3 If we spike (2–4 days)

- Build in a scratch branch **only**: `h3o` set builder (res 11/12) → Poseidon-Merkle
  tree (depth 8/12/16) → Groth16 circuit with public inputs `(root, H_lo, H_hi)` →
  `EvidenceVerifier` stub; **plus** the hybrid in-cell variant. Reuse `binding.rs`,
  `proof.rs` patterns, the `ZkProof` shape and `zkloc` error handling.
- Deliverable: the measurement table in §2.8, a re-estimate of constraints/keys, and
  a go/no-go against thresholds the lead sets. **No production code, no registry
  service, no ceremony.**
- Explicit non-goal: replacing the current provider in this milestone.

### 4.4 Cheaper alternatives to try first

- **H3 off-circuit only (no crypto change).** Use `h3o` for venue authoring, indexing
  and lookup; convert the venue's H3 cells into a small polygon (or keep the polygon
  as the proof region) for the existing circuit. Gets the operations/registry feel
  without a new circuit, ceremony or Poseidon.
- **Multiple proofs / multi-polygon policy** for complex venues: one polygon per
  proof, combined by the policy engine; no new cryptography.
- **Nested polygons** for proximity tiers: `Rule::Any` / weighted policies over
  "site boundary" and "vicinity" polygons with the current circuit.
- **Rectangular-grid (geohash/quadkey) variant** if in-circuit cell derivation is
  ever required: the mapping is floor/bit arithmetic, no trig, much cheaper than H3.
  Consider this before committing to H3 geometry.
- **Measure current release/phone numbers first.** They are missing from the repo and
  are needed to judge any alternative — do this regardless of the H3 decision.

### 4.5 What an H3 design would give Kairotopos (for the record)

**Would give:**

- A **compact, signed venue commitment** (32-byte root) — shareable, cacheable,
  offline-verifiable; no polygon in every challenge.
- **Unbounded region expressiveness** (multi-polygon, holes, > 64 vertices,
  city-scale sets).
- **Resolution tiers** and **ring/proximity categories** as first-class product
  concepts (privacy/precision trade-off made explicit).
- **Fewer public inputs** → potentially much faster verification and smaller
  verifier state (to be measured).
- Alignment with the ZKLP / US20260005865A1 direction and the H3 ecosystem.

**Would not give:**

- Better constraint count, proof size (still 192 B), or proving time — likely worse.
- Any improvement to spoof/honesty resistance (still self-asserted witness, still
  needs attestation + distance bounding + server re-verification).
- A phone-speed guarantee (ZKLP's 0.26 s is server-class; no phone numbers exist for
  either design).
- A drop-in replacement: new circuit, new Poseidon parameters, new ceremony, new
  registry, new docs/tests.

### 4.6 Open questions for the lead

1. Is there a concrete product need for venue sets / rings / > 64-vertex regions in
   the next 1–2 releases? (If no: close P1-9, revisit quarterly.)
2. Which accuracy does a venue need — res 11 (≈29 m edge), 12 (≈11 m), 13 (≈4 m)?
   That decides set size, depth and cost.
3. Who would run the venue registry (signing keys, epochs, revocation), and does the
   verifier accept a signed-root model or only inline polygons?
4. What are the target prove/verify budgets on a mid-range phone (and is there a
   current release/phone baseline to compare against)?
5. Would a "proximity category" claim (ring, not cell) be acceptable to product —
   and is its privacy leakage (category public) acceptable?

---

## 5. Sources

**ZKLP (H3 + floating point, the "ZKLP-style" reference)**
- Paper: *Zero-Knowledge Location Privacy via Accurate Floating-Point SNARKs* —
  [arXiv:2404.14983v2 HTML](https://arxiv.org/html/2404.14983v2) ·
  [IACR ePrint 2024/1842](https://eprint.iacr.org/2024/1842) ·
  [UCL accepted version](https://discovery.ucl.ac.uk/id/eprint/10211442/) ·
  [DOI 10.1109/SP61157.2025.00057](https://doi.org/10.1109/SP61157.2025.00057)
  (IEEE S&P 2025, pp. 3440–3459).
- Press summary: [TUM / EurekAlert, May 2025](https://www.eurekalert.org/news-releases/1084016).
- Key facts used: H3 hierarchical hexagons; IEEE-754 floating-point circuits; H3
  index derivation needs trigonometry (§I, §IV); evaluation FP32/Groth16 19.5k
  constraints, 0.26 s prove, 0.32 s FP64; ≈0.58 ms verify, ≈1.54 ms/peer, ≈470 peers/s;
  AWS `m6i.xlarge`; BN254; gnark + LogUp; limitations re: cyber-physical gap.

**US patent application US20260005865A1 (grid-ring ZK membership — the direct
reference for the Merkle idea)**
- [US20260005865A1 — "Privacy-preserving location verification system and method"](https://patents.google.com/patent/US20260005865A1)
  (published 2026-01-01, filed 2025-09-03, pending; applicant/inventor **Önder
  Leventoglu**, CIRS, per [Patents-Review](https://www.patents-review.com/a/20260005865-privacy-preserving-location-verification-system-method.html)
  — **not** a Google patent; Google Patents is only the hosting site. This is a
  **patent application, not a product**).
- Relevant text: grid index (hexagonal H3 or rectangular geohash) → rings as distance
  bands → `Root_r` Merkle root over sorted cell IDs with domain separation → device's
  private cell `c` + Merkle path `π` → SNARK with public inputs `(Root_r, venue_id,
  epoch)` and private witness `(c, π)`, verifying `VerifyMerklePath(c, π, Root_r)` and
  that **`c` is derived from the device's coordinates and the chosen grid system**;
  signed venue registry, optional transparency log; ring/proximity categories.
  Claims are pending; treat as a design reference, not an endorsement.

**H3 / `h3o`**
- [H3 resolution table — cell counts, areas, edge lengths, pentagons/distortion](https://h3geo.org/docs/core-library/restable/).
- [H3 region functions — `polygonToCells` (centroid), experimental containment modes, `cellsToMultiPolygon`](https://h3geo.org/docs/api/regions/).
- [H3 grid traversal — `gridDistance` limitations, `gridDisk`](https://h3geo.org/docs/api/traversal/).
- [`h3o` 0.11 docs](https://docs.rs/h3o/0.11.1/h3o/) ·
  [`h3o::geom::ContainmentMode`](https://docs.rs/h3o/0.11.1/h3o/geom/enum.ContainmentMode.html) ·
  [crates.io](https://crates.io/crates/h3o).

**Hashing / proof-system building blocks**
- Poseidon: [Grassi et al., USENIX Security 2021](https://www.usenix.org/system/files/sec21-grassi.pdf).
- Rust Poseidon on BLS12-381: [`ark-crypto-primitives` Poseidon sponge](https://docs.rs/ark-crypto-primitives/0.5.0) ·
  [`neptune` 7.2 (audited, BLS12-381, Filecoin-tuned)](https://docs.rs/crate/neptune/7.2.0) ·
  [GitHub](https://github.com/lurk-lab/neptune). Parameter/gadget compatibility must
  be checked; not assumed.
- `ark-groth16` 0.6: [crates.io](https://crates.io/crates/ark-groth16).

**Kairotopos baseline (current implementation)**
- [`docs/ZK-LOCATION.md`](./ZK-LOCATION.md) — §2 Groth16/192 B, §3 660 constraints/386
  public inputs, §4 trusted setup, §7 server wiring, §8 measured debug timings,
  §10 caveats.
- [`crates/provider-zk-location/src/circuit.rs`](../crates/provider-zk-location/src/circuit.rs) —
  public inputs / 660-constraint assertion / edge-test construction.
- [`crates/provider-zk-location/src/proof.rs`](../crates/provider-zk-location/src/proof.rs) —
  proof type, key handling, prove path, 192-B/660 numbers in module docs.
- [`crates/provider-zk-location/src/verifier.rs`](../crates/provider-zk-location/src/verifier.rs) —
  server re-validation of polygon/table/proof.
- [`crates/provider-zk-location/src/binding.rs`](../crates/provider-zk-location/src/binding.rs) —
  challenge binding hash + polygon commitment.
- [`crates/provider-zk-location/src/provider.rs`](../crates/provider-zk-location/src/provider.rs) —
  `MAX_BASE_CONFIDENCE = 0.45`, pre-flight, mocked-witness rejection.
- [`docs/RESEARCH.md`](./RESEARCH.md) — §3.5 ZKLP/patent, §6.16, §7 P1-9.
- [`docs/SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md) — `EvidenceVerifier`
  wiring a new H3 verifier would plug into.
