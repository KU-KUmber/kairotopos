//! The fixed-shape R1CS circuit for geofence membership.
//!
//! # Statement
//!
//! Public inputs: the padded triangle table `T` (64 slots × 6 coordinates, all
//! 32-bit integers) and the two 128-bit limbs of the challenge binding hash
//! `H`. Secret witness: a point `P = (x, y)` and a triangle index `i`.
//!
//! The circuit is satisfied iff
//!
//! ```text
//! 0 <= x, y < 2^32   ∧   0 <= i < 64   ∧   P ∈ triangle_i(T)
//! ```
//!
//! where `triangle_i` is selected from the public table by the secret index
//! bits. Because the table is the deterministic triangulation of the polygon
//! and is a public input, this is exactly "`P` lies inside the polygon".
//!
//! # Why a secret selector?
//!
//! Proving membership by OR-ing over all `n - 2` triangles needs a separate
//! range check per triangle (tens of thousands of constraints). Letting the
//! prover *choose* one triangle in the witness and proving membership in that
//! one costs a single triangle check plus a 64-to-1 multiplexer over the
//! public table: **~660 constraints in total**, independent of `n`. The table
//! is padded with copies of the last real triangle so every 6-bit index selects a
//! real (non-degenerate, counter-clockwise) triangle, and the fixed table
//! shape means one verifying key covers every polygon up to 64 vertices.
//!
//! # Edge test without wraparound
//!
//! For a counter-clockwise triangle `(A, B, C)` and point `P`,
//!
//! ```text
//! in_triangle  ⇔  cross(A,B,P) >= 0 ∧ cross(B,C,P) >= 0 ∧ cross(C,A,P) >= 0
//! ```
//!
//! where `cross(O,U,V) = (U.x-O.x)(V.y-O.y) - (U.y-O.y)(V.x-O.x)`. All
//! coordinates are range-checked to `[0, 2^32)`, so each cross product `d`
//! lies in `(-2^65, 2^65)`. The circuit witnesses the shifted value
//! `D = d + 2^65 ∈ (0, 2^66)` and bit-decomposes it into 66 boolean bits. Since
//! `2^66 < p` (BLS12-381 scalar field), the decomposition is exact, `D` cannot
//! wrap modulo `p`, and `d >= 0 ⇔ D >= 2^65 ⇔ bit 65 of D is 1`. Enforcing
//! `bit 65 = 1` on all three edges is therefore an exact, wraparound-proof
//! "inside or on the boundary" test. Points on edges/vertices count as inside
//! (the zero cross product yields `D = 2^65` whose top bit is 1).

use ark_bls12_381::Fr;
use ark_ff::{Field, One, PrimeField, Zero};
use ark_relations::gr1cs::{
    ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, Result as R1csResult,
    SynthesisError, Variable,
};
use ark_relations::lc;

use crate::polygon::{PolygonError, QuantizedPolygon, COORDINATE_BITS, TRIANGLE_SLOTS};

/// Number of bits in a shifted cross product (`2 * 32 + 2 = 66`).
pub(crate) const CROSS_BITS: usize = 2 * COORDINATE_BITS as usize + 2;

/// Number of bits in the triangle selector (`log2(64) = 6`).
pub(crate) const INDEX_BITS: usize = 6;

/// Number of public inputs: `64 slots × 6 coordinates + 2 hash limbs`.
pub const PUBLIC_INPUT_COUNT: usize = TRIANGLE_SLOTS * 6 + 2;

const _: () = assert!(TRIANGLE_SLOTS == 1 << INDEX_BITS);
const _: () = assert!(PUBLIC_INPUT_COUNT == 386);

/// The public statement of one proof: the padded triangle table and the
/// challenge binding hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PublicInputs {
    /// Triangle table in canonical order: `[ax, ay, bx, by, cx, cy]` per slot.
    pub table: [[u32; 6]; TRIANGLE_SLOTS],
    /// `H(nonce ‖ challenge_id ‖ issued_at)` (32 bytes).
    pub nonce_hash: [u8; 32],
}

impl PublicInputs {
    /// Build the public statement from a quantized polygon's triangulation.
    pub(crate) fn from_quantized_polygon(
        polygon: &QuantizedPolygon,
        nonce_hash: &[u8; 32],
    ) -> Result<Self, PolygonError> {
        Ok(Self {
            table: polygon.padded_triangle_table()?,
            nonce_hash: *nonce_hash,
        })
    }

    /// Placeholder statement used while generating the verifying key. Only the
    /// *shape* of the circuit matters during setup; public values are not read.
    pub(crate) fn dummy() -> Self {
        let mut table = [[0_u32; 6]; TRIANGLE_SLOTS];
        // A valid counter-clockwise reference triangle.
        table.fill([0, 0, 100, 0, 0, 100]);
        Self {
            table,
            nonce_hash: [0_u8; 32],
        }
    }

    /// The public inputs in the exact order the circuit allocates them:
    /// table coordinates (slot-major, `ax, ay, bx, by, cx, cy`), then the
    /// little-endian 128-bit limbs `h_lo`, `h_hi` of the binding hash.
    pub(crate) fn to_field_elements(&self) -> Vec<Fr> {
        let mut inputs = Vec::with_capacity(PUBLIC_INPUT_COUNT);
        for slot in &self.table {
            for &coord in slot {
                inputs.push(Fr::from(u64::from(coord)));
            }
        }
        let (h_lo, h_hi) = hash_limbs(&self.nonce_hash);
        inputs.push(h_lo);
        inputs.push(h_hi);
        inputs
    }
}

/// The prover's secret witness: the quantized point and the triangle slot it
/// was found in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CircuitWitness {
    pub x: u32,
    pub y: u32,
    pub triangle_index: usize,
}

/// The R1CS circuit. `witness: None` is used for key generation (setup);
/// `witness: Some(..)` is used for proving.
#[derive(Debug, Clone)]
pub(crate) struct ZkLocationCircuit {
    pub public: PublicInputs,
    pub witness: Option<CircuitWitness>,
}

/// Split the 32-byte binding hash into two 128-bit little-endian limbs.
fn hash_limbs(hash: &[u8; 32]) -> (Fr, Fr) {
    (
        Fr::from_le_bytes_mod_order(&hash[..16]),
        Fr::from_le_bytes_mod_order(&hash[16..]),
    )
}

/// `2^65`, the shift that makes every cross product non-negative.
fn shift_constant() -> Fr {
    Fr::from(2_u64).pow([(2 * COORDINATE_BITS + 1) as u64])
}

fn fr_u32(value: u32) -> Fr {
    Fr::from(u64::from(value))
}

fn alloc_witness(cs: &ConstraintSystemRef<Fr>, value: Option<Fr>) -> R1csResult<Variable> {
    cs.new_witness_variable(|| value.ok_or(SynthesisError::AssignmentMissing))
}

/// Enforce `v ∈ {0, 1}` (`v * v = v`).
fn boolean(cs: &ConstraintSystemRef<Fr>, v: Variable) -> R1csResult<()> {
    cs.enforce_r1cs_constraint(|| lc!() + v, || lc!() + v, || lc!() + v)
}

/// Enforce `v = constant`.
fn enforce_constant(cs: &ConstraintSystemRef<Fr>, v: Variable, constant: Fr) -> R1csResult<()> {
    cs.enforce_r1cs_constraint(
        || lc!() + v,
        || lc!() + Variable::One,
        || lc![(constant, Variable::One)],
    )
}

/// Allocate `bits` boolean witness bits for `value` and return both the bit
/// variables and the linear combination `Σ 2^j · bit_j`.
///
/// With `value = None` (setup) the witness closures are never evaluated.
fn alloc_bit_decomposition(
    cs: &ConstraintSystemRef<Fr>,
    value: Option<u128>,
    bits: usize,
) -> R1csResult<(Vec<Variable>, LinearCombination<Fr>)> {
    let mut vars = Vec::with_capacity(bits);
    let mut lc_bits = LinearCombination::new();
    let mut weight = Fr::one();
    for j in 0..bits {
        let bit_value = value.map(|v| ((v >> j) & 1) == 1);
        let var = alloc_witness(
            cs,
            bit_value.map(|b| if b { Fr::one() } else { Fr::zero() }),
        )?;
        boolean(cs, var)?;
        lc_bits += (weight, var);
        vars.push(var);
        weight += weight;
    }
    Ok((vars, lc_bits))
}

/// One 2-to-1 multiplexer step: `out = x0 + bit · (x1 - x0)`.
fn select(
    cs: &ConstraintSystemRef<Fr>,
    bit: (Variable, Option<bool>),
    x0: (Variable, Option<Fr>),
    x1: (Variable, Option<Fr>),
) -> R1csResult<(Variable, Option<Fr>)> {
    let (bit_var, bit_value) = bit;
    let (x0_var, x0_value) = x0;
    let (x1_var, x1_value) = x1;
    let out_value = match (bit_value, x0_value, x1_value) {
        (Some(b), Some(a), Some(c)) => Some(if b { c } else { a }),
        _ => None,
    };
    let out = alloc_witness(cs, out_value)?;
    cs.enforce_r1cs_constraint(
        || lc!() + x1_var - x0_var,
        || lc!() + bit_var,
        || lc!() + out - x0_var,
    )?;
    Ok((out, out_value))
}

impl ConstraintSynthesizer<Fr> for ZkLocationCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> R1csResult<()> {
        let witness = self.witness;
        let table = self.public.table;
        let shift = shift_constant();

        // ------------------------------------------------------------------
        // 1. Public inputs, in canonical order (table, then H limbs).
        // ------------------------------------------------------------------
        let mut public_vars = Vec::with_capacity(PUBLIC_INPUT_COUNT);
        for slot in &table {
            for &coord in slot {
                public_vars.push(cs.new_input_variable(|| Ok(fr_u32(coord)))?);
            }
        }
        let (h_lo, h_hi) = hash_limbs(&self.public.nonce_hash);
        let h_lo_var = cs.new_input_variable(|| Ok(h_lo))?;
        let h_hi_var = cs.new_input_variable(|| Ok(h_hi))?;

        // Make the challenge hash participate in the QAP. An input that never
        // occurs in a constraint would not be bound by the Groth16 verification
        // equation. Both limbs are squared with a witness `h^2` (one fixed
        // coefficient-1 constraint each), which forces them into the matrices
        // without baking the (statement-dependent) hash value into any
        // constraint coefficient — the circuit's shape must be identical for
        // every statement so one key pair serves all challenges.
        for (limb_var, limb) in [(h_lo_var, h_lo), (h_hi_var, h_hi)] {
            let square = alloc_witness(&cs, Some(limb * limb))?;
            cs.enforce_r1cs_constraint(
                || lc!() + limb_var,
                || lc!() + limb_var,
                || lc!() + square,
            )?;
        }

        // ------------------------------------------------------------------
        // 2. Secret triangle selector bits.
        // ------------------------------------------------------------------
        let index = witness.map_or(0, |w| w.triangle_index);
        let mut index_bits: Vec<(Variable, Option<bool>)> = Vec::with_capacity(INDEX_BITS);
        for level in 0..INDEX_BITS {
            let bit = ((index >> level) & 1) == 1;
            let value = witness.map(|_| if bit { Fr::one() } else { Fr::zero() });
            let var = alloc_witness(&cs, value)?;
            boolean(&cs, var)?;
            index_bits.push((var, witness.map(|_| bit)));
        }

        // ------------------------------------------------------------------
        // 3. 64-to-1 multiplexer over the public triangle table (per coord).
        // ------------------------------------------------------------------
        let mut selected: Vec<(Variable, Option<Fr>)> = Vec::with_capacity(6);
        for coord_idx in 0..6 {
            let mut layer: Vec<(Variable, Option<Fr>)> = (0..TRIANGLE_SLOTS)
                .map(|slot| {
                    (
                        public_vars[slot * 6 + coord_idx],
                        witness.map(|_| fr_u32(table[slot][coord_idx])),
                    )
                })
                .collect();
            for &bit in &index_bits {
                let mut next = Vec::with_capacity(layer.len() / 2);
                let mut iter = layer.into_iter();
                while let (Some(x0), Some(x1)) = (iter.next(), iter.next()) {
                    next.push(select(&cs, bit, x0, x1)?);
                }
                layer = next;
            }
            // 64 -> 32 -> 16 -> 8 -> 4 -> 2 -> 1
            selected.push(layer[0]);
        }

        // ------------------------------------------------------------------
        // 4. Secret point: two 32-bit range-checked coordinates.
        // ------------------------------------------------------------------
        let (_, px_lc) = alloc_bit_decomposition(
            &cs,
            witness.map(|w| u128::from(w.x)),
            COORDINATE_BITS as usize,
        )?;
        let (_, py_lc) = alloc_bit_decomposition(
            &cs,
            witness.map(|w| u128::from(w.y)),
            COORDINATE_BITS as usize,
        )?;

        let selected_triangle = witness.map(|w| table[w.triangle_index]);

        // ------------------------------------------------------------------
        // 5. For each edge of the selected triangle: d = cross(A, B, P) >= 0.
        // ------------------------------------------------------------------
        for (a, b) in [(0_usize, 1_usize), (1, 2), (2, 0)] {
            let ax = selected[2 * a];
            let ay = selected[2 * a + 1];
            let bx = selected[2 * b];
            let by = selected[2 * b + 1];

            // Witness values (only when proving).
            // t1 = (Bx - Ax)(Py - Ay), t2 = (By - Ay)(Px - Ax), d = t1 - t2.
            let (t1_value, t2_value, d_shifted) = match (witness, selected_triangle) {
                (Some(w), Some(tri)) => {
                    let (ax_i, ay_i, bx_i, by_i) =
                        (tri[2 * a], tri[2 * a + 1], tri[2 * b], tri[2 * b + 1]);
                    let px_i = i128::from(w.x);
                    let py_i = i128::from(w.y);
                    let t1_i = (i128::from(bx_i) - i128::from(ax_i)) * (py_i - i128::from(ay_i));
                    let t2_i = (i128::from(by_i) - i128::from(ay_i)) * (px_i - i128::from(ax_i));
                    let d_i = t1_i - t2_i;
                    let shifted = d_i + (1_i128 << (2 * COORDINATE_BITS + 1));
                    if !(0..(1_i128 << CROSS_BITS)).contains(&shifted) {
                        return Err(SynthesisError::Unsatisfiable);
                    }
                    let ax_f = fr_u32(ax_i);
                    let ay_f = fr_u32(ay_i);
                    let bx_f = fr_u32(bx_i);
                    let by_f = fr_u32(by_i);
                    let px_f = fr_u32(w.x);
                    let py_f = fr_u32(w.y);
                    let t1_f = (bx_f - ax_f) * (py_f - ay_f);
                    let t2_f = (by_f - ay_f) * (px_f - ax_f);
                    (Some(t1_f), Some(t2_f), Some(shifted.unsigned_abs()))
                }
                _ => (None, None, None),
            };

            let t1_var = alloc_witness(&cs, t1_value)?;
            let t2_var = alloc_witness(&cs, t2_value)?;

            // (Bx - Ax) · (Py - Ay) = t1
            cs.enforce_r1cs_constraint(
                || lc!() + bx.0 - ax.0,
                || py_lc.clone() - ay.0,
                || lc!() + t1_var,
            )?;
            // (By - Ay) · (Px - Ax) = t2
            cs.enforce_r1cs_constraint(
                || lc!() + by.0 - ay.0,
                || px_lc.clone() - ax.0,
                || lc!() + t2_var,
            )?;

            // D = t1 - t2 + 2^65, decomposed into 66 boolean bits.
            let (d_bits, d_bits_lc) = alloc_bit_decomposition(&cs, d_shifted, CROSS_BITS)?;
            cs.enforce_r1cs_constraint(
                || d_bits_lc.clone(),
                || lc!() + Variable::One,
                || lc!() + t1_var - t2_var + (shift, Variable::One),
            )?;

            // D ∈ (0, 2^66); d >= 0  ⇔  D >= 2^65  ⇔  bit 65 is 1.
            enforce_constant(&cs, d_bits[CROSS_BITS - 1], Fr::one())?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::polygon::{point_in_triangle, quantize_polygon};
    use ark_relations::gr1cs::{ConstraintSystem, OptimizationGoal, SynthesisMode};
    use kairotopos_core::types::GeoPoint;

    fn square() -> Vec<GeoPoint> {
        vec![
            GeoPoint {
                latitude: 55.7500,
                longitude: 37.6100,
            },
            GeoPoint {
                latitude: 55.7500,
                longitude: 37.6200,
            },
            GeoPoint {
                latitude: 55.7600,
                longitude: 37.6200,
            },
            GeoPoint {
                latitude: 55.7600,
                longitude: 37.6100,
            },
        ]
    }

    fn synthesize(
        public: PublicInputs,
        witness: Option<CircuitWitness>,
        mode: SynthesisMode,
    ) -> ConstraintSystemRef<Fr> {
        let cs = ConstraintSystem::<Fr>::new_ref();
        cs.set_optimization_goal(OptimizationGoal::Constraints);
        cs.set_mode(mode);
        ZkLocationCircuit { public, witness }
            .generate_constraints(cs.clone())
            .expect("synthesis");
        cs.finalize();
        cs
    }

    type SparseMatrix = Vec<Vec<(Fr, usize)>>;
    type Matrices = std::collections::BTreeMap<String, Vec<SparseMatrix>>;

    fn normalize(matrices: &mut Matrices) {
        for predicate in matrices.values_mut() {
            for matrix in predicate.iter_mut() {
                for row in matrix.iter_mut() {
                    row.sort_by_key(|(_, variable)| *variable);
                }
            }
        }
    }

    /// Regression test for the setup/prove constraint-system mismatch class:
    /// the circuit's coefficients must not depend on statement-dependent
    /// values (a dummy hash must produce the same matrices as a real one).
    #[test]
    fn setup_and_prove_constraint_systems_are_identical_and_satisfied() {
        let polygon = square();
        let hash = [7_u8; 32];
        let quantized = quantize_polygon(&polygon, 100, 64).expect("quantize");
        let public = PublicInputs::from_quantized_polygon(&quantized, &hash).expect("public");
        let inputs = public.to_field_elements();
        assert_eq!(inputs.len(), PUBLIC_INPUT_COUNT);

        let point = GeoPoint {
            latitude: 55.7550,
            longitude: 37.6150,
        };
        let grid = quantized.quantize(&point).expect("grid");
        let index = quantized
            .triangles
            .iter()
            .position(|tri| point_in_triangle(grid, tri[0], tri[1], tri[2]))
            .expect("point must be inside a triangle");
        let witness = CircuitWitness {
            x: u32::try_from(grid.x).unwrap(),
            y: u32::try_from(grid.y).unwrap(),
            triangle_index: index,
        };

        let prove_mode = SynthesisMode::Prove {
            construct_matrices: true,
            generate_lc_assignments: false,
        };
        let cs_prove = synthesize(public.clone(), Some(witness), prove_mode);
        assert_eq!(cs_prove.num_constraints(), 660, "circuit size is fixed");
        let instances = cs_prove.instance_assignment().expect("instance assignment");
        assert_eq!(instances.len(), PUBLIC_INPUT_COUNT + 1);
        assert_eq!(
            &instances[1..],
            inputs.as_slice(),
            "instance order must match PublicInputs::to_field_elements"
        );
        assert!(cs_prove.is_satisfied().expect("satisfaction check"));

        // Setup-mode synthesis (dummy statement, no witness) must produce the
        // exact same matrices; otherwise the proving key would not match.
        let cs_setup = synthesize(PublicInputs::dummy(), None, SynthesisMode::Setup);
        assert_eq!(cs_setup.num_constraints(), cs_prove.num_constraints());
        let mut setup_matrices = cs_setup.to_matrices().expect("setup matrices");
        let mut prove_matrices = cs_prove.to_matrices().expect("prove matrices");
        normalize(&mut setup_matrices);
        normalize(&mut prove_matrices);
        assert_eq!(
            setup_matrices, prove_matrices,
            "setup and prove constraint systems must be identical"
        );
    }
}
