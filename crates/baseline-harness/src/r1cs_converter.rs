//! Public fixed-instance M61 circuits, lowered to Goldilocks R1CS without field wrap.
//! A proof discloses the intermediate wires and discharges the pinned SuperNeo reduction.
//! Neither succinct nor hiding. No chain or proof-acceptance authority.

use anyhow::{bail, ensure, Context, Result};
use bincode::Options;
use devirgo::{FieldElement, GateType, LayeredCircuit, GKRVerifier};
use neo_ajtai::{setup, AjtaiSModule, Commitment};
use neo_ccs::{check_ccs_rowwise_zero, traits::SModuleHomomorphism, CcsClaim, CcsMatrix,
    CcsStructure, CcsWitness, CeClaim, CscMat, Mat, SparsePoly, Term};
use neo_math::{D, F, K};
use neo_params::NeoParams;
use neo_reductions::{api::{compute_y_from_Z_and_r, prove_simple, verify, FoldingMode, PiCcsProof},
    common::{compute_y_zcol_from_witness_digits, project_x_from_public_inputs}};
use neo_transcript::{Poseidon2Transcript, Transcript};
use p3_field::PrimeCharacteristicRing;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use std::sync::Arc;

// Nonnegative balanced base-2 coefficients represent 0..2^D-1 at this pin (D=54).
pub const MAX_WIRE: u64 = (1 << D) - 1;
const DOMAIN: &[u8] = b"latticebridge/public-m61-nightstream/v1";

/// Validate the public prefix before allocating CCS matrices or commitment parameters.
pub fn admit_inputs(inputs: &[FieldElement]) -> Result<()> {
    for (i, v) in inputs.iter().enumerate() {
        ensure!(v.img == 0 && v.real <= MAX_WIRE,
            "public input {i}: ({}, {}) outside nonnegative 54-bit base-field lane", v.real, v.img);
    }
    Ok(())
}

pub struct PublicR1cs {
    ccs: CcsStructure<F>,
    x: Vec<F>,
    w: Vec<F>,
}

pub struct BenchSetup {
    params: NeoParams,
    key: AjtaiSModule,
}

/// Build `[1, ordered public inputs, real non-input gate values]`. Dummy and padded
/// wires denote the integer zero, never a free variable. Every real output has a zero row.
pub fn public_r1cs(circuit: &LayeredCircuit, inputs: &[FieldElement]) -> Result<PublicR1cs> {
    admit_inputs(inputs)?;
    GKRVerifier::validate_statement(circuit, inputs)?;
    let mut z = vec![1];
    z.extend(inputs.iter().map(|v| v.real));
    let n_public = z.len();
    let mut prev: Vec<_> = circuit.layers[0].gates.iter().map(|g| {
        (g.gate_type == GateType::Input).then(|| 1 + g.u)
    }).collect();
    let mut mats = [Vec::new(), Vec::new(), Vec::new()];
    let mut row = 0;
    for (layer, gates) in circuit.layers.iter().enumerate().skip(1) {
        let mut next = Vec::with_capacity(gates.gates.len());
        for (idx, g) in gates.gates.iter().enumerate() {
            let col = |i: usize| prev.get(i).copied().flatten();
            let value = |i| col(i).map_or(0, |k| u128::from(z[k]));
            let (u, v) = (value(g.u), value(g.v));
            let out = Some(z.len());
            let mut term = |j: usize, c: Option<usize>, k| {
                if let Some(c) = c { mats[j].push((row, c, k)); }
            };
            let one = F::ONE;
            let result = match g.gate_type {
                GateType::Mul => {
                    term(0, col(g.u), one); term(1, col(g.v), one); term(2, out, one);
                    Some(u*v)
                }
                GateType::Xor | GateType::Naab => {
                    // 2uv = u+v-out; uv = v-out. No unconstrained product auxiliary.
                    let xor = g.gate_type == GateType::Xor;
                    term(0, col(g.u), if xor { one + one } else { one });
                    term(1, col(g.v), one);
                    if xor { term(2, col(g.u), one); }
                    term(2, col(g.v), one); term(2, out, -one);
                    if xor { (u+v).checked_sub(2*u*v) } else { v.checked_sub(u*v) }
                }
                op => {
                    term(1, Some(0), one); term(2, out, one);
                    match op {
                        GateType::Add | GateType::Minus => {
                            let add = op == GateType::Add;
                            term(0, col(g.u), one); term(0, col(g.v), if add { one } else { -one });
                            if add { Some(u+v) } else { u.checked_sub(v) }
                        }
                        GateType::Not => { term(0, Some(0), one); term(0, col(g.u), -one); 1u128.checked_sub(u) }
                        GateType::Relay | GateType::DirectRelay => { term(0, col(g.u), one); Some(u) }
                        GateType::Sum => {
                            let mut sum = 0;
                            for i in g.u..g.v { term(0, col(i), one); sum += value(i); }
                            Some(sum)
                        }
                        _ => bail!("unsupported gate {op:?}"),
                    }
                }
            };
            // This check is on the exact integer expression, not a reduced M61 residue.
            // Inductively every admitted wire has the same value in both fields.
            let result = result.filter(|&v| v <= u128::from(MAX_WIRE)).with_context(||
                format!("layer {layer} gate {idx}: {:?} escapes nonnegative 54-bit lane", g.gate_type))?;
            next.push(out);
            z.push(result as u64);
            row += 1;
        }
        prev = next;
    }
    for out in prev.into_iter().flatten() {
        mats[0].push((row, out, F::ONE));
        mats[1].push((row, 0, F::ONE));
        row += 1;
    }
    let width = z.len();
    let f = SparsePoly::new(3, vec![Term { coeff: F::ONE, exps: vec![1,1,0] },
        Term { coeff: -F::ONE, exps: vec![0,0,1] }]);
    let ccs = CcsStructure::new_sparse(mats.into_iter()
        .map(|m| CcsMatrix::Csc(CscMat::from_triplets(m, row, width))).collect(), f)?;
    let mut wires = z.into_iter().map(F::new);
    Ok(PublicR1cs { ccs, x: wires.by_ref().take(n_public).collect(), w: wires.collect() })
}

type Output = CeClaim<Commitment, F, K>;
type Packet = (PiCcsProof, Output, Vec<F>);

fn codec() -> impl Options {
    bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes()
}

impl PublicR1cs {
    pub fn dimensions(&self) -> (usize, usize, usize) { (self.ccs.n, self.ccs.m, self.x.len()) }

    /// Deterministic public experiment setup, not a production commitment key.
    pub fn fixture_setup(&self) -> Result<BenchSetup> {
        let params = NeoParams::goldilocks_auto_r1cs_ccs(self.ccs.n)?;
        let mut rng = ChaCha8Rng::seed_from_u64(42);
        let pp = setup(&mut rng, D, params.kappa as usize, self.ccs.m.div_ceil(D))?;
        Ok(BenchSetup { params, key: AjtaiSModule::new(Arc::new(pp)) })
    }

    fn pack(&self, w: &[F]) -> Mat<F> {
        let mut z = Mat::zero(D, self.ccs.m.div_ceil(D), F::ZERO);
        for (i, &v) in self.x.iter().chain(w).enumerate() { z[(i % D, i / D)] = v; }
        z
    }

    /// Includes original commitment, row satisfaction, optimized reduction, and wire encoding.
    pub fn prove(&self, setup: &BenchSetup) -> Result<Vec<u8>> {
        check_ccs_rowwise_zero(&self.ccs, &self.x, &self.w).context("required R1CS output/gate row")?;
        let z = self.pack(&self.w);
        let claim = CcsClaim { c: setup.key.commit(&z), m_in: self.x.len(), x: self.x.clone() };
        let wit = CcsWitness { w: self.w.clone(), Z: z };
        let (outputs, proof) = prove_simple(FoldingMode::Optimized, &mut Poseidon2Transcript::new(DOMAIN),
            &setup.params, &self.ccs, &[claim], &[wit], &setup.key)?;
        ensure!(outputs.len() == 1, "expected one reduced claim");
        Ok(codec().serialize(&(proof, &outputs[0], &self.w))?)
    }

    /// Verify a **local benchmark** packet against this independently selected public instance.
    /// Reopen the Ajtai key, re-evaluate every CCS row, and recompute every terminal channel.
    pub fn verify(&self, setup: &BenchSetup, bytes: &[u8]) -> Result<()> {
        let (proof, out, w): Packet = codec().with_limit(bytes.len() as u64).deserialize(bytes)?;
        ensure!(w == self.w, "disclosed intermediate wires differ from the public evaluation");
        check_ccs_rowwise_zero(&self.ccs, &self.x, &w).context("required R1CS output/gate row")?;
        let z = self.pack(&w);
        let claim = CcsClaim { c: setup.key.commit(&z), m_in: self.x.len(), x: self.x.clone() };
        ensure!(out.c == claim.c && out.m_in == claim.m_in &&
            out.X == project_x_from_public_inputs(&self.x, self.x.len())?, "commitment/public opening mismatch");
        ensure!(out.aux_openings.is_empty() && out.c_step_coords.is_empty() && out.u_offset == 0 && out.u_len == 0,
            "unexpected side channel in single-instance output");
        ensure!(verify(FoldingMode::Optimized, &mut Poseidon2Transcript::new(DOMAIN), &setup.params,
            &self.ccs, &[claim], &[], std::slice::from_ref(&out), &proof)?, "reduction rejected");
        // The optimized engine uses transformed *ring products* and balanced-digit NC
        // projections, not the plain scalar-column products in neo_ccs::check_ce_consistency.
        let ell_d = D.next_power_of_two().ilog2() as usize;
        let (ring, ct) = compute_y_from_Z_and_r(&self.ccs, &z, &out.r, ell_d, setup.params.b);
        ensure!(out.y_ring == ring && out.ct == ct, "terminal ring/constant-term opening mismatch");
        let chi = neo_ccs::utils::tensor_point(&out.s_col);
        let nc = compute_y_zcol_from_witness_digits(&setup.params, &z, self.ccs.m, &chi, 1 << ell_d)?;
        ensure!(nc == out.y_zcol, "terminal balanced-digit opening mismatch");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use devirgo::{CircuitBuilder, Field, Gate};

    #[test]
    fn native_rows_follow_reference_wires_and_require_zero_outputs() {
        let mut b = CircuitBuilder::new();
        b.add_layer(vec![Gate::input(2), Gate::input(0), Gate::input(1), Gate::new(GateType::Dummy,0,0), Gate::input(3)]);
        b.add_layer(vec![Gate::add(0,0), Gate::mul(0,0), Gate::new(GateType::Xor,1,2),
            Gate::new(GateType::Naab,2,1), Gate::new(GateType::Not,2,0), Gate::new(GateType::DirectRelay,4,0),
            Gate::new(GateType::Sum,2,8), Gate::new(GateType::Relay,2,0), Gate::new(GateType::Minus,1,2)]);
        b.add_layer(vec![Gate::new(GateType::Minus,0,5), Gate::new(GateType::Minus,2,3),
            Gate::new(GateType::Minus,4,8), Gate::new(GateType::Minus,5,6), Gate::mul(1,7)]);
        let c = b.build();
        let mut x = [1,0,3,6].map(FieldElement::new);
        let r = public_r1cs(&c, &x).unwrap();
        let eval = c.evaluate(&x).unwrap();
        let reference: Vec<_> = c.layers.iter().zip(eval).skip(1).flat_map(|(l,v)|
            v.into_iter().take(l.gates.len()).map(|e| F::new(e.real))).collect();
        assert_eq!(r.w, reference);
        assert_eq!(&r.w[..9], &[6,9,1,1,1,6,6,0,1].map(F::new));
        check_ccs_rowwise_zero(&r.ccs, &r.x, &r.w).unwrap();
        assert!(check_ccs_rowwise_zero(&r.ccs, &r.x, &vec![F::ZERO; r.w.len()]).is_err());
        x[3] = FieldElement::new(5);
        let invalid = public_r1cs(&c, &x).unwrap();
        assert!(check_ccs_rowwise_zero(&invalid.ccs, &invalid.x, &invalid.w).is_err());
    }

    #[test]
    fn rejects_non_equivalent_lifts_and_unsupported_gates() {
        let single = |gate, inputs: &[FieldElement]| {
            let mut b = CircuitBuilder::new(); b.add_input_layer(2); b.add_layer(vec![gate]);
            public_r1cs(&b.build(), inputs)
        };
        assert!(single(Gate::add(0,1), &[FieldElement::new(MAX_WIRE),FieldElement::one()]).is_err());
        assert!(single(Gate::mul(0,1), &[FieldElement::new(1<<40);2]).is_err());
        assert!(single(Gate::new(GateType::Minus,0,1), &[FieldElement::zero(),FieldElement::one()]).is_err());
        assert!(single(Gate::lookup(0,1,vec![0,1]), &[FieldElement::zero();2]).is_err());
        assert!(admit_inputs(&[FieldElement::new_ext(0,1)]).is_err());
        assert!(admit_inputs(&[FieldElement::new(MAX_WIRE + 1)]).is_err());
    }
}
