//! Research Layer-1 frame `LB-RSG-1`, built to sit as close to the P128 Layer-1 profile as this
//! code base allows. Not P128 and not a security claim.
//!
//! 1. The padded input wires are the coefficients of `f` (degree < n). Its rate-1/16 RS word on
//!    the order-16n subgroup of Fp2 is committed (SHAKE256-512 Merkle) and the root enters the
//!    statement digest, hence the GKR transcript, before the first GKR challenge.
//! 2. GKR runs on a separate SHAKE256 transcript whose challenges are uniform in Fp2 (both
//!    coordinates rejection-sampled, [`Transcript::new_shake256_fp2`]), not Fp8. `LB-TGK-2` draws M61 only.
//! 3. Each terminal claim `c = f~(r)` (LSB-first MLE) is the identity
//!    `X f W_r - c = (X^n - 1) A + X S`, `W_r = prod_j (r_j + (1 - r_j) X^(2^j))`,
//!    `deg A <= n-1`, `deg S <= n-2`. The four quotient words are committed after GKR.
//! 4. One out-of-domain DEEP point `z` in Fp8; the prover sends the five values at `z`. The
//!    verifier checks both identities at `z` and recomputes `f(z)` from the public wires.
//! 5. `C = sum_i (alpha_i + beta_i X^s_i) (P_i - P_i(z)) / (X - z)` is committed and proved to
//!    have degree < n by binary FRI (Fp8 folds, rate 1/16, verifier-fixed query count). At every
//!    FRI draw the five words are opened at the same pair and `C` is recomputed from them.
//!
//! The three SHAKE256 stages (GKR, PCS, FRI) are hash-chained, not one sponge. All wires are
//! public; nothing is hiding. No composed soundness bound is claimed for this composition.
//!
//! Frame: `TAG || root_f || GKR arithmetic || 4 quotient roots || 5 Fp8 values at z || root_C
//! || FRI component bytes || per draw, five openings (two Fp8 values and log2(16n)-1 siblings)`.

use super::tensor_gkr::{absorb_circuit, read_arithmetic, write_arithmetic, Shape};
use super::{GKRProver, GKRVerifier, InputBinding};
use crate::circuit::LayeredCircuit;
use crate::error::{DeVirgoError, Result};
use crate::fft::{poly_mul_fft, FFTDomain};
use crate::field::{Field, FieldElement as F};
use crate::hash::{ShakeTranscript, Transcript};
use crate::research_fri::{self as fri, merkle, Bindings, CommittedWord, Fp8, Parameters};

pub const TAG: &[u8; 8] = b"LB-RSG-1";
const DOMAIN: &[u8] = b"LB/RS-GKR/SHAKE256-M61-FP2/v1";
const LOG_RATE: usize = 4;
/// Order f, A_u, S_u, A_v, S_v. Each quotient (P - P(z))/(X - z) must have degree <= n-1-shift.
const SHIFT: [u32; 5] = [1, 1, 2, 1, 2];

fn reject(why: &'static str) -> DeVirgoError {
    DeVirgoError::VerificationError(why.into())
}

fn fri_err(e: fri::Error) -> DeVirgoError {
    DeVirgoError::VerificationError(format!("research FRI: {e}"))
}

fn circuit_digest(circuit: &LayeredCircuit) -> Result<[u8; 64]> {
    let size = 8 + circuit.layers.iter().map(|l| 49 + 17 * l.gates.len() as u64).sum::<u64>();
    let mut h = ShakeTranscript::new(DOMAIN);
    absorb_circuit(h.message_writer(b"circuit", size), circuit)?;
    Ok(h.digest())
}

fn statement_digest(circuit: &[u8; 64], context: &[u8; 64], root: &[u8; 64], inputs: &[F], outputs: &[F]) -> [u8; 64] {
    let mut h = ShakeTranscript::new(DOMAIN);
    h.record(b'M', b"statement/circuit", circuit);
    h.record(b'M', b"statement/context", context);
    h.record(b'M', b"statement/rs-root", root);
    h.fields(b"statement/public-inputs", inputs);
    h.fields(b"statement/outputs", outputs);
    h.digest()
}

/// Sizes of the accepted frame's parts, recomputed from the verifier's circuit and policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsGkrStats {
    pub log_n: usize,
    pub log_domain: usize,
    pub queries: usize,
    pub gkr_arithmetic_bytes: usize,
    pub fri_bytes: usize,
    pub opening_bytes: usize,
    pub frame_bytes: usize,
}

struct Layout {
    shape: Shape,
    params: Parameters,
    log_domain: usize,
    fri_bytes: usize,
    opening_bytes: usize,
}

impl Layout {
    fn new(circuit: &LayeredCircuit, outputs: &[F], queries: u16) -> Result<Self> {
        let shape = Shape::new(circuit, outputs)?;
        let log_domain = shape.log_n + LOG_RATE;
        let params = Parameters::new(log_domain as u8, queries).map_err(fri_err)?;
        let opening_bytes = usize::from(queries) * SHIFT.len() * 64 * (2 + log_domain - 1);
        Ok(Self { fri_bytes: params.proof_bytes(), shape, params, log_domain, opening_bytes })
    }

    fn frame_bytes(&self) -> usize {
        TAG.len() + 64 + self.shape.arithmetic_bytes + 4 * 64 + 5 * 64 + 64 + self.fri_bytes + self.opening_bytes
    }

    fn stats(&self) -> RsGkrStats {
        RsGkrStats { log_n: self.shape.log_n, log_domain: self.log_domain, queries: self.params.queries(),
            gkr_arithmetic_bytes: self.shape.arithmetic_bytes, fri_bytes: self.fri_bytes,
            opening_bytes: self.opening_bytes, frame_bytes: self.frame_bytes() }
    }
}

fn embed_all(values: &[F]) -> Vec<Fp8> {
    values.iter().map(|&v| Fp8::embed(v)).collect()
}

fn horner(coefficients: &[F], z: Fp8) -> Fp8 {
    coefficients.iter().rev().fold(Fp8::default(), |acc, &c| acc * z + Fp8::embed(c))
}

/// `prod_j (r_j + (1 - r_j) z^(2^j))`, the reversed equality polynomial at `z`.
fn w_at(r: &[F], z: Fp8) -> Fp8 {
    let mut power = z;
    let mut w = Fp8::from(1);
    for &rj in r {
        w = w * (Fp8::embed(rj) + power.scale(F::one() - rj));
        power = power * power;
    }
    w
}

fn pow2(z: Fp8, k: usize) -> Fp8 {
    (0..k).fold(z, |x, _| x * x)
}

/// Montgomery batch inversion; every element must be nonzero.
fn batch_invert(values: &mut [Fp8]) -> Result<()> {
    let mut prefix = Vec::with_capacity(values.len());
    let mut acc = Fp8::from(1);
    for &v in values.iter() {
        prefix.push(acc);
        acc = acc * v;
    }
    let mut inv = acc.inv().ok_or_else(|| reject("zero DEEP denominator"))?;
    for (v, p) in values.iter_mut().zip(prefix).rev() {
        let next = inv * *v;
        *v = inv * p;
        inv = next;
    }
    Ok(())
}

/// Coefficients of A (n) and S (n-1) for one terminal claim; rejects a false claim.
fn quotients(f: &[F], r: &[F], claim: F) -> Result<(Vec<F>, Vec<F>)> {
    let n = f.len();
    let mut w = vec![F::zero(); n];
    w[0] = F::one();
    for (bit, &coord) in r.iter().enumerate() {
        let len = 1 << bit;
        let (lo, hi) = w[..2 * len].split_at_mut(len);
        for (a, b) in lo.iter_mut().zip(hi) {
            *b = *a * (F::one() - coord);
            *a *= coord;
        }
    }
    let product = poly_mul_fft(f, &w)?;
    // P = X*f*W - c has 2n coefficients: P_0 = -c, P_{k+1} = product_k.
    let p = |i: usize| if i == 0 { -claim } else { product.get(i - 1).copied().unwrap_or_default() };
    let a: Vec<F> = (0..n).map(|j| p(n + j)).collect();
    if p(0) + a[0] != F::zero() {
        return Err(reject("terminal claim disagrees with the committed input word"));
    }
    let s = (1..n).map(|j| p(j) + a[j]).collect();
    Ok((a, s))
}

/// Prove the circuit on `inputs` (all public) under the verifier-selected context.
pub fn prove(prover: &mut GKRProver, context: &[u8; 64], inputs: &[F], expected_outputs: &[F], queries: u16) -> Result<Vec<u8>> {
    let layout = Layout::new(&prover.circuit, expected_outputs, queries)?;
    if inputs.len() != layout.shape.wire_len { return Err(reject("RS GKR input assignment length")); }
    let n = 1usize << layout.shape.log_n;
    let big = FFTDomain::new(layout.log_domain)?;
    debug_assert_eq!(big.root_of_unity, F::get_root_of_unity(layout.log_domain));
    let mut f = inputs.to_vec();
    f.resize(n, F::zero());
    let mut f_evals = big.fft(&f);
    let word_f = CommittedWord::new(embed_all(&f_evals)).map_err(fri_err)?;
    let root_f = word_f.root();
    let statement = statement_digest(&circuit_digest(&prover.circuit)?, context, &root_f, inputs, expected_outputs);
    let id: [u8; 32] = *statement.first_chunk().expect("64-byte statement");

    prover.statement_hash = None;
    prover.circuit_values.clear();
    let values = prover.circuit.evaluate(inputs)?;
    let last = prover.circuit.total_depth - 1;
    if values[last][..expected_outputs.len()] != *expected_outputs {
        return Err(reject("RS GKR evaluation disagrees with expected outputs"));
    }
    prover.circuit_values = values;
    let proof = prover.prove_evaluated(&id, &mut Transcript::new_shake256_fp2(DOMAIN));
    prover.circuit_values.clear();
    let proof = proof?;
    let terminal = &proof.layer_proofs[last - 1];
    let claims = [(prover.state.r_0.clone(), terminal.v_u), (prover.state.r_1.clone(), terminal.v_v)];

    let mut out = Vec::with_capacity(layout.frame_bytes());
    out.extend_from_slice(TAG);
    out.extend_from_slice(&root_f);
    let arithmetic = out.len();
    write_arithmetic(&mut out, &proof);
    let mut t = fri::Transcript::new(&Bindings::from_canonical(b"LB/RS-GKR/pcs/v1", &statement, &out[arithmetic..]));

    let mut polys = vec![f];
    for (r, c) in &claims {
        let (a, s) = quotients(&polys[0], r, *c)?;
        polys.push(a);
        polys.push(s);
    }
    let mut evals = Vec::with_capacity(polys.len());
    let mut words = vec![word_f];
    for (i, p) in polys.iter().enumerate() {
        let e = if i == 0 { std::mem::take(&mut f_evals) } else { big.fft(p) };
        if i > 0 {
            let word = CommittedWord::new(embed_all(&e)).map_err(fri_err)?;
            let root = word.root();
            t.absorb(b"pcs/root", i as u64, &root).map_err(fri_err)?;
            out.extend_from_slice(&root);
            words.push(word);
        }
        evals.push(e);
    }
    let z = t.field_challenge(b"pcs/deep", 0).map_err(fri_err)?;
    if pow2(z, layout.log_domain) == Fp8::from(1) { return Err(reject("DEEP point in evaluation domain")); }
    let at_z: Vec<Fp8> = polys.iter().map(|p| horner(p, z)).collect();
    for (i, v) in at_z.iter().enumerate() {
        t.absorb(b"pcs/eval", i as u64, &v.to_bytes()).map_err(fri_err)?;
        out.extend_from_slice(&v.to_bytes());
    }
    let mut mix = Vec::with_capacity(SHIFT.len());
    for i in 0..SHIFT.len() as u64 {
        mix.push((t.field_challenge(b"pcs/alpha", i).map_err(fri_err)?, t.field_challenge(b"pcs/beta", i).map_err(fri_err)?));
    }
    let mut combined: Vec<Fp8> = big.twiddle_factors.iter().map(|&x| Fp8::embed(x) - z).collect();
    batch_invert(&mut combined)?;
    for (j, (c, &x)) in combined.iter_mut().zip(&big.twiddle_factors).enumerate() {
        let mut sum = Fp8::default();
        for (i, (&(alpha, beta), &shift)) in mix.iter().zip(&SHIFT).enumerate() {
            sum = sum + (alpha + beta.scale(x.pow(u64::from(shift)))) * (Fp8::embed(evals[i][j]) - at_z[i]);
        }
        *c = sum * *c;
    }
    drop(evals);
    let word_c = CommittedWord::new(combined).map_err(fri_err)?;
    let root_c = word_c.root();
    t.absorb(b"pcs/combined", 0, &root_c).map_err(fri_err)?;
    out.extend_from_slice(&root_c);
    let handoff = t.field_challenge(b"pcs/handoff", 0).map_err(fri_err)?;
    let ids = Bindings::from_canonical(b"LB/RS-GKR/fri/v1", &statement, &handoff.to_bytes());
    let (fri_bytes, positions) = word_c.prove_with_positions(&ids, layout.params).map_err(fri_err)?;
    out.extend_from_slice(&fri_bytes);
    let half = 1usize << (layout.log_domain - 1);
    for pos in positions {
        for word in &words { word.write_opening(pos as usize % half, &mut out); }
    }
    debug_assert_eq!(out.len(), layout.frame_bytes());
    Ok(out)
}

fn take<'a, const N: usize>(bytes: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    let (v, rest) = bytes.split_first_chunk::<N>().ok_or_else(|| reject("truncated RS GKR frame"))?;
    *bytes = rest;
    Ok(v)
}

fn take_fp8(bytes: &mut &[u8]) -> Result<Fp8> {
    Fp8::from_bytes(take(bytes)?).map_err(fri_err)
}

/// Verify original `LB-RSG-1` bytes against the verifier-owned circuit, context, the complete
/// public input assignment, the unpadded outputs and the verifier-fixed FRI query count.
pub fn verify(verifier: &mut GKRVerifier, context: &[u8; 64], inputs: &[F], expected_outputs: &[F], bytes: &[u8], queries: u16)
    -> Result<RsGkrStats>
{
    let layout = Layout::new(&verifier.circuit, expected_outputs, queries)?;
    if inputs.len() != layout.shape.wire_len || !inputs.iter().all(GKRVerifier::canonical) {
        return Err(reject("RS GKR public input assignment"));
    }
    if bytes.len() != layout.frame_bytes() { return Err(reject("RS GKR frame length")); }
    let mut rest = bytes.strip_prefix(TAG).ok_or_else(|| reject("unexpected RS GKR tag"))?;
    let root_f = *take::<64>(&mut rest)?;
    let (arithmetic, tail) = rest.split_at(layout.shape.arithmetic_bytes);
    rest = tail;
    let proof = read_arithmetic(arithmetic, &verifier.circuit)?;
    let statement = statement_digest(&circuit_digest(&verifier.circuit)?, context, &root_f, inputs, expected_outputs);
    let id: [u8; 32] = *statement.first_chunk().expect("64-byte statement");
    let ([u, v], [cu, cv]) = verifier.verify_transcript_reduction(
        &proof, InputBinding::Tensor(&id), expected_outputs, &mut Transcript::new_shake256_fp2(DOMAIN))?;

    let mut t = fri::Transcript::new(&Bindings::from_canonical(b"LB/RS-GKR/pcs/v1", &statement, arithmetic));
    let mut roots = [root_f; 5];
    for (i, root) in roots.iter_mut().enumerate().skip(1) {
        *root = *take::<64>(&mut rest)?;
        t.absorb(b"pcs/root", i as u64, root).map_err(fri_err)?;
    }
    let z = t.field_challenge(b"pcs/deep", 0).map_err(fri_err)?;
    if pow2(z, layout.log_domain) == Fp8::from(1) { return Err(reject("DEEP point in evaluation domain")); }
    let mut at_z = [Fp8::default(); 5];
    for (i, value) in at_z.iter_mut().enumerate() {
        *value = take_fp8(&mut rest)?;
        t.absorb(b"pcs/eval", i as u64, &value.to_bytes()).map_err(fri_err)?;
    }
    let mut mix = Vec::with_capacity(SHIFT.len());
    for i in 0..SHIFT.len() as u64 {
        mix.push((t.field_challenge(b"pcs/alpha", i).map_err(fri_err)?, t.field_challenge(b"pcs/beta", i).map_err(fri_err)?));
    }
    // Public-input binding: the committed word agrees with the public coefficients at z.
    if horner(inputs, z) != at_z[0] { return Err(reject("committed word disagrees with public inputs at z")); }
    let zn_minus_one = pow2(z, layout.shape.log_n) - Fp8::from(1);
    for (k, (r, c)) in [(&u, cu), (&v, cv)].into_iter().enumerate() {
        let lhs = z * at_z[0] * w_at(r, z) - Fp8::embed(c);
        let rhs = zn_minus_one * at_z[1 + 2 * k] + z * at_z[2 + 2 * k];
        if lhs != rhs { return Err(reject("terminal quotient identity fails at z")); }
    }
    let root_c = *take::<64>(&mut rest)?;
    t.absorb(b"pcs/combined", 0, &root_c).map_err(fri_err)?;
    let handoff = t.field_challenge(b"pcs/handoff", 0).map_err(fri_err)?;
    let ids = Bindings::from_canonical(b"LB/RS-GKR/fri/v1", &statement, &handoff.to_bytes());
    let (fri_bytes, mut openings) = rest.split_at(layout.fri_bytes);
    let first = fri::verify_with_first_layer(&ids, layout.params, &root_c, fri_bytes).map_err(fri_err)?;

    let half = 1usize << (layout.log_domain - 1);
    let omega = F::get_root_of_unity(layout.log_domain);
    let mut checks = Vec::with_capacity(first.len());
    let mut denominators = Vec::with_capacity(2 * first.len());
    for &(pos, ca, cb) in &first {
        let j = pos as usize % half;
        let mut pairs = [(Fp8::default(), Fp8::default()); 5];
        for (pair, root) in pairs.iter_mut().zip(&roots) {
            *pair = merkle::read_pair(&mut openings, 0, layout.log_domain - 1, j, root).map_err(fri_err)?;
        }
        let x = omega.pow(j as u64);
        denominators.push(Fp8::embed(x) - z);
        denominators.push(Fp8::embed(-x) - z);
        checks.push((x, pairs, ca, cb));
    }
    if !openings.is_empty() { return Err(reject("trailing RS GKR openings")); }
    batch_invert(&mut denominators)?;
    for ((x, pairs, ca, cb), inv) in checks.into_iter().zip(denominators.chunks_exact(2)) {
        for (point, expected, inv, side) in [(x, ca, inv[0], 0), (-x, cb, inv[1], 1)] {
            let mut sum = Fp8::default();
            for (i, (&(alpha, beta), &shift)) in mix.iter().zip(&SHIFT).enumerate() {
                let value = if side == 0 { pairs[i].0 } else { pairs[i].1 };
                sum = sum + (alpha + beta.scale(point.pow(u64::from(shift)))) * (value - at_z[i]);
            }
            if sum * inv != expected { return Err(reject("combined word disagrees with opened words")); }
        }
    }
    Ok(layout.stats())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{CircuitBuilder, Gate, GateType};

    // (a - b) * c at every output; satisfied iff a == b, zero residual otherwise.
    fn circuit(width: usize) -> LayeredCircuit {
        let mut b = CircuitBuilder::new();
        b.add_layer((0..3 * width).map(Gate::input).collect());
        b.add_layer((0..width).map(|i| Gate::new(GateType::Minus, 3 * i, 3 * i + 1)).chain((0..width).map(|i| Gate::new(GateType::Relay, 3 * i + 2, 0))).collect());
        b.add_layer((0..width).map(|i| Gate::new(GateType::Mul, i, width + i)).collect());
        b.build()
    }

    fn inputs(width: usize) -> Vec<F> {
        (0..width).flat_map(|i| [F::new(i as u64 + 7), F::new(i as u64 + 7), F::new(3 * i as u64 + 1)]).collect()
    }

    #[test]
    fn honest_frame_accepts_and_every_part_is_bound() {
        let (width, q) = (40, 12);
        let ctx = [7u8; 64];
        let x = inputs(width);
        let zeros = vec![F::zero(); width];
        let mut prover = GKRProver::new(circuit(width));
        let bytes = prove(&mut prover, &ctx, &x, &zeros, q).unwrap();
        // Both terminal points are genuinely in Fp2, not the embedded base field.
        assert!(prover.state.r_0.iter().chain(&prover.state.r_1).all(|c| c.img != 0));
        let mut verifier = GKRVerifier::new(prover.into_circuit());
        let stats = verify(&mut verifier, &ctx, &x, &zeros, &bytes, q).unwrap();
        assert_eq!(stats.frame_bytes, bytes.len());

        // Changed public input (breaks a == b for row 0), context or query policy.
        let mut bad = x.clone();
        bad[0] += F::one();
        assert!(verify(&mut verifier, &ctx, &bad, &zeros, &bytes, q).is_err());
        assert!(verify(&mut verifier, &[8; 64], &x, &zeros, &bytes, q).is_err());
        assert!(verify(&mut verifier, &ctx, &x, &zeros, &bytes, q + 1).is_err());
        // One flipped bit in each region: root_f, arithmetic, quotient roots, DEEP values,
        // combined root, FRI bytes and the trailing openings.
        let layout = Layout::new(&verifier.circuit, &zeros, q).unwrap();
        let a = 8 + 64;
        let b = a + layout.shape.arithmetic_bytes;
        let c = b + 4 * 64;
        let d = c + 5 * 64;
        let e = d + 64;
        let f = e + layout.fri_bytes;
        for at in [8 + 3, a + 5, b + 70, c + 9, d + 1, e + 200, f + 10, bytes.len() - 1] {
            let mut tampered = bytes.clone();
            tampered[at] ^= 1;
            assert!(verify(&mut verifier, &ctx, &x, &zeros, &tampered, q).is_err(), "byte {at}");
        }
        // An unsatisfied assignment cannot be proved.
        let mut prover = GKRProver::new(verifier.into_circuit());
        assert!(prove(&mut prover, &ctx, &bad, &zeros, q).is_err());
    }
}
