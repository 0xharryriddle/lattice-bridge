//! Sequential SHAKE256 GKR with a non-hiding Fp2 tensor opening; not P128.
//!
//! `LB-TGK-2 || root[64] || arithmetic || opening`. Arithmetic begins with the
//! initial claim. From output to input, each layer sends its two phases in order:
//! claimed sum, three evaluations per round, echoed point, final sum, wire value.
//! All words are canonical Fp2 (real, imaginary, u64 BE). The verifier's circuit
//! determines every count: no lengths, outputs, circuit, or policy come from the
//! frame. The echoed points are checked, not used to select the tensor openings.
//! `LB-TGK-1` is a separate, inspection-only archival verifier; no fallback.

use super::{GkrTranscriptV3, GKRLayerProof, GKRProof, GKRProver, GKRVerifier};
use crate::circuit::{GateType, LayeredCircuit};
use crate::error::{DeVirgoError, Result};
use crate::field::FieldElement as F;
use crate::hash::{ShakeTranscript, Transcript};
use crate::research_tensor::{
    expected_opening_bytes, field_bytes, read_field, verify_opening, TensorCommitment,
    TensorOpeningStats, MAX_LOG_N, MAX_OPENING_BYTES,
};
use crate::sumcheck::{SumcheckProof, SumcheckRoundProof};
use sha3::{Digest, Sha3_256};

pub(crate) const TAG: &[u8; 8] = b"LB-TGK-2";
const DOMAIN: &[u8] = b"LB/TENSOR-GKR/SHAKE256-M61-FP2/v2";
const LEGACY_TAG: &[u8; 8] = b"LB-TGK-1";
const LEGACY_DOMAIN: &[u8] = b"LB/TENSOR-GKR/POSEIDON-FP2/v1";
const MAX_ARITHMETIC_BYTES: usize = 16 * 1024 * 1024;

fn reject(why: &'static str) -> DeVirgoError {
    DeVirgoError::VerificationError(why.into())
}

pub(super) struct Shape {
    pub(super) wire_len: usize,
    pub(super) log_n: usize,
    pub(super) arithmetic_bytes: usize,
}

impl Shape {
    pub(super) fn new(circuit: &LayeredCircuit, outputs: &[F]) -> Result<Self> {
        if circuit.total_depth < 2 || circuit.total_depth != circuit.layers.len() {
            return Err(reject("invalid tensor GKR circuit depth"));
        }
        let layers = &circuit.layers;
        let input = &layers[0];
        let last = layers.len() - 1;
        if input.bit_length > MAX_LOG_N || outputs.len() != layers[last].gates.len()
            || !outputs.iter().all(GKRVerifier::canonical)
        {
            return Err(reject("invalid tensor GKR input or output shape"));
        }
        let wire_len = input.gates.iter().take_while(|g| g.gate_type == GateType::Input).count();
        if wire_len == 0 || input.gates[..wire_len].iter().enumerate().any(|(i, g)| g.u != i || g.v != 0)
            || input.gates[wire_len..].iter().any(|g| g.gate_type != GateType::Dummy || g.u != 0 || g.v != 0)
        {
            return Err(reject("tensor GKR requires identity input wires followed only by zeros"));
        }
        GKRVerifier::validate_wiring(circuit)?;
        let mut arithmetic_bytes = 16; // One initial Fp2 claim.
        for previous in &layers[..last] {
            // Each phase: claimed sum, 3*n evaluations, n coordinates, final sum, wire value.
            arithmetic_bytes += 16 * (6 + 8 * previous.bit_length);
            if arithmetic_bytes > MAX_ARITHMETIC_BYTES {
                return Err(reject("tensor GKR arithmetic exceeds profile bound"));
            }
        }
        Ok(Self { wire_len, log_n: input.bit_length, arithmetic_bytes })
    }
}

// The archival grammar is concatenated SHA3-256 over these exact bytes in this order.
fn legacy_statement_id(context: &[u8; 64], root: &[u8; 64], public: &[(usize, F)], outputs: &[F], circuit: &LayeredCircuit) -> Result<[u8; 32]> {
    let mut h = Sha3_256::new();
    h.update(LEGACY_DOMAIN);
    h.update(b"/root-bound-instance");
    h.update(context);
    h.update(root);
    h.update((public.len() as u64).to_be_bytes());
    for &(i, value) in public {
        h.update((i as u64).to_be_bytes());
        h.update(field_bytes(value));
    }
    h.update((outputs.len() as u64).to_be_bytes());
    for &value in outputs { h.update(field_bytes(value)); }
    absorb_circuit(&mut h, circuit)?;
    Ok(h.finalize().into())
}

// Circuit identity covers ordered gates, exact layer shapes and parallel metadata,
// not unused evaluator caches. Lookup tables have no predicate in this profile.
pub(super) fn absorb_circuit(h: &mut impl sha3::digest::Update, circuit: &LayeredCircuit) -> Result<()> {
    h.update(&(circuit.total_depth as u64).to_be_bytes());
    for layer in &circuit.layers {
        h.update(&[u8::from(layer.is_parallel)]);
        for width in [layer.gates.len(), layer.bit_length, layer.block_size, layer.log_block_size,
                      layer.repeat_num, layer.log_repeat_num] {
            h.update(&(width as u64).to_be_bytes());
        }
        for gate in &layer.gates {
            if gate.lookup_table.is_some() { return Err(reject("unexpected tensor GKR lookup table")); }
            h.update(&[gate.gate_type as u8]);
            h.update(&(gate.u as u64).to_be_bytes());
            h.update(&(gate.v as u64).to_be_bytes());
        }
    }
    Ok(())
}

fn circuit_digest(circuit: &LayeredCircuit) -> Result<[u8; 64]> {
    // Depth; one flag + six widths per layer; tag + two indices per gate.
    let size = 8 + circuit.layers.iter().map(|l| 49 + 17 * l.gates.len() as u64).sum::<u64>();
    let mut h = ShakeTranscript::new(DOMAIN);
    absorb_circuit(h.message_writer(b"circuit", size), circuit)?;
    Ok(h.digest())
}

fn statement_digest(circuit: &[u8; 64], context: &[u8; 64], root: &[u8; 64], public: &[(usize, F)], outputs: &[F]) -> [u8; 64] {
    use sha3::digest::Update;
    let mut h = ShakeTranscript::new(DOMAIN);
    h.record(b'M', b"statement/circuit", circuit);
    h.record(b'M', b"statement/context", context);
    h.record(b'M', b"statement/root", root);
    let n = public.len() as u64;
    let wires = h.message_writer(b"statement/public", 8 + 24 * n);
    wires.update(&n.to_be_bytes());
    for &(index, value) in public {
        wires.update(&(index as u64).to_be_bytes());
        wires.update(&field_bytes(value));
    }
    h.fields(b"statement/outputs", outputs);
    h.digest()
}

fn instance_id(statement: &[u8; 64]) -> &[u8; 32] {
    statement.first_chunk().expect("SHAKE256-512 contains the 32-byte instance ID")
}

fn frame_digest(bytes: &[u8]) -> [u8; 32] {
    let mut h = ShakeTranscript::new(DOMAIN);
    h.record(b'M', b"original-frame", bytes);
    h.digest()
}

/// The original, canonical committed-input proof bytes. Construction does not verify them.
pub struct TensorGkrProof(Vec<u8>);

impl TensorGkrProof {
    /// Borrow the complete frame, including the original tensor opening.
    pub fn as_bytes(&self) -> &[u8] { &self.0 }

    /// Transfer the complete frame without reserialization.
    pub fn into_bytes(self) -> Vec<u8> { self.0 }
}

/// Result of strict LB-TGK-2 verification only; not a folding or bridge verdict.
pub struct VerifiedTensorGkr {
    proof: GKRProof,
    statement_digest: [u8; 64],
    circuit_digest: [u8; 64],
    context: [u8; 64],
    proof_digest: [u8; 32],
    input_root: [u8; 64],
    stats: TensorOpeningStats,
}

impl VerifiedTensorGkr {
    /// Checked arithmetic messages for a folding verifier; not an archival GKR bundle.
    pub fn proof(&self) -> &GKRProof { &self.proof }

    /// First 32 bytes of the root-bound statement digest, as actually absorbed by GKR.
    pub fn statement_id(&self) -> &[u8; 32] { instance_id(&self.statement_digest) }

    /// Complete SHAKE256-512 identity of the verified circuit, context, root and public values.
    pub fn statement_digest(&self) -> &[u8; 64] { &self.statement_digest }

    /// Original externally selected context of this verified frame, not a caller-supplied replacement.
    pub fn context(&self) -> &[u8; 64] { &self.context }

    /// Check that a separately supplied folding circuit is the exact verified one.
    pub fn matches_circuit(&self, circuit: &LayeredCircuit) -> bool {
        circuit_digest(circuit).is_ok_and(|id| id == self.circuit_digest)
    }

    /// Domain-separated SHAKE256-256 identity of the entire original accepted frame.
    pub fn proof_digest(&self) -> &[u8; 32] { &self.proof_digest }

    /// Full input commitment that preceded the first GKR challenge.
    pub fn input_root(&self) -> &[u8; 64] { &self.input_root }

    /// Fixed verifier-selected domain needed to replay these arithmetic messages.
    pub fn transcript_domain(&self) -> &'static [u8] { DOMAIN }

    /// Counts recorded by the accepting two-point tensor verifier.
    pub fn opening_stats(&self) -> &TensorOpeningStats { &self.stats }
}

pub(super) fn write_arithmetic(bytes: &mut Vec<u8>, proof: &GKRProof) {
    let mut put = |v: F| bytes.extend_from_slice(&field_bytes(v));
    put(proof.initial_claim);
    for layer in &proof.layer_proofs {
        for (phase, value) in [(&layer.phase1_proof, layer.v_u), (&layer.phase2_proof, layer.v_v)] {
            put(phase.claimed_sum);
            for round in &phase.round_proofs {
                for &v in &round.poly_evals { put(v); }
            }
            for &r in &phase.final_point { put(r); }
            put(phase.final_value);
            put(value);
        }
    }
}

fn read_phase(bytes: &mut &[u8], bits: usize) -> Result<(SumcheckProof, F)> {
    let claimed_sum = read_field(bytes)?;
    let mut round_proofs = Vec::with_capacity(bits);
    for _ in 0..bits {
        round_proofs.push(SumcheckRoundProof { poly_evals: vec![read_field(bytes)?, read_field(bytes)?, read_field(bytes)?] });
    }
    let final_point = (0..bits).map(|_| read_field(bytes)).collect::<Result<_>>()?;
    let final_value = read_field(bytes)?;
    Ok((SumcheckProof { claimed_sum, round_proofs, final_point, final_value }, read_field(bytes)?))
}

pub(super) fn read_arithmetic(mut bytes: &[u8], circuit: &LayeredCircuit) -> Result<GKRProof> {
    let initial_claim = read_field(&mut bytes)?;
    let mut layer_proofs = Vec::with_capacity(circuit.total_depth - 1);
    for prev in circuit.layers[..circuit.total_depth - 1].iter().rev() {
        let (phase1_proof, v_u) = read_phase(&mut bytes, prev.bit_length)?;
        let (phase2_proof, v_v) = read_phase(&mut bytes, prev.bit_length)?;
        layer_proofs.push(GKRLayerProof { phase1_proof, phase2_proof, v_u, v_v });
    }
    if !bytes.is_empty() { return Err(reject("trailing tensor GKR arithmetic")); }
    let last = &layer_proofs[layer_proofs.len() - 1];
    Ok(GKRProof { protocol: GkrTranscriptV3, initial_claim, input_eval: last.v_u,
        final_r: last.phase1_proof.final_point.clone(), layer_proofs })
}

/// Evaluate actual input wires and prove the verifier-selected public statement.
/// The public wires must be sorted, unique and in the real (unpadded) input prefix.
pub fn prove(
    prover: &mut GKRProver, context: &[u8; 64], inputs: &[F], public: &[(usize, F)], expected_outputs: &[F],
) -> Result<TensorGkrProof> {
    let shape = Shape::new(&prover.circuit, expected_outputs)?;
    if inputs.len() != shape.wire_len { return Err(reject("tensor GKR input assignment length")); }
    let commitment = TensorCommitment::new(inputs, shape.log_n, public)?;
    let root = commitment.root();
    let statement = statement_digest(&circuit_digest(&prover.circuit)?, context, &root, public, expected_outputs);
    let id = instance_id(&statement);
    // Replacing evaluation data must invalidate any previous explicit-input binding.
    prover.statement_hash = None;
    prover.circuit_values.clear();
    let values = prover.circuit.evaluate(inputs)?;
    let last = prover.circuit.total_depth - 1;
    if &values[last][..expected_outputs.len()] != expected_outputs {
        return Err(reject("tensor GKR evaluation disagrees with expected outputs"));
    }
    prover.circuit_values = values;
    let proof = prover.prove_evaluated(id, &mut Transcript::new_shake256(DOMAIN));
    prover.circuit_values.clear();
    let proof = proof?;
    let terminal = &proof.layer_proofs[last - 1];
    let opening = commitment.open(id, [&prover.state.r_0, &prover.state.r_1], [terminal.v_u, terminal.v_v])?;
    let mut bytes = Vec::with_capacity(TAG.len() + root.len() + shape.arithmetic_bytes + opening.len());
    bytes.extend_from_slice(TAG);
    bytes.extend_from_slice(&root);
    write_arithmetic(&mut bytes, &proof);
    bytes.extend_from_slice(&opening);
    Ok(TensorGkrProof(bytes))
}

/// Verify original LB-TGK-2 bytes against the verifier-owned circuit, context,
/// public wires and unpadded outputs. Never falls back to archival replay.
pub fn verify(
    verifier: &mut GKRVerifier, context: &[u8; 64], public: &[(usize, F)], expected_outputs: &[F], bytes: &[u8],
) -> Result<TensorOpeningStats> {
    let frame = Frame::parse(TAG, &verifier.circuit, public, expected_outputs, bytes)?;
    let statement = statement_digest(&circuit_digest(&verifier.circuit)?, context, frame.root, public, expected_outputs);
    frame.verify(verifier, public, expected_outputs, instance_id(&statement), Transcript::new_shake256(DOMAIN))
}

/// Cheap admission precheck for one verifier-owned statement shape: tag, exact frame length and
/// canonical arithmetic field words. No hashing or GKR work; acceptance here is not verification.
pub struct FramePolicy {
    frame_bytes: usize,
    arithmetic_bytes: usize,
}

impl FramePolicy {
    pub fn new(circuit: &LayeredCircuit, public: &[(usize, F)], expected_outputs: &[F]) -> Result<Self> {
        let shape = Shape::new(circuit, expected_outputs)?;
        let opening = expected_opening_bytes(shape.log_n, shape.wire_len, public)?;
        Ok(Self { frame_bytes: TAG.len() + 64 + shape.arithmetic_bytes + opening, arithmetic_bytes: shape.arithmetic_bytes })
    }

    pub fn frame_bytes(&self) -> usize { self.frame_bytes }

    pub fn check(&self, bytes: &[u8]) -> Result<()> {
        if bytes.len() != self.frame_bytes || !bytes.starts_with(TAG) { return Err(reject("tensor GKR frame shape")); }
        let mut arithmetic = &bytes[TAG.len() + 64..TAG.len() + 64 + self.arithmetic_bytes];
        while !arithmetic.is_empty() { read_field(&mut arithmetic)?; }
        Ok(())
    }
}

/// Verify LB-TGK-2 and retain its exact original identities for the strict folding boundary.
pub fn verify_for_folding(
    verifier: &mut GKRVerifier, context: &[u8; 64], public: &[(usize, F)], expected_outputs: &[F], bytes: &[u8],
) -> Result<VerifiedTensorGkr> {
    let frame = Frame::parse(TAG, &verifier.circuit, public, expected_outputs, bytes)?;
    let circuit_digest = circuit_digest(&verifier.circuit)?;
    let statement_digest = statement_digest(&circuit_digest, context, frame.root, public, expected_outputs);
    let stats = frame.verify(verifier, public, expected_outputs, instance_id(&statement_digest), Transcript::new_shake256(DOMAIN))?;
    Ok(VerifiedTensorGkr { proof: frame.proof, statement_digest, circuit_digest, context: *context,
        proof_digest: frame_digest(bytes), input_root: *frame.root, stats })
}

/// Replay original LB-TGK-1 bytes with their historical SHA3 statement and Poseidon
/// GKR transcript. Returns opening statistics only; cannot produce strict folding inputs.
pub fn verify_legacy(
    verifier: &mut GKRVerifier, context: &[u8; 64], public: &[(usize, F)], expected_outputs: &[F], bytes: &[u8],
) -> Result<TensorOpeningStats> {
    let frame = Frame::parse(LEGACY_TAG, &verifier.circuit, public, expected_outputs, bytes)?;
    let id = legacy_statement_id(context, frame.root, public, expected_outputs, &verifier.circuit)?;
    frame.verify(verifier, public, expected_outputs, &id, Transcript::new(LEGACY_DOMAIN))
}

struct Frame<'a> {
    root: &'a [u8; 64],
    shape: Shape,
    proof: GKRProof,
    opening: &'a [u8],
}

impl<'a> Frame<'a> {
    fn parse(tag: &[u8; 8], circuit: &LayeredCircuit, public: &[(usize, F)], outputs: &[F], bytes: &'a [u8]) -> Result<Self> {
        let (root, body) = bytes.strip_prefix(tag).and_then(<[u8]>::split_first_chunk::<64>)
            .ok_or_else(|| reject("unexpected tensor GKR version or truncated input root"))?;
        if body.len() > MAX_ARITHMETIC_BYTES + MAX_OPENING_BYTES { return Err(reject("oversized tensor GKR frame")); }
        let shape = Shape::new(circuit, outputs)?;
        let opening_bytes = expected_opening_bytes(shape.log_n, shape.wire_len, public)?;
        if body.len() != shape.arithmetic_bytes + opening_bytes { return Err(reject("tensor GKR frame length")); }
        let (arithmetic, opening) = body.split_at(shape.arithmetic_bytes);
        Ok(Self { root, shape, proof: read_arithmetic(arithmetic, circuit)?, opening })
    }

    fn verify(&self, verifier: &mut GKRVerifier, public: &[(usize, F)], outputs: &[F], id: &[u8; 32], mut transcript: Transcript) -> Result<TensorOpeningStats> {
        let ([u, v], values) = verifier.verify_transcript_reduction(
            &self.proof, super::InputBinding::Tensor(id), outputs, &mut transcript,
        )?;
        verify_opening(self.root, self.shape.log_n, self.shape.wire_len, public, id, [&u, &v], values, self.opening)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{CircuitBuilder, Gate};
    use crate::proof_format::{GKRProofBundle, DEFAULT_GKR_TRANSCRIPT_DOMAIN};

    // Ten real wires: one declared public, one wholly undisclosed row, and both
    // explicit Dummy and implicit domain padding. The output has three real wires.
    fn fixture() -> (LayeredCircuit, [F; 10], [F; 3]) {
        let mut gates: Vec<_> = (0..10).map(Gate::input).collect();
        gates.push(Gate::new(GateType::Dummy, 0, 0));
        let mut b = CircuitBuilder::new();
        b.add_layer(gates);
        b.add_layer(vec![Gate::add(0, 4), Gate::mul(1, 5), Gate::add(6, 7), Gate::add(10, 15)]);
        b.add_layer(vec![Gate::add(0, 1), Gate::mul(2, 3), Gate::new(GateType::Relay, 2, 0)]);
        (b.build(), [2, 3, 5, 7, 11, 13, 17, 19, 23, 29].map(F::new), [52, 0, 36].map(F::new))
    }

    #[test]
    fn two_committed_roots_change_the_initial_gkr_claim_before_either_opening() {
        let (c, mut inputs, outputs) = fixture();
        let ctx = [0x41; 64];
        let public = [(0, F::new(2))];
        let mut p = GKRProver::new(c);
        let a = prove(&mut p, &ctx, &inputs, &public, &outputs).unwrap();
        inputs[8] += F::new(1); // Unused by every gate, so outputs and public wires are identical.
        let b = prove(&mut p, &ctx, &inputs, &public, &outputs).unwrap();
        let mut v = GKRVerifier::new(p.into_circuit());
        let va = verify_for_folding(&mut v, &ctx, &public, &outputs, a.as_bytes()).unwrap();
        let vb = verify_for_folding(&mut v, &ctx, &public, &outputs, b.as_bytes()).unwrap();
        assert_ne!(va.proof_digest(), vb.proof_digest());
        assert_eq!(va.context(), &ctx);
        assert_ne!(va.input_root(), vb.input_root());
        assert_ne!(va.statement_id(), vb.statement_id());
        assert_ne!(va.proof().initial_claim, vb.proof().initial_claim);
        let last = va.proof().layer_proofs.last().unwrap();
        assert_ne!(last.phase1_proof.final_point, last.phase2_proof.final_point);
        assert_ne!(last.v_u, last.v_v);
        assert_eq!(va.opening_stats().public_rows, 3);
        let mut switched = a.into_bytes();
        let root = TAG.len()..TAG.len() + 64;
        switched[root.clone()].copy_from_slice(&b.as_bytes()[root]);
        assert!(verify(&mut v, &ctx, &public, &outputs, &switched).is_err());
    }

    #[test]
    fn original_frames_match_independent_vectors_and_cannot_cross_versions() {
        // One input and one relay. Both phases have zero rounds; the same claim
        // occurs five times, but the root-bound initial combiners differ by version.
        // All constants, including both complete wire identities, were computed
        // independently with Python integer arithmetic and hashlib (SHA3/SHAKE).
        let x = F::new(7);
        let ctx = std::array::from_fn(|i| i as u8);
        let public = [(0, x)];
        let mut b = CircuitBuilder::new();
        b.add_input_layer(1).add_layer(vec![Gate::new(GateType::Relay, 0, 0)]);
        let mut p = GKRProver::new(b.build());
        let mut strict = prove(&mut p, &ctx, &[x], &public, &[x]).unwrap().into_bytes();
        let mut v = GKRVerifier::new(p.into_circuit());
        let checked = verify_for_folding(&mut v, &ctx, &public, &[x], &strict).unwrap();
        assert_eq!(checked.proof().initial_claim, F::new(1382544108430760666));
        assert_eq!(checked.statement_digest(), &[
            7,50,167,186,25,140,246,177,227,173,200,133,5,203,46,84,253,51,145,51,71,24,56,80,4,156,94,114,22,168,217,26,
            189,93,189,94,154,30,118,123,231,252,188,225,43,219,199,63,174,171,103,51,239,196,148,64,115,115,61,187,113,129,82,65,
        ]);
        assert_eq!(checked.proof_digest(), &[
            245,240,91,153,81,67,16,148,120,239,34,36,164,106,57,26,223,108,79,104,179,226,122,197,122,160,0,181,181,189,219,203,
        ]);
        let old_id = [239,212,85,177,174,148,234,97,28,146,242,91,172,122,138,16,248,206,149,110,3,148,106,83,211,229,100,215,99,62,201,189];
        let old_sum = F::new(690266653050573060);
        let commitment = TensorCommitment::new(&[x], 0, &public).unwrap();
        let mut archived = b"LB-TGK-1".to_vec();
        archived.extend_from_slice(&commitment.root());
        for word in [old_sum, old_sum, old_sum, x, old_sum, old_sum, x] {
            archived.extend_from_slice(&field_bytes(word));
        }
        archived.extend_from_slice(&commitment.open(&old_id, [&[], &[]], [x, x]).unwrap());
        let old_digest: [u8; 32] = Sha3_256::digest(&archived).into();
        assert_eq!(old_digest, [82,104,66,3,154,28,13,138,47,186,89,131,41,54,63,57,79,237,147,91,63,102,172,192,247,77,114,235,184,243,181,22]);
        let stats = verify_legacy(&mut v, &ctx, &public, &[x], &archived).unwrap();
        assert_eq!(stats.opening_bytes, 50030 - 72 - 7 * 16);
        assert!(verify_for_folding(&mut v, &ctx, &public, &[x], &archived).is_err());
        assert!(verify_legacy(&mut v, &ctx, &public, &[x], &strict).is_err());
        archived[..8].copy_from_slice(b"LB-TGK-2");
        strict[..8].copy_from_slice(b"LB-TGK-1");
        assert!(verify(&mut v, &ctx, &public, &[x], &archived).is_err());
        assert!(verify_legacy(&mut v, &ctx, &public, &[x], &strict).is_err());
    }

    #[test]
    fn a_valid_tensor_opening_at_another_second_point_is_not_a_gkr_opening() {
        let (c, inputs, outputs) = fixture();
        let public = [(0, inputs[0])];
        let mut p = GKRProver::new(c);
        let mut bytes = prove(&mut p, &[0; 64], &inputs, &public, &outputs).unwrap().into_bytes();
        let mut v = GKRVerifier::new(p.into_circuit());
        let accepted = verify_for_folding(&mut v, &[0; 64], &public, &outputs, &bytes).unwrap();
        let terminal = accepted.proof().layer_proofs.last().unwrap();
        let u = &terminal.phase1_proof.final_point[..];
        let opening = TensorCommitment::new(&inputs, 4, &public).unwrap()
            .open(accepted.statement_id(), [u, u], [terminal.v_u; 2]).unwrap();
        let offset = bytes.len() - accepted.opening_stats().opening_bytes;
        bytes[offset..].copy_from_slice(&opening);
        assert!(verify(&mut v, &[0; 64], &public, &outputs, &bytes).is_err());
    }

    #[test]
    fn only_verifier_selected_circuit_context_public_wires_and_outputs_are_accepted() {
        let (mut c, inputs, outputs) = fixture();
        let ctx = [0x17; 64];
        let public = [(0, inputs[0]), (2, inputs[2])];
        let mut p = GKRProver::new(c.clone());
        let proof = prove(&mut p, &ctx, &inputs, &public, &outputs).unwrap();
        let mut v = GKRVerifier::new(p.into_circuit());
        let bytes = proof.as_bytes();
        let verified = verify_for_folding(&mut v, &ctx, &public, &outputs, bytes).unwrap();
        assert_eq!(verified.opening_stats().query_count, crate::research_tensor::QUERY_COUNT);
        assert!(verified.matches_circuit(&c));
        let mut other_ctx = ctx;
        other_ctx[63] ^= 1;
        assert!(verify(&mut v, &other_ctx, &public, &outputs, bytes).is_err());
        assert!(verify(&mut v, &ctx, &[(0, inputs[0]), (1, inputs[1])], &outputs, bytes).is_err());
        assert!(verify(&mut v, &ctx, &[(0, inputs[0]), (2, F::new(9))], &outputs, bytes).is_err());
        assert!(verify(&mut v, &ctx, &[public[1], public[0]], &outputs, bytes).is_err());
        assert!(verify(&mut v, &ctx, &[public[0], public[0]], &outputs, bytes).is_err());
        assert!(verify(&mut v, &ctx, &[(10, F::new(0))], &outputs, bytes).is_err());
        assert!(verify(&mut v, &ctx, &public, &[outputs[0], outputs[1], F::new(37)], bytes).is_err());
        assert!(verify(&mut v, &ctx, &public, &outputs[..2], bytes).is_err());
        c.layers[1].gates[0] = Gate::add(4, 0); // Same arithmetic, different wiring identity.
        assert!(!verified.matches_circuit(&c));
        assert!(verify(&mut GKRVerifier::new(c), &ctx, &public, &outputs, bytes).is_err());
    }

    #[test]
    fn rejects_legacy_frames_noncanonical_words_and_unconsumed_bytes() {
        let (c, inputs, outputs) = fixture();
        let ctx = [0; 64];
        let mut p = GKRProver::new(c.clone());
        p.evaluate(&inputs).unwrap();
        let legacy = p.prove(&mut Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN)).unwrap();
        let mut archived = GKRProofBundle::new(legacy, &c, &inputs).unwrap().encode().unwrap();
        let proof = prove(&mut p, &ctx, &inputs, &[], &outputs).unwrap();
        let mut v = GKRVerifier::new(p.into_circuit());
        let check = |v: &mut GKRVerifier, b: &[u8]| verify(v, &ctx, &[], &outputs, b);
        assert!(check(&mut v, &archived).is_err());
        archived.extend_from_slice(&proof.as_bytes()[TAG.len()..TAG.len() + 64]);
        assert!(check(&mut v, &archived).is_err());
        let mut bytes = proof.into_bytes();
        assert!(check(&mut v, &bytes[..bytes.len() - 1]).is_err());
        bytes.push(0);
        assert!(check(&mut v, &bytes).is_err());
        bytes.pop();
        let pos = TAG.len() + 64;
        bytes[pos..pos + 8].copy_from_slice(&crate::constants::MERSENNE_61_PRIME.to_be_bytes());
        assert!(check(&mut v, &bytes).is_err());
    }

    #[test]
    fn refuses_input_aliases_unknown_padding_and_false_prover_assignments() {
        let (c, inputs, outputs) = fixture();
        let ctx = [0; 64];
        let mut p = GKRProver::new(c.clone());
        assert!(prove(&mut p, &ctx, &inputs[..9], &[], &outputs).is_err());
        assert!(prove(&mut p, &ctx, &inputs, &[(1, F::new(8))], &outputs).is_err());
        assert!(prove(&mut p, &ctx, &inputs, &[], &[F::new(1); 3]).is_err());
        for gate in [Gate::input(1), Gate::new(GateType::Dummy, 0, 0)] {
            let mut invalid = c.clone();
            invalid.layers[0].gates[0] = gate;
            assert!(prove(&mut GKRProver::new(invalid), &ctx, &inputs, &[], &outputs).is_err());
        }
        let mut invalid = c;
        invalid.layers[0].bit_length += 1;
        assert!(prove(&mut GKRProver::new(invalid), &ctx, &inputs, &[], &outputs).is_err());
    }
}
