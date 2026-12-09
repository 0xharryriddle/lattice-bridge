//! GKR (Goldwasser-Kalai-Rothblum) Interactive Proof Protocol
//!
//! This prototype verifies a layered arithmetic circuit against explicit input and
//! output wires. Its verifier reads the wiring and input table; it is not a
//! succinct verifier for committed inputs.
//!
//! ## Protocol Overview
//!
//! Given a layered circuit C with d layers, the verifier wants to verify
//! that C(x) = y for public input x and output y.
//!
//! 1. Verifier picks random point r_d and claims V_d(r_d) = α
//!    where V_d is the multilinear extension of layer d values
//!
//! 2. For each layer i from d down to 1:
//!    - Run sumcheck to reduce claim about V_i(r_i) to claims about V_{i-1}
//!    - Verifier picks new random point r_{i-1}
//!
//! 3. At layer 0, check both openings against the explicitly supplied input wires.
//!    This is not an opening of a polynomial commitment.

#[path = "tensor_gkr.rs"]
pub mod tensor_gkr;
#[path = "rs_gkr.rs"]
pub mod rs_gkr;

use crate::circuit::{GateType, LayeredCircuit};
use crate::error::{DeVirgoError, Result};
use crate::field::{Field, FieldElement};
use crate::hash::Transcript;
use crate::polynomial::{LinearPoly, QuadraticPoly};
use crate::sumcheck::{SumcheckProof, SumcheckRoundProof};
use serde::{Deserialize, Serialize};

/// GKR proof for a single layer
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GKRLayerProof {
    /// Sumcheck proof for phase 1 (summing over u)
    pub phase1_proof: SumcheckProof,
    /// Sumcheck proof for phase 2 (summing over v)
    pub phase2_proof: SumcheckProof,
    /// Values V(u) and V(v) at the final points
    pub v_u: FieldElement,
    pub v_v: FieldElement,
}

/// Mandatory raw-proof marker, including when embedded outside a GKR proof bundle.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(try_from = "[u8; 8]", into = "[u8; 8]")]
pub struct GkrTranscriptV3;

impl GkrTranscriptV3 {
    // As a little-endian word this exceeds p: it cannot be the initial field
    // element of an untagged legacy bincode proof.
    pub(crate) const TAG: [u8; 8] = *b"LB-GKR-3";
}

impl From<GkrTranscriptV3> for [u8; 8] {
    fn from(_: GkrTranscriptV3) -> Self {
        GkrTranscriptV3::TAG
    }
}

impl TryFrom<[u8; 8]> for GkrTranscriptV3 {
    type Error = &'static str;

    fn try_from(tag: [u8; 8]) -> std::result::Result<Self, Self::Error> {
        (tag == Self::TAG)
            .then_some(Self)
            .ok_or("unsupported prototype GKR transcript: expected LB-GKR-3")
    }
}

/// Complete GKR proof
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GKRProof {
    /// Identifies the opening-bound prototype transcript, not the P128 profile.
    pub protocol: GkrTranscriptV3,
    /// Initial claim: alpha * V_L(r_0) + beta * V_L(r_1) at output layer
    pub initial_claim: FieldElement,
    /// Layer proofs from output to input
    pub layer_proofs: Vec<GKRLayerProof>,
    /// Final evaluation at input layer
    pub input_eval: FieldElement,
    /// Random points used
    pub final_r: Vec<FieldElement>,
}

impl GKRProof {
    /// Iterate over the received field words without copying the proof.
    pub fn field_elements(&self) -> impl Iterator<Item = &FieldElement> {
        [&self.initial_claim, &self.input_eval]
            .into_iter()
            .chain(&self.final_r)
            .chain(self.layer_proofs.iter().flat_map(|layer| {
                [&layer.v_u, &layer.v_v].into_iter().chain(
                    [&layer.phase1_proof, &layer.phase2_proof]
                        .into_iter()
                        .flat_map(|phase| {
                            [&phase.claimed_sum, &phase.final_value]
                                .into_iter()
                                .chain(&phase.final_point)
                                .chain(phase.round_proofs.iter().flat_map(|r| &r.poly_evals))
                        }),
                )
            }))
    }
}

/// GKR Prover
pub struct GKRProver {
    /// The circuit being proved
    circuit: LayeredCircuit,
    /// Computed circuit values for each layer
    circuit_values: Vec<Vec<FieldElement>>,
    /// Canonical `(circuit, explicit inputs)` digest from the last successful evaluation.
    statement_hash: Option<[u8; 32]>,
    /// Current prover state
    state: ProverState,
}

/// Prover state for sumcheck within GKR
struct ProverState {
    /// Current layer being processed
    layer_id: usize,
    /// Random coefficients for combining claims
    alpha: FieldElement,
    beta: FieldElement,
    /// Random points from previous layer
    r_0: Vec<FieldElement>,
    r_1: Vec<FieldElement>,
    /// Precomputed values for efficiency
    one_minus_r_0: Vec<FieldElement>,
    one_minus_r_1: Vec<FieldElement>,
    /// Arrays for sumcheck computation
    add_mult_sum: Vec<LinearPoly>,
    v_mult_add: Vec<LinearPoly>,
    add_v_array: Vec<LinearPoly>,
    /// Beta tables for efficient computation
    beta_g_r0_fhalf: Vec<FieldElement>,
    beta_g_r0_shalf: Vec<FieldElement>,
    beta_g_r1_fhalf: Vec<FieldElement>,
    beta_g_r1_shalf: Vec<FieldElement>,
    beta_u_fhalf: Vec<FieldElement>,
    beta_u_shalf: Vec<FieldElement>,
    /// Size tracking
    total_uv: usize,
    length_g: usize,
    length_u: usize,
    length_v: usize,
    /// Intermediate value
    v_u: FieldElement,
}

impl GKRProver {
    /// Create a new GKR prover for a circuit
    pub fn new(circuit: LayeredCircuit) -> Self {
        Self {
            circuit,
            circuit_values: Vec::new(),
            statement_hash: None,
            state: ProverState::default(),
        }
    }

    /// Release the prover state and return the circuit, so callers can verify without a copy.
    pub fn into_circuit(self) -> LayeredCircuit {
        self.circuit
    }

    /// Evaluate the circuit and store intermediate values
    pub fn evaluate(&mut self, inputs: &[FieldElement]) -> Result<Vec<FieldElement>> {
        self.statement_hash = None;
        GKRVerifier::validate_explicit_inputs(&self.circuit, inputs)?;
        self.circuit_values = self.circuit.evaluate(inputs)?;
        self.statement_hash = Some(crate::proof_format::compute_statement_hash(
            &self.circuit, inputs,
        )?);
        Ok(self.circuit_values.last().cloned().unwrap_or_default())
    }

    /// Generate the complete GKR proof
    pub fn prove(&mut self, transcript: &mut Transcript) -> Result<GKRProof> {
        let statement_hash = self.statement_hash.ok_or_else(|| {
            DeVirgoError::ProofError("circuit not evaluated".into())
        })?;
        if transcript.is_shake256() {
            return Err(DeVirgoError::ProofError("SHAKE tensor GKR requires its root-bound frame".into()));
        }
        self.prove_evaluated(&statement_hash, transcript)
    }

    // Only the explicit-input and committed-input entry points choose this binding.
    fn prove_evaluated(
        &mut self,
        statement_hash: &[u8; 32],
        transcript: &mut Transcript,
    ) -> Result<GKRProof> {
        let depth = self.circuit.total_depth;
        if depth < 2 || depth != self.circuit.layers.len() {
            return Err(DeVirgoError::ProofError(
                "GKR requires an input layer and at least one transition".into(),
            ));
        }
        let mut layer_proofs = Vec::with_capacity(depth - 1);

        // Initialize with random point at output layer
        let output_layer = &self.circuit.layers[depth - 1];
        let output_values = &self.circuit_values[depth - 1][..output_layer.gates.len()];
        (self.state.r_0, self.state.r_1) =
            transcript.gkr_output_points(statement_hash, output_values, output_layer.bit_length);
        (self.state.alpha, self.state.beta) = transcript.gkr_combiners();

        // Compute initial claim: alpha * V_L(r_0) + beta * V_L(r_1)
        // where V_L is the MLE of output layer values
        let v_r0 = Self::evaluate_mle(output_values, &self.state.r_0);
        let v_r1 = Self::evaluate_mle(output_values, &self.state.r_1);
        let initial_claim = self.state.alpha * v_r0 + self.state.beta * v_r1;

        #[cfg(debug_assertions)]
        eprintln!(
            "Prover: initial_claim={}, alpha={}, beta={}, v_r0={}, v_r1={}",
            initial_claim.real, self.state.alpha.real, self.state.beta.real, v_r0.real, v_r1.real
        );

        // Process each layer from output to input
        for layer_id in (1..depth).rev() {
            let layer_proof = self.prove_layer(layer_id, transcript)?;
            layer_proofs.push(layer_proof);
        }

        let input_eval = layer_proofs[depth - 2].v_u;

        Ok(GKRProof {
            protocol: GkrTranscriptV3,
            initial_claim,
            layer_proofs,
            input_eval,
            final_r: self.state.r_0.clone(),
        })
    }

    /// Evaluate multilinear extension at a point using streaming evaluation.
    /// Uses in-place folding with stride-1 (even/odd) pairs: O(n * 2^{n-1}) muls.
    /// point[i] corresponds to bit i (LSB-first) of the evaluation index.
    #[inline]
    fn evaluate_mle(values: &[FieldElement], point: &[FieldElement]) -> FieldElement {
        let n = point.len();
        let size = 1 << n;

        // Pad values if necessary
        let mut buf = Vec::with_capacity(size);
        buf.extend_from_slice(values);
        buf.resize(size, FieldElement::zero());

        let mut current_size = size;
        for &r in point.iter() {
            let half = current_size >> 1;
            let one_minus_r = FieldElement::one() - r;
            // Fold using stride-1 (even/odd) pairs to bind LSB first
            for j in 0..half {
                buf[j] = buf[2 * j] * one_minus_r + buf[2 * j + 1] * r;
            }
            current_size = half;
        }

        buf[0]
    }

    /// Prove a single layer transition
    fn prove_layer(
        &mut self,
        layer_id: usize,
        transcript: &mut Transcript,
    ) -> Result<GKRLayerProof> {
        let current_layer = &self.circuit.layers[layer_id];
        let prev_layer = &self.circuit.layers[layer_id - 1];

        let length_g = current_layer.bit_length;
        let length_u = prev_layer.bit_length;
        let length_v = prev_layer.bit_length;

        self.state.layer_id = layer_id;
        self.state.length_g = length_g;
        self.state.length_u = length_u;
        self.state.length_v = length_v;

        // Initialize precomputed values
        self.init_phase1()?;

        // Phase 1: Sumcheck over variable u
        // Returns (proof, r_u challenges collected during sumcheck)
        let (phase1_proof, r_u) = self.sumcheck_phase1_with_challenges(transcript)?;

        // Use r_u collected from sumcheck rounds (NOT from challenge_vector)
        let v_u = self.compute_v_u(&r_u);
        self.state.v_u = v_u;
        transcript.gkr_bind_u(&v_u);

        // Initialize phase 2
        self.init_phase2(&r_u)?;

        // Phase 2: Sumcheck over variable v
        // Returns (proof, r_v challenges collected during sumcheck)
        let (phase2_proof, r_v) = self.sumcheck_phase2_with_challenges(transcript)?;

        // Use r_v collected from sumcheck rounds (NOT from challenge_vector)
        let v_v = self.compute_v_v(&r_v);
        transcript.gkr_bind_v(&v_v);

        // Update state for next layer
        self.state.r_0 = r_u;
        self.state.r_1 = r_v;

        if layer_id > 1 {
            (self.state.alpha, self.state.beta) = transcript.gkr_combiners();
        }

        Ok(GKRLayerProof {
            phase1_proof,
            phase2_proof,
            v_u,
            v_v,
        })
    }

    /// Initialize phase 1 of the sumcheck
    fn init_phase1(&mut self) -> Result<()> {
        let layer = &self.circuit.layers[self.state.layer_id];
        let prev_layer = &self.circuit.layers[self.state.layer_id - 1];
        let prev_values = &self.circuit_values[self.state.layer_id - 1];

        let total_uv = 1 << prev_layer.bit_length;
        self.state.total_uv = total_uv;

        // Initialize arrays
        self.state.add_mult_sum = vec![LinearPoly::zero(); total_uv];
        self.state.v_mult_add = (0..total_uv)
            .map(|i| LinearPoly::constant(prev_values[i]))
            .collect();
        self.state.add_v_array = vec![LinearPoly::zero(); total_uv];

        // Precompute one_minus_r arrays
        self.state.one_minus_r_0 = self
            .state
            .r_0
            .iter()
            .map(|r| FieldElement::one() - *r)
            .collect();
        self.state.one_minus_r_1 = self
            .state
            .r_1
            .iter()
            .map(|r| FieldElement::one() - *r)
            .collect();

        // Precompute beta tables
        self.precompute_beta_g()?;

        // Process gates
        self.process_gates_phase1()?;

        Ok(())
    }

    /// Precompute beta tables for gate evaluation
    fn precompute_beta_g(&mut self) -> Result<()> {
        let length_g = self.state.length_g;
        let first_half = length_g / 2;
        let second_half = length_g - first_half;

        // Initialize with alpha and beta
        let half_size = 1 << (first_half.max(second_half) + 1);
        self.state.beta_g_r0_fhalf = vec![FieldElement::zero(); half_size];
        self.state.beta_g_r0_shalf = vec![FieldElement::zero(); half_size];
        self.state.beta_g_r1_fhalf = vec![FieldElement::zero(); half_size];
        self.state.beta_g_r1_shalf = vec![FieldElement::zero(); half_size];

        self.state.beta_g_r0_fhalf[0] = self.state.alpha;
        self.state.beta_g_r1_fhalf[0] = self.state.beta;
        self.state.beta_g_r0_shalf[0] = FieldElement::one();
        self.state.beta_g_r1_shalf[0] = FieldElement::one();

        // Build first half
        for i in 0..first_half {
            let r0 = self.state.r_0[i];
            let r1 = self.state.r_1[i];
            let one_minus_r0 = self.state.one_minus_r_0[i];
            let one_minus_r1 = self.state.one_minus_r_1[i];

            for j in 0..(1 << i) {
                self.state.beta_g_r0_fhalf[j | (1 << i)] = self.state.beta_g_r0_fhalf[j] * r0;
                self.state.beta_g_r0_fhalf[j] *= one_minus_r0;
                self.state.beta_g_r1_fhalf[j | (1 << i)] = self.state.beta_g_r1_fhalf[j] * r1;
                self.state.beta_g_r1_fhalf[j] *= one_minus_r1;
            }
        }

        // Build second half
        for i in 0..second_half {
            let r0 = self.state.r_0[i + first_half];
            let r1 = self.state.r_1[i + first_half];
            let one_minus_r0 = self.state.one_minus_r_0[i + first_half];
            let one_minus_r1 = self.state.one_minus_r_1[i + first_half];

            for j in 0..(1 << i) {
                self.state.beta_g_r0_shalf[j | (1 << i)] = self.state.beta_g_r0_shalf[j] * r0;
                self.state.beta_g_r0_shalf[j] *= one_minus_r0;
                self.state.beta_g_r1_shalf[j | (1 << i)] = self.state.beta_g_r1_shalf[j] * r1;
                self.state.beta_g_r1_shalf[j] *= one_minus_r1;
            }
        }

        Ok(())
    }

    /// Process gates for phase 1
    fn process_gates_phase1(&mut self) -> Result<()> {
        let layer = &self.circuit.layers[self.state.layer_id];
        let prev_values = &self.circuit_values[self.state.layer_id - 1];

        let first_half = self.state.length_g / 2;
        let mask_fhalf = (1 << first_half) - 1;

        for (i, gate) in layer.gates.iter().enumerate() {
            let beta_sum = self.state.beta_g_r0_fhalf[i & mask_fhalf]
                * self.state.beta_g_r0_shalf[i >> first_half]
                + self.state.beta_g_r1_fhalf[i & mask_fhalf]
                    * self.state.beta_g_r1_shalf[i >> first_half];

            match gate.gate_type {
                GateType::Add => {
                    let u = gate.u;
                    let v = gate.v;
                    self.state.add_v_array[u].b += prev_values[v] * beta_sum;
                    self.state.add_mult_sum[u].b += beta_sum;
                }
                GateType::Mul => {
                    let u = gate.u;
                    let v = gate.v;
                    self.state.add_mult_sum[u].b += prev_values[v] * beta_sum;
                }
                GateType::DirectRelay | GateType::Relay => {
                    let u = gate.u;
                    self.state.add_mult_sum[u].b += beta_sum;
                }
                GateType::Sum => {
                    for j in gate.u..gate.v {
                        self.state.add_mult_sum[j].b += beta_sum;
                    }
                }
                GateType::Not => {
                    let u = gate.u;
                    self.state.add_mult_sum[u].b -= beta_sum;
                    self.state.add_v_array[u].b += beta_sum;
                }
                GateType::Minus => {
                    let u = gate.u;
                    let v = gate.v;
                    self.state.add_v_array[u].b -= prev_values[v] * beta_sum;
                    self.state.add_mult_sum[u].b += beta_sum;
                }
                GateType::Xor => {
                    let u = gate.u;
                    let v = gate.v;
                    let v_val = prev_values[v];
                    self.state.add_v_array[u].b += v_val * beta_sum;
                    let two = FieldElement::new(2);
                    self.state.add_mult_sum[u].b =
                        self.state.add_mult_sum[u].b + beta_sum - two * v_val * beta_sum;
                }
                GateType::Naab => {
                    let u = gate.u;
                    let v = gate.v;
                    let v_val = prev_values[v];
                    self.state.add_v_array[u].b += v_val * beta_sum;
                    self.state.add_mult_sum[u].b -= v_val * beta_sum;
                }
                GateType::Lookup => {
                    return Err(DeVirgoError::ProofError(
                        "no GKR predicate for table lookup gates".into(),
                    ));
                }
                _ => {}
            }
        }

        Ok(())
    }

    /// Run phase 1 sumcheck and return collected challenges
    fn sumcheck_phase1_with_challenges(
        &mut self,
        transcript: &mut Transcript,
    ) -> Result<(SumcheckProof, Vec<FieldElement>)> {
        let claimed_sum = self.compute_current_sumcheck_claim();
        let mut round_proofs = Vec::with_capacity(self.state.length_u);
        let mut r_u = Vec::with_capacity(self.state.length_u);
        let mut previous_random = FieldElement::zero();
        let mut final_value = claimed_sum;

        for bit in 0..self.state.length_u {
            let poly = self.phase1_round(previous_random, bit);

            #[cfg(debug_assertions)]
            if bit == 0 {
                let first_round_sum = poly.c + poly.eval(FieldElement::one());
                eprintln!(
                    "Prover layer {} phase1 round 0: h(0)+h(1) = {}, h(0)={}, h(1)={}",
                    self.state.layer_id,
                    first_round_sum.real,
                    poly.c.real,
                    poly.eval(FieldElement::one()).real
                );
            }

            // Add to transcript
            transcript.append_field_element(b"p1_eval0", &poly.c);
            transcript.append_field_element(b"p1_eval1", &(poly.eval(FieldElement::one())));
            transcript.append_field_element(b"p1_eval2", &poly.eval(FieldElement::new(2)));

            round_proofs.push(SumcheckRoundProof {
                poly_evals: vec![
                    poly.c,
                    poly.eval(FieldElement::one()),
                    poly.eval(FieldElement::new(2)),
                ],
            });

            previous_random = transcript.challenge(b"p1_r");
            r_u.push(previous_random);
            final_value = round_proofs
                .last()
                .expect("phase 1 round proof must exist")
                .evaluate(previous_random);
        }

        Ok((
            SumcheckProof {
                claimed_sum,
                round_proofs,
                final_point: r_u.clone(),
                final_value,
            },
            r_u,
        ))
    }

    /// Single round of phase 1 sumcheck
    fn phase1_round(&mut self, previous_random: FieldElement, current_bit: usize) -> QuadraticPoly {
        let mut ret = QuadraticPoly::zero();
        let half = self.state.total_uv >> 1;

        for i in 0..half {
            let g_zero = i << 1;
            let g_one = (i << 1) | 1;

            if current_bit == 0 {
                self.state.v_mult_add[i].b = self.state.v_mult_add[g_zero].b;
                self.state.v_mult_add[i].a =
                    self.state.v_mult_add[g_one].b - self.state.v_mult_add[i].b;

                self.state.add_v_array[i].b = self.state.add_v_array[g_zero].b;
                self.state.add_v_array[i].a =
                    self.state.add_v_array[g_one].b - self.state.add_v_array[i].b;

                self.state.add_mult_sum[i].b = self.state.add_mult_sum[g_zero].b;
                self.state.add_mult_sum[i].a =
                    self.state.add_mult_sum[g_one].b - self.state.add_mult_sum[i].b;
            } else {
                self.state.v_mult_add[i].b = self.state.v_mult_add[g_zero].eval(previous_random);
                self.state.v_mult_add[i].a =
                    self.state.v_mult_add[g_one].eval(previous_random) - self.state.v_mult_add[i].b;

                self.state.add_v_array[i].b = self.state.add_v_array[g_zero].eval(previous_random);
                self.state.add_v_array[i].a = self.state.add_v_array[g_one].eval(previous_random)
                    - self.state.add_v_array[i].b;

                self.state.add_mult_sum[i].b =
                    self.state.add_mult_sum[g_zero].eval(previous_random);
                self.state.add_mult_sum[i].a = self.state.add_mult_sum[g_one].eval(previous_random)
                    - self.state.add_mult_sum[i].b;
            }

            // Compute contribution to polynomial
            let sum_ab = self.state.add_mult_sum[i].a + self.state.add_mult_sum[i].b;
            let v_ab = self.state.v_mult_add[i].a + self.state.v_mult_add[i].b;
            let full_prod = sum_ab * v_ab;
            let aa = self.state.add_mult_sum[i].a * self.state.v_mult_add[i].a;
            let bb = self.state.add_mult_sum[i].b * self.state.v_mult_add[i].b;
            let abba = full_prod - aa - bb;

            ret.a += aa;
            ret.b = ret.b + abba + self.state.add_v_array[i].a;
            ret.c = ret.c + bb + self.state.add_v_array[i].b;
        }

        self.state.total_uv >>= 1;
        ret
    }

    fn compute_current_sumcheck_claim(&self) -> FieldElement {
        self.state
            .add_mult_sum
            .iter()
            .zip(self.state.v_mult_add.iter())
            .zip(self.state.add_v_array.iter())
            .fold(FieldElement::zero(), |acc, ((mult, v_mult), add_v)| {
                acc + mult.b * v_mult.b + add_v.b
            })
    }

    fn init_phase2(&mut self, r_u: &[FieldElement]) -> Result<()> {
        // Initialize phase 2 state (similar to phase 1)
        let prev_layer = &self.circuit.layers[self.state.layer_id - 1];
        let prev_values = &self.circuit_values[self.state.layer_id - 1];

        let total_uv = 1 << prev_layer.bit_length;
        self.state.total_uv = total_uv;

        // Reset arrays
        self.state.add_mult_sum = vec![LinearPoly::zero(); total_uv];
        self.state.v_mult_add = (0..total_uv)
            .map(|i| LinearPoly::constant(prev_values[i]))
            .collect();
        self.state.add_v_array = vec![LinearPoly::zero(); total_uv];

        // Precompute beta_u tables
        self.precompute_beta_u(r_u)?;

        // Process gates for phase 2
        self.process_gates_phase2(r_u)?;

        Ok(())
    }

    fn precompute_beta_u(&mut self, r_u: &[FieldElement]) -> Result<()> {
        let length_u = self.state.length_u;
        let first_half = length_u / 2;
        let second_half = length_u - first_half;

        let half_size = 1 << (first_half.max(second_half) + 1);
        self.state.beta_u_fhalf = vec![FieldElement::zero(); half_size];
        self.state.beta_u_shalf = vec![FieldElement::zero(); half_size];

        self.state.beta_u_fhalf[0] = FieldElement::one();
        self.state.beta_u_shalf[0] = FieldElement::one();

        for i in 0..first_half {
            let r = r_u[i];
            let one_minus_r = FieldElement::one() - r;

            for j in 0..(1 << i) {
                self.state.beta_u_fhalf[j | (1 << i)] = self.state.beta_u_fhalf[j] * r;
                self.state.beta_u_fhalf[j] *= one_minus_r;
            }
        }

        for i in 0..second_half {
            let r = r_u[i + first_half];
            let one_minus_r = FieldElement::one() - r;

            for j in 0..(1 << i) {
                self.state.beta_u_shalf[j | (1 << i)] = self.state.beta_u_shalf[j] * r;
                self.state.beta_u_shalf[j] *= one_minus_r;
            }
        }

        Ok(())
    }

    fn process_gates_phase2(&mut self, r_u: &[FieldElement]) -> Result<()> {
        let layer = &self.circuit.layers[self.state.layer_id];
        let v_u = self.state.v_u;

        let first_u_half = self.state.length_u / 2;
        let mask_u_fhalf = (1 << first_u_half) - 1;
        let first_g_half = self.state.length_g / 2;
        let mask_g_fhalf = (1 << first_g_half) - 1;

        for (i, gate) in layer.gates.iter().enumerate() {
            let beta_g = self.state.beta_g_r0_fhalf[i & mask_g_fhalf]
                * self.state.beta_g_r0_shalf[i >> first_g_half]
                + self.state.beta_g_r1_fhalf[i & mask_g_fhalf]
                    * self.state.beta_g_r1_shalf[i >> first_g_half];

            match gate.gate_type {
                GateType::Add => {
                    let u = gate.u;
                    let v = gate.v;
                    let beta_u = self.state.beta_u_fhalf[u & mask_u_fhalf]
                        * self.state.beta_u_shalf[u >> first_u_half];
                    let tmp = beta_g * beta_u;
                    self.state.add_mult_sum[v].b += tmp;
                    self.state.add_v_array[v].b += tmp * v_u;
                }
                GateType::Mul => {
                    let u = gate.u;
                    let v = gate.v;
                    let beta_u = self.state.beta_u_fhalf[u & mask_u_fhalf]
                        * self.state.beta_u_shalf[u >> first_u_half];
                    let tmp = beta_g * beta_u * v_u;
                    self.state.add_mult_sum[v].b += tmp;
                }
                GateType::Not => {
                    let u = gate.u;
                    let beta_u = self.state.beta_u_fhalf[u & mask_u_fhalf]
                        * self.state.beta_u_shalf[u >> first_u_half];
                    let selector_v = 0;
                    let tmp = beta_g * beta_u;
                    self.state.add_v_array[selector_v].b += tmp * (FieldElement::one() - v_u);
                }
                GateType::Relay | GateType::DirectRelay => {
                    let u = gate.u;
                    let beta_u = self.state.beta_u_fhalf[u & mask_u_fhalf]
                        * self.state.beta_u_shalf[u >> first_u_half];
                    let selector_v = 0;
                    self.state.add_v_array[selector_v].b += beta_g * beta_u * v_u;
                }
                GateType::Sum => {
                    let selector_v = 0;
                    for u in gate.u..gate.v {
                        let beta_u = self.state.beta_u_fhalf[u & mask_u_fhalf]
                            * self.state.beta_u_shalf[u >> first_u_half];
                        self.state.add_v_array[selector_v].b += beta_g * beta_u * v_u;
                    }
                }
                GateType::Minus => {
                    let u = gate.u;
                    let v = gate.v;
                    let beta_u = self.state.beta_u_fhalf[u & mask_u_fhalf]
                        * self.state.beta_u_shalf[u >> first_u_half];
                    let tmp = beta_g * beta_u;
                    self.state.add_mult_sum[v].b -= tmp;
                    self.state.add_v_array[v].b += tmp * v_u;
                }
                GateType::Xor => {
                    let u = gate.u;
                    let v = gate.v;
                    let beta_u = self.state.beta_u_fhalf[u & mask_u_fhalf]
                        * self.state.beta_u_shalf[u >> first_u_half];
                    let tmp = beta_g * beta_u;
                    self.state.add_mult_sum[v].b +=
                        tmp * (FieldElement::one() - FieldElement::new(2) * v_u);
                    self.state.add_v_array[v].b += tmp * v_u;
                }
                GateType::Naab => {
                    let u = gate.u;
                    let v = gate.v;
                    let beta_u = self.state.beta_u_fhalf[u & mask_u_fhalf]
                        * self.state.beta_u_shalf[u >> first_u_half];
                    self.state.add_mult_sum[v].b += beta_g * beta_u * (FieldElement::one() - v_u);
                }
                _ => {}
            }
        }

        Ok(())
    }

    fn sumcheck_phase2_with_challenges(
        &mut self,
        transcript: &mut Transcript,
    ) -> Result<(SumcheckProof, Vec<FieldElement>)> {
        let claimed_sum = self.compute_current_sumcheck_claim();
        let mut round_proofs = Vec::with_capacity(self.state.length_v);
        let mut r_v = Vec::with_capacity(self.state.length_v);
        let mut previous_random = FieldElement::zero();
        let mut final_value = claimed_sum;

        for bit in 0..self.state.length_v {
            let poly = self.phase2_round(previous_random, bit);

            transcript.append_field_element(b"p2_eval0", &poly.c);
            transcript.append_field_element(b"p2_eval1", &(poly.eval(FieldElement::one())));
            transcript.append_field_element(b"p2_eval2", &poly.eval(FieldElement::new(2)));

            round_proofs.push(SumcheckRoundProof {
                poly_evals: vec![
                    poly.c,
                    poly.eval(FieldElement::one()),
                    poly.eval(FieldElement::new(2)),
                ],
            });

            previous_random = transcript.challenge(b"p2_r");
            r_v.push(previous_random);
            final_value = round_proofs
                .last()
                .expect("phase 2 round proof must exist")
                .evaluate(previous_random);
        }

        Ok((
            SumcheckProof {
                claimed_sum,
                round_proofs,
                final_point: r_v.clone(),
                final_value,
            },
            r_v,
        ))
    }

    fn phase2_round(&mut self, previous_random: FieldElement, current_bit: usize) -> QuadraticPoly {
        // Similar to phase1_round
        let mut ret = QuadraticPoly::zero();
        let half = self.state.total_uv >> 1;

        for i in 0..half {
            let g_zero = i << 1;
            let g_one = (i << 1) | 1;

            if current_bit == 0 {
                self.state.v_mult_add[i].b = self.state.v_mult_add[g_zero].b;
                self.state.v_mult_add[i].a =
                    self.state.v_mult_add[g_one].b - self.state.v_mult_add[i].b;

                self.state.add_v_array[i].b = self.state.add_v_array[g_zero].b;
                self.state.add_v_array[i].a =
                    self.state.add_v_array[g_one].b - self.state.add_v_array[i].b;

                self.state.add_mult_sum[i].b = self.state.add_mult_sum[g_zero].b;
                self.state.add_mult_sum[i].a =
                    self.state.add_mult_sum[g_one].b - self.state.add_mult_sum[i].b;
            } else {
                self.state.v_mult_add[i].b = self.state.v_mult_add[g_zero].eval(previous_random);
                self.state.v_mult_add[i].a =
                    self.state.v_mult_add[g_one].eval(previous_random) - self.state.v_mult_add[i].b;

                self.state.add_v_array[i].b = self.state.add_v_array[g_zero].eval(previous_random);
                self.state.add_v_array[i].a = self.state.add_v_array[g_one].eval(previous_random)
                    - self.state.add_v_array[i].b;

                self.state.add_mult_sum[i].b =
                    self.state.add_mult_sum[g_zero].eval(previous_random);
                self.state.add_mult_sum[i].a = self.state.add_mult_sum[g_one].eval(previous_random)
                    - self.state.add_mult_sum[i].b;
            }

            let sum_ab = self.state.add_mult_sum[i].a + self.state.add_mult_sum[i].b;
            let v_ab = self.state.v_mult_add[i].a + self.state.v_mult_add[i].b;
            let full_prod = sum_ab * v_ab;
            let aa = self.state.add_mult_sum[i].a * self.state.v_mult_add[i].a;
            let bb = self.state.add_mult_sum[i].b * self.state.v_mult_add[i].b;
            let abba = full_prod - aa - bb;

            ret.a += aa;
            ret.b = ret.b + abba + self.state.add_v_array[i].a;
            ret.c = ret.c + bb + self.state.add_v_array[i].b;
        }

        self.state.total_uv >>= 1;
        ret
    }

    fn compute_v_u(&self, r_u: &[FieldElement]) -> FieldElement {
        let prev_values = &self.circuit_values[self.state.layer_id - 1];
        Self::evaluate_mle(prev_values, r_u)
    }

    fn compute_v_v(&self, r_v: &[FieldElement]) -> FieldElement {
        let prev_values = &self.circuit_values[self.state.layer_id - 1];
        Self::evaluate_mle(prev_values, r_v)
    }
}

impl Default for ProverState {
    fn default() -> Self {
        Self {
            layer_id: 0,
            alpha: FieldElement::zero(),
            beta: FieldElement::zero(),
            r_0: Vec::new(),
            r_1: Vec::new(),
            one_minus_r_0: Vec::new(),
            one_minus_r_1: Vec::new(),
            add_mult_sum: Vec::new(),
            v_mult_add: Vec::new(),
            add_v_array: Vec::new(),
            beta_g_r0_fhalf: Vec::new(),
            beta_g_r0_shalf: Vec::new(),
            beta_g_r1_fhalf: Vec::new(),
            beta_g_r1_shalf: Vec::new(),
            beta_u_fhalf: Vec::new(),
            beta_u_shalf: Vec::new(),
            total_uv: 0,
            length_g: 0,
            length_u: 0,
            length_v: 0,
            v_u: FieldElement::zero(),
        }
    }
}

/// GKR Verifier
///
/// Implements the verifier side of the GKR protocol following Virgo's verifier_fast_track.cpp.
/// The verifier performs the following checks for each layer:
/// 1. Verify sumcheck proofs for Phase 1 (binding u variables)
/// 2. Verify sumcheck proofs for Phase 2 (binding v variables)  
/// 3. Compute predicate values (add, mult, etc.) and verify consistency
/// 4. At the input layer, verify against the actual input
pub struct GKRVerifier {
    circuit: LayeredCircuit,
    /// Precomputed beta tables for efficiency (split into halves like Virgo)
    beta_g_r0_first_half: Vec<FieldElement>,
    beta_g_r0_second_half: Vec<FieldElement>,
    beta_g_r1_first_half: Vec<FieldElement>,
    beta_g_r1_second_half: Vec<FieldElement>,
    beta_u_first_half: Vec<FieldElement>,
    beta_u_second_half: Vec<FieldElement>,
    beta_v_first_half: Vec<FieldElement>,
    beta_v_second_half: Vec<FieldElement>,
}

#[derive(Clone, Copy)]
enum InputBinding<'a> {
    Explicit(&'a [FieldElement]),
    Tensor(&'a [u8; 32]),
}

impl GKRVerifier {
    pub fn new(circuit: LayeredCircuit) -> Self {
        let max_bit_length = circuit
            .layers
            .iter()
            .map(|l| l.gates.len().next_power_of_two().ilog2() as usize)
            .max()
            .unwrap_or(0);

        let first_half = max_bit_length / 2;
        let second_half = max_bit_length - first_half;

        Self {
            circuit,
            beta_g_r0_first_half: vec![FieldElement::zero(); 1 << first_half],
            beta_g_r0_second_half: vec![FieldElement::zero(); 1 << second_half],
            beta_g_r1_first_half: vec![FieldElement::zero(); 1 << first_half],
            beta_g_r1_second_half: vec![FieldElement::zero(); 1 << second_half],
            beta_u_first_half: vec![FieldElement::zero(); 1 << first_half],
            beta_u_second_half: vec![FieldElement::zero(); 1 << second_half],
            beta_v_first_half: vec![FieldElement::zero(); 1 << first_half],
            beta_v_second_half: vec![FieldElement::zero(); 1 << second_half],
        }
    }

    /// Release the verifier workspace and return its independently selected circuit.
    pub fn into_circuit(self) -> LayeredCircuit {
        self.circuit
    }

    /// Public GKR verification entry point.
    ///
    /// This verifier currently supports the gate subset enforced by
    /// [`Self::validate_statement`] and a scalar output claim.
    pub fn verify(
        &mut self,
        proof: &GKRProof,
        inputs: &[FieldElement],
        output_claim: FieldElement,
        transcript: &mut Transcript,
    ) -> Result<bool> {
        self.verify_with_output_values(proof, inputs, &[output_claim], transcript)
    }

    /// Public GKR verification entry point for a full output layer.
    ///
    /// This verifier supports the same gate subset enforced by
    /// [`Self::validate_statement`], including multi-output output
    /// layers whose MLE claim is derived from the supplied output values.
    pub fn verify_with_output_values(
        &mut self,
        proof: &GKRProof,
        inputs: &[FieldElement],
        output_values: &[FieldElement],
        transcript: &mut Transcript,
    ) -> Result<bool> {
        if transcript.is_shake256() {
            return Err(DeVirgoError::VerificationError("raw GKR v3 requires its archival transcript".into()));
        }
        Self::validate_statement(&self.circuit, inputs)?;
        if proof.field_elements().chain(output_values).any(|v| !Self::canonical(v)) {
            return Err(DeVirgoError::InvalidInput("noncanonical GKR field component".into()));
        }
        self.verify_transcript_reduction(proof, InputBinding::Explicit(inputs), output_values, transcript)?;
        Ok(true)
    }

    /// Strict internal validation helper.
    ///
    /// This method replays the prover with the original witness and compares the
    /// regenerated proof byte-for-byte. It is intentionally explicit because it
    /// is not a public verifier and must not be used as a production verification
    /// boundary.
    pub fn verify_with_witness_replay(
        &mut self,
        proof: &GKRProof,
        inputs: &[FieldElement],
        output_claim: FieldElement,
        transcript: &mut Transcript,
    ) -> Result<bool> {
        let mut public_transcript = transcript.clone();
        self.verify(proof, inputs, output_claim, &mut public_transcript)?;
        self.verify_replayed_proof(proof, inputs, output_claim, transcript)?;

        Ok(true)
    }

    fn verify_replayed_proof(
        &self,
        proof: &GKRProof,
        inputs: &[FieldElement],
        output_claim: FieldElement,
        transcript: &mut Transcript,
    ) -> Result<()> {
        let mut replay_prover = GKRProver::new(self.circuit.clone());
        let outputs = replay_prover.evaluate(inputs)?;
        let actual_output_claim = outputs.first().copied().ok_or_else(|| {
            DeVirgoError::VerificationError("circuit produced no outputs".to_string())
        })?;

        if actual_output_claim != output_claim {
            return Err(DeVirgoError::VerificationError(format!(
                "output claim mismatch: expected {}, got {}",
                actual_output_claim.real, output_claim.real
            )));
        }

        let expected_proof = replay_prover.prove(transcript)?;
        Self::compare_proofs(&expected_proof, proof)
    }

    fn compare_proofs(expected: &GKRProof, actual: &GKRProof) -> Result<()> {
        if expected.initial_claim != actual.initial_claim {
            return Err(DeVirgoError::VerificationError(
                "initial claim mismatch".to_string(),
            ));
        }

        if expected.layer_proofs.len() != actual.layer_proofs.len() {
            return Err(DeVirgoError::VerificationError(format!(
                "layer proof count mismatch: expected {}, got {}",
                expected.layer_proofs.len(),
                actual.layer_proofs.len()
            )));
        }

        for (layer_idx, (expected_layer, actual_layer)) in expected
            .layer_proofs
            .iter()
            .zip(actual.layer_proofs.iter())
            .enumerate()
        {
            if expected_layer.v_u != actual_layer.v_u {
                return Err(DeVirgoError::VerificationError(format!(
                    "layer {} v_u mismatch",
                    layer_idx
                )));
            }

            if expected_layer.v_v != actual_layer.v_v {
                return Err(DeVirgoError::VerificationError(format!(
                    "layer {} v_v mismatch",
                    layer_idx
                )));
            }

            Self::compare_sumcheck_proof(
                "phase1",
                layer_idx,
                &expected_layer.phase1_proof,
                &actual_layer.phase1_proof,
            )?;
            Self::compare_sumcheck_proof(
                "phase2",
                layer_idx,
                &expected_layer.phase2_proof,
                &actual_layer.phase2_proof,
            )?;
        }

        if expected.input_eval != actual.input_eval {
            return Err(DeVirgoError::VerificationError(
                "input evaluation mismatch".to_string(),
            ));
        }

        if expected.final_r != actual.final_r {
            return Err(DeVirgoError::VerificationError(
                "final input point mismatch".to_string(),
            ));
        }

        Ok(())
    }

    fn compare_sumcheck_proof(
        phase: &str,
        layer_idx: usize,
        expected: &SumcheckProof,
        actual: &SumcheckProof,
    ) -> Result<()> {
        if expected.claimed_sum != actual.claimed_sum {
            return Err(DeVirgoError::VerificationError(format!(
                "layer {} {} claimed sum mismatch",
                layer_idx, phase
            )));
        }

        if expected.round_proofs.len() != actual.round_proofs.len() {
            return Err(DeVirgoError::VerificationError(format!(
                "layer {} {} round count mismatch: expected {}, got {}",
                layer_idx,
                phase,
                expected.round_proofs.len(),
                actual.round_proofs.len()
            )));
        }

        for (round_idx, (expected_round, actual_round)) in expected
            .round_proofs
            .iter()
            .zip(actual.round_proofs.iter())
            .enumerate()
        {
            if expected_round.poly_evals != actual_round.poly_evals {
                return Err(DeVirgoError::VerificationError(format!(
                    "layer {} {} round {} polynomial mismatch",
                    layer_idx, phase, round_idx
                )));
            }
        }

        if expected.final_point != actual.final_point {
            return Err(DeVirgoError::VerificationError(format!(
                "layer {} {} final point mismatch",
                layer_idx, phase
            )));
        }

        if expected.final_value != actual.final_value {
            return Err(DeVirgoError::VerificationError(format!(
                "layer {} {} final value mismatch",
                layer_idx, phase
            )));
        }

        Ok(())
    }

    fn verify_transcript_reduction(
        &mut self,
        proof: &GKRProof,
        binding: InputBinding<'_>,
        output_values: &[FieldElement],
        transcript: &mut Transcript,
    ) -> Result<([Vec<FieldElement>; 2], [FieldElement; 2])> {
        let depth = self.circuit.total_depth;
        if proof.layer_proofs.len() != depth.saturating_sub(1) {
            return Err(DeVirgoError::VerificationError(format!(
                "layer proof count mismatch: expected {}, got {}",
                depth.saturating_sub(1),
                proof.layer_proofs.len()
            )));
        }

        let output_layer = self.circuit.layers.last().ok_or_else(|| {
            DeVirgoError::VerificationError("circuit has no output layer".to_string())
        })?;
        if output_values.len() != output_layer.gates.len() {
            return Err(DeVirgoError::VerificationError(format!(
                "output layer size mismatch: expected {}, got {}",
                output_layer.gates.len(),
                output_values.len()
            )));
        }

        let statement_hash = match binding {
            InputBinding::Explicit(inputs) => crate::proof_format::compute_statement_hash(&self.circuit, inputs)?,
            InputBinding::Tensor(id) => *id,
        };
        let (mut r_0, mut r_1) =
            transcript.gkr_output_points(&statement_hash, output_values, output_layer.bit_length);
        let (mut alpha, mut beta) = transcript.gkr_combiners();

        let expected_initial_claim = alpha * GKRProver::evaluate_mle(output_values, &r_0)
            + beta * GKRProver::evaluate_mle(output_values, &r_1);
        if proof.initial_claim != expected_initial_claim {
            return Err(DeVirgoError::VerificationError(format!(
                "initial claim mismatch: expected {}, got {}",
                expected_initial_claim.real, proof.initial_claim.real
            )));
        }

        // Use the initial claim from the proof
        let mut alpha_beta_sum = proof.initial_claim;

        // Verify each layer from output to input
        for layer_idx in (1..depth).rev() {
            let layer_proof = &proof.layer_proofs[depth - 1 - layer_idx];
            let prev_bit_len = self.bit_length(layer_idx - 1);

            let (r_u, phase1_final_claim) = self.verify_sumcheck_phase(
                &layer_proof.phase1_proof,
                alpha_beta_sum,
                prev_bit_len,
                transcript,
                b"p1_eval0",
                b"p1_eval1",
                b"p1_eval2",
                b"p1_r",
                layer_idx,
                "phase 1",
            )?;

            Self::fill_basis(
                &r_u, FieldElement::one(), &mut self.beta_u_first_half, &mut self.beta_u_second_half,
            );
            if let (1, InputBinding::Explicit(inputs)) = (layer_idx, binding) {
                let expected = self.input_opening(
                    inputs, &self.beta_u_first_half, &self.beta_u_second_half,
                );
                if layer_proof.v_u != expected || proof.input_eval != expected {
                    return Err(DeVirgoError::InvalidInputOpening("u"));
                }
            }
            transcript.gkr_bind_u(&layer_proof.v_u);
            let (r_v, phase2_final_claim) = self.verify_sumcheck_phase(
                &layer_proof.phase2_proof,
                phase1_final_claim,
                prev_bit_len,
                transcript,
                b"p2_eval0",
                b"p2_eval1",
                b"p2_eval2",
                b"p2_r",
                layer_idx,
                "phase 2",
            )?;
            transcript.gkr_bind_v(&layer_proof.v_v);

            Self::fill_basis(
                &r_v, FieldElement::one(), &mut self.beta_v_first_half, &mut self.beta_v_second_half,
            );
            if let (1, InputBinding::Explicit(inputs)) = (layer_idx, binding) {
                let expected = self.input_opening(
                    inputs, &self.beta_v_first_half, &self.beta_v_second_half,
                );
                if layer_proof.v_v != expected {
                    return Err(DeVirgoError::InvalidInputOpening("v"));
                }
            }
            Self::fill_basis(
                &r_0, alpha, &mut self.beta_g_r0_first_half, &mut self.beta_g_r0_second_half,
            );
            Self::fill_basis(
                &r_1, beta, &mut self.beta_g_r1_first_half, &mut self.beta_g_r1_second_half,
            );

            let predicates = self.compute_predicates(layer_idx);

            let v_u = layer_proof.v_u;
            let v_v = layer_proof.v_v;

            let expected = predicates.add * (v_u + v_v)
                + predicates.mult * v_u * v_v
                + predicates.not * (FieldElement::one() - v_u)
                + predicates.minus * (v_u - v_v)
                + predicates.xor * (v_u + v_v - FieldElement::new(2) * v_u * v_v)
                + predicates.naab * (v_v - v_u * v_v)
                + predicates.sum * v_u
                + predicates.relay * v_u;

            #[cfg(debug_assertions)]
            eprintln!(
                "Layer {}: alpha_beta_sum={}, expected={}, v_u={}, v_v={}, preds: add={}, mult={}, relay={}",
                layer_idx,
                phase2_final_claim.real,
                expected.real,
                v_u.real,
                v_v.real,
                predicates.add.real,
                predicates.mult.real,
                predicates.relay.real
            );

            if phase2_final_claim != expected {
                return Err(DeVirgoError::VerificationError(format!(
                    "predicate check failed at layer {}: expected {}, got {}",
                    layer_idx, expected.real, phase2_final_claim.real
                )));
            }

            if layer_idx > 1 {
                (alpha, beta) = transcript.gkr_combiners();
                alpha_beta_sum = alpha * v_u + beta * v_v;
            }

            // Move to next layer
            r_0 = r_u;
            r_1 = r_v;
        }

        if proof.final_r != r_0 {
            return Err(DeVirgoError::VerificationError(
                "final random point mismatch".to_string(),
            ));
        }

        let last = &proof.layer_proofs[depth - 2];
        if proof.input_eval != last.v_u {
            return Err(DeVirgoError::InvalidInputOpening("u"));
        }
        Ok(([r_0, r_1], [last.v_u, last.v_v]))
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_sumcheck_phase(
        &self,
        proof: &SumcheckProof,
        claimed_sum: FieldElement,
        expected_rounds: usize,
        transcript: &mut Transcript,
        eval0_label: &[u8],
        eval1_label: &[u8],
        eval2_label: &[u8],
        challenge_label: &[u8],
        layer_idx: usize,
        phase_name: &str,
    ) -> Result<(Vec<FieldElement>, FieldElement)> {
        if proof.claimed_sum != claimed_sum {
            return Err(DeVirgoError::VerificationError(format!(
                "layer {} {} claimed sum mismatch: expected {}, got {}",
                layer_idx, phase_name, claimed_sum.real, proof.claimed_sum.real
            )));
        }

        if proof.round_proofs.len() != expected_rounds {
            return Err(DeVirgoError::VerificationError(format!(
                "layer {} {} round count mismatch: expected {}, got {}",
                layer_idx,
                phase_name,
                expected_rounds,
                proof.round_proofs.len()
            )));
        }

        let mut current_claim = claimed_sum;
        let mut final_point = Vec::with_capacity(proof.round_proofs.len());

        for (round, round_proof) in proof.round_proofs.iter().enumerate() {
            if round_proof.poly_evals.len() != 3 {
                return Err(DeVirgoError::VerificationError(format!(
                    "layer {layer_idx} {phase_name} round {round} requires three quadratic evaluations"
                )));
            }

            transcript.append_field_element(eval0_label, &round_proof.poly_evals[0]);
            transcript.append_field_element(eval1_label, &round_proof.poly_evals[1]);
            transcript.append_field_element(eval2_label, &round_proof.poly_evals[2]);

            let sum = round_proof.poly_evals[0] + round_proof.poly_evals[1];
            if sum != current_claim {
                return Err(DeVirgoError::VerificationError(format!(
                    "layer {} {} sumcheck failed at round {}: expected {}, got {}",
                    layer_idx, phase_name, round, current_claim.real, sum.real
                )));
            }

            let challenge = transcript.challenge(challenge_label);
            final_point.push(challenge);
            current_claim = round_proof.evaluate(challenge);
        }

        if proof.final_point != final_point {
            return Err(DeVirgoError::VerificationError(format!(
                "layer {} {} final point mismatch",
                layer_idx, phase_name
            )));
        }

        if proof.final_value != current_claim {
            return Err(DeVirgoError::VerificationError(format!(
                "layer {} {} final value mismatch: expected {}, got {}",
                layer_idx, phase_name, current_claim.real, proof.final_value.real
            )));
        }

        Ok((final_point, current_claim))
    }

    fn canonical(value: &FieldElement) -> bool {
        let p = crate::constants::MERSENNE_61_PRIME;
        value.real < p && value.img < p
    }

    // The standalone circuit evaluator zero-fills missing inputs; GKR statements
    // cannot. Check only explicit assignments here, not the downstream gate family.
    fn validate_explicit_inputs(circuit: &LayeredCircuit, inputs: &[FieldElement]) -> Result<()> {
        if !inputs.iter().all(Self::canonical) {
            return Err(DeVirgoError::InvalidInput("noncanonical GKR input component".into()));
        }
        if let Some(input) = circuit.input_layer() {
            if let Some(gate) = input.gates.iter().find(|g| g.gate_type == GateType::Input && g.u >= inputs.len()) {
                return Err(DeVirgoError::InvalidInput(format!("missing explicit input at index {}", gate.u)));
            }
        }
        Ok(())
    }

    /// Check the actual arithmetic gate family and availability of explicit inputs.
    /// Padded wires and input-layer `Dummy` wires are zero; referenced inputs are never optional.
    pub fn validate_statement(circuit: &LayeredCircuit, inputs: &[FieldElement]) -> Result<()> {
        if circuit.layers.len() < 2 || circuit.total_depth != circuit.layers.len() {
            return Err(DeVirgoError::VerificationError(
                "GKR requires an input layer and at least one transition".into(),
            ));
        }
        Self::validate_explicit_inputs(circuit, inputs)?;
        Self::validate_wiring(circuit)
    }

    fn validate_wiring(circuit: &LayeredCircuit) -> Result<()> {
        let mut prev_size = 0;
        for (layer_idx, layer) in circuit.layers.iter().enumerate() {
            let size = layer.gates.len().next_power_of_two();
            if layer.gates.is_empty() || layer.bit_length != size.ilog2() as usize {
                return Err(DeVirgoError::VerificationError(format!(
                    "invalid width for layer {layer_idx}"
                )));
            }
            for gate in &layer.gates {
                if layer_idx == 0 {
                    match gate.gate_type {
                        GateType::Input | GateType::Dummy => (),
                        _ => return Err(DeVirgoError::VerificationError(
                            "non-input gate in input layer".into(),
                        )),
                    }
                    continue;
                }
                let valid = match gate.gate_type {
                    GateType::Add | GateType::Mul | GateType::Minus | GateType::Xor | GateType::Naab => {
                        gate.u < prev_size && gate.v < prev_size
                    }
                    GateType::Not | GateType::Relay | GateType::DirectRelay => gate.u < prev_size,
                    GateType::Sum => gate.u <= gate.v && gate.v <= prev_size,
                    GateType::Input | GateType::Dummy | GateType::Lookup => {
                        return Err(DeVirgoError::VerificationError(format!(
                            "invalid gate type {:?} in non-input layer {layer_idx}", gate.gate_type
                        )));
                    }
                };
                if !valid {
                    return Err(DeVirgoError::VerificationError(format!(
                        "invalid wire index in layer {layer_idx}"
                    )));
                }
            }
            prev_size = size;
        }
        Ok(())
    }

    /// Factored LSB-first Boolean basis. One table carries the claim coefficient.
    fn fill_basis(
        point: &[FieldElement],
        weight: FieldElement,
        first: &mut [FieldElement],
        second: &mut [FieldElement],
    ) {
        let (lo, hi) = point.split_at(point.len() / 2);
        for (coords, table, initial) in [(lo, first, weight), (hi, second, FieldElement::one())] {
            table[0] = initial;
            for (bit, &r) in coords.iter().enumerate() {
                let (zero, one) = table.split_at_mut(1 << bit);
                for (z, o) in zero.iter_mut().zip(one) {
                    *o = *z * r;
                    *z -= *o;
                }
            }
        }
    }

    /// Compute predicate values for each gate type
    fn compute_predicates(&self, depth: usize) -> PredicateValues {
        let layer = &self.circuit.layers[depth];
        let g_bit_len = self.bit_length(depth);
        let uv_bit_len = if depth > 0 {
            self.bit_length(depth - 1)
        } else {
            0
        };

        let first_half_g = g_bit_len / 2;
        let first_half_uv = uv_bit_len / 2;
        let mask_g_fhalf = (1 << first_half_g) - 1;
        let mask_uv_fhalf = (1 << first_half_uv) - 1;

        let mut predicates = PredicateValues::default();

        for (i, gate) in layer.gates.iter().enumerate() {
            let g_first = i & mask_g_fhalf;
            let g_second = i >> first_half_g;

            let beta_g = self
                .beta_g_r0_first_half
                .get(g_first)
                .copied()
                .unwrap_or(FieldElement::zero())
                * self
                    .beta_g_r0_second_half
                    .get(g_second)
                    .copied()
                    .unwrap_or(FieldElement::one())
                + self
                    .beta_g_r1_first_half
                    .get(g_first)
                    .copied()
                    .unwrap_or(FieldElement::zero())
                    * self
                        .beta_g_r1_second_half
                        .get(g_second)
                        .copied()
                        .unwrap_or(FieldElement::one());

            let u = gate.u;
            let v = gate.v;
            let u_first = u & mask_uv_fhalf;
            let u_second = u >> first_half_uv;
            let v_first = v & mask_uv_fhalf;
            let v_second = v >> first_half_uv;

            let beta_u = self
                .beta_u_first_half
                .get(u_first)
                .copied()
                .unwrap_or(FieldElement::zero())
                * self
                    .beta_u_second_half
                    .get(u_second)
                    .copied()
                    .unwrap_or(FieldElement::one());
            let beta_v = self
                .beta_v_first_half
                .get(v_first)
                .copied()
                .unwrap_or(FieldElement::zero())
                * self
                    .beta_v_second_half
                    .get(v_second)
                    .copied()
                    .unwrap_or(FieldElement::one());

            let uv_value = beta_u * beta_v;
            let contribution = beta_g * uv_value;
            let beta_v_0 = self
                .beta_v_first_half
                .first()
                .copied()
                .unwrap_or(FieldElement::one())
                * self
                    .beta_v_second_half
                    .first()
                    .copied()
                    .unwrap_or(FieldElement::one());

            match gate.gate_type {
                GateType::Add => predicates.add += contribution,
                GateType::Mul => predicates.mult += contribution,
                GateType::Not => predicates.not += beta_g * beta_u * beta_v_0,
                GateType::Minus => predicates.minus += contribution,
                GateType::Xor => predicates.xor += contribution,
                GateType::Naab => predicates.naab += contribution,
                GateType::Relay | GateType::DirectRelay => {
                    predicates.relay += beta_g * beta_u * beta_v_0;
                }
                GateType::Sum => {
                    // Sum gate sums over a range [u, v)
                    for j in u..v {
                        let j_first = j & mask_uv_fhalf;
                        let j_second = j >> first_half_uv;
                        let beta_u_j = self
                            .beta_u_first_half
                            .get(j_first)
                            .copied()
                            .unwrap_or(FieldElement::zero())
                            * self
                                .beta_u_second_half
                                .get(j_second)
                                .copied()
                                .unwrap_or(FieldElement::one());
                        predicates.sum += beta_g * beta_v_0 * beta_u_j;
                    }
                }
                _ => {}
            }
        }

        predicates
    }

    /// Domain padding and constant-zero input wires do not contribute to the opening.
    fn input_opening(
        &self,
        inputs: &[FieldElement],
        first: &[FieldElement],
        second: &[FieldElement],
    ) -> FieldElement {
        let layer = &self.circuit.layers[0];
        let bits = layer.bit_length / 2;
        let mask = (1 << bits) - 1;
        let mut value = FieldElement::zero();
        for (i, gate) in layer.gates.iter().enumerate() {
            if gate.gate_type == GateType::Input {
                value += inputs[gate.u] * first[i & mask] * second[i >> bits];
            }
        }
        value
    }

    /// Get bit length for a layer
    fn bit_length(&self, layer_idx: usize) -> usize {
        if layer_idx >= self.circuit.layers.len() {
            return 0;
        }
        // Use the stored bit_length from the layer to ensure consistency
        self.circuit.layers[layer_idx].bit_length
    }
}

/// Predicate values for different gate types
#[derive(Default)]
struct PredicateValues {
    add: FieldElement,
    mult: FieldElement,
    not: FieldElement,
    minus: FieldElement,
    xor: FieldElement,
    naab: FieldElement,
    sum: FieldElement,
    relay: FieldElement,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{CircuitBuilder, Gate};

    #[test]
    fn failed_explicit_evaluation_invalidates_the_previous_assignment() {
        let mut b = CircuitBuilder::new();
        b.add_layer(vec![Gate::input(2), Gate::input(0)]).add_layer(vec![Gate::mul(0, 1)]);
        let mut p = GKRProver::new(b.build());
        let full = [2, 3, 7].map(FieldElement::new);
        let prime = crate::constants::MERSENNE_61_PRIME;
        let bad_real = [full[0], full[1], FieldElement { real: prime, img: 0 }];
        let bad_img = [FieldElement { real: 0, img: prime }, full[1], full[2]];
        for invalid in [&full[..2], &bad_real, &bad_img] {
            assert_eq!(p.evaluate(&full).unwrap(), [FieldElement::new(14)]);
            assert!(matches!(p.evaluate(invalid), Err(DeVirgoError::InvalidInput(_))));
            assert!(p.prove(&mut Transcript::new(b"raw-v3")).is_err());
        }
    }

    #[test]
    fn raw_v3_cannot_select_the_tensor_shake_transcript() {
        let mut b = CircuitBuilder::new();
        b.add_input_layer(1).add_layer(vec![Gate::add(0, 0)]);
        let mut p = GKRProver::new(b.build());
        let input = [FieldElement::new(3)];
        let output = p.evaluate(&input).unwrap()[0];
        let raw = || Transcript::new(b"raw");
        let proof = p.prove(&mut raw()).unwrap();
        assert!(p.prove(&mut Transcript::new_shake256(b"raw")).is_err());
        let mut v = GKRVerifier::new(p.into_circuit());
        assert!(v.verify(&proof, &input, output, &mut raw()).unwrap());
        assert!(v.verify(&proof, &input, output, &mut Transcript::new_shake256(b"raw")).is_err());
    }

    #[test]
    fn test_gkr_basic() {
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(4);
        builder.add_layer(vec![Gate::add(0, 1), Gate::add(2, 3)]);
        builder.add_layer(vec![Gate::mul(0, 1)]);

        let circuit = builder.build();
        let mut prover = GKRProver::new(circuit);

        let inputs = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        ];

        let output = prover.evaluate(&inputs).unwrap();
        // (1+2) * (3+4) = 3 * 7 = 21
        assert_eq!(output[0].real, 21);
    }

    #[test]
    fn explicit_input_openings_follow_wire_indices_and_padding() {
        // Five wires (three implicit zeros), one explicit constant, two distinct inputs.
        let mut builder = CircuitBuilder::new();
        builder.add_layer(vec![
            Gate::input(1), Gate::input(0), Gate::input(1),
            Gate::new(GateType::Dummy, 0, 0), Gate::input(0),
        ]);
        builder.add_layer(vec![Gate::add(0, 1), Gate::mul(1, 2), Gate::add(3, 4)]);
        builder.add_layer(vec![Gate::new(GateType::Sum, 0, 3)]);
        let circuit = builder.build();
        let inputs = [FieldElement::new(2), FieldElement::new(5)];
        let output = FieldElement::new(19);
        let mut prover = GKRProver::new(circuit.clone());
        assert_eq!(prover.evaluate(&inputs).unwrap(), [output]);
        let transcript = || Transcript::new(b"explicit-inputs");
        let mut proof = prover.prove(&mut transcript()).unwrap();
        let mut verifier = GKRVerifier::new(circuit);
        assert!(verifier
            .verify(&proof, &inputs, output, &mut transcript())
            .unwrap());
        assert!(matches!(
            verifier.verify(&proof, &inputs[..1], output, &mut transcript()),
            Err(DeVirgoError::InvalidInput(_))
        ));
        let last = proof.layer_proofs.len() - 1;
        proof.layer_proofs[last].v_u += FieldElement::one();
        assert!(matches!(
            verifier.verify(&proof, &inputs, output, &mut transcript()),
            Err(DeVirgoError::InvalidInputOpening("u"))
        ));
        proof.layer_proofs[last].v_u -= FieldElement::one();
        proof.layer_proofs[last].v_v += FieldElement::one();
        assert!(matches!(
            verifier.verify(&proof, &inputs, output, &mut transcript()),
            Err(DeVirgoError::InvalidInputOpening("v"))
        ));
    }
}
