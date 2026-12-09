//! DeVirgo Verifier Circuit Module
//!
//! This module provides the framework for expressing deVirgo verification
//! as arithmetic constraints that can be folded using LatticeFold.

use ark_std::vec::Vec;
use cyclotomic_rings::rings::SuitableRing;
use devirgo::{
    constants::MERSENNE_61_PRIME, Field, FieldElement, GKRProof, GKRVerifier, GateType,
    LayeredCircuit, Transcript,
};
use latticefold::arith::r1cs::R1CS;
use stark_rings_linalg::SparseMatrix;
use thiserror::Error;

/// Errors during circuit construction or verification
#[derive(Error, Debug)]
pub enum CircuitError {
    #[error("Invalid circuit configuration: {0}")]
    InvalidConfiguration(String),

    #[error("Constraint synthesis failed: {0}")]
    SynthesisFailed(String),

    #[error("Witness assignment failed: {0}")]
    WitnessAssignmentFailed(String),

    #[error("Proof structure incompatible: {0}")]
    IncompatibleProof(String),
}

pub type Result<T> = std::result::Result<T, CircuitError>;

/// Relation family synthesized by this verifier circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierRelationKind {
    /// The host replays the GKR transcript and both explicit input openings;
    /// the arithmetic relation uses the resulting public bindings. Only
    /// canonical base-field values lift to the ring. This does not synthesize
    /// an in-circuit transcript or authenticate a committed input polynomial.
    Exact,
    /// Internal bounded relation that checks additive claim consistency and
    /// public bindings around the sumcheck phases.
    ///
    /// This is useful for incrementally replacing the dummy Layer 2 relation,
    /// but it is not the full public verifier relation and must remain
    /// fail-closed outside explicitly internal paths.
    SumcheckConsistency,
}

impl Default for VerifierRelationKind {
    fn default() -> Self {
        Self::Exact
    }
}

/// Configuration for the verifier circuit
#[derive(Clone, Debug)]
pub struct VerifierCircuitConfig {
    /// Number of GKR layers in the verified circuit
    pub num_layers: usize,

    /// Maximum number of sumcheck rounds per layer
    pub max_sumcheck_rounds: usize,

    /// FRI folding factor (typically 2)
    pub fri_folding_factor: usize,

    /// Number of FRI query rounds (LDT_REPEAT_NUM)
    pub fri_query_rounds: usize,

    /// Merkle tree hash output size in field elements
    pub merkle_digest_size: usize,

    /// Whether to use optimized constraint templates
    pub use_optimized_templates: bool,

    /// Which verifier relation to synthesize.
    pub relation_kind: VerifierRelationKind,
}

impl Default for VerifierCircuitConfig {
    fn default() -> Self {
        Self {
            num_layers: 16,
            max_sumcheck_rounds: 64,
            fri_folding_factor: 2,
            fri_query_rounds: 52, // deVirgo LDT_REPEAT_NUM (production 2^-260)
            merkle_digest_size: 4, // 256 bits = 4 x 64-bit elements
            use_optimized_templates: true,
            relation_kind: VerifierRelationKind::Exact,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SumcheckRoundVariables {
    /// Indices of h(0), h(1), h(2).
    pub evals: [usize; 3],
    /// Canonical range decomposition for h(2).
    pub eval2_range: BitDecompositionVariables,
    /// Transcript challenge used for this round.
    pub challenge: usize,
    /// Auxiliary variable for r * (r - 1).
    pub r_times_r_minus_one: usize,
    /// Auxiliary variable for (h(1) - h(0)) * r.
    pub linear_contribution: usize,
    /// Auxiliary variable for the quadratic correction term.
    pub curvature_contribution: usize,
}

#[derive(Clone, Debug)]
pub struct SumcheckVariables {
    pub claimed_sum: usize,
    pub claimed_sum_range: BitDecompositionVariables,
    pub rounds: Vec<SumcheckRoundVariables>,
    pub first_round_eval0_range: Option<BitDecompositionVariables>,
    pub first_round_eval1_range: Option<BitDecompositionVariables>,
    pub first_round_challenge_range: Option<BitDecompositionVariables>,
    pub first_round_challenge_minus_one: Option<usize>,
    pub first_round_challenge_minus_one_range: Option<BitDecompositionVariables>,
    pub first_round_challenge_minus_one_wrap_bit: Option<usize>,
    pub first_round_delta: Option<usize>,
    pub first_round_delta_range: Option<BitDecompositionVariables>,
    pub first_round_delta_borrow_bit: Option<usize>,
    pub first_round_eval1_plus_delta: Option<usize>,
    pub first_round_eval1_plus_delta_range: Option<BitDecompositionVariables>,
    pub first_round_eval1_plus_delta_carry_bit: Option<usize>,
    pub first_round_second_difference: Option<usize>,
    pub first_round_second_difference_range: Option<BitDecompositionVariables>,
    pub first_round_second_difference_borrow_bit: Option<usize>,
    pub first_round_carry_bit: Option<usize>,
    pub first_round_r_times_r_minus_one_range: Option<BitDecompositionVariables>,
    pub first_round_r_times_r_minus_one_mul: Option<BaseFieldMulVariables>,
    pub first_round_linear_contribution_range: Option<BitDecompositionVariables>,
    pub first_round_linear_contribution_mul: Option<BaseFieldMulVariables>,
    pub first_round_curvature_contribution_range: Option<BitDecompositionVariables>,
    pub first_round_curvature_contribution_mul: Option<BaseFieldMulVariables>,
    pub first_round_next_claim: Option<usize>,
    pub first_round_next_claim_range: Option<BitDecompositionVariables>,
    pub second_round_eval0_range: Option<BitDecompositionVariables>,
    pub second_round_eval1_range: Option<BitDecompositionVariables>,
    pub second_round_carry_bit: Option<usize>,
    pub second_round_challenge_range: Option<BitDecompositionVariables>,
    pub second_round_challenge_minus_one: Option<usize>,
    pub second_round_challenge_minus_one_range: Option<BitDecompositionVariables>,
    pub second_round_challenge_minus_one_wrap_bit: Option<usize>,
    pub second_round_delta: Option<usize>,
    pub second_round_delta_range: Option<BitDecompositionVariables>,
    pub second_round_delta_borrow_bit: Option<usize>,
    pub second_round_eval1_plus_delta: Option<usize>,
    pub second_round_eval1_plus_delta_range: Option<BitDecompositionVariables>,
    pub second_round_eval1_plus_delta_carry_bit: Option<usize>,
    pub second_round_second_difference: Option<usize>,
    pub second_round_second_difference_range: Option<BitDecompositionVariables>,
    pub second_round_second_difference_borrow_bit: Option<usize>,
    pub second_round_r_times_r_minus_one_range: Option<BitDecompositionVariables>,
    pub second_round_r_times_r_minus_one_mul: Option<BaseFieldMulVariables>,
    pub second_round_linear_contribution_range: Option<BitDecompositionVariables>,
    pub second_round_linear_contribution_mul: Option<BaseFieldMulVariables>,
    pub second_round_curvature_contribution_range: Option<BitDecompositionVariables>,
    pub second_round_curvature_contribution_mul: Option<BaseFieldMulVariables>,
    pub second_round_next_claim: Option<usize>,
    pub second_round_next_claim_range: Option<BitDecompositionVariables>,
    pub third_round_eval0_range: Option<BitDecompositionVariables>,
    pub third_round_eval1_range: Option<BitDecompositionVariables>,
    pub third_round_carry_bit: Option<usize>,
    pub third_round_challenge_range: Option<BitDecompositionVariables>,
    pub third_round_challenge_minus_one: Option<usize>,
    pub third_round_challenge_minus_one_range: Option<BitDecompositionVariables>,
    pub third_round_challenge_minus_one_wrap_bit: Option<usize>,
    pub third_round_delta: Option<usize>,
    pub third_round_delta_range: Option<BitDecompositionVariables>,
    pub third_round_delta_borrow_bit: Option<usize>,
    pub third_round_eval1_plus_delta: Option<usize>,
    pub third_round_eval1_plus_delta_range: Option<BitDecompositionVariables>,
    pub third_round_eval1_plus_delta_carry_bit: Option<usize>,
    pub third_round_second_difference: Option<usize>,
    pub third_round_second_difference_range: Option<BitDecompositionVariables>,
    pub third_round_second_difference_borrow_bit: Option<usize>,
    pub third_round_r_times_r_minus_one_range: Option<BitDecompositionVariables>,
    pub third_round_r_times_r_minus_one_mul: Option<BaseFieldMulVariables>,
    pub third_round_linear_contribution_range: Option<BitDecompositionVariables>,
    pub third_round_linear_contribution_mul: Option<BaseFieldMulVariables>,
    pub third_round_curvature_contribution_range: Option<BitDecompositionVariables>,
    pub third_round_curvature_contribution_mul: Option<BaseFieldMulVariables>,
    pub third_round_next_claim: Option<usize>,
    pub third_round_next_claim_range: Option<BitDecompositionVariables>,
    pub extra_round_helpers: Vec<ExtraSumcheckRoundHelperVariables>,
    pub final_value: usize,
    pub final_value_range: BitDecompositionVariables,
    pub first_round_interpolation_quotient_bits: Option<[usize; 3]>,
    pub second_round_interpolation_quotient_bits: Option<[usize; 3]>,
    pub third_round_interpolation_quotient_bits: Option<[usize; 3]>,
}

#[derive(Clone, Debug)]
pub struct ExtraSumcheckRoundHelperVariables {
    pub round_index: usize,
    pub eval0_range: BitDecompositionVariables,
    pub eval1_range: BitDecompositionVariables,
    pub carry_bit: usize,
    pub challenge_range: BitDecompositionVariables,
    pub challenge_minus_one: usize,
    pub challenge_minus_one_range: BitDecompositionVariables,
    pub challenge_minus_one_wrap_bit: usize,
    pub delta: usize,
    pub delta_range: BitDecompositionVariables,
    pub delta_borrow_bit: usize,
    pub eval1_plus_delta: usize,
    pub eval1_plus_delta_range: BitDecompositionVariables,
    pub eval1_plus_delta_carry_bit: usize,
    pub second_difference: usize,
    pub second_difference_range: BitDecompositionVariables,
    pub second_difference_borrow_bit: usize,
    pub r_times_r_minus_one_range: BitDecompositionVariables,
    pub r_times_r_minus_one_mul: BaseFieldMulVariables,
    pub linear_contribution_range: BitDecompositionVariables,
    pub linear_contribution_mul: BaseFieldMulVariables,
    pub curvature_contribution_range: BitDecompositionVariables,
    pub curvature_contribution_mul: BaseFieldMulVariables,
    pub next_claim: Option<usize>,
    pub next_claim_range: Option<BitDecompositionVariables>,
    pub interpolation_quotient_bits: Option<[usize; 3]>,
}

#[derive(Clone, Debug)]
pub struct BitDecompositionVariables {
    pub bits: Vec<usize>,
    pub all_ones_prefix: Vec<usize>,
}

#[derive(Clone, Debug)]
pub struct UnsignedBitDecompositionVariables {
    pub bits: Vec<usize>,
}

#[derive(Clone, Debug)]
pub struct BaseFieldMulVariables {
    pub p00: usize,
    pub p01: usize,
    pub p10: usize,
    pub p11: usize,
    pub p00_low: usize,
    pub p00_low_range: UnsignedBitDecompositionVariables,
    pub p00_high: usize,
    pub cross_low: usize,
    pub cross_low_range: UnsignedBitDecompositionVariables,
    pub cross_high: usize,
    pub cross_high_range: UnsignedBitDecompositionVariables,
    pub reduction_quotient_bits: [usize; 2],
}

struct SumcheckRoundConstraintWitness<'a> {
    eval0_range: &'a BitDecompositionVariables,
    eval1_range: &'a BitDecompositionVariables,
    carry_bit: usize,
    challenge_range: &'a BitDecompositionVariables,
    challenge_minus_one: usize,
    challenge_minus_one_range: &'a BitDecompositionVariables,
    challenge_minus_one_wrap_bit: usize,
    delta: usize,
    delta_range: &'a BitDecompositionVariables,
    delta_borrow_bit: usize,
    eval1_plus_delta: usize,
    eval1_plus_delta_range: &'a BitDecompositionVariables,
    eval1_plus_delta_carry_bit: usize,
    second_difference: usize,
    second_difference_range: &'a BitDecompositionVariables,
    second_difference_borrow_bit: usize,
    r_times_r_minus_one_range: &'a BitDecompositionVariables,
    r_times_r_minus_one_mul: &'a BaseFieldMulVariables,
    linear_contribution_range: &'a BitDecompositionVariables,
    linear_contribution_mul: &'a BaseFieldMulVariables,
    curvature_contribution_range: &'a BitDecompositionVariables,
    curvature_contribution_mul: &'a BaseFieldMulVariables,
    interpolation_quotient_bits: [usize; 3],
}

#[derive(Clone, Debug)]
pub struct LayerVariables {
    pub phase1: SumcheckVariables,
    pub phase2: SumcheckVariables,
    pub v_u: usize,
    pub v_v: usize,
    pub v_u_range: BitDecompositionVariables,
    pub v_v_range: BitDecompositionVariables,
    pub v_u_times_v_v: usize,
    pub v_u_times_v_v_range: BitDecompositionVariables,
    pub v_u_times_v_v_mul: BaseFieldMulVariables,
    pub next_layer_claim: Option<NextLayerClaimVariables>,
}

#[derive(Clone, Debug)]
pub struct NextLayerClaimVariables {
    pub alpha: usize,
    pub alpha_range: BitDecompositionVariables,
    pub beta: usize,
    pub beta_range: BitDecompositionVariables,
    pub alpha_times_v_u: usize,
    pub alpha_times_v_u_range: BitDecompositionVariables,
    pub alpha_times_v_u_mul: BaseFieldMulVariables,
    pub beta_times_v_v: usize,
    pub beta_times_v_v_range: BitDecompositionVariables,
    pub beta_times_v_v_mul: BaseFieldMulVariables,
    pub carry_bit: usize,
}

#[derive(Clone, Debug, Default)]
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

#[derive(Clone, Debug)]
struct TranscriptBoundLayerData {
    phase1_challenges: Vec<FieldElement>,
    phase2_challenges: Vec<FieldElement>,
    predicates: PredicateValues,
    next_claim_alpha: Option<FieldElement>,
    next_claim_beta: Option<FieldElement>,
    direct_next_claim_from_v_u: bool,
}

#[derive(Clone, Debug)]
struct StatementBoundRelationData {
    expected_initial_claim: FieldElement,
    expected_input_eval: FieldElement,
    expected_input_v: FieldElement,
    layers: Vec<TranscriptBoundLayerData>,
}

#[derive(Clone, Debug)]
struct ExactLayerPublicInputs {
    phase1_challenges: Vec<usize>,
    phase2_challenges: Vec<usize>,
    expected_v_u: usize,
    expected_v_v: usize,
    expected_phase2_final_claim: usize,
    next_claim_alpha: Option<usize>,
    next_claim_beta: Option<usize>,
}

#[derive(Clone, Debug)]
struct ExactPublicInputVariables {
    expected_initial_claim: usize,
    expected_input_eval: usize,
    layers: Vec<ExactLayerPublicInputs>,
}

/// Variable indices in the circuit witness
#[derive(Clone, Debug)]
pub struct CircuitVariables {
    /// Index of the constant 1
    pub one: usize,

    /// Indices for public inputs (proof claims)
    pub public_inputs: Vec<usize>,

    /// Public inputs corresponding to the final phase-1 transcript point.
    pub final_r_public_inputs: Vec<usize>,

    /// Public input corresponding to the claimed input-layer evaluation.
    pub input_eval_public: usize,

    /// Optional extra public inputs bound to the exact verifier relation.
    pub extra_public_inputs: Vec<usize>,

    /// Exact-relation public inputs that keep statement-bound scalars in the
    /// instance vector instead of baking them into the matrix.
    exact_public_inputs: Option<ExactPublicInputVariables>,

    /// Variable index for the witness-side input evaluation.
    pub input_eval_witness: usize,

    /// Per-layer verifier witness layout.
    pub layers: Vec<LayerVariables>,

    /// Total number of variables
    pub total_vars: usize,
}

impl CircuitVariables {
    pub fn final_r_public_inputs(&self) -> &[usize] {
        &self.final_r_public_inputs
    }

    pub fn input_eval_public(&self) -> Option<usize> {
        Some(self.input_eval_public)
    }

    pub fn extra_public_inputs(&self) -> &[usize] {
        &self.extra_public_inputs
    }

    fn exact_public_inputs(&self) -> Option<&ExactPublicInputVariables> {
        self.exact_public_inputs.as_ref()
    }
}

/// Represents a single R1CS constraint: A*z ⊙ B*z = C*z
#[derive(Clone, Debug)]
pub struct Constraint<R: SuitableRing> {
    /// Linear combination for A
    pub a: LinearCombination<R>,
    /// Linear combination for B
    pub b: LinearCombination<R>,
    /// Linear combination for C
    pub c: LinearCombination<R>,
}

/// A linear combination of variables
#[derive(Clone, Debug, Default)]
pub struct LinearCombination<R: SuitableRing> {
    /// Terms as (coefficient, variable_index) pairs
    pub terms: Vec<(R, usize)>,
}

impl<R: SuitableRing + Clone> LinearCombination<R> {
    /// Create a new empty linear combination
    pub fn new() -> Self {
        Self { terms: Vec::new() }
    }

    /// Create a linear combination with a single term
    pub fn from_variable(var_idx: usize) -> Self {
        Self {
            terms: vec![(R::one(), var_idx)],
        }
    }

    /// Add a term to the linear combination
    pub fn add_term(&mut self, coeff: R, var_idx: usize) {
        self.terms.push((coeff, var_idx));
    }
}

/// The main DeVirgo Verifier Circuit
pub struct DeVirgoVerifierCircuit<R: SuitableRing> {
    config: VerifierCircuitConfig,
    constraints: Vec<Constraint<R>>,
    variables: Option<CircuitVariables>,
    proof: Option<GKRProof>,
    statement_circuit: Option<LayeredCircuit>,
    statement_inputs: Option<Vec<FieldElement>>,
    transcript_domain: Option<Vec<u8>>,
    tensor_statement_id: Option<[u8; 32]>,
    extra_public_input_assignment: Vec<R>,
    public_input_assignment: Vec<R>,
    witness: Vec<R>,
}

impl<R: SuitableRing + Clone> DeVirgoVerifierCircuit<R> {
    /// Create a new verifier circuit with the given configuration
    pub fn new(config: VerifierCircuitConfig) -> Self {
        Self {
            config,
            constraints: Vec::new(),
            variables: None,
            proof: None,
            statement_circuit: None,
            statement_inputs: None,
            transcript_domain: None,
            tensor_statement_id: None,
            extra_public_input_assignment: Vec::new(),
            public_input_assignment: Vec::new(),
            witness: Vec::new(),
        }
    }

    /// Create with default configuration
    pub fn with_defaults() -> Self {
        Self::new(VerifierCircuitConfig::default())
    }

    /// Get the configuration
    pub fn config(&self) -> &VerifierCircuitConfig {
        &self.config
    }

    /// Bind the concrete Layer 1 statement material used by the verifier relation.
    pub fn bind_statement(&mut self, circuit: LayeredCircuit, inputs: Vec<FieldElement>) {
        self.statement_circuit = Some(circuit);
        self.statement_inputs = Some(inputs);
        self.tensor_statement_id = None;
    }

    /// Bind the transcript domain separator used to generate Fiat-Shamir challenges.
    pub fn bind_transcript_domain(&mut self, domain: &[u8]) {
        self.transcript_domain = Some(domain.to_vec());
    }

    /// Only a successful native verification of both openings can select this transcript.
    pub(crate) fn bind_verified_tensor(&mut self, proof: &devirgo::gkr::tensor_gkr::VerifiedTensorGkr) {
        self.transcript_domain = Some(proof.transcript_domain().to_vec());
        self.tensor_statement_id = Some(*proof.statement_id());
    }

    /// Append the application's public inputs. Legacy relations specialize their values as
    /// constants; strict tensor originals bind them externally to the exact encoded CCCS.
    pub fn bind_public_input_suffix(&mut self, suffix: Vec<R>) {
        self.extra_public_input_assignment = suffix;
    }

    fn ring_from_field(value: FieldElement) -> R {
        R::from(value.to_u64())
    }

    fn exact_public_input_values(
        &self,
        proof: &GKRProof,
        statement_data: Option<&StatementBoundRelationData>,
    ) -> Result<Vec<R>> {
        if self.config.relation_kind != VerifierRelationKind::Exact {
            return Ok(Vec::new());
        }

        let Some(statement_data) = statement_data else {
            return Ok(Vec::new());
        };

        if statement_data.layers.len() != proof.layer_proofs.len() {
            return Err(CircuitError::IncompatibleProof(format!(
                "statement-bound layer count {} does not match proof layer count {}",
                statement_data.layers.len(),
                proof.layer_proofs.len()
            )));
        }

        let exact_public_input_len = Self::exact_public_input_len(statement_data);
        let mut public_inputs = Vec::with_capacity(exact_public_input_len);
        public_inputs.push(Self::ring_from_field(statement_data.expected_initial_claim));
        for (layer_idx, layer_data) in statement_data.layers.iter().enumerate() {
            let layer_proof = &proof.layer_proofs[layer_idx];
            public_inputs.extend(
                layer_data
                    .phase1_challenges
                    .iter()
                    .copied()
                    .map(Self::ring_from_field),
            );
            public_inputs.extend(
                layer_data
                    .phase2_challenges
                    .iter()
                    .copied()
                    .map(Self::ring_from_field),
            );
            let (u, v) = if layer_data.direct_next_claim_from_v_u {
                (statement_data.expected_input_eval, statement_data.expected_input_v)
            } else {
                (layer_proof.v_u, layer_proof.v_v)
            };
            public_inputs.push(Self::ring_from_field(u));
            public_inputs.push(Self::ring_from_field(v));
            public_inputs.push(Self::ring_from_field(Self::expected_phase2_final_claim(
                layer_proof,
                &layer_data.predicates,
            )));

            if layer_idx + 1 < statement_data.layers.len() {
                let next_alpha = layer_data.next_claim_alpha.ok_or_else(|| {
                    CircuitError::InvalidConfiguration(format!(
                        "layer {layer_idx} missing next-claim alpha binding"
                    ))
                })?;
                let next_beta = layer_data.next_claim_beta.ok_or_else(|| {
                    CircuitError::InvalidConfiguration(format!(
                        "layer {layer_idx} missing next-claim beta binding"
                    ))
                })?;
                public_inputs.push(Self::ring_from_field(next_alpha));
                public_inputs.push(Self::ring_from_field(next_beta));
            }
        }
        public_inputs.push(Self::ring_from_field(statement_data.expected_input_eval));
        Ok(public_inputs)
    }

    fn build_exact_public_input_variables(
        &self,
        proof: &GKRProof,
        statement_data: Option<&StatementBoundRelationData>,
        public_inputs: &[usize],
        extra_public_input_offset: usize,
    ) -> Result<Option<ExactPublicInputVariables>> {
        if self.config.relation_kind != VerifierRelationKind::Exact {
            return Ok(None);
        }

        let Some(statement_data) = statement_data else {
            return Ok(None);
        };
        let expected_exact_public_end =
            extra_public_input_offset + Self::exact_public_input_len(statement_data);

        let mut next_public_input = extra_public_input_offset;
        let expected_initial_claim = *public_inputs.get(next_public_input).ok_or_else(|| {
            CircuitError::InvalidConfiguration(
                "missing exact public input for the initial claim binding".into(),
            )
        })?;
        next_public_input += 1;

        let mut layers = Vec::with_capacity(statement_data.layers.len());
        for (layer_idx, layer_data) in statement_data.layers.iter().enumerate() {
            if proof.layer_proofs[layer_idx]
                .phase1_proof
                .round_proofs
                .len()
                != layer_data.phase1_challenges.len()
            {
                return Err(CircuitError::IncompatibleProof(format!(
                    "layer {layer_idx} phase1 challenge count mismatch: expected {}, got {}",
                    proof.layer_proofs[layer_idx]
                        .phase1_proof
                        .round_proofs
                        .len(),
                    layer_data.phase1_challenges.len()
                )));
            }
            if proof.layer_proofs[layer_idx]
                .phase2_proof
                .round_proofs
                .len()
                != layer_data.phase2_challenges.len()
            {
                return Err(CircuitError::IncompatibleProof(format!(
                    "layer {layer_idx} phase2 challenge count mismatch: expected {}, got {}",
                    proof.layer_proofs[layer_idx]
                        .phase2_proof
                        .round_proofs
                        .len(),
                    layer_data.phase2_challenges.len()
                )));
            }

            let phase1_end = next_public_input + layer_data.phase1_challenges.len();
            let phase1_challenges = public_inputs
                .get(next_public_input..phase1_end)
                .ok_or_else(|| {
                    CircuitError::InvalidConfiguration(format!(
                        "missing exact public inputs for layer {layer_idx} phase1 challenges"
                    ))
                })?
                .to_vec();
            next_public_input = phase1_end;

            let phase2_end = next_public_input + layer_data.phase2_challenges.len();
            let phase2_challenges = public_inputs
                .get(next_public_input..phase2_end)
                .ok_or_else(|| {
                    CircuitError::InvalidConfiguration(format!(
                        "missing exact public inputs for layer {layer_idx} phase2 challenges"
                    ))
                })?
                .to_vec();
            next_public_input = phase2_end;

            let expected_v_u = *public_inputs.get(next_public_input).ok_or_else(|| {
                CircuitError::InvalidConfiguration(format!(
                    "missing exact public input for layer {layer_idx} v_u binding"
                ))
            })?;
            next_public_input += 1;
            let expected_v_v = *public_inputs.get(next_public_input).ok_or_else(|| {
                CircuitError::InvalidConfiguration(format!(
                    "missing exact public input for layer {layer_idx} v_v binding"
                ))
            })?;
            next_public_input += 1;
            let expected_phase2_final_claim =
                *public_inputs.get(next_public_input).ok_or_else(|| {
                    CircuitError::InvalidConfiguration(format!(
                    "missing exact public input for layer {layer_idx} phase2 final claim binding"
                ))
                })?;
            next_public_input += 1;

            let (next_claim_alpha, next_claim_beta) = if layer_idx + 1 < statement_data.layers.len()
            {
                let next_claim_alpha = *public_inputs.get(next_public_input).ok_or_else(|| {
                    CircuitError::InvalidConfiguration(format!(
                        "missing exact public input for layer {layer_idx} next-claim alpha binding"
                    ))
                })?;
                next_public_input += 1;
                let next_claim_beta = *public_inputs.get(next_public_input).ok_or_else(|| {
                    CircuitError::InvalidConfiguration(format!(
                        "missing exact public input for layer {layer_idx} next-claim beta binding"
                    ))
                })?;
                next_public_input += 1;
                (Some(next_claim_alpha), Some(next_claim_beta))
            } else {
                (None, None)
            };

            layers.push(ExactLayerPublicInputs {
                phase1_challenges,
                phase2_challenges,
                expected_v_u,
                expected_v_v,
                expected_phase2_final_claim,
                next_claim_alpha,
                next_claim_beta,
            });
        }

        let expected_input_eval = *public_inputs.get(next_public_input).ok_or_else(|| {
            CircuitError::InvalidConfiguration(
                "missing exact public input for the input evaluation binding".into(),
            )
        })?;
        next_public_input += 1;

        if next_public_input != expected_exact_public_end {
            return Err(CircuitError::InvalidConfiguration(format!(
                "unused exact public inputs remain after allocation: consumed {}, expected {}",
                next_public_input, expected_exact_public_end
            )));
        }

        Ok(Some(ExactPublicInputVariables {
            expected_initial_claim,
            expected_input_eval,
            layers,
        }))
    }

    fn public_input_values(
        &self,
        proof: &GKRProof,
        statement_data: Option<&StatementBoundRelationData>,
    ) -> Result<Vec<R>> {
        let exact_public_inputs = self.exact_public_input_values(proof, statement_data)?;
        let mut public_inputs = Vec::with_capacity(
            proof.final_r.len()
                + 1
                + exact_public_inputs.len()
                + self.extra_public_input_assignment.len(),
        );
        for value in &proof.final_r {
            public_inputs.push(Self::ring_from_field(*value));
        }
        public_inputs.push(Self::ring_from_field(proof.input_eval));
        public_inputs.extend(exact_public_inputs);
        public_inputs.extend(self.extra_public_input_assignment.clone());
        Ok(public_inputs)
    }

    fn exact_public_input_len(statement_data: &StatementBoundRelationData) -> usize {
        2 + statement_data
            .layers
            .iter()
            .enumerate()
            .map(|(layer_idx, layer_data)| {
                3 + layer_data.phase1_challenges.len()
                    + layer_data.phase2_challenges.len()
                    + usize::from(layer_idx + 1 < statement_data.layers.len()) * 2
            })
            .sum::<usize>()
    }

    /// Allocate variables for the circuit based on proof structure
    pub fn allocate_variables(&mut self, proof: &GKRProof) -> Result<CircuitVariables> {
        let statement_data = self.compute_statement_bound_relation_data(proof)?;
        let public_input_assignment = self.public_input_values(proof, statement_data.as_ref())?;
        let num_public = public_input_assignment.len();
        let public_inputs: Vec<usize> = (0..num_public).collect();
        let final_r_public_inputs = public_inputs[..proof.final_r.len()].to_vec();
        let input_eval_public = public_inputs[proof.final_r.len()];
        let exact_public_start = proof.final_r.len() + 1;
        let exact_public_inputs = self.build_exact_public_input_variables(
            proof,
            statement_data.as_ref(),
            &public_inputs,
            exact_public_start,
        )?;
        let exact_public_len = statement_data
            .as_ref()
            .filter(|_| exact_public_inputs.is_some())
            .map_or(0, |data| Self::exact_public_input_len(data));
        let extra_public_start = exact_public_start + exact_public_len;
        let extra_public_end = extra_public_start + self.extra_public_input_assignment.len();
        let extra_public_inputs = public_inputs[extra_public_start..extra_public_end].to_vec();
        let one = num_public;
        let mut next_idx = one + 1;

        let mut witness = Vec::new();
        let mut layers = Vec::with_capacity(proof.layer_proofs.len());

        for (layer_idx, layer_proof) in proof.layer_proofs.iter().enumerate() {
            let phase1 = Self::allocate_sumcheck_variables(
                &mut next_idx,
                &mut witness,
                &layer_proof.phase1_proof,
            )
            .map_err(|error| {
                CircuitError::IncompatibleProof(format!("layer {} phase 1: {error}", layer_idx))
            })?;
            let phase2 = Self::allocate_sumcheck_variables(
                &mut next_idx,
                &mut witness,
                &layer_proof.phase2_proof,
            )
            .map_err(|error| {
                CircuitError::IncompatibleProof(format!("layer {} phase 2: {error}", layer_idx))
            })?;

            let v_u = next_idx;
            next_idx += 1;
            witness.push(Self::ring_from_field(layer_proof.v_u));
            let v_u_range = Self::allocate_base_field_range_variables(
                &mut next_idx,
                &mut witness,
                layer_proof.v_u.to_u64(),
            );

            let v_v = next_idx;
            next_idx += 1;
            witness.push(Self::ring_from_field(layer_proof.v_v));
            let v_v_range = Self::allocate_base_field_range_variables(
                &mut next_idx,
                &mut witness,
                layer_proof.v_v.to_u64(),
            );

            let v_u_times_v_v = next_idx;
            next_idx += 1;
            let v_u_times_v_v_value = layer_proof.v_u * layer_proof.v_v;
            witness.push(Self::ring_from_field(v_u_times_v_v_value));
            let v_u_times_v_v_range = Self::allocate_base_field_range_variables(
                &mut next_idx,
                &mut witness,
                v_u_times_v_v_value.to_u64(),
            );
            let v_u_times_v_v_mul = Self::allocate_base_field_mul_variables(
                &mut next_idx,
                &mut witness,
                layer_proof.v_u,
                layer_proof.v_v,
                v_u_times_v_v_value,
            );

            let next_layer_claim = if let Some((layer_data, next_layer)) =
                statement_data.as_ref().and_then(|data| {
                    data.layers
                        .get(layer_idx)
                        .zip(proof.layer_proofs.get(layer_idx + 1))
                }) {
                if let (Some(alpha), Some(beta)) =
                    (layer_data.next_claim_alpha, layer_data.next_claim_beta)
                {
                    let alpha_var = next_idx;
                    next_idx += 1;
                    witness.push(Self::ring_from_field(alpha));
                    let alpha_range = Self::allocate_base_field_range_variables(
                        &mut next_idx,
                        &mut witness,
                        alpha.to_u64(),
                    );

                    let beta_var = next_idx;
                    next_idx += 1;
                    witness.push(Self::ring_from_field(beta));
                    let beta_range = Self::allocate_base_field_range_variables(
                        &mut next_idx,
                        &mut witness,
                        beta.to_u64(),
                    );

                    let alpha_times_v_u = next_idx;
                    next_idx += 1;
                    let alpha_times_v_u_value = alpha * layer_proof.v_u;
                    witness.push(Self::ring_from_field(alpha_times_v_u_value));
                    let alpha_times_v_u_range = Self::allocate_base_field_range_variables(
                        &mut next_idx,
                        &mut witness,
                        alpha_times_v_u_value.to_u64(),
                    );
                    let alpha_times_v_u_mul = Self::allocate_base_field_mul_variables(
                        &mut next_idx,
                        &mut witness,
                        alpha,
                        layer_proof.v_u,
                        alpha_times_v_u_value,
                    );

                    let beta_times_v_v = next_idx;
                    next_idx += 1;
                    let beta_times_v_v_value = beta * layer_proof.v_v;
                    witness.push(Self::ring_from_field(beta_times_v_v_value));
                    let beta_times_v_v_range = Self::allocate_base_field_range_variables(
                        &mut next_idx,
                        &mut witness,
                        beta_times_v_v_value.to_u64(),
                    );
                    let beta_times_v_v_mul = Self::allocate_base_field_mul_variables(
                        &mut next_idx,
                        &mut witness,
                        beta,
                        layer_proof.v_v,
                        beta_times_v_v_value,
                    );

                    let next_claim_value = next_layer.phase1_proof.claimed_sum.to_u64() as u128;
                    let reduced_sum = alpha_times_v_u_value.to_u64() as u128
                        + beta_times_v_v_value.to_u64() as u128;
                    let modulus = MERSENNE_61_PRIME as u128;
                    assert_eq!(
                        reduced_sum % modulus,
                        next_claim_value,
                        "next-layer claim reduction must match the prover claim"
                    );

                    let carry_bit = next_idx;
                    next_idx += 1;
                    witness.push(R::from((reduced_sum >= modulus) as u64));

                    Some(NextLayerClaimVariables {
                        alpha: alpha_var,
                        alpha_range,
                        beta: beta_var,
                        beta_range,
                        alpha_times_v_u,
                        alpha_times_v_u_range,
                        alpha_times_v_u_mul,
                        beta_times_v_v,
                        beta_times_v_v_range,
                        beta_times_v_v_mul,
                        carry_bit,
                    })
                } else {
                    None
                }
            } else {
                None
            };

            layers.push(LayerVariables {
                phase1,
                phase2,
                v_u,
                v_v,
                v_u_range,
                v_v_range,
                v_u_times_v_v,
                v_u_times_v_v_range,
                v_u_times_v_v_mul,
                next_layer_claim,
            });
        }

        let input_eval_witness = next_idx;
        next_idx += 1;
        witness.push(Self::ring_from_field(proof.input_eval));

        let variables = CircuitVariables {
            one,
            public_inputs,
            final_r_public_inputs,
            input_eval_public,
            extra_public_inputs,
            exact_public_inputs,
            input_eval_witness,
            layers,
            total_vars: next_idx,
        };

        self.public_input_assignment = public_input_assignment;
        self.proof = Some(proof.clone());
        self.witness = witness;
        self.constraints.clear();
        self.variables = Some(variables.clone());
        Ok(variables)
    }

    fn allocate_interpolation_quotient_bits(
        next_idx: &mut usize,
        witness: &mut Vec<R>,
        round_proof: &devirgo::sumcheck::SumcheckRoundProof,
        challenge: FieldElement,
        interpolation_target: FieldElement,
        context: &str,
    ) -> std::result::Result<[usize; 3], String> {
        let eval0 = round_proof.poly_evals[0].to_u64() as u128;
        let linear =
            ((round_proof.poly_evals[1] - round_proof.poly_evals[0]) * challenge).to_u64() as u128;
        let curvature = ((round_proof.poly_evals[2]
            - FieldElement::new(2) * round_proof.poly_evals[1]
            + round_proof.poly_evals[0])
            * (challenge * (challenge - FieldElement::new(1))))
        .to_u64() as u128;
        let target = interpolation_target.to_u64() as u128;
        let lhs = (2 * eval0) + (2 * linear) + curvature;
        let rhs = 2 * target;
        let modulus = MERSENNE_61_PRIME as u128;

        if lhs % modulus != rhs % modulus {
            return Err(format!(
                "{context} interpolation relation does not match its bounded target"
            ));
        }

        let adjusted = lhs + (2 * modulus) - rhs;
        if adjusted % modulus != 0 {
            return Err(format!(
                "{context} interpolation quotient is not an integer multiple of the modulus"
            ));
        }

        let quotient = adjusted / modulus;
        if quotient >= 8 {
            return Err(format!(
                "{context} interpolation quotient {quotient} exceeds the supported 3-bit bound"
            ));
        }

        let quotient_bits = [*next_idx, *next_idx + 1, *next_idx + 2];
        *next_idx += 3;
        witness.push(R::from((quotient & 1) as u64));
        witness.push(R::from(((quotient >> 1) & 1) as u64));
        witness.push(R::from(((quotient >> 2) & 1) as u64));
        Ok(quotient_bits)
    }

    fn evaluate_mle(values: &[FieldElement], point: &[FieldElement]) -> FieldElement {
        let size = 1usize << point.len();
        let mut buf = Vec::with_capacity(size);
        buf.extend_from_slice(values);
        buf.resize(size, FieldElement::zero());

        let mut current_size = size;
        for &r in point {
            let half = current_size >> 1;
            let one_minus_r = FieldElement::one() - r;
            for idx in 0..half {
                buf[idx] = buf[2 * idx] * one_minus_r + buf[2 * idx + 1] * r;
            }
            current_size = half;
        }

        buf[0]
    }

    fn basis_eval(point: &[FieldElement], index: usize, bit_len: usize) -> Result<FieldElement> {
        if point.len() != bit_len {
            return Err(CircuitError::IncompatibleProof(format!(
                "basis evaluation expected {bit_len} coordinates, got {}",
                point.len()
            )));
        }

        let mut acc = FieldElement::one();
        for (bit_idx, coordinate) in point.iter().enumerate() {
            let factor = if ((index >> bit_idx) & 1) == 1 {
                *coordinate
            } else {
                FieldElement::one() - *coordinate
            };
            acc *= factor;
        }
        Ok(acc)
    }

    #[allow(clippy::too_many_arguments)]
    fn replay_sumcheck_challenges(
        transcript: &mut Transcript,
        proof: &devirgo::sumcheck::SumcheckProof,
        expected_rounds: usize,
        eval0_label: &[u8],
        eval1_label: &[u8],
        eval2_label: &[u8],
        challenge_label: &[u8],
        context: &str,
    ) -> Result<Vec<FieldElement>> {
        if proof.round_proofs.len() != expected_rounds {
            return Err(CircuitError::IncompatibleProof(format!(
                "{context} expected {expected_rounds} rounds, got {}",
                proof.round_proofs.len()
            )));
        }

        let mut challenges = Vec::with_capacity(proof.round_proofs.len());
        for (round_idx, round_proof) in proof.round_proofs.iter().enumerate() {
            if round_proof.poly_evals.len() != 3 {
                return Err(CircuitError::IncompatibleProof(format!(
                    "{context} round {round_idx} requires three quadratic evaluations"
                )));
            }

            transcript.append_field_element(eval0_label, &round_proof.poly_evals[0]);
            transcript.append_field_element(eval1_label, &round_proof.poly_evals[1]);
            transcript.append_field_element(eval2_label, &round_proof.poly_evals[2]);
            challenges.push(transcript.challenge(challenge_label));
        }

        if challenges != proof.final_point {
            return Err(CircuitError::IncompatibleProof(format!(
                "{context} final point mismatch"
            )));
        }
        Ok(challenges)
    }

    fn compute_predicates_for_layer(
        circuit: &LayeredCircuit,
        layer_idx: usize,
        r_0: &[FieldElement],
        r_1: &[FieldElement],
        r_u: &[FieldElement],
        r_v: &[FieldElement],
        alpha: FieldElement,
        beta: FieldElement,
    ) -> Result<PredicateValues> {
        let layer = circuit.layers.get(layer_idx).ok_or_else(|| {
            CircuitError::IncompatibleProof(format!("missing layer {layer_idx} in bound statement"))
        })?;
        let prev_layer = circuit
            .layers
            .get(layer_idx.saturating_sub(1))
            .ok_or_else(|| {
                CircuitError::IncompatibleProof(format!(
                    "missing previous layer {} in bound statement",
                    layer_idx.saturating_sub(1)
                ))
            })?;

        let g_bit_len = layer.bit_length;
        let uv_bit_len = prev_layer.bit_length;
        let beta_v_0 = Self::basis_eval(r_v, 0, uv_bit_len)?;

        let mut predicates = PredicateValues::default();
        for (gate_idx, gate) in layer.gates.iter().enumerate() {
            let beta_g = alpha * Self::basis_eval(r_0, gate_idx, g_bit_len)?
                + beta * Self::basis_eval(r_1, gate_idx, g_bit_len)?;
            let beta_u = Self::basis_eval(r_u, gate.u, uv_bit_len)?;
            let beta_v = Self::basis_eval(r_v, gate.v, uv_bit_len)?;
            let contribution = beta_g * beta_u * beta_v;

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
                    for idx in gate.u..gate.v {
                        predicates.sum +=
                            beta_g * Self::basis_eval(r_u, idx, uv_bit_len)? * beta_v_0;
                    }
                }
                GateType::Input | GateType::Dummy | GateType::Lookup => {
                    return Err(CircuitError::IncompatibleProof(format!(
                        "unsupported gate {:?} in non-input layer {layer_idx}", gate.gate_type
                    )));
                }
            }
        }

        Ok(predicates)
    }

    fn compute_statement_bound_relation_data(
        &self,
        proof: &GKRProof,
    ) -> Result<Option<StatementBoundRelationData>> {
        let (circuit, inputs, transcript_domain) = match (
            self.statement_circuit.as_ref(),
            self.statement_inputs.as_ref(),
            self.transcript_domain.as_ref(),
        ) {
            (Some(circuit), Some(inputs), Some(domain)) => (circuit, inputs, domain),
            _ => return Ok(None),
        };

        // The ring lift stores only `to_u64()` (the real component). Do not
        // reinterpret a valid extension-field GKR proof as a base-field relation.
        if proof.field_elements().chain(inputs)
            .any(|v| v.img != 0 || v.real >= MERSENNE_61_PRIME)
        {
            return Err(CircuitError::IncompatibleProof(
                "statement-bound replay requires canonical Mersenne-61 base field values".into(),
            ));
        }
        GKRVerifier::validate_statement(circuit, inputs)
            .map_err(|e| CircuitError::IncompatibleProof(e.to_string()))?;
        if proof.layer_proofs.len() != circuit.total_depth.saturating_sub(1) {
            return Err(CircuitError::IncompatibleProof(format!(
                "proof layer count {} does not match bound statement depth {}",
                proof.layer_proofs.len(),
                circuit.total_depth.saturating_sub(1)
            )));
        }

        let circuit_values = circuit
            .evaluate(inputs)
            .map_err(|e| CircuitError::IncompatibleProof(e.to_string()))?;
        let output_values = circuit_values.last().ok_or_else(|| {
            CircuitError::IncompatibleProof("bound statement produced no output layer".into())
        })?;
        let output_layer = &circuit.layers[circuit.total_depth - 1];
        let output_values = &output_values[..output_layer.gates.len()];
        let (statement_hash, mut transcript) = match self.tensor_statement_id {
            Some(id) => (id, Transcript::new_shake256(transcript_domain)),
            None => (devirgo::compute_statement_hash(circuit, inputs)
                .map_err(|e| CircuitError::IncompatibleProof(e.to_string()))?,
                Transcript::new(transcript_domain)),
        };

        let (output_r0, output_r1) =
            transcript.gkr_output_points(&statement_hash, output_values, output_layer.bit_length);
        let (mut alpha, mut beta) = transcript.gkr_combiners();
        let expected_initial_claim = alpha * Self::evaluate_mle(output_values, &output_r0)
            + beta * Self::evaluate_mle(output_values, &output_r1);
        if proof.initial_claim != expected_initial_claim {
            return Err(CircuitError::IncompatibleProof("initial claim mismatch".into()));
        }

        let depth = circuit.total_depth;
        let mut layers: Vec<TranscriptBoundLayerData> = Vec::with_capacity(depth - 1);
        for layer_idx in (1..depth).rev() {
            let layer_proof = &proof.layer_proofs[depth - 1 - layer_idx];
            let prev_bit_len = circuit.layers[layer_idx - 1].bit_length;

            let phase1_challenges = Self::replay_sumcheck_challenges(
                &mut transcript,
                &layer_proof.phase1_proof,
                prev_bit_len,
                b"p1_eval0",
                b"p1_eval1",
                b"p1_eval2",
                b"p1_r",
                &format!("layer {layer_idx} phase1"),
            )?;
            transcript.gkr_bind_u(&layer_proof.v_u);
            let phase2_challenges = Self::replay_sumcheck_challenges(
                &mut transcript,
                &layer_proof.phase2_proof,
                prev_bit_len,
                b"p2_eval0",
                b"p2_eval1",
                b"p2_eval2",
                b"p2_r",
                &format!("layer {layer_idx} phase2"),
            )?;
            transcript.gkr_bind_v(&layer_proof.v_v);

            let (r_0, r_1) = match layers.last() {
                Some(prev) => (&prev.phase1_challenges, &prev.phase2_challenges),
                None => (&output_r0, &output_r1),
            };
            let predicates = Self::compute_predicates_for_layer(
                circuit,
                layer_idx,
                r_0,
                r_1,
                &phase1_challenges,
                &phase2_challenges,
                alpha,
                beta,
            )?;

            if layer_idx > 1 {
                (alpha, beta) = transcript.gkr_combiners();
            }

            layers.push(TranscriptBoundLayerData {
                phase1_challenges,
                phase2_challenges,
                predicates,
                next_claim_alpha: (layer_idx != 1).then_some(alpha),
                next_claim_beta: (layer_idx != 1).then_some(beta),
                direct_next_claim_from_v_u: layer_idx == 1,
            });
        }

        let terminal = &layers[depth - 2];
        if proof.final_r != terminal.phase1_challenges {
            return Err(CircuitError::IncompatibleProof("final random point mismatch".into()));
        }
        // The host computes the input table with the circuit's actual wire mapping.
        // This is native replay, not an in-circuit transcript or a committed opening.
        let input_wires = &circuit_values[0];
        let expected_input_eval = Self::evaluate_mle(input_wires, &terminal.phase1_challenges);
        let last = &proof.layer_proofs[depth - 2];
        if last.v_u != expected_input_eval || proof.input_eval != expected_input_eval {
            return Err(CircuitError::IncompatibleProof("invalid GKR input opening u".into()));
        }
        let expected_input_v = Self::evaluate_mle(input_wires, &terminal.phase2_challenges);
        if last.v_v != expected_input_v {
            return Err(CircuitError::IncompatibleProof("invalid GKR input opening v".into()));
        }

        Ok(Some(StatementBoundRelationData {
            expected_initial_claim,
            expected_input_eval,
            expected_input_v,
            layers,
        }))
    }

    fn ensure_exact_relation_support(&self) -> Result<()> {
        if self.statement_circuit.is_none() {
            return Err(CircuitError::InvalidConfiguration(
                "exact verifier relation requires a bound Layer 1 statement".into(),
            ));
        }

        if self.statement_inputs.is_none() {
            return Err(CircuitError::InvalidConfiguration(
                "exact verifier relation requires bound Layer 1 inputs".into(),
            ));
        }

        if self.transcript_domain.is_none() {
            return Err(CircuitError::InvalidConfiguration(
                "exact verifier relation requires a bound transcript domain".into(),
            ));
        }

        Ok(())
    }

    /// Convert the circuit to R1CS format for LatticeFold
    pub fn to_r1cs(&mut self, vars: &CircuitVariables) -> Result<R1CS<R>> {
        if vars.total_vars != vars.public_inputs.len() + 1 + self.witness.len() {
            return Err(CircuitError::WitnessAssignmentFailed(format!(
                "variable layout mismatch: total_vars={}, public_inputs={}, witness={}",
                vars.total_vars,
                vars.public_inputs.len(),
                self.witness.len()
            )));
        }

        let constraints = match self.config.relation_kind {
            VerifierRelationKind::Exact => {
                self.ensure_exact_relation_support()?;
                self.build_sumcheck_consistency_constraints(vars)?
            }
            VerifierRelationKind::SumcheckConsistency => {
                self.build_sumcheck_consistency_constraints(vars)?
            }
        };

        self.constraints = constraints.clone();
        Ok(self.constraints_to_r1cs(vars.public_inputs.len(), vars.total_vars, &constraints))
    }

    /// Get the witness assignment
    pub fn get_witness(&self) -> &[R] {
        &self.witness
    }

    /// Get the public input assignment.
    pub fn public_inputs(&self) -> &[R] {
        &self.public_input_assignment
    }

    /// Get the full assignment vector `[public_inputs..., 1, witness...]`.
    pub fn full_assignment(&self) -> Result<Vec<R>> {
        let vars = self.variables.as_ref().ok_or_else(|| {
            CircuitError::WitnessAssignmentFailed("variables have not been allocated".into())
        })?;

        if vars.total_vars != self.public_input_assignment.len() + 1 + self.witness.len() {
            return Err(CircuitError::WitnessAssignmentFailed(
                "assignment length does not match variable layout".into(),
            ));
        }

        let mut assignment =
            Vec::with_capacity(self.public_input_assignment.len() + 1 + self.witness.len());
        assignment.extend(self.public_input_assignment.clone());
        assignment.push(R::one());
        assignment.extend(self.witness.clone());
        Ok(assignment)
    }

    /// Get number of constraints
    pub fn num_constraints(&self) -> usize {
        self.constraints.len()
    }

    fn allocate_sumcheck_variables(
        next_idx: &mut usize,
        witness: &mut Vec<R>,
        proof: &devirgo::sumcheck::SumcheckProof,
    ) -> std::result::Result<SumcheckVariables, String> {
        if proof.final_point.len() != proof.round_proofs.len() {
            return Err(format!(
                "final_point length {} does not match round count {}",
                proof.final_point.len(),
                proof.round_proofs.len()
            ));
        }

        let claimed_sum = *next_idx;
        *next_idx += 1;
        witness.push(Self::ring_from_field(proof.claimed_sum));
        let claimed_sum_range = Self::allocate_base_field_range_variables(
            next_idx,
            witness,
            proof.claimed_sum.to_u64(),
        );

        let first_round_carry_bit = proof.round_proofs.first().map(|round_proof| {
            let carry = ((round_proof.poly_evals[0].to_u64() as u128
                + round_proof.poly_evals[1].to_u64() as u128)
                >= MERSENNE_61_PRIME as u128) as u64;
            let carry_idx = *next_idx;
            *next_idx += 1;
            witness.push(R::from(carry));
            carry_idx
        });

        let mut rounds = Vec::with_capacity(proof.round_proofs.len());
        let mut first_round_eval0_range = None;
        let mut first_round_eval1_range = None;
        let mut first_round_challenge_range = None;
        let mut first_round_challenge_minus_one = None;
        let mut first_round_challenge_minus_one_range = None;
        let mut first_round_challenge_minus_one_wrap_bit = None;
        let mut first_round_delta = None;
        let mut first_round_delta_range = None;
        let mut first_round_delta_borrow_bit = None;
        let mut first_round_eval1_plus_delta = None;
        let mut first_round_eval1_plus_delta_range = None;
        let mut first_round_eval1_plus_delta_carry_bit = None;
        let mut first_round_second_difference = None;
        let mut first_round_second_difference_range = None;
        let mut first_round_second_difference_borrow_bit = None;
        let mut first_round_r_times_r_minus_one_range = None;
        let mut first_round_r_times_r_minus_one_mul = None;
        let mut first_round_linear_contribution_range = None;
        let mut first_round_linear_contribution_mul = None;
        let mut first_round_curvature_contribution_range = None;
        let mut first_round_curvature_contribution_mul = None;
        let mut first_round_next_claim = None;
        let mut first_round_next_claim_range = None;
        let mut second_round_eval0_range = None;
        let mut second_round_eval1_range = None;
        let mut second_round_carry_bit = None;
        let mut second_round_challenge_range = None;
        let mut second_round_challenge_minus_one = None;
        let mut second_round_challenge_minus_one_range = None;
        let mut second_round_challenge_minus_one_wrap_bit = None;
        let mut second_round_delta = None;
        let mut second_round_delta_range = None;
        let mut second_round_delta_borrow_bit = None;
        let mut second_round_eval1_plus_delta = None;
        let mut second_round_eval1_plus_delta_range = None;
        let mut second_round_eval1_plus_delta_carry_bit = None;
        let mut second_round_second_difference = None;
        let mut second_round_second_difference_range = None;
        let mut second_round_second_difference_borrow_bit = None;
        let mut second_round_r_times_r_minus_one_range = None;
        let mut second_round_r_times_r_minus_one_mul = None;
        let mut second_round_linear_contribution_range = None;
        let mut second_round_linear_contribution_mul = None;
        let mut second_round_curvature_contribution_range = None;
        let mut second_round_curvature_contribution_mul = None;
        let mut second_round_next_claim = None;
        let mut second_round_next_claim_range = None;
        let mut third_round_eval0_range = None;
        let mut third_round_eval1_range = None;
        let mut third_round_carry_bit = None;
        let mut third_round_challenge_range = None;
        let mut third_round_challenge_minus_one = None;
        let mut third_round_challenge_minus_one_range = None;
        let mut third_round_challenge_minus_one_wrap_bit = None;
        let mut third_round_delta = None;
        let mut third_round_delta_range = None;
        let mut third_round_delta_borrow_bit = None;
        let mut third_round_eval1_plus_delta = None;
        let mut third_round_eval1_plus_delta_range = None;
        let mut third_round_eval1_plus_delta_carry_bit = None;
        let mut third_round_second_difference = None;
        let mut third_round_second_difference_range = None;
        let mut third_round_second_difference_borrow_bit = None;
        let mut third_round_r_times_r_minus_one_range = None;
        let mut third_round_r_times_r_minus_one_mul = None;
        let mut third_round_linear_contribution_range = None;
        let mut third_round_linear_contribution_mul = None;
        let mut third_round_curvature_contribution_range = None;
        let mut third_round_curvature_contribution_mul = None;
        let mut third_round_next_claim = None;
        let mut third_round_next_claim_range = None;
        let mut extra_round_helpers = Vec::new();
        let mut first_round_interpolation_quotient_bits = None;
        let mut second_round_interpolation_quotient_bits = None;
        let mut third_round_interpolation_quotient_bits = None;
        for (round_idx, (round_proof, challenge)) in proof
            .round_proofs
            .iter()
            .zip(proof.final_point.iter())
            .enumerate()
        {
            if round_proof.poly_evals.len() != 3 {
                return Err(format!(
                    "round {} has {} polynomial evaluations; expected 3",
                    round_idx,
                    round_proof.poly_evals.len()
                ));
            }

            let mut extra_eval0_range = None;
            let eval0_value = Self::ring_from_field(round_proof.poly_evals[0]);
            let eval0 = *next_idx;
            *next_idx += 1;
            witness.push(eval0_value);
            if round_idx == 0 {
                first_round_eval0_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    round_proof.poly_evals[0].to_u64(),
                ));
            } else if round_idx == 1 {
                second_round_eval0_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    round_proof.poly_evals[0].to_u64(),
                ));
            } else if round_idx == 2 {
                third_round_eval0_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    round_proof.poly_evals[0].to_u64(),
                ));
            } else {
                extra_eval0_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    round_proof.poly_evals[0].to_u64(),
                ));
            }

            let mut extra_eval1_range = None;
            let eval1_value = Self::ring_from_field(round_proof.poly_evals[1]);
            let eval1 = *next_idx;
            *next_idx += 1;
            witness.push(eval1_value);
            if round_idx == 0 {
                first_round_eval1_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    round_proof.poly_evals[1].to_u64(),
                ));
            } else if round_idx == 1 {
                second_round_eval1_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    round_proof.poly_evals[1].to_u64(),
                ));
            } else if round_idx == 2 {
                third_round_eval1_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    round_proof.poly_evals[1].to_u64(),
                ));
            } else {
                extra_eval1_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    round_proof.poly_evals[1].to_u64(),
                ));
            }

            let eval2_value = Self::ring_from_field(round_proof.poly_evals[2]);
            let eval2 = *next_idx;
            *next_idx += 1;
            witness.push(eval2_value);
            let eval2_range = Self::allocate_base_field_range_variables(
                next_idx,
                witness,
                round_proof.poly_evals[2].to_u64(),
            );

            let challenge_value = Self::ring_from_field(*challenge);
            let challenge_idx = *next_idx;
            *next_idx += 1;
            witness.push(challenge_value);
            let mut extra_carry_bit = None;
            if round_idx == 1 {
                let carry = ((round_proof.poly_evals[0].to_u64() as u128
                    + round_proof.poly_evals[1].to_u64() as u128)
                    >= MERSENNE_61_PRIME as u128) as u64;
                let carry_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(carry));
                second_round_carry_bit = Some(carry_idx);
            } else if round_idx == 2 {
                let carry = ((round_proof.poly_evals[0].to_u64() as u128
                    + round_proof.poly_evals[1].to_u64() as u128)
                    >= MERSENNE_61_PRIME as u128) as u64;
                let carry_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(carry));
                third_round_carry_bit = Some(carry_idx);
            } else if round_idx > 2 {
                let carry = ((round_proof.poly_evals[0].to_u64() as u128
                    + round_proof.poly_evals[1].to_u64() as u128)
                    >= MERSENNE_61_PRIME as u128) as u64;
                let carry_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(carry));
                extra_carry_bit = Some(carry_idx);
            }
            let mut extra_challenge_range = None;
            let mut extra_challenge_minus_one = None;
            let mut extra_challenge_minus_one_range = None;
            let mut extra_challenge_minus_one_wrap_bit = None;
            if round_idx == 0 {
                first_round_challenge_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    challenge.to_u64(),
                ));

                let challenge_minus_one_value = *challenge - FieldElement::new(1);
                let challenge_minus_one_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(challenge_minus_one_value));
                first_round_challenge_minus_one = Some(challenge_minus_one_idx);
                first_round_challenge_minus_one_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        challenge_minus_one_value.to_u64(),
                    ));

                let wrap_bit = (challenge.to_u64() == 0) as u64;
                let wrap_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(wrap_bit));
                first_round_challenge_minus_one_wrap_bit = Some(wrap_idx);
            } else if round_idx == 1 {
                second_round_challenge_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    challenge.to_u64(),
                ));

                let challenge_minus_one_value = *challenge - FieldElement::new(1);
                let challenge_minus_one_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(challenge_minus_one_value));
                second_round_challenge_minus_one = Some(challenge_minus_one_idx);
                second_round_challenge_minus_one_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        challenge_minus_one_value.to_u64(),
                    ));

                let wrap_bit = (challenge.to_u64() == 0) as u64;
                let wrap_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(wrap_bit));
                second_round_challenge_minus_one_wrap_bit = Some(wrap_idx);
            } else if round_idx == 2 {
                third_round_challenge_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    challenge.to_u64(),
                ));

                let challenge_minus_one_value = *challenge - FieldElement::new(1);
                let challenge_minus_one_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(challenge_minus_one_value));
                third_round_challenge_minus_one = Some(challenge_minus_one_idx);
                third_round_challenge_minus_one_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        challenge_minus_one_value.to_u64(),
                    ));

                let wrap_bit = (challenge.to_u64() == 0) as u64;
                let wrap_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(wrap_bit));
                third_round_challenge_minus_one_wrap_bit = Some(wrap_idx);
            } else {
                extra_challenge_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    challenge.to_u64(),
                ));

                let challenge_minus_one_value = *challenge - FieldElement::new(1);
                let challenge_minus_one_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(challenge_minus_one_value));
                extra_challenge_minus_one = Some(challenge_minus_one_idx);
                extra_challenge_minus_one_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    challenge_minus_one_value.to_u64(),
                ));

                let wrap_bit = (challenge.to_u64() == 0) as u64;
                let wrap_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(wrap_bit));
                extra_challenge_minus_one_wrap_bit = Some(wrap_idx);
            }

            let mut extra_delta = None;
            let mut extra_delta_range = None;
            let mut extra_delta_borrow_bit = None;
            let mut extra_eval1_plus_delta = None;
            let mut extra_eval1_plus_delta_range = None;
            let mut extra_eval1_plus_delta_carry_bit = None;
            let mut extra_second_difference = None;
            let mut extra_second_difference_range = None;
            let mut extra_second_difference_borrow_bit = None;
            if round_idx == 0 {
                let delta_value = round_proof.poly_evals[1] - round_proof.poly_evals[0];
                let delta_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(delta_value));
                first_round_delta = Some(delta_idx);
                first_round_delta_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    delta_value.to_u64(),
                ));

                let borrow = (round_proof.poly_evals[1].to_u64()
                    < round_proof.poly_evals[0].to_u64()) as u64;
                let borrow_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(borrow));
                first_round_delta_borrow_bit = Some(borrow_idx);

                let eval1_plus_delta_value = round_proof.poly_evals[1] + delta_value;
                let eval1_plus_delta_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(eval1_plus_delta_value));
                first_round_eval1_plus_delta = Some(eval1_plus_delta_idx);
                first_round_eval1_plus_delta_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        eval1_plus_delta_value.to_u64(),
                    ));

                let eval1_plus_delta_carry =
                    ((round_proof.poly_evals[1].to_u64() as u128 + delta_value.to_u64() as u128)
                        >= MERSENNE_61_PRIME as u128) as u64;
                let eval1_plus_delta_carry_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(eval1_plus_delta_carry));
                first_round_eval1_plus_delta_carry_bit = Some(eval1_plus_delta_carry_idx);

                let second_difference_value = round_proof.poly_evals[2] - eval1_plus_delta_value;
                let second_difference_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(second_difference_value));
                first_round_second_difference = Some(second_difference_idx);
                first_round_second_difference_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        second_difference_value.to_u64(),
                    ));

                let second_difference_borrow =
                    (round_proof.poly_evals[2].to_u64() < eval1_plus_delta_value.to_u64()) as u64;
                let second_difference_borrow_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(second_difference_borrow));
                first_round_second_difference_borrow_bit = Some(second_difference_borrow_idx);
            } else if round_idx == 1 {
                let delta_value = round_proof.poly_evals[1] - round_proof.poly_evals[0];
                let delta_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(delta_value));
                second_round_delta = Some(delta_idx);
                second_round_delta_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    delta_value.to_u64(),
                ));

                let borrow = (round_proof.poly_evals[1].to_u64()
                    < round_proof.poly_evals[0].to_u64()) as u64;
                let borrow_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(borrow));
                second_round_delta_borrow_bit = Some(borrow_idx);

                let eval1_plus_delta_value = round_proof.poly_evals[1] + delta_value;
                let eval1_plus_delta_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(eval1_plus_delta_value));
                second_round_eval1_plus_delta = Some(eval1_plus_delta_idx);
                second_round_eval1_plus_delta_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        eval1_plus_delta_value.to_u64(),
                    ));

                let eval1_plus_delta_carry =
                    ((round_proof.poly_evals[1].to_u64() as u128 + delta_value.to_u64() as u128)
                        >= MERSENNE_61_PRIME as u128) as u64;
                let eval1_plus_delta_carry_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(eval1_plus_delta_carry));
                second_round_eval1_plus_delta_carry_bit = Some(eval1_plus_delta_carry_idx);

                let second_difference_value = round_proof.poly_evals[2] - eval1_plus_delta_value;
                let second_difference_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(second_difference_value));
                second_round_second_difference = Some(second_difference_idx);
                second_round_second_difference_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        second_difference_value.to_u64(),
                    ));

                let second_difference_borrow =
                    (round_proof.poly_evals[2].to_u64() < eval1_plus_delta_value.to_u64()) as u64;
                let second_difference_borrow_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(second_difference_borrow));
                second_round_second_difference_borrow_bit = Some(second_difference_borrow_idx);
            } else if round_idx == 2 {
                let delta_value = round_proof.poly_evals[1] - round_proof.poly_evals[0];
                let delta_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(delta_value));
                third_round_delta = Some(delta_idx);
                third_round_delta_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    delta_value.to_u64(),
                ));

                let borrow = (round_proof.poly_evals[1].to_u64()
                    < round_proof.poly_evals[0].to_u64()) as u64;
                let borrow_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(borrow));
                third_round_delta_borrow_bit = Some(borrow_idx);

                let eval1_plus_delta_value = round_proof.poly_evals[1] + delta_value;
                let eval1_plus_delta_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(eval1_plus_delta_value));
                third_round_eval1_plus_delta = Some(eval1_plus_delta_idx);
                third_round_eval1_plus_delta_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        eval1_plus_delta_value.to_u64(),
                    ));

                let eval1_plus_delta_carry =
                    ((round_proof.poly_evals[1].to_u64() as u128 + delta_value.to_u64() as u128)
                        >= MERSENNE_61_PRIME as u128) as u64;
                let eval1_plus_delta_carry_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(eval1_plus_delta_carry));
                third_round_eval1_plus_delta_carry_bit = Some(eval1_plus_delta_carry_idx);

                let second_difference_value = round_proof.poly_evals[2] - eval1_plus_delta_value;
                let second_difference_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(second_difference_value));
                third_round_second_difference = Some(second_difference_idx);
                third_round_second_difference_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        second_difference_value.to_u64(),
                    ));

                let second_difference_borrow =
                    (round_proof.poly_evals[2].to_u64() < eval1_plus_delta_value.to_u64()) as u64;
                let second_difference_borrow_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(second_difference_borrow));
                third_round_second_difference_borrow_bit = Some(second_difference_borrow_idx);
            } else {
                let delta_value = round_proof.poly_evals[1] - round_proof.poly_evals[0];
                let delta_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(delta_value));
                extra_delta = Some(delta_idx);
                extra_delta_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    delta_value.to_u64(),
                ));

                let borrow = (round_proof.poly_evals[1].to_u64()
                    < round_proof.poly_evals[0].to_u64()) as u64;
                let borrow_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(borrow));
                extra_delta_borrow_bit = Some(borrow_idx);

                let eval1_plus_delta_value = round_proof.poly_evals[1] + delta_value;
                let eval1_plus_delta_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(eval1_plus_delta_value));
                extra_eval1_plus_delta = Some(eval1_plus_delta_idx);
                extra_eval1_plus_delta_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    eval1_plus_delta_value.to_u64(),
                ));

                let eval1_plus_delta_carry =
                    ((round_proof.poly_evals[1].to_u64() as u128 + delta_value.to_u64() as u128)
                        >= MERSENNE_61_PRIME as u128) as u64;
                let eval1_plus_delta_carry_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(eval1_plus_delta_carry));
                extra_eval1_plus_delta_carry_bit = Some(eval1_plus_delta_carry_idx);

                let second_difference_value = round_proof.poly_evals[2] - eval1_plus_delta_value;
                let second_difference_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(second_difference_value));
                extra_second_difference = Some(second_difference_idx);
                extra_second_difference_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    second_difference_value.to_u64(),
                ));

                let second_difference_borrow =
                    (round_proof.poly_evals[2].to_u64() < eval1_plus_delta_value.to_u64()) as u64;
                let second_difference_borrow_idx = *next_idx;
                *next_idx += 1;
                witness.push(R::from(second_difference_borrow));
                extra_second_difference_borrow_bit = Some(second_difference_borrow_idx);
            }

            let r_times_r_minus_one = *next_idx;
            *next_idx += 1;
            let r_times_r_minus_one_value = *challenge * (*challenge - FieldElement::new(1));
            witness.push(Self::ring_from_field(r_times_r_minus_one_value));
            let mut extra_r_times_r_minus_one_range = None;
            let mut extra_r_times_r_minus_one_mul = None;
            if round_idx == 0 {
                first_round_r_times_r_minus_one_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        r_times_r_minus_one_value.to_u64(),
                    ));
                first_round_r_times_r_minus_one_mul =
                    Some(Self::allocate_base_field_mul_variables(
                        next_idx,
                        witness,
                        *challenge,
                        *challenge - FieldElement::new(1),
                        r_times_r_minus_one_value,
                    ));
            } else if round_idx == 1 {
                second_round_r_times_r_minus_one_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        r_times_r_minus_one_value.to_u64(),
                    ));
                second_round_r_times_r_minus_one_mul =
                    Some(Self::allocate_base_field_mul_variables(
                        next_idx,
                        witness,
                        *challenge,
                        *challenge - FieldElement::new(1),
                        r_times_r_minus_one_value,
                    ));
            } else if round_idx == 2 {
                third_round_r_times_r_minus_one_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        r_times_r_minus_one_value.to_u64(),
                    ));
                third_round_r_times_r_minus_one_mul =
                    Some(Self::allocate_base_field_mul_variables(
                        next_idx,
                        witness,
                        *challenge,
                        *challenge - FieldElement::new(1),
                        r_times_r_minus_one_value,
                    ));
            } else {
                extra_r_times_r_minus_one_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    r_times_r_minus_one_value.to_u64(),
                ));
                extra_r_times_r_minus_one_mul = Some(Self::allocate_base_field_mul_variables(
                    next_idx,
                    witness,
                    *challenge,
                    *challenge - FieldElement::new(1),
                    r_times_r_minus_one_value,
                ));
            }

            let linear_contribution = *next_idx;
            *next_idx += 1;
            let linear_contribution_value =
                (round_proof.poly_evals[1] - round_proof.poly_evals[0]) * *challenge;
            witness.push(Self::ring_from_field(linear_contribution_value));
            let mut extra_linear_contribution_range = None;
            let mut extra_linear_contribution_mul = None;
            if round_idx == 0 {
                first_round_linear_contribution_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        linear_contribution_value.to_u64(),
                    ));
                first_round_linear_contribution_mul =
                    Some(Self::allocate_base_field_mul_variables(
                        next_idx,
                        witness,
                        round_proof.poly_evals[1] - round_proof.poly_evals[0],
                        *challenge,
                        linear_contribution_value,
                    ));
            } else if round_idx == 1 {
                second_round_linear_contribution_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        linear_contribution_value.to_u64(),
                    ));
                second_round_linear_contribution_mul =
                    Some(Self::allocate_base_field_mul_variables(
                        next_idx,
                        witness,
                        round_proof.poly_evals[1] - round_proof.poly_evals[0],
                        *challenge,
                        linear_contribution_value,
                    ));
            } else if round_idx == 2 {
                third_round_linear_contribution_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        linear_contribution_value.to_u64(),
                    ));
                third_round_linear_contribution_mul =
                    Some(Self::allocate_base_field_mul_variables(
                        next_idx,
                        witness,
                        round_proof.poly_evals[1] - round_proof.poly_evals[0],
                        *challenge,
                        linear_contribution_value,
                    ));
            } else {
                extra_linear_contribution_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    linear_contribution_value.to_u64(),
                ));
                extra_linear_contribution_mul = Some(Self::allocate_base_field_mul_variables(
                    next_idx,
                    witness,
                    round_proof.poly_evals[1] - round_proof.poly_evals[0],
                    *challenge,
                    linear_contribution_value,
                ));
            }

            let curvature_contribution = *next_idx;
            *next_idx += 1;
            let curvature_coeff = round_proof.poly_evals[2]
                - FieldElement::new(2) * round_proof.poly_evals[1]
                + round_proof.poly_evals[0];
            let curvature_contribution_value = curvature_coeff * r_times_r_minus_one_value;
            witness.push(Self::ring_from_field(curvature_contribution_value));
            let mut extra_curvature_contribution_range = None;
            let mut extra_curvature_contribution_mul = None;
            if round_idx == 0 {
                first_round_curvature_contribution_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        curvature_contribution_value.to_u64(),
                    ));
                first_round_curvature_contribution_mul =
                    Some(Self::allocate_base_field_mul_variables(
                        next_idx,
                        witness,
                        curvature_coeff,
                        r_times_r_minus_one_value,
                        curvature_contribution_value,
                    ));
            } else if round_idx == 1 {
                second_round_curvature_contribution_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        curvature_contribution_value.to_u64(),
                    ));
                second_round_curvature_contribution_mul =
                    Some(Self::allocate_base_field_mul_variables(
                        next_idx,
                        witness,
                        curvature_coeff,
                        r_times_r_minus_one_value,
                        curvature_contribution_value,
                    ));
            } else if round_idx == 2 {
                third_round_curvature_contribution_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        curvature_contribution_value.to_u64(),
                    ));
                third_round_curvature_contribution_mul =
                    Some(Self::allocate_base_field_mul_variables(
                        next_idx,
                        witness,
                        curvature_coeff,
                        r_times_r_minus_one_value,
                        curvature_contribution_value,
                    ));
            } else {
                extra_curvature_contribution_range =
                    Some(Self::allocate_base_field_range_variables(
                        next_idx,
                        witness,
                        curvature_contribution_value.to_u64(),
                    ));
                extra_curvature_contribution_mul = Some(Self::allocate_base_field_mul_variables(
                    next_idx,
                    witness,
                    curvature_coeff,
                    r_times_r_minus_one_value,
                    curvature_contribution_value,
                ));
            }

            rounds.push(SumcheckRoundVariables {
                evals: [eval0, eval1, eval2],
                eval2_range,
                challenge: challenge_idx,
                r_times_r_minus_one,
                linear_contribution,
                curvature_contribution,
            });

            if round_idx > 2 {
                extra_round_helpers.push(ExtraSumcheckRoundHelperVariables {
                    round_index: round_idx,
                    eval0_range: extra_eval0_range
                        .expect("extra round must allocate an eval0 range decomposition"),
                    eval1_range: extra_eval1_range
                        .expect("extra round must allocate an eval1 range decomposition"),
                    carry_bit: extra_carry_bit.expect("extra round must allocate a carry bit"),
                    challenge_range: extra_challenge_range
                        .expect("extra round must allocate a challenge range decomposition"),
                    challenge_minus_one: extra_challenge_minus_one
                        .expect("extra round must allocate challenge - 1"),
                    challenge_minus_one_range: extra_challenge_minus_one_range
                        .expect("extra round must range-check challenge - 1"),
                    challenge_minus_one_wrap_bit: extra_challenge_minus_one_wrap_bit
                        .expect("extra round must allocate challenge-minus-one wrap bit"),
                    delta: extra_delta.expect("extra round must allocate delta"),
                    delta_range: extra_delta_range.expect("extra round must range-check delta"),
                    delta_borrow_bit: extra_delta_borrow_bit
                        .expect("extra round must allocate a delta borrow bit"),
                    eval1_plus_delta: extra_eval1_plus_delta
                        .expect("extra round must allocate eval1 + delta"),
                    eval1_plus_delta_range: extra_eval1_plus_delta_range
                        .expect("extra round must range-check eval1 + delta"),
                    eval1_plus_delta_carry_bit: extra_eval1_plus_delta_carry_bit
                        .expect("extra round must allocate eval1+delta carry bit"),
                    second_difference: extra_second_difference
                        .expect("extra round must allocate second difference"),
                    second_difference_range: extra_second_difference_range
                        .expect("extra round must range-check second difference"),
                    second_difference_borrow_bit: extra_second_difference_borrow_bit
                        .expect("extra round must allocate a second-difference borrow bit"),
                    r_times_r_minus_one_range: extra_r_times_r_minus_one_range
                        .expect("extra round must range-check r * (r - 1)"),
                    r_times_r_minus_one_mul: extra_r_times_r_minus_one_mul
                        .expect("extra round must allocate r * (r - 1) product data"),
                    linear_contribution_range: extra_linear_contribution_range
                        .expect("extra round must range-check the linear contribution"),
                    linear_contribution_mul: extra_linear_contribution_mul
                        .expect("extra round must allocate linear product data"),
                    curvature_contribution_range: extra_curvature_contribution_range
                        .expect("extra round must range-check the curvature contribution"),
                    curvature_contribution_mul: extra_curvature_contribution_mul
                        .expect("extra round must allocate curvature product data"),
                    next_claim: None,
                    next_claim_range: None,
                    interpolation_quotient_bits: None,
                });
            }
        }

        let final_value = *next_idx;
        *next_idx += 1;
        witness.push(Self::ring_from_field(proof.final_value));
        let final_value_range = Self::allocate_base_field_range_variables(
            next_idx,
            witness,
            proof.final_value.to_u64(),
        );

        if !proof.round_proofs.is_empty() {
            let interpolation_target = if proof.round_proofs.len() == 1 {
                proof.final_value
            } else {
                let next_claim = proof.round_proofs[0].evaluate(proof.final_point[0]);
                let next_claim_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(next_claim));
                first_round_next_claim = Some(next_claim_idx);
                first_round_next_claim_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    next_claim.to_u64(),
                ));
                next_claim
            };

            first_round_interpolation_quotient_bits =
                Some(Self::allocate_interpolation_quotient_bits(
                    next_idx,
                    witness,
                    &proof.round_proofs[0],
                    proof.final_point[0],
                    interpolation_target,
                    "first-round",
                )?);
        }

        if proof.round_proofs.len() > 1 {
            let interpolation_target = if proof.round_proofs.len() == 2 {
                proof.final_value
            } else {
                let next_claim = proof.round_proofs[1].evaluate(proof.final_point[1]);
                let next_claim_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(next_claim));
                second_round_next_claim = Some(next_claim_idx);
                second_round_next_claim_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    next_claim.to_u64(),
                ));
                next_claim
            };

            second_round_interpolation_quotient_bits =
                Some(Self::allocate_interpolation_quotient_bits(
                    next_idx,
                    witness,
                    &proof.round_proofs[1],
                    proof.final_point[1],
                    interpolation_target,
                    "second-round",
                )?);
        }

        if proof.round_proofs.len() > 2 {
            let third_round = &proof.round_proofs[2];
            let interpolation_target = if proof.round_proofs.len() == 3 {
                proof.final_value
            } else {
                let next_claim = proof.round_proofs[2].evaluate(proof.final_point[2]);
                let next_claim_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(next_claim));
                third_round_next_claim = Some(next_claim_idx);
                third_round_next_claim_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    next_claim.to_u64(),
                ));
                next_claim
            };
            third_round_interpolation_quotient_bits =
                Some(Self::allocate_interpolation_quotient_bits(
                    next_idx,
                    witness,
                    third_round,
                    proof.final_point[2],
                    interpolation_target,
                    "third-round",
                )?);
        }

        for (helper_idx, helper) in extra_round_helpers.iter_mut().enumerate() {
            let round_idx = helper_idx + 3;
            let round_proof = &proof.round_proofs[round_idx];
            let interpolation_target = if round_idx + 1 == proof.round_proofs.len() {
                proof.final_value
            } else {
                let next_claim = round_proof.evaluate(proof.final_point[round_idx]);
                let next_claim_idx = *next_idx;
                *next_idx += 1;
                witness.push(Self::ring_from_field(next_claim));
                helper.next_claim = Some(next_claim_idx);
                helper.next_claim_range = Some(Self::allocate_base_field_range_variables(
                    next_idx,
                    witness,
                    next_claim.to_u64(),
                ));
                next_claim
            };

            helper.interpolation_quotient_bits = Some(Self::allocate_interpolation_quotient_bits(
                next_idx,
                witness,
                round_proof,
                proof.final_point[round_idx],
                interpolation_target,
                &format!("round {round_idx}"),
            )?);
        }

        Ok(SumcheckVariables {
            claimed_sum,
            claimed_sum_range,
            rounds,
            first_round_eval0_range,
            first_round_eval1_range,
            first_round_challenge_range,
            first_round_challenge_minus_one,
            first_round_challenge_minus_one_range,
            first_round_challenge_minus_one_wrap_bit,
            first_round_delta,
            first_round_delta_range,
            first_round_delta_borrow_bit,
            first_round_eval1_plus_delta,
            first_round_eval1_plus_delta_range,
            first_round_eval1_plus_delta_carry_bit,
            first_round_second_difference,
            first_round_second_difference_range,
            first_round_second_difference_borrow_bit,
            first_round_carry_bit,
            first_round_r_times_r_minus_one_range,
            first_round_r_times_r_minus_one_mul,
            first_round_linear_contribution_range,
            first_round_linear_contribution_mul,
            first_round_curvature_contribution_range,
            first_round_curvature_contribution_mul,
            first_round_next_claim,
            first_round_next_claim_range,
            second_round_eval0_range,
            second_round_eval1_range,
            second_round_carry_bit,
            second_round_challenge_range,
            second_round_challenge_minus_one,
            second_round_challenge_minus_one_range,
            second_round_challenge_minus_one_wrap_bit,
            second_round_delta,
            second_round_delta_range,
            second_round_delta_borrow_bit,
            second_round_eval1_plus_delta,
            second_round_eval1_plus_delta_range,
            second_round_eval1_plus_delta_carry_bit,
            second_round_second_difference,
            second_round_second_difference_range,
            second_round_second_difference_borrow_bit,
            second_round_r_times_r_minus_one_range,
            second_round_r_times_r_minus_one_mul,
            second_round_linear_contribution_range,
            second_round_linear_contribution_mul,
            second_round_curvature_contribution_range,
            second_round_curvature_contribution_mul,
            second_round_next_claim,
            second_round_next_claim_range,
            third_round_eval0_range,
            third_round_eval1_range,
            third_round_carry_bit,
            third_round_challenge_range,
            third_round_challenge_minus_one,
            third_round_challenge_minus_one_range,
            third_round_challenge_minus_one_wrap_bit,
            third_round_delta,
            third_round_delta_range,
            third_round_delta_borrow_bit,
            third_round_eval1_plus_delta,
            third_round_eval1_plus_delta_range,
            third_round_eval1_plus_delta_carry_bit,
            third_round_second_difference,
            third_round_second_difference_range,
            third_round_second_difference_borrow_bit,
            third_round_r_times_r_minus_one_range,
            third_round_r_times_r_minus_one_mul,
            third_round_linear_contribution_range,
            third_round_linear_contribution_mul,
            third_round_curvature_contribution_range,
            third_round_curvature_contribution_mul,
            third_round_next_claim,
            third_round_next_claim_range,
            extra_round_helpers,
            final_value,
            final_value_range,
            first_round_interpolation_quotient_bits,
            second_round_interpolation_quotient_bits,
            third_round_interpolation_quotient_bits,
        })
    }

    fn allocate_base_field_range_variables(
        next_idx: &mut usize,
        witness: &mut Vec<R>,
        value: u64,
    ) -> BitDecompositionVariables {
        let mut bits = Vec::with_capacity(61);
        let mut all_ones_prefix = Vec::with_capacity(61);
        let mut running_prefix = 1u64;

        for bit_idx in 0..61 {
            let bit = (value >> bit_idx) & 1;
            let bit_var = *next_idx;
            *next_idx += 1;
            witness.push(R::from(bit));
            bits.push(bit_var);

            running_prefix &= bit;
            let prefix_var = *next_idx;
            *next_idx += 1;
            witness.push(R::from(running_prefix));
            all_ones_prefix.push(prefix_var);
        }

        BitDecompositionVariables {
            bits,
            all_ones_prefix,
        }
    }

    fn allocate_unsigned_bit_variables(
        next_idx: &mut usize,
        witness: &mut Vec<R>,
        width: usize,
        value: u64,
    ) -> UnsignedBitDecompositionVariables {
        assert!(
            width < u64::BITS as usize,
            "bit decomposition width must fit inside u64"
        );
        assert!(
            value < (1u64 << width),
            "value {value} does not fit into {width} bits"
        );

        let mut bits = Vec::with_capacity(width);
        for bit_idx in 0..width {
            let bit = (value >> bit_idx) & 1;
            let bit_var = *next_idx;
            *next_idx += 1;
            witness.push(R::from(bit));
            bits.push(bit_var);
        }

        UnsignedBitDecompositionVariables { bits }
    }

    fn allocate_base_field_mul_variables(
        next_idx: &mut usize,
        witness: &mut Vec<R>,
        lhs: FieldElement,
        rhs: FieldElement,
        output: FieldElement,
    ) -> BaseFieldMulVariables {
        let lhs_value = lhs.to_u64();
        let rhs_value = rhs.to_u64();

        let lhs_low = lhs_value & ((1u64 << 31) - 1);
        let lhs_high = lhs_value >> 31;
        let rhs_low = rhs_value & ((1u64 << 31) - 1);
        let rhs_high = rhs_value >> 31;

        let p00_value = lhs_low * rhs_low;
        let p01_value = lhs_low * rhs_high;
        let p10_value = lhs_high * rhs_low;
        let p11_value = lhs_high * rhs_high;

        let p00_low_value = p00_value & MERSENNE_61_PRIME;
        let p00_high_value = p00_value >> 61;
        let cross_value = p01_value + p10_value;
        let cross_low_value = cross_value & ((1u64 << 30) - 1);
        let cross_high_value = cross_value >> 30;

        let reduced_sum = (p00_low_value as u128)
            + (p00_high_value as u128)
            + (((1u64 << 31) as u128) * (cross_low_value as u128))
            + (cross_high_value as u128)
            + (2u128 * (p11_value as u128));
        let output_value = output.to_u64() as u128;
        let modulus = MERSENNE_61_PRIME as u128;

        assert_eq!(
            reduced_sum % modulus,
            output_value,
            "field-product reduction must match the provided output value"
        );
        let quotient_value = (reduced_sum - output_value) / modulus;
        assert!(
            quotient_value < 4,
            "field-product reduction quotient {quotient_value} exceeds the supported 2-bit bound"
        );

        let p00 = *next_idx;
        *next_idx += 1;
        witness.push(R::from(p00_value));

        let p01 = *next_idx;
        *next_idx += 1;
        witness.push(R::from(p01_value));

        let p10 = *next_idx;
        *next_idx += 1;
        witness.push(R::from(p10_value));

        let p11 = *next_idx;
        *next_idx += 1;
        witness.push(R::from(p11_value));

        let p00_low = *next_idx;
        *next_idx += 1;
        witness.push(R::from(p00_low_value));
        let p00_low_range =
            Self::allocate_unsigned_bit_variables(next_idx, witness, 61, p00_low_value);

        let p00_high = *next_idx;
        *next_idx += 1;
        witness.push(R::from(p00_high_value));

        let cross_low = *next_idx;
        *next_idx += 1;
        witness.push(R::from(cross_low_value));
        let cross_low_range =
            Self::allocate_unsigned_bit_variables(next_idx, witness, 30, cross_low_value);

        let cross_high = *next_idx;
        *next_idx += 1;
        witness.push(R::from(cross_high_value));
        let cross_high_range =
            Self::allocate_unsigned_bit_variables(next_idx, witness, 32, cross_high_value);

        let reduction_quotient_bits = [*next_idx, *next_idx + 1];
        *next_idx += 2;
        witness.push(R::from((quotient_value & 1) as u64));
        witness.push(R::from(((quotient_value >> 1) & 1) as u64));

        BaseFieldMulVariables {
            p00,
            p01,
            p10,
            p11,
            p00_low,
            p00_low_range,
            p00_high,
            cross_low,
            cross_low_range,
            cross_high,
            cross_high_range,
            reduction_quotient_bits,
        }
    }

    fn build_sumcheck_consistency_constraints(
        &self,
        vars: &CircuitVariables,
    ) -> Result<Vec<Constraint<R>>> {
        let proof = self.proof.as_ref().ok_or_else(|| {
            CircuitError::InvalidConfiguration("proof has not been allocated".into())
        })?;

        if proof.layer_proofs.len() != vars.layers.len() {
            return Err(CircuitError::InvalidConfiguration(format!(
                "layer variable count {} does not match proof layer count {}",
                vars.layers.len(),
                proof.layer_proofs.len()
            )));
        }

        let statement_data = self.compute_statement_bound_relation_data(proof)?;
        let mut constraints = Vec::new();
        for layer_vars in &vars.layers {
            self.add_sumcheck_constraints(&mut constraints, &layer_vars.phase1, vars.one);
            self.add_sumcheck_constraints(&mut constraints, &layer_vars.phase2, vars.one);
            Self::push_linear_equality(
                &mut constraints,
                LinearCombination::from_variable(layer_vars.phase1.final_value),
                LinearCombination::from_variable(layer_vars.phase2.claimed_sum),
                vars.one,
            );
        }

        if let Some(statement_data) = statement_data.as_ref() {
            let exact_public_inputs = if self.config.relation_kind == VerifierRelationKind::Exact {
                Some(vars.exact_public_inputs().ok_or_else(|| {
                    CircuitError::InvalidConfiguration(
                        "exact verifier relation is missing exact public-input bindings".into(),
                    )
                })?)
            } else {
                None
            };
            if statement_data.layers.len() != vars.layers.len() {
                return Err(CircuitError::InvalidConfiguration(format!(
                    "statement-bound layer count {} does not match allocated layer count {}",
                    statement_data.layers.len(),
                    vars.layers.len()
                )));
            }

            if let Some(exact_public_inputs) = exact_public_inputs {
                Self::push_linear_equality(
                    &mut constraints,
                    LinearCombination::from_variable(vars.layers[0].phase1.claimed_sum),
                    LinearCombination::from_variable(exact_public_inputs.expected_initial_claim),
                    vars.one,
                );
            } else {
                Self::push_field_constant_equality(
                    &mut constraints,
                    vars.layers[0].phase1.claimed_sum,
                    statement_data.expected_initial_claim,
                    vars.one,
                );
            }

            for (layer_idx, (layer_vars, layer_data)) in vars
                .layers
                .iter()
                .zip(statement_data.layers.iter())
                .enumerate()
            {
                let exact_layer_public_inputs =
                    exact_public_inputs.map(|inputs| &inputs.layers[layer_idx]);
                if layer_vars.phase1.rounds.len() != layer_data.phase1_challenges.len() {
                    return Err(CircuitError::IncompatibleProof(format!(
                        "layer {layer_idx} phase1 challenge count mismatch: expected {}, got {}",
                        layer_vars.phase1.rounds.len(),
                        layer_data.phase1_challenges.len()
                    )));
                }
                if layer_vars.phase2.rounds.len() != layer_data.phase2_challenges.len() {
                    return Err(CircuitError::IncompatibleProof(format!(
                        "layer {layer_idx} phase2 challenge count mismatch: expected {}, got {}",
                        layer_vars.phase2.rounds.len(),
                        layer_data.phase2_challenges.len()
                    )));
                }

                for (round_idx, (round_vars, challenge)) in layer_vars
                    .phase1
                    .rounds
                    .iter()
                    .zip(layer_data.phase1_challenges.iter())
                    .enumerate()
                {
                    if let Some(exact_layer_public_inputs) = exact_layer_public_inputs {
                        Self::push_linear_equality(
                            &mut constraints,
                            LinearCombination::from_variable(round_vars.challenge),
                            LinearCombination::from_variable(
                                exact_layer_public_inputs.phase1_challenges[round_idx],
                            ),
                            vars.one,
                        );
                    } else {
                        Self::push_field_constant_equality(
                            &mut constraints,
                            round_vars.challenge,
                            *challenge,
                            vars.one,
                        );
                    }
                }
                for (round_idx, (round_vars, challenge)) in layer_vars
                    .phase2
                    .rounds
                    .iter()
                    .zip(layer_data.phase2_challenges.iter())
                    .enumerate()
                {
                    if let Some(exact_layer_public_inputs) = exact_layer_public_inputs {
                        Self::push_linear_equality(
                            &mut constraints,
                            LinearCombination::from_variable(round_vars.challenge),
                            LinearCombination::from_variable(
                                exact_layer_public_inputs.phase2_challenges[round_idx],
                            ),
                            vars.one,
                        );
                    } else {
                        Self::push_field_constant_equality(
                            &mut constraints,
                            round_vars.challenge,
                            *challenge,
                            vars.one,
                        );
                    }
                }

                self.add_base_field_range_constraints(
                    &mut constraints,
                    layer_vars.v_u,
                    &layer_vars.v_u_range,
                    vars.one,
                );
                self.add_base_field_range_constraints(
                    &mut constraints,
                    layer_vars.v_v,
                    &layer_vars.v_v_range,
                    vars.one,
                );
                self.add_base_field_mul_constraints(
                    &mut constraints,
                    &layer_vars.v_u_range,
                    &layer_vars.v_v_range,
                    layer_vars.v_u_times_v_v,
                    &layer_vars.v_u_times_v_v_range,
                    &layer_vars.v_u_times_v_v_mul,
                    vars.one,
                );
                if let Some(exact_layer_public_inputs) = exact_layer_public_inputs {
                    Self::push_linear_equality(
                        &mut constraints,
                        LinearCombination::from_variable(layer_vars.v_u),
                        LinearCombination::from_variable(exact_layer_public_inputs.expected_v_u),
                        vars.one,
                    );
                    Self::push_linear_equality(
                        &mut constraints,
                        LinearCombination::from_variable(layer_vars.v_v),
                        LinearCombination::from_variable(exact_layer_public_inputs.expected_v_v),
                        vars.one,
                    );
                    Self::push_linear_equality(
                        &mut constraints,
                        LinearCombination::from_variable(layer_vars.phase2.final_value),
                        LinearCombination::from_variable(
                            exact_layer_public_inputs.expected_phase2_final_claim,
                        ),
                        vars.one,
                    );
                } else {
                    Self::push_field_constant_equality(
                        &mut constraints,
                        layer_vars.v_u,
                        proof.layer_proofs[layer_idx].v_u,
                        vars.one,
                    );
                    Self::push_field_constant_equality(
                        &mut constraints,
                        layer_vars.v_v,
                        proof.layer_proofs[layer_idx].v_v,
                        vars.one,
                    );
                    Self::push_field_constant_equality(
                        &mut constraints,
                        layer_vars.phase2.final_value,
                        Self::expected_phase2_final_claim(
                            &proof.layer_proofs[layer_idx],
                            &layer_data.predicates,
                        ),
                        vars.one,
                    );
                }

                if layer_idx + 1 < vars.layers.len() {
                    let next_claim_vars =
                        layer_vars.next_layer_claim.as_ref().ok_or_else(|| {
                            CircuitError::InvalidConfiguration(format!(
                                "layer {layer_idx} is missing exact next-claim helper variables"
                            ))
                        })?;

                    self.add_base_field_range_constraints(
                        &mut constraints,
                        next_claim_vars.alpha,
                        &next_claim_vars.alpha_range,
                        vars.one,
                    );
                    self.add_base_field_range_constraints(
                        &mut constraints,
                        next_claim_vars.beta,
                        &next_claim_vars.beta_range,
                        vars.one,
                    );
                    if let Some(exact_layer_public_inputs) = exact_layer_public_inputs {
                        let next_alpha =
                            exact_layer_public_inputs.next_claim_alpha.ok_or_else(|| {
                                CircuitError::InvalidConfiguration(format!(
                                    "layer {layer_idx} missing exact next-claim alpha public input"
                                ))
                            })?;
                        let next_beta =
                            exact_layer_public_inputs.next_claim_beta.ok_or_else(|| {
                                CircuitError::InvalidConfiguration(format!(
                                    "layer {layer_idx} missing exact next-claim beta public input"
                                ))
                            })?;
                        Self::push_linear_equality(
                            &mut constraints,
                            LinearCombination::from_variable(next_claim_vars.alpha),
                            LinearCombination::from_variable(next_alpha),
                            vars.one,
                        );
                        Self::push_linear_equality(
                            &mut constraints,
                            LinearCombination::from_variable(next_claim_vars.beta),
                            LinearCombination::from_variable(next_beta),
                            vars.one,
                        );
                    } else {
                        let next_alpha = layer_data.next_claim_alpha.ok_or_else(|| {
                            CircuitError::InvalidConfiguration(format!(
                                "layer {layer_idx} missing next-claim alpha binding"
                            ))
                        })?;
                        let next_beta = layer_data.next_claim_beta.ok_or_else(|| {
                            CircuitError::InvalidConfiguration(format!(
                                "layer {layer_idx} missing next-claim beta binding"
                            ))
                        })?;
                        Self::push_field_constant_equality(
                            &mut constraints,
                            next_claim_vars.alpha,
                            next_alpha,
                            vars.one,
                        );
                        Self::push_field_constant_equality(
                            &mut constraints,
                            next_claim_vars.beta,
                            next_beta,
                            vars.one,
                        );
                    }
                    self.add_base_field_mul_constraints(
                        &mut constraints,
                        &next_claim_vars.alpha_range,
                        &layer_vars.v_u_range,
                        next_claim_vars.alpha_times_v_u,
                        &next_claim_vars.alpha_times_v_u_range,
                        &next_claim_vars.alpha_times_v_u_mul,
                        vars.one,
                    );
                    self.add_base_field_mul_constraints(
                        &mut constraints,
                        &next_claim_vars.beta_range,
                        &layer_vars.v_v_range,
                        next_claim_vars.beta_times_v_v,
                        &next_claim_vars.beta_times_v_v_range,
                        &next_claim_vars.beta_times_v_v_mul,
                        vars.one,
                    );

                    let mut carry_minus_one =
                        LinearCombination::from_variable(next_claim_vars.carry_bit);
                    carry_minus_one.add_term(-R::one(), vars.one);
                    Self::push_product_constraint(
                        &mut constraints,
                        LinearCombination::from_variable(next_claim_vars.carry_bit),
                        carry_minus_one,
                        Self::zero_variable(vars.one),
                    );

                    let mut next_claim_sum = LinearCombination::new();
                    next_claim_sum.add_term(R::one(), next_claim_vars.alpha_times_v_u);
                    next_claim_sum.add_term(R::one(), next_claim_vars.beta_times_v_v);
                    next_claim_sum
                        .add_term(-R::one(), vars.layers[layer_idx + 1].phase1.claimed_sum);
                    next_claim_sum.add_term(-Self::mersenne61_modulus(), next_claim_vars.carry_bit);
                    Self::push_zero_constraint(&mut constraints, next_claim_sum, vars.one);
                } else if layer_data.direct_next_claim_from_v_u {
                    Self::push_linear_equality(
                        &mut constraints,
                        LinearCombination::from_variable(layer_vars.v_u),
                        LinearCombination::from_variable(vars.input_eval_witness),
                        vars.one,
                    );
                } else {
                    return Err(CircuitError::InvalidConfiguration(format!(
                        "terminal layer {layer_idx} is missing the direct v_u next-claim binding"
                    )));
                }
            }

            if let Some(exact_public_inputs) = exact_public_inputs {
                Self::push_linear_equality(
                    &mut constraints,
                    LinearCombination::from_variable(vars.input_eval_witness),
                    LinearCombination::from_variable(exact_public_inputs.expected_input_eval),
                    vars.one,
                );
            } else {
                Self::push_field_constant_equality(
                    &mut constraints,
                    vars.input_eval_witness,
                    statement_data.expected_input_eval,
                    vars.one,
                );
            }
        }

        if let Some(last_layer) = vars.layers.last() {
            if last_layer.phase1.rounds.len() != proof.final_r.len() {
                return Err(CircuitError::IncompatibleProof(format!(
                    "last phase 1 round count {} does not match final_r length {}",
                    last_layer.phase1.rounds.len(),
                    proof.final_r.len()
                )));
            }

            for (public_idx, round_vars) in vars
                .final_r_public_inputs()
                .iter()
                .zip(last_layer.phase1.rounds.iter())
            {
                Self::push_linear_equality(
                    &mut constraints,
                    LinearCombination::from_variable(*public_idx),
                    LinearCombination::from_variable(round_vars.challenge),
                    vars.one,
                );
            }
        }

        if let Some(public_input_eval) = vars.input_eval_public() {
            Self::push_linear_equality(
                &mut constraints,
                LinearCombination::from_variable(public_input_eval),
                LinearCombination::from_variable(vars.input_eval_witness),
                vars.one,
            );
        }

        // Strict context/proof digests are verified per original, not constants of the shared CCS.
        if self.tensor_statement_id.is_none() {
            for (public_idx, bound_value) in vars.extra_public_inputs().iter().zip(&self.extra_public_input_assignment) {
                Self::push_ring_constant_equality(
                    &mut constraints,
                    *public_idx,
                    bound_value.clone(),
                    vars.one,
                );
            }
        }

        Ok(constraints)
    }

    fn add_sumcheck_constraints(
        &self,
        constraints: &mut Vec<Constraint<R>>,
        phase: &SumcheckVariables,
        one: usize,
    ) {
        self.add_base_field_range_constraints(
            constraints,
            phase.final_value,
            &phase.final_value_range,
            one,
        );

        if phase.rounds.is_empty() {
            Self::push_linear_equality(
                constraints,
                LinearCombination::from_variable(phase.claimed_sum),
                LinearCombination::from_variable(phase.final_value),
                one,
            );
            return;
        }

        let first_round = &phase.rounds[0];
        let carry_bit = phase
            .first_round_carry_bit
            .expect("sumcheck phase with at least one round must allocate a first-round carry bit");
        let eval0_range = phase
            .first_round_eval0_range
            .as_ref()
            .expect("sumcheck phase with at least one round must range-check eval0");
        let eval1_range = phase
            .first_round_eval1_range
            .as_ref()
            .expect("sumcheck phase with at least one round must range-check eval1");
        let challenge_range = phase
            .first_round_challenge_range
            .as_ref()
            .expect("sumcheck phase with at least one round must range-check the challenge");
        let challenge_minus_one = phase
            .first_round_challenge_minus_one
            .expect("sumcheck phase with at least one round must allocate challenge - 1");
        let challenge_minus_one_range = phase
            .first_round_challenge_minus_one_range
            .as_ref()
            .expect("sumcheck phase with at least one round must range-check challenge - 1");
        let challenge_minus_one_wrap_bit = phase.first_round_challenge_minus_one_wrap_bit.expect(
            "sumcheck phase with at least one round must allocate a challenge-minus-one wrap bit",
        );
        let delta_var = phase
            .first_round_delta
            .expect("sumcheck phase with at least one round must allocate delta");
        let delta_range = phase
            .first_round_delta_range
            .as_ref()
            .expect("sumcheck phase with at least one round must range-check delta");
        let delta_borrow_bit = phase.first_round_delta_borrow_bit.expect(
            "sumcheck phase with at least one round must allocate a first-round delta borrow bit",
        );
        let eval1_plus_delta = phase
            .first_round_eval1_plus_delta
            .expect("sumcheck phase with at least one round must allocate eval1 + delta");
        let eval1_plus_delta_range = phase
            .first_round_eval1_plus_delta_range
            .as_ref()
            .expect("sumcheck phase with at least one round must range-check eval1 + delta");
        let eval1_plus_delta_carry_bit = phase.first_round_eval1_plus_delta_carry_bit.expect(
            "sumcheck phase with at least one round must allocate an eval1+delta carry bit",
        );
        let second_difference = phase
            .first_round_second_difference
            .expect("sumcheck phase with at least one round must allocate second_difference");
        let second_difference_range = phase
            .first_round_second_difference_range
            .as_ref()
            .expect("sumcheck phase with at least one round must range-check second_difference");
        let second_difference_borrow_bit = phase.first_round_second_difference_borrow_bit.expect(
            "sumcheck phase with at least one round must allocate a second-difference borrow bit",
        );
        let r_times_range = phase
            .first_round_r_times_r_minus_one_range
            .as_ref()
            .expect("sumcheck phase with at least one round must range-check r * (r - 1)");
        let r_times_mul = phase.first_round_r_times_r_minus_one_mul.as_ref().expect(
            "sumcheck phase with at least one round must allocate r * (r - 1) product data",
        );
        let linear_range = phase.first_round_linear_contribution_range.as_ref().expect(
            "sumcheck phase with at least one round must range-check the linear contribution",
        );
        let linear_mul = phase
            .first_round_linear_contribution_mul
            .as_ref()
            .expect("sumcheck phase with at least one round must allocate linear product data");
        let curvature_range = phase
            .first_round_curvature_contribution_range
            .as_ref()
            .expect(
            "sumcheck phase with at least one round must range-check the curvature contribution",
        );
        let curvature_mul = phase
            .first_round_curvature_contribution_mul
            .as_ref()
            .expect("sumcheck phase with at least one round must allocate curvature product data");
        let first_round_next_claim = phase.first_round_next_claim;
        let first_round_next_claim_range = phase.first_round_next_claim_range.as_ref();
        let second_round_eval0_range = phase.second_round_eval0_range.as_ref();
        let second_round_eval1_range = phase.second_round_eval1_range.as_ref();
        let second_round_carry_bit = phase.second_round_carry_bit;
        let second_round_challenge_range = phase.second_round_challenge_range.as_ref();
        let second_round_challenge_minus_one = phase.second_round_challenge_minus_one;
        let second_round_challenge_minus_one_range =
            phase.second_round_challenge_minus_one_range.as_ref();
        let second_round_challenge_minus_one_wrap_bit =
            phase.second_round_challenge_minus_one_wrap_bit;
        let second_round_delta = phase.second_round_delta;
        let second_round_delta_range = phase.second_round_delta_range.as_ref();
        let second_round_delta_borrow_bit = phase.second_round_delta_borrow_bit;
        let second_round_eval1_plus_delta = phase.second_round_eval1_plus_delta;
        let second_round_eval1_plus_delta_range =
            phase.second_round_eval1_plus_delta_range.as_ref();
        let second_round_eval1_plus_delta_carry_bit = phase.second_round_eval1_plus_delta_carry_bit;
        let second_round_second_difference = phase.second_round_second_difference;
        let second_round_second_difference_range =
            phase.second_round_second_difference_range.as_ref();
        let second_round_second_difference_borrow_bit =
            phase.second_round_second_difference_borrow_bit;
        let second_round_r_times_r_minus_one_range =
            phase.second_round_r_times_r_minus_one_range.as_ref();
        let second_round_r_times_r_minus_one_mul =
            phase.second_round_r_times_r_minus_one_mul.as_ref();
        let second_round_linear_contribution_range =
            phase.second_round_linear_contribution_range.as_ref();
        let second_round_linear_contribution_mul =
            phase.second_round_linear_contribution_mul.as_ref();
        let second_round_curvature_contribution_range =
            phase.second_round_curvature_contribution_range.as_ref();
        let second_round_curvature_contribution_mul =
            phase.second_round_curvature_contribution_mul.as_ref();
        let second_round_next_claim = phase.second_round_next_claim;
        let second_round_next_claim_range = phase.second_round_next_claim_range.as_ref();
        let third_round_eval0_range = phase.third_round_eval0_range.as_ref();
        let third_round_eval1_range = phase.third_round_eval1_range.as_ref();
        let third_round_carry_bit = phase.third_round_carry_bit;
        let third_round_challenge_range = phase.third_round_challenge_range.as_ref();
        let third_round_challenge_minus_one = phase.third_round_challenge_minus_one;
        let third_round_challenge_minus_one_range =
            phase.third_round_challenge_minus_one_range.as_ref();
        let third_round_challenge_minus_one_wrap_bit =
            phase.third_round_challenge_minus_one_wrap_bit;
        let third_round_delta = phase.third_round_delta;
        let third_round_delta_range = phase.third_round_delta_range.as_ref();
        let third_round_delta_borrow_bit = phase.third_round_delta_borrow_bit;
        let third_round_eval1_plus_delta = phase.third_round_eval1_plus_delta;
        let third_round_eval1_plus_delta_range = phase.third_round_eval1_plus_delta_range.as_ref();
        let third_round_eval1_plus_delta_carry_bit = phase.third_round_eval1_plus_delta_carry_bit;
        let third_round_second_difference = phase.third_round_second_difference;
        let third_round_second_difference_range =
            phase.third_round_second_difference_range.as_ref();
        let third_round_second_difference_borrow_bit =
            phase.third_round_second_difference_borrow_bit;
        let third_round_r_times_r_minus_one_range =
            phase.third_round_r_times_r_minus_one_range.as_ref();
        let third_round_r_times_r_minus_one_mul =
            phase.third_round_r_times_r_minus_one_mul.as_ref();
        let third_round_linear_contribution_range =
            phase.third_round_linear_contribution_range.as_ref();
        let third_round_linear_contribution_mul =
            phase.third_round_linear_contribution_mul.as_ref();
        let third_round_curvature_contribution_range =
            phase.third_round_curvature_contribution_range.as_ref();
        let third_round_curvature_contribution_mul =
            phase.third_round_curvature_contribution_mul.as_ref();
        let third_round_next_claim = phase.third_round_next_claim;
        let third_round_next_claim_range = phase.third_round_next_claim_range.as_ref();

        self.add_base_field_range_constraints(constraints, first_round.evals[0], eval0_range, one);
        self.add_base_field_range_constraints(constraints, first_round.evals[1], eval1_range, one);
        self.add_base_field_range_constraints(
            constraints,
            first_round.evals[2],
            &first_round.eval2_range,
            one,
        );
        self.add_base_field_range_constraints(
            constraints,
            first_round.challenge,
            challenge_range,
            one,
        );
        self.add_base_field_range_constraints(
            constraints,
            challenge_minus_one,
            challenge_minus_one_range,
            one,
        );
        self.add_base_field_range_constraints(constraints, delta_var, delta_range, one);
        self.add_base_field_range_constraints(
            constraints,
            phase.claimed_sum,
            &phase.claimed_sum_range,
            one,
        );
        self.add_base_field_range_constraints(
            constraints,
            eval1_plus_delta,
            eval1_plus_delta_range,
            one,
        );
        self.add_base_field_range_constraints(
            constraints,
            second_difference,
            second_difference_range,
            one,
        );

        let mut delta_borrow_minus_one = LinearCombination::from_variable(delta_borrow_bit);
        delta_borrow_minus_one.add_term(-R::one(), one);
        Self::push_product_constraint(
            constraints,
            LinearCombination::from_variable(delta_borrow_bit),
            delta_borrow_minus_one,
            Self::zero_variable(one),
        );

        let mut delta_relation = LinearCombination::new();
        delta_relation.add_term(R::one(), first_round.evals[0]);
        delta_relation.add_term(R::one(), delta_var);
        delta_relation.add_term(-R::one(), first_round.evals[1]);
        delta_relation.add_term(-Self::mersenne61_modulus(), delta_borrow_bit);
        Self::push_zero_constraint(constraints, delta_relation, one);

        let mut challenge_wrap_minus_one =
            LinearCombination::from_variable(challenge_minus_one_wrap_bit);
        challenge_wrap_minus_one.add_term(-R::one(), one);
        Self::push_product_constraint(
            constraints,
            LinearCombination::from_variable(challenge_minus_one_wrap_bit),
            challenge_wrap_minus_one,
            Self::zero_variable(one),
        );

        let mut challenge_minus_one_relation = LinearCombination::new();
        challenge_minus_one_relation.add_term(R::one(), first_round.challenge);
        challenge_minus_one_relation
            .add_term(Self::mersenne61_modulus(), challenge_minus_one_wrap_bit);
        challenge_minus_one_relation.add_term(-R::one(), challenge_minus_one);
        challenge_minus_one_relation.add_term(-R::one(), one);
        Self::push_zero_constraint(constraints, challenge_minus_one_relation, one);

        let mut eval1_plus_delta_carry_minus_one =
            LinearCombination::from_variable(eval1_plus_delta_carry_bit);
        eval1_plus_delta_carry_minus_one.add_term(-R::one(), one);
        Self::push_product_constraint(
            constraints,
            LinearCombination::from_variable(eval1_plus_delta_carry_bit),
            eval1_plus_delta_carry_minus_one,
            Self::zero_variable(one),
        );

        let mut eval1_plus_delta_relation = LinearCombination::new();
        eval1_plus_delta_relation.add_term(R::one(), first_round.evals[1]);
        eval1_plus_delta_relation.add_term(R::one(), delta_var);
        eval1_plus_delta_relation.add_term(-R::one(), eval1_plus_delta);
        eval1_plus_delta_relation.add_term(-Self::mersenne61_modulus(), eval1_plus_delta_carry_bit);
        Self::push_zero_constraint(constraints, eval1_plus_delta_relation, one);

        let mut second_difference_borrow_minus_one =
            LinearCombination::from_variable(second_difference_borrow_bit);
        second_difference_borrow_minus_one.add_term(-R::one(), one);
        Self::push_product_constraint(
            constraints,
            LinearCombination::from_variable(second_difference_borrow_bit),
            second_difference_borrow_minus_one,
            Self::zero_variable(one),
        );

        let mut second_difference_relation = LinearCombination::new();
        second_difference_relation.add_term(R::one(), eval1_plus_delta);
        second_difference_relation.add_term(R::one(), second_difference);
        second_difference_relation.add_term(-R::one(), first_round.evals[2]);
        second_difference_relation
            .add_term(-Self::mersenne61_modulus(), second_difference_borrow_bit);
        Self::push_zero_constraint(constraints, second_difference_relation, one);

        let mut carry_minus_one = LinearCombination::from_variable(carry_bit);
        carry_minus_one.add_term(-R::one(), one);
        Self::push_product_constraint(
            constraints,
            LinearCombination::from_variable(carry_bit),
            carry_minus_one,
            Self::zero_variable(one),
        );

        let mut first_sum = LinearCombination::new();
        first_sum.add_term(R::one(), first_round.evals[0]);
        first_sum.add_term(R::one(), first_round.evals[1]);
        first_sum.add_term(-R::one(), phase.claimed_sum);
        first_sum.add_term(-Self::mersenne61_modulus(), carry_bit);
        Self::push_zero_constraint(constraints, first_sum, one);

        self.add_base_field_mul_constraints(
            constraints,
            delta_range,
            challenge_range,
            first_round.linear_contribution,
            linear_range,
            linear_mul,
            one,
        );
        self.add_base_field_mul_constraints(
            constraints,
            challenge_range,
            challenge_minus_one_range,
            first_round.r_times_r_minus_one,
            r_times_range,
            r_times_mul,
            one,
        );
        self.add_base_field_mul_constraints(
            constraints,
            second_difference_range,
            r_times_range,
            first_round.curvature_contribution,
            curvature_range,
            curvature_mul,
            one,
        );

        let interpolation_target = if phase.rounds.len() == 1 {
            phase.final_value
        } else {
            let next_claim = first_round_next_claim
                .expect("multi-round phase must allocate a first-round next-claim witness");
            let next_claim_range = first_round_next_claim_range
                .expect("multi-round phase must range-check the first-round next-claim witness");
            self.add_base_field_range_constraints(constraints, next_claim, next_claim_range, one);
            next_claim
        };

        if phase.rounds.len() >= 1 {
            let quotient_bits = phase
                .first_round_interpolation_quotient_bits
                .expect("non-empty phase must allocate first-round interpolation quotient bits");
            for quotient_bit in quotient_bits {
                let mut bit_minus_one = LinearCombination::from_variable(quotient_bit);
                bit_minus_one.add_term(-R::one(), one);
                Self::push_product_constraint(
                    constraints,
                    LinearCombination::from_variable(quotient_bit),
                    bit_minus_one,
                    Self::zero_variable(one),
                );
            }

            let mut interpolation_relation = LinearCombination::new();
            interpolation_relation.add_term(R::from(2u64), first_round.evals[0]);
            interpolation_relation.add_term(R::from(2u64), first_round.linear_contribution);
            interpolation_relation.add_term(R::one(), first_round.curvature_contribution);
            interpolation_relation.add_term(-R::from(2u64), interpolation_target);
            interpolation_relation.add_term(R::from(2u64) * Self::mersenne61_modulus(), one);
            interpolation_relation.add_term(-Self::mersenne61_modulus(), quotient_bits[0]);
            interpolation_relation.add_term(
                -R::from(2u64) * Self::mersenne61_modulus(),
                quotient_bits[1],
            );
            interpolation_relation.add_term(
                -R::from(4u64) * Self::mersenne61_modulus(),
                quotient_bits[2],
            );
            Self::push_zero_constraint(constraints, interpolation_relation, one);
        }

        if phase.rounds.len() > 1 {
            let second_round = &phase.rounds[1];
            let second_round_eval0_range = second_round_eval0_range
                .expect("multi-round phase must range-check second-round eval0");
            let second_round_eval1_range = second_round_eval1_range
                .expect("multi-round phase must range-check second-round eval1");
            let second_round_carry_bit = second_round_carry_bit
                .expect("multi-round phase must allocate a second-round carry bit");
            let second_round_challenge_range = second_round_challenge_range
                .expect("multi-round phase must range-check the second-round challenge");
            let second_round_challenge_minus_one = second_round_challenge_minus_one
                .expect("multi-round phase must allocate second-round challenge - 1");
            let second_round_challenge_minus_one_range = second_round_challenge_minus_one_range
                .expect("multi-round phase must range-check second-round challenge - 1");
            let second_round_challenge_minus_one_wrap_bit =
                second_round_challenge_minus_one_wrap_bit.expect(
                    "multi-round phase must allocate a second-round challenge-minus-one wrap bit",
                );
            let second_round_delta =
                second_round_delta.expect("multi-round phase must allocate second-round delta");
            let second_round_delta_range = second_round_delta_range
                .expect("multi-round phase must range-check second-round delta");
            let second_round_delta_borrow_bit = second_round_delta_borrow_bit
                .expect("multi-round phase must allocate a second-round delta borrow bit");
            let second_round_eval1_plus_delta = second_round_eval1_plus_delta
                .expect("multi-round phase must allocate second-round eval1 + delta");
            let second_round_eval1_plus_delta_range = second_round_eval1_plus_delta_range
                .expect("multi-round phase must range-check second-round eval1 + delta");
            let second_round_eval1_plus_delta_carry_bit = second_round_eval1_plus_delta_carry_bit
                .expect("multi-round phase must allocate a second-round eval1+delta carry bit");
            let second_round_second_difference = second_round_second_difference
                .expect("multi-round phase must allocate second-round second_difference");
            let second_round_second_difference_range = second_round_second_difference_range
                .expect("multi-round phase must range-check second-round second_difference");
            let second_round_second_difference_borrow_bit =
                second_round_second_difference_borrow_bit.expect(
                    "multi-round phase must allocate a second-round second-difference borrow bit",
                );
            let second_round_r_times_r_minus_one_range = second_round_r_times_r_minus_one_range
                .expect("multi-round phase must range-check second-round r * (r - 1)");
            let second_round_r_times_r_minus_one_mul = second_round_r_times_r_minus_one_mul
                .expect("multi-round phase must allocate second-round r * (r - 1) product data");
            let second_round_linear_contribution_range = second_round_linear_contribution_range
                .expect("multi-round phase must range-check the second-round linear contribution");
            let second_round_linear_contribution_mul = second_round_linear_contribution_mul
                .expect("multi-round phase must allocate second-round linear product data");
            let second_round_curvature_contribution_range =
                second_round_curvature_contribution_range.expect(
                    "multi-round phase must range-check the second-round curvature contribution",
                );
            let second_round_curvature_contribution_mul = second_round_curvature_contribution_mul
                .expect("multi-round phase must allocate second-round curvature product data");

            self.add_base_field_range_constraints(
                constraints,
                second_round.evals[0],
                second_round_eval0_range,
                one,
            );
            self.add_base_field_range_constraints(
                constraints,
                second_round.evals[1],
                second_round_eval1_range,
                one,
            );
            self.add_base_field_range_constraints(
                constraints,
                second_round.evals[2],
                &second_round.eval2_range,
                one,
            );
            self.add_base_field_range_constraints(
                constraints,
                second_round.challenge,
                second_round_challenge_range,
                one,
            );
            self.add_base_field_range_constraints(
                constraints,
                second_round_challenge_minus_one,
                second_round_challenge_minus_one_range,
                one,
            );
            self.add_base_field_range_constraints(
                constraints,
                second_round_delta,
                second_round_delta_range,
                one,
            );
            self.add_base_field_range_constraints(
                constraints,
                second_round_eval1_plus_delta,
                second_round_eval1_plus_delta_range,
                one,
            );
            self.add_base_field_range_constraints(
                constraints,
                second_round_second_difference,
                second_round_second_difference_range,
                one,
            );

            let mut carry_minus_one = LinearCombination::from_variable(second_round_carry_bit);
            carry_minus_one.add_term(-R::one(), one);
            Self::push_product_constraint(
                constraints,
                LinearCombination::from_variable(second_round_carry_bit),
                carry_minus_one,
                Self::zero_variable(one),
            );

            let mut chained_sum = LinearCombination::new();
            chained_sum.add_term(R::one(), second_round.evals[0]);
            chained_sum.add_term(R::one(), second_round.evals[1]);
            chained_sum.add_term(-R::one(), interpolation_target);
            chained_sum.add_term(-Self::mersenne61_modulus(), second_round_carry_bit);
            Self::push_zero_constraint(constraints, chained_sum, one);

            let mut second_round_delta_borrow_minus_one =
                LinearCombination::from_variable(second_round_delta_borrow_bit);
            second_round_delta_borrow_minus_one.add_term(-R::one(), one);
            Self::push_product_constraint(
                constraints,
                LinearCombination::from_variable(second_round_delta_borrow_bit),
                second_round_delta_borrow_minus_one,
                Self::zero_variable(one),
            );

            let mut second_round_delta_relation = LinearCombination::new();
            second_round_delta_relation.add_term(R::one(), second_round.evals[0]);
            second_round_delta_relation.add_term(R::one(), second_round_delta);
            second_round_delta_relation.add_term(-R::one(), second_round.evals[1]);
            second_round_delta_relation
                .add_term(-Self::mersenne61_modulus(), second_round_delta_borrow_bit);
            Self::push_zero_constraint(constraints, second_round_delta_relation, one);

            let mut second_round_wrap_minus_one =
                LinearCombination::from_variable(second_round_challenge_minus_one_wrap_bit);
            second_round_wrap_minus_one.add_term(-R::one(), one);
            Self::push_product_constraint(
                constraints,
                LinearCombination::from_variable(second_round_challenge_minus_one_wrap_bit),
                second_round_wrap_minus_one,
                Self::zero_variable(one),
            );

            let mut second_round_challenge_minus_one_relation = LinearCombination::new();
            second_round_challenge_minus_one_relation.add_term(R::one(), second_round.challenge);
            second_round_challenge_minus_one_relation.add_term(
                Self::mersenne61_modulus(),
                second_round_challenge_minus_one_wrap_bit,
            );
            second_round_challenge_minus_one_relation
                .add_term(-R::one(), second_round_challenge_minus_one);
            second_round_challenge_minus_one_relation.add_term(-R::one(), one);
            Self::push_zero_constraint(constraints, second_round_challenge_minus_one_relation, one);

            let mut second_round_eval1_plus_delta_carry_minus_one =
                LinearCombination::from_variable(second_round_eval1_plus_delta_carry_bit);
            second_round_eval1_plus_delta_carry_minus_one.add_term(-R::one(), one);
            Self::push_product_constraint(
                constraints,
                LinearCombination::from_variable(second_round_eval1_plus_delta_carry_bit),
                second_round_eval1_plus_delta_carry_minus_one,
                Self::zero_variable(one),
            );

            let mut second_round_eval1_plus_delta_relation = LinearCombination::new();
            second_round_eval1_plus_delta_relation.add_term(R::one(), second_round.evals[1]);
            second_round_eval1_plus_delta_relation.add_term(R::one(), second_round_delta);
            second_round_eval1_plus_delta_relation
                .add_term(-R::one(), second_round_eval1_plus_delta);
            second_round_eval1_plus_delta_relation.add_term(
                -Self::mersenne61_modulus(),
                second_round_eval1_plus_delta_carry_bit,
            );
            Self::push_zero_constraint(constraints, second_round_eval1_plus_delta_relation, one);

            let mut second_round_second_difference_borrow_minus_one =
                LinearCombination::from_variable(second_round_second_difference_borrow_bit);
            second_round_second_difference_borrow_minus_one.add_term(-R::one(), one);
            Self::push_product_constraint(
                constraints,
                LinearCombination::from_variable(second_round_second_difference_borrow_bit),
                second_round_second_difference_borrow_minus_one,
                Self::zero_variable(one),
            );

            let mut second_round_second_difference_relation = LinearCombination::new();
            second_round_second_difference_relation
                .add_term(R::one(), second_round_eval1_plus_delta);
            second_round_second_difference_relation
                .add_term(R::one(), second_round_second_difference);
            second_round_second_difference_relation.add_term(-R::one(), second_round.evals[2]);
            second_round_second_difference_relation.add_term(
                -Self::mersenne61_modulus(),
                second_round_second_difference_borrow_bit,
            );
            Self::push_zero_constraint(constraints, second_round_second_difference_relation, one);

            self.add_base_field_mul_constraints(
                constraints,
                second_round_delta_range,
                second_round_challenge_range,
                second_round.linear_contribution,
                second_round_linear_contribution_range,
                second_round_linear_contribution_mul,
                one,
            );
            self.add_base_field_mul_constraints(
                constraints,
                second_round_challenge_range,
                second_round_challenge_minus_one_range,
                second_round.r_times_r_minus_one,
                second_round_r_times_r_minus_one_range,
                second_round_r_times_r_minus_one_mul,
                one,
            );
            self.add_base_field_mul_constraints(
                constraints,
                second_round_second_difference_range,
                second_round_r_times_r_minus_one_range,
                second_round.curvature_contribution,
                second_round_curvature_contribution_range,
                second_round_curvature_contribution_mul,
                one,
            );

            let second_round_interpolation_target = if phase.rounds.len() == 2 {
                phase.final_value
            } else {
                let next_claim = second_round_next_claim
                    .expect("3+ round phase must allocate a second-round next-claim witness");
                let next_claim_range = second_round_next_claim_range
                    .expect("3+ round phase must range-check the second-round next-claim witness");
                self.add_base_field_range_constraints(
                    constraints,
                    next_claim,
                    next_claim_range,
                    one,
                );
                next_claim
            };

            let quotient_bits = phase
                .second_round_interpolation_quotient_bits
                .expect("multi-round phase must allocate second-round interpolation quotient bits");
            for quotient_bit in quotient_bits {
                let mut bit_minus_one = LinearCombination::from_variable(quotient_bit);
                bit_minus_one.add_term(-R::one(), one);
                Self::push_product_constraint(
                    constraints,
                    LinearCombination::from_variable(quotient_bit),
                    bit_minus_one,
                    Self::zero_variable(one),
                );
            }

            let mut second_round_interpolation_relation = LinearCombination::new();
            second_round_interpolation_relation.add_term(R::from(2u64), second_round.evals[0]);
            second_round_interpolation_relation
                .add_term(R::from(2u64), second_round.linear_contribution);
            second_round_interpolation_relation
                .add_term(R::one(), second_round.curvature_contribution);
            second_round_interpolation_relation
                .add_term(-R::from(2u64), second_round_interpolation_target);
            second_round_interpolation_relation
                .add_term(R::from(2u64) * Self::mersenne61_modulus(), one);
            second_round_interpolation_relation
                .add_term(-Self::mersenne61_modulus(), quotient_bits[0]);
            second_round_interpolation_relation.add_term(
                -R::from(2u64) * Self::mersenne61_modulus(),
                quotient_bits[1],
            );
            second_round_interpolation_relation.add_term(
                -R::from(4u64) * Self::mersenne61_modulus(),
                quotient_bits[2],
            );
            Self::push_zero_constraint(constraints, second_round_interpolation_relation, one);

            if phase.rounds.len() > 2 {
                let third_round = &phase.rounds[2];
                let third_round_eval0_range = third_round_eval0_range
                    .expect("3+ round phase must range-check third-round eval0");
                let third_round_eval1_range = third_round_eval1_range
                    .expect("3+ round phase must range-check third-round eval1");
                let third_round_carry_bit = third_round_carry_bit
                    .expect("3+ round phase must allocate a third-round carry bit");
                let third_round_challenge_range = third_round_challenge_range
                    .expect("3+ round phase must range-check the third-round challenge");
                let third_round_challenge_minus_one = third_round_challenge_minus_one
                    .expect("3+ round phase must allocate third-round challenge - 1");
                let third_round_challenge_minus_one_range = third_round_challenge_minus_one_range
                    .expect("3+ round phase must range-check third-round challenge - 1");
                let third_round_challenge_minus_one_wrap_bit =
                    third_round_challenge_minus_one_wrap_bit.expect(
                        "3+ round phase must allocate a third-round challenge-minus-one wrap bit",
                    );
                let third_round_delta =
                    third_round_delta.expect("3+ round phase must allocate third-round delta");
                let third_round_delta_range = third_round_delta_range
                    .expect("3+ round phase must range-check third-round delta");
                let third_round_delta_borrow_bit = third_round_delta_borrow_bit
                    .expect("3+ round phase must allocate a third-round delta borrow bit");
                let third_round_eval1_plus_delta = third_round_eval1_plus_delta
                    .expect("3+ round phase must allocate third-round eval1 + delta");
                let third_round_eval1_plus_delta_range = third_round_eval1_plus_delta_range
                    .expect("3+ round phase must range-check third-round eval1 + delta");
                let third_round_eval1_plus_delta_carry_bit = third_round_eval1_plus_delta_carry_bit
                    .expect("3+ round phase must allocate a third-round eval1+delta carry bit");
                let third_round_second_difference = third_round_second_difference
                    .expect("3+ round phase must allocate third-round second_difference");
                let third_round_second_difference_range = third_round_second_difference_range
                    .expect("3+ round phase must range-check third-round second_difference");
                let third_round_second_difference_borrow_bit =
                    third_round_second_difference_borrow_bit.expect(
                        "3+ round phase must allocate a third-round second-difference borrow bit",
                    );
                let third_round_r_times_r_minus_one_range = third_round_r_times_r_minus_one_range
                    .expect("3+ round phase must range-check third-round r * (r - 1)");
                let third_round_r_times_r_minus_one_mul = third_round_r_times_r_minus_one_mul
                    .expect("3+ round phase must allocate third-round r * (r - 1) product data");
                let third_round_linear_contribution_range = third_round_linear_contribution_range
                    .expect("3+ round phase must range-check the third-round linear contribution");
                let third_round_linear_contribution_mul = third_round_linear_contribution_mul
                    .expect("3+ round phase must allocate third-round linear product data");
                let third_round_curvature_contribution_range =
                    third_round_curvature_contribution_range.expect(
                        "3+ round phase must range-check the third-round curvature contribution",
                    );
                let third_round_curvature_contribution_mul = third_round_curvature_contribution_mul
                    .expect("3+ round phase must allocate third-round curvature product data");

                self.add_base_field_range_constraints(
                    constraints,
                    third_round.evals[0],
                    third_round_eval0_range,
                    one,
                );
                self.add_base_field_range_constraints(
                    constraints,
                    third_round.evals[1],
                    third_round_eval1_range,
                    one,
                );
                self.add_base_field_range_constraints(
                    constraints,
                    third_round.evals[2],
                    &third_round.eval2_range,
                    one,
                );
                self.add_base_field_range_constraints(
                    constraints,
                    third_round.challenge,
                    third_round_challenge_range,
                    one,
                );
                self.add_base_field_range_constraints(
                    constraints,
                    third_round_challenge_minus_one,
                    third_round_challenge_minus_one_range,
                    one,
                );
                self.add_base_field_range_constraints(
                    constraints,
                    third_round_delta,
                    third_round_delta_range,
                    one,
                );
                self.add_base_field_range_constraints(
                    constraints,
                    third_round_eval1_plus_delta,
                    third_round_eval1_plus_delta_range,
                    one,
                );
                self.add_base_field_range_constraints(
                    constraints,
                    third_round_second_difference,
                    third_round_second_difference_range,
                    one,
                );

                let mut carry_minus_one = LinearCombination::from_variable(third_round_carry_bit);
                carry_minus_one.add_term(-R::one(), one);
                Self::push_product_constraint(
                    constraints,
                    LinearCombination::from_variable(third_round_carry_bit),
                    carry_minus_one,
                    Self::zero_variable(one),
                );

                let mut chained_sum = LinearCombination::new();
                chained_sum.add_term(R::one(), third_round.evals[0]);
                chained_sum.add_term(R::one(), third_round.evals[1]);
                chained_sum.add_term(-R::one(), second_round_interpolation_target);
                chained_sum.add_term(-Self::mersenne61_modulus(), third_round_carry_bit);
                Self::push_zero_constraint(constraints, chained_sum, one);

                let mut third_round_delta_borrow_minus_one =
                    LinearCombination::from_variable(third_round_delta_borrow_bit);
                third_round_delta_borrow_minus_one.add_term(-R::one(), one);
                Self::push_product_constraint(
                    constraints,
                    LinearCombination::from_variable(third_round_delta_borrow_bit),
                    third_round_delta_borrow_minus_one,
                    Self::zero_variable(one),
                );

                let mut third_round_delta_relation = LinearCombination::new();
                third_round_delta_relation.add_term(R::one(), third_round.evals[0]);
                third_round_delta_relation.add_term(R::one(), third_round_delta);
                third_round_delta_relation.add_term(-R::one(), third_round.evals[1]);
                third_round_delta_relation
                    .add_term(-Self::mersenne61_modulus(), third_round_delta_borrow_bit);
                Self::push_zero_constraint(constraints, third_round_delta_relation, one);

                let mut third_round_wrap_minus_one =
                    LinearCombination::from_variable(third_round_challenge_minus_one_wrap_bit);
                third_round_wrap_minus_one.add_term(-R::one(), one);
                Self::push_product_constraint(
                    constraints,
                    LinearCombination::from_variable(third_round_challenge_minus_one_wrap_bit),
                    third_round_wrap_minus_one,
                    Self::zero_variable(one),
                );

                let mut third_round_challenge_minus_one_relation = LinearCombination::new();
                third_round_challenge_minus_one_relation.add_term(R::one(), third_round.challenge);
                third_round_challenge_minus_one_relation.add_term(
                    Self::mersenne61_modulus(),
                    third_round_challenge_minus_one_wrap_bit,
                );
                third_round_challenge_minus_one_relation
                    .add_term(-R::one(), third_round_challenge_minus_one);
                third_round_challenge_minus_one_relation.add_term(-R::one(), one);
                Self::push_zero_constraint(
                    constraints,
                    third_round_challenge_minus_one_relation,
                    one,
                );

                let mut third_round_eval1_plus_delta_carry_minus_one =
                    LinearCombination::from_variable(third_round_eval1_plus_delta_carry_bit);
                third_round_eval1_plus_delta_carry_minus_one.add_term(-R::one(), one);
                Self::push_product_constraint(
                    constraints,
                    LinearCombination::from_variable(third_round_eval1_plus_delta_carry_bit),
                    third_round_eval1_plus_delta_carry_minus_one,
                    Self::zero_variable(one),
                );

                let mut third_round_eval1_plus_delta_relation = LinearCombination::new();
                third_round_eval1_plus_delta_relation.add_term(R::one(), third_round.evals[1]);
                third_round_eval1_plus_delta_relation.add_term(R::one(), third_round_delta);
                third_round_eval1_plus_delta_relation
                    .add_term(-R::one(), third_round_eval1_plus_delta);
                third_round_eval1_plus_delta_relation.add_term(
                    -Self::mersenne61_modulus(),
                    third_round_eval1_plus_delta_carry_bit,
                );
                Self::push_zero_constraint(constraints, third_round_eval1_plus_delta_relation, one);

                let mut third_round_second_difference_borrow_minus_one =
                    LinearCombination::from_variable(third_round_second_difference_borrow_bit);
                third_round_second_difference_borrow_minus_one.add_term(-R::one(), one);
                Self::push_product_constraint(
                    constraints,
                    LinearCombination::from_variable(third_round_second_difference_borrow_bit),
                    third_round_second_difference_borrow_minus_one,
                    Self::zero_variable(one),
                );

                let mut third_round_second_difference_relation = LinearCombination::new();
                third_round_second_difference_relation
                    .add_term(R::one(), third_round_eval1_plus_delta);
                third_round_second_difference_relation
                    .add_term(R::one(), third_round_second_difference);
                third_round_second_difference_relation.add_term(-R::one(), third_round.evals[2]);
                third_round_second_difference_relation.add_term(
                    -Self::mersenne61_modulus(),
                    third_round_second_difference_borrow_bit,
                );
                Self::push_zero_constraint(
                    constraints,
                    third_round_second_difference_relation,
                    one,
                );

                self.add_base_field_mul_constraints(
                    constraints,
                    third_round_delta_range,
                    third_round_challenge_range,
                    third_round.linear_contribution,
                    third_round_linear_contribution_range,
                    third_round_linear_contribution_mul,
                    one,
                );
                self.add_base_field_mul_constraints(
                    constraints,
                    third_round_challenge_range,
                    third_round_challenge_minus_one_range,
                    third_round.r_times_r_minus_one,
                    third_round_r_times_r_minus_one_range,
                    third_round_r_times_r_minus_one_mul,
                    one,
                );
                self.add_base_field_mul_constraints(
                    constraints,
                    third_round_second_difference_range,
                    third_round_r_times_r_minus_one_range,
                    third_round.curvature_contribution,
                    third_round_curvature_contribution_range,
                    third_round_curvature_contribution_mul,
                    one,
                );

                let third_round_interpolation_target = if phase.rounds.len() == 3 {
                    phase.final_value
                } else {
                    let next_claim = third_round_next_claim
                        .expect("4+ round phase must allocate a third-round next-claim witness");
                    let next_claim_range = third_round_next_claim_range.expect(
                        "4+ round phase must range-check the third-round next-claim witness",
                    );
                    self.add_base_field_range_constraints(
                        constraints,
                        next_claim,
                        next_claim_range,
                        one,
                    );
                    next_claim
                };

                let quotient_bits = phase
                    .third_round_interpolation_quotient_bits
                    .expect("3+ round phase must allocate third-round interpolation quotient bits");
                for quotient_bit in quotient_bits {
                    let mut bit_minus_one = LinearCombination::from_variable(quotient_bit);
                    bit_minus_one.add_term(-R::one(), one);
                    Self::push_product_constraint(
                        constraints,
                        LinearCombination::from_variable(quotient_bit),
                        bit_minus_one,
                        Self::zero_variable(one),
                    );
                }

                let mut third_round_interpolation_relation = LinearCombination::new();
                third_round_interpolation_relation.add_term(R::from(2u64), third_round.evals[0]);
                third_round_interpolation_relation
                    .add_term(R::from(2u64), third_round.linear_contribution);
                third_round_interpolation_relation
                    .add_term(R::one(), third_round.curvature_contribution);
                third_round_interpolation_relation
                    .add_term(-R::from(2u64), third_round_interpolation_target);
                third_round_interpolation_relation
                    .add_term(R::from(2u64) * Self::mersenne61_modulus(), one);
                third_round_interpolation_relation
                    .add_term(-Self::mersenne61_modulus(), quotient_bits[0]);
                third_round_interpolation_relation.add_term(
                    -R::from(2u64) * Self::mersenne61_modulus(),
                    quotient_bits[1],
                );
                third_round_interpolation_relation.add_term(
                    -R::from(4u64) * Self::mersenne61_modulus(),
                    quotient_bits[2],
                );
                Self::push_zero_constraint(constraints, third_round_interpolation_relation, one);

                let mut claimed_sum_var = third_round_interpolation_target;
                for helper in &phase.extra_round_helpers {
                    let interpolation_target = if helper.round_index + 1 == phase.rounds.len() {
                        phase.final_value
                    } else {
                        let next_claim = helper
                            .next_claim
                            .expect("non-terminal extra round must allocate a next-claim witness");
                        let next_claim_range = helper.next_claim_range.as_ref().expect(
                            "non-terminal extra round must range-check its next-claim witness",
                        );
                        self.add_base_field_range_constraints(
                            constraints,
                            next_claim,
                            next_claim_range,
                            one,
                        );
                        next_claim
                    };

                    self.add_extra_sumcheck_round_constraints(
                        constraints,
                        &phase.rounds[helper.round_index],
                        helper,
                        claimed_sum_var,
                        interpolation_target,
                        one,
                    );
                    claimed_sum_var = interpolation_target;
                }
            }
        }
    }

    fn add_extra_sumcheck_round_constraints(
        &self,
        constraints: &mut Vec<Constraint<R>>,
        round: &SumcheckRoundVariables,
        helper: &ExtraSumcheckRoundHelperVariables,
        claimed_sum_var: usize,
        interpolation_target: usize,
        one: usize,
    ) {
        self.add_base_field_range_constraints(
            constraints,
            round.evals[0],
            &helper.eval0_range,
            one,
        );
        self.add_base_field_range_constraints(
            constraints,
            round.evals[1],
            &helper.eval1_range,
            one,
        );
        self.add_base_field_range_constraints(constraints, round.evals[2], &round.eval2_range, one);
        self.add_base_field_range_constraints(
            constraints,
            round.challenge,
            &helper.challenge_range,
            one,
        );
        self.add_base_field_range_constraints(
            constraints,
            helper.challenge_minus_one,
            &helper.challenge_minus_one_range,
            one,
        );
        self.add_base_field_range_constraints(constraints, helper.delta, &helper.delta_range, one);
        self.add_base_field_range_constraints(
            constraints,
            helper.eval1_plus_delta,
            &helper.eval1_plus_delta_range,
            one,
        );
        self.add_base_field_range_constraints(
            constraints,
            helper.second_difference,
            &helper.second_difference_range,
            one,
        );

        let mut carry_minus_one = LinearCombination::from_variable(helper.carry_bit);
        carry_minus_one.add_term(-R::one(), one);
        Self::push_product_constraint(
            constraints,
            LinearCombination::from_variable(helper.carry_bit),
            carry_minus_one,
            Self::zero_variable(one),
        );

        let mut chained_sum = LinearCombination::new();
        chained_sum.add_term(R::one(), round.evals[0]);
        chained_sum.add_term(R::one(), round.evals[1]);
        chained_sum.add_term(-R::one(), claimed_sum_var);
        chained_sum.add_term(-Self::mersenne61_modulus(), helper.carry_bit);
        Self::push_zero_constraint(constraints, chained_sum, one);

        let mut delta_borrow_minus_one = LinearCombination::from_variable(helper.delta_borrow_bit);
        delta_borrow_minus_one.add_term(-R::one(), one);
        Self::push_product_constraint(
            constraints,
            LinearCombination::from_variable(helper.delta_borrow_bit),
            delta_borrow_minus_one,
            Self::zero_variable(one),
        );

        let mut delta_relation = LinearCombination::new();
        delta_relation.add_term(R::one(), round.evals[0]);
        delta_relation.add_term(R::one(), helper.delta);
        delta_relation.add_term(-R::one(), round.evals[1]);
        delta_relation.add_term(-Self::mersenne61_modulus(), helper.delta_borrow_bit);
        Self::push_zero_constraint(constraints, delta_relation, one);

        let mut wrap_minus_one =
            LinearCombination::from_variable(helper.challenge_minus_one_wrap_bit);
        wrap_minus_one.add_term(-R::one(), one);
        Self::push_product_constraint(
            constraints,
            LinearCombination::from_variable(helper.challenge_minus_one_wrap_bit),
            wrap_minus_one,
            Self::zero_variable(one),
        );

        let mut challenge_minus_one_relation = LinearCombination::new();
        challenge_minus_one_relation.add_term(R::one(), round.challenge);
        challenge_minus_one_relation.add_term(
            Self::mersenne61_modulus(),
            helper.challenge_minus_one_wrap_bit,
        );
        challenge_minus_one_relation.add_term(-R::one(), helper.challenge_minus_one);
        challenge_minus_one_relation.add_term(-R::one(), one);
        Self::push_zero_constraint(constraints, challenge_minus_one_relation, one);

        let mut eval1_plus_delta_carry_minus_one =
            LinearCombination::from_variable(helper.eval1_plus_delta_carry_bit);
        eval1_plus_delta_carry_minus_one.add_term(-R::one(), one);
        Self::push_product_constraint(
            constraints,
            LinearCombination::from_variable(helper.eval1_plus_delta_carry_bit),
            eval1_plus_delta_carry_minus_one,
            Self::zero_variable(one),
        );

        let mut eval1_plus_delta_relation = LinearCombination::new();
        eval1_plus_delta_relation.add_term(R::one(), round.evals[1]);
        eval1_plus_delta_relation.add_term(R::one(), helper.delta);
        eval1_plus_delta_relation.add_term(-R::one(), helper.eval1_plus_delta);
        eval1_plus_delta_relation.add_term(
            -Self::mersenne61_modulus(),
            helper.eval1_plus_delta_carry_bit,
        );
        Self::push_zero_constraint(constraints, eval1_plus_delta_relation, one);

        let mut second_difference_borrow_minus_one =
            LinearCombination::from_variable(helper.second_difference_borrow_bit);
        second_difference_borrow_minus_one.add_term(-R::one(), one);
        Self::push_product_constraint(
            constraints,
            LinearCombination::from_variable(helper.second_difference_borrow_bit),
            second_difference_borrow_minus_one,
            Self::zero_variable(one),
        );

        let mut second_difference_relation = LinearCombination::new();
        second_difference_relation.add_term(R::one(), helper.eval1_plus_delta);
        second_difference_relation.add_term(R::one(), helper.second_difference);
        second_difference_relation.add_term(-R::one(), round.evals[2]);
        second_difference_relation.add_term(
            -Self::mersenne61_modulus(),
            helper.second_difference_borrow_bit,
        );
        Self::push_zero_constraint(constraints, second_difference_relation, one);

        self.add_base_field_mul_constraints(
            constraints,
            &helper.delta_range,
            &helper.challenge_range,
            round.linear_contribution,
            &helper.linear_contribution_range,
            &helper.linear_contribution_mul,
            one,
        );
        self.add_base_field_mul_constraints(
            constraints,
            &helper.challenge_range,
            &helper.challenge_minus_one_range,
            round.r_times_r_minus_one,
            &helper.r_times_r_minus_one_range,
            &helper.r_times_r_minus_one_mul,
            one,
        );
        self.add_base_field_mul_constraints(
            constraints,
            &helper.second_difference_range,
            &helper.r_times_r_minus_one_range,
            round.curvature_contribution,
            &helper.curvature_contribution_range,
            &helper.curvature_contribution_mul,
            one,
        );

        let quotient_bits = helper
            .interpolation_quotient_bits
            .expect("extra round must allocate interpolation quotient bits");
        for quotient_bit in quotient_bits {
            let mut bit_minus_one = LinearCombination::from_variable(quotient_bit);
            bit_minus_one.add_term(-R::one(), one);
            Self::push_product_constraint(
                constraints,
                LinearCombination::from_variable(quotient_bit),
                bit_minus_one,
                Self::zero_variable(one),
            );
        }

        let mut interpolation_relation = LinearCombination::new();
        interpolation_relation.add_term(R::from(2u64), round.evals[0]);
        interpolation_relation.add_term(R::from(2u64), round.linear_contribution);
        interpolation_relation.add_term(R::one(), round.curvature_contribution);
        interpolation_relation.add_term(-R::from(2u64), interpolation_target);
        interpolation_relation.add_term(R::from(2u64) * Self::mersenne61_modulus(), one);
        interpolation_relation.add_term(-Self::mersenne61_modulus(), quotient_bits[0]);
        interpolation_relation.add_term(
            -R::from(2u64) * Self::mersenne61_modulus(),
            quotient_bits[1],
        );
        interpolation_relation.add_term(
            -R::from(4u64) * Self::mersenne61_modulus(),
            quotient_bits[2],
        );
        Self::push_zero_constraint(constraints, interpolation_relation, one);
    }

    fn expected_phase2_final_claim(
        layer_proof: &devirgo::gkr::GKRLayerProof,
        predicates: &PredicateValues,
    ) -> FieldElement {
        let v_u = layer_proof.v_u;
        let v_v = layer_proof.v_v;
        predicates.add * (v_u + v_v)
            + predicates.mult * v_u * v_v
            + predicates.not * (FieldElement::one() - v_u)
            + predicates.minus * (v_u - v_v)
            + predicates.xor * (v_u + v_v - FieldElement::new(2) * v_u * v_v)
            + predicates.naab * (v_v - v_u * v_v)
            + predicates.sum * v_u
            + predicates.relay * v_u
    }

    fn add_base_field_range_constraints(
        &self,
        constraints: &mut Vec<Constraint<R>>,
        value_var: usize,
        range: &BitDecompositionVariables,
        one: usize,
    ) {
        for bit_var in &range.bits {
            let mut bit_minus_one = LinearCombination::from_variable(*bit_var);
            bit_minus_one.add_term(-R::one(), one);
            Self::push_product_constraint(
                constraints,
                LinearCombination::from_variable(*bit_var),
                bit_minus_one,
                Self::zero_variable(one),
            );
        }

        if let Some((first_bit, first_prefix)) =
            range.bits.first().zip(range.all_ones_prefix.first())
        {
            Self::push_linear_equality(
                constraints,
                LinearCombination::from_variable(*first_prefix),
                LinearCombination::from_variable(*first_bit),
                one,
            );
        }

        for idx in 1..range.bits.len() {
            Self::push_product_constraint(
                constraints,
                LinearCombination::from_variable(range.all_ones_prefix[idx - 1]),
                LinearCombination::from_variable(range.bits[idx]),
                LinearCombination::from_variable(range.all_ones_prefix[idx]),
            );
        }

        if let Some(last_prefix) = range.all_ones_prefix.last() {
            Self::push_linear_equality(
                constraints,
                LinearCombination::from_variable(*last_prefix),
                Self::zero_variable(one),
                one,
            );
        }

        let mut reconstruction = LinearCombination::from_variable(value_var);
        for (bit_idx, bit_var) in range.bits.iter().enumerate() {
            reconstruction.add_term(-R::from(1u64 << bit_idx), *bit_var);
        }
        Self::push_zero_constraint(constraints, reconstruction, one);
    }

    fn constraints_to_r1cs(
        &self,
        public_input_len: usize,
        total_vars: usize,
        constraints: &[Constraint<R>],
    ) -> R1CS<R> {
        let mut a = SparseMatrix {
            nrows: constraints.len(),
            ncols: total_vars,
            coeffs: vec![vec![]; constraints.len()],
        };
        let mut b = SparseMatrix {
            nrows: constraints.len(),
            ncols: total_vars,
            coeffs: vec![vec![]; constraints.len()],
        };
        let mut c = SparseMatrix {
            nrows: constraints.len(),
            ncols: total_vars,
            coeffs: vec![vec![]; constraints.len()],
        };

        for (row_idx, constraint) in constraints.iter().enumerate() {
            a.coeffs[row_idx] = constraint.a.terms.clone();
            b.coeffs[row_idx] = constraint.b.terms.clone();
            c.coeffs[row_idx] = constraint.c.terms.clone();
        }

        R1CS {
            l: public_input_len,
            A: a,
            B: b,
            C: c,
        }
    }

    fn add_unsigned_range_constraints(
        &self,
        constraints: &mut Vec<Constraint<R>>,
        value_var: usize,
        range: &UnsignedBitDecompositionVariables,
        one: usize,
    ) {
        for bit_var in &range.bits {
            let mut bit_minus_one = LinearCombination::from_variable(*bit_var);
            bit_minus_one.add_term(-R::one(), one);
            Self::push_product_constraint(
                constraints,
                LinearCombination::from_variable(*bit_var),
                bit_minus_one,
                Self::zero_variable(one),
            );
        }

        let mut reconstruction = LinearCombination::from_variable(value_var);
        for (bit_idx, bit_var) in range.bits.iter().enumerate() {
            reconstruction.add_term(-R::from(1u64 << bit_idx), *bit_var);
        }
        Self::push_zero_constraint(constraints, reconstruction, one);
    }

    fn add_base_field_mul_constraints(
        &self,
        constraints: &mut Vec<Constraint<R>>,
        lhs_range: &BitDecompositionVariables,
        rhs_range: &BitDecompositionVariables,
        out_var: usize,
        out_range: &BitDecompositionVariables,
        mul: &BaseFieldMulVariables,
        one: usize,
    ) {
        self.add_base_field_range_constraints(constraints, out_var, out_range, one);
        self.add_unsigned_range_constraints(constraints, mul.p00_low, &mul.p00_low_range, one);
        self.add_unsigned_range_constraints(constraints, mul.cross_low, &mul.cross_low_range, one);
        self.add_unsigned_range_constraints(
            constraints,
            mul.cross_high,
            &mul.cross_high_range,
            one,
        );

        for quotient_bit in mul.reduction_quotient_bits {
            let mut bit_minus_one = LinearCombination::from_variable(quotient_bit);
            bit_minus_one.add_term(-R::one(), one);
            Self::push_product_constraint(
                constraints,
                LinearCombination::from_variable(quotient_bit),
                bit_minus_one,
                Self::zero_variable(one),
            );
        }

        let mut p00_high_minus_one = LinearCombination::from_variable(mul.p00_high);
        p00_high_minus_one.add_term(-R::one(), one);
        Self::push_product_constraint(
            constraints,
            LinearCombination::from_variable(mul.p00_high),
            p00_high_minus_one,
            Self::zero_variable(one),
        );

        let (lhs_low, lhs_high) = Self::split_base_field_bits(lhs_range);
        let (rhs_low, rhs_high) = Self::split_base_field_bits(rhs_range);

        Self::push_product_constraint(
            constraints,
            lhs_low.clone(),
            rhs_low.clone(),
            LinearCombination::from_variable(mul.p00),
        );
        Self::push_product_constraint(
            constraints,
            lhs_low,
            rhs_high.clone(),
            LinearCombination::from_variable(mul.p01),
        );
        Self::push_product_constraint(
            constraints,
            lhs_high.clone(),
            rhs_high,
            LinearCombination::from_variable(mul.p11),
        );
        Self::push_product_constraint(
            constraints,
            lhs_high,
            rhs_low,
            LinearCombination::from_variable(mul.p10),
        );

        let mut p00_decomposition = LinearCombination::from_variable(mul.p00);
        p00_decomposition.add_term(-R::one(), mul.p00_low);
        p00_decomposition.add_term(-R::from(1u64 << 61), mul.p00_high);
        Self::push_zero_constraint(constraints, p00_decomposition, one);

        let mut cross_decomposition = LinearCombination::new();
        cross_decomposition.add_term(R::one(), mul.p01);
        cross_decomposition.add_term(R::one(), mul.p10);
        cross_decomposition.add_term(-R::one(), mul.cross_low);
        cross_decomposition.add_term(-R::from(1u64 << 30), mul.cross_high);
        Self::push_zero_constraint(constraints, cross_decomposition, one);

        let mut reduced_product = LinearCombination::new();
        reduced_product.add_term(R::one(), mul.p00_low);
        reduced_product.add_term(R::one(), mul.p00_high);
        reduced_product.add_term(R::from(1u64 << 31), mul.cross_low);
        reduced_product.add_term(R::one(), mul.cross_high);
        reduced_product.add_term(R::from(2u64), mul.p11);
        reduced_product.add_term(-R::one(), out_var);
        reduced_product.add_term(-Self::mersenne61_modulus(), mul.reduction_quotient_bits[0]);
        reduced_product.add_term(
            -R::from(2u64) * Self::mersenne61_modulus(),
            mul.reduction_quotient_bits[1],
        );
        Self::push_zero_constraint(constraints, reduced_product, one);
    }

    fn split_base_field_bits(
        range: &BitDecompositionVariables,
    ) -> (LinearCombination<R>, LinearCombination<R>) {
        let low = Self::linear_combination_from_bits(&range.bits[..31]);
        let high = Self::linear_combination_from_bits(&range.bits[31..]);
        (low, high)
    }

    fn linear_combination_from_bits(bits: &[usize]) -> LinearCombination<R> {
        let mut lc = LinearCombination::new();
        for (bit_idx, bit_var) in bits.iter().enumerate() {
            lc.add_term(R::from(1u64 << bit_idx), *bit_var);
        }
        lc
    }

    fn push_zero_constraint(
        constraints: &mut Vec<Constraint<R>>,
        expr: LinearCombination<R>,
        one: usize,
    ) {
        constraints.push(Constraint {
            a: expr,
            b: LinearCombination::from_variable(one),
            c: LinearCombination::new(),
        });
    }

    fn push_linear_equality(
        constraints: &mut Vec<Constraint<R>>,
        left: LinearCombination<R>,
        right: LinearCombination<R>,
        one: usize,
    ) {
        let mut expr = left;
        for (coeff, var_idx) in right.terms {
            expr.add_term(-coeff, var_idx);
        }
        Self::push_zero_constraint(constraints, expr, one);
    }

    fn push_field_constant_equality(
        constraints: &mut Vec<Constraint<R>>,
        variable: usize,
        constant: FieldElement,
        one: usize,
    ) {
        let mut constant_lc = LinearCombination::new();
        constant_lc.add_term(R::from(constant.to_u64()), one);
        Self::push_linear_equality(
            constraints,
            LinearCombination::from_variable(variable),
            constant_lc,
            one,
        );
    }

    fn push_ring_constant_equality(
        constraints: &mut Vec<Constraint<R>>,
        variable: usize,
        constant: R,
        one: usize,
    ) {
        let mut constant_lc = LinearCombination::new();
        constant_lc.add_term(constant, one);
        Self::push_linear_equality(
            constraints,
            LinearCombination::from_variable(variable),
            constant_lc,
            one,
        );
    }

    fn push_product_constraint(
        constraints: &mut Vec<Constraint<R>>,
        left: LinearCombination<R>,
        right: LinearCombination<R>,
        out: LinearCombination<R>,
    ) {
        constraints.push(Constraint {
            a: left,
            b: right,
            c: out,
        });
    }

    fn zero_variable(_one: usize) -> LinearCombination<R> {
        LinearCombination::new()
    }

    fn mersenne61_modulus() -> R {
        R::from(MERSENNE_61_PRIME)
    }
}

/// Builder for constructing verifier circuits incrementally
pub struct VerifierCircuitBuilder<R: SuitableRing> {
    circuit: DeVirgoVerifierCircuit<R>,
}

impl<R: SuitableRing + Clone> VerifierCircuitBuilder<R> {
    /// Create a new builder
    pub fn new(config: VerifierCircuitConfig) -> Self {
        Self {
            circuit: DeVirgoVerifierCircuit::new(config),
        }
    }

    /// Allocate variables for the given proof
    pub fn with_proof(mut self, proof: &GKRProof) -> Result<Self> {
        self.circuit.allocate_variables(proof)?;
        Ok(self)
    }

    /// Build the final circuit
    pub fn build(self) -> DeVirgoVerifierCircuit<R> {
        self.circuit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use devirgo::{gkr::GKRLayerProof, sumcheck::SumcheckProof, sumcheck::SumcheckRoundProof};
    use devirgo::{FieldElement, GKRProver, Gate, GateType, Layer, LayeredCircuit, Transcript};
    use latticefold::arith::r1cs::R1CS;

    fn create_test_proof() -> GKRProof {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit);
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"verifier_circuit_test");
        prover.prove(&mut transcript).expect("proof should build")
    }

    fn create_two_round_test_proof() -> GKRProof {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![
            FieldElement::new(3),
            FieldElement::new(4),
            FieldElement::new(5),
            FieldElement::new(6),
        ];
        let mut prover = GKRProver::new(circuit);
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"verifier_circuit_two_round_test");
        let proof = prover.prove(&mut transcript).expect("proof should build");
        assert!(
            proof.layer_proofs[0].phase1_proof.round_proofs.len() > 1,
            "test fixture must produce a multi-round phase"
        );
        proof
    }

    fn create_three_round_test_proof() -> GKRProof {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
            Gate::new(GateType::Input, 4, 0),
            Gate::new(GateType::Input, 5, 0),
            Gate::new(GateType::Input, 6, 0),
            Gate::new(GateType::Input, 7, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![
            FieldElement::new(3),
            FieldElement::new(4),
            FieldElement::new(5),
            FieldElement::new(6),
            FieldElement::new(7),
            FieldElement::new(8),
            FieldElement::new(9),
            FieldElement::new(10),
        ];
        let mut prover = GKRProver::new(circuit);
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"verifier_circuit_three_round_test");
        let proof = prover.prove(&mut transcript).expect("proof should build");
        assert!(
            proof.layer_proofs[0].phase1_proof.round_proofs.len() > 2,
            "test fixture must produce a 3+ round phase"
        );
        proof
    }

    fn create_four_round_test_proof() -> GKRProof {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(
            (0..16)
                .map(|idx| Gate::new(GateType::Input, idx, 0))
                .collect(),
        ));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = (3u64..19u64).map(FieldElement::new).collect::<Vec<_>>();
        let mut prover = GKRProver::new(circuit);
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"verifier_circuit_four_round_test");
        let proof = prover.prove(&mut transcript).expect("proof should build");
        assert!(
            proof.layer_proofs[0].phase1_proof.round_proofs.len() > 3,
            "test fixture must produce a 4+ round phase"
        );
        proof
    }

    fn create_five_round_test_proof() -> GKRProof {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(
            (0..32)
                .map(|idx| Gate::new(GateType::Input, idx, 0))
                .collect(),
        ));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = (3u64..35u64).map(FieldElement::new).collect::<Vec<_>>();
        let mut prover = GKRProver::new(circuit);
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"verifier_circuit_five_round_test");
        let proof = prover.prove(&mut transcript).expect("proof should build");
        assert!(
            proof.layer_proofs[0].phase1_proof.round_proofs.len() > 4,
            "test fixture must produce a 5+ round phase"
        );
        proof
    }

    fn create_statement_bound_basic_fixture() -> (LayeredCircuit, Vec<FieldElement>, GKRProof) {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"statement_bound_basic");
        let proof = prover.prove(&mut transcript).expect("proof should build");
        (circuit, inputs, proof)
    }

    fn create_statement_bound_sum_fixture() -> (LayeredCircuit, Vec<FieldElement>, GKRProof) {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Sum, 0, 2)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"statement_bound_sum");
        let proof = prover.prove(&mut transcript).expect("proof should build");
        (circuit, inputs, proof)
    }

    fn create_statement_bound_multi_output_fixture() -> (LayeredCircuit, Vec<FieldElement>, GKRProof)
    {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ]));
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]));

        let inputs = vec![
            FieldElement::new(3),
            FieldElement::new(4),
            FieldElement::new(5),
            FieldElement::new(6),
        ];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"statement_bound_multi_output");
        let proof = prover.prove(&mut transcript).expect("proof should build");
        (circuit, inputs, proof)
    }

    fn create_statement_bound_multilayer_fixture() -> (LayeredCircuit, Vec<FieldElement>, GKRProof)
    {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ]));
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Add, 0, 1),
            Gate::new(GateType::Mul, 2, 3),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![
            FieldElement::new(3),
            FieldElement::new(4),
            FieldElement::new(5),
            FieldElement::new(6),
        ];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"statement_bound_multilayer");
        let proof = prover.prove(&mut transcript).expect("proof should build");
        (circuit, inputs, proof)
    }

    #[test]
    fn exact_replay_checks_both_terminal_input_openings() {
        let (statement, inputs, mut proof) = create_statement_bound_multilayer_fixture();
        let mut verifier =
            DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::with_defaults();
        verifier.bind_statement(statement, inputs);
        verifier.bind_transcript_domain(b"statement_bound_multilayer");
        let replay = verifier.compute_statement_bound_relation_data(&proof).unwrap().unwrap();
        for (layer, received) in replay.layers.iter().zip(&proof.layer_proofs) {
            assert_eq!(layer.phase1_challenges, received.phase1_proof.final_point);
            assert_eq!(layer.phase2_challenges, received.phase2_proof.final_point);
        }
        proof.layer_proofs.last_mut().unwrap().v_v += FieldElement::one();
        assert!(matches!(verifier.compute_statement_bound_relation_data(&proof),
            Err(CircuitError::IncompatibleProof(reason)) if reason.contains("input opening v")));
    }

    #[test]
    fn exact_replay_rejects_extension_field_projection() {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![Gate::input(0), Gate::input(1)]));
        circuit.add_layer(Layer::new(vec![Gate::add(0, 1)]));
        let inputs = vec![FieldElement::new_ext(3, 1), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        let output = prover.evaluate(&inputs).unwrap();
        let transcript = || Transcript::new(b"extension-field");
        let proof = prover.prove(&mut transcript()).unwrap();
        assert!(GKRVerifier::new(circuit.clone())
            .verify_with_output_values(&proof, &inputs, &output, &mut transcript())
            .unwrap());
        let mut exact =
            DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::with_defaults();
        exact.bind_statement(circuit, inputs);
        exact.bind_transcript_domain(b"extension-field");
        assert!(matches!(exact.compute_statement_bound_relation_data(&proof),
            Err(CircuitError::IncompatibleProof(reason)) if reason.contains("base field")));
    }

    #[test]
    fn test_verifier_circuit_config_default() {
        let config = VerifierCircuitConfig::default();
        assert_eq!(config.num_layers, 16);
        assert_eq!(config.max_sumcheck_rounds, 64);
        assert_eq!(config.fri_folding_factor, 2);
        assert_eq!(config.fri_query_rounds, 52);
        assert_eq!(config.relation_kind, VerifierRelationKind::Exact);
    }

    #[test]
    fn test_exact_relation_requires_bound_statement() {
        let proof = create_test_proof();
        let mut circuit =
            DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::with_defaults();
        let vars = circuit
            .allocate_variables(&proof)
            .expect("variable allocation should succeed");

        let error = circuit
            .to_r1cs(&vars)
            .expect_err("exact verifier relation should require a bound statement");
        assert!(error
            .to_string()
            .contains("requires a bound Layer 1 statement"));
    }

    #[test]
    fn test_exact_relation_accepts_supported_statement() {
        let (statement_circuit, statement_inputs, proof) = create_statement_bound_basic_fixture();
        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::Exact,
                ..VerifierCircuitConfig::default()
            },
        );
        circuit.bind_statement(statement_circuit, statement_inputs);
        circuit.bind_transcript_domain(b"statement_bound_basic");
        let vars = circuit
            .allocate_variables(&proof)
            .expect("exact variable allocation should succeed");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("exact verifier relation should synthesize for the supported subset");
        let assignment = circuit
            .full_assignment()
            .expect("exact assignment should be available");

        r1cs.check_relation(&assignment)
            .expect("exact verifier relation should accept the supported statement subset");
    }

    #[test]
    fn test_exact_relation_accepts_supported_sum_gate() {
        let (statement_circuit, statement_inputs, proof) = create_statement_bound_sum_fixture();
        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::Exact,
                ..VerifierCircuitConfig::default()
            },
        );
        circuit.bind_statement(statement_circuit, statement_inputs);
        circuit.bind_transcript_domain(b"statement_bound_sum");
        let vars = circuit
            .allocate_variables(&proof)
            .expect("exact variable allocation should succeed");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("exact verifier relation should synthesize for supported sum gates");
        let assignment = circuit
            .full_assignment()
            .expect("exact assignment should be available");

        r1cs.check_relation(&assignment)
            .expect("exact verifier relation should accept supported sum gates");
    }

    #[test]
    fn test_exact_relation_accepts_supported_multi_output_statement() {
        let (statement_circuit, statement_inputs, proof) =
            create_statement_bound_multi_output_fixture();
        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::Exact,
                ..VerifierCircuitConfig::default()
            },
        );
        circuit.bind_statement(statement_circuit, statement_inputs);
        circuit.bind_transcript_domain(b"statement_bound_multi_output");
        let vars = circuit
            .allocate_variables(&proof)
            .expect("exact variable allocation should succeed");
        let r1cs = circuit.to_r1cs(&vars).expect(
            "exact verifier relation should synthesize for supported multi-output statements",
        );
        let assignment = circuit
            .full_assignment()
            .expect("exact assignment should be available");

        r1cs.check_relation(&assignment)
            .expect("exact verifier relation should accept supported multi-output statements");
    }

    #[test]
    fn test_exact_relation_accepts_nonzero_unary_selector() {
        let mut statement_circuit = LayeredCircuit::new();
        statement_circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        statement_circuit.add_layer(Layer::new(vec![Gate::new(GateType::Relay, 0, 1)]));

        let statement_inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(statement_circuit.clone());
        prover
            .evaluate(&statement_inputs)
            .expect("unsupported fixture should still evaluate");
        let mut transcript = Transcript::new(b"exact_unsupported_unary_selector");
        let proof = prover.prove(&mut transcript).expect("proof should build");

        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::Exact,
                ..VerifierCircuitConfig::default()
            },
        );
        circuit.bind_statement(statement_circuit, statement_inputs);
        circuit.bind_transcript_domain(b"exact_unsupported_unary_selector");
        let vars = circuit
            .allocate_variables(&proof)
            .expect("exact variable allocation should succeed before support checks");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("exact verifier relation should accept unary gates with nonzero selector");
        let assignment = circuit
            .full_assignment()
            .expect("exact assignment should be available");
        r1cs.check_relation(&assignment)
            .expect("exact verifier relation should satisfy for nonzero unary selector");
    }

    fn build_sumcheck_consistency_circuit() -> (
        DeVirgoVerifierCircuit<cyclotomic_rings::rings::GoldilocksRingNTT>,
        CircuitVariables,
        R1CS<cyclotomic_rings::rings::GoldilocksRingNTT>,
    ) {
        let proof = create_test_proof();
        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::SumcheckConsistency,
                ..VerifierCircuitConfig::default()
            },
        );
        let vars = circuit
            .allocate_variables(&proof)
            .expect("variable allocation should succeed");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("sumcheck-consistency synthesis should succeed");
        (circuit, vars, r1cs)
    }

    fn build_two_round_sumcheck_consistency_circuit() -> (
        DeVirgoVerifierCircuit<cyclotomic_rings::rings::GoldilocksRingNTT>,
        CircuitVariables,
        R1CS<cyclotomic_rings::rings::GoldilocksRingNTT>,
    ) {
        let proof = create_two_round_test_proof();
        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::SumcheckConsistency,
                ..VerifierCircuitConfig::default()
            },
        );
        let vars = circuit
            .allocate_variables(&proof)
            .expect("two-round variable allocation should succeed");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("two-round sumcheck-consistency synthesis should succeed");
        (circuit, vars, r1cs)
    }

    fn build_wraparound_sumcheck_consistency_circuit() -> (
        DeVirgoVerifierCircuit<cyclotomic_rings::rings::GoldilocksRingNTT>,
        CircuitVariables,
        R1CS<cyclotomic_rings::rings::GoldilocksRingNTT>,
    ) {
        let wrap_eval0 = FieldElement::new(MERSENNE_61_PRIME - 2);
        let wrap_eval1 = FieldElement::new(5);
        let wrapped_sum = FieldElement::new(3);
        let challenge = FieldElement::new(7);
        let phase1_round = SumcheckRoundProof {
            poly_evals: vec![wrap_eval0, wrap_eval1, FieldElement::new(0)],
        };
        let phase1_final = phase1_round.evaluate(challenge);

        let proof = GKRProof {
            protocol: devirgo::gkr::GkrTranscriptV3,
            initial_claim: FieldElement::new(0),
            layer_proofs: vec![GKRLayerProof {
                phase1_proof: SumcheckProof {
                    claimed_sum: wrapped_sum,
                    round_proofs: vec![phase1_round],
                    final_point: vec![challenge],
                    final_value: phase1_final,
                },
                phase2_proof: SumcheckProof {
                    claimed_sum: phase1_final,
                    round_proofs: Vec::new(),
                    final_point: Vec::new(),
                    final_value: phase1_final,
                },
                v_u: FieldElement::new(0),
                v_v: FieldElement::new(0),
            }],
            input_eval: FieldElement::new(11),
            final_r: vec![challenge],
        };

        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::SumcheckConsistency,
                ..VerifierCircuitConfig::default()
            },
        );
        let vars = circuit
            .allocate_variables(&proof)
            .expect("wraparound variable allocation should succeed");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("wraparound sumcheck-consistency synthesis should succeed");
        (circuit, vars, r1cs)
    }

    fn build_three_round_sumcheck_consistency_circuit() -> (
        DeVirgoVerifierCircuit<cyclotomic_rings::rings::GoldilocksRingNTT>,
        CircuitVariables,
        R1CS<cyclotomic_rings::rings::GoldilocksRingNTT>,
    ) {
        let proof = create_three_round_test_proof();
        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::SumcheckConsistency,
                ..VerifierCircuitConfig::default()
            },
        );
        let vars = circuit
            .allocate_variables(&proof)
            .expect("three-round variable allocation should succeed");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("three-round sumcheck-consistency synthesis should succeed");
        (circuit, vars, r1cs)
    }

    fn build_four_round_sumcheck_consistency_circuit() -> (
        DeVirgoVerifierCircuit<cyclotomic_rings::rings::GoldilocksRingNTT>,
        CircuitVariables,
        R1CS<cyclotomic_rings::rings::GoldilocksRingNTT>,
    ) {
        let proof = create_four_round_test_proof();
        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::SumcheckConsistency,
                ..VerifierCircuitConfig::default()
            },
        );
        let vars = circuit
            .allocate_variables(&proof)
            .expect("four-round variable allocation should succeed");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("four-round sumcheck-consistency synthesis should succeed");
        (circuit, vars, r1cs)
    }

    fn build_five_round_sumcheck_consistency_circuit() -> (
        DeVirgoVerifierCircuit<cyclotomic_rings::rings::GoldilocksRingNTT>,
        CircuitVariables,
        R1CS<cyclotomic_rings::rings::GoldilocksRingNTT>,
    ) {
        let proof = create_five_round_test_proof();
        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::SumcheckConsistency,
                ..VerifierCircuitConfig::default()
            },
        );
        let vars = circuit
            .allocate_variables(&proof)
            .expect("five-round variable allocation should succeed");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("five-round sumcheck-consistency synthesis should succeed");
        (circuit, vars, r1cs)
    }

    fn build_zero_challenge_sumcheck_consistency_circuit() -> (
        DeVirgoVerifierCircuit<cyclotomic_rings::rings::GoldilocksRingNTT>,
        CircuitVariables,
        R1CS<cyclotomic_rings::rings::GoldilocksRingNTT>,
    ) {
        let eval0 = FieldElement::new(2);
        let eval1 = FieldElement::new(5);
        let claimed_sum = FieldElement::new(7);
        let challenge = FieldElement::new(0);
        let phase1_final = eval0;

        let proof = GKRProof {
            protocol: devirgo::gkr::GkrTranscriptV3,
            initial_claim: FieldElement::new(0),
            layer_proofs: vec![GKRLayerProof {
                phase1_proof: SumcheckProof {
                    claimed_sum,
                    round_proofs: vec![SumcheckRoundProof {
                        poly_evals: vec![eval0, eval1, FieldElement::new(8)],
                    }],
                    final_point: vec![challenge],
                    final_value: phase1_final,
                },
                phase2_proof: SumcheckProof {
                    claimed_sum: phase1_final,
                    round_proofs: Vec::new(),
                    final_point: Vec::new(),
                    final_value: phase1_final,
                },
                v_u: FieldElement::new(0),
                v_v: FieldElement::new(0),
            }],
            input_eval: FieldElement::new(13),
            final_r: vec![challenge],
        };

        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::SumcheckConsistency,
                ..VerifierCircuitConfig::default()
            },
        );
        let vars = circuit
            .allocate_variables(&proof)
            .expect("zero-challenge variable allocation should succeed");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("zero-challenge sumcheck-consistency synthesis should succeed");
        (circuit, vars, r1cs)
    }

    fn build_statement_bound_sumcheck_consistency_circuit() -> (
        DeVirgoVerifierCircuit<cyclotomic_rings::rings::GoldilocksRingNTT>,
        CircuitVariables,
        R1CS<cyclotomic_rings::rings::GoldilocksRingNTT>,
    ) {
        let (statement_circuit, statement_inputs, proof) = create_statement_bound_basic_fixture();
        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::SumcheckConsistency,
                ..VerifierCircuitConfig::default()
            },
        );
        circuit.bind_statement(statement_circuit, statement_inputs);
        circuit.bind_transcript_domain(b"statement_bound_basic");
        let vars = circuit
            .allocate_variables(&proof)
            .expect("statement-bound variable allocation should succeed");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("statement-bound sumcheck-consistency synthesis should succeed");
        (circuit, vars, r1cs)
    }

    fn build_statement_bound_multilayer_sumcheck_consistency_circuit() -> (
        DeVirgoVerifierCircuit<cyclotomic_rings::rings::GoldilocksRingNTT>,
        CircuitVariables,
        R1CS<cyclotomic_rings::rings::GoldilocksRingNTT>,
    ) {
        let (statement_circuit, statement_inputs, proof) =
            create_statement_bound_multilayer_fixture();
        let mut circuit = DeVirgoVerifierCircuit::<cyclotomic_rings::rings::GoldilocksRingNTT>::new(
            VerifierCircuitConfig {
                relation_kind: VerifierRelationKind::SumcheckConsistency,
                ..VerifierCircuitConfig::default()
            },
        );
        circuit.bind_statement(statement_circuit, statement_inputs);
        circuit.bind_transcript_domain(b"statement_bound_multilayer");
        let vars = circuit
            .allocate_variables(&proof)
            .expect("statement-bound multilayer variable allocation should succeed");
        let r1cs = circuit
            .to_r1cs(&vars)
            .expect("statement-bound multilayer synthesis should succeed");
        (circuit, vars, r1cs)
    }

    #[test]
    fn test_sumcheck_consistency_relation_accepts_valid_proof() {
        let (circuit, vars, r1cs) = build_sumcheck_consistency_circuit();
        let assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        let first_round = &vars.layers[0].phase1.rounds[0];
        assert_eq!(
            assignment[first_round.evals[0]] + assignment[first_round.evals[1]],
            assignment[vars.layers[0].phase1.claimed_sum]
        );

        r1cs.check_relation(&assignment)
            .expect("valid proof assignment should satisfy the relation");
        assert_eq!(r1cs.l, circuit.public_inputs().len());
        assert!(circuit.num_constraints() > 0);
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_round_eval() {
        let (circuit, vars, r1cs) = build_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");
        assignment[vars.layers[0].phase1.rounds[0].evals[0]] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with a round evaluation must break the relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_public_binding() {
        let (circuit, vars, r1cs) = build_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");
        assignment[vars
            .input_eval_public()
            .expect("input_eval public input must exist")] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the public input binding must break the relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_accepts_two_round_claim_chaining() {
        let (circuit, vars, r1cs) = build_two_round_sumcheck_consistency_circuit();
        let assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assert!(
            vars.layers[0].phase1.rounds.len() > 1,
            "fixture must exercise a multi-round phase"
        );

        r1cs.check_relation(&assignment)
            .expect("multi-round first-to-second claim chaining should satisfy the relation");
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_second_round_eval() {
        let (circuit, vars, r1cs) = build_two_round_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].phase1.rounds[1].evals[0]] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the second-round evaluation must break the chained claim relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_accepts_three_round_claim_chaining() {
        let (circuit, vars, r1cs) = build_three_round_sumcheck_consistency_circuit();
        let assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assert!(
            vars.layers[0].phase1.rounds.len() > 2,
            "fixture must exercise a 3+ round phase"
        );

        r1cs.check_relation(&assignment).expect(
            "multi-round second-to-third claim chaining should satisfy the bounded relation",
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_third_round_eval() {
        let (circuit, vars, r1cs) = build_three_round_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].phase1.rounds[2].evals[0]] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the third-round evaluation must break the second-round chained claim relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_three_round_final_value() {
        let (circuit, vars, r1cs) = build_three_round_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].phase1.final_value] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the three-round final value must break the third-round interpolation relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_accepts_four_round_claim_chaining() {
        let (circuit, vars, r1cs) = build_four_round_sumcheck_consistency_circuit();
        let assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assert!(
            vars.layers[0].phase1.rounds.len() > 3,
            "fixture must exercise a 4+ round phase"
        );

        r1cs.check_relation(&assignment)
            .expect("four-round claim chaining should satisfy the bounded relation");
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_fourth_round_eval() {
        let (circuit, vars, r1cs) = build_four_round_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].phase1.rounds[3].evals[0]] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the fourth-round evaluation must break the chained claim relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_four_round_final_value() {
        let (circuit, vars, r1cs) = build_four_round_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].phase1.final_value] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the four-round final value must break the terminal interpolation relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_accepts_five_round_claim_chaining() {
        let (circuit, vars, r1cs) = build_five_round_sumcheck_consistency_circuit();
        let assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assert!(
            vars.layers[0].phase1.rounds.len() > 4,
            "fixture must exercise a 5+ round phase"
        );
        assert!(
            vars.layers[0].phase1.extra_round_helpers.len() > 1,
            "fixture must allocate multiple extra-round helpers"
        );

        r1cs.check_relation(&assignment)
            .expect("five-round claim chaining should satisfy the bounded relation");
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_extra_round_next_claim() {
        let (circuit, vars, r1cs) = build_five_round_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        let next_claim = vars.layers[0].phase1.extra_round_helpers[0]
            .next_claim
            .expect("the first extra round in a 5-round phase must chain to another round");
        assignment[next_claim] += cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with an intermediate extra-round next-claim must break the chained claim relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_fifth_round_eval() {
        let (circuit, vars, r1cs) = build_five_round_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].phase1.rounds[4].evals[0]] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the fifth-round evaluation must break the chained claim relation"
        );
    }

    #[test]
    fn test_statement_bound_sumcheck_consistency_accepts_valid_statement_checks() {
        let (circuit, _vars, r1cs) = build_statement_bound_sumcheck_consistency_circuit();
        let assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");
        let proof = circuit.proof.as_ref().expect("proof should be bound");
        let statement_data = circuit
            .compute_statement_bound_relation_data(proof)
            .expect("statement-bound replay should succeed")
            .expect("statement-bound replay data should exist");

        let predicates = &statement_data.layers[0].predicates;
        let v_u = proof.layer_proofs[0].v_u;
        let v_v = proof.layer_proofs[0].v_v;
        let expected_phase2_final = predicates.add * (v_u + v_v)
            + predicates.mult * v_u * v_v
            + predicates.not * (FieldElement::one() - v_u)
            + predicates.minus * (v_u - v_v)
            + predicates.xor * (v_u + v_v - FieldElement::new(2) * v_u * v_v)
            + predicates.naab * (v_v - v_u * v_v)
            + predicates.sum * v_u
            + predicates.relay * v_u;
        assert_eq!(
            expected_phase2_final, proof.layer_proofs[0].phase2_proof.final_value,
            "replayed predicate coefficients must reproduce the phase2 terminal claim",
        );
        assert_eq!(
            statement_data.expected_input_eval, proof.input_eval,
            "replayed final input evaluation must match the proof",
        );

        r1cs.check_relation(&assignment).expect(
            "statement-bound sumcheck-consistency checks should accept a valid bound proof",
        );
    }

    #[test]
    fn test_statement_bound_sumcheck_consistency_rejects_tampered_phase2_challenge() {
        let (circuit, vars, r1cs) = build_statement_bound_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].phase2.rounds[0].challenge] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with a replay-bound phase2 challenge must break the relation"
        );
    }

    #[test]
    fn test_statement_bound_sumcheck_consistency_rejects_tampered_v_u_binding() {
        let (circuit, vars, r1cs) = build_statement_bound_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].v_u] += cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with v_u must break the statement-bound predicate/input relation"
        );
    }

    #[test]
    fn test_statement_bound_sumcheck_consistency_rejects_tampered_multilayer_claim_update() {
        let (circuit, vars, r1cs) = build_statement_bound_multilayer_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[1].phase1.claimed_sum] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the next-layer claim must break the alpha*v_u + beta*v_v transition"
        );
    }

    #[test]
    fn test_statement_bound_sumcheck_consistency_accepts_valid_multilayer_statement_checks() {
        let (circuit, _vars, r1cs) =
            build_statement_bound_multilayer_sumcheck_consistency_circuit();
        let assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        r1cs.check_relation(&assignment).expect(
            "statement-bound multilayer sumcheck-consistency checks should accept a valid bound proof",
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_accepts_wraparound_modular_addition() {
        let (circuit, vars, r1cs) = build_wraparound_sumcheck_consistency_circuit();
        let assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        let carry_idx = vars.layers[0]
            .phase1
            .first_round_carry_bit
            .expect("wraparound proof should allocate a carry bit");
        assert_eq!(
            assignment[carry_idx],
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64)
        );

        r1cs.check_relation(&assignment)
            .expect("wrapped modular addition should satisfy the relation");
    }

    #[test]
    fn test_sumcheck_consistency_relation_accepts_wraparound_modular_subtraction() {
        let (circuit, vars, r1cs) = build_wraparound_sumcheck_consistency_circuit();
        let assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        let phase = &vars.layers[0].phase1;
        let delta_var = phase
            .first_round_delta
            .expect("wraparound proof should allocate a delta");
        let borrow_idx = phase
            .first_round_delta_borrow_bit
            .expect("wraparound proof should allocate a borrow bit");

        assert_eq!(
            assignment[delta_var],
            cyclotomic_rings::rings::GoldilocksRingNTT::from(7u64)
        );
        assert_eq!(
            assignment[borrow_idx],
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64)
        );

        r1cs.check_relation(&assignment)
            .expect("wrapped modular subtraction should satisfy the relation");
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_wraparound_carry_bit() {
        let (circuit, vars, r1cs) = build_wraparound_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        let carry_idx = vars.layers[0]
            .phase1
            .first_round_carry_bit
            .expect("wraparound proof should allocate a carry bit");
        assignment[carry_idx] = cyclotomic_rings::rings::GoldilocksRingNTT::from(0u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the wraparound carry bit must break the modular-add relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_wraparound_borrow_bit() {
        let (circuit, vars, r1cs) = build_wraparound_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        let borrow_idx = vars.layers[0]
            .phase1
            .first_round_delta_borrow_bit
            .expect("wraparound proof should allocate a borrow bit");
        assignment[borrow_idx] = cyclotomic_rings::rings::GoldilocksRingNTT::from(0u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the wraparound borrow bit must break the modular-sub relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_linear_contribution() {
        let (circuit, vars, r1cs) = build_wraparound_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].phase1.rounds[0].linear_contribution] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the first-round linear contribution must break the exact product relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_r_times_r_minus_one() {
        let (circuit, vars, r1cs) = build_wraparound_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].phase1.rounds[0].r_times_r_minus_one] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with r * (r - 1) must break the exact product relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_curvature_contribution() {
        let (circuit, vars, r1cs) = build_wraparound_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].phase1.rounds[0].curvature_contribution] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the curvature contribution must break the exact product relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_single_round_final_value() {
        let (circuit, vars, r1cs) = build_wraparound_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        assignment[vars.layers[0].phase1.final_value] +=
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the single-round final value must break the doubled interpolation relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_exact_modulus_operand() {
        let (circuit, vars, r1cs) = build_wraparound_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        let phase = &vars.layers[0].phase1;
        let eval0_var = phase.rounds[0].evals[0];
        assignment[eval0_var] = cyclotomic_rings::rings::GoldilocksRingNTT::from(MERSENNE_61_PRIME);

        let range = phase
            .first_round_eval0_range
            .as_ref()
            .expect("first round eval0 must be range-checked");
        for bit_var in &range.bits {
            assignment[*bit_var] = cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);
        }
        for prefix_var in &range.all_ones_prefix {
            assignment[*prefix_var] = cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);
        }

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "the forbidden residue value p must be rejected even with matching bits"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_exact_modulus_eval2_operand() {
        let (circuit, vars, r1cs) = build_wraparound_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        let phase = &vars.layers[0].phase1;
        let eval2_var = phase.rounds[0].evals[2];
        assignment[eval2_var] = cyclotomic_rings::rings::GoldilocksRingNTT::from(MERSENNE_61_PRIME);

        for bit_var in &phase.rounds[0].eval2_range.bits {
            assignment[*bit_var] = cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);
        }
        for prefix_var in &phase.rounds[0].eval2_range.all_ones_prefix {
            assignment[*prefix_var] = cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64);
        }

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "the forbidden residue value p must be rejected for h(2) as well"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_accepts_zero_challenge_wraparound() {
        let (circuit, vars, r1cs) = build_zero_challenge_sumcheck_consistency_circuit();
        let assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        let phase = &vars.layers[0].phase1;
        let wrap_bit = phase
            .first_round_challenge_minus_one_wrap_bit
            .expect("zero-challenge proof should allocate a wrap bit");
        let challenge_minus_one = phase
            .first_round_challenge_minus_one
            .expect("zero-challenge proof should allocate challenge - 1");

        assert_eq!(
            assignment[wrap_bit],
            cyclotomic_rings::rings::GoldilocksRingNTT::from(1u64)
        );
        assert_eq!(
            assignment[challenge_minus_one],
            cyclotomic_rings::rings::GoldilocksRingNTT::from(MERSENNE_61_PRIME - 1)
        );

        r1cs.check_relation(&assignment)
            .expect("challenge == 0 should satisfy the exact challenge-minus-one relation");
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_challenge_minus_one_wrap_bit() {
        let (circuit, vars, r1cs) = build_zero_challenge_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        let wrap_bit = vars.layers[0]
            .phase1
            .first_round_challenge_minus_one_wrap_bit
            .expect("zero-challenge proof should allocate a wrap bit");
        assignment[wrap_bit] = cyclotomic_rings::rings::GoldilocksRingNTT::from(0u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the challenge-minus-one wrap bit must break the modular-sub relation"
        );
    }

    #[test]
    fn test_sumcheck_consistency_relation_rejects_tampered_second_difference_borrow_bit() {
        let (circuit, vars, r1cs) = build_wraparound_sumcheck_consistency_circuit();
        let mut assignment = circuit
            .full_assignment()
            .expect("full assignment should be available");

        let borrow_bit = vars.layers[0]
            .phase1
            .first_round_second_difference_borrow_bit
            .expect("wraparound proof should allocate a second-difference borrow bit");
        assignment[borrow_bit] = cyclotomic_rings::rings::GoldilocksRingNTT::from(0u64);

        assert!(
            r1cs.check_relation(&assignment).is_err(),
            "tampering with the second-difference borrow bit must break the modular-sub relation"
        );
    }
}
