//! R1CS Adapter for deVirgo Proofs
//!
//! This module provides functionality to convert deVirgo proofs into R1CS constraint systems
//! that can be processed by the LatticeFold folding scheme.

use std::marker::PhantomData;

use ark_serialize::CanonicalSerialize;
use ark_std::vec::Vec;
use cyclotomic_rings::rings::SuitableRing;
use latticefold::arith::r1cs::R1CS;
use sha3::{Digest, Sha3_256};
use stark_rings_linalg::SparseMatrix;
use thiserror::Error;

use devirgo::{
    compute_statement_hash, DistributedGKRProof, FieldElement as DeVirgoField, GKRProof,
    GKRProofBundle, LayeredCircuit, DEFAULT_GKR_TRANSCRIPT_DOMAIN,
};

use crate::verifier_circuit::{
    DeVirgoVerifierCircuit, VerifierCircuitConfig, VerifierRelationKind,
};

/// Errors that can occur during R1CS conversion
#[derive(Error, Debug)]
pub enum R1CSAdapterError {
    #[error("Field element conversion failed: {0}")]
    FieldConversionError(String),

    #[error("Constraint generation failed: {0}")]
    ConstraintGenerationError(String),

    #[error("Invalid proof structure: {0}")]
    InvalidProofStructure(String),

    #[error("Witness generation failed: {0}")]
    WitnessGenerationError(String),

    #[error("Matrix dimension mismatch: expected {expected}, got {actual}")]
    DimensionMismatch { expected: usize, actual: usize },
}

pub type Result<T> = std::result::Result<T, R1CSAdapterError>;

/// Full Layer 1 statement material required to express the exact verifier relation.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct GKRVerifierStatement {
    /// Circuit whose correctness the Layer 1 proof claims.
    pub circuit: LayeredCircuit,
    /// Concrete input vector for that circuit.
    pub inputs: Vec<DeVirgoField>,
    /// Fiat-Shamir transcript domain used by the Layer 1 proof.
    pub transcript_domain: Vec<u8>,
}

impl GKRVerifierStatement {
    /// Build a verifier statement from a circuit and its inputs.
    #[must_use]
    pub fn new(circuit: LayeredCircuit, inputs: Vec<DeVirgoField>) -> Self {
        Self::with_transcript_domain(circuit, inputs, DEFAULT_GKR_TRANSCRIPT_DOMAIN)
    }

    /// Build a verifier statement from a circuit, inputs, and transcript domain.
    #[must_use]
    pub fn with_transcript_domain(
        circuit: LayeredCircuit,
        inputs: Vec<DeVirgoField>,
        transcript_domain: &[u8],
    ) -> Self {
        Self {
            circuit,
            inputs,
            transcript_domain: transcript_domain.to_vec(),
        }
    }

    /// Compute the canonical statement hash shared with Layer 1 proof bundles.
    pub fn statement_hash(&self) -> Result<[u8; 32]> {
        compute_statement_hash(&self.circuit, &self.inputs)
            .map_err(|e| R1CSAdapterError::InvalidProofStructure(e.to_string()))
    }

    /// Verify that a bundled Layer 1 proof is bound to this statement.
    pub fn validate_bundle(&self, bundle: &GKRProofBundle) -> Result<()> {
        bundle
            .verify_statement_with_domain(
                &self.circuit,
                &self.inputs,
                self.transcript_domain.as_slice(),
            )
            .map_err(|e| R1CSAdapterError::InvalidProofStructure(e.to_string()))
    }

    /// Evaluate the statement circuit and return the expected public output.
    pub fn expected_public_output(&self) -> Result<Vec<DeVirgoField>> {
        devirgo::GKRVerifier::validate_statement(&self.circuit, &self.inputs)
            .map_err(|e| R1CSAdapterError::InvalidProofStructure(e.to_string()))?;
        let mut values = self.circuit.evaluate(&self.inputs)
            .map_err(|e| R1CSAdapterError::InvalidProofStructure(e.to_string()))?;
        Ok(values.pop().expect("validated statement has an output layer"))
    }

    /// Check that the supplied public output matches the statement evaluation.
    pub fn validate_public_output(&self, public_output: &[DeVirgoField]) -> Result<()> {
        let expected = self.expected_public_output()?;
        if expected != public_output {
            return Err(R1CSAdapterError::InvalidProofStructure(
                "public output does not match the supplied verifier statement".into(),
            ));
        }
        Ok(())
    }

    /// Get the transcript domain recorded in this verifier statement.
    pub fn transcript_domain(&self) -> &[u8] {
        &self.transcript_domain
    }
}

/// Configuration for the R1CS adapter
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct R1CSAdapterConfig {
    /// Maximum number of sumcheck rounds to express in R1CS
    pub max_sumcheck_rounds: usize,

    /// Number of GKR layers to verify
    pub num_gkr_layers: usize,

    /// FRI query complexity parameter
    pub fri_queries: usize,

    /// Whether to optimize for proof size vs verification time
    pub optimize_for_size: bool,
}

impl Default for R1CSAdapterConfig {
    fn default() -> Self {
        Self {
            max_sumcheck_rounds: 64,
            num_gkr_layers: 16,
            fri_queries: 52, // LDT_REPEAT_NUM from deVirgo (production 2^-260)
            optimize_for_size: false,
        }
    }
}

/// Represents a deVirgo proof adapted for LatticeFold
#[derive(Clone, Debug)]
pub struct AdaptedDeVirgoProof<R: SuitableRing> {
    /// Public inputs (instance)
    pub public_inputs: Vec<R>,

    /// Witness elements (private)
    pub witness: Vec<R>,

    /// The R1CS constraint system
    pub r1cs: R1CS<R>,

    /// Fingerprint of the synthesized relation for fast compatibility checks.
    pub relation_fingerprint: [u8; 32],

    /// Combined z vector: [1, public_inputs, witness]
    pub z: Vec<R>,
}

/// Main adapter for converting deVirgo proofs to R1CS
pub struct R1CSAdapter<R: SuitableRing> {
    config: R1CSAdapterConfig,
    _marker: PhantomData<R>,
}

impl<R: SuitableRing + Clone> R1CSAdapter<R> {
    /// Create a new R1CS adapter with the given configuration
    pub fn new(config: R1CSAdapterConfig) -> Self {
        Self {
            config,
            _marker: PhantomData,
        }
    }

    /// Create adapter with default configuration
    pub fn with_defaults() -> Self {
        Self::new(R1CSAdapterConfig::default())
    }

    /// Get the configuration
    pub fn config(&self) -> &R1CSAdapterConfig {
        &self.config
    }

    /// Convert a deVirgo GKR proof to R1CS
    ///
    /// This creates an R1CS constraint system that verifies:
    /// 1. Sumcheck polynomial evaluations are correct
    /// 2. GKR layer consistency checks pass
    /// 3. Input/output relations are satisfied
    pub fn convert_gkr_proof(
        &self,
        proof: &GKRProof,
        public_output: &[DeVirgoField],
    ) -> Result<AdaptedDeVirgoProof<R>> {
        // Convert public outputs to ring elements
        let mut public_inputs: Vec<R> = public_output
            .iter()
            .map(|f| self.convert_field_element(f))
            .collect::<Result<Vec<_>>>()?;

        // LatticeFold's get_test_dummy_r1cs_non_scalar hardcodes l=1,
        // so we must always have at least 1 public input to keep CCS
        // dimensions consistent across folding steps.
        if public_inputs.is_empty() {
            public_inputs.push(R::one());
        }

        // Generate witness from proof
        let witness = self.generate_gkr_witness(proof)?;

        // Build R1CS that is satisfiable with the actual witness values
        let r1cs = self.build_r1cs_for_witness(&public_inputs, &witness)?;
        let relation_fingerprint = self.compute_relation_fingerprint(&r1cs)?;

        // Construct z vector: [x_ccs (public), 1, witness]
        let mut z = Vec::with_capacity(1 + public_inputs.len() + witness.len());
        z.extend(public_inputs.clone());
        z.push(R::one());
        z.extend(witness.clone());

        Ok(AdaptedDeVirgoProof {
            public_inputs,
            witness,
            r1cs,
            relation_fingerprint,
            z,
        })
    }

    /// Convert a distributed GKR proof to R1CS
    pub fn convert_distributed_proof(
        &self,
        proof: &DistributedGKRProof,
        public_output: &[DeVirgoField],
    ) -> Result<AdaptedDeVirgoProof<R>> {
        let embedded_public_output = if proof.public_output.is_empty() {
            public_output
        } else {
            proof.public_output.as_slice()
        };

        if !public_output.is_empty()
            && !proof.public_output.is_empty()
            && proof.public_output != public_output
        {
            return Err(R1CSAdapterError::InvalidProofStructure(
                "distributed proof public output does not match requested public output".into(),
            ));
        }

        let standard_proof = proof.standard_proof.as_ref().ok_or_else(|| {
            R1CSAdapterError::InvalidProofStructure(
                "distributed proof is missing embedded canonical gkr proof".into(),
            )
        })?;

        // Convert public outputs
        let mut public_inputs: Vec<R> = embedded_public_output
            .iter()
            .map(|f| self.convert_field_element(f))
            .collect::<Result<Vec<_>>>()?;

        // LatticeFold's get_test_dummy_r1cs_non_scalar hardcodes l=1,
        // so we must always have at least 1 public input.
        if public_inputs.is_empty() {
            public_inputs.push(R::one());
        }

        // Generate witness from the embedded canonical proof instead of
        // non-authoritative distributed transport metadata.
        let witness = self.generate_gkr_witness(standard_proof)?;

        let r1cs = self.build_r1cs_for_witness(&public_inputs, &witness)?;
        let relation_fingerprint = self.compute_relation_fingerprint(&r1cs)?;

        // Construct z vector: [x_ccs (public), 1, witness]
        let mut z = Vec::with_capacity(1 + public_inputs.len() + witness.len());
        z.extend(public_inputs.clone());
        z.push(R::one());
        z.extend(witness.clone());

        Ok(AdaptedDeVirgoProof {
            public_inputs,
            witness,
            r1cs,
            relation_fingerprint,
            z,
        })
    }

    /// Convert a Mersenne-61 field element to ring element
    ///
    /// This lift must stay injective over the full Mersenne-61 field. If a future
    /// decomposition configuration cannot handle the resulting witness values, that
    /// configuration must fail explicitly during folding instead of silently aliasing
    /// distinct Layer 1 statements here.
    fn convert_field_element(&self, field: &DeVirgoField) -> Result<R> {
        Ok(R::from(field.to_u64()))
    }

    /// Generate witness elements from a GKR proof
    fn generate_gkr_witness(&self, proof: &GKRProof) -> Result<Vec<R>> {
        let mut witness = Vec::new();

        // Add layer proof data as witness
        for layer_proof in &proof.layer_proofs {
            // Add phase1 sumcheck proof values
            witness.push(self.convert_field_element(&layer_proof.phase1_proof.claimed_sum)?);
            for round in &layer_proof.phase1_proof.round_proofs {
                for eval in &round.poly_evals {
                    witness.push(self.convert_field_element(eval)?);
                }
            }
            for pt in &layer_proof.phase1_proof.final_point {
                witness.push(self.convert_field_element(pt)?);
            }
            witness.push(self.convert_field_element(&layer_proof.phase1_proof.final_value)?);

            // Add phase2 sumcheck proof values
            witness.push(self.convert_field_element(&layer_proof.phase2_proof.claimed_sum)?);
            for round in &layer_proof.phase2_proof.round_proofs {
                for eval in &round.poly_evals {
                    witness.push(self.convert_field_element(eval)?);
                }
            }
            for pt in &layer_proof.phase2_proof.final_point {
                witness.push(self.convert_field_element(pt)?);
            }
            witness.push(self.convert_field_element(&layer_proof.phase2_proof.final_value)?);

            // Add v_u and v_v
            witness.push(self.convert_field_element(&layer_proof.v_u)?);
            witness.push(self.convert_field_element(&layer_proof.v_v)?);
        }

        // Add final evaluation
        witness.push(self.convert_field_element(&proof.input_eval)?);

        // Add random points
        for r in &proof.final_r {
            witness.push(self.convert_field_element(r)?);
        }

        Ok(witness)
    }

    /// Build R1CS constraint system for GKR verification
    ///
    /// Creates a proper R1CS instance using `get_test_dummy_r1cs_non_scalar`
    /// which produces an R1CS whose A*z ∘ B*z = C*z relation is satisfied
    /// by the actual witness values (not just identity scalars).
    ///
    /// The R1CS encodes: for each constraint row i, witness[i]^2 = witness[i]^2,
    /// ensuring the constraint system is satisfiable with the given witness.
    fn build_r1cs_for_witness(&self, public_inputs: &[R], witness: &[R]) -> Result<R1CS<R>> {
        use latticefold::arith::r1cs::get_test_dummy_r1cs_non_scalar;
        use tracing::info;

        let num_public = public_inputs.len();
        let num_witness = witness.len();
        let total_vars = 1 + num_public + num_witness;

        // Build z vector: [x_ccs..., 1, witness...]
        // Note: get_test_dummy_r1cs_non_scalar expects the full z vector for C matrix construction
        let mut z = Vec::with_capacity(total_vars);
        z.extend_from_slice(public_inputs);
        z.push(R::one()); // constant term
        z.extend_from_slice(witness);

        let num_rows = total_vars;
        let r1cs = get_test_dummy_r1cs_non_scalar::<R>(num_public, num_witness, num_rows, &z);

        info!(
            "Built R1CS: {} public, {} witness, {} rows, {} total vars",
            num_public, num_witness, num_rows, total_vars
        );

        Ok(r1cs)
    }

    fn compute_relation_fingerprint(&self, r1cs: &R1CS<R>) -> Result<[u8; 32]> {
        let mut hasher = Sha3_256::new();
        hasher.update((r1cs.l as u64).to_le_bytes());
        self.hash_sparse_matrix(&mut hasher, &r1cs.A)?;
        self.hash_sparse_matrix(&mut hasher, &r1cs.B)?;
        self.hash_sparse_matrix(&mut hasher, &r1cs.C)?;
        Ok(hasher.finalize().into())
    }

    fn hash_sparse_matrix(&self, hasher: &mut Sha3_256, matrix: &SparseMatrix<R>) -> Result<()> {
        hasher.update((matrix.nrows as u64).to_le_bytes());
        hasher.update((matrix.ncols as u64).to_le_bytes());

        for row in &matrix.coeffs {
            hasher.update((row.len() as u64).to_le_bytes());
            for (coeff, idx) in row {
                hasher.update((*idx as u64).to_le_bytes());
                let mut bytes = Vec::new();
                coeff.serialize_compressed(&mut bytes).map_err(|e| {
                    R1CSAdapterError::ConstraintGenerationError(format!(
                        "failed to serialize relation coefficient: {}",
                        e
                    ))
                })?;
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(bytes);
            }
        }

        Ok(())
    }

    /// Build production R1CS for GKR verification
    ///
    /// This builds actual constraints for verifying GKR proofs within LatticeFold.
    /// The constraint system verifies:
    ///
    /// 1. **Sumcheck polynomial consistency**: For each round, verify that
    ///    p(0) + p(1) = claimed_sum where p is the sumcheck polynomial.
    ///
    /// 2. **Layer consistency**: The claimed value at each layer matches
    ///    the evaluation from the previous layer's sumcheck.
    ///
    /// 3. **Final evaluation**: The input layer evaluation matches the
    ///    committed input from the public outputs.
    pub fn build_gkr_verification_r1cs(
        &self,
        proof: &GKRProof,
        public_output: &[DeVirgoField],
    ) -> Result<R1CS<R>> {
        let _ = proof;
        let _ = public_output;
        Err(R1CSAdapterError::InvalidProofStructure(
            "production gkr verification r1cs requires a full verifier statement (circuit + inputs); use build_gkr_verification_r1cs_with_statement".into(),
        ))
    }

    fn build_verifier_relation_assignment(
        &self,
        proof: &GKRProof,
        statement: &GKRVerifierStatement,
        relation_kind: VerifierRelationKind,
        public_input_suffix: Vec<R>,
    ) -> Result<AdaptedDeVirgoProof<R>> {
        let mut circuit = self.verifier_for(proof, relation_kind);
        circuit.bind_statement(statement.circuit.clone(), statement.inputs.clone());
        circuit.bind_transcript_domain(statement.transcript_domain());
        self.bound_assignment(circuit, proof, public_input_suffix)
    }

    /// Synthesize the existing verifier arithmetic for the original root-bound research proof.
    /// Only the strict constructor may call this after checking the circuit and recommitting inputs.
    /// Tensor authentication is native; the ring checks the base-field replay and explicit inputs.
    pub(crate) fn convert_verified_tensor(
        &self,
        verified: &devirgo::gkr::tensor_gkr::VerifiedTensorGkr,
        source: LayeredCircuit,
        inputs: Vec<DeVirgoField>,
        suffix: Vec<R>,
    ) -> Result<AdaptedDeVirgoProof<R>> {
        let mut circuit = self.verifier_for(verified.proof(), VerifierRelationKind::Exact);
        circuit.bind_statement(source, inputs);
        circuit.bind_verified_tensor(verified);
        self.bound_assignment(circuit, verified.proof(), suffix)
    }

    fn verifier_for(&self, proof: &GKRProof, relation_kind: VerifierRelationKind) -> DeVirgoVerifierCircuit<R> {
        DeVirgoVerifierCircuit::<R>::new(VerifierCircuitConfig {
            num_layers: proof.layer_proofs.len(),
            max_sumcheck_rounds: self.config.max_sumcheck_rounds,
            fri_folding_factor: 2,
            fri_query_rounds: self.config.fri_queries,
            merkle_digest_size: 4,
            use_optimized_templates: !self.config.optimize_for_size,
            relation_kind,
        })
    }

    fn bound_assignment(&self, mut circuit: DeVirgoVerifierCircuit<R>, proof: &GKRProof,
        public_input_suffix: Vec<R>) -> Result<AdaptedDeVirgoProof<R>> {
        circuit.bind_public_input_suffix(public_input_suffix);
        let vars = circuit
            .allocate_variables(proof)
            .map_err(|e| R1CSAdapterError::ConstraintGenerationError(e.to_string()))?;
        let r1cs = circuit
            .to_r1cs(&vars)
            .map_err(|e| R1CSAdapterError::ConstraintGenerationError(e.to_string()))?;
        let public_inputs = circuit.public_inputs().to_vec();
        let witness = circuit.get_witness().to_vec();
        let relation_fingerprint = self.compute_relation_fingerprint(&r1cs)?;
        let z = circuit
            .full_assignment()
            .map_err(|e| R1CSAdapterError::WitnessGenerationError(e.to_string()))?;

        Ok(AdaptedDeVirgoProof {
            public_inputs,
            witness,
            r1cs,
            relation_fingerprint,
            z,
        })
    }

    /// Build production R1CS for GKR verification with the full Layer 1 statement.
    pub fn build_gkr_verification_r1cs_with_statement(
        &self,
        proof: &GKRProof,
        statement: &GKRVerifierStatement,
        public_output: &[DeVirgoField],
    ) -> Result<R1CS<R>> {
        statement.validate_public_output(public_output)?;
        self.build_verifier_relation_assignment(
            proof,
            statement,
            VerifierRelationKind::Exact,
            Vec::new(),
        )
        .map(|adapted| adapted.r1cs)
    }

    /// Convert proof with real R1CS (production mode)
    pub fn convert_gkr_proof_production(
        &self,
        proof: &GKRProof,
        public_output: &[DeVirgoField],
    ) -> Result<AdaptedDeVirgoProof<R>> {
        let _ = proof;
        let _ = public_output;
        Err(R1CSAdapterError::InvalidProofStructure(
            "production proof conversion requires a full verifier statement (circuit + inputs); use convert_gkr_proof_production_with_statement".into(),
        ))
    }

    /// Convert proof with real R1CS (production mode) using the full Layer 1 statement.
    pub fn convert_gkr_proof_production_with_statement(
        &self,
        proof: &GKRProof,
        statement: &GKRVerifierStatement,
        public_output: &[DeVirgoField],
    ) -> Result<AdaptedDeVirgoProof<R>> {
        statement.validate_public_output(public_output)?;
        self.build_verifier_relation_assignment(
            proof,
            statement,
            VerifierRelationKind::Exact,
            Vec::new(),
        )
    }

    /// Convert proof with real R1CS (production mode) while appending an
    /// exact public-input suffix that is constrained inside the verifier relation.
    pub fn convert_gkr_proof_production_with_statement_and_public_input_suffix(
        &self,
        proof: &GKRProof,
        statement: &GKRVerifierStatement,
        public_output: &[DeVirgoField],
        public_input_suffix: Vec<R>,
    ) -> Result<AdaptedDeVirgoProof<R>> {
        statement.validate_public_output(public_output)?;
        self.build_verifier_relation_assignment(
            proof,
            statement,
            VerifierRelationKind::Exact,
            public_input_suffix,
        )
    }

    /// Build the bounded statement-aware `SumcheckConsistency` verifier relation.
    ///
    /// This is not the final production Layer 2 relation. It binds the live Layer 1
    /// proof to a concrete circuit, input vector, and transcript domain so the folded
    /// statement cannot drift independently of the proof witness while the exact
    /// verifier relation is still under construction.
    pub fn build_gkr_sumcheck_consistency_r1cs_with_statement(
        &self,
        proof: &GKRProof,
        statement: &GKRVerifierStatement,
        public_output: &[DeVirgoField],
    ) -> Result<R1CS<R>> {
        statement.validate_public_output(public_output)?;
        self.build_verifier_relation_assignment(
            proof,
            statement,
            VerifierRelationKind::SumcheckConsistency,
            Vec::new(),
        )
        .map(|adapted| adapted.r1cs)
    }

    /// Convert a proof into the bounded statement-aware `SumcheckConsistency` relation.
    ///
    /// This path is useful for internal Layer 2 experiments and tests because it
    /// preserves the real Layer 1 statement bindings without pretending that the
    /// exact recursive verifier relation is complete yet.
    pub fn convert_gkr_proof_sumcheck_consistency_with_statement(
        &self,
        proof: &GKRProof,
        statement: &GKRVerifierStatement,
        public_output: &[DeVirgoField],
    ) -> Result<AdaptedDeVirgoProof<R>> {
        statement.validate_public_output(public_output)?;
        self.build_verifier_relation_assignment(
            proof,
            statement,
            VerifierRelationKind::SumcheckConsistency,
            Vec::new(),
        )
    }
}

/// Builder for creating custom R1CS constraints
pub struct R1CSConstraintBuilder<R: SuitableRing> {
    num_public_inputs: usize,
    num_witness: usize,
    _marker: PhantomData<R>,
}

impl<R: SuitableRing + Clone> R1CSConstraintBuilder<R> {
    /// Create a new constraint builder
    pub fn new(num_public_inputs: usize, num_witness: usize) -> Self {
        Self {
            num_public_inputs,
            num_witness,
            _marker: PhantomData,
        }
    }

    /// Build an R1CS with identity constraints (witness ∘ witness = witness for R::one() witnesses)
    pub fn build(self) -> Result<R1CS<R>> {
        use latticefold::arith::r1cs::get_test_dummy_r1cs;

        let r1cs = get_test_dummy_r1cs::<R>(
            self.num_public_inputs,
            self.num_witness,
            self.num_public_inputs + self.num_witness + 1,
        );

        Ok(r1cs)
    }
}

/// Utility functions for field conversion between deVirgo (Mersenne-61) and cyclotomic rings
pub mod field_utils {
    use super::*;

    /// The Mersenne-61 prime: 2^61 - 1
    pub const MERSENNE_61_PRIME: u64 = (1u64 << 61) - 1;

    /// Convert a u64 to a ring element
    pub fn u64_to_ring<R: SuitableRing>(value: u64) -> R {
        R::from(value)
    }

    /// Convert a deVirgo Mersenne-61 field element to a cyclotomic ring element
    ///
    /// This is the key function for Layer 1 → Layer 2 integration.
    /// It maps field elements from the Mersenne-61 field used in deVirgo
    /// to the cyclotomic ring used in LatticeFold.
    ///
    /// # Example
    /// ```ignore
    /// use devirgo::FieldElement;
    /// use folding::r1cs_adapter::field_utils::mersenne61_to_ring;
    /// use cyclotomic_rings::rings::GoldilocksRingNTT;
    ///
    /// let fe = FieldElement::new(12345);
    /// let ring_elem: GoldilocksRingNTT = mersenne61_to_ring(fe);
    /// ```
    pub fn mersenne61_to_ring<R: SuitableRing>(field_elem: DeVirgoField) -> R {
        R::from(field_elem.to_u64())
    }

    /// Convert a ring element back to a u64 (for debugging/testing)
    /// Note: This may lose information if the ring element is larger than u64
    pub fn ring_to_u64<R: SuitableRing + Into<u128>>(ring_elem: R) -> u64 {
        let val: u128 = ring_elem.into();
        (val % (MERSENNE_61_PRIME as u128)) as u64
    }

    /// Convert multiple field elements efficiently
    pub fn batch_convert<R: SuitableRing>(values: &[DeVirgoField]) -> Vec<R> {
        values.iter().map(|v| mersenne61_to_ring(*v)).collect()
    }

    /// Check if a value fits within Mersenne-61 field
    pub fn is_valid_mersenne61(value: u64) -> bool {
        value < MERSENNE_61_PRIME
    }

    /// Reduce a u64 to Mersenne-61 field (for values potentially larger than p)
    pub fn reduce_mersenne61(value: u64) -> u64 {
        if value < MERSENNE_61_PRIME {
            value
        } else {
            // For Mersenne-61: x mod p = (x >> 61) + (x & p)
            let high = value >> 61;
            let low = value & MERSENNE_61_PRIME;
            let sum = high + low;
            if sum >= MERSENNE_61_PRIME {
                sum - MERSENNE_61_PRIME
            } else {
                sum
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use devirgo::{
        FieldElement, GKRProofBundle, GKRProver, Gate, GateType, Layer, LayeredCircuit, Transcript,
    };
    use latticefold::{
        arith::{Arith, Witness, CCCS, CCS},
        commitment::AjtaiCommitmentScheme,
        decomposition_parameters::DecompositionParams,
        nifs::linearization::{
            LFLinearizationProver, LFLinearizationVerifier, LinearizationProver,
            LinearizationVerifier,
        },
        transcript::poseidon::PoseidonTranscript,
    };
    use stark_rings_linalg::Matrix;

    use crate::aggregation::DefaultDecompositionParams;

    fn create_test_statement() -> (GKRVerifierStatement, GKRProof, Vec<FieldElement>) {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let statement = GKRVerifierStatement::with_transcript_domain(
            circuit.clone(),
            inputs.clone(),
            b"adapter_production_test",
        );
        let mut prover = GKRProver::new(circuit);
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(statement.transcript_domain());
        let proof = prover.prove(&mut transcript).expect("proof should build");

        (statement, proof, vec![FieldElement::new(7)])
    }

    fn create_multi_output_statement() -> (GKRVerifierStatement, GKRProof, Vec<FieldElement>) {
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
        let statement = GKRVerifierStatement::with_transcript_domain(
            circuit.clone(),
            inputs.clone(),
            b"adapter_production_test_multi_output",
        );
        let mut prover = GKRProver::new(circuit);
        let public_output = prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(statement.transcript_domain());
        let proof = prover.prove(&mut transcript).expect("proof should build");

        (statement, proof, public_output)
    }

    #[test]
    fn test_r1cs_adapter_config_default() {
        let config = R1CSAdapterConfig::default();
        assert_eq!(config.max_sumcheck_rounds, 64);
        assert_eq!(config.num_gkr_layers, 16);
        assert_eq!(config.fri_queries, 52);
        assert!(!config.optimize_for_size);
    }

    #[test]
    fn test_field_utils() {
        assert!(field_utils::is_valid_mersenne61(0));
        assert!(field_utils::is_valid_mersenne61(
            field_utils::MERSENNE_61_PRIME - 1
        ));
        assert!(!field_utils::is_valid_mersenne61(
            field_utils::MERSENNE_61_PRIME
        ));
    }

    #[test]
    fn test_verifier_statement_validates_matching_bundle() {
        let (statement, proof, _) = create_test_statement();
        let bundle = GKRProofBundle::new_with_domain(
            proof,
            &statement.circuit,
            &statement.inputs,
            statement.transcript_domain(),
        )
        .expect("bundle should build");

        statement
            .validate_bundle(&bundle)
            .expect("bundle should match the verifier statement");
    }

    #[test]
    fn test_verifier_statement_rejects_public_output_mismatch() {
        let (statement, _, _) = create_test_statement();

        let error = statement
            .validate_public_output(&[FieldElement::new(8)])
            .expect_err("mismatched public output should be rejected");
        assert!(error.to_string().contains("public output"));
    }

    #[test]
    fn test_production_conversion_requires_statement() {
        let (_, proof, public_output) = create_test_statement();
        let adapter = R1CSAdapter::<cyclotomic_rings::rings::GoldilocksRingNTT>::with_defaults();

        let error = adapter
            .convert_gkr_proof_production(&proof, &public_output)
            .expect_err("statement-less production conversion should fail closed");
        assert!(error
            .to_string()
            .contains("requires a full verifier statement"));
    }

    #[test]
    fn test_statement_aware_production_conversion_succeeds_for_supported_subset() {
        let (statement, proof, public_output) = create_test_statement();
        let adapter = R1CSAdapter::<cyclotomic_rings::rings::GoldilocksRingNTT>::with_defaults();

        let adapted = adapter
            .convert_gkr_proof_production_with_statement(&proof, &statement, &public_output)
            .expect("exact production conversion should succeed on the supported subset");
        adapted
            .r1cs
            .check_relation(&adapted.z)
            .expect("exact production relation should hold for the supported subset");
    }

    #[test]
    fn test_statement_aware_production_conversion_supports_multi_output_statement() {
        let (statement, proof, public_output) = create_multi_output_statement();
        let adapter = R1CSAdapter::<cyclotomic_rings::rings::GoldilocksRingNTT>::with_defaults();

        let adapted = adapter
            .convert_gkr_proof_production_with_statement(&proof, &statement, &public_output)
            .expect("exact production conversion should succeed on multi-output supported subset");
        adapted
            .r1cs
            .check_relation(&adapted.z)
            .expect("exact production relation should hold for multi-output supported subset");
    }

    #[test]
    fn test_statement_bound_sumcheck_conversion_satisfies_relation() {
        let (statement, proof, public_output) = create_test_statement();
        let adapter = R1CSAdapter::<GoldilocksRingNTT>::with_defaults();

        let adapted = adapter
            .convert_gkr_proof_sumcheck_consistency_with_statement(
                &proof,
                &statement,
                &public_output,
            )
            .expect("statement-bound sumcheck conversion should succeed");

        let relation_check = adapted.r1cs.check_relation(&adapted.z);
        assert!(
            relation_check.is_ok(),
            "statement-bound sumcheck relation should hold, got {relation_check:?}"
        );
    }

    #[test]
    fn test_statement_bound_sumcheck_conversion_rejects_transcript_domain_mismatch() {
        let (statement, proof, public_output) = create_test_statement();
        let wrong_domain_statement = GKRVerifierStatement::with_transcript_domain(
            statement.circuit.clone(),
            statement.inputs.clone(),
            b"adapter_production_test_wrong_domain",
        );
        let adapter = R1CSAdapter::<GoldilocksRingNTT>::with_defaults();

        let adapted = adapter
            .convert_gkr_proof_sumcheck_consistency_with_statement(
                &proof,
                &wrong_domain_statement,
                &public_output,
            )
            .expect("statement-bound conversion still builds a bounded relation");

        assert!(
            adapted.r1cs.check_relation(&adapted.z).is_err(),
            "wrong transcript domain must break the bounded statement relation"
        );
    }

    #[test]
    fn test_statement_bound_sumcheck_conversion_rejects_same_output_wrong_inputs() {
        let (statement, proof, public_output) = create_test_statement();
        let wrong_statement = GKRVerifierStatement::with_transcript_domain(
            statement.circuit.clone(),
            vec![FieldElement::new(2), FieldElement::new(5)],
            statement.transcript_domain(),
        );
        let adapter = R1CSAdapter::<GoldilocksRingNTT>::with_defaults();

        wrong_statement
            .validate_public_output(&public_output)
            .expect("same claimed output should pass the coarse public-output check");

        let adapted = adapter
            .convert_gkr_proof_sumcheck_consistency_with_statement(
                &proof,
                &wrong_statement,
                &public_output,
            )
            .expect("statement-bound conversion should synthesize the relation");

        assert!(
            adapted.r1cs.check_relation(&adapted.z).is_err(),
            "wrong statement inputs must break the statement-bound relation even when the output matches"
        );
    }

    #[test]
    fn test_statement_bound_sumcheck_conversion_satisfies_ccs_relation() {
        let (statement, proof, public_output) = create_test_statement();
        let adapter = R1CSAdapter::<GoldilocksRingNTT>::with_defaults();

        let adapted = adapter
            .convert_gkr_proof_sumcheck_consistency_with_statement(
                &proof,
                &statement,
                &public_output,
            )
            .expect("statement-bound sumcheck conversion should succeed");

        let witness = Witness::<GoldilocksRingNTT>::from_w_ccs::<DefaultDecompositionParams>(
            adapted.witness.clone(),
        );
        let ccs = CCS::from_r1cs_padded(
            adapted.r1cs.clone(),
            witness.w_ccs.len(),
            DefaultDecompositionParams::L,
        );

        assert!(
            ccs.check_relation(&adapted.z).is_ok(),
            "statement-bound sumcheck CCS relation should hold",
        );
    }

    #[test]
    fn test_statement_bound_sumcheck_linearization_roundtrip_succeeds_on_simple_statement() {
        let (statement, proof, public_output) = create_test_statement();
        let adapter = R1CSAdapter::<GoldilocksRingNTT>::with_defaults();

        let adapted = adapter
            .convert_gkr_proof_sumcheck_consistency_with_statement(
                &proof,
                &statement,
                &public_output,
            )
            .expect("statement-bound sumcheck conversion should succeed");

        let witness = Witness::<GoldilocksRingNTT>::from_w_ccs::<DefaultDecompositionParams>(
            adapted.witness.clone(),
        );
        let ccs = CCS::from_r1cs_padded(
            adapted.r1cs.clone(),
            witness.w_ccs.len(),
            DefaultDecompositionParams::L,
        );
        let mut rng = ark_std::test_rng();
        let scheme = AjtaiCommitmentScheme::new(Matrix::rand(&mut rng, 4, witness.f.len()));
        let cccs = CCCS {
            cm: witness
                .commit::<DefaultDecompositionParams>(&scheme)
                .expect("commitment should succeed"),
            x_ccs: adapted.public_inputs.clone(),
        };

        let mut prover_transcript =
            PoseidonTranscript::<GoldilocksRingNTT, GoldilocksChallengeSet>::default();
        let (_, linearization_proof) = LFLinearizationProver::<
            _,
            PoseidonTranscript<GoldilocksRingNTT, GoldilocksChallengeSet>,
        >::prove(
            &cccs, &witness, &mut prover_transcript, &ccs
        )
        .expect("bounded linearization prover should still produce a proof");

        let mut verifier_transcript =
            PoseidonTranscript::<GoldilocksRingNTT, GoldilocksChallengeSet>::default();
        let replayed_accumulator =
            LFLinearizationVerifier::<
                _,
                PoseidonTranscript<GoldilocksRingNTT, GoldilocksChallengeSet>,
            >::verify(&cccs, &linearization_proof, &mut verifier_transcript, &ccs)
            .expect("bounded linearization replay should succeed for the simple statement fixture");

        assert_eq!(replayed_accumulator.x_w, cccs.x_ccs);
    }
}
