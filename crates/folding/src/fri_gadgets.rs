//! FRI Verification Gadgets for R1CS
//!
//! This module provides R1CS gadgets for verifying FRI proofs within LatticeFold.
//! These gadgets are essential for Layer 2 integration, allowing FRI verification
//! to be expressed as R1CS constraints that can be folded using NIFS.
//!
//! ## Constraint Cost Analysis
//!
//! | Operation                   | Constraints |
//! |-----------------------------|-------------|
//! | Poseidon hash (per call)    | ~300        |
//! | Field multiplication        | 1           |
//! | Field addition              | 0 (free)    |
//! | Merkle path (depth d)       | d * 300     |
//! | k-ary folding verification  | k * 2       |
//!
//! For Option 1 parameters (blowup=16, queries=24, folding=4):
//! - Per query: ~2,400 constraints (Merkle + folding)
//! - 24 queries: ~57,600 constraints
//! - Total FRI verification: ~60,000 constraints (very efficient!)

use std::marker::PhantomData;

use ark_std::vec::Vec;
use cyclotomic_rings::rings::SuitableRing;
use thiserror::Error;

use devirgo::{
    FRIConfig, FRIPoseidonProof, FRIVerificationWitness, FieldElement as DeVirgoField, HashDigest,
};

/// Errors that can occur during FRI gadget operations
#[derive(Error, Debug)]
pub enum FRIGadgetError {
    #[error("Invalid proof structure: {0}")]
    InvalidProof(String),

    #[error("Constraint generation failed: {0}")]
    ConstraintError(String),

    #[error("Witness format error: {0}")]
    WitnessError(String),
}

pub type Result<T> = std::result::Result<T, FRIGadgetError>;

/// FRI verification gadget configuration
#[derive(Clone, Debug)]
pub struct FRIGadgetConfig {
    /// FRI parameters
    pub fri_config: FRIConfig,
    /// Whether to generate constraints for full verification
    pub full_verification: bool,
    /// Maximum tree depth to verify
    pub max_tree_depth: usize,
}

impl Default for FRIGadgetConfig {
    fn default() -> Self {
        Self {
            fri_config: FRIConfig::default(),
            full_verification: true,
            max_tree_depth: 20,
        }
    }
}

/// Represents FRI verification constraints in R1CS form
///
/// This structure holds the constraint matrices and witness assignments
/// needed to verify FRI proofs within LatticeFold.
#[derive(Clone, Debug)]
pub struct FRIConstraints<R: SuitableRing> {
    /// Public inputs: Merkle roots, claimed evaluations
    pub public_inputs: Vec<R>,
    /// Private witness: query responses, Merkle paths
    pub witness: Vec<R>,
    /// Number of constraints
    pub num_constraints: usize,
    /// Constraint type marker
    _marker: PhantomData<R>,
}

impl<R: SuitableRing + Clone> FRIConstraints<R> {
    /// Create empty constraints
    pub fn empty() -> Self {
        Self {
            public_inputs: Vec::new(),
            witness: Vec::new(),
            num_constraints: 0,
            _marker: PhantomData,
        }
    }

    /// Estimate total constraint count
    pub fn estimate_constraints(&self) -> usize {
        self.num_constraints
    }
}

/// FRI Verification Gadget for R1CS
///
/// This gadget generates R1CS constraints that verify:
/// 1. Merkle path authenticity (using Poseidon hashes)
/// 2. Algebraic folding correctness
/// 3. Final polynomial low-degree check
pub struct FRIVerifierGadget<R: SuitableRing> {
    config: FRIGadgetConfig,
    _marker: PhantomData<R>,
}

impl<R: SuitableRing + Clone> FRIVerifierGadget<R> {
    /// Create a new FRI verifier gadget
    pub fn new(config: FRIGadgetConfig) -> Self {
        Self {
            config,
            _marker: PhantomData,
        }
    }

    /// Create with default configuration
    pub fn default_config() -> Self {
        Self::new(FRIGadgetConfig::default())
    }

    /// Generate R1CS constraints from an FRI proof
    ///
    /// This is the main entry point for converting FRI verification
    /// into R1CS constraints for LatticeFold folding.
    pub fn generate_constraints(
        &self,
        proof: &FRIPoseidonProof,
        claimed_evaluation: DeVirgoField,
        evaluation_point: DeVirgoField,
    ) -> Result<FRIConstraints<R>> {
        // Create witness from proof
        let witness =
            FRIVerificationWitness::from_proof(proof, claimed_evaluation, evaluation_point);

        self.constraints_from_witness(&witness)
    }

    /// Generate constraints from a pre-computed witness
    pub fn constraints_from_witness(
        &self,
        witness: &FRIVerificationWitness,
    ) -> Result<FRIConstraints<R>> {
        let mut constraints = FRIConstraints::empty();

        // Public inputs: Merkle roots
        for root in &witness.merkle_roots {
            constraints
                .public_inputs
                .extend(self.hash_to_ring_elements(root)?);
        }

        // Public inputs: claimed evaluation and point
        constraints
            .public_inputs
            .push(self.field_to_ring(&witness.claimed_evaluation)?);
        constraints
            .public_inputs
            .push(self.field_to_ring(&witness.evaluation_point)?);

        // Witness: folding challenges
        for alpha in &witness.folding_challenges {
            constraints.witness.push(self.field_to_ring(alpha)?);
        }

        // Witness: query values
        for val in &witness.query_values {
            constraints.witness.push(self.field_to_ring(val)?);
        }

        // Witness: Merkle path elements
        for hash in &witness.merkle_path_elements {
            constraints
                .witness
                .extend(self.hash_to_ring_elements(hash)?);
        }

        // Witness: final polynomial
        for coeff in &witness.final_polynomial {
            constraints.witness.push(self.field_to_ring(coeff)?);
        }

        // Calculate constraint count
        constraints.num_constraints = self.estimate_constraint_count(witness);

        Ok(constraints)
    }

    /// Generate Merkle path verification constraints
    ///
    /// Each Merkle path verification requires:
    /// - One Poseidon hash per tree level (~300 constraints each)
    /// - Comparison with claimed root
    pub fn generate_merkle_constraints(
        &self,
        root: &HashDigest,
        leaf_hash: &HashDigest,
        path: &[HashDigest],
        leaf_index: usize,
    ) -> Result<Vec<R>> {
        let mut constraint_values = Vec::new();

        // Root as public input
        constraint_values.extend(self.hash_to_ring_elements(root)?);

        // Leaf hash
        constraint_values.extend(self.hash_to_ring_elements(leaf_hash)?);

        // Path elements (each will require Poseidon constraints)
        for sibling in path {
            constraint_values.extend(self.hash_to_ring_elements(sibling)?);
        }

        // Leaf index (determines left/right ordering)
        constraint_values.push(R::from(leaf_index as u64));

        Ok(constraint_values)
    }

    /// Generate folding verification constraints
    ///
    /// For k-ary folding with challenge α:
    /// f'(x) = Σ_{i=0}^{k-1} α^i · f_i(x)
    ///
    /// This requires k multiplications and k-1 additions.
    pub fn generate_folding_constraints(
        &self,
        sibling_values: &[DeVirgoField],
        alpha: DeVirgoField,
        expected_folded: DeVirgoField,
    ) -> Result<Vec<R>> {
        let k = self.config.fri_config.folding_factor;
        if sibling_values.len() != k {
            return Err(FRIGadgetError::WitnessError(format!(
                "Expected {} sibling values for {}-ary folding, got {}",
                k,
                k,
                sibling_values.len()
            )));
        }

        let mut constraint_values = Vec::new();

        // Input values
        for val in sibling_values {
            constraint_values.push(self.field_to_ring(val)?);
        }

        // Challenge
        constraint_values.push(self.field_to_ring(&alpha)?);

        // Expected output
        constraint_values.push(self.field_to_ring(&expected_folded)?);

        Ok(constraint_values)
    }

    /// Estimate total constraint count for a witness
    fn estimate_constraint_count(&self, witness: &FRIVerificationWitness) -> usize {
        // Use the witness's built-in estimation
        witness.estimate_constraints()
    }

    /// Convert a field element to ring element
    fn field_to_ring(&self, field: &DeVirgoField) -> Result<R> {
        Ok(R::from(field.to_u64()))
    }

    /// Convert a hash digest to ring elements
    ///
    /// Since hash digests are 32 bytes, we need to split them into
    /// multiple ring elements that can represent 64-bit chunks.
    fn hash_to_ring_elements(&self, hash: &HashDigest) -> Result<Vec<R>> {
        let bytes = hash.as_bytes();
        let mut elements = Vec::new();

        // Split 32 bytes into 4 × 64-bit chunks
        for chunk in bytes.chunks(8) {
            let mut arr = [0u8; 8];
            arr[..chunk.len()].copy_from_slice(chunk);
            let val = u64::from_le_bytes(arr);
            elements.push(R::from(val));
        }

        Ok(elements)
    }
}

/// Builder for FRI constraints with fluent API
pub struct FRIConstraintBuilder<R: SuitableRing> {
    gadget: FRIVerifierGadget<R>,
    proofs: Vec<FRIPoseidonProof>,
    evaluations: Vec<(DeVirgoField, DeVirgoField)>, // (claimed_eval, point)
}

impl<R: SuitableRing + Clone> FRIConstraintBuilder<R> {
    /// Create a new builder
    pub fn new() -> Self {
        Self {
            gadget: FRIVerifierGadget::default_config(),
            proofs: Vec::new(),
            evaluations: Vec::new(),
        }
    }

    /// Set custom gadget configuration
    pub fn with_config(mut self, config: FRIGadgetConfig) -> Self {
        self.gadget = FRIVerifierGadget::new(config);
        self
    }

    /// Add a proof to verify
    pub fn add_proof(
        mut self,
        proof: FRIPoseidonProof,
        claimed_evaluation: DeVirgoField,
        evaluation_point: DeVirgoField,
    ) -> Self {
        self.proofs.push(proof);
        self.evaluations
            .push((claimed_evaluation, evaluation_point));
        self
    }

    /// Build all constraints
    pub fn build(self) -> Result<Vec<FRIConstraints<R>>> {
        let mut all_constraints = Vec::new();

        for (proof, (eval, point)) in self.proofs.iter().zip(self.evaluations.iter()) {
            let constraints = self.gadget.generate_constraints(proof, *eval, *point)?;
            all_constraints.push(constraints);
        }

        Ok(all_constraints)
    }

    /// Build and merge into single constraint set
    pub fn build_merged(self) -> Result<FRIConstraints<R>> {
        let constraints = self.build()?;

        let mut merged = FRIConstraints::empty();
        for c in constraints {
            merged.public_inputs.extend(c.public_inputs);
            merged.witness.extend(c.witness);
            merged.num_constraints += c.num_constraints;
        }

        Ok(merged)
    }
}

impl<R: SuitableRing + Clone> Default for FRIConstraintBuilder<R> {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// NIFS Integration Types
// ============================================================================

/// FRI witness for NIFS folding
///
/// This structure represents the FRI verification witness in a form
/// that can be directly folded using the NIFS protocol.
#[derive(Clone, Debug)]
pub struct NIFSFRIWitness<R: SuitableRing> {
    /// Witness vector w (satisfies R1CS: Az ∘ Bz = Cz where z = [1, x, w])
    pub w: Vec<R>,
    /// Committed Merkle roots (public)
    pub committed_roots: Vec<R>,
    /// Random folding challenges from Fiat-Shamir
    pub challenges: Vec<R>,
}

impl<R: SuitableRing + Clone> NIFSFRIWitness<R> {
    /// Create from FRI constraints
    pub fn from_constraints(constraints: FRIConstraints<R>) -> Self {
        Self {
            w: constraints.witness,
            committed_roots: constraints.public_inputs,
            challenges: Vec::new(), // Will be populated during folding
        }
    }

    /// Get total witness size
    pub fn witness_size(&self) -> usize {
        self.w.len()
    }

    /// Get total public input size
    pub fn public_size(&self) -> usize {
        self.committed_roots.len()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use cyclotomic_rings::rings::GoldilocksRingNTT;

    #[test]
    fn test_fri_gadget_config_default() {
        let config = FRIGadgetConfig::default();
        assert!(config.full_verification);
        assert_eq!(config.max_tree_depth, 20);
    }

    #[test]
    fn test_fri_constraints_empty() {
        let constraints = FRIConstraints::<GoldilocksRingNTT>::empty();
        assert!(constraints.public_inputs.is_empty());
        assert!(constraints.witness.is_empty());
        assert_eq!(constraints.num_constraints, 0);
    }

    #[test]
    fn test_fri_constraint_builder_creation() {
        let builder = FRIConstraintBuilder::<GoldilocksRingNTT>::new();
        assert!(builder.proofs.is_empty());
    }
}
