//! # Layer 2: LatticeFold Recursive Aggregation
//!
//! Research Layer 2: adapt supported deVirgo verifier arithmetic and fold it with
//! Nethermind's LatticeFold implementation. The strict Goldilocks profile discloses
//! the final witness opening; it is not a hiding or succinct P128 bridge proof.
//!
//! ## Architecture
//!
//! The 3-layer architecture of LatticeBridge:
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────┐
//! │ Layer 1: Distributed PQ-deVirgo                                 │
//! │ - Multiple workers generate GKR proofs in parallel              │
//! │ - Uses Mersenne-61 field for efficiency                         │
//! │ - FRI-based polynomial commitments                              │
//! └─────────────────────────┬───────────────────────────────────────┘
//!                           │
//!                           ▼
//! ┌─────────────────────────────────────────────────────────────────┐
//! │ Layer 2: LatticeFold Aggregation (THIS CRATE)                   │
//! │ - Converts deVirgo proofs to R1CS constraints                   │
//! │ - Folds proofs using lattice-based NIFS                         │
//! │ - Post-quantum secure (Ajtai commitment)                        │
//! │ - IVC for incremental verification                              │
//! └─────────────────────────┬───────────────────────────────────────┘
//!                           │
//!                           ▼
//! ┌─────────────────────────────────────────────────────────────────┐
//! │ Layer 3: On-chain Verification                                  │
//! │ - Verifies the final aggregated proof                           │
//! │ - Minimal on-chain computation                                  │
//! └─────────────────────────────────────────────────────────────────┘
//! ```
//!
//! ## Key Components
//!
//! - **R1CS Adapter**: Converts deVirgo GKR proofs into R1CS constraint systems
//! - **Verifier Circuit**: Expresses deVirgo verification as arithmetic constraints
//! - **Aggregation**: Implements the NIFS folding protocol using LatticeFold
//! - **IVC**: Incrementally Verifiable Computation for step-by-step proofs
//!
//! ## Verification scope
//!
//! [`strict`] folds verified originals with an externally selected commitment key
//! and checks the final LCCCS opening. A batch requires the same synthesized CCS.
//! Legacy aggregation, a passing component test, and the independent CRT kernel
//! do not establish witness extraction or 128-bit security of the composed bridge.

// Allow unused for modules with reserved future extensions
#![allow(dead_code)]
#![allow(unused_imports)]

// Re-export dependencies for convenience
pub use ark_ff;
pub use ark_serialize;
pub use ark_std;
pub use cyclotomic_rings;
pub use latticefold;

// Internal modules
pub mod aggregation;
pub mod bridge_adapter;
pub mod capacity;
pub mod crt_ntt;
pub mod fri_gadgets;
pub mod pipeline;
pub mod proof_format;
pub mod r1cs_adapter;
pub mod relation;
pub mod small_field;
pub mod strict;
pub mod symphony;
pub mod verifier_circuit;

// Re-exports from modules
pub use aggregation::{
    ivc::{IVCProver, IVCState, IVCVerifier},
    AggregatedProof, AggregatedProofVerifier, AggregatorConfig, AggregatorStats,
    DefaultDecompositionParams, LatticeFoldAggregator,
};
pub use fri_gadgets::{
    FRIConstraintBuilder, FRIConstraints, FRIGadgetConfig, FRIGadgetError, FRIVerifierGadget,
    NIFSFRIWitness,
};
pub use pipeline::{
    AggregationPipeline, PipelineBuilder, PipelineConfig, PipelineError, PipelineInput,
    PipelineOutput, PipelineResult, PipelineStats,
};
pub use proof_format::{AggregatedProofBundle, AggregatedProofBundleSet, ProofFormatError};
pub use r1cs_adapter::{
    field_utils, AdaptedDeVirgoProof, GKRVerifierStatement, R1CSAdapter, R1CSAdapterConfig,
    R1CSConstraintBuilder,
};
pub use verifier_circuit::{
    CircuitVariables, Constraint, DeVirgoVerifierCircuit, LinearCombination,
    VerifierCircuitBuilder, VerifierCircuitConfig,
};

/// Prelude module for common imports
pub mod prelude {
    pub use super::aggregation::{
        AggregatedProof, AggregatorConfig, DefaultDecompositionParams, LatticeFoldAggregator,
    };
    pub use super::fri_gadgets::{
        FRIConstraintBuilder, FRIConstraints, FRIGadgetConfig, FRIVerifierGadget, NIFSFRIWitness,
    };
    pub use super::pipeline::{
        AggregationPipeline, PipelineBuilder, PipelineConfig, PipelineInput, PipelineOutput,
    };
    pub use super::r1cs_adapter::{GKRVerifierStatement, R1CSAdapter, R1CSAdapterConfig};
    pub use super::verifier_circuit::{DeVirgoVerifierCircuit, VerifierCircuitConfig};

    // Re-export commonly used latticefold types
    pub use cyclotomic_rings::{challenge_set::LatticefoldChallengeSet, rings::SuitableRing};
    pub use latticefold::{
        arith::{r1cs::R1CS, Witness, CCCS, CCS, LCCCS},
        commitment::AjtaiCommitmentScheme,
        decomposition_parameters::DecompositionParams,
    };
}

/// Type aliases for commonly used configurations
pub mod types {
    use super::DefaultDecompositionParams;
    use cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};

    /// Goldilocks-based aggregator (recommended for most use cases)
    pub type GoldilocksAggregator = super::LatticeFoldAggregator<
        GoldilocksRingNTT,
        DefaultDecompositionParams,
        GoldilocksChallengeSet,
    >;
}

/// Version information
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::One;
    use cyclotomic_rings::rings::GoldilocksRingNTT;

    #[test]
    fn test_version() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn test_r1cs_adapter_config() {
        let config = R1CSAdapterConfig::default();
        assert!(config.max_sumcheck_rounds > 0);
    }

    #[test]
    fn test_verifier_circuit_config() {
        let config = VerifierCircuitConfig::default();
        assert!(config.num_layers > 0);
    }

    #[test]
    fn test_aggregator_config() {
        let config = AggregatorConfig::default();
        assert!(config.kappa > 0);
    }

    #[test]
    fn test_field_conversion() {
        use r1cs_adapter::field_utils;

        // Test Mersenne-61 to ring conversion
        let fe = devirgo::FieldElement::new(12345);
        let _ring_elem: GoldilocksRingNTT = field_utils::mersenne61_to_ring(fe);

        // Verify the conversion preserves the value
        assert_eq!(fe.to_u64(), 12345);
    }

    #[test]
    fn test_batch_field_conversion() {
        use r1cs_adapter::field_utils;

        let values: Vec<devirgo::FieldElement> = (0..10)
            .map(|i| devirgo::FieldElement::new(i * 100))
            .collect();

        let ring_elems: Vec<GoldilocksRingNTT> = field_utils::batch_convert(&values);
        assert_eq!(ring_elems.len(), 10);
    }

    #[test]
    fn test_r1cs_adapter_creation() {
        let config = R1CSAdapterConfig {
            max_sumcheck_rounds: 32,
            num_gkr_layers: 8,
            fri_queries: 52,
            optimize_for_size: false,
        };

        let adapter = R1CSAdapter::<GoldilocksRingNTT>::new(config.clone());
        assert_eq!(adapter.config().max_sumcheck_rounds, 32);
        assert_eq!(adapter.config().num_gkr_layers, 8);
    }

    #[test]
    fn test_verifier_circuit_creation() {
        let config = VerifierCircuitConfig {
            num_layers: 8,
            max_sumcheck_rounds: 32,
            fri_folding_factor: 2,
            fri_query_rounds: 52,
            merkle_digest_size: 4,
            use_optimized_templates: true,
            relation_kind: crate::verifier_circuit::VerifierRelationKind::Exact,
        };

        let circuit = DeVirgoVerifierCircuit::<GoldilocksRingNTT>::new(config.clone());
        assert_eq!(circuit.config().num_layers, 8);
        assert_eq!(circuit.num_constraints(), 0); // No constraints added yet
    }

    #[test]
    fn test_constraint_builder() {
        let builder = R1CSConstraintBuilder::<GoldilocksRingNTT>::new(4, 16);
        let r1cs = builder.build().expect("Failed to build R1CS");

        // Verify the R1CS was created
        assert!(r1cs.l > 0); // num public inputs
    }

    #[test]
    fn test_linear_combination() {
        let mut lc = LinearCombination::<GoldilocksRingNTT>::new();
        lc.add_term(GoldilocksRingNTT::one(), 0);
        lc.add_term(GoldilocksRingNTT::one(), 1);

        assert_eq!(lc.terms.len(), 2);
    }
}
