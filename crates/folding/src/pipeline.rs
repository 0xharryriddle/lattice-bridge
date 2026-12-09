//! Aggregation Pipeline
//!
//! This module provides the main integration point between Layer 1 (deVirgo) and
//! Layer 2 (LatticeFold). It orchestrates the complete flow from GKR proofs to
//! aggregated post-quantum secure proofs.
//!
//! ## Pipeline Flow
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────┐
//! │                        AGGREGATION PIPELINE                              │
//! └─────────────────────────────────────────────────────────────────────────┘
//!
//! Input:                    Processing:                     Output:
//! ┌────────────┐           ┌────────────────┐              ┌────────────────┐
//! │ GKRProof 1 │──┐        │                │              │                │
//! └────────────┘  │        │  R1CS Adapter  │              │  Aggregated    │
//! ┌────────────┐  ├───────▶│  + Field Conv  │─────────────▶│  Proof         │
//! │ GKRProof 2 │──┤        │  + Constraints │              │  (PQ-secure)   │
//! └────────────┘  │        │                │              │                │
//! ┌────────────┐  │        └────────────────┘              └────────────────┘
//! │ GKRProof N │──┘                │
//! └────────────┘                   ▼
//!                          ┌────────────────┐
//!                          │  LatticeFold   │
//!                          │  NIFS Folding  │
//!                          │  (IVC)         │
//!                          └────────────────┘
//! ```

use std::marker::PhantomData;

use ark_serialize::CanonicalSerialize;
use ark_std::vec::Vec;
use cyclotomic_rings::{challenge_set::LatticefoldChallengeSet, rings::SuitableRing};
use latticefold::{commitment::AjtaiCommitmentScheme, decomposition_parameters::DecompositionParams};
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use stark_rings_linalg::Matrix;
use thiserror::Error;
use tracing::{debug, info, instrument, warn};

use devirgo::{DistributedGKRProof, FieldElement as DeVirgoField, GKRProof};

use crate::{
    aggregation::{
        AggregatedProof, AggregatedProofMetadata, AggregatedProofVerifier, AggregationFoldStep,
        AggregationRelationKind, AggregationVerificationMode, AggregationVerificationTrace,
        AggregatorConfig, LatticeFoldAggregator,
    },
    proof_format::AggregatedProofBundleSet,
    r1cs_adapter::{AdaptedDeVirgoProof, GKRVerifierStatement, R1CSAdapter, R1CSAdapterConfig},
};

/// Errors that can occur during pipeline execution
#[derive(Error, Debug)]
pub enum PipelineError {
    #[error("R1CS adaptation failed: {0}")]
    AdaptationFailed(String),

    #[error("Folding failed: {0}")]
    FoldingFailed(String),

    #[error("NIFS folding error: {0}")]
    FoldingError(String),

    #[error("Verification failed: {0}")]
    VerificationFailed(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("Pipeline not initialized")]
    NotInitialized,
}

pub type PipelineResult<T> = std::result::Result<T, PipelineError>;

pub(crate) fn sample_ajtai_scheme<R: SuitableRing>(
    kappa: usize,
    width: usize,
    rng: &mut (impl Rng + CryptoRng),
) -> AjtaiCommitmentScheme<R> {
    // The pinned scheme's rand constructor repeats one sample; Matrix::rand draws per cell.
    AjtaiCommitmentScheme::new(Matrix::rand(rng, kappa, width))
}

fn short_relation_fingerprint(fingerprint: &[u8; 32]) -> String {
    fingerprint[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

struct RelationBucket<R: SuitableRing> {
    relation_fingerprint: [u8; 32],
    proofs: Vec<AdaptedDeVirgoProof<R>>,
    total_witness_elements: usize,
    adaptation_time_us: u64,
}

/// Configuration for the aggregation pipeline
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PipelineConfig {
    /// R1CS adapter configuration
    pub adapter_config: R1CSAdapterConfig,

    /// Aggregator configuration
    pub aggregator_config: AggregatorConfig,

    /// Whether to verify proofs during aggregation
    pub verify_intermediate: bool,

    /// Enable parallel processing
    pub parallel: bool,

    /// Batch size for folding (number of proofs to fold at once)
    pub batch_size: usize,

    /// Enable verbose logging
    pub verbose: bool,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            adapter_config: R1CSAdapterConfig::default(),
            aggregator_config: AggregatorConfig::default(),
            verify_intermediate: true,
            parallel: true,
            batch_size: 4,
            verbose: false,
        }
    }
}

/// Statistics about pipeline execution
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PipelineStats {
    /// Number of proofs processed
    pub proofs_processed: usize,

    /// Total witness elements generated
    pub total_witness_elements: usize,

    /// Total constraints in R1CS
    pub total_constraints: usize,

    /// Time spent in adaptation (microseconds)
    pub adaptation_time_us: u64,

    /// Time spent in folding (microseconds)
    pub folding_time_us: u64,

    /// Final proof size estimate (bytes)
    pub proof_size_bytes: usize,
}

/// Input to the aggregation pipeline
#[derive(Clone, Debug)]
pub enum PipelineInput {
    /// A single GKR proof from non-distributed proving
    Single {
        proof: GKRProof,
        public_output: Vec<DeVirgoField>,
    },

    /// A distributed GKR proof from multi-machine proving
    Distributed {
        proof: DistributedGKRProof,
        public_output: Vec<DeVirgoField>,
    },

    /// Multiple GKR proofs to be batch-aggregated
    Batch {
        proofs: Vec<GKRProof>,
        public_outputs: Vec<Vec<DeVirgoField>>,
    },
}

/// Output from the aggregation pipeline
#[derive(Clone)]
pub struct PipelineOutput<R: SuitableRing> {
    /// The final aggregated proof
    pub aggregated_proof: AggregatedProof<R>,

    /// Statistics about the aggregation
    pub stats: PipelineStats,

    /// Public inputs (for verification)
    pub public_inputs: Vec<R>,
}

/// Main aggregation pipeline
///
/// This struct orchestrates the complete Layer 1 → Layer 2 flow:
/// 1. Accepts GKR proofs from deVirgo (Layer 1)
/// 2. Converts them to R1CS using the adapter
/// 3. Folds them using LatticeFold (Layer 2)
/// 4. Produces a single PQ-secure aggregated proof
///
/// # Type Parameters
///
/// - `R`: The cyclotomic ring for LatticeFold (e.g., `GoldilocksRingNTT`)
/// - `DP`: Decomposition parameters for the folding scheme
/// - `CS`: Challenge set for Fiat-Shamir
///
/// # Example
///
/// ```ignore
/// use folding::pipeline::{AggregationPipeline, PipelineConfig, PipelineInput};
/// use folding::aggregation::DefaultDecompositionParams;
/// use cyclotomic_rings::rings::{GoldilocksRingNTT, GoldilocksChallengeSet};
///
/// // Create pipeline
/// let config = PipelineConfig::default();
/// let mut pipeline = AggregationPipeline::<
///     GoldilocksRingNTT,
///     DefaultDecompositionParams,
///     GoldilocksChallengeSet,
/// >::new(config);
///
/// // Aggregate a GKR proof
/// let input = PipelineInput::Single {
///     proof: gkr_proof,
///     public_output: vec![output],
/// };
///
/// let output = pipeline.aggregate(input)?;
/// println!("Aggregated {} proofs", output.stats.proofs_processed);
/// ```
pub struct AggregationPipeline<R, DP, CS>
where
    R: SuitableRing,
    DP: DecompositionParams,
    CS: LatticefoldChallengeSet<R>,
{
    config: PipelineConfig,
    adapter: R1CSAdapter<R>,
    aggregator: LatticeFoldAggregator<R, DP, CS>,
    stats: PipelineStats,
    initialized: bool,
    _cs: PhantomData<CS>,
}

impl<R, DP, CS> AggregationPipeline<R, DP, CS>
where
    R: SuitableRing + Clone + CanonicalSerialize,
    DP: DecompositionParams,
    CS: LatticefoldChallengeSet<R> + Clone,
{
    /// Create a new aggregation pipeline with the given configuration
    pub fn new(config: PipelineConfig) -> Self {
        let adapter = R1CSAdapter::new(config.adapter_config.clone());
        let aggregator = LatticeFoldAggregator::new(config.aggregator_config.clone());

        Self {
            config,
            adapter,
            aggregator,
            stats: PipelineStats::default(),
            initialized: true,
            _cs: PhantomData,
        }
    }

    /// Create with default configuration
    pub fn with_defaults() -> Self {
        Self::new(PipelineConfig::default())
    }

    /// Get the current configuration
    pub fn config(&self) -> &PipelineConfig {
        &self.config
    }

    /// Get current statistics
    pub fn stats(&self) -> &PipelineStats {
        &self.stats
    }

    /// Reset statistics
    pub fn reset_stats(&mut self) {
        self.stats = PipelineStats::default();
    }

    /// Process a single GKR proof through the pipeline
    ///
    /// This is the main entry point for aggregation.
    #[instrument(skip(self, input), fields(input_type = %input_type_name(&input)))]
    pub fn aggregate(&mut self, input: PipelineInput) -> PipelineResult<PipelineOutput<R>> {
        if !self.initialized {
            return Err(PipelineError::NotInitialized);
        }

        info!("Starting aggregation pipeline");

        let start = std::time::Instant::now();

        // Step 1: Convert to R1CS
        let adapted_proofs = self.adapt_input(input)?;
        let adaptation_time = start.elapsed();
        self.stats.adaptation_time_us = adaptation_time.as_micros() as u64;

        debug!(
            "Adaptation completed in {:?}, produced {} adapted proofs",
            adaptation_time,
            adapted_proofs.len()
        );

        // Step 2: Fold the adapted proofs
        let fold_start = std::time::Instant::now();
        let (aggregated, public_inputs) =
            self.fold_proofs(adapted_proofs, AggregationRelationKind::DummyWitnessShaped)?;
        let folding_time = fold_start.elapsed();
        self.stats.folding_time_us = folding_time.as_micros() as u64;

        debug!("Folding completed in {:?}", folding_time);

        // Build output
        let output = PipelineOutput {
            aggregated_proof: aggregated,
            stats: self.stats.clone(),
            public_inputs,
        };

        info!(
            "Pipeline completed: {} proofs aggregated in {:?}",
            self.stats.proofs_processed,
            start.elapsed()
        );

        Ok(output)
    }

    /// Aggregate a single Layer 1 proof through the bounded statement-aware
    /// `SumcheckConsistency` relation.
    ///
    /// This path is intentionally non-production: it preserves the real Layer 1
    /// statement and transcript bindings for internal Layer 2 experiments while
    /// the exact recursive verifier relation remains incomplete.
    pub fn aggregate_statement_bound_single(
        &mut self,
        proof: GKRProof,
        statement: GKRVerifierStatement,
        public_output: Vec<DeVirgoField>,
    ) -> PipelineResult<PipelineOutput<R>> {
        if !self.initialized {
            return Err(PipelineError::NotInitialized);
        }

        let start = std::time::Instant::now();
        let adapted = self
            .adapter
            .convert_gkr_proof_sumcheck_consistency_with_statement(
                &proof,
                &statement,
                &public_output,
            )
            .map_err(|e| PipelineError::AdaptationFailed(e.to_string()))?;
        let adaptation_time = start.elapsed();
        self.stats.proofs_processed = 1;
        self.stats.total_witness_elements = adapted.witness.len();
        self.stats.adaptation_time_us = adaptation_time.as_micros() as u64;

        let fold_start = std::time::Instant::now();
        let (aggregated, public_inputs) = self.fold_proofs(
            vec![adapted],
            AggregationRelationKind::BoundedVerifierRelation,
        )?;
        let folding_time = fold_start.elapsed();
        self.stats.folding_time_us = folding_time.as_micros() as u64;

        Ok(PipelineOutput {
            aggregated_proof: aggregated,
            stats: self.stats.clone(),
            public_inputs,
        })
    }

    /// Aggregate a single Layer 1 proof through the currently supported exact
    /// public-verifier subset.
    ///
    /// This path is production-facing only for the same supported gate subset
    /// already enforced by `devirgo::GKRVerifier`, including multi-output
    /// output layers.
    pub fn aggregate_statement_exact_single(
        &mut self,
        proof: GKRProof,
        statement: GKRVerifierStatement,
        public_output: Vec<DeVirgoField>,
    ) -> PipelineResult<PipelineOutput<R>> {
        if !self.initialized {
            return Err(PipelineError::NotInitialized);
        }

        let start = std::time::Instant::now();
        let adapted = self
            .adapter
            .convert_gkr_proof_production_with_statement(&proof, &statement, &public_output)
            .map_err(|e| PipelineError::AdaptationFailed(e.to_string()))?;
        let adaptation_time = start.elapsed();
        self.stats.proofs_processed = 1;
        self.stats.total_witness_elements = adapted.witness.len();
        self.stats.adaptation_time_us = adaptation_time.as_micros() as u64;

        let fold_start = std::time::Instant::now();
        let (aggregated, public_inputs) =
            self.fold_proofs(vec![adapted], AggregationRelationKind::RealVerifierRelation)?;
        let folding_time = fold_start.elapsed();
        self.stats.folding_time_us = folding_time.as_micros() as u64;

        Ok(PipelineOutput {
            aggregated_proof: aggregated,
            stats: self.stats.clone(),
            public_inputs,
        })
    }

    /// Aggregate a single exact Layer 1 proof while appending an exact
    /// public-input suffix that is constrained inside the verifier relation.
    pub fn aggregate_statement_exact_single_with_public_input_suffix(
        &mut self,
        proof: GKRProof,
        statement: GKRVerifierStatement,
        public_output: Vec<DeVirgoField>,
        public_input_suffix: Vec<R>,
    ) -> PipelineResult<PipelineOutput<R>> {
        if !self.initialized {
            return Err(PipelineError::NotInitialized);
        }

        let start = std::time::Instant::now();
        let adapted = self
            .adapter
            .convert_gkr_proof_production_with_statement_and_public_input_suffix(
                &proof,
                &statement,
                &public_output,
                public_input_suffix,
            )
            .map_err(|e| PipelineError::AdaptationFailed(e.to_string()))?;
        let adaptation_time = start.elapsed();
        self.stats.proofs_processed = 1;
        self.stats.total_witness_elements = adapted.witness.len();
        self.stats.adaptation_time_us = adaptation_time.as_micros() as u64;

        let fold_start = std::time::Instant::now();
        let (aggregated, public_inputs) =
            self.fold_proofs(vec![adapted], AggregationRelationKind::RealVerifierRelation)?;
        let folding_time = fold_start.elapsed();
        self.stats.folding_time_us = folding_time.as_micros() as u64;

        Ok(PipelineOutput {
            aggregated_proof: aggregated,
            stats: self.stats.clone(),
            public_inputs,
        })
    }

    /// Aggregate multiple Layer 1 proofs through the currently supported exact
    /// public-verifier subset.
    ///
    /// This path is production-facing only when every proof synthesizes the
    /// same exact verifier relation, which today means the same supported
    /// statement/transcript-bound R1CS.
    pub fn aggregate_statement_exact_batch(
        &mut self,
        proofs: Vec<GKRProof>,
        statements: Vec<GKRVerifierStatement>,
        public_outputs: Vec<Vec<DeVirgoField>>,
    ) -> PipelineResult<PipelineOutput<R>> {
        if !self.initialized {
            return Err(PipelineError::NotInitialized);
        }

        if proofs.is_empty() {
            return Err(PipelineError::InvalidInput(
                "Cannot aggregate an empty exact statement batch".into(),
            ));
        }

        if proofs.len() != statements.len() || proofs.len() != public_outputs.len() {
            return Err(PipelineError::InvalidInput(format!(
                "Mismatched exact statement batch dimensions: proofs={}, statements={}, outputs={}",
                proofs.len(),
                statements.len(),
                public_outputs.len()
            )));
        }

        let start = std::time::Instant::now();
        let mut adapted = Vec::with_capacity(proofs.len());
        let mut total_witness = 0usize;

        for ((proof, statement), public_output) in proofs
            .iter()
            .zip(statements.iter())
            .zip(public_outputs.iter())
        {
            let adapted_proof = self
                .adapter
                .convert_gkr_proof_production_with_statement(proof, statement, public_output)
                .map_err(|e| PipelineError::AdaptationFailed(e.to_string()))?;
            total_witness += adapted_proof.witness.len();
            adapted.push(adapted_proof);
        }

        let adaptation_time = start.elapsed();
        self.stats.proofs_processed = proofs.len();
        self.stats.total_witness_elements = total_witness;
        self.stats.adaptation_time_us = adaptation_time.as_micros() as u64;

        let fold_start = std::time::Instant::now();
        let (aggregated, public_inputs) =
            self.fold_proofs(adapted, AggregationRelationKind::RealVerifierRelation)?;
        let folding_time = fold_start.elapsed();
        self.stats.folding_time_us = folding_time.as_micros() as u64;

        Ok(PipelineOutput {
            aggregated_proof: aggregated,
            stats: self.stats.clone(),
            public_inputs,
        })
    }

    /// Aggregate multiple Layer 1 proofs through the currently supported exact
    /// public-verifier subset, automatically partitioning the batch by
    /// synthesized verifier relation fingerprint.
    ///
    /// This keeps heterogeneous exact batches fail-safe while avoiding the
    /// need for callers to pre-bucket proofs manually. Each returned output is
    /// still folded only from proofs that synthesize the same exact relation.
    pub fn aggregate_statement_exact_batch_partitioned(
        &mut self,
        proofs: Vec<GKRProof>,
        statements: Vec<GKRVerifierStatement>,
        public_outputs: Vec<Vec<DeVirgoField>>,
    ) -> PipelineResult<Vec<PipelineOutput<R>>> {
        if !self.initialized {
            return Err(PipelineError::NotInitialized);
        }

        if proofs.is_empty() {
            return Err(PipelineError::InvalidInput(
                "Cannot aggregate an empty exact statement batch".into(),
            ));
        }

        if proofs.len() != statements.len() || proofs.len() != public_outputs.len() {
            return Err(PipelineError::InvalidInput(format!(
                "Mismatched exact statement batch dimensions: proofs={}, statements={}, outputs={}",
                proofs.len(),
                statements.len(),
                public_outputs.len()
            )));
        }

        let mut buckets: Vec<RelationBucket<R>> = Vec::new();

        for ((proof, statement), public_output) in proofs
            .iter()
            .zip(statements.iter())
            .zip(public_outputs.iter())
        {
            let adaptation_start = std::time::Instant::now();
            let adapted = self
                .adapter
                .convert_gkr_proof_production_with_statement(proof, statement, public_output)
                .map_err(|e| PipelineError::AdaptationFailed(e.to_string()))?;
            let adaptation_time_us = adaptation_start.elapsed().as_micros() as u64;
            let witness_len = adapted.witness.len();

            if let Some(bucket) = buckets
                .iter_mut()
                .find(|bucket| bucket.relation_fingerprint == adapted.relation_fingerprint)
            {
                bucket.total_witness_elements += witness_len;
                bucket.adaptation_time_us += adaptation_time_us;
                bucket.proofs.push(adapted);
            } else {
                buckets.push(RelationBucket {
                    relation_fingerprint: adapted.relation_fingerprint,
                    proofs: vec![adapted],
                    total_witness_elements: witness_len,
                    adaptation_time_us,
                });
            }
        }

        let mut outputs = Vec::with_capacity(buckets.len());
        for bucket in buckets {
            self.stats.proofs_processed = bucket.proofs.len();
            self.stats.total_witness_elements = bucket.total_witness_elements;
            self.stats.adaptation_time_us = bucket.adaptation_time_us;

            let fold_start = std::time::Instant::now();
            let (aggregated, public_inputs) =
                self.fold_proofs(bucket.proofs, AggregationRelationKind::RealVerifierRelation)?;
            self.stats.folding_time_us = fold_start.elapsed().as_micros() as u64;

            outputs.push(PipelineOutput {
                aggregated_proof: aggregated,
                stats: self.stats.clone(),
                public_inputs,
            });
        }

        Ok(outputs)
    }

    /// Aggregate multiple Layer 1 proofs through the bounded statement-aware
    /// `SumcheckConsistency` relation.
    ///
    /// This path remains non-production. It is only valid when every adapted
    /// proof synthesizes the same verifier relation, which today means the same
    /// bounded statement-and-transcript-bound R1CS shape.
    pub fn aggregate_statement_bound_batch(
        &mut self,
        proofs: Vec<GKRProof>,
        statements: Vec<GKRVerifierStatement>,
        public_outputs: Vec<Vec<DeVirgoField>>,
    ) -> PipelineResult<PipelineOutput<R>> {
        if !self.initialized {
            return Err(PipelineError::NotInitialized);
        }

        if proofs.is_empty() {
            return Err(PipelineError::InvalidInput(
                "Cannot aggregate an empty statement-bound batch".into(),
            ));
        }

        if proofs.len() != statements.len() || proofs.len() != public_outputs.len() {
            return Err(PipelineError::InvalidInput(format!(
                "Mismatched statement-bound batch dimensions: proofs={}, statements={}, outputs={}",
                proofs.len(),
                statements.len(),
                public_outputs.len()
            )));
        }

        let start = std::time::Instant::now();
        let mut adapted = Vec::with_capacity(proofs.len());
        let mut total_witness = 0usize;

        for ((proof, statement), public_output) in proofs
            .iter()
            .zip(statements.iter())
            .zip(public_outputs.iter())
        {
            let adapted_proof = self
                .adapter
                .convert_gkr_proof_sumcheck_consistency_with_statement(
                    proof,
                    statement,
                    public_output,
                )
                .map_err(|e| PipelineError::AdaptationFailed(e.to_string()))?;
            total_witness += adapted_proof.witness.len();
            adapted.push(adapted_proof);
        }

        let adaptation_time = start.elapsed();
        self.stats.proofs_processed = proofs.len();
        self.stats.total_witness_elements = total_witness;
        self.stats.adaptation_time_us = adaptation_time.as_micros() as u64;

        let fold_start = std::time::Instant::now();
        let (aggregated, public_inputs) =
            self.fold_proofs(adapted, AggregationRelationKind::BoundedVerifierRelation)?;
        let folding_time = fold_start.elapsed();
        self.stats.folding_time_us = folding_time.as_micros() as u64;

        Ok(PipelineOutput {
            aggregated_proof: aggregated,
            stats: self.stats.clone(),
            public_inputs,
        })
    }

    /// Aggregate multiple Layer 1 proofs through the bounded
    /// `SumcheckConsistency` relation, automatically partitioning by
    /// synthesized relation fingerprint.
    ///
    /// This keeps heterogeneous bounded batches non-panicking and avoids
    /// requiring callers to pre-bucket by relation shape/domain manually.
    /// Returned outputs remain non-production and public verification still
    /// fails closed for bounded relations.
    pub fn aggregate_statement_bound_batch_partitioned(
        &mut self,
        proofs: Vec<GKRProof>,
        statements: Vec<GKRVerifierStatement>,
        public_outputs: Vec<Vec<DeVirgoField>>,
    ) -> PipelineResult<Vec<PipelineOutput<R>>> {
        if !self.initialized {
            return Err(PipelineError::NotInitialized);
        }

        if proofs.is_empty() {
            return Err(PipelineError::InvalidInput(
                "Cannot aggregate an empty statement-bound batch".into(),
            ));
        }

        if proofs.len() != statements.len() || proofs.len() != public_outputs.len() {
            return Err(PipelineError::InvalidInput(format!(
                "Mismatched statement-bound batch dimensions: proofs={}, statements={}, outputs={}",
                proofs.len(),
                statements.len(),
                public_outputs.len()
            )));
        }

        let mut buckets: Vec<RelationBucket<R>> = Vec::new();

        for ((proof, statement), public_output) in proofs
            .iter()
            .zip(statements.iter())
            .zip(public_outputs.iter())
        {
            let adaptation_start = std::time::Instant::now();
            let adapted = self
                .adapter
                .convert_gkr_proof_sumcheck_consistency_with_statement(
                    proof,
                    statement,
                    public_output,
                )
                .map_err(|e| PipelineError::AdaptationFailed(e.to_string()))?;
            let adaptation_time_us = adaptation_start.elapsed().as_micros() as u64;
            let witness_len = adapted.witness.len();

            if let Some(bucket) = buckets
                .iter_mut()
                .find(|bucket| bucket.relation_fingerprint == adapted.relation_fingerprint)
            {
                bucket.total_witness_elements += witness_len;
                bucket.adaptation_time_us += adaptation_time_us;
                bucket.proofs.push(adapted);
            } else {
                buckets.push(RelationBucket {
                    relation_fingerprint: adapted.relation_fingerprint,
                    proofs: vec![adapted],
                    total_witness_elements: witness_len,
                    adaptation_time_us,
                });
            }
        }

        let mut outputs = Vec::with_capacity(buckets.len());
        for bucket in buckets {
            self.stats.proofs_processed = bucket.proofs.len();
            self.stats.total_witness_elements = bucket.total_witness_elements;
            self.stats.adaptation_time_us = bucket.adaptation_time_us;

            let fold_start = std::time::Instant::now();
            let (aggregated, public_inputs) = self.fold_proofs(
                bucket.proofs,
                AggregationRelationKind::BoundedVerifierRelation,
            )?;
            self.stats.folding_time_us = fold_start.elapsed().as_micros() as u64;

            outputs.push(PipelineOutput {
                aggregated_proof: aggregated,
                stats: self.stats.clone(),
                public_inputs,
            });
        }

        Ok(outputs)
    }

    /// Aggregate a heterogeneous exact statement batch into verifier-side bundle
    /// partitions.
    ///
    /// This is the M10 universal-relation bridge API: callers may submit mixed
    /// statement shapes, and the pipeline partitions them by synthesized exact
    /// verifier relation fingerprint before folding. Until recursive universal
    /// verifier semantics are implemented, the returned `AggregatedProofBundleSet`
    /// is an explicit set of per-relation partitions rather than a single
    /// cross-relation recursive proof.
    pub fn aggregate_statement_exact_batch_universal(
        &mut self,
        proofs: Vec<GKRProof>,
        statements: Vec<GKRVerifierStatement>,
        public_outputs: Vec<Vec<DeVirgoField>>,
    ) -> PipelineResult<AggregatedProofBundleSet> {
        let outputs =
            self.aggregate_statement_exact_batch_partitioned(proofs, statements, public_outputs)?;
        AggregatedProofBundleSet::from_outputs(&outputs)
            .map_err(|e| PipelineError::SerializationError(e.to_string()))
    }

    /// Aggregate a heterogeneous bounded statement batch into verifier-side
    /// bundle partitions.
    ///
    /// This mirrors the exact universal bridge API for the current bounded
    /// `SumcheckConsistency` relation. It is intentionally non-production:
    /// public verification for bounded bundles still fails closed, but callers
    /// can already receive a canonical `AggregatedProofBundleSet` instead of
    /// manually handling partitioned pipeline outputs.
    pub fn aggregate_statement_bound_batch_universal(
        &mut self,
        proofs: Vec<GKRProof>,
        statements: Vec<GKRVerifierStatement>,
        public_outputs: Vec<Vec<DeVirgoField>>,
    ) -> PipelineResult<AggregatedProofBundleSet> {
        let outputs =
            self.aggregate_statement_bound_batch_partitioned(proofs, statements, public_outputs)?;
        AggregatedProofBundleSet::from_outputs(&outputs)
            .map_err(|e| PipelineError::SerializationError(e.to_string()))
    }

    /// Adapt input proofs to R1CS format
    fn adapt_input(&mut self, input: PipelineInput) -> PipelineResult<Vec<AdaptedDeVirgoProof<R>>> {
        match input {
            PipelineInput::Single {
                proof,
                public_output,
            } => {
                let adapted = self
                    .adapter
                    .convert_gkr_proof(&proof, &public_output)
                    .map_err(|e| PipelineError::AdaptationFailed(e.to_string()))?;

                self.stats.proofs_processed = 1;
                self.stats.total_witness_elements = adapted.witness.len();

                Ok(vec![adapted])
            }

            PipelineInput::Distributed {
                proof,
                public_output,
            } => {
                let adapted = self
                    .adapter
                    .convert_distributed_proof(&proof, &public_output)
                    .map_err(|e| PipelineError::AdaptationFailed(e.to_string()))?;

                self.stats.proofs_processed = 1;
                self.stats.total_witness_elements = adapted.witness.len();

                Ok(vec![adapted])
            }

            PipelineInput::Batch {
                proofs,
                public_outputs,
            } => {
                if proofs.len() != public_outputs.len() {
                    return Err(PipelineError::InvalidInput(format!(
                        "Mismatched proofs ({}) and outputs ({})",
                        proofs.len(),
                        public_outputs.len()
                    )));
                }

                let mut adapted = Vec::with_capacity(proofs.len());
                let mut total_witness = 0;

                for (proof, output) in proofs.iter().zip(public_outputs.iter()) {
                    let a = self
                        .adapter
                        .convert_gkr_proof(proof, output)
                        .map_err(|e| PipelineError::AdaptationFailed(e.to_string()))?;
                    total_witness += a.witness.len();
                    adapted.push(a);
                }

                self.stats.proofs_processed = proofs.len();
                self.stats.total_witness_elements = total_witness;

                Ok(adapted)
            }
        }
    }

    /// Build CCS from an adapted proof's R1CS using LatticeFold's `CCS::from_r1cs_padded`.
    ///
    /// This properly converts the R1CS (A*z ∘ B*z = C*z) into a CCS (M0*z ∘ M1*z - M2*z = 0)
    /// with padding to satisfy the LatticeFold size constraint: m >= (n - l - 1) * L.
    fn build_ccs_from_r1cs(
        &self,
        proof: &AdaptedDeVirgoProof<R>,
        ccs_witness_len: usize,
    ) -> PipelineResult<latticefold::arith::CCS<R>> {
        use latticefold::arith::CCS;

        let r1cs = proof.r1cs.clone();

        // LatticeFold expects W to be the original CCS witness length.
        // Padding to satisfy the decomposition shape happens internally.
        let ccs = CCS::from_r1cs_padded(r1cs, ccs_witness_len, DP::L);

        debug!(
            "Built CCS from R1CS: m={}, n={}, l={}, t={}, q={}, d={}, s={}",
            ccs.m, ccs.n, ccs.l, ccs.t, ccs.q, ccs.d, ccs.s
        );

        Ok(ccs)
    }

    /// Fold adapted proofs using LatticeFold's NIFSProver
    ///
    /// This performs real NIFS folding:
    /// 1. Convert R1CS to CCS
    /// 2. Create Ajtai commitment scheme
    /// 3. Initialize accumulator via LFLinearizationProver
    /// 4. Fold each subsequent proof via NIFSProver::prove()
    fn fold_proofs(
        &mut self,
        proofs: Vec<AdaptedDeVirgoProof<R>>,
        relation_kind: AggregationRelationKind,
    ) -> PipelineResult<(AggregatedProof<R>, Vec<R>)> {
        use latticefold::arith::{Witness, CCCS, CCS, LCCCS};
        use latticefold::nifs::{
            linearization::{
                LFLinearizationProver, LFLinearizationVerifier, LinearizationProver,
                LinearizationVerifier,
            },
            LFProof, NIFSProver,
        };
        use latticefold::transcript::poseidon::PoseidonTranscript;
        use tracing::{debug, info};

        if proofs.is_empty() {
            return Err(PipelineError::InvalidInput(
                "Cannot fold empty proof list".to_string(),
            ));
        }

        if proofs.len() > 1 {
            let common_r1cs = &proofs[0].r1cs;
            let expected_fingerprint = proofs[0].relation_fingerprint;
            if let Some((idx, proof)) = proofs
                .iter()
                .enumerate()
                .skip(1)
                .find(|(_, proof)| proof.r1cs != *common_r1cs)
            {
                return Err(PipelineError::FoldingError(
                    format!(
                        "adapted proofs do not share a common r1cs relation; multi-proof folding currently requires identical synthesized verifier relations (expected fingerprint {}, got {} at proof index {})",
                        short_relation_fingerprint(&expected_fingerprint),
                        short_relation_fingerprint(&proof.relation_fingerprint),
                        idx
                    ),
                ));
            }
        }

        info!("Starting NIFS folding for {} proofs", proofs.len());

        // Step 1: Create first Witness to determine padded dimensions
        let first_w_ccs = proofs[0].witness.clone();
        let first_witness = Witness::<R>::from_w_ccs::<DP>(first_w_ccs);

        // Step 2: Build CCS from R1CS using the original CCS witness length.
        let ccs_witness_len = first_witness.w_ccs.len();
        let ccs = self.build_ccs_from_r1cs(&proofs[0], ccs_witness_len)?;

        // Step 3: Create commitment scheme
        // Ajtai matrix width must match the decomposed witness length.
        let ajtai_width = first_witness.f.len();
        let kappa = self.config.aggregator_config.kappa.max(4);
        let scheme = sample_ajtai_scheme::<R>(kappa, ajtai_width, &mut rand::thread_rng());
        debug!(
            "Ajtai commitment scheme: kappa={}, width={}",
            kappa, ajtai_width
        );

        // Step 4: Create CCCS from first proof
        let first_cm = first_witness
            .commit::<DP>(&scheme)
            .map_err(|e| PipelineError::FoldingError(format!("Commitment failed: {}", e)))?;

        let first_cccs = CCCS {
            cm: first_cm,
            x_ccs: proofs[0].public_inputs.clone(),
        };

        // For single proof, use real linearization verification on the
        // supported single-proof relations. Dummy witness-shaped proofs still
        // fall back structurally when linearization fails; bounded verifier
        // relations must pass the self-check to be exported.
        if proofs.len() == 1 {
            let mut transcript = PoseidonTranscript::<R, CS>::default();
            match LFLinearizationProver::<R, PoseidonTranscript<R, CS>>::prove(
                &first_cccs,
                &first_witness,
                &mut transcript,
                &ccs,
            ) {
                Ok((acc_lcccs, lin_proof)) => {
                    if relation_kind != AggregationRelationKind::DummyWitnessShaped {
                        let mut verifier_transcript = PoseidonTranscript::<R, CS>::default();
                        let replayed_accumulator =
                            LFLinearizationVerifier::<R, PoseidonTranscript<R, CS>>::verify(
                                &first_cccs,
                                &lin_proof,
                                &mut verifier_transcript,
                                &ccs,
                            )
                            .map_err(|e| {
                                PipelineError::VerificationFailed(format!(
                                    "single-proof linearization self-check failed for relation {:?}: {:?}",
                                    relation_kind, e
                                ))
                            })?;

                        if replayed_accumulator != acc_lcccs {
                            return Err(PipelineError::VerificationFailed(format!(
                                "single-proof linearization self-check produced a different accumulator for relation {:?}",
                                relation_kind
                            )));
                        }
                    }

                    let verification_trace = AggregationVerificationTrace {
                        ccs,
                        initial_cccs: first_cccs,
                        initial_linearization_proof: lin_proof,
                        fold_steps: Vec::new(),
                    };
                    let public_inputs = proofs[0].public_inputs.clone();
                    let metadata = AggregatedProofMetadata::new_bound(
                        relation_kind,
                        AggregationVerificationMode::SingleLinearized,
                        &public_inputs,
                        Some(&verification_trace),
                        1,
                    )
                    .map_err(|e| PipelineError::SerializationError(e.to_string()))?;
                    let aggregated = AggregatedProof {
                        accumulated: Some(acc_lcccs),
                        witness: Some(first_witness),
                        lf_proof: None,
                        metadata,
                        num_proofs_aggregated: 1,
                        verification_trace: Some(verification_trace),
                        is_placeholder: false,
                    };
                    return Ok((aggregated, public_inputs));
                }
                Err(error) if relation_kind == AggregationRelationKind::DummyWitnessShaped => {
                    debug!(
                        "Single proof - falling back to structural verification path after linearization failure: {:?}",
                        error
                    );
                }
                Err(error) => {
                    return Err(PipelineError::FoldingError(format!(
                        "Linearization failed for relation {:?}: {:?}",
                        relation_kind, error
                    )));
                }
            }

            debug!("Single proof - falling back to structural verification path");
            let public_inputs = proofs[0].public_inputs.clone();
            let metadata = AggregatedProofMetadata::new_bound(
                relation_kind,
                AggregationVerificationMode::SingleStructural,
                &public_inputs,
                None,
                1,
            )
            .map_err(|e| PipelineError::SerializationError(e.to_string()))?;
            let aggregated = AggregatedProof {
                accumulated: None,
                witness: Some(first_witness),
                lf_proof: None,
                metadata,
                num_proofs_aggregated: 1,
                verification_trace: None,
                is_placeholder: false,
            };
            return Ok((aggregated, public_inputs));
        }

        // Step 4: Linearize the first CCCS into an LCCCS (accumulator)
        info!("Linearizing first CCCS into LCCCS accumulator");
        let mut transcript = PoseidonTranscript::<R, CS>::default();
        let (mut acc_lcccs, _lin_proof) =
            LFLinearizationProver::<R, PoseidonTranscript<R, CS>>::prove(
                &first_cccs,
                &first_witness,
                &mut transcript,
                &ccs,
            )
            .map_err(|e| PipelineError::FoldingError(format!("Linearization failed: {:?}", e)))?;
        debug!(
            "LCCCS created: r={} dims, v={} dims",
            acc_lcccs.r.len(),
            acc_lcccs.v.len()
        );

        let record_trace = self.config.verify_intermediate;
        let mut verification_trace = if record_trace {
            Some(AggregationVerificationTrace {
                ccs: ccs.clone(),
                initial_cccs: first_cccs.clone(),
                initial_linearization_proof: _lin_proof,
                fold_steps: Vec::with_capacity(proofs.len() - 1),
            })
        } else {
            None
        };

        let mut acc_witness = first_witness;
        let mut accumulated_public = proofs[0].public_inputs.clone();
        let mut last_proof: Option<LFProof<R>> = None;

        // Step 5: Fold each subsequent proof using NIFSProver::prove()
        info!("Folding {} subsequent proofs...", proofs.len() - 1);
        for (idx, adapted) in proofs.iter().enumerate().skip(1) {
            debug!("Folding proof {}/{}...", idx + 1, proofs.len());

            // Create witness and CCCS for this proof
            let w_i = Witness::<R>::from_w_ccs::<DP>(adapted.witness.clone());
            let cm_i = w_i
                .commit::<DP>(&scheme)
                .map_err(|e| PipelineError::FoldingError(format!("Commitment failed: {}", e)))?;
            let cccs_i = CCCS {
                cm: cm_i,
                x_ccs: adapted.public_inputs.clone(),
            };

            // Perform NIFS folding
            let mut prover_transcript = PoseidonTranscript::<R, CS>::default();
            let (new_lcccs, new_witness, lf_proof) =
                NIFSProver::<R, DP, PoseidonTranscript<R, CS>>::prove(
                    &acc_lcccs,
                    &acc_witness,
                    &cccs_i,
                    &w_i,
                    &mut prover_transcript,
                    &ccs,
                    &scheme,
                )
                .map_err(|e| {
                    PipelineError::FoldingError(format!("NIFSProver::prove failed: {:?}", e))
                })?;

            if let Some(ref mut trace) = verification_trace {
                trace.fold_steps.push(AggregationFoldStep {
                    incoming_cccs: cccs_i.clone(),
                    proof: lf_proof.clone(),
                });
            }
            acc_lcccs = new_lcccs;
            acc_witness = new_witness;
            last_proof = Some(lf_proof);

            accumulated_public.extend(adapted.public_inputs.clone());
            debug!("Proof {} folded successfully", idx + 1);
        }

        info!(
            "NIFS folding complete: {} proofs -> 1 aggregated proof",
            proofs.len()
        );

        let (verification_mode, trace_ref) = if let Some(ref trace) = verification_trace {
            (AggregationVerificationMode::FoldTrace, Some(trace))
        } else {
            (AggregationVerificationMode::Placeholder, None)
        };

        let metadata = AggregatedProofMetadata::new_bound(
            relation_kind,
            verification_mode,
            &accumulated_public,
            trace_ref,
            proofs.len(),
        )
        .map_err(|e| PipelineError::SerializationError(e.to_string()))?;
        let aggregated = AggregatedProof {
            accumulated: Some(acc_lcccs),
            witness: Some(acc_witness),
            lf_proof: last_proof,
            metadata,
            num_proofs_aggregated: proofs.len(),
            verification_trace,
            is_placeholder: false,
        };

        Ok((aggregated, accumulated_public))
    }

    fn metadata_matches_output(
        &self,
        proof: &AggregatedProof<R>,
        public_inputs: &[R],
    ) -> PipelineResult<bool> {
        Ok(proof
            .metadata
            .validate_against(
                proof.num_proofs_aggregated,
                public_inputs,
                proof.verification_trace.as_ref(),
            )
            .is_ok())
    }

    /// Internal verification path used while Layer 2 still folds a dummy-backed
    /// verifier relation. This replays the real LatticeFold verifier where a
    /// cryptographic trace exists and fails closed for structural-only outputs.
    pub fn verify_cryptographic(&self, output: &PipelineOutput<R>) -> PipelineResult<bool> {
        info!(
            "Internally verifying aggregated proof ({} proofs folded, mode {:?}, relation {:?})",
            output.aggregated_proof.num_proofs_aggregated,
            output.aggregated_proof.metadata.verification_mode,
            output.aggregated_proof.metadata.relation_kind,
        );

        if output.aggregated_proof.is_placeholder {
            warn!("Rejecting placeholder aggregated proof");
            return Ok(false);
        }

        if !self.metadata_matches_output(&output.aggregated_proof, &output.public_inputs)? {
            return Ok(false);
        }

        match output.aggregated_proof.metadata.verification_mode {
            AggregationVerificationMode::Placeholder
            | AggregationVerificationMode::SingleStructural => Ok(false),
            AggregationVerificationMode::SingleLinearized => {
                let trace = match output.aggregated_proof.verification_trace.as_ref() {
                    Some(trace) => trace,
                    None => return Ok(false),
                };

                if output.aggregated_proof.num_proofs_aggregated != 1
                    || trace.flattened_public_inputs() != output.public_inputs
                {
                    return Ok(false);
                }

                let verifier = AggregatedProofVerifier::<R, DP, CS>::new();
                match verifier.verify(&output.aggregated_proof) {
                    Ok(valid) => Ok(valid),
                    Err(_) => Ok(false),
                }
            }
            AggregationVerificationMode::FoldTrace => {
                let lcccs = match output.aggregated_proof.accumulated.as_ref() {
                    Some(lcccs) => lcccs,
                    None => return Ok(false),
                };

                if lcccs.cm.is_empty() || output.public_inputs.is_empty() {
                    return Ok(false);
                }

                let trace = match output.aggregated_proof.verification_trace.as_ref() {
                    Some(trace) => trace,
                    None => return Ok(false),
                };

                if trace.flattened_public_inputs() != output.public_inputs {
                    return Ok(false);
                }

                let verifier = AggregatedProofVerifier::<R, DP, CS>::new();
                let cryptographic_valid = match verifier.verify(&output.aggregated_proof) {
                    Ok(valid) => valid,
                    Err(_) => return Ok(false),
                };

                if !cryptographic_valid {
                    return Ok(false);
                }

                debug!("LCCCS commitment: {} elements", lcccs.cm.len());
                Ok(true)
            }
        }
    }

    /// Verify the final aggregated proof
    ///
    /// Public verification stays fail-closed until Layer 2 folds a real
    /// verifier relation instead of the current dummy witness-shaped adapter.
    pub fn verify(&self, output: &PipelineOutput<R>) -> PipelineResult<bool> {
        info!(
            "Public verification request for aggregated proof ({} proofs folded, relation {:?})",
            output.aggregated_proof.num_proofs_aggregated,
            output.aggregated_proof.metadata.relation_kind,
        );

        if !output.aggregated_proof.metadata.is_publicly_verifiable() {
            warn!(
                "Rejecting public verification for non-production Layer 2 relation: {:?}",
                output.aggregated_proof.metadata.relation_kind
            );
            return Ok(false);
        }

        self.verify_cryptographic(output)
    }
}

/// Helper function to get input type name for logging
fn input_type_name(input: &PipelineInput) -> &'static str {
    match input {
        PipelineInput::Single { .. } => "Single",
        PipelineInput::Distributed { .. } => "Distributed",
        PipelineInput::Batch { .. } => "Batch",
    }
}

/// Builder for creating pipelines with custom configurations
pub struct PipelineBuilder<R, DP, CS>
where
    R: SuitableRing,
    DP: DecompositionParams,
    CS: LatticefoldChallengeSet<R>,
{
    config: PipelineConfig,
    _marker: PhantomData<(R, DP, CS)>,
}

impl<R, DP, CS> PipelineBuilder<R, DP, CS>
where
    R: SuitableRing + Clone,
    DP: DecompositionParams,
    CS: LatticefoldChallengeSet<R> + Clone,
{
    /// Create a new builder with default config
    pub fn new() -> Self {
        Self {
            config: PipelineConfig::default(),
            _marker: PhantomData,
        }
    }

    /// Set the maximum sumcheck rounds
    pub fn max_sumcheck_rounds(mut self, rounds: usize) -> Self {
        self.config.adapter_config.max_sumcheck_rounds = rounds;
        self
    }

    /// Set the number of GKR layers
    pub fn num_gkr_layers(mut self, layers: usize) -> Self {
        self.config.adapter_config.num_gkr_layers = layers;
        self
    }

    /// Enable or disable intermediate verification
    pub fn verify_intermediate(mut self, verify: bool) -> Self {
        self.config.verify_intermediate = verify;
        self
    }

    /// Enable or disable parallel processing
    pub fn parallel(mut self, parallel: bool) -> Self {
        self.config.parallel = parallel;
        self
    }

    /// Set the batch size for folding
    pub fn batch_size(mut self, size: usize) -> Self {
        self.config.batch_size = size;
        self
    }

    /// Enable verbose logging
    pub fn verbose(mut self, verbose: bool) -> Self {
        self.config.verbose = verbose;
        self
    }

    /// Build the pipeline
    pub fn build(self) -> AggregationPipeline<R, DP, CS> {
        AggregationPipeline::new(self.config)
    }
}

impl<R, DP, CS> Default for PipelineBuilder<R, DP, CS>
where
    R: SuitableRing + Clone,
    DP: DecompositionParams,
    CS: LatticefoldChallengeSet<R> + Clone,
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};

    use crate::aggregation::DefaultDecompositionParams;

    type TestPipeline =
        AggregationPipeline<GoldilocksRingNTT, DefaultDecompositionParams, GoldilocksChallengeSet>;

    #[test]
    fn native_ajtai_setup_samples_each_cell_in_row_major_order() {
        use ark_std::{One, UniformRand, Zero};
        use rand::{rngs::StdRng, RngCore, SeedableRng};

        type R = GoldilocksRingNTT;
        let mut rng = StdRng::seed_from_u64(42);
        let mut reference_rng = rng.clone();
        let scheme = sample_ajtai_scheme::<R>(2, 3, &mut rng);
        let [a, b, c, d, e, f] = std::array::from_fn(|_| R::rand(&mut reference_rng));

        // The matrix is private. Committing to each basis vector reads one public column.
        for (column, expected) in [[a, d], [b, e], [c, f]].iter().enumerate() {
            let mut basis = [R::zero(); 3];
            basis[column] = R::one();
            let commitment = scheme.commit(&basis).expect("commit to a basis vector");
            assert_eq!(commitment.as_ref(), expected.as_slice(), "column {column}");
        }
        assert_eq!(rng.next_u64(), reference_rng.next_u64(), "extra setup draws");
    }

    #[test]
    fn test_pipeline_config_default() {
        let config = PipelineConfig::default();
        assert!(config.verify_intermediate);
        assert!(config.parallel);
        assert_eq!(config.batch_size, 4);
    }

    #[test]
    fn test_pipeline_creation() {
        let pipeline = TestPipeline::with_defaults();
        assert!(pipeline.initialized);
        assert_eq!(pipeline.stats().proofs_processed, 0);
    }

    #[test]
    fn test_pipeline_builder() {
        let pipeline = PipelineBuilder::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::new()
        .max_sumcheck_rounds(128)
        .num_gkr_layers(32)
        .verify_intermediate(false)
        .batch_size(8)
        .build();

        assert_eq!(pipeline.config().adapter_config.max_sumcheck_rounds, 128);
        assert_eq!(pipeline.config().adapter_config.num_gkr_layers, 32);
        assert!(!pipeline.config().verify_intermediate);
        assert_eq!(pipeline.config().batch_size, 8);
    }

    #[test]
    fn test_pipeline_stats() {
        let mut pipeline = TestPipeline::with_defaults();

        // Stats should start at zero
        assert_eq!(pipeline.stats().proofs_processed, 0);
        assert_eq!(pipeline.stats().total_witness_elements, 0);

        // Reset should keep them at zero
        pipeline.reset_stats();
        assert_eq!(pipeline.stats().proofs_processed, 0);
        assert_eq!(pipeline.stats().total_witness_elements, 0);
    }

    #[test]
    fn universal_exact_bundle_api_rejects_empty_batches() {
        let mut pipeline = TestPipeline::with_defaults();

        let error = pipeline
            .aggregate_statement_exact_batch_universal(Vec::new(), Vec::new(), Vec::new())
            .expect_err("universal exact bundle API must reject empty batches");

        assert!(
            matches!(error, PipelineError::InvalidInput(message) if message.contains("empty exact statement batch"))
        );
    }

    #[test]
    fn universal_bound_bundle_api_rejects_empty_batches() {
        let mut pipeline = TestPipeline::with_defaults();

        let error = pipeline
            .aggregate_statement_bound_batch_universal(Vec::new(), Vec::new(), Vec::new())
            .expect_err("universal bounded bundle API must reject empty batches");

        assert!(
            matches!(error, PipelineError::InvalidInput(message) if message.contains("empty statement-bound batch"))
        );
    }
}
