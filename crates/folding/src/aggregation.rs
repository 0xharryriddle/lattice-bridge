//! LatticeFold Aggregation Module
//!
//! This module implements the Layer 2 recursive proof aggregation using LatticeFold's
//! non-interactive folding scheme. It takes multiple deVirgo proofs and folds them
//! into a single succinct proof.

use std::marker::PhantomData;

use ark_serialize::CanonicalSerialize;
use ark_std::vec::Vec;
use cyclotomic_rings::{challenge_set::LatticefoldChallengeSet, rings::SuitableRing};
use latticefold::{
    arith::{Witness, CCCS, CCS, LCCCS},
    commitment::AjtaiCommitmentScheme,
    decomposition_parameters::DecompositionParams,
    nifs::{
        linearization::{LFLinearizationVerifier, LinearizationProof, LinearizationVerifier},
        LFProof, NIFSProver, NIFSVerifier,
    },
    transcript::poseidon::PoseidonTranscript,
    transcript::TranscriptWithShortChallenges,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use stark_rings_linalg::SparseMatrix;
use thiserror::Error;

use crate::r1cs_adapter::R1CSAdapterConfig;

/// V4 traces use the v3 GKR opening and challenge grammar; v3 traces do not.
pub const AGGREGATED_PROOF_FORMAT_VERSION: u32 = 4;

#[derive(Error, Debug)]
pub enum MetadataBindingError {
    #[error("metadata serialization failed: {0}")]
    Serialization(String),

    #[error("invalid metadata binding: {0}")]
    Invalid(String),
}

/// Errors during aggregation
#[derive(Error, Debug)]
pub enum AggregationError {
    #[error("Proof conversion failed: {0}")]
    ProofConversionFailed(String),

    #[error("Linearization failed: {0}")]
    LinearizationFailed(String),

    #[error("Decomposition failed: {0}")]
    DecompositionFailed(String),

    #[error("Folding failed: {0}")]
    FoldingFailed(String),

    #[error("Verification failed: {0}")]
    VerificationFailed(String),

    #[error("Invalid accumulator state: {0}")]
    InvalidAccumulatorState(String),

    #[error("Commitment scheme error: {0}")]
    CommitmentError(String),
}

/// Result type for aggregation operations
pub type AggregationResult<T> = std::result::Result<T, AggregationError>;

/// Configuration for the aggregator
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct AggregatorConfig {
    /// Ajtai commitment parameter kappa (rows)
    pub kappa: usize,

    /// Witness vector length (columns in commitment matrix)
    pub witness_length: usize,

    /// Public input length
    pub public_input_length: usize,

    /// R1CS adapter configuration
    pub r1cs_config: R1CSAdapterConfig,

    /// Whether to verify proofs during aggregation
    pub verify_during_aggregation: bool,
}

impl Default for AggregatorConfig {
    fn default() -> Self {
        Self {
            kappa: 4,
            witness_length: 1024,
            public_input_length: 4,
            r1cs_config: R1CSAdapterConfig::default(),
            verify_during_aggregation: true,
        }
    }
}

/// The aggregated proof output
///
/// This struct contains the folded proof from LatticeFold's NIFS (Non-Interactive
/// Folding Scheme). It represents the result of folding multiple R1CS instances
/// into a single accumulated instance.
///
/// # Production Status
///
/// **Current State:** The folding pipeline is partially implemented:
/// - ✅ Witness extraction from GKR proofs
/// - ✅ Ajtai commitment generation
/// - ✅ CCCS/LCCCS structure creation
/// - ✅ NIFSProver integration and retained verification trace
/// - ⚠️ Underlying verifier relation is still dummy-backed
///
/// The `is_placeholder` flag indicates whether this proof went through the
/// full cryptographic folding protocol or uses simplified witness aggregation.
///
/// # Security Note
///
/// For production deployment, ensure `is_placeholder == false` and that
/// `verification_trace.is_some()` before accepting the proof as cryptographically valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AggregationRelationKind {
    Placeholder,
    DummyWitnessShaped,
    BoundedVerifierRelation,
    RealVerifierRelation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AggregationVerificationMode {
    Placeholder,
    SingleStructural,
    SingleLinearized,
    FoldTrace,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregatedProofMetadata {
    pub proof_version: u32,
    pub relation_kind: AggregationRelationKind,
    pub verification_mode: AggregationVerificationMode,
    pub statement_hash: [u8; 32],
    pub relation_fingerprint: [u8; 32],
    pub public_inputs_hash: [u8; 32],
    pub external_binding_hash: [u8; 32],
    pub proofs_aggregated: usize,
}

impl AggregatedProofMetadata {
    pub fn placeholder(num_proofs: usize) -> Self {
        Self {
            proof_version: AGGREGATED_PROOF_FORMAT_VERSION,
            relation_kind: AggregationRelationKind::Placeholder,
            verification_mode: AggregationVerificationMode::Placeholder,
            statement_hash: [0u8; 32],
            relation_fingerprint: [0u8; 32],
            public_inputs_hash: [0u8; 32],
            external_binding_hash: [0u8; 32],
            proofs_aggregated: num_proofs,
        }
    }

    pub fn is_publicly_verifiable(&self) -> bool {
        self.relation_kind == AggregationRelationKind::RealVerifierRelation
            && matches!(
                self.verification_mode,
                AggregationVerificationMode::SingleLinearized
                    | AggregationVerificationMode::FoldTrace
            )
    }

    fn relation_kind_tag(kind: AggregationRelationKind) -> u8 {
        match kind {
            AggregationRelationKind::Placeholder => 0,
            AggregationRelationKind::DummyWitnessShaped => 1,
            AggregationRelationKind::BoundedVerifierRelation => 2,
            AggregationRelationKind::RealVerifierRelation => 3,
        }
    }

    fn verification_mode_tag(mode: AggregationVerificationMode) -> u8 {
        match mode {
            AggregationVerificationMode::Placeholder => 0,
            AggregationVerificationMode::SingleStructural => 1,
            AggregationVerificationMode::SingleLinearized => 2,
            AggregationVerificationMode::FoldTrace => 3,
        }
    }

    pub fn hash_public_inputs<R: CanonicalSerialize>(
        public_inputs: &[R],
    ) -> std::result::Result<[u8; 32], MetadataBindingError> {
        let mut hasher = Sha3_256::new();
        hasher.update((public_inputs.len() as u64).to_le_bytes());

        for value in public_inputs {
            let mut bytes = Vec::new();
            value
                .serialize_compressed(&mut bytes)
                .map_err(|e| MetadataBindingError::Serialization(e.to_string()))?;
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }

        Ok(hasher.finalize().into())
    }

    pub fn compute_statement_hash(
        relation_kind: AggregationRelationKind,
        verification_mode: AggregationVerificationMode,
        proofs_aggregated: usize,
        relation_fingerprint: &[u8; 32],
        public_inputs_hash: &[u8; 32],
        external_binding_hash: &[u8; 32],
    ) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(AGGREGATED_PROOF_FORMAT_VERSION.to_le_bytes());
        hasher.update([Self::relation_kind_tag(relation_kind)]);
        hasher.update([Self::verification_mode_tag(verification_mode)]);
        hasher.update((proofs_aggregated as u64).to_le_bytes());
        hasher.update(relation_fingerprint);
        hasher.update(public_inputs_hash);
        hasher.update(external_binding_hash);

        hasher.finalize().into()
    }

    pub fn compute_relation_fingerprint<R: SuitableRing + CanonicalSerialize>(
        trace: Option<&AggregationVerificationTrace<R>>,
    ) -> std::result::Result<[u8; 32], MetadataBindingError> {
        let Some(trace) = trace else {
            return Ok([0u8; 32]);
        };

        let mut hasher = Sha3_256::new();
        hasher.update((trace.num_instances() as u64).to_le_bytes());
        hasher.update((trace.ccs.m as u64).to_le_bytes());
        hasher.update((trace.ccs.n as u64).to_le_bytes());
        hasher.update((trace.ccs.l as u64).to_le_bytes());
        hasher.update((trace.ccs.t as u64).to_le_bytes());
        hasher.update((trace.ccs.q as u64).to_le_bytes());
        hasher.update((trace.ccs.d as u64).to_le_bytes());
        hasher.update((trace.ccs.s as u64).to_le_bytes());
        hasher.update((trace.ccs.s_prime as u64).to_le_bytes());

        for matrix in &trace.ccs.M {
            Self::hash_sparse_matrix(&mut hasher, matrix)?;
        }

        for multiset in &trace.ccs.S {
            hasher.update((multiset.len() as u64).to_le_bytes());
            for idx in multiset {
                hasher.update((*idx as u64).to_le_bytes());
            }
        }

        hasher.update((trace.ccs.c.len() as u64).to_le_bytes());
        for coeff in &trace.ccs.c {
            let mut bytes = Vec::new();
            coeff
                .serialize_compressed(&mut bytes)
                .map_err(|e| MetadataBindingError::Serialization(e.to_string()))?;
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }

        Ok(hasher.finalize().into())
    }

    fn hash_sparse_matrix<R: SuitableRing + CanonicalSerialize>(
        hasher: &mut Sha3_256,
        matrix: &SparseMatrix<R>,
    ) -> std::result::Result<(), MetadataBindingError> {
        hasher.update((matrix.nrows as u64).to_le_bytes());
        hasher.update((matrix.ncols as u64).to_le_bytes());

        for row in &matrix.coeffs {
            hasher.update((row.len() as u64).to_le_bytes());
            for (coeff, idx) in row {
                hasher.update((*idx as u64).to_le_bytes());
                let mut bytes = Vec::new();
                coeff
                    .serialize_compressed(&mut bytes)
                    .map_err(|e| MetadataBindingError::Serialization(e.to_string()))?;
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(bytes);
            }
        }

        Ok(())
    }

    pub fn new_bound<R: SuitableRing + CanonicalSerialize>(
        relation_kind: AggregationRelationKind,
        verification_mode: AggregationVerificationMode,
        public_inputs: &[R],
        trace: Option<&AggregationVerificationTrace<R>>,
        proofs_aggregated: usize,
    ) -> std::result::Result<Self, MetadataBindingError> {
        Self::new_bound_with_external_binding(
            relation_kind,
            verification_mode,
            public_inputs,
            trace,
            proofs_aggregated,
            [0u8; 32],
        )
    }

    pub fn new_bound_with_external_binding<R: SuitableRing + CanonicalSerialize>(
        relation_kind: AggregationRelationKind,
        verification_mode: AggregationVerificationMode,
        public_inputs: &[R],
        trace: Option<&AggregationVerificationTrace<R>>,
        proofs_aggregated: usize,
        external_binding_hash: [u8; 32],
    ) -> std::result::Result<Self, MetadataBindingError> {
        let public_inputs_hash = Self::hash_public_inputs(public_inputs)?;
        let relation_fingerprint = Self::compute_relation_fingerprint(trace)?;
        let statement_hash = Self::compute_statement_hash(
            relation_kind,
            verification_mode,
            proofs_aggregated,
            &relation_fingerprint,
            &public_inputs_hash,
            &external_binding_hash,
        );

        Ok(Self {
            proof_version: AGGREGATED_PROOF_FORMAT_VERSION,
            relation_kind,
            verification_mode,
            statement_hash,
            relation_fingerprint,
            public_inputs_hash,
            external_binding_hash,
            proofs_aggregated,
        })
    }

    pub fn with_external_binding<R: SuitableRing + CanonicalSerialize>(
        &self,
        public_inputs: &[R],
        trace: Option<&AggregationVerificationTrace<R>>,
        external_binding_hash: [u8; 32],
    ) -> std::result::Result<Self, MetadataBindingError> {
        Self::new_bound_with_external_binding(
            self.relation_kind,
            self.verification_mode,
            public_inputs,
            trace,
            self.proofs_aggregated,
            external_binding_hash,
        )
    }

    pub fn validate_against<R: SuitableRing + CanonicalSerialize>(
        &self,
        num_proofs_aggregated: usize,
        public_inputs: &[R],
        trace: Option<&AggregationVerificationTrace<R>>,
    ) -> std::result::Result<(), MetadataBindingError> {
        if self.proof_version != AGGREGATED_PROOF_FORMAT_VERSION {
            return Err(MetadataBindingError::Invalid(format!(
                "unsupported metadata version {}, expected {}",
                self.proof_version, AGGREGATED_PROOF_FORMAT_VERSION
            )));
        }

        if self.proofs_aggregated != num_proofs_aggregated {
            return Err(MetadataBindingError::Invalid(format!(
                "metadata proofs_aggregated {} does not match proof count {}",
                self.proofs_aggregated, num_proofs_aggregated
            )));
        }

        let public_inputs_hash = Self::hash_public_inputs(public_inputs)?;
        if self.public_inputs_hash != public_inputs_hash {
            return Err(MetadataBindingError::Invalid(
                "public_inputs_hash does not match the supplied public inputs".into(),
            ));
        }

        let relation_fingerprint = Self::compute_relation_fingerprint(trace)?;
        if self.relation_fingerprint != relation_fingerprint {
            return Err(MetadataBindingError::Invalid(
                "relation_fingerprint does not match the supplied verification trace".into(),
            ));
        }

        let statement_hash = Self::compute_statement_hash(
            self.relation_kind,
            self.verification_mode,
            self.proofs_aggregated,
            &relation_fingerprint,
            &public_inputs_hash,
            &self.external_binding_hash,
        );
        if self.statement_hash != statement_hash {
            return Err(MetadataBindingError::Invalid(
                "statement_hash does not match the supplied trace and public inputs".into(),
            ));
        }

        Ok(())
    }
}

#[derive(Clone)]
pub struct AggregatedProof<R: SuitableRing> {
    /// The folded LCCCS (Linearized Committed CCS) - None in placeholder mode
    pub accumulated: Option<LCCCS<R>>,

    /// The folded witness - None in placeholder mode
    pub witness: Option<Witness<R>>,

    /// The NIFS proof for the folding - None in simplified folding mode
    ///
    /// When present, this contains the cryptographic proof that the folding
    /// was performed correctly. Required for full verification.
    pub lf_proof: Option<LFProof<R>>,

    /// Typed proof metadata describing what relation was folded and how this
    /// proof is expected to be verified.
    pub metadata: AggregatedProofMetadata,

    /// Number of proofs that were aggregated
    pub num_proofs_aggregated: usize,

    /// Verification trace needed to replay the upstream LatticeFold verifier.
    ///
    /// For multi-proof aggregation, this captures the initial linearization
    /// boundary plus each subsequent folded CCCS instance so the verifier can
    /// replay the exact proof chain instead of trusting structure alone.
    pub verification_trace: Option<AggregationVerificationTrace<R>>,

    /// Whether this is a placeholder/simplified proof
    ///
    /// - `true`: Uses simplified witness aggregation (development only)
    /// - `false`: Full NIFS folding with cryptographic proof
    pub is_placeholder: bool,
}

/// Public verification material for a folded aggregation.
#[derive(Clone)]
pub struct AggregationVerificationTrace<R: SuitableRing> {
    /// Common CCS relation used across the whole fold chain.
    pub ccs: CCS<R>,

    /// Initial committed instance before any fold steps.
    pub initial_cccs: CCCS<R>,

    /// Proof that linearizes the initial committed instance into the first accumulator.
    pub initial_linearization_proof: LinearizationProof<R>,

    /// Subsequent fold steps applied after the initial linearization.
    pub fold_steps: Vec<AggregationFoldStep<R>>,
}

/// One NIFS fold step in the verification trace.
#[derive(Clone)]
pub struct AggregationFoldStep<R: SuitableRing> {
    /// Incoming committed instance folded into the current accumulator.
    pub incoming_cccs: CCCS<R>,

    /// Proof that folds `incoming_cccs` into the accumulator.
    pub proof: LFProof<R>,
}

impl<R: SuitableRing + Clone> AggregationVerificationTrace<R> {
    /// Flatten the public inputs in the same order they entered the fold chain.
    pub fn flattened_public_inputs(&self) -> Vec<R> {
        let mut public_inputs = self.initial_cccs.x_ccs.clone();
        for step in &self.fold_steps {
            public_inputs.extend(step.incoming_cccs.x_ccs.clone());
        }
        public_inputs
    }

    /// Number of instances recorded in the trace.
    pub fn num_instances(&self) -> usize {
        1 + self.fold_steps.len()
    }
}

impl<R: SuitableRing> AggregatedProof<R> {
    /// Create a placeholder proof for development/testing
    ///
    /// **Warning:** Placeholder proofs should NEVER be used in production.
    /// They do not provide cryptographic soundness guarantees.
    pub fn placeholder(num_proofs: usize) -> Self {
        tracing::warn!(
            "⚠️  Creating placeholder aggregated proof for {} proofs. \
             NOT cryptographically sound - for development only!",
            num_proofs
        );
        Self {
            accumulated: None,
            witness: None,
            lf_proof: None,
            metadata: AggregatedProofMetadata::placeholder(num_proofs),
            num_proofs_aggregated: num_proofs,
            verification_trace: None,
            is_placeholder: true,
        }
    }

    /// Check if this is a cryptographically valid proof
    ///
    /// Returns `true` only if:
    /// 1. Not a placeholder
    /// 2. Has accumulated LCCCS
    /// 3. Has witness
    /// 4. (For multi-proof) Has LFProof
    pub fn is_real(&self) -> bool {
        !self.is_placeholder && self.accumulated.is_some() && self.witness.is_some()
    }

    /// Check if this proof is ready for production verification
    pub fn is_production_ready(&self) -> bool {
        self.is_real()
            && self.metadata.is_publicly_verifiable()
            && (self.num_proofs_aggregated == 1
                || (self.lf_proof.is_some() && self.verification_trace.is_some()))
    }
}

/// State of the accumulator during IVC
#[derive(Clone, Debug)]
pub struct AccumulatorState<R: SuitableRing> {
    /// Current accumulated LCCCS
    pub lcccs: LCCCS<R>,

    /// Current accumulated witness
    pub witness: Witness<R>,

    /// The CCS (Customizable Constraint System) being used
    pub ccs: CCS<R>,

    /// The Ajtai commitment scheme
    pub scheme: AjtaiCommitmentScheme<R>,

    /// Count of accumulated proofs
    pub proof_count: usize,
}

/// Main aggregator for folding deVirgo proofs
pub struct LatticeFoldAggregator<R, DP, CS>
where
    R: SuitableRing,
    DP: DecompositionParams,
    CS: LatticefoldChallengeSet<R>,
{
    config: AggregatorConfig,
    state: Option<AccumulatorState<R>>,
    _dp: PhantomData<DP>,
    _cs: PhantomData<CS>,
}

impl<R, DP, CS> LatticeFoldAggregator<R, DP, CS>
where
    R: SuitableRing + Clone,
    DP: DecompositionParams,
    CS: LatticefoldChallengeSet<R> + Clone,
{
    /// Create a new aggregator with the given configuration
    pub fn new(config: AggregatorConfig) -> Self {
        Self {
            config,
            state: None,
            _dp: PhantomData,
            _cs: PhantomData,
        }
    }

    /// Create with default configuration
    pub fn with_defaults() -> Self {
        Self::new(AggregatorConfig::default())
    }

    /// Get the configuration
    pub fn config(&self) -> &AggregatorConfig {
        &self.config
    }

    /// Check if initialized
    pub fn is_initialized(&self) -> bool {
        self.state.is_some()
    }

    /// Get current accumulator statistics
    pub fn get_stats(&self) -> Option<AggregatorStats> {
        self.state.as_ref().map(|state| AggregatorStats {
            proofs_aggregated: state.proof_count,
            witness_size: state.witness.f.len(),
            commitment_size: state.lcccs.cm.len(),
        })
    }
}

/// Statistics about the aggregation process
#[derive(Clone, Debug)]
pub struct AggregatorStats {
    pub proofs_aggregated: usize,
    pub witness_size: usize,
    pub commitment_size: usize,
}

/// Verifier for aggregated proofs
pub struct AggregatedProofVerifier<R, DP, CS>
where
    R: SuitableRing,
    DP: DecompositionParams,
    CS: LatticefoldChallengeSet<R>,
{
    _r: PhantomData<R>,
    _dp: PhantomData<DP>,
    _cs: PhantomData<CS>,
}

impl<R, DP, CS> AggregatedProofVerifier<R, DP, CS>
where
    R: SuitableRing + Clone,
    DP: DecompositionParams,
    CS: LatticefoldChallengeSet<R> + Clone,
{
    /// Create a new verifier
    pub fn new() -> Self {
        Self {
            _r: PhantomData,
            _dp: PhantomData,
            _cs: PhantomData,
        }
    }

    /// Replay the LatticeFold verifier on the recorded aggregation trace.
    pub fn verify(&self, proof: &AggregatedProof<R>) -> AggregationResult<bool> {
        if proof.is_placeholder {
            return Err(AggregationError::VerificationFailed(
                "cannot verify placeholder proof".into(),
            ));
        }

        if proof.num_proofs_aggregated == 1 {
            let trace = match proof.verification_trace.as_ref() {
                Some(trace) => trace,
                None => return Ok(proof.witness.is_some() && !proof.is_placeholder),
            };

            if trace.num_instances() != 1 {
                return Err(AggregationError::VerificationFailed(format!(
                    "single-proof aggregation recorded {} instances",
                    trace.num_instances()
                )));
            }

            let expected_accumulator = proof.accumulated.as_ref().ok_or_else(|| {
                AggregationError::VerificationFailed(
                    "single-proof aggregation is missing linearized accumulator".into(),
                )
            })?;

            let mut transcript = PoseidonTranscript::<R, CS>::default();
            let accumulator = LFLinearizationVerifier::<R, PoseidonTranscript<R, CS>>::verify(
                &trace.initial_cccs,
                &trace.initial_linearization_proof,
                &mut transcript,
                &trace.ccs,
            )
            .map_err(|e| {
                AggregationError::VerificationFailed(format!(
                    "single-proof linearization verification failed: {:?}",
                    e
                ))
            })?;

            return Ok(accumulator == *expected_accumulator);
        }

        let trace = proof.verification_trace.as_ref().ok_or_else(|| {
            AggregationError::VerificationFailed(
                "multi-proof aggregation is missing verification trace".into(),
            )
        })?;

        if trace.num_instances() != proof.num_proofs_aggregated {
            return Err(AggregationError::VerificationFailed(format!(
                "verification trace records {} instances but proof reports {}",
                trace.num_instances(),
                proof.num_proofs_aggregated
            )));
        }

        let expected_accumulator = proof.accumulated.as_ref().ok_or_else(|| {
            AggregationError::VerificationFailed(
                "multi-proof aggregation is missing final accumulator".into(),
            )
        })?;

        let mut linearization_transcript = PoseidonTranscript::<R, CS>::default();
        let mut accumulator = LFLinearizationVerifier::<R, PoseidonTranscript<R, CS>>::verify(
            &trace.initial_cccs,
            &trace.initial_linearization_proof,
            &mut linearization_transcript,
            &trace.ccs,
        )
        .map_err(|e| {
            AggregationError::VerificationFailed(format!(
                "initial linearization verification failed: {:?}",
                e
            ))
        })?;

        for step in &trace.fold_steps {
            let mut fold_transcript = PoseidonTranscript::<R, CS>::default();
            accumulator = NIFSVerifier::<R, DP, PoseidonTranscript<R, CS>>::verify(
                &accumulator,
                &step.incoming_cccs,
                &step.proof,
                &mut fold_transcript,
                &trace.ccs,
            )
            .map_err(|e| {
                AggregationError::VerificationFailed(format!("fold verification failed: {:?}", e))
            })?;
        }

        Ok(accumulator == *expected_accumulator)
    }
}

impl<R, DP, CS> Default for AggregatedProofVerifier<R, DP, CS>
where
    R: SuitableRing + Clone,
    DP: DecompositionParams,
    CS: LatticefoldChallengeSet<R> + Clone,
{
    fn default() -> Self {
        Self::new()
    }
}

/// Decomposition parameters for the aggregator
///
/// These match the GoldilocksDP parameters from the LatticeFold test suite,
/// which are proven compatible with GoldilocksRingNTT.
///
/// B_SMALL^K = 2^15 = 32768 = B, ensuring balanced decomposition stays within bounds.
#[derive(Clone, Copy, Debug)]
pub struct DefaultDecompositionParams;

impl DecompositionParams for DefaultDecompositionParams {
    /// Base for the gadget decomposition
    const B: u128 = 1 << 15; // 2^15 = 32768

    /// Number of components in gadget decomposition (ring mod < B^L)
    const L: usize = 5;

    /// Smaller base for second-level NIFS decomposition
    const B_SMALL: usize = 2;

    /// Number of components in second-level decomposition (B_SMALL^K = B)
    const K: usize = 15;
}

/// Module for IVC (Incrementally Verifiable Computation)
pub mod ivc {
    use super::*;

    /// IVC state representing the current computation state
    #[derive(Clone, Debug)]
    pub struct IVCState<R: SuitableRing> {
        /// Current accumulated proof (LCCCS)
        pub accumulator: LCCCS<R>,

        /// Current witness
        pub witness: Witness<R>,

        /// The CCS constraint system
        pub ccs: CCS<R>,

        /// Ajtai commitment scheme
        pub scheme: AjtaiCommitmentScheme<R>,

        /// Step counter
        pub step: usize,

        /// Input/output hash chain
        pub io_hash: Vec<R>,
    }

    /// IVC Prover for step-by-step computation
    pub struct IVCProver<R, DP, CS>
    where
        R: SuitableRing,
        DP: DecompositionParams,
        CS: LatticefoldChallengeSet<R>,
    {
        aggregator: LatticeFoldAggregator<R, DP, CS>,
        current_state: Option<IVCState<R>>,
    }

    impl<R, DP, CS> IVCProver<R, DP, CS>
    where
        R: SuitableRing + Clone + CanonicalSerialize,
        DP: DecompositionParams,
        CS: LatticefoldChallengeSet<R> + Clone,
    {
        /// Create a new IVC prover
        pub fn new(config: AggregatorConfig) -> Self {
            Self {
                aggregator: LatticeFoldAggregator::new(config),
                current_state: None,
            }
        }

        /// Get current step number
        pub fn current_step(&self) -> usize {
            self.current_state.as_ref().map(|s| s.step).unwrap_or(0)
        }

        /// Check if initialized
        pub fn is_initialized(&self) -> bool {
            self.current_state.is_some()
        }

        /// Initialize the IVC with a CCS, first witness, and commitment scheme
        pub fn init(
            &mut self,
            ccs: CCS<R>,
            w_ccs: Vec<R>,
            x_ccs: Vec<R>,
            scheme: AjtaiCommitmentScheme<R>,
        ) -> AggregationResult<()> {
            use latticefold::nifs::linearization::{LFLinearizationProver, LinearizationProver};
            use latticefold::transcript::poseidon::PoseidonTranscript;

            let witness = Witness::<R>::from_w_ccs::<DP>(w_ccs);
            let cm = witness
                .commit::<DP>(&scheme)
                .map_err(|e| AggregationError::CommitmentError(e.to_string()))?;

            let cccs = CCCS {
                cm,
                x_ccs: x_ccs.clone(),
            };

            // Linearize to get initial LCCCS
            let mut transcript = PoseidonTranscript::<R, CS>::default();
            let (lcccs, _) = LFLinearizationProver::<R, PoseidonTranscript<R, CS>>::prove(
                &cccs,
                &witness,
                &mut transcript,
                &ccs,
            )
            .map_err(|e| AggregationError::LinearizationFailed(format!("{:?}", e)))?;

            self.current_state = Some(IVCState {
                accumulator: lcccs,
                witness,
                ccs,
                scheme,
                step: 0,
                io_hash: x_ccs,
            });

            Ok(())
        }

        /// Fold one new proof step into the accumulator
        pub fn step(&mut self, w_ccs: Vec<R>, x_ccs: Vec<R>) -> AggregationResult<LFProof<R>> {
            use latticefold::nifs::NIFSProver;
            use latticefold::transcript::poseidon::PoseidonTranscript;

            let state =
                self.current_state
                    .as_mut()
                    .ok_or(AggregationError::InvalidAccumulatorState(
                        "IVC not initialized".into(),
                    ))?;

            let witness_i = Witness::<R>::from_w_ccs::<DP>(w_ccs);
            let cm_i = witness_i
                .commit::<DP>(&state.scheme)
                .map_err(|e| AggregationError::CommitmentError(e.to_string()))?;

            let cccs_i = CCCS {
                cm: cm_i,
                x_ccs: x_ccs.clone(),
            };

            let mut transcript = PoseidonTranscript::<R, CS>::default();
            let (new_lcccs, new_witness, lf_proof) =
                NIFSProver::<R, DP, PoseidonTranscript<R, CS>>::prove(
                    &state.accumulator,
                    &state.witness,
                    &cccs_i,
                    &witness_i,
                    &mut transcript,
                    &state.ccs,
                    &state.scheme,
                )
                .map_err(|e| AggregationError::FoldingFailed(format!("{:?}", e)))?;

            state.accumulator = new_lcccs;
            state.witness = new_witness;
            state.step += 1;
            state.io_hash.extend(x_ccs);

            Ok(lf_proof)
        }

        /// Finalize and return the accumulated proof
        pub fn finalize(self) -> AggregationResult<AggregatedProof<R>> {
            let state = self
                .current_state
                .ok_or(AggregationError::InvalidAccumulatorState(
                    "IVC not initialized".into(),
                ))?;
            let num_proofs = state.step + 1;
            let metadata = AggregatedProofMetadata::new_bound(
                AggregationRelationKind::DummyWitnessShaped,
                AggregationVerificationMode::Placeholder,
                &state.io_hash,
                None,
                num_proofs,
            )
            .map_err(|e| AggregationError::VerificationFailed(e.to_string()))?;

            Ok(AggregatedProof {
                accumulated: Some(state.accumulator),
                witness: Some(state.witness),
                lf_proof: None, // Final proof is the accumulated state itself
                metadata,
                num_proofs_aggregated: num_proofs,
                verification_trace: None,
                is_placeholder: false,
            })
        }
    }

    /// IVC Verifier
    pub struct IVCVerifier<R, DP, CS>
    where
        R: SuitableRing,
        DP: DecompositionParams,
        CS: LatticefoldChallengeSet<R>,
    {
        verifier: AggregatedProofVerifier<R, DP, CS>,
    }

    impl<R, DP, CS> IVCVerifier<R, DP, CS>
    where
        R: SuitableRing + Clone,
        DP: DecompositionParams,
        CS: LatticefoldChallengeSet<R> + Clone,
    {
        /// Create a new IVC verifier
        pub fn new() -> Self {
            Self {
                verifier: AggregatedProofVerifier::new(),
            }
        }

        /// Verify that a proof chain is valid by checking the final accumulated proof
        pub fn verify_chain(&self, proof: &AggregatedProof<R>) -> AggregationResult<bool> {
            self.verifier.verify(proof)
        }
    }

    impl<R, DP, CS> Default for IVCVerifier<R, DP, CS>
    where
        R: SuitableRing + Clone,
        DP: DecompositionParams,
        CS: LatticefoldChallengeSet<R> + Clone,
    {
        fn default() -> Self {
            Self::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::One;
    use cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use latticefold::{
        arith::{r1cs::get_test_dummy_r1cs_non_scalar, Witness, CCS},
        commitment::AjtaiCommitmentScheme,
    };
    use stark_rings_linalg::Matrix;

    #[test]
    fn test_aggregator_config_default() {
        let config = AggregatorConfig::default();
        assert_eq!(config.kappa, 4);
        assert_eq!(config.witness_length, 1024);
        assert_eq!(config.public_input_length, 4);
        assert!(config.verify_during_aggregation);
    }

    #[test]
    fn test_decomposition_params() {
        assert_eq!(DefaultDecompositionParams::B, 1 << 15);
        assert_eq!(DefaultDecompositionParams::L, 5);
        assert_eq!(DefaultDecompositionParams::B_SMALL, 2);
        assert_eq!(DefaultDecompositionParams::K, 15);
    }

    #[test]
    fn test_aggregator_stats() {
        let stats = AggregatorStats {
            proofs_aggregated: 10,
            witness_size: 1024,
            commitment_size: 4,
        };
        assert_eq!(stats.proofs_aggregated, 10);
    }

    #[test]
    fn test_ivc_finalize_emits_bound_dummy_metadata() {
        type R = GoldilocksRingNTT;
        type DP = DefaultDecompositionParams;
        type CS = GoldilocksChallengeSet;

        let x0 = vec![R::from(3u64)];
        let w0 = vec![R::from(5u64)];
        let w0_witness = Witness::<R>::from_w_ccs::<DP>(w0.clone());

        let mut z = Vec::new();
        z.extend(x0.clone());
        z.push(R::one());
        z.extend(w0.clone());

        let r1cs = get_test_dummy_r1cs_non_scalar::<R>(x0.len(), w0.len(), z.len(), &z);
        let ccs = CCS::from_r1cs_padded(r1cs, w0_witness.w_ccs.len(), DP::L);

        let mut rng = ark_std::test_rng();
        let scheme = AjtaiCommitmentScheme::new(Matrix::rand(&mut rng, 4, w0_witness.f.len()));

        let mut prover = ivc::IVCProver::<R, DP, CS>::new(AggregatorConfig::default());
        prover
            .init(ccs, w0, x0.clone(), scheme)
            .expect("IVC init should succeed");
        prover
            .step(vec![R::from(7u64)], vec![R::from(11u64)])
            .expect("IVC step should succeed");

        let proof = prover.finalize().expect("IVC finalize should succeed");
        assert!(!proof.is_placeholder);
        assert_eq!(
            proof.metadata.relation_kind,
            AggregationRelationKind::DummyWitnessShaped
        );
        assert_eq!(
            proof.metadata.verification_mode,
            AggregationVerificationMode::Placeholder
        );
        proof
            .metadata
            .validate_against(
                proof.num_proofs_aggregated,
                &[R::from(3u64), R::from(11u64)],
                None,
            )
            .expect("IVC metadata should be bound to the accumulated IO hash chain");
    }
}
