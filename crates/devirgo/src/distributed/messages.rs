//! Message types for distributed proving protocol
//!
//! These messages are exchanged between master and worker nodes during
//! the distributed proof generation process.

use crate::field::{Field, FieldElement};
use crate::hash::HashDigest;
use serde::{Deserialize, Serialize};

/// FRI commit phase data (used in distributed context)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitPhaseData {
    /// Merkle root of the committed polynomial
    pub root: HashDigest,
    /// Evaluation domain size
    pub domain_size: usize,
    /// Number of rounds
    pub num_rounds: usize,
}

/// FRI query proof for distributed verification
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FriQueryProof {
    /// FRI layer this query authenticates
    #[serde(default)]
    pub fri_layer: usize,
    /// Query position
    pub position: FieldElement,
    /// Values at the base queried positions in the current layer
    pub values: Vec<FieldElement>,
    /// Merkle proofs for base queried positions in the current layer
    pub merkle_proofs: Vec<Vec<HashDigest>>,
    /// Values at the paired positions used in the FRI fold relation
    #[serde(default)]
    pub sibling_values: Vec<FieldElement>,
    /// Merkle proofs for paired positions in the current layer
    #[serde(default)]
    pub sibling_merkle_proofs: Vec<Vec<HashDigest>>,
    /// Values at the folded position in the next FRI layer
    #[serde(default)]
    pub folded_values: Vec<FieldElement>,
    /// Merkle proofs for folded positions in the next FRI layer
    #[serde(default)]
    pub folded_merkle_proofs: Vec<Vec<HashDigest>>,
}

/// Challenge values sent from master to workers
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChallengeMessage {
    /// Round number in the protocol
    pub round: usize,
    /// Challenge value (from Fiat-Shamir or verifier)
    pub challenge: FieldElement,
    /// Additional context for the challenge
    pub context: ChallengeContext,
}

/// Context for what type of challenge is being issued
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ChallengeContext {
    /// Sumcheck challenge for variable binding
    Sumcheck { variable_index: usize },
    /// GKR layer transition
    GkrLayer { layer: usize },
    /// FRI folding challenge
    FriFolding { depth: usize },
    /// Query phase challenge
    Query { query_index: usize },
}

/// Circuit shard assignment message
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShardAssignment {
    /// Worker ID receiving this assignment
    pub worker_id: u32,
    /// Shard identifier
    pub shard_id: u32,
    /// Starting index in the witness
    pub witness_start: usize,
    /// Length of the shard's witness portion
    pub witness_len: usize,
    /// Gate indices this worker is responsible for
    pub gate_indices: Vec<usize>,
    /// Layer information
    pub layer_ranges: Vec<(usize, usize)>,
}

/// Partial sumcheck polynomial from a worker
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PartialSumcheckPoly {
    /// Worker that computed this partial
    pub worker_id: u32,
    /// Round this polynomial is for
    pub round: usize,
    /// Phase (1 or 2) of sumcheck
    pub phase: u8,
    /// The partial polynomial h_i(x) coefficients
    /// For degree-2: [h_i(0), h_i(1), h_i(2)]
    pub coefficients: Vec<FieldElement>,
}

/// Partial FRI commitment from a worker
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PartialFriCommitment {
    /// Worker that computed this
    pub worker_id: u32,
    /// Shard identifier
    pub shard_id: u32,
    /// Merkle root of this shard's commitment
    pub merkle_root: HashDigest,
    /// Layer index in FRI
    pub layer: usize,
    /// Polynomial evaluations at this worker's domain
    pub evaluations: Vec<FieldElement>,
}

/// Aggregated FRI commitment data
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AggregatedFriCommitment {
    /// Global Merkle root (hash of all worker roots)
    pub global_root: HashDigest,
    /// Individual worker roots for query verification
    pub worker_roots: Vec<HashDigest>,
    /// Layer index
    pub layer: usize,
    /// Largest query domain shared by all workers at this FRI layer
    #[serde(default)]
    pub query_domain_size: usize,
}

/// Partial proof from a worker
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PartialProof {
    /// Worker that generated this proof
    pub worker_id: u32,
    /// Shard this proof covers
    pub shard_id: u32,
    /// Sumcheck polynomials for each round
    pub sumcheck_polys: Vec<Vec<FieldElement>>,
    /// FRI commitment data
    pub fri_commitment: Option<CommitPhaseData>,
    /// Final evaluation claims
    pub evaluation_claims: Vec<FieldElement>,
}

/// Query request from master to worker
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryRequest {
    /// Round identifier
    pub round: usize,
    /// Query positions
    pub positions: Vec<usize>,
    /// FRI layer for the query
    pub fri_layer: usize,
}

/// Query response from worker
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryResponse {
    /// Worker responding
    pub worker_id: u32,
    /// Requested positions
    pub positions: Vec<usize>,
    /// Values at those positions
    pub values: Vec<FieldElement>,
    /// Merkle proofs for authentication
    pub merkle_proofs: Vec<Vec<HashDigest>>,
}

/// Status update from worker to master
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WorkerStatus {
    /// Worker is ready to accept tasks
    Ready,
    /// Worker is processing
    Working { progress: f32 },
    /// Worker completed its task
    Completed { result: Box<PartialProof> },
    /// Worker encountered an error
    Error { message: String },
}

/// Command from master to worker
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum MasterCommand {
    /// Initialize with circuit shard
    Initialize(ShardAssignment),
    /// Start computing partial proof
    ComputePartial {
        layer: usize,
        random_point: Vec<FieldElement>,
    },
    /// Continue sumcheck with new challenge
    ContinueSumcheck(ChallengeMessage),
    /// Start FRI commitment phase
    StartFriCommit {
        polynomial_id: u32,
        blowup_factor: usize,
    },
    /// Continue FRI with folding challenge
    ContinueFri(ChallengeMessage),
    /// Respond to query
    Query(QueryRequest),
    /// Shutdown the worker
    Shutdown,
}

/// Response from worker to master
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WorkerResponse {
    /// Acknowledgment
    Ack,
    /// Status update
    Status(WorkerStatus),
    /// Partial sumcheck polynomial
    PartialSumcheck(PartialSumcheckPoly),
    /// Partial FRI commitment
    PartialFri(PartialFriCommitment),
    /// Query response
    QueryResult(QueryResponse),
    /// Error occurred
    Error(String),
}

/// Proof aggregation request
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AggregationRequest {
    /// All partial proofs to aggregate
    pub partial_proofs: Vec<PartialProof>,
    /// Circuit metadata
    pub num_layers: usize,
    pub input_size: usize,
    pub output_size: usize,
}

/// Aggregated proof result
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AggregatedProof {
    /// Combined sumcheck polynomials h(x) = Σ h_i(x)
    pub sumcheck_polys: Vec<Vec<FieldElement>>,
    /// Global FRI commitment
    pub fri_commitment: CommitPhaseData,
    /// FRI query proofs
    pub fri_queries: Vec<FriQueryProof>,
    /// Final evaluation value
    pub final_value: FieldElement,
}

impl PartialSumcheckPoly {
    /// Create a new partial sumcheck polynomial
    pub fn new(worker_id: u32, round: usize, phase: u8, coefficients: Vec<FieldElement>) -> Self {
        Self {
            worker_id,
            round,
            phase,
            coefficients,
        }
    }

    /// Get the polynomial degree
    pub fn degree(&self) -> usize {
        if self.coefficients.is_empty() {
            0
        } else {
            self.coefficients.len() - 1
        }
    }

    /// Evaluate at a point (using standard polynomial evaluation)
    pub fn evaluate(&self, x: FieldElement) -> FieldElement {
        if self.coefficients.is_empty() {
            return FieldElement::zero();
        }

        // Horner's method
        let mut result = *self.coefficients.last().unwrap();
        for coeff in self.coefficients.iter().rev().skip(1) {
            result = result * x + *coeff;
        }
        result
    }
}

/// Aggregate partial sumcheck polynomials from multiple workers
/// h(x) = Σ h_i(x)
pub fn aggregate_sumcheck_polys(partials: &[PartialSumcheckPoly]) -> Vec<FieldElement> {
    if partials.is_empty() {
        return vec![];
    }

    // Find maximum degree
    let max_len = partials
        .iter()
        .map(|p| p.coefficients.len())
        .max()
        .unwrap_or(0);

    // Sum coefficients
    let mut result = vec![FieldElement::zero(); max_len];
    for partial in partials {
        for (i, coeff) in partial.coefficients.iter().enumerate() {
            result[i] += *coeff;
        }
    }

    result
}

/// Aggregate Merkle roots into a global root
/// Global root = H(root_1 || root_2 || ... || root_N)
pub fn aggregate_merkle_roots(roots: &[HashDigest]) -> HashDigest {
    use sha3::{Digest, Sha3_256};

    let mut hasher = Sha3_256::new();
    for root in roots {
        hasher.update(root.as_bytes());
    }

    let result = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&result);
    HashDigest::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_partial_sumcheck_evaluate() {
        // h(x) = 1 + 2x + 3x^2
        let poly = PartialSumcheckPoly::new(
            0,
            0,
            1,
            vec![
                FieldElement::from(1u64),
                FieldElement::from(2u64),
                FieldElement::from(3u64),
            ],
        );

        // h(0) = 1
        assert_eq!(
            poly.evaluate(FieldElement::zero()),
            FieldElement::from(1u64)
        );

        // h(1) = 1 + 2 + 3 = 6
        assert_eq!(poly.evaluate(FieldElement::one()), FieldElement::from(6u64));

        // h(2) = 1 + 4 + 12 = 17
        assert_eq!(
            poly.evaluate(FieldElement::from(2u64)),
            FieldElement::from(17u64)
        );
    }

    #[test]
    fn test_aggregate_sumcheck_polys() {
        // h_1(x) = 1 + x
        let p1 = PartialSumcheckPoly::new(
            0,
            0,
            1,
            vec![FieldElement::from(1u64), FieldElement::from(1u64)],
        );

        // h_2(x) = 2 + 3x
        let p2 = PartialSumcheckPoly::new(
            1,
            0,
            1,
            vec![FieldElement::from(2u64), FieldElement::from(3u64)],
        );

        // h(x) = h_1(x) + h_2(x) = 3 + 4x
        let result = aggregate_sumcheck_polys(&[p1, p2]);
        assert_eq!(result[0], FieldElement::from(3u64));
        assert_eq!(result[1], FieldElement::from(4u64));
    }
}
