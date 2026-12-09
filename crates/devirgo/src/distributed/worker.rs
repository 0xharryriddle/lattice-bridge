//! Worker node implementation for distributed deVirgo
//!
//! Workers (P1, P2, ..., PN) are responsible for:
//! 1. Receiving circuit shard assignments
//! 2. Computing partial sumcheck polynomials h_i(x)
//! 3. Computing partial FRI commitments
//! 4. Responding to query requests

use super::messages::*;
use crate::circuit::{Gate, Layer};
use crate::error::{DeVirgoError, Result};
use crate::field::{Field, FieldElement};
use crate::hash::{HashDigest, Hasher, Sha3Hasher};
use crate::merkle::MerkleTree;

/// Configuration for a worker node
#[derive(Clone, Debug)]
pub struct WorkerConfig {
    /// Unique worker identifier
    pub worker_id: u32,
    /// Number of threads for parallel computation
    pub num_threads: usize,
    /// Memory limit in bytes
    pub memory_limit: usize,
    /// Enable GPU acceleration
    pub use_gpu: bool,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            worker_id: 0,
            num_threads: num_cpus::get(),
            memory_limit: 8 * 1024 * 1024 * 1024, // 8 GB
            use_gpu: false,
        }
    }
}

/// Trait that defines worker behavior
pub trait WorkerTrait: Send + Sync {
    /// Initialize with a shard assignment
    fn initialize(&mut self, assignment: ShardAssignment) -> Result<()>;

    /// Compute partial sumcheck polynomial for a round
    fn compute_partial_sumcheck(
        &mut self,
        round: usize,
        phase: u8,
        challenge: Option<FieldElement>,
    ) -> Result<PartialSumcheckPoly>;

    /// Compute partial FRI commitment
    fn compute_partial_fri(
        &mut self,
        polynomial: &[FieldElement],
        blowup_factor: usize,
    ) -> Result<PartialFriCommitment>;

    /// Respond to a query
    fn respond_query(&self, request: QueryRequest) -> Result<QueryResponse>;
}

/// Worker node for distributed proof computation
pub struct Worker {
    /// Configuration
    config: WorkerConfig,
    /// Current shard assignment
    assignment: Option<ShardAssignment>,
    /// Local witness data for this shard
    witness: Vec<FieldElement>,
    /// Intermediate values during sumcheck
    sumcheck_state: Option<WorkerSumcheckState>,
    /// FRI commitment state
    fri_state: Option<WorkerFriState>,
}

/// Sumcheck state maintained by worker
struct WorkerSumcheckState {
    /// Current round
    round: usize,
    /// Current phase (1 or 2)
    phase: u8,
    /// Bookkeeping table values
    bookkeeping: Vec<FieldElement>,
    /// Initial bookkeeping snapshot used as the FRI commitment source
    fri_source_bookkeeping: Vec<FieldElement>,
    /// Random challenges received so far
    challenges: Vec<FieldElement>,
    /// Gate values at current layer
    gate_values: Vec<FieldElement>,
}

/// FRI commitment state maintained by worker
struct WorkerFriState {
    /// Evaluations for each committed FRI layer
    layer_evaluations: Vec<Vec<FieldElement>>,
    /// Merkle trees for each committed FRI layer
    merkle_trees: Vec<MerkleTree>,
    /// Merkle roots for each layer
    layer_roots: Vec<HashDigest>,
    /// Current FRI depth
    current_depth: usize,
}

impl Worker {
    /// Create a new worker with the given configuration
    pub fn new(config: WorkerConfig) -> Self {
        Self {
            config,
            assignment: None,
            witness: Vec::new(),
            sumcheck_state: None,
            fri_state: None,
        }
    }

    /// Get the worker ID
    pub fn id(&self) -> u32 {
        self.config.worker_id
    }

    /// Set the local witness data
    pub fn set_witness(&mut self, witness: Vec<FieldElement>) {
        self.witness = witness;
    }

    /// Select the best currently available FRI source evaluations.
    ///
    /// Preference order:
    /// 1. active sumcheck bookkeeping when protocol state is initialized
    /// 2. the worker's witness shard as a fallback transport-level source
    fn fri_source_evaluations(&self, polynomial_id: u32) -> Result<Vec<FieldElement>> {
        let _ = polynomial_id;

        if let Some(state) = &self.sumcheck_state {
            if !state.fri_source_bookkeeping.is_empty() {
                return Ok(state.fri_source_bookkeeping.clone());
            }
        }

        if !self.witness.is_empty() {
            return Ok(self.witness.clone());
        }

        Err(DeVirgoError::InvalidInput(
            "distributed FRI commitment requires initialized protocol state or non-empty shard evaluations"
                .into(),
        ))
    }

    /// Initialize the sumcheck state for a layer
    pub fn init_sumcheck_for_layer(
        &mut self,
        layer: &Layer,
        evaluated_values: &[FieldElement],
        random_point: &[FieldElement],
    ) -> Result<()> {
        // Initialize bookkeeping table from gate evaluations
        let num_gates = layer.gates.len();
        let num_vars = (num_gates as f64).log2().ceil() as usize;

        // Compute initial gate values multiplied by eq polynomial
        let mut bookkeeping = Vec::with_capacity(num_gates);
        for (i, gate) in layer.gates.iter().enumerate() {
            // Compute eq(g, i) where g is the random point
            let eq_val = Self::compute_eq(random_point, i, num_vars);
            let gate_val = evaluated_values
                .get(i)
                .copied()
                .unwrap_or_else(|| self.evaluate_gate_contribution(gate));
            bookkeeping.push(eq_val * gate_val);
        }

        self.sumcheck_state = Some(WorkerSumcheckState {
            round: 0,
            phase: 1,
            bookkeeping: bookkeeping.clone(),
            fri_source_bookkeeping: bookkeeping,
            challenges: Vec::new(),
            gate_values: evaluated_values.to_vec(),
        });

        Ok(())
    }

    /// Compute eq(r, x) for the multilinear extension
    fn compute_eq(r: &[FieldElement], x: usize, num_vars: usize) -> FieldElement {
        let mut result = FieldElement::one();
        for i in 0..num_vars {
            let xi = if (x >> i) & 1 == 1 {
                FieldElement::one()
            } else {
                FieldElement::zero()
            };
            let ri = if i < r.len() {
                r[i]
            } else {
                FieldElement::zero()
            };
            // eq_i = r_i * x_i + (1 - r_i) * (1 - x_i)
            let term = ri * xi + (FieldElement::one() - ri) * (FieldElement::one() - xi);
            result *= term;
        }
        result
    }

    /// Evaluate gate contribution (returns coefficient 1 for all gates)
    fn evaluate_gate_contribution(&self, _gate: &Gate) -> FieldElement {
        // All gates contribute with coefficient 1
        // The actual computation is done by the GKR prover
        FieldElement::one()
    }

    /// Compute partial sumcheck polynomial for the current round
    fn compute_partial_sumcheck_internal(&mut self, phase: u8) -> Result<PartialSumcheckPoly> {
        let state = self
            .sumcheck_state
            .as_mut()
            .ok_or_else(|| DeVirgoError::InternalError("Sumcheck not initialized".into()))?;

        let round = state.round;
        let n = state.bookkeeping.len();

        if n == 0 {
            return Ok(PartialSumcheckPoly::new(
                self.config.worker_id,
                round,
                phase,
                vec![FieldElement::zero(); 3],
            ));
        }

        // Compute h_i(0), h_i(1), h_i(2) for the partial polynomial
        let half = n / 2;

        let mut h_0 = FieldElement::zero();
        let mut h_1 = FieldElement::zero();
        let mut h_2 = FieldElement::zero();

        for i in 0..half.max(1) {
            let idx_0 = i * 2;
            let idx_1 = i * 2 + 1;

            let val_0 = if idx_0 < n {
                state.bookkeeping[idx_0]
            } else {
                FieldElement::zero()
            };
            let val_1 = if idx_1 < n {
                state.bookkeeping[idx_1]
            } else {
                FieldElement::zero()
            };

            h_0 += val_0;
            h_1 += val_1;
            // For x=2: f(2) = val_0 + 2*(val_1 - val_0) = 2*val_1 - val_0
            h_2 += val_1 * FieldElement::from_u64(2) - val_0;
        }

        Ok(PartialSumcheckPoly::new(
            self.config.worker_id,
            round,
            phase,
            vec![h_0, h_1, h_2],
        ))
    }

    /// Apply challenge and update bookkeeping
    pub fn apply_challenge(&mut self, challenge: FieldElement) -> Result<()> {
        let state = self
            .sumcheck_state
            .as_mut()
            .ok_or_else(|| DeVirgoError::InternalError("Sumcheck not initialized".into()))?;

        let n = state.bookkeeping.len();
        let half = n / 2;

        // Update bookkeeping: new[i] = old[2i] + challenge * (old[2i+1] - old[2i])
        let mut new_bookkeeping = Vec::with_capacity(half.max(1));
        for i in 0..half.max(1) {
            let idx_0 = i * 2;
            let idx_1 = i * 2 + 1;

            let val_0 = if idx_0 < n {
                state.bookkeeping[idx_0]
            } else {
                FieldElement::zero()
            };
            let val_1 = if idx_1 < n {
                state.bookkeeping[idx_1]
            } else {
                FieldElement::zero()
            };

            let new_val = val_0 + challenge * (val_1 - val_0);
            new_bookkeeping.push(new_val);
        }

        state.bookkeeping = new_bookkeeping;
        state.challenges.push(challenge);
        state.round += 1;

        Ok(())
    }

    /// Initialize FRI commitment for a polynomial
    pub fn init_fri_commitment(
        &mut self,
        evaluations: Vec<FieldElement>,
        _blowup_factor: usize,
    ) -> Result<PartialFriCommitment> {
        // Build Merkle tree over evaluations
        let leaves: Vec<HashDigest> = evaluations
            .iter()
            .map(Sha3Hasher::hash_field_element)
            .collect();

        let tree = MerkleTree::new(&leaves)?;
        let root = tree.root();

        self.fri_state = Some(WorkerFriState {
            layer_evaluations: vec![evaluations.clone()],
            merkle_trees: vec![tree],
            layer_roots: vec![root],
            current_depth: 0,
        });

        Ok(PartialFriCommitment {
            worker_id: self.config.worker_id,
            shard_id: self.assignment.as_ref().map(|a| a.shard_id).unwrap_or(0),
            merkle_root: root,
            layer: 0,
            evaluations,
        })
    }

    /// Continue FRI with folding challenge
    pub fn continue_fri(&mut self, challenge: FieldElement) -> Result<PartialFriCommitment> {
        let state = self
            .fri_state
            .as_mut()
            .ok_or_else(|| DeVirgoError::InternalError("FRI not initialized".into()))?;

        let current_evaluations = state
            .layer_evaluations
            .get(state.current_depth)
            .ok_or_else(|| DeVirgoError::InternalError("Missing FRI evaluation layer".into()))?;
        let n = current_evaluations.len();
        if n < 2 {
            return Err(DeVirgoError::InternalError(
                "FRI evaluations too small".into(),
            ));
        }
        let half = n / 2;

        // Fold: new_eval[i] = eval[i] + challenge * eval[i + half]
        let mut new_evaluations = Vec::with_capacity(half);
        for i in 0..half {
            let val = current_evaluations[i] + challenge * current_evaluations[i + half];
            new_evaluations.push(val);
        }

        // Build Merkle tree for new layer
        let leaves: Vec<HashDigest> = new_evaluations
            .iter()
            .map(Sha3Hasher::hash_field_element)
            .collect();

        let tree = MerkleTree::new(&leaves)?;
        let root = tree.root();

        state.layer_evaluations.push(new_evaluations.clone());
        state.merkle_trees.push(tree);
        state.layer_roots.push(root);
        state.current_depth += 1;

        Ok(PartialFriCommitment {
            worker_id: self.config.worker_id,
            shard_id: self.assignment.as_ref().map(|a| a.shard_id).unwrap_or(0),
            merkle_root: root,
            layer: state.current_depth,
            evaluations: new_evaluations,
        })
    }

    /// Respond to a query request
    fn respond_query_internal(&self, request: QueryRequest) -> Result<QueryResponse> {
        let state = self
            .fri_state
            .as_ref()
            .ok_or_else(|| DeVirgoError::InternalError("FRI not initialized".into()))?;

        if request.fri_layer > state.current_depth {
            return Err(DeVirgoError::InvalidInput("Invalid FRI layer".into()));
        }

        let evaluations = state
            .layer_evaluations
            .get(request.fri_layer)
            .ok_or_else(|| DeVirgoError::InternalError("Missing FRI evaluation layer".into()))?;
        let tree = state
            .merkle_trees
            .get(request.fri_layer)
            .ok_or_else(|| DeVirgoError::InternalError("Missing FRI Merkle tree".into()))?;

        let mut values = Vec::new();
        let mut proofs = Vec::with_capacity(request.positions.len());

        for &pos in &request.positions {
            if pos >= evaluations.len() {
                return Err(DeVirgoError::InvalidInput(format!(
                    "Query position {} out of bounds for FRI layer {}",
                    pos, request.fri_layer
                )));
            }

            values.push(evaluations[pos]);
            let proof = tree.prove(pos)?;
            proofs.push(proof.path);
        }

        Ok(QueryResponse {
            worker_id: self.config.worker_id,
            positions: request.positions,
            values,
            merkle_proofs: proofs,
        })
    }

    /// Process a command from the master
    pub fn process_command(&mut self, command: MasterCommand) -> Result<WorkerResponse> {
        match command {
            MasterCommand::Initialize(assignment) => {
                self.initialize(assignment)?;
                Ok(WorkerResponse::Ack)
            }

            MasterCommand::ComputePartial {
                layer: _,
                random_point: _,
            } => {
                let poly = self.compute_partial_sumcheck_internal(1)?;
                Ok(WorkerResponse::PartialSumcheck(poly))
            }

            MasterCommand::ContinueSumcheck(msg) => {
                self.apply_challenge(msg.challenge)?;
                let poly = self.compute_partial_sumcheck_internal(1)?;
                Ok(WorkerResponse::PartialSumcheck(poly))
            }

            MasterCommand::StartFriCommit {
                polynomial_id,
                blowup_factor,
            } => {
                let evaluations = self.fri_source_evaluations(polynomial_id)?;
                let commitment = self.init_fri_commitment(evaluations, blowup_factor)?;
                Ok(WorkerResponse::PartialFri(commitment))
            }

            MasterCommand::ContinueFri(msg) => {
                let commitment = self.continue_fri(msg.challenge)?;
                Ok(WorkerResponse::PartialFri(commitment))
            }

            MasterCommand::Query(request) => {
                let response = self.respond_query_internal(request)?;
                Ok(WorkerResponse::QueryResult(response))
            }

            MasterCommand::Shutdown => Ok(WorkerResponse::Ack),
        }
    }
}

impl WorkerTrait for Worker {
    fn initialize(&mut self, assignment: ShardAssignment) -> Result<()> {
        self.assignment = Some(assignment);
        Ok(())
    }

    fn compute_partial_sumcheck(
        &mut self,
        _round: usize,
        phase: u8,
        challenge: Option<FieldElement>,
    ) -> Result<PartialSumcheckPoly> {
        if let Some(ch) = challenge {
            self.apply_challenge(ch)?;
        }
        self.compute_partial_sumcheck_internal(phase)
    }

    fn compute_partial_fri(
        &mut self,
        polynomial: &[FieldElement],
        blowup_factor: usize,
    ) -> Result<PartialFriCommitment> {
        self.init_fri_commitment(polynomial.to_vec(), blowup_factor)
    }

    fn respond_query(&self, request: QueryRequest) -> Result<QueryResponse> {
        self.respond_query_internal(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::MerkleProof;

    #[test]
    fn test_worker_creation() {
        let config = WorkerConfig {
            worker_id: 1,
            ..Default::default()
        };
        let worker = Worker::new(config);
        assert_eq!(worker.id(), 1);
    }

    #[test]
    fn test_compute_eq() {
        // Test eq computation
        let r = vec![FieldElement::zero(), FieldElement::zero()];
        let eq_val = Worker::compute_eq(&r, 0, 2);
        // When r = [0, 0] and x = 0, eq should be 1
        assert_eq!(eq_val, FieldElement::one());
    }

    #[test]
    fn test_fri_query_returns_authenticated_values() {
        let mut worker = Worker::new(WorkerConfig::default());
        worker
            .initialize(ShardAssignment {
                worker_id: 0,
                shard_id: 7,
                witness_start: 0,
                witness_len: 0,
                gate_indices: Vec::new(),
                layer_ranges: Vec::new(),
            })
            .unwrap();

        let evaluations = vec![
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(11),
        ];
        let commitment = worker.compute_partial_fri(&evaluations, 1).unwrap();
        let response = worker
            .respond_query(QueryRequest {
                round: 0,
                positions: vec![1, 3],
                fri_layer: 0,
            })
            .unwrap();

        assert_eq!(
            response.values,
            vec![FieldElement::new(5), FieldElement::new(11)]
        );
        assert_eq!(response.merkle_proofs.len(), 2);
        for (position, path) in response.positions.iter().zip(response.merkle_proofs.iter()) {
            let proof = MerkleProof {
                leaf_index: *position,
                path: path.clone(),
                root: commitment.merkle_root,
            };
            assert!(proof.verify(Sha3Hasher::hash_field_element(&evaluations[*position])));
        }
    }

    #[test]
    fn test_continue_fri_updates_queryable_layer() {
        let mut worker = Worker::new(WorkerConfig::default());
        worker
            .initialize(ShardAssignment {
                worker_id: 0,
                shard_id: 1,
                witness_start: 0,
                witness_len: 0,
                gate_indices: Vec::new(),
                layer_ranges: Vec::new(),
            })
            .unwrap();

        let evaluations = vec![
            FieldElement::new(2),
            FieldElement::new(4),
            FieldElement::new(6),
            FieldElement::new(8),
        ];
        worker.compute_partial_fri(&evaluations, 1).unwrap();
        let folded = worker.continue_fri(FieldElement::new(3)).unwrap();

        let response = worker
            .respond_query(QueryRequest {
                round: 0,
                positions: vec![0, 1],
                fri_layer: 1,
            })
            .unwrap();

        let expected = vec![
            evaluations[0] + FieldElement::new(3) * evaluations[2],
            evaluations[1] + FieldElement::new(3) * evaluations[3],
        ];
        assert_eq!(response.values, expected);
        for (position, path) in response.positions.iter().zip(response.merkle_proofs.iter()) {
            let proof = MerkleProof {
                leaf_index: *position,
                path: path.clone(),
                root: folded.merkle_root,
            };
            assert!(proof.verify(Sha3Hasher::hash_field_element(&expected[*position])));
        }
    }

    #[test]
    fn test_fri_query_rejects_out_of_bounds_position() {
        let mut worker = Worker::new(WorkerConfig::default());
        worker
            .initialize(ShardAssignment {
                worker_id: 0,
                shard_id: 2,
                witness_start: 0,
                witness_len: 0,
                gate_indices: Vec::new(),
                layer_ranges: Vec::new(),
            })
            .unwrap();

        worker
            .compute_partial_fri(&[FieldElement::new(1), FieldElement::new(2)], 1)
            .unwrap();

        assert!(worker
            .respond_query(QueryRequest {
                round: 0,
                positions: vec![2],
                fri_layer: 0,
            })
            .is_err());
    }

    #[test]
    fn test_start_fri_commit_command_uses_witness_shard() {
        let mut worker = Worker::new(WorkerConfig::default());
        worker
            .initialize(ShardAssignment {
                worker_id: 0,
                shard_id: 9,
                witness_start: 0,
                witness_len: 4,
                gate_indices: Vec::new(),
                layer_ranges: Vec::new(),
            })
            .unwrap();
        let witness = vec![
            FieldElement::new(10),
            FieldElement::new(20),
            FieldElement::new(30),
            FieldElement::new(40),
        ];
        worker.set_witness(witness.clone());

        let response = worker
            .process_command(MasterCommand::StartFriCommit {
                polynomial_id: 0,
                blowup_factor: 1,
            })
            .expect("fri commit command should succeed");

        match response {
            WorkerResponse::PartialFri(commitment) => {
                assert_eq!(commitment.shard_id, 9);
                assert_eq!(commitment.evaluations, witness);
                assert_ne!(commitment.merkle_root, HashDigest::zero());
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn test_start_fri_commit_prefers_sumcheck_bookkeeping() {
        let mut worker = Worker::new(WorkerConfig::default());
        worker
            .initialize(ShardAssignment {
                worker_id: 0,
                shard_id: 10,
                witness_start: 0,
                witness_len: 2,
                gate_indices: Vec::new(),
                layer_ranges: Vec::new(),
            })
            .unwrap();
        worker.set_witness(vec![FieldElement::new(10), FieldElement::new(20)]);

        let layer = Layer::new(vec![
            Gate::new(crate::circuit::GateType::Add, 0, 1),
            Gate::new(crate::circuit::GateType::Mul, 0, 1),
        ]);
        worker
            .init_sumcheck_for_layer(
                &layer,
                &[FieldElement::new(9), FieldElement::new(13)],
                &[FieldElement::zero()],
            )
            .unwrap();

        let response = worker
            .process_command(MasterCommand::StartFriCommit {
                polynomial_id: 0,
                blowup_factor: 1,
            })
            .expect("fri commit command should succeed");

        match response {
            WorkerResponse::PartialFri(commitment) => {
                assert_eq!(
                    commitment.evaluations,
                    vec![FieldElement::new(9), FieldElement::zero()]
                );
                assert_ne!(
                    commitment.evaluations,
                    vec![FieldElement::new(10), FieldElement::new(20)]
                );
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
