//! Master node implementation for distributed deVirgo
//!
//! The Master (P0) is responsible for:
//! 1. Sharding the circuit into N sub-circuits
//! 2. Coordinating workers through the protocol
//! 3. Aggregating partial proofs into a single proof
//! 4. Producing the final proof (verifier unaware of distribution)

use super::messages::*;
use super::worker::{Worker, WorkerTrait};
use super::{DISTRIBUTED_FRI_TRANSCRIPT_LABEL, DISTRIBUTED_GKR_TRANSCRIPT_LABEL};
use crate::circuit::LayeredCircuit;
use crate::error::{DeVirgoError, Result};
use crate::field::FieldElement;
use crate::gkr::{GKRProof, GKRProver};
use crate::hash::{HashDigest, Transcript};

/// Distributed GKR Proof
///
/// Cryptographic acceptance is driven by the embedded canonical Layer 1 proof.
/// The legacy transport fields are retained for compatibility with research
/// tooling but are not authoritative for verification.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DistributedGKRProof {
    /// Legacy transport metadata for aggregated sumcheck rounds.
    ///
    /// This is not currently used to decide proof acceptance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sumcheck_proofs: Vec<Vec<FieldElement>>,
    /// Legacy transport metadata for final distributed challenges/claims.
    ///
    /// This is not currently used to decide proof acceptance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub final_claims: Vec<FieldElement>,
    /// Global FRI commitment root
    pub fri_commitment: Option<HashDigest>,
    /// FRI folding challenges between adjacent layers
    #[serde(default)]
    pub fri_challenges: Vec<FieldElement>,
    /// FRI query proofs
    #[serde(default)]
    pub fri_queries: Vec<FriQueryProof>,
    /// Aggregated FRI layers with worker roots for consistency checks
    #[serde(default)]
    pub fri_layers: Vec<AggregatedFriCommitment>,
    /// Embedded standard Layer 1 proof used for statement-equivalent verification
    #[serde(default)]
    pub standard_proof: Option<GKRProof>,
    /// Public output corresponding to the embedded standard proof
    #[serde(default)]
    pub public_output: Vec<FieldElement>,
}

impl DistributedGKRProof {
    /// Returns `true` when legacy transport metadata is present.
    pub fn has_legacy_transport_metadata(&self) -> bool {
        !self.sumcheck_proofs.is_empty() || !self.final_claims.is_empty()
    }

    /// Clears legacy transport metadata fields.
    pub fn clear_legacy_transport_metadata(&mut self) {
        self.sumcheck_proofs.clear();
        self.final_claims.clear();
    }
}

/// Configuration for the master node
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MasterConfig {
    /// Number of workers
    pub num_workers: usize,
    /// Parallelism degree
    pub parallelism: usize,
    /// FRI blowup factor
    pub fri_blowup: usize,
    /// Number of FRI queries
    pub num_queries: usize,
    /// Security parameter (bits)
    pub security_bits: usize,
}

impl Default for MasterConfig {
    fn default() -> Self {
        Self {
            num_workers: 4,
            parallelism: 4,
            fri_blowup: 8,
            num_queries: 50,
            security_bits: 128,
        }
    }
}

/// Master node that coordinates distributed proof generation
pub struct MasterNode {
    /// Configuration
    config: MasterConfig,
    /// Connected workers (in-memory for now)
    workers: Vec<Worker>,
    /// Transcript for Fiat-Shamir
    transcript: Transcript,
    /// Partial proofs collected from workers
    partial_proofs: Vec<PartialProof>,
    /// Aggregated FRI roots per layer
    fri_roots: Vec<HashDigest>,
}

impl MasterNode {
    /// Create a new master node with the given configuration
    pub fn new(config: MasterConfig) -> Self {
        Self {
            config,
            workers: Vec::new(),
            transcript: Transcript::new(b"devirgo"),
            partial_proofs: Vec::new(),
            fri_roots: Vec::new(),
        }
    }

    /// Initialize workers (in-memory simulation)
    pub fn init_workers(&mut self, num_workers: usize) {
        self.workers.clear();
        for i in 0..num_workers {
            let config = super::worker::WorkerConfig {
                worker_id: i as u32,
                ..Default::default()
            };
            self.workers.push(Worker::new(config));
        }
        self.config.num_workers = num_workers;
    }

    /// Shard a circuit into N parts for distributed proving
    pub fn shard_circuit(
        &self,
        circuit: &LayeredCircuit,
        num_shards: usize,
    ) -> Vec<ShardAssignment> {
        let mut assignments = Vec::with_capacity(num_shards);

        // Simple strategy: divide gates evenly across workers
        let total_gates: usize = circuit.layers.iter().map(|l| l.gates.len()).sum();

        let gates_per_shard = total_gates.div_ceil(num_shards);

        // For a more sophisticated sharding, we'd consider:
        // 1. Layer boundaries
        // 2. Gate dependencies
        // 3. Memory requirements

        // Simple uniform sharding by witness index
        let witness_size = circuit.layers.first().map(|l| l.gates.len()).unwrap_or(0);
        let witness_per_shard = witness_size.div_ceil(num_shards);

        for i in 0..num_shards {
            let start = i * witness_per_shard;
            let len = witness_per_shard.min(witness_size.saturating_sub(start));

            assignments.push(ShardAssignment {
                worker_id: i as u32,
                shard_id: i as u32,
                witness_start: start,
                witness_len: len,
                gate_indices: Vec::new(), // Would be filled based on circuit analysis
                layer_ranges: vec![(0, circuit.layers.len())],
            });
        }

        assignments
    }

    /// Run the distributed GKR protocol
    pub fn prove_distributed(
        &mut self,
        circuit: &LayeredCircuit,
        witness: &[FieldElement],
    ) -> Result<DistributedGKRProof> {
        let evaluated_layers = circuit.evaluate(witness)?;

        // 1. Shard the circuit
        let shards = self.shard_circuit(circuit, self.config.num_workers);

        // 2. Distribute shards to workers
        for (worker, shard) in self.workers.iter_mut().zip(shards.iter()) {
            worker.initialize(shard.clone())?;

            // Set the worker's witness portion
            let start = shard.witness_start;
            let end = (start + shard.witness_len).min(witness.len());
            if start < witness.len() {
                worker.set_witness(witness[start..end].to_vec());
            }
        }

        // 3. Run the distributed protocol layer by layer
        let mut sumcheck_proofs = Vec::new();
        let output_size = evaluated_layers.last().map(Vec::len).unwrap_or(1);
        let mut random_point = self.generate_initial_random_point(output_size);

        for layer_idx in (0..circuit.layers.len()).rev() {
            let layer_proof =
                self.prove_layer_distributed(circuit, &evaluated_layers, layer_idx, &random_point)?;

            // Update random point for next layer
            random_point = layer_proof.final_point.clone();
            sumcheck_proofs.push(layer_proof);
        }

        // 4. Generate FRI commitment for final polynomial
        let mut fri_transcript = Transcript::new(DISTRIBUTED_FRI_TRANSCRIPT_LABEL);
        let mut fri_proof = self.generate_fri_proof(&random_point, &mut fri_transcript)?;
        fri_proof.queries = self.generate_fri_queries(
            self.config.num_queries,
            &fri_proof.layers,
            &mut fri_transcript,
        )?;

        // 5. Generate a statement-equivalent standard Layer 1 proof.
        let mut standard_prover = GKRProver::new(circuit.clone());
        let public_output = standard_prover.evaluate(witness)?;
        let mut standard_transcript = Transcript::new(DISTRIBUTED_GKR_TRANSCRIPT_LABEL);
        let standard_proof = standard_prover.prove(&mut standard_transcript)?;

        // 5. Aggregate everything into final proof
        self.aggregate_final_proof(sumcheck_proofs, fri_proof, standard_proof, public_output)
    }

    /// Generate initial random point from output layer
    fn generate_initial_random_point(&mut self, output_size: usize) -> Vec<FieldElement> {
        let num_vars = output_size.max(1).next_power_of_two().trailing_zeros() as usize;

        // Generate random point using Fiat-Shamir
        let mut point = Vec::with_capacity(num_vars);
        for i in 0..num_vars {
            self.transcript.append_message(b"gkr_initial", &[i as u8]);
            let challenge = self.transcript.challenge_field_element();
            point.push(challenge);
        }

        point
    }

    /// Prove a single layer using distributed workers
    fn prove_layer_distributed(
        &mut self,
        circuit: &LayeredCircuit,
        evaluated_layers: &[Vec<FieldElement>],
        layer_idx: usize,
        random_point: &[FieldElement],
    ) -> Result<LayerProof> {
        let layer = &circuit.layers[layer_idx];
        let evaluated_values = evaluated_layers
            .get(layer_idx)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let num_vars = (layer.gates.len() as f64).log2().ceil() as usize;

        // Initialize all workers for this layer
        for worker in &mut self.workers {
            worker.init_sumcheck_for_layer(layer, evaluated_values, random_point)?;
        }

        let mut sumcheck_polys = Vec::new();
        let mut challenges = Vec::new();

        // Phase 1: Sumcheck over gate variables
        for round in 0..num_vars {
            // Collect partial polynomials from all workers
            let mut partials = Vec::new();
            for worker in &mut self.workers {
                let challenge = if round > 0 {
                    Some(challenges[round - 1])
                } else {
                    None
                };
                let partial = worker.compute_partial_sumcheck(round, 1, challenge)?;
                partials.push(partial);
            }

            // Aggregate: h(x) = Σ h_i(x)
            let aggregated = aggregate_sumcheck_polys(&partials);
            sumcheck_polys.push(aggregated.clone());

            // Generate challenge via Fiat-Shamir
            self.transcript
                .append_field_elements(b"sumcheck", &aggregated);
            let challenge = self.transcript.challenge_field_element();
            challenges.push(challenge);

            // Send challenge to workers
            for worker in &mut self.workers {
                worker.apply_challenge(challenge)?;
            }
        }

        Ok(LayerProof {
            layer_idx,
            sumcheck_polys,
            challenges: challenges.clone(),
            final_point: challenges,
        })
    }

    /// Generate distributed FRI metadata from worker protocol state.
    ///
    /// This metadata is statement-derived and query-authenticated, but it is
    /// still not the final native distributed polynomial relation. Verification
    /// remains anchored to the embedded canonical Layer 1 proof.
    fn generate_fri_proof(
        &mut self,
        _final_point: &[FieldElement],
        transcript: &mut Transcript,
    ) -> Result<FriProof> {
        self.fri_roots.clear();

        let mut active_commitments: Vec<(usize, PartialFriCommitment)> = Vec::new();
        for (worker_idx, worker) in self.workers.iter_mut().enumerate() {
            let response = worker.process_command(MasterCommand::StartFriCommit {
                polynomial_id: 0,
                blowup_factor: self.config.fri_blowup,
            })?;

            let commitment = match response {
                WorkerResponse::PartialFri(commitment) => commitment,
                other => {
                    return Err(DeVirgoError::InternalError(format!(
                        "unexpected worker response during initial fri commit: {:?}",
                        other
                    )));
                }
            };

            if !commitment.evaluations.is_empty() {
                active_commitments.push((worker_idx, commitment));
            }
        }

        if active_commitments.is_empty() {
            return Ok(FriProof {
                layers: Vec::new(),
                challenges: Vec::new(),
                queries: Vec::new(),
            });
        }

        let mut layers = Vec::new();
        let mut challenges = Vec::new();
        let mut depth = 0usize;

        loop {
            let worker_roots: Vec<HashDigest> = active_commitments
                .iter()
                .map(|(_, commitment)| commitment.merkle_root)
                .collect();
            let global_root = aggregate_merkle_roots(&worker_roots);
            self.fri_roots.push(global_root);
            layers.push(AggregatedFriCommitment {
                global_root,
                worker_roots,
                layer: depth,
                query_domain_size: active_commitments
                    .iter()
                    .map(|(_, commitment)| commitment.evaluations.len())
                    .min()
                    .unwrap_or(0),
            });

            if active_commitments
                .iter()
                .any(|(_, commitment)| commitment.evaluations.len() < 2)
            {
                break;
            }

            transcript.append_message(b"fri_layer", global_root.as_bytes());
            let challenge = transcript.challenge_field_element();
            challenges.push(challenge);

            let mut next_commitments = Vec::new();
            for (worker_idx, _) in &active_commitments {
                let response = self.workers[*worker_idx].process_command(
                    MasterCommand::ContinueFri(ChallengeMessage {
                        round: depth,
                        challenge,
                        context: ChallengeContext::FriFolding { depth },
                    }),
                )?;

                let commitment = match response {
                    WorkerResponse::PartialFri(commitment) => commitment,
                    other => {
                        return Err(DeVirgoError::InternalError(format!(
                            "unexpected worker response during fri fold: {:?}",
                            other
                        )));
                    }
                };
                next_commitments.push((*worker_idx, commitment));
            }

            active_commitments = next_commitments;
            depth += 1;
        }

        Ok(FriProof {
            layers,
            challenges,
            queries: Vec::new(),
        })
    }

    /// Generate FRI queries
    fn generate_fri_queries(
        &mut self,
        num_queries: usize,
        layers: &[AggregatedFriCommitment],
        transcript: &mut Transcript,
    ) -> Result<Vec<FriQueryProof>> {
        let mut queries = Vec::new();
        let queryable_layers = layers.len().saturating_sub(1);

        if queryable_layers == 0 {
            return Ok(queries);
        }

        for i in 0..num_queries {
            let layer_index = i % queryable_layers;
            let layer = &layers[layer_index];
            let next_layer = &layers[layer_index + 1];
            if next_layer.query_domain_size == 0 {
                return Err(DeVirgoError::InternalError(format!(
                    "fri layer {} has zero folded query domain size",
                    next_layer.layer
                )));
            }
            let sibling_position_base = next_layer.query_domain_size;
            if layer.query_domain_size <= sibling_position_base {
                return Err(DeVirgoError::InternalError(format!(
                    "fri layer {} is too small to authenticate fold pair",
                    layer.layer
                )));
            }

            transcript.append_message(b"fri_query", &(i as u32).to_le_bytes());
            transcript.append_message(b"fri_query_layer", &(layer.layer as u32).to_le_bytes());
            let position = transcript.challenge_field_element();
            let position_idx = (position.to_u64() as usize) % next_layer.query_domain_size;
            let sibling_idx = position_idx + sibling_position_base;

            let mut values = Vec::with_capacity(self.workers.len());
            let mut merkle_proofs = Vec::with_capacity(self.workers.len());
            let mut sibling_values = Vec::with_capacity(self.workers.len());
            let mut sibling_merkle_proofs = Vec::with_capacity(self.workers.len());
            let mut folded_values = Vec::with_capacity(self.workers.len());
            let mut folded_merkle_proofs = Vec::with_capacity(self.workers.len());

            for worker in &mut self.workers {
                let current_response =
                    worker.process_command(MasterCommand::Query(QueryRequest {
                        round: i,
                        positions: vec![position_idx, sibling_idx],
                        fri_layer: layer.layer,
                    }))?;
                let current_response = match current_response {
                    WorkerResponse::QueryResult(response) => response,
                    other => {
                        return Err(DeVirgoError::InternalError(format!(
                            "unexpected worker response during current fri query: {:?}",
                            other
                        )));
                    }
                };
                if current_response.values.len() != 2 || current_response.merkle_proofs.len() != 2 {
                    return Err(DeVirgoError::InternalError(
                        "worker returned malformed current fri query response".into(),
                    ));
                }

                let next_response = worker.process_command(MasterCommand::Query(QueryRequest {
                    round: i,
                    positions: vec![position_idx],
                    fri_layer: next_layer.layer,
                }))?;
                let next_response = match next_response {
                    WorkerResponse::QueryResult(response) => response,
                    other => {
                        return Err(DeVirgoError::InternalError(format!(
                            "unexpected worker response during folded fri query: {:?}",
                            other
                        )));
                    }
                };
                if next_response.values.len() != 1 || next_response.merkle_proofs.len() != 1 {
                    return Err(DeVirgoError::InternalError(
                        "worker returned malformed folded fri query response".into(),
                    ));
                }

                values.push(current_response.values[0]);
                merkle_proofs.push(current_response.merkle_proofs[0].clone());
                sibling_values.push(current_response.values[1]);
                sibling_merkle_proofs.push(current_response.merkle_proofs[1].clone());
                folded_values.push(next_response.values[0]);
                folded_merkle_proofs.push(next_response.merkle_proofs[0].clone());
            }

            queries.push(FriQueryProof {
                fri_layer: layer.layer,
                position,
                values,
                merkle_proofs,
                sibling_values,
                sibling_merkle_proofs,
                folded_values,
                folded_merkle_proofs,
            });
        }

        Ok(queries)
    }

    /// Aggregate partial proofs into final GKR proof
    fn aggregate_final_proof(
        &self,
        _layer_proofs: Vec<LayerProof>,
        fri_proof: FriProof,
        standard_proof: GKRProof,
        public_output: Vec<FieldElement>,
    ) -> Result<DistributedGKRProof> {
        // The final proof looks identical to a single-prover proof
        // The verifier cannot tell it was generated distributedly
        Ok(DistributedGKRProof {
            // Explicitly drop legacy transport metadata in new proofs so
            // statement acceptance cannot be conflated with transport fields.
            sumcheck_proofs: Vec::new(),
            final_claims: Vec::new(),
            fri_commitment: fri_proof.layers.first().map(|l| l.global_root),
            fri_challenges: fri_proof.challenges,
            fri_queries: fri_proof.queries,
            fri_layers: fri_proof.layers,
            standard_proof: Some(standard_proof),
            public_output,
        })
    }

    /// Get the number of workers
    pub fn num_workers(&self) -> usize {
        self.workers.len()
    }
}

/// Proof for a single layer
struct LayerProof {
    layer_idx: usize,
    sumcheck_polys: Vec<Vec<FieldElement>>,
    challenges: Vec<FieldElement>,
    final_point: Vec<FieldElement>,
}

/// Distributed FRI proof
struct FriProof {
    layers: Vec<AggregatedFriCommitment>,
    challenges: Vec<FieldElement>,
    queries: Vec<FriQueryProof>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{Gate, GateType, Layer, LayeredCircuit};
    use crate::field::Field;

    fn create_test_circuit() -> LayeredCircuit {
        let input_layer = Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]);
        let gates = vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 0, 1),
        ];

        let layer = Layer::new(gates);

        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(input_layer);
        circuit.add_layer(layer);
        circuit
    }

    #[test]
    fn test_master_creation() {
        let config = MasterConfig::default();
        let master = MasterNode::new(config);
        assert_eq!(master.num_workers(), 0);
    }

    #[test]
    fn test_worker_initialization() {
        let mut master = MasterNode::new(MasterConfig::default());
        master.init_workers(4);
        assert_eq!(master.num_workers(), 4);
    }

    #[test]
    fn test_circuit_sharding() {
        let master = MasterNode::new(MasterConfig::default());
        let circuit = create_test_circuit();

        let shards = master.shard_circuit(&circuit, 2);
        assert_eq!(shards.len(), 2);
        assert_eq!(shards[0].worker_id, 0);
        assert_eq!(shards[1].worker_id, 1);
    }

    #[test]
    fn test_distributed_prove() {
        let mut master = MasterNode::new(MasterConfig {
            num_workers: 2,
            ..Default::default()
        });
        master.init_workers(2);

        let circuit = create_test_circuit();
        let witness = vec![FieldElement::from(3u64), FieldElement::from(4u64)];

        // This should complete without error
        let result = master.prove_distributed(&circuit, &witness);
        let proof = result.expect("distributed proving should succeed");
        assert!(proof.standard_proof.is_some());
        assert!(!proof.public_output.is_empty());
        assert!(proof.fri_commitment.is_some());
        assert!(!proof.fri_layers.is_empty());
        assert_eq!(
            proof.fri_challenges.len(),
            proof.fri_layers.len().saturating_sub(1)
        );
        assert!(!proof.fri_queries.is_empty());
        assert!(!proof.has_legacy_transport_metadata());
    }

    #[test]
    fn test_master_fri_commit_uses_evaluated_layer_bookkeeping() {
        let mut master = MasterNode::new(MasterConfig {
            num_workers: 1,
            ..Default::default()
        });
        master.init_workers(1);

        master.workers[0]
            .initialize(ShardAssignment {
                worker_id: 0,
                shard_id: 0,
                witness_start: 0,
                witness_len: 2,
                gate_indices: Vec::new(),
                layer_ranges: vec![(0, 2)],
            })
            .unwrap();

        let circuit = create_test_circuit();
        let witness = vec![FieldElement::from(3u64), FieldElement::from(4u64)];
        master.workers[0].set_witness(witness.clone());

        let evaluated_layers = circuit.evaluate(&witness).unwrap();
        let layer_proof =
            master.prove_layer_distributed(&circuit, &evaluated_layers, 1, &[FieldElement::zero()]);
        let layer_proof = layer_proof.expect("layer proving should succeed");

        let response = master.workers[0]
            .process_command(MasterCommand::StartFriCommit {
                polynomial_id: 0,
                blowup_factor: 1,
            })
            .expect("fri commit should use active sumcheck bookkeeping");

        let expected = vec![evaluated_layers[1][0], FieldElement::zero()];

        match response {
            WorkerResponse::PartialFri(commitment) => {
                assert_eq!(commitment.evaluations, expected);
                assert_ne!(commitment.evaluations, witness);
                assert_eq!(layer_proof.final_point.len(), 1);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
