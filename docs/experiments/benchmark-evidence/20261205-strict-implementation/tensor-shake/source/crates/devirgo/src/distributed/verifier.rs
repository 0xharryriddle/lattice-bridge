//! Distributed Verifier for deVirgo
//!
//! This module verifies distributed GKR proofs by delegating statement checking
//! to an embedded canonical Layer 1 proof while separately validating the
//! distributed metadata that is already fully specified.
//!
//! ## Verification Process
//!
//! 1. Verify the embedded canonical Layer 1 proof
//! 2. Verify aggregated FRI roots when they are present
//! 3. Fail closed on distributed metadata that does not yet have a sound verifier

use super::master::DistributedGKRProof;
use super::messages::*;
use super::{DISTRIBUTED_FRI_TRANSCRIPT_LABEL, DISTRIBUTED_GKR_TRANSCRIPT_LABEL};
use crate::circuit::LayeredCircuit;
use crate::error::{DeVirgoError, Result};
use crate::field::{Field, FieldElement};
use crate::gkr::{GKRProof, GKRVerifier};
use crate::hash::{HashDigest, Hasher, Sha3Hasher, Transcript};
use crate::merkle::MerkleProof;

/// Configuration for the distributed verifier
#[derive(Clone, Debug)]
pub struct DistributedVerifierConfig {
    /// Number of FRI queries to verify
    pub num_queries: usize,
    /// Security parameter (bits)
    pub security_bits: usize,
    /// RS code rate
    pub rs_code_rate: usize,
    /// Maximum FRI depth
    pub max_fri_depth: usize,
    /// Whether to allow legacy transport metadata fields
    /// (`sumcheck_proofs`, `final_claims`) in distributed proofs.
    ///
    /// Default is fail-closed (`false`) for production safety.
    pub allow_legacy_transport_metadata: bool,
}

impl Default for DistributedVerifierConfig {
    fn default() -> Self {
        Self {
            num_queries: 50,
            security_bits: 128,
            rs_code_rate: 5,
            max_fri_depth: 30,
            allow_legacy_transport_metadata: false,
        }
    }
}

/// Verifier for distributed GKR proofs.
///
/// The current production-safe boundary is:
/// - distributed metadata must be internally consistent
/// - the embedded standard Layer 1 proof must verify against the same circuit,
///   transcript domain, inputs, and public output
pub struct DistributedVerifier {
    /// Configuration
    config: DistributedVerifierConfig,
    /// The circuit being verified
    circuit: LayeredCircuit,
    /// Transcript for Fiat-Shamir
    transcript: Transcript,
}

impl DistributedVerifier {
    /// Create a new distributed verifier
    pub fn new(circuit: LayeredCircuit, config: DistributedVerifierConfig) -> Self {
        Self {
            config,
            circuit,
            transcript: Transcript::new(b"devirgo"),
        }
    }

    /// Verify a distributed GKR proof.
    pub fn verify(
        &mut self,
        proof: &DistributedGKRProof,
        inputs: &[FieldElement],
        claimed_output: &[FieldElement],
    ) -> Result<bool> {
        self.verify_legacy_transport_metadata_policy(proof)?;

        if proof.public_output != claimed_output {
            return Err(DeVirgoError::VerificationError(
                "distributed public output mismatch".into(),
            ));
        }

        self.verify_embedded_standard_proof(proof, inputs, claimed_output)?;
        self.verify_fri_metadata(proof)?;

        Ok(true)
    }

    fn verify_legacy_transport_metadata_policy(&self, proof: &DistributedGKRProof) -> Result<()> {
        if self.config.allow_legacy_transport_metadata {
            return Ok(());
        }

        if proof.has_legacy_transport_metadata() {
            return Err(DeVirgoError::VerificationError(
                "legacy distributed transport metadata is not allowed by verifier policy".into(),
            ));
        }

        Ok(())
    }

    /// Verify the distributed FRI metadata that is already fully specified.
    fn verify_fri_metadata(&mut self, proof: &DistributedGKRProof) -> Result<()> {
        self.transcript = Transcript::new(DISTRIBUTED_FRI_TRANSCRIPT_LABEL);

        if proof.fri_layers.is_empty() {
            if proof.fri_commitment.is_some()
                || !proof.fri_challenges.is_empty()
                || !proof.fri_queries.is_empty()
            {
                return Err(DeVirgoError::VerificationError(
                    "fri metadata present without aggregated layers".into(),
                ));
            }
            return Ok(());
        }

        let root = proof
            .fri_commitment
            .as_ref()
            .ok_or_else(|| DeVirgoError::VerificationError("Missing FRI commitment".into()))?;

        if *root != proof.fri_layers[0].global_root {
            return Err(DeVirgoError::VerificationError(
                "top-level fri commitment mismatch".into(),
            ));
        }
        let queryable_layers = proof.fri_layers.len().saturating_sub(1);

        if proof.fri_challenges.len() != queryable_layers {
            return Err(DeVirgoError::VerificationError(
                "fri challenge count does not match layer transitions".into(),
            ));
        }
        if queryable_layers == 0 {
            if !proof.fri_queries.is_empty() {
                return Err(DeVirgoError::VerificationError(
                    "terminal fri proof must not contain query metadata".into(),
                ));
            }
        } else if proof.fri_queries.len() != self.config.num_queries {
            return Err(DeVirgoError::VerificationError(format!(
                "fri query count mismatch: expected {}, got {}",
                self.config.num_queries,
                proof.fri_queries.len()
            )));
        }

        for (layer_index, layer) in proof.fri_layers.iter().enumerate() {
            verify_aggregated_fri(&layer.worker_roots, &layer.global_root)?;

            if layer_index < queryable_layers {
                self.transcript
                    .append_message(b"fri_layer", layer.global_root.as_bytes());
                let expected_challenge = self.transcript.challenge_field_element();
                if proof.fri_challenges[layer_index] != expected_challenge {
                    return Err(DeVirgoError::VerificationError(format!(
                        "fri challenge mismatch at layer {}",
                        layer.layer
                    )));
                }
            }
        }

        for (query_index, query) in proof.fri_queries.iter().enumerate() {
            let expected_layer = &proof.fri_layers[query_index % queryable_layers];
            self.transcript
                .append_message(b"fri_query", &(query_index as u32).to_le_bytes());
            self.transcript.append_message(
                b"fri_query_layer",
                &(expected_layer.layer as u32).to_le_bytes(),
            );
            let expected_position = self.transcript.challenge_field_element();

            if query.fri_layer != expected_layer.layer {
                return Err(DeVirgoError::VerificationError(format!(
                    "fri query {} references unexpected layer {}",
                    query_index, query.fri_layer
                )));
            }
            if query.position != expected_position {
                return Err(DeVirgoError::VerificationError(format!(
                    "fri query {} position mismatch",
                    query_index
                )));
            }

            self.verify_fri_query(query, &proof.fri_layers, &proof.fri_challenges)?;
        }

        Ok(())
    }

    fn verify_fri_query(
        &self,
        query: &FriQueryProof,
        layers: &[AggregatedFriCommitment],
        challenges: &[FieldElement],
    ) -> Result<()> {
        let layer_index = layers
            .iter()
            .position(|layer| layer.layer == query.fri_layer)
            .ok_or_else(|| {
                DeVirgoError::VerificationError(format!(
                    "fri query references unknown layer {}",
                    query.fri_layer
                ))
            })?;
        let layer = &layers[layer_index];
        let next_layer = layers.get(layer_index + 1).ok_or_else(|| {
            DeVirgoError::VerificationError(format!(
                "fri query references terminal layer {} without folded successor",
                query.fri_layer
            ))
        })?;
        let challenge = *challenges.get(layer_index).ok_or_else(|| {
            DeVirgoError::VerificationError(format!(
                "missing fri challenge for layer {}",
                query.fri_layer
            ))
        })?;

        if next_layer.query_domain_size == 0 {
            return Err(DeVirgoError::VerificationError(format!(
                "fri layer {} has zero folded query domain size",
                next_layer.layer
            )));
        }

        let position = (query.position.to_u64() as usize) % next_layer.query_domain_size;
        let sibling_position = position + next_layer.query_domain_size;
        if sibling_position >= layer.query_domain_size {
            return Err(DeVirgoError::VerificationError(format!(
                "fri query sibling position {} out of bounds for layer {}",
                sibling_position, layer.layer
            )));
        }

        if query.values.len() != layer.worker_roots.len()
            || query.merkle_proofs.len() != layer.worker_roots.len()
            || query.sibling_values.len() != layer.worker_roots.len()
            || query.sibling_merkle_proofs.len() != layer.worker_roots.len()
            || query.folded_values.len() != next_layer.worker_roots.len()
            || query.folded_merkle_proofs.len() != next_layer.worker_roots.len()
        {
            return Err(DeVirgoError::VerificationError(format!(
                "fri query arity mismatch for layer {}",
                layer.layer
            )));
        }

        for ((((value, path), sibling_value), sibling_path), root) in query
            .values
            .iter()
            .zip(query.merkle_proofs.iter())
            .zip(query.sibling_values.iter())
            .zip(query.sibling_merkle_proofs.iter())
            .zip(layer.worker_roots.iter())
        {
            let proof = MerkleProof {
                leaf_index: position,
                path: path.clone(),
                root: *root,
            };

            if !proof.verify(Sha3Hasher::hash_field_element(value)) {
                return Err(DeVirgoError::VerificationError(format!(
                    "fri query authentication failed for layer {} at position {}",
                    layer.layer, position
                )));
            }

            let sibling_proof = MerkleProof {
                leaf_index: sibling_position,
                path: sibling_path.clone(),
                root: *root,
            };
            if !sibling_proof.verify(Sha3Hasher::hash_field_element(sibling_value)) {
                return Err(DeVirgoError::VerificationError(format!(
                    "fri sibling authentication failed for layer {} at position {}",
                    layer.layer, sibling_position
                )));
            }
        }

        for ((value, path), root) in query
            .folded_values
            .iter()
            .zip(query.folded_merkle_proofs.iter())
            .zip(next_layer.worker_roots.iter())
        {
            let proof = MerkleProof {
                leaf_index: position,
                path: path.clone(),
                root: *root,
            };

            if !proof.verify(Sha3Hasher::hash_field_element(value)) {
                return Err(DeVirgoError::VerificationError(format!(
                    "fri folded authentication failed for layer {} at position {}",
                    next_layer.layer, position
                )));
            }
        }

        for ((left, right), folded) in query
            .values
            .iter()
            .zip(query.sibling_values.iter())
            .zip(query.folded_values.iter())
        {
            if *folded != *left + challenge * *right {
                return Err(DeVirgoError::VerificationError(format!(
                    "fri fold relation failed for layer {}",
                    layer.layer
                )));
            }
        }

        Ok(())
    }

    fn verify_embedded_standard_proof(
        &self,
        proof: &DistributedGKRProof,
        inputs: &[FieldElement],
        claimed_output: &[FieldElement],
    ) -> Result<()> {
        let standard_proof = proof.standard_proof.as_ref().ok_or_else(|| {
            DeVirgoError::VerificationError(
                "distributed proof is missing embedded gkr proof".into(),
            )
        })?;
        let output_claim = claimed_output.first().copied().ok_or_else(|| {
            DeVirgoError::VerificationError("distributed verification requires one output".into())
        })?;

        let mut verifier = GKRVerifier::new(self.circuit.clone());
        let mut transcript = Transcript::new(DISTRIBUTED_GKR_TRANSCRIPT_LABEL);
        verifier.verify(standard_proof, inputs, output_claim, &mut transcript)?;

        Ok(())
    }

    /// Convert a distributed proof to a standard GKR proof for verification
    ///
    /// This allows using the standard GKR verifier if needed
    pub fn to_standard_proof(proof: &DistributedGKRProof) -> Result<GKRProof> {
        proof.standard_proof.clone().ok_or_else(|| {
            DeVirgoError::VerificationError(
                "distributed proof does not include an embedded gkr proof".into(),
            )
        })
    }
}

/// Verify aggregated FRI commitments from multiple workers
///
/// In deVirgo, each worker commits to their portion of the polynomial.
/// The master aggregates these commitments, and the verifier checks
/// the aggregated commitment.
pub fn verify_aggregated_fri(
    worker_roots: &[HashDigest],
    aggregated_root: &HashDigest,
) -> Result<bool> {
    if worker_roots.is_empty() {
        return Err(DeVirgoError::VerificationError(
            "No worker roots to verify".into(),
        ));
    }

    let recomputed = aggregate_merkle_roots(worker_roots);

    if &recomputed != aggregated_root {
        return Err(DeVirgoError::VerificationError(
            "Aggregated FRI root mismatch".into(),
        ));
    }

    Ok(true)
}

/// Verify that sumcheck polynomials were correctly aggregated
///
/// h(x) = Σ_i h_i(x) where h_i comes from worker i
pub fn verify_sumcheck_aggregation(
    partial_polys: &[Vec<FieldElement>],
    aggregated_poly: &[FieldElement],
) -> Result<bool> {
    if partial_polys.is_empty() {
        return Err(DeVirgoError::VerificationError(
            "No partial polynomials to verify".into(),
        ));
    }

    let degree = aggregated_poly.len();

    // Sum all partial polynomials
    let mut sum = vec![FieldElement::zero(); degree];
    for partial in partial_polys {
        if partial.len() != degree {
            return Err(DeVirgoError::VerificationError(
                "Partial polynomial degree mismatch".into(),
            ));
        }
        for (i, coeff) in partial.iter().enumerate() {
            sum[i] += *coeff;
        }
    }

    // Check equality
    for (i, (s, a)) in sum.iter().zip(aggregated_poly.iter()).enumerate() {
        if s != a {
            return Err(DeVirgoError::VerificationError(format!(
                "Aggregation mismatch at coefficient {}",
                i
            )));
        }
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::{CircuitBuilder, Gate, GateType};
    use crate::distributed::{MasterConfig, MasterNode};
    use crate::gkr::GKRProver;
    use crate::merkle::MerkleTree;

    #[test]
    fn test_distributed_verifier_creation() {
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(4);
        let circuit = builder.build();

        let config = DistributedVerifierConfig::default();
        let _verifier = DistributedVerifier::new(circuit, config);
    }

    #[test]
    fn test_sumcheck_aggregation() {
        // Two workers with partial polynomials
        let partial1 = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
        ];
        let partial2 = vec![
            FieldElement::new(4),
            FieldElement::new(5),
            FieldElement::new(6),
        ];

        // Aggregated should be [5, 7, 9]
        let aggregated = vec![
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(9),
        ];

        let result = verify_sumcheck_aggregation(&[partial1, partial2], &aggregated);
        assert!(result.is_ok());
    }

    #[test]
    fn test_aggregated_fri_verification() {
        let root1 = HashDigest::from_bytes([1u8; 32]);
        let root2 = HashDigest::from_bytes([2u8; 32]);

        let aggregated = aggregate_merkle_roots(&[root1, root2]);

        let result = verify_aggregated_fri(&[root1, root2], &aggregated);
        assert!(result.is_ok());
    }

    fn create_simple_circuit() -> (
        LayeredCircuit,
        Vec<FieldElement>,
        Vec<FieldElement>,
        GKRProof,
    ) {
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(4);
        builder.add_layer(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]);
        builder.add_layer(vec![Gate::new(GateType::Add, 0, 1)]);
        let circuit = builder.build();
        let inputs = vec![
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(2),
        ];

        let mut prover = GKRProver::new(circuit.clone());
        let outputs = prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(DISTRIBUTED_GKR_TRANSCRIPT_LABEL);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");

        (circuit, inputs, outputs, proof)
    }

    #[test]
    fn test_distributed_verifier_accepts_embedded_standard_proof() {
        let (circuit, inputs, outputs, standard_proof) = create_simple_circuit();
        let proof = DistributedGKRProof {
            sumcheck_proofs: Vec::new(),
            final_claims: Vec::new(),
            fri_commitment: None,
            fri_challenges: Vec::new(),
            fri_queries: Vec::new(),
            fri_layers: Vec::new(),
            standard_proof: Some(standard_proof),
            public_output: outputs.clone(),
        };

        let mut verifier = DistributedVerifier::new(circuit, DistributedVerifierConfig::default());
        assert!(verifier
            .verify(&proof, &inputs, &outputs)
            .expect("verification should succeed"));
    }

    #[test]
    fn test_distributed_verifier_demotes_legacy_transport_metadata() {
        let (circuit, inputs, outputs, standard_proof) = create_simple_circuit();
        let proof = DistributedGKRProof {
            sumcheck_proofs: vec![vec![
                FieldElement::new(99),
                FieldElement::new(98),
                FieldElement::new(97),
            ]],
            final_claims: vec![FieldElement::new(123456)],
            fri_commitment: None,
            fri_challenges: Vec::new(),
            fri_queries: Vec::new(),
            fri_layers: Vec::new(),
            standard_proof: Some(standard_proof),
            public_output: outputs.clone(),
        };

        let config = DistributedVerifierConfig {
            allow_legacy_transport_metadata: true,
            ..DistributedVerifierConfig::default()
        };
        let mut verifier = DistributedVerifier::new(circuit, config);
        assert!(verifier.verify(&proof, &inputs, &outputs).expect(
            "legacy transport metadata should be allowed only under explicit compatibility mode"
        ));
    }

    #[test]
    fn test_distributed_verifier_rejects_legacy_transport_metadata_by_default() {
        let (circuit, inputs, outputs, standard_proof) = create_simple_circuit();
        let proof = DistributedGKRProof {
            sumcheck_proofs: vec![vec![
                FieldElement::new(99),
                FieldElement::new(98),
                FieldElement::new(97),
            ]],
            final_claims: vec![FieldElement::new(123456)],
            fri_commitment: None,
            fri_challenges: Vec::new(),
            fri_queries: Vec::new(),
            fri_layers: Vec::new(),
            standard_proof: Some(standard_proof),
            public_output: outputs.clone(),
        };

        let mut verifier = DistributedVerifier::new(circuit, DistributedVerifierConfig::default());
        let error = verifier
            .verify(&proof, &inputs, &outputs)
            .expect_err("default verifier policy should reject legacy transport metadata");
        assert!(error
            .to_string()
            .contains("legacy distributed transport metadata"));
    }

    #[test]
    fn test_distributed_verifier_rejects_tampered_embedded_standard_proof() {
        let (circuit, inputs, outputs, mut standard_proof) = create_simple_circuit();
        standard_proof.initial_claim += FieldElement::one();

        let proof = DistributedGKRProof {
            sumcheck_proofs: Vec::new(),
            final_claims: Vec::new(),
            fri_commitment: None,
            fri_challenges: Vec::new(),
            fri_queries: Vec::new(),
            fri_layers: Vec::new(),
            standard_proof: Some(standard_proof),
            public_output: outputs.clone(),
        };

        let mut verifier = DistributedVerifier::new(circuit, DistributedVerifierConfig::default());
        assert!(verifier.verify(&proof, &inputs, &outputs).is_err());
    }

    #[test]
    fn test_distributed_verifier_rejects_mismatched_fri_root() {
        let (circuit, inputs, outputs, standard_proof) = create_simple_circuit();
        let root1 = HashDigest::from_bytes([1u8; 32]);
        let root2 = HashDigest::from_bytes([2u8; 32]);
        let proof = DistributedGKRProof {
            sumcheck_proofs: Vec::new(),
            final_claims: Vec::new(),
            fri_commitment: Some(HashDigest::from_bytes([9u8; 32])),
            fri_challenges: Vec::new(),
            fri_queries: Vec::new(),
            fri_layers: vec![AggregatedFriCommitment {
                global_root: aggregate_merkle_roots(&[root1, root2]),
                worker_roots: vec![root1, root2],
                layer: 0,
                query_domain_size: 1,
            }],
            standard_proof: Some(standard_proof),
            public_output: outputs.clone(),
        };

        let mut verifier = DistributedVerifier::new(circuit, DistributedVerifierConfig::default());
        assert!(verifier.verify(&proof, &inputs, &outputs).is_err());
    }

    #[test]
    fn test_distributed_verifier_rejects_missing_embedded_standard_proof() {
        let (circuit, inputs, outputs, _standard_proof) = create_simple_circuit();
        let proof = DistributedGKRProof {
            sumcheck_proofs: Vec::new(),
            final_claims: Vec::new(),
            fri_commitment: None,
            fri_challenges: Vec::new(),
            fri_queries: Vec::new(),
            fri_layers: Vec::new(),
            standard_proof: None,
            public_output: outputs.clone(),
        };

        let mut verifier = DistributedVerifier::new(circuit, DistributedVerifierConfig::default());
        assert!(verifier.verify(&proof, &inputs, &outputs).is_err());
    }

    #[test]
    fn test_distributed_verifier_accepts_master_produced_proof() {
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(4);
        builder.add_layer(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]);
        builder.add_layer(vec![Gate::new(GateType::Add, 0, 1)]);
        let circuit = builder.build();
        let inputs = vec![
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(2),
        ];

        let mut master = MasterNode::new(MasterConfig {
            num_workers: 2,
            ..Default::default()
        });
        master.init_workers(2);
        let proof = master
            .prove_distributed(&circuit, &inputs)
            .expect("master proving should succeed");

        assert!(proof.fri_commitment.is_some());
        assert!(!proof.fri_layers.is_empty());
        assert_eq!(
            proof.fri_challenges.len(),
            proof.fri_layers.len().saturating_sub(1)
        );
        assert!(!proof.fri_queries.is_empty());

        let outputs = proof.public_output.clone();
        let mut verifier = DistributedVerifier::new(circuit, DistributedVerifierConfig::default());
        assert!(verifier
            .verify(&proof, &inputs, &outputs)
            .expect("verification should succeed"));
    }

    #[test]
    fn test_distributed_verifier_rejects_tampered_fri_query_value() {
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(4);
        builder.add_layer(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]);
        builder.add_layer(vec![Gate::new(GateType::Add, 0, 1)]);
        let circuit = builder.build();
        let inputs = vec![
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(2),
        ];

        let mut master = MasterNode::new(MasterConfig {
            num_workers: 2,
            ..Default::default()
        });
        master.init_workers(2);
        let mut proof = master
            .prove_distributed(&circuit, &inputs)
            .expect("master proving should succeed");
        proof.fri_queries[0].values[0] += FieldElement::one();

        let outputs = proof.public_output.clone();
        let mut verifier = DistributedVerifier::new(circuit, DistributedVerifierConfig::default());
        assert!(verifier.verify(&proof, &inputs, &outputs).is_err());
    }

    #[test]
    fn test_distributed_verifier_rejects_tampered_fri_challenge() {
        let (circuit, inputs, outputs, standard_proof) = create_simple_circuit();
        let alpha = FieldElement::new(7);
        let current_values = vec![FieldElement::new(2), FieldElement::new(3)];
        let folded_values = vec![current_values[0] + alpha * current_values[1]];

        let current_tree = MerkleTree::new(
            &current_values
                .iter()
                .map(Sha3Hasher::hash_field_element)
                .collect::<Vec<_>>(),
        )
        .expect("current tree should build");
        let folded_tree = MerkleTree::new(
            &folded_values
                .iter()
                .map(Sha3Hasher::hash_field_element)
                .collect::<Vec<_>>(),
        )
        .expect("folded tree should build");

        let mut proof = DistributedGKRProof {
            sumcheck_proofs: Vec::new(),
            final_claims: Vec::new(),
            fri_commitment: Some(current_tree.root()),
            fri_challenges: vec![alpha],
            fri_queries: vec![FriQueryProof {
                fri_layer: 0,
                position: FieldElement::zero(),
                values: vec![current_values[0]],
                merkle_proofs: vec![current_tree.prove(0).unwrap().path],
                sibling_values: vec![current_values[1]],
                sibling_merkle_proofs: vec![current_tree.prove(1).unwrap().path],
                folded_values: folded_values.clone(),
                folded_merkle_proofs: vec![folded_tree.prove(0).unwrap().path],
            }],
            fri_layers: vec![
                AggregatedFriCommitment {
                    global_root: current_tree.root(),
                    worker_roots: vec![current_tree.root()],
                    layer: 0,
                    query_domain_size: 2,
                },
                AggregatedFriCommitment {
                    global_root: folded_tree.root(),
                    worker_roots: vec![folded_tree.root()],
                    layer: 1,
                    query_domain_size: 1,
                },
            ],
            standard_proof: Some(standard_proof),
            public_output: outputs.clone(),
        };
        proof.fri_challenges[0] += FieldElement::one();

        let mut verifier = DistributedVerifier::new(circuit, DistributedVerifierConfig::default());
        assert!(verifier.verify(&proof, &inputs, &outputs).is_err());
    }

    #[test]
    fn test_distributed_verifier_rejects_tampered_fri_query_position() {
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(4);
        builder.add_layer(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]);
        builder.add_layer(vec![Gate::new(GateType::Add, 0, 1)]);
        let circuit = builder.build();
        let inputs = vec![
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(2),
        ];

        let mut master = MasterNode::new(MasterConfig {
            num_workers: 2,
            ..Default::default()
        });
        master.init_workers(2);
        let mut proof = master
            .prove_distributed(&circuit, &inputs)
            .expect("master proving should succeed");
        proof.fri_queries[0].position += FieldElement::one();

        let outputs = proof.public_output.clone();
        let mut verifier = DistributedVerifier::new(circuit, DistributedVerifierConfig::default());
        assert!(verifier.verify(&proof, &inputs, &outputs).is_err());
    }
}
