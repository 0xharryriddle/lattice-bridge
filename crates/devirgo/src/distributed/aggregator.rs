//! Aggregator for combining partial proofs
//!
//! The Aggregator is responsible for:
//! 1. Combining partial sumcheck polynomials h(x) = Σ h_i(x)
//! 2. Aggregating FRI commitments into a global commitment
//! 3. Producing a proof indistinguishable from single-prover

use super::master::DistributedGKRProof;
use super::messages::*;
use crate::error::{DeVirgoError, Result};
use crate::field::{Field, FieldElement};
use crate::hash::HashDigest;

/// Trait for proof aggregation
pub trait AggregatorTrait {
    /// Aggregate sumcheck polynomials
    fn aggregate_sumcheck(&self, partials: &[PartialSumcheckPoly]) -> Vec<FieldElement>;

    /// Aggregate FRI commitments
    fn aggregate_fri(&self, partials: &[PartialFriCommitment]) -> AggregatedFriCommitment;

    /// Aggregate partial proofs into final proof
    fn aggregate_proofs(&self, partials: &[PartialProof]) -> Result<DistributedGKRProof>;
}

/// Aggregator implementation
pub struct Aggregator {
    /// Security parameter
    security_bits: usize,
    /// Number of FRI queries
    num_queries: usize,
}

impl Aggregator {
    /// Create a new aggregator
    pub fn new(security_bits: usize, num_queries: usize) -> Self {
        Self {
            security_bits,
            num_queries,
        }
    }

    /// Aggregate sumcheck polynomials from multiple workers
    ///
    /// Given partial polynomials h_1(x), h_2(x), ..., h_N(x),
    /// compute h(x) = Σ h_i(x)
    ///
    /// This preserves the sumcheck property:
    /// h(0) + h(1) = Σ_i (h_i(0) + h_i(1)) = expected_sum
    pub fn aggregate_sumcheck_polynomials(
        &self,
        partials: &[PartialSumcheckPoly],
    ) -> Vec<FieldElement> {
        aggregate_sumcheck_polys(partials)
    }

    /// Aggregate FRI commitments from multiple workers
    ///
    /// Each worker provides a Merkle root over their portion of evaluations.
    /// The global commitment is the hash of all worker roots.
    pub fn aggregate_fri_commitments(
        &self,
        partials: &[PartialFriCommitment],
        layer: usize,
    ) -> AggregatedFriCommitment {
        let worker_roots: Vec<HashDigest> = partials.iter().map(|p| p.merkle_root).collect();

        let global_root = aggregate_merkle_roots(&worker_roots);

        AggregatedFriCommitment {
            global_root,
            worker_roots,
            layer,
            query_domain_size: partials
                .iter()
                .map(|partial| partial.evaluations.len())
                .min()
                .unwrap_or(0),
        }
    }

    /// Aggregate query responses from workers
    pub fn aggregate_query_responses(
        &self,
        responses: &[QueryResponse],
        global_commitment: &AggregatedFriCommitment,
    ) -> Result<FriQueryProof> {
        // Verify all responses came from valid workers
        for response in responses {
            let worker_id = response.worker_id as usize;
            if worker_id >= global_commitment.worker_roots.len() {
                return Err(DeVirgoError::InvalidInput(format!(
                    "Invalid worker ID: {}",
                    worker_id
                )));
            }
        }

        // Combine responses into single query proof
        let mut all_values = Vec::new();
        let mut all_proofs = Vec::new();

        for response in responses {
            all_values.extend(response.values.iter().cloned());
            all_proofs.extend(response.merkle_proofs.iter().cloned());
        }

        // The position is derived from the first response
        let position = if let Some(response) = responses.first() {
            if let Some(&pos) = response.positions.first() {
                FieldElement::new(pos as u64)
            } else {
                FieldElement::zero()
            }
        } else {
            FieldElement::zero()
        };

        Ok(FriQueryProof {
            fri_layer: global_commitment.layer,
            position,
            values: all_values,
            merkle_proofs: all_proofs,
            sibling_values: Vec::new(),
            sibling_merkle_proofs: Vec::new(),
            folded_values: Vec::new(),
            folded_merkle_proofs: Vec::new(),
        })
    }

    /// Aggregate all partial proofs into a final distributed GKR proof
    pub fn aggregate_all(
        &self,
        partials: &[PartialProof],
        _num_layers: usize,
    ) -> Result<DistributedGKRProof> {
        return Err(DeVirgoError::InvalidInput(
            "standalone distributed aggregation is disabled until it can attach an embedded canonical gkr proof and public output".into(),
        ));

        #[allow(unreachable_code)]
        if partials.is_empty() {
            return Err(DeVirgoError::InvalidInput(
                "No partial proofs to aggregate".into(),
            ));
        }

        // Aggregate sumcheck polynomials round by round
        let num_rounds = partials
            .first()
            .map(|p| p.sumcheck_polys.len())
            .unwrap_or(0);

        let mut aggregated_sumcheck = Vec::with_capacity(num_rounds);

        for round in 0..num_rounds {
            // Collect round's partial polynomials from all workers
            let round_partials: Vec<PartialSumcheckPoly> = partials
                .iter()
                .map(|p| {
                    let coeffs = if round < p.sumcheck_polys.len() {
                        p.sumcheck_polys[round].clone()
                    } else {
                        vec![FieldElement::zero(); 3]
                    };
                    PartialSumcheckPoly::new(p.worker_id, round, 1, coeffs)
                })
                .collect();

            let aggregated_round = self.aggregate_sumcheck_polynomials(&round_partials);
            aggregated_sumcheck.push(aggregated_round);
        }

        // Aggregate FRI commitments
        let fri_partials: Vec<PartialFriCommitment> = partials
            .iter()
            .filter_map(|p| {
                p.fri_commitment.as_ref().map(|_| PartialFriCommitment {
                    worker_id: p.worker_id,
                    shard_id: p.shard_id,
                    merkle_root: HashDigest::zero(),
                    layer: 0,
                    evaluations: Vec::new(),
                })
            })
            .collect();

        let fri_root = if fri_partials.is_empty() {
            HashDigest::zero()
        } else {
            self.aggregate_fri_commitments(&fri_partials, 0).global_root
        };

        // Collect final claims from all workers
        let final_claims: Vec<FieldElement> = partials
            .iter()
            .flat_map(|p| p.evaluation_claims.iter().cloned())
            .collect();

        Ok(DistributedGKRProof {
            sumcheck_proofs: aggregated_sumcheck,
            final_claims,
            fri_commitment: Some(fri_root),
            fri_challenges: Vec::new(),
            fri_queries: Vec::new(),
            fri_layers: Vec::new(),
            standard_proof: None,
            public_output: Vec::new(),
        })
    }

    /// Verify that aggregated polynomial matches claimed sum
    pub fn verify_aggregation(
        &self,
        aggregated: &[FieldElement],
        claimed_sum: FieldElement,
    ) -> bool {
        if aggregated.len() < 2 {
            return false;
        }

        // h(0) + h(1) should equal claimed sum
        let h_0 = aggregated[0];
        let h_1 = aggregated[1];

        h_0 + h_1 == claimed_sum
    }

    /// Compute which worker owns a given position
    pub fn position_to_worker(
        &self,
        position: usize,
        total_size: usize,
        num_workers: usize,
    ) -> usize {
        let shard_size = total_size.div_ceil(num_workers);
        position / shard_size
    }
}

impl AggregatorTrait for Aggregator {
    fn aggregate_sumcheck(&self, partials: &[PartialSumcheckPoly]) -> Vec<FieldElement> {
        self.aggregate_sumcheck_polynomials(partials)
    }

    fn aggregate_fri(&self, partials: &[PartialFriCommitment]) -> AggregatedFriCommitment {
        self.aggregate_fri_commitments(partials, 0)
    }

    fn aggregate_proofs(&self, partials: &[PartialProof]) -> Result<DistributedGKRProof> {
        let num_layers = partials
            .first()
            .map(|p| p.sumcheck_polys.len())
            .unwrap_or(0);
        self.aggregate_all(partials, num_layers)
    }
}

/// Calculate the expected speedup from distribution
///
/// Theoretical: Linear speedup N workers -> N times faster
/// Practical: Accounts for communication overhead
pub fn calculate_speedup(
    num_workers: usize,
    _circuit_size: usize,
    communication_overhead: f64,
) -> f64 {
    // Base speedup is linear
    let base_speedup = num_workers as f64;

    // Adjust for communication overhead
    let efficiency = 1.0 - communication_overhead;

    base_speedup * efficiency
}

/// Estimate proof time with N workers
///
/// From the original deVirgo paper:
/// Single machine: ~400s
/// 32 workers: ~13s
pub fn estimate_proof_time(single_machine_time: f64, num_workers: usize) -> f64 {
    // Assume ~5% communication overhead
    let overhead = 0.05;
    let speedup = calculate_speedup(num_workers, 0, overhead);
    single_machine_time / speedup
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aggregate_sumcheck() {
        let aggregator = Aggregator::new(128, 50);

        // h_1(x) = 1 + 2x + 3x^2
        let p1 = PartialSumcheckPoly::new(
            0,
            0,
            1,
            vec![
                FieldElement::new(1),
                FieldElement::new(2),
                FieldElement::new(3),
            ],
        );

        // h_2(x) = 4 + 5x + 6x^2
        let p2 = PartialSumcheckPoly::new(
            1,
            0,
            1,
            vec![
                FieldElement::new(4),
                FieldElement::new(5),
                FieldElement::new(6),
            ],
        );

        // h(x) = 5 + 7x + 9x^2
        let result = aggregator.aggregate_sumcheck(&[p1, p2]);

        assert_eq!(result[0], FieldElement::new(5));
        assert_eq!(result[1], FieldElement::new(7));
        assert_eq!(result[2], FieldElement::new(9));
    }

    #[test]
    fn test_position_to_worker() {
        let aggregator = Aggregator::new(128, 50);

        // 1000 elements across 4 workers (250 each)
        assert_eq!(aggregator.position_to_worker(0, 1000, 4), 0);
        assert_eq!(aggregator.position_to_worker(249, 1000, 4), 0);
        assert_eq!(aggregator.position_to_worker(250, 1000, 4), 1);
        assert_eq!(aggregator.position_to_worker(500, 1000, 4), 2);
        assert_eq!(aggregator.position_to_worker(750, 1000, 4), 3);
    }

    #[test]
    fn test_speedup_calculation() {
        // 32 workers with 5% overhead
        let speedup = calculate_speedup(32, 1_000_000, 0.05);
        assert!(speedup > 30.0);
        assert!(speedup < 32.0);
    }

    #[test]
    fn test_proof_time_estimation() {
        // 400s single machine, 32 workers -> ~13s
        let time = estimate_proof_time(400.0, 32);
        assert!(time > 10.0);
        assert!(time < 20.0);
    }

    #[test]
    fn test_verify_aggregation() {
        let aggregator = Aggregator::new(128, 50);

        // h(x) where h(0) + h(1) = 10
        let poly = vec![
            FieldElement::new(3), // h(0)
            FieldElement::new(7), // h(1)
            FieldElement::new(5), // h(2)
        ];

        assert!(aggregator.verify_aggregation(&poly, FieldElement::new(10)));
        assert!(!aggregator.verify_aggregation(&poly, FieldElement::new(11)));
    }

    #[test]
    fn test_aggregate_all_fails_closed_without_canonical_proof() {
        let aggregator = Aggregator::new(128, 50);

        let partial = PartialProof {
            worker_id: 0,
            shard_id: 0,
            sumcheck_polys: vec![vec![FieldElement::new(1), FieldElement::new(2)]],
            fri_commitment: None,
            evaluation_claims: vec![FieldElement::new(3)],
        };

        assert!(aggregator.aggregate_all(&[partial], 1).is_err());
    }
}
