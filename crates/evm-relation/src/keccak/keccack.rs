//! Keccacheck cost projections, not a native Keccacheck proving backend.
//! Actual hashing always uses the arithmetic bitsliced Ethereum Keccak circuit.

use devirgo::{FieldElement, LayeredCircuit};

/// Cost-model inputs; these parameters cannot change the hash function or its circuit.
#[derive(Debug, Clone)]
pub struct KeccackConfig {
    /// Historical optimization selector. No native lookup backend is available.
    pub use_snack_optimization: bool,
    pub target_constraints_per_perm: usize,
    pub batch_amortization: bool,
    pub num_permutations: usize,
}

impl Default for KeccackConfig {
    fn default() -> Self {
        Self {
            use_snack_optimization: true,
            target_constraints_per_perm: 3800,
            batch_amortization: true,
            num_permutations: 1,
        }
    }
}

/// Build the bitsliced digest circuit; the historical function name is not a backend claim.
/// Pass raw message bits here and [`super::pad_message`] of them to evaluation.
/// The estimate configuration does not select a different proof relation.
pub fn keccack256_native(
    message_bits: &[FieldElement],
    _config: Option<KeccackConfig>,
) -> (LayeredCircuit, Vec<usize>) {
    super::keccak256_circuit(message_bits)
}

/// Project a constraint count across the configured full permutations; not a measured gate count.
pub fn keccack256_native_gate_estimate(config: &KeccackConfig) -> usize {
    if config.batch_amortization && config.num_permutations > 1 {
        let base_overhead: usize = 240;
        let per_perm = config.target_constraints_per_perm;
        let amortization_factor: usize = 10;
        let amortized_per_perm = per_perm / amortization_factor;
        base_overhead + amortized_per_perm * config.num_permutations
    } else {
        config.target_constraints_per_perm * config.num_permutations
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_path_hashes_ethereum_keccak_not_a_lookup_projection() {
        use super::super::{bits::decompose_bytes, pad_message};
        use sha3::{Digest, Keccak256};

        let raw = decompose_bytes(b"Keccacheck feature");
        let (circuit, wires) = keccack256_native(&raw, Some(KeccackConfig::default()));
        let layers = circuit.evaluate(&pad_message(&raw)).unwrap();
        let output = layers.last().unwrap();
        let expected = decompose_bytes(&Keccak256::digest(b"Keccacheck feature"));
        assert_eq!(wires.len(), expected.len());
        for (wire, bit) in wires.into_iter().zip(expected) {
            assert_eq!(output[wire], bit);
        }
    }

    #[test]
    fn test_keccack256_native_gate_estimate_matches_cost_model() {
        let config = KeccackConfig::default();
        let estimate = keccack256_native_gate_estimate(&config);
        assert!(
            estimate >= 3500 && estimate <= 4500,
            "Gate estimate {estimate} should be near target 3800"
        );
        let batched_config = KeccackConfig {
            batch_amortization: true,
            num_permutations: 10,
            ..KeccackConfig::default()
        };
        let batched_estimate = keccack256_native_gate_estimate(&batched_config);
        let per_perm_batched = batched_estimate / 10;
        assert!(
            per_perm_batched < config.target_constraints_per_perm,
            "Amortized per-permutation estimate {per_perm_batched} should be below {}",
            config.target_constraints_per_perm
        );
    }
}
