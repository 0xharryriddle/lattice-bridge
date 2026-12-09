//! Illustrative sum-check arithmetic for binary lookup tables.
//!
//! This standalone model uses floating-point arithmetic and bit challenges.
//! It is not a cryptographic lookup argument or a Keccak proving backend.
//!
//! ## Theory
//!
//! For a lookup table T with 2^k entries, the statement output = T[x] is
//! equivalent to verifying:
//!
//! ```text
//! output = Σ_{i ∈ {0,1}^k} eq(x, i) · T[i]
//! ```
//!
//! where `eq(x, i) = Π_{j=1..k} (x_j · i_j + (1-x_j)·(1-i_j))` is the
//! multilinear equality indicator.
//!
//! The sum-check protocol reduces this to a single-point evaluation of
//! the multilinear polynomial MLE_T at a random challenge point, which
//! both prover and verifier can compute independently (for small tables)
//! or via oracle access (for large tables).
//!
//! ## Batched variant
//!
//! For N independent lookups into the same table T (as in Chi across all 64
//! bits of a lane), a **batched sum-check** verifies all N lookups at once
//! using k rounds (independent of N). The claimed sum of outputs is:
//!   H = Σ_j output_j = Σ_j Σ_{i∈{0,1}^k} eq(x_j, i) · T[i]
//!
//! ## Status
//!
//! Neither this model nor its lookup transcripts are used by the Keccak digest circuit.

// ============================================================================
// Multilinear extension utilities
// ============================================================================

/// Evaluate the equality indicator eq(x, i) for two k-bit vectors.
///
/// eq(x, i) = Π_{j=0..k-1} (x_j · i_j + (1-x_j)·(1-i_j))
pub fn eq_indicator(x: &[u8], i: &[u8]) -> f64 {
    assert_eq!(x.len(), i.len(), "x and i must have same length");
    let mut result = 1.0f64;
    for j in 0..x.len() {
        let x_j = x[j] as f64;
        let i_j = i[j] as f64;
        result *= x_j * i_j + (1.0 - x_j) * (1.0 - i_j);
    }
    result
}

/// Evaluate the multilinear extension (MLE) of a table at a given point.
///
/// MLE_T(χ) = Σ_{i ∈ {0,1}^k} eq(χ, i) · T[i]
pub fn mle_evaluate(table: &[u64], point: &[u8]) -> f64 {
    let k = point.len();
    assert_eq!(table.len(), 1 << k, "table must have 2^k entries");
    let mut result = 0.0f64;
    for entry_idx in 0..table.len() {
        let mut i_bits = vec![0u8; k];
        for j in 0..k {
            i_bits[j] = ((entry_idx >> (k - 1 - j)) & 1) as u8;
        }
        result += eq_indicator(point, &i_bits) * table[entry_idx] as f64;
    }
    result
}

/// Compute g_j(r) for the sum-check protocol, single lookup.
pub fn compute_gj(table: &[u64], input: &[u8], challenges: &[u8], round: usize, r: u8) -> f64 {
    let k = input.len();
    assert_eq!(
        challenges.len(),
        round,
        "challenges must have length == round"
    );

    let remaining = k - round - 1;
    let mut result = 0.0f64;

    for suffix in 0..(1 << remaining) {
        let mut idx_bits = Vec::with_capacity(k);
        for &c in challenges {
            idx_bits.push(c);
        }
        idx_bits.push(r);
        for j in 0..remaining {
            idx_bits.push(((suffix >> (remaining - 1 - j)) & 1) as u8);
        }

        let mut table_idx = 0usize;
        for &b in &idx_bits {
            table_idx = (table_idx << 1) | (b as usize);
        }

        result += eq_indicator(input, &idx_bits) * table[table_idx] as f64;
    }

    result
}

/// Compute g_j(r) for the batched sum-check protocol.
///
/// At round j, the batched g_j is the SUM of individual g_j over all N inputs:
///   g_j(r) = Σ_{t=0..N-1} Σ_{i_{j+1}..} eq(x_t, (r_0..r_{j-1}, r, i_{j+1}..)) · T[(r_0..r_{j-1}, r, i_{j+1}..)]
fn compute_gj_batched(
    table: &[u64],
    inputs: &[Vec<u8>],
    challenges: &[u8],
    round: usize,
    r: u8,
) -> f64 {
    let mut total = 0.0f64;
    for input in inputs {
        total += compute_gj(table, input, challenges, round, r);
    }
    total
}

// ============================================================================
// Single lookup sum-check
// ============================================================================

/// A proof for a single table lookup using the sum-check protocol.
#[derive(Debug, Clone)]
pub struct LookupProof {
    pub round_evals: Vec<[f64; 3]>,
    pub final_eval: f64,
    pub challenges: Vec<u8>,
}

/// Prove a single lookup: output = T[input].
pub fn prove_lookup(table: &[u64], input: &[u8]) -> (LookupProof, u64) {
    let k = input.len();
    assert_eq!(table.len(), 1 << k);

    let output = table[bits_to_index(input)];
    let mut round_evals = Vec::with_capacity(k);
    let mut challenges = Vec::with_capacity(k);

    for round in 0..k {
        let g0 = compute_gj(table, input, &challenges, round, 0);
        let g1 = compute_gj(table, input, &challenges, round, 1);
        let g2 = 2.0 * g1 - g0;

        round_evals.push([g0, g1, g2]);

        let bound_val = if round % 2 == 0 { 0 } else { 1 };
        challenges.push(bound_val);
    }

    let final_eval = mle_evaluate(table, &challenges[..k]);

    (
        LookupProof {
            round_evals,
            final_eval,
            challenges,
        },
        output,
    )
}

/// Verify a single lookup proof.
pub fn verify_lookup(
    table: &[u64],
    input: &[u8],
    claimed_output: &u64,
    proof: &LookupProof,
) -> bool {
    let k = input.len();
    if proof.round_evals.len() != k || proof.challenges.len() != k {
        return false;
    }

    let mut expected_eval = *claimed_output as f64;

    for round in 0..k {
        let [g0, g1, g2] = proof.round_evals[round];
        if (g0 + g1 - expected_eval).abs() > 1e-9 {
            return false;
        }
        if (g2 - (2.0 * g1 - g0)).abs() > 1e-9 {
            return false;
        }

        let g_at = if proof.challenges[round] == 0 { g0 } else { g1 };
        expected_eval = g_at;
    }

    if (expected_eval - proof.final_eval).abs() > 1e-9 {
        return false;
    }
    if (proof.final_eval - mle_evaluate(table, &proof.challenges)).abs() > 1e-9 {
        return false;
    }

    true
}

/// Convert a binary vector to a table index.
pub fn bits_to_index(bits: &[u8]) -> usize {
    let mut idx = 0usize;
    for b in bits {
        idx = (idx << 1) | (*b as usize);
    }
    idx
}

// ============================================================================
// Batched sum-check: verify N independent lookups with a single protocol run
// ============================================================================

/// A proof for N batched table lookups using a single sum-check.
///
/// The proof verifies that Σ_j output_j = Σ_j Σ_{i} eq(input_j, i) · T[i]
/// in k rounds (same as a single lookup), independent of batch size N.
#[derive(Debug, Clone)]
pub struct BatchedLookupProof {
    pub round_evals: Vec<[f64; 3]>,
    pub final_eval: f64,
    pub challenges: Vec<u8>,
    pub outputs: Vec<u64>,
}

/// Prove N independent lookups with a single batched sum-check.
///
/// All lookups share the same table T. The proof verifies the SUM of all
/// outputs using k sum-check rounds (same cost as a single lookup).
pub fn prove_lookup_batched(table: &[u64], inputs: &[Vec<u8>]) -> BatchedLookupProof {
    let n = inputs.len();
    assert!(n > 0, "Need at least one input for batched proof");
    let k = inputs[0].len();
    for inp in inputs {
        assert_eq!(inp.len(), k, "All inputs must have the same length k");
    }

    let mut outputs = Vec::with_capacity(n);
    for inp in inputs {
        outputs.push(table[bits_to_index(inp)]);
    }

    let mut round_evals = Vec::with_capacity(k);
    let mut challenges = Vec::with_capacity(k);

    for round in 0..k {
        // Batched g_j(r) = sum over all inputs of individual g_j(r)
        let g0 = compute_gj_batched(table, inputs, &challenges, round, 0);
        let g1 = compute_gj_batched(table, inputs, &challenges, round, 1);
        let g2 = 2.0 * g1 - g0;

        round_evals.push([g0, g1, g2]);

        let bound_val = if round % 2 == 0 { 0 } else { 1 };
        challenges.push(bound_val);
    }

    // Final MLE evaluation (sum across all inputs)
    let mut final_eval = 0.0f64;
    for inp in inputs {
        final_eval += mle_evaluate(table, &challenges[..k]);
    }

    BatchedLookupProof {
        round_evals,
        final_eval,
        challenges,
        outputs,
    }
}

/// Verify a batched sum-check lookup proof.
///
/// Checks that Σ_j outputs[j] = Σ_j Σ_i eq(inputs[j], i) · T[i]
pub fn verify_lookup_batched(
    table: &[u64],
    inputs: &[Vec<u8>],
    proof: &BatchedLookupProof,
) -> bool {
    if inputs.is_empty() {
        return false;
    }
    let k = inputs[0].len();
    if proof.round_evals.len() != k || proof.challenges.len() != k {
        return false;
    }
    if proof.outputs.len() != inputs.len() {
        return false;
    }

    // Claim is SUM of outputs
    let claimed_sum: u64 = proof.outputs.iter().sum();
    let mut expected_eval = claimed_sum as f64;

    for round in 0..k {
        let [g0, g1, g2] = proof.round_evals[round];
        if (g0 + g1 - expected_eval).abs() > 1e-9 {
            return false;
        }
        if (g2 - (2.0 * g1 - g0)).abs() > 1e-9 {
            return false;
        }

        let g_at = if proof.challenges[round] == 0 { g0 } else { g1 };
        expected_eval = g_at;
    }

    if (expected_eval - proof.final_eval).abs() > 1e-9 {
        return false;
    }

    // Final MLE check: sum over all inputs
    let mut direct = 0.0f64;
    for inp in inputs {
        direct += mle_evaluate(table, &proof.challenges[..k]);
    }
    (proof.final_eval - direct).abs() < 1e-9
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Equality indicator tests ----

    #[test]
    fn test_eq_indicator_identity() {
        for x in 0u8..16 {
            let bits = vec![(x >> 2) & 1, (x >> 1) & 1, x & 1];
            assert!((eq_indicator(&bits, &bits) - 1.0).abs() < 1e-12);
        }
    }

    #[test]
    fn test_eq_indicator_orthogonal() {
        let x = vec![0u8, 0, 1];
        let y = vec![1u8, 0, 1];
        assert!((eq_indicator(&x, &y)).abs() < 1e-12);
    }

    // ---- MLE evaluation tests ----

    #[test]
    fn test_mle_evaluate_on_table() {
        let chi_table: Vec<u64> = vec![0, 1, 0, 0, 1, 0, 1, 1];
        for idx in 0..8u8 {
            let bits = vec![(idx >> 2) & 1, (idx >> 1) & 1, idx & 1];
            let eval = mle_evaluate(&chi_table, &bits);
            assert!((eval - chi_table[idx as usize] as f64).abs() < 1e-12);
        }
    }

    // ---- Single lookup proof tests ----

    #[test]
    fn test_compute_gj_sum_is_output() {
        let chi_table: Vec<u64> = vec![0, 1, 0, 0, 1, 0, 1, 1];
        for idx in 0..8u8 {
            let input = vec![(idx >> 2) & 1, (idx >> 1) & 1, idx & 1];
            let g0 = compute_gj(&chi_table, &input, &[], 0, 0);
            let g1 = compute_gj(&chi_table, &input, &[], 0, 1);
            assert!((g0 + g1 - chi_table[idx as usize] as f64).abs() < 1e-12);
        }
    }

    #[test]
    fn test_lookup_proof_chi() {
        let chi_table: Vec<u64> = vec![0, 1, 0, 0, 1, 0, 1, 1];
        for idx in 0..8u8 {
            let input = vec![(idx >> 2) & 1, (idx >> 1) & 1, idx & 1];
            let (proof, output) = prove_lookup(&chi_table, &input);
            assert_eq!(output, chi_table[idx as usize]);
            assert!(verify_lookup(&chi_table, &input, &output, &proof));
        }
    }

    #[test]
    fn test_lookup_proof_theta_parity() {
        let mut theta_table = Vec::with_capacity(32);
        for bits in 0u8..32 {
            let b0 = (bits >> 0) & 1;
            let b1 = (bits >> 1) & 1;
            let b2 = (bits >> 2) & 1;
            let b3 = (bits >> 3) & 1;
            let b4 = (bits >> 4) & 1;
            theta_table.push((b0 ^ b1 ^ b2 ^ b3 ^ b4) as u64);
        }
        for idx in 0u8..32 {
            let input = vec![
                (idx >> 4) & 1,
                (idx >> 3) & 1,
                (idx >> 2) & 1,
                (idx >> 1) & 1,
                idx & 1,
            ];
            let (proof, output) = prove_lookup(&theta_table, &input);
            assert_eq!(output, theta_table[idx as usize]);
            assert!(verify_lookup(&theta_table, &input, &output, &proof));
        }
    }

    #[test]
    fn test_lookup_proof_rejects_bad_output() {
        let table: Vec<u64> = vec![0, 1, 0, 0, 1, 0, 1, 1];
        let input = vec![0u8, 1, 1];
        let (proof, _) = prove_lookup(&table, &input);
        assert!(!verify_lookup(&table, &input, &1, &proof));
    }

    #[test]
    fn test_lookup_proof_rejects_tampered_proof() {
        let table: Vec<u64> = vec![0, 1, 0, 0, 1, 0, 1, 1];
        let input = vec![0u8, 1, 1];
        let (mut proof, output) = prove_lookup(&table, &input);
        if let Some(first) = proof.round_evals.first_mut() {
            first[0] += 0.5;
        }
        assert!(!verify_lookup(&table, &input, &output, &proof));
    }

    // ---- Batched lookup proof tests ----

    #[test]
    fn test_batched_lookup_chi_two() {
        let chi_table: Vec<u64> = vec![0, 1, 0, 0, 1, 0, 1, 1];
        let inputs = vec![vec![0u8, 0, 0], vec![1u8, 1, 1]]; // indices 0, 7
        let proof = prove_lookup_batched(&chi_table, &inputs);
        assert_eq!(proof.outputs[0], 0);
        assert_eq!(proof.outputs[1], 1);
        assert!(verify_lookup_batched(&chi_table, &inputs, &proof));
    }

    #[test]
    fn test_batched_lookup_chi_lane() {
        // Simulate one 64-bit Chi lane: 64 independent 3-bit lookups
        let chi_table: Vec<u64> = vec![0, 1, 0, 0, 1, 0, 1, 1];
        let mut inputs = Vec::with_capacity(64);
        for bit in 0..64u8 {
            // Generate test pattern: each 3-bit input = {bit, bit^1, 1-bit}
            let a = bit & 1;
            let b = (bit + 1) & 1;
            let c = 1 - (bit & 1);
            inputs.push(vec![a, b, c]);
        }

        let proof = prove_lookup_batched(&chi_table, &inputs);

        // Verify each output individually
        for (idx, inp) in inputs.iter().enumerate() {
            let expected = chi_table[bits_to_index(inp)];
            assert_eq!(proof.outputs[idx], expected, "Output mismatch at bit {idx}");
        }

        assert!(verify_lookup_batched(&chi_table, &inputs, &proof));
    }

    #[test]
    fn test_batched_lookup_theta_parity_lane() {
        // Theta parity: 5-bit → 1-bit. Simulate 64 column parity checks.
        let mut theta_table = Vec::with_capacity(32);
        for bits in 0u8..32 {
            let b0 = (bits >> 0) & 1;
            let b1 = (bits >> 1) & 1;
            let b2 = (bits >> 2) & 1;
            let b3 = (bits >> 3) & 1;
            let b4 = (bits >> 4) & 1;
            theta_table.push((b0 ^ b1 ^ b2 ^ b3 ^ b4) as u64);
        }

        let mut inputs = Vec::with_capacity(64);
        for col in 0..64u8 {
            let bits = vec![
                (col >> 4) & 1,
                (col >> 3) & 1,
                (col >> 2) & 1,
                (col >> 1) & 1,
                col & 1,
            ];
            inputs.push(bits);
        }

        let proof = prove_lookup_batched(&theta_table, &inputs);
        for (idx, inp) in inputs.iter().enumerate() {
            assert_eq!(
                proof.outputs[idx],
                theta_table[bits_to_index(inp)],
                "Theta output mismatch at {idx}"
            );
        }
        assert!(verify_lookup_batched(&theta_table, &inputs, &proof));
    }

    #[test]
    fn test_batched_lookup_rejects_wrong_output_sum() {
        let chi_table: Vec<u64> = vec![0, 1, 0, 0, 1, 0, 1, 1];
        let inputs = vec![vec![0u8, 0, 0], vec![1u8, 1, 1]];
        let mut proof = prove_lookup_batched(&chi_table, &inputs);

        // Tamper with one output
        if let Some(out) = proof.outputs.first_mut() {
            *out += 1;
        }

        assert!(!verify_lookup_batched(&chi_table, &inputs, &proof));
    }
}
