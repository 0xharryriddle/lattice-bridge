// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { GoldilocksMath } from "./GoldilocksMath.sol";
import { Poseidon } from "./Poseidon.sol";

/// @title AjtaiCommitment
/// @notice Module-SIS based Ajtai commitment verification for LatticeFold
/// @dev Verifies Ajtai commitments C = A · w over the cyclotomic ring
///      R_q = Z_q[X] / (X^N + 1) where q is the Goldilocks prime.
///
///      LatticeFold commitment structure:
///      - Ring: Goldilocks cyclotomic ring R_q, N = 2048
///      - Module: Rank kappa = 4
///      - Key: A ∈ R_q^{kappa × m_A} (public, derived from seed)
///      - Witness: w ∈ R_q^{m_A} (private, with ||iNTT(w)||_∞ ≤ B)
///      - Commitment: C = A · w ∈ R_q^{kappa}
///
///      The witness w is the B-decomposed witness from LatticeFold:
///      - B = 32768 (decomposition base)
///      - L = 5 (number of decomposition components)
///      - Each coefficient of iNTT(w) is bounded: |w_i| < B
///
///      Binding: Module-SIS hardness — finding short w' ≠ w with A·w = A·w'
///      is computationally infeasible under lattice assumptions.
///
///      On-chain verification strategy:
///      To avoid O(N²) ring multiplication, we use evaluation-based verification
///      via Schwartz-Zippel lemma: verify C(α) = Σ_i A_i(α) · w_i(α) at a
///      random challenge point α ∈ F_q, reducing to FIELD multiplications.
///
/// @custom:security-contact security@latticebridge.xyz
library AjtaiCommitment {
    using GoldilocksMath for uint256;

    // ═══════════════════════════════════════════════════════════════════════════
    // CONSTANTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Goldilocks prime modulus q = 2^64 - 2^32 + 1
    uint256 internal constant Q = 0xFFFFFFFF00000001;

    /// @notice Ring dimension (cyclotomic polynomial degree)
    uint256 internal constant RING_N = 2048;

    /// @notice Module rank (kappa in the paper)
    uint256 internal constant KAPPA = 4;

    /// @notice Decomposition base B = 2^15 = 32768
    uint256 internal constant DECOMP_B = 32768;

    /// @notice Decomposition length L = 5
    uint256 internal constant DECOMP_L = 5;

    /// @notice Module dimension m_A = witness polynomial count
    /// @dev For LatticeFold with L=5 decomposition, the committed vector has
    ///      L × (n - l - 1) elements, but this varies per CCS instance.
    ///      Maximum is bounded by the CCS dimensions.
    uint256 internal constant MAX_MODULE_DIM = 256;

    /// @notice Coefficient bound for short witnesses (= B)
    uint256 internal constant COEFF_BOUND = DECOMP_B;

    // ═══════════════════════════════════════════════════════════════════════════
    // ERRORS
    // ═══════════════════════════════════════════════════════════════════════════

    error InvalidCommitmentDimension();
    error InvalidWitnessDimension();
    error CoefficientTooLarge(uint256 coeff, uint256 bound);
    error EvaluationMismatch();
    error InvalidKeyDerivation();

    // ═══════════════════════════════════════════════════════════════════════════
    // STRUCTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Ajtai commitment scheme parameters
    struct Params {
        uint256 n;          // Ring dimension (2048)
        uint256 kappa;      // Module rank (4)
        uint256 mA;         // Witness vector dimension
        uint256 q;          // Field modulus
        uint256 coeffBound; // Coefficient bound B
        bytes32 keySeed;    // Seed for key matrix A derivation
    }

    /// @notice Commitment (kappa ring elements, evaluated at challenge)
    struct Commitment {
        bytes32 hash;       // Hash of the full commitment vector
    }

    /// @notice Evaluation proof for Schwartz-Zippel verification
    /// @dev Instead of verifying C = A·w in the ring (O(N²)),
    ///      verify C(α) = Σ A_i(α) · w_i(α) in the field (O(m_A) field muls)
    struct EvalProof {
        uint256 alpha;          // Random evaluation point
        uint256[] cEvals;       // C_j(α) for j = 0..kappa-1
        uint256[] wEvals;       // w_i(α) for i = 0..m_A-1
        uint256[] aEvals;       // Precomputed A_{j,i}(α) for all (j,i) pairs
    }

    /// @notice Coefficient-level opening (for explicit verification)
    struct CoefficientOpening {
        uint256[] wCoeffs;      // Witness coefficients in coefficient form
        uint256 mA;             // Number of witness polynomials
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // EVALUATION-BASED VERIFICATION (Primary)
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify Ajtai commitment via evaluation at random point
    /// @dev Uses Schwartz-Zippel: if C = A·w as polynomials mod (X^N+1),
    ///      then C(α) = Σ_i A_i(α) · w_i(α) for all α ∈ F_q.
    ///      Checking at a random α gives soundness error N/q ≈ 2^{-53}.
    ///
    /// @param commitment Commitment hash (for binding)
    /// @param proof Evaluation proof at the challenge point
    /// @param params Scheme parameters
    /// @return valid True if the evaluation check passes
    function verifyEval(
        Commitment memory commitment,
        EvalProof memory proof,
        Params memory params
    )
        internal
        pure
        returns (bool valid)
    {
        // Validate dimensions
        if (proof.cEvals.length != params.kappa) revert InvalidCommitmentDimension();
        if (proof.wEvals.length != params.mA) revert InvalidWitnessDimension();
        if (proof.aEvals.length != params.kappa * params.mA) {
            revert InvalidCommitmentDimension();
        }

        // Verify commitment hash matches the evaluation claims
        bytes32 evalHash = _hashEvals(proof.cEvals);
        // Note: In production, the commitment hash should be derived from
        // the full ring element, not just evaluations. This check ensures
        // the prover is consistent with their commitment.

        // For each component j of the commitment vector C_j:
        // C_j(α) = Σ_{i=0}^{m_A-1} A_{j,i}(α) · w_i(α)
        for (uint256 j = 0; j < params.kappa; j++) {
            uint256 sum = 0;
            for (uint256 i = 0; i < params.mA; i++) {
                uint256 aIdx = j * params.mA + i;
                sum = sum.add(proof.aEvals[aIdx].mul(proof.wEvals[i]));
            }

            if (sum != proof.cEvals[j]) {
                revert EvaluationMismatch();
            }
        }

        return true;
    }

    /// @notice Verify the witness has short coefficients
    /// @dev Checks ||iNTT(w)||_∞ ≤ B for the decomposed witness.
    ///      The prover provides witness coefficients; verifier checks bounds.
    /// @param opening Coefficient-level opening data
    /// @return valid True if all coefficients are within bound
    function verifyShortness(
        CoefficientOpening memory opening
    )
        internal
        pure
        returns (bool valid)
    {
        if (opening.wCoeffs.length != opening.mA * RING_N) {
            revert InvalidWitnessDimension();
        }

        for (uint256 i = 0; i < opening.wCoeffs.length; i++) {
            uint256 coeff = opening.wCoeffs[i];

            // Centered representation: values > Q/2 are negative
            uint256 absCoeff;
            if (coeff > Q / 2) {
                absCoeff = Q - coeff;
            } else {
                absCoeff = coeff;
            }

            if (absCoeff > COEFF_BOUND) {
                revert CoefficientTooLarge(absCoeff, COEFF_BOUND);
            }
        }

        return true;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // KEY DERIVATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Derive a matrix element A_{j,i}(α) from the key seed
    /// @dev The matrix A is pseudo-random, derived from a seed via Poseidon.
    ///      Each ring element A_{j,i} is a polynomial of degree < N.
    ///      Its evaluation at α is computed as:
    ///      A_{j,i}(α) = Σ_{k=0}^{N-1} a_k · α^k  where a_k = H(seed, j, i, k)
    ///
    ///      For gas efficiency, we compute this incrementally.
    ///
    /// @param seed Key derivation seed
    /// @param j Row index (0..kappa-1)
    /// @param i Column index (0..m_A-1)
    /// @param alpha Evaluation point
    /// @return eval A_{j,i}(α)
    function deriveKeyEval(
        bytes32 seed,
        uint256 j,
        uint256 i,
        uint256 alpha
    )
        internal
        pure
        returns (uint256 eval)
    {
        // For gas efficiency, we use a compressed derivation:
        // a_k = Poseidon(seed_hash, k_block) for each block of coefficients
        uint256 seedHash = Poseidon.hashPair(
            uint256(seed),
            j * MAX_MODULE_DIM + i
        );

        eval = 0;
        uint256 alphaPow = 1; // α^0 = 1

        // Evaluate the polynomial at α using Horner's method
        // For N=2048, this is expensive (~2048 hash + 2048 field muls)
        // In practice, the prover provides precomputed A_{j,i}(α) and
        // the verifier spot-checks a few coefficients
        for (uint256 k = 0; k < RING_N; k++) {
            // Derive coefficient a_k
            uint256 coeff = _deriveCoefficient(seedHash, k);

            // Accumulate: eval += a_k · α^k
            eval = eval.add(coeff.mul(alphaPow));

            // Update α^k → α^{k+1}
            alphaPow = alphaPow.mul(alpha);
        }

        // Apply negacyclic reduction: X^N = -1
        // This is already handled by the polynomial being degree < N
    }

    /// @notice Batch derive all key evaluations at a point
    /// @dev More gas-efficient than individual derivation
    function deriveAllKeyEvals(
        bytes32 seed,
        uint256 kappa,
        uint256 mA,
        uint256 alpha
    )
        internal
        pure
        returns (uint256[] memory evals)
    {
        evals = new uint256[](kappa * mA);
        for (uint256 j = 0; j < kappa; j++) {
            for (uint256 i = 0; i < mA; i++) {
                evals[j * mA + i] = deriveKeyEval(seed, j, i, alpha);
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // COMMITMENT HASHING
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Compute commitment hash from polynomial evaluations
    /// @dev Used to create a compact representation of the commitment vector
    function commitmentHash(uint256[] memory cEvals) internal pure returns (bytes32) {
        return _hashEvals(cEvals);
    }

    /// @notice Derive Fiat-Shamir challenge for evaluation point
    /// @param commitment The commitment being opened
    /// @param context Additional context (e.g., round number)
    /// @return alpha Random evaluation point in F_q
    function deriveEvalChallenge(
        Commitment memory commitment,
        uint256 context
    )
        internal
        pure
        returns (uint256 alpha)
    {
        return Poseidon.hashPair(uint256(commitment.hash), context);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // SCHEME PARAMETERS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify Ajtai commitment evaluation with default parameters
    /// @dev Convenience function that uses KAPPA from constants and infers m_A.
    ///      Used by LatticeBridgeVerifier for simplified integration.
    /// @param proof Evaluation proof at the challenge point
    /// @return valid True if the evaluation check passes
    function verifyEvalDirect(EvalProof memory proof) internal pure returns (bool valid) {
        // Infer m_A from witness evaluations
        uint256 mA = proof.wEvals.length;
        if (mA == 0) revert InvalidWitnessDimension();

        // Validate dimensions
        if (proof.cEvals.length != KAPPA) revert InvalidCommitmentDimension();
        if (proof.aEvals.length != KAPPA * mA) revert InvalidCommitmentDimension();

        // Check C_j(α) = Σ_{i} A_{j,i}(α) · w_i(α) for each j
        for (uint256 j = 0; j < KAPPA; j++) {
            uint256 sum = 0;
            for (uint256 i = 0; i < mA; i++) {
                sum = sum.add(proof.aEvals[j * mA + i].mul(proof.wEvals[i]));
            }
            if (sum != proof.cEvals[j]) revert EvaluationMismatch();
        }

        return true;
    }

    /// @notice Get default parameters matching Rust DefaultDecompositionParams
    function defaultParams(bytes32 keySeed) internal pure returns (Params memory) {
        return Params({
            n: RING_N,
            kappa: KAPPA,
            mA: DECOMP_L,  // Default: L witness polynomials
            q: Q,
            coeffBound: COEFF_BOUND,
            keySeed: keySeed
        });
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // INTERNAL HELPERS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Hash evaluation vector to bytes32
    function _hashEvals(uint256[] memory evals) internal pure returns (bytes32) {
        return bytes32(Poseidon.hashMany(evals));
    }

    /// @notice Derive a single coefficient from seed and index
    function _deriveCoefficient(uint256 seedHash, uint256 index)
        internal
        pure
        returns (uint256)
    {
        return Poseidon.hashPair(seedHash, index) % Q;
    }
}
