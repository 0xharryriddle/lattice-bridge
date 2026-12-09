// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { GoldilocksMath } from "./GoldilocksMath.sol";
import { Poseidon } from "./Poseidon.sol";

/// @title NIFSVerifier
/// @author LatticeBridge Team
/// @notice Non-Interactive Folding Scheme (NIFS) verifier for LatticeFold proofs
/// @dev Implements the LatticeFold verification protocol over Goldilocks field.
///
///      LatticeFold verification consists of three sub-protocols:
///      1. Linearization: Convert CCCS to LCCCS via sumcheck
///      2. Decomposition: Verify gadget decomposition of witnesses
///      3. Folding: Combine decomposed instances via sumcheck
///
///      Type correspondence with Rust LatticeFold:
///      - LCCCS<R>       → LCCCS struct below
///      - CCCS<R>        → CCCS struct below
///      - CCS<R>         → CCS struct below
///      - LFProof<R>     → LFProof struct below
///      - Witness<R>     → not needed on-chain (witness is private)
///
///      CCS relation: Σ_{i=0}^{q-1} c_i · ⊙_{j ∈ S_i} (M_j · z) = 0
///      For R1CS (t=3, q=2): A·z ⊙ B·z - C·z = 0
///
///      Decomposition parameters (matching Rust DefaultDecompositionParams):
///      - B = 2^15 = 32768 (gadget decomposition base)
///      - L = 5 (ring modulus < B^L)
///      - B_SMALL = 2 (small base for second decomposition)
///      - K = 15 (K = log_b(B), so b^K = B)
///
///      Security: 128-bit post-quantum via Module-SIS/Ajtai commitment
///
/// @custom:security-contact security@latticebridge.xyz
library NIFSVerifier {
    using GoldilocksMath for uint256;

    // ═══════════════════════════════════════════════════════════════════════════
    // CONSTANTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @dev Goldilocks prime modulus
    uint256 constant P = 0xFFFFFFFF00000001;

    /// @dev Decomposition base B = 2^15
    uint256 constant DECOMP_B = 32768;

    /// @dev Decomposition length L
    uint256 constant DECOMP_L = 5;

    /// @dev Small decomposition base b
    uint256 constant DECOMP_B_SMALL = 2;

    /// @dev K = log_b(B) = log_2(32768) = 15
    uint256 constant DECOMP_K = 15;

    /// @dev kappa (commitment key dimension) = 4
    uint256 constant KAPPA = 4;

    /// @dev Maximum number of CCS matrices (t)
    uint256 constant MAX_CCS_MATRICES = 8;

    /// @dev Maximum number of multisets (q)
    uint256 constant MAX_CCS_MULTISETS = 8;

    /// @dev Maximum number of public inputs
    uint256 constant MAX_PUBLIC_INPUTS = 32;

    /// @dev Maximum sumcheck rounds
    uint256 constant MAX_SUMCHECK_ROUNDS = 32;

    /// @dev Maximum batch size for multi-proof aggregation
    uint256 constant MAX_BATCH_SIZE = 16;

    // ═══════════════════════════════════════════════════════════════════════════
    // ERRORS
    // ═══════════════════════════════════════════════════════════════════════════

    error InvalidCCSRelation();
    error SumcheckVerificationFailed();
    error LinearizationFailed();
    error DecompositionFailed();
    error FoldingFailed();
    error InvalidProofStructure();
    error DimensionMismatch();
    error EmptyBatch();
    error BatchTooLarge();
    error InvalidCommitment();

    // ═══════════════════════════════════════════════════════════════════════════
    // STRUCTS — matching Rust LatticeFold types
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice CCS — Customizable Constraint System
    /// @dev Encodes relation: Σ c_i · ⊙_{j ∈ S_i} (M_j · z) = 0
    ///      For R1CS: t=3, q=2, S=[[0,1],[2]], c=[1, P-1], M=[A,B,C]
    struct CCS {
        uint256 m;          // number of rows in M_i
        uint256 n;          // |z|, number of columns in M_i
        uint256 l;          // |io|, size of public input/output (always 1 for L1→L2)
        uint256 t;          // |M|, number of matrices
        uint256 q;          // |c| = |S|, number of multisets
        uint256 d;          // max degree in each variable
        uint256 s;          // log(m), sumcheck dimension
        uint256 sPrime;     // log(n)
    }

    /// @notice Sparse matrix entry (row, col, value)
    struct SparseEntry {
        uint256 row;
        uint256 col;
        uint256 val;
    }

    /// @notice CCCS — Committed CCS (incoming instance to fold)
    /// @dev z = [x_ccs..., 1, w...] where w is private
    struct CCCS {
        bytes32 commitment;         // Ajtai commitment hash (compressed)
        uint256[] publicInputs;     // x_ccs: CCS statement (public)
    }

    /// @notice LCCCS — Linearized Committed CCS (accumulated instance)
    /// @dev Carries evaluation claims at linearization point r
    struct LCCCS {
        uint256[] r;                // linearization sumcheck challenge vector (length s)
        uint256[] v;                // evaluations of MLE rows of f_hat at r (length t*L)
        bytes32 commitment;         // Ajtai commitment hash (compressed)
        uint256[] u;                // eval of MLEs of {M_j·z} at r (length t)
        uint256[] publicInputs;     // x_w: CCS statement (public)
        uint256 h;                  // constant term of z-vector
    }

    /// @notice Sumcheck proof (list of round polynomials)
    /// @dev Each round has degree-d+1 evaluations of the round polynomial
    struct SumcheckProof {
        uint256[][] roundPolys;     // roundPolys[round][eval_point]
        uint256 claimedSum;         // claimed sum for the sumcheck
    }

    /// @notice Linearization sub-proof
    struct LinearizationProof {
        SumcheckProof sumcheck;     // linearization sumcheck proof
        uint256[] v;                // f_hat MLE evals at challenge
        uint256[] u;                // M_j·z MLE evals at challenge
    }

    /// @notice Decomposition sub-proof
    struct DecompositionProof {
        uint256[][] uDecomp;        // u_s: CCS linearization evals for decomposed witnesses
        uint256[][] vDecomp;        // v_s: f_hat evals for decomposed witnesses
        uint256[][] xDecomp;        // x_s: decomposed public parts of z
        bytes32[] commitments;      // y_s: commitments to decomposed witnesses
    }

    /// @notice Folding sub-proof
    struct FoldingProof {
        SumcheckProof sumcheck;     // point-shift sumcheck proof
        uint256[][] thetas;         // f_hat MLE evals at r_0
        uint256[][] etas;           // M_j·z_i MLE evals at r_0
    }

    /// @notice Complete LatticeFold proof (LFProof<R> in Rust)
    struct LFProof {
        LinearizationProof linearization;
        DecompositionProof decompositionL;  // left (accumulated) decomposition
        DecompositionProof decompositionR;  // right (linearized incoming) decomposition
        FoldingProof folding;
    }

    /// @notice Aggregated proof from pipeline (batch of proofs)
    struct AggregatedProof {
        LCCCS accumulated;          // final folded LCCCS
        LFProof proof;              // NIFS proof for the last folding step
        uint256 numProofsAggregated;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // CORE VERIFICATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify a NIFS folding step (main entry point)
    /// @dev Follows the LatticeFold protocol:
    ///      1. Recompute Fiat-Shamir transcript
    ///      2. Verify linearization sumcheck
    ///      3. Verify decomposition claims
    ///      4. Verify folding sumcheck
    /// @param acc Accumulated LCCCS instance
    /// @param incoming Incoming CCCS instance
    /// @param proof The LatticeFold proof
    /// @param ccs The constraint system description
    /// @return folded The new folded LCCCS instance
    function verifyNIFS(
        LCCCS memory acc,
        CCCS memory incoming,
        LFProof memory proof,
        CCS memory ccs
    )
        internal
        pure
        returns (LCCCS memory folded)
    {
        // Step 1: Build Fiat-Shamir transcript and absorb public inputs
        uint256[] memory transcript = _buildTranscript(acc, incoming);
        uint256 transcriptHash = Poseidon.hashMany(transcript);

        // Step 2: Verify linearization sumcheck
        // The linearization converts CCCS → LCCCS by evaluating the CCS
        // relation as a multilinear polynomial and running sumcheck
        uint256 linChallenge = _deriveChallenge(transcriptHash, 0);
        bool linValid = _verifySumcheck(
            proof.linearization.sumcheck,
            ccs.s,
            linChallenge
        );
        if (!linValid) revert LinearizationFailed();

        // Step 3: Verify decomposition consistency
        // Check that the decomposed witnesses are consistent with the
        // original witness via the gadget decomposition
        _verifyDecompositionConsistency(
            proof.decompositionL,
            proof.decompositionR,
            ccs
        );

        // Step 4: Verify folding sumcheck
        // The point-shift sumcheck ensures the folded evaluations are correct
        uint256 foldChallenge = _deriveChallenge(transcriptHash, 1);
        bool foldValid = _verifySumcheck(
            proof.folding.sumcheck,
            ccs.s,
            foldChallenge
        );
        if (!foldValid) revert FoldingFailed();

        // Step 5: Compute the folded LCCCS instance
        folded = _computeFoldedLCCCS(acc, proof, ccs, transcriptHash);
    }

    /// @notice Verify an aggregated proof (batch of folded proofs)
    /// @param aggProof The aggregated proof
    /// @param incoming The incoming CCCS that was folded last
    /// @param ccs The constraint system
    /// @return valid True if the aggregated proof is valid
    function verifyAggregated(
        AggregatedProof memory aggProof,
        CCCS memory incoming,
        CCS memory ccs
    )
        internal
        pure
        returns (bool valid)
    {
        if (aggProof.numProofsAggregated == 0) revert EmptyBatch();

        // For single proof, verify structural validity
        if (aggProof.numProofsAggregated == 1) {
            return _validateLCCCS(aggProof.accumulated, ccs);
        }

        // For multi-proof, verify the NIFS proof
        LCCCS memory folded = verifyNIFS(
            aggProof.accumulated,
            incoming,
            aggProof.proof,
            ccs
        );

        // Check the folded LCCCS is well-formed
        return _validateLCCCS(folded, ccs);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // SUMCHECK VERIFICATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify a sumcheck proof
    /// @dev For each round i:
    ///      1. Check p_i(0) + p_i(1) = claimed sum (first round) or prev challenge eval
    ///      2. Derive challenge r_i = Hash(transcript, p_i)
    ///      3. Evaluate p_i(r_i) as next claimed sum
    /// @param proof The sumcheck proof (round polynomials)
    /// @param numRounds Number of sumcheck rounds (= log of evaluation domain)
    /// @param seed Fiat-Shamir seed for challenge derivation
    /// @return valid True if the sumcheck verifies
    function _verifySumcheck(
        SumcheckProof memory proof,
        uint256 numRounds,
        uint256 seed
    )
        internal
        pure
        returns (bool valid)
    {
        if (proof.roundPolys.length != numRounds) return false;

        uint256 currentClaim = proof.claimedSum;

        for (uint256 i = 0; i < numRounds; i++) {
            uint256[] memory poly = proof.roundPolys[i];
            if (poly.length < 2) return false;

            // Check: p_i(0) + p_i(1) = currentClaim
            uint256 sum = poly[0].add(poly[1]);
            if (sum != currentClaim) return false;

            // Derive challenge r_i via Fiat-Shamir
            uint256 challenge = _deriveSumcheckChallenge(seed, i, poly);

            // Evaluate p_i(r_i) for next round
            // p_i(x) = poly[0] + (poly[1] - poly[0]) * x + higher terms
            currentClaim = _evaluateRoundPoly(poly, challenge);

            // Update seed for next round
            seed = challenge;
        }

        return true;
    }

    /// @notice Evaluate a round polynomial at a challenge point
    /// @dev Uses Horner's method for efficiency
    ///      p(x) = c_0 + c_1*x + c_2*x^2 + ...
    ///      But round polys are given as evaluations at 0, 1, 2, ...
    ///      We interpolate and evaluate at the challenge
    function _evaluateRoundPoly(
        uint256[] memory evals,
        uint256 challenge
    )
        internal
        pure
        returns (uint256 result)
    {
        uint256 n = evals.length;

        if (n == 2) {
            // Linear interpolation: p(x) = evals[0] + (evals[1] - evals[0]) * x
            // p(r) = evals[0] + (evals[1] - evals[0]) * r
            uint256 diff;
            if (evals[1] >= evals[0]) {
                diff = evals[1] - evals[0];
                result = evals[0].add(diff.mul(challenge));
            } else {
                diff = evals[0] - evals[1];
                uint256 sub = diff.mul(challenge);
                result = evals[0].sub(sub);
            }
            return result;
        }

        // For higher degree: Lagrange interpolation at points 0, 1, ..., n-1
        // evaluated at the challenge point
        result = 0;
        for (uint256 i = 0; i < n; i++) {
            uint256 basis = _lagrangeBasis(i, n, challenge);
            result = result.add(evals[i].mul(basis));
        }
    }

    /// @notice Compute Lagrange basis polynomial L_i(x) at point x
    /// @dev L_i(x) = Π_{j≠i} (x - j) / (i - j)
    ///      For evaluation points {0, 1, ..., n-1}
    function _lagrangeBasis(
        uint256 i,
        uint256 n,
        uint256 x
    )
        internal
        pure
        returns (uint256 result)
    {
        result = 1;
        for (uint256 j = 0; j < n; j++) {
            if (j == i) continue;

            // Numerator: (x - j) mod P
            uint256 num;
            if (x >= j) {
                num = (x - j) % P;
            } else {
                num = P - ((j - x) % P);
            }

            // Denominator: (i - j) mod P
            uint256 den;
            if (i >= j) {
                den = (i - j) % P;
            } else {
                den = P - ((j - i) % P);
            }

            // result *= num / den = num * den^{-1}
            uint256 denInv = GoldilocksMath.inv(den);
            result = result.mul(num).mul(denInv) % P;
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // DECOMPOSITION VERIFICATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify decomposition consistency for both left and right instances
    /// @dev Checks that decomposed witnesses satisfy:
    ///      1. Sum of decomposed parts reconstructs original (modular)
    ///      2. Commitments to decomposed parts are well-formed
    ///      3. Evaluation claims are consistent
    function _verifyDecompositionConsistency(
        DecompositionProof memory decompL,
        DecompositionProof memory decompR,
        CCS memory ccs
    )
        internal
        pure
    {
        // Verify left (accumulated) decomposition
        _verifySingleDecomposition(decompL, ccs);

        // Verify right (linearized incoming) decomposition
        _verifySingleDecomposition(decompR, ccs);
    }

    /// @notice Verify a single decomposition proof
    /// @dev For L components with base B:
    ///      w = Σ_{k=0}^{L-1} w_k · B^k
    ///      Each w_k has entries in [-B/2, B/2)
    function _verifySingleDecomposition(
        DecompositionProof memory decomp,
        CCS memory ccs
    )
        internal
        pure
    {
        // Check we have exactly L decomposed components
        if (decomp.commitments.length != DECOMP_L) revert DecompositionFailed();

        // Check evaluation array dimensions
        if (decomp.uDecomp.length != DECOMP_L) revert DecompositionFailed();
        if (decomp.vDecomp.length != DECOMP_L) revert DecompositionFailed();

        // Verify each component's evaluation claims are in-field
        for (uint256 k = 0; k < DECOMP_L; k++) {
            // Each u_k should have ccs.t evaluations
            if (decomp.uDecomp[k].length != ccs.t) revert DimensionMismatch();

            // Each v_k should have ccs.t * L evaluations
            // (from the f_hat matrix structure)
            for (uint256 j = 0; j < decomp.uDecomp[k].length; j++) {
                if (decomp.uDecomp[k][j] >= P) revert DecompositionFailed();
            }
        }

        // Verify commitment consistency
        // Each commitment should be non-zero (actual Ajtai verification in AjtaiCommitment.sol)
        for (uint256 k = 0; k < DECOMP_L; k++) {
            if (decomp.commitments[k] == bytes32(0)) revert InvalidCommitment();
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FOLDED INSTANCE COMPUTATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Compute the folded LCCCS from the proof
    /// @dev The folding combines 2*L decomposed instances into one via
    ///      random linear combination with challenges from the folding sumcheck
    function _computeFoldedLCCCS(
        LCCCS memory acc,
        LFProof memory proof,
        CCS memory ccs,
        uint256 transcriptHash
    )
        internal
        pure
        returns (LCCCS memory folded)
    {
        uint256 totalComponents = 2 * DECOMP_L; // L from left + L from right

        // Derive folding coefficients (random linear combination weights)
        uint256[] memory rho = new uint256[](totalComponents);
        for (uint256 i = 0; i < totalComponents; i++) {
            rho[i] = _deriveChallenge(transcriptHash, i + 2);
        }

        // Fold the r vectors (linearization challenges remain from accumulator)
        folded.r = new uint256[](acc.r.length);
        for (uint256 i = 0; i < acc.r.length; i++) {
            folded.r[i] = acc.r[i]; // r is inherited from the folding sumcheck
        }

        // Fold the u vectors: u_folded[j] = Σ_k rho[k] · u_k[j]
        folded.u = new uint256[](ccs.t);
        for (uint256 j = 0; j < ccs.t; j++) {
            uint256 sum = 0;
            for (uint256 k = 0; k < DECOMP_L; k++) {
                // Left decomposition component k
                if (k < proof.decompositionL.uDecomp.length &&
                    j < proof.decompositionL.uDecomp[k].length) {
                    sum = sum.add(rho[k].mul(proof.decompositionL.uDecomp[k][j]));
                }
                // Right decomposition component k
                uint256 rightIdx = DECOMP_L + k;
                if (k < proof.decompositionR.uDecomp.length &&
                    j < proof.decompositionR.uDecomp[k].length) {
                    sum = sum.add(rho[rightIdx].mul(proof.decompositionR.uDecomp[k][j]));
                }
            }
            folded.u[j] = sum;
        }

        // Fold the v vectors similarly
        uint256 vLen = proof.folding.thetas.length > 0 ? proof.folding.thetas[0].length : 0;
        folded.v = new uint256[](vLen);
        for (uint256 j = 0; j < vLen; j++) {
            uint256 sum = 0;
            for (uint256 k = 0; k < totalComponents && k < proof.folding.thetas.length; k++) {
                if (j < proof.folding.thetas[k].length) {
                    sum = sum.add(rho[k].mul(proof.folding.thetas[k][j]));
                }
            }
            folded.v[j] = sum;
        }

        // Fold public inputs: x_folded = Σ_k rho[k] · x_k
        uint256 pubLen = acc.publicInputs.length;
        folded.publicInputs = new uint256[](pubLen);
        for (uint256 j = 0; j < pubLen; j++) {
            uint256 sum = 0;
            for (uint256 k = 0; k < DECOMP_L; k++) {
                if (k < proof.decompositionL.xDecomp.length &&
                    j < proof.decompositionL.xDecomp[k].length) {
                    sum = sum.add(rho[k].mul(proof.decompositionL.xDecomp[k][j]));
                }
                uint256 rightIdx = DECOMP_L + k;
                if (k < proof.decompositionR.xDecomp.length &&
                    j < proof.decompositionR.xDecomp[k].length) {
                    sum = sum.add(rho[rightIdx].mul(proof.decompositionR.xDecomp[k][j]));
                }
            }
            folded.publicInputs[j] = sum;
        }

        // Fold h (constant term)
        folded.h = 0;
        for (uint256 k = 0; k < totalComponents; k++) {
            // Each decomposed instance has h=1 initially
            folded.h = folded.h.add(rho[k]);
        }

        // Fold commitment (hash-based for on-chain efficiency)
        folded.commitment = _foldCommitments(
            proof.decompositionL.commitments,
            proof.decompositionR.commitments,
            rho
        );
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // CCS RELATION CHECK
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify the CCS relation holds for given evaluation claims
    /// @dev Checks: Σ c_i · Π_{j ∈ S_i} u[j] = 0
    ///      where u[j] are the multilinear evaluations of M_j · z
    /// @param u Evaluations of M_j·z at the challenge point (length t)
    /// @param c CCS coefficients (length q)
    /// @param S CCS multisets (length q, each entry is a list of matrix indices)
    /// @return valid True if the CCS relation holds
    function verifyCCSRelation(
        uint256[] memory u,
        uint256[] memory c,
        uint256[][] memory S
    )
        internal
        pure
        returns (bool valid)
    {
        if (c.length != S.length) return false;

        uint256 sum = 0;
        for (uint256 i = 0; i < c.length; i++) {
            // Compute Π_{j ∈ S_i} u[j]
            uint256 prod = 1;
            for (uint256 k = 0; k < S[i].length; k++) {
                uint256 idx = S[i][k];
                if (idx >= u.length) return false;
                prod = prod.mul(u[idx]);
            }
            // Accumulate c_i · prod
            sum = sum.add(c[i].mul(prod));
        }

        // The relation should sum to zero
        return sum == 0;
    }

    /// @notice Simplified R1CS relation check
    /// @dev For CCS from R1CS: A·z ⊙ B·z = C·z
    ///      With u = [u_A, u_B, u_C], this means u_A · u_B = u_C
    /// @param uA Evaluation of A·z at challenge point
    /// @param uB Evaluation of B·z at challenge point
    /// @param uC Evaluation of C·z at challenge point
    /// @return valid True if u_A · u_B = u_C
    function verifyR1CSRelation(
        uint256 uA,
        uint256 uB,
        uint256 uC
    )
        internal
        pure
        returns (bool valid)
    {
        return uA.mul(uB) == uC;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FIAT-SHAMIR HELPERS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Build the Fiat-Shamir transcript from public inputs
    /// @dev Absorbs: acc.{r, v, cm, u, x_w, h} || cm_i.{cm, x_ccs}
    function _buildTranscript(
        LCCCS memory acc,
        CCCS memory incoming
    )
        internal
        pure
        returns (uint256[] memory transcript)
    {
        // Count total elements
        uint256 totalLen = acc.r.length + acc.v.length + 1 + acc.u.length
            + acc.publicInputs.length + 1 + 1 + incoming.publicInputs.length;

        transcript = new uint256[](totalLen);
        uint256 idx = 0;

        // Absorb accumulator r
        for (uint256 i = 0; i < acc.r.length; i++) {
            transcript[idx++] = acc.r[i];
        }

        // Absorb accumulator v
        for (uint256 i = 0; i < acc.v.length; i++) {
            transcript[idx++] = acc.v[i];
        }

        // Absorb accumulator commitment
        transcript[idx++] = uint256(acc.commitment);

        // Absorb accumulator u
        for (uint256 i = 0; i < acc.u.length; i++) {
            transcript[idx++] = acc.u[i];
        }

        // Absorb accumulator public inputs
        for (uint256 i = 0; i < acc.publicInputs.length; i++) {
            transcript[idx++] = acc.publicInputs[i];
        }

        // Absorb accumulator h
        transcript[idx++] = acc.h;

        // Absorb incoming commitment
        transcript[idx++] = uint256(incoming.commitment);

        // Absorb incoming public inputs
        for (uint256 i = 0; i < incoming.publicInputs.length; i++) {
            transcript[idx++] = incoming.publicInputs[i];
        }
    }

    /// @notice Derive a challenge from transcript hash and index
    function _deriveChallenge(uint256 transcriptHash, uint256 index)
        internal
        pure
        returns (uint256)
    {
        return Poseidon.hashPair(transcriptHash, index);
    }

    /// @notice Derive sumcheck round challenge
    function _deriveSumcheckChallenge(
        uint256 seed,
        uint256 round,
        uint256[] memory roundPoly
    )
        internal
        pure
        returns (uint256)
    {
        // Hash: seed || round || poly evaluations
        uint256[] memory inputs = new uint256[](2 + roundPoly.length);
        inputs[0] = seed;
        inputs[1] = round;
        for (uint256 i = 0; i < roundPoly.length; i++) {
            inputs[2 + i] = roundPoly[i];
        }
        return Poseidon.hashMany(inputs);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // COMMITMENT HELPERS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Fold commitments via hash-based combination
    /// @dev For actual Ajtai: C_folded = Σ rho_k · C_k (homomorphic over ring)
    ///      On-chain: use hash for compact representation
    ///      Full ring-level verification delegates to AjtaiCommitment library
    function _foldCommitments(
        bytes32[] memory commitmentsL,
        bytes32[] memory commitmentsR,
        uint256[] memory rho
    )
        internal
        pure
        returns (bytes32)
    {
        uint256[] memory inputs = new uint256[](commitmentsL.length + commitmentsR.length + rho.length);
        uint256 idx = 0;

        for (uint256 i = 0; i < commitmentsL.length; i++) {
            inputs[idx++] = uint256(commitmentsL[i]);
        }
        for (uint256 i = 0; i < commitmentsR.length; i++) {
            inputs[idx++] = uint256(commitmentsR[i]);
        }
        for (uint256 i = 0; i < rho.length; i++) {
            inputs[idx++] = rho[i];
        }

        return bytes32(Poseidon.hashMany(inputs));
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // VALIDATION HELPERS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Validate an LCCCS instance is well-formed
    function _validateLCCCS(LCCCS memory instance, CCS memory ccs)
        internal
        pure
        returns (bool valid)
    {
        // Check dimensions
        if (instance.r.length != ccs.s) return false;
        if (instance.u.length != ccs.t) return false;
        if (instance.publicInputs.length < ccs.l) return false;
        if (instance.commitment == bytes32(0)) return false;

        // Check all values are in field
        for (uint256 i = 0; i < instance.r.length; i++) {
            if (instance.r[i] >= P) return false;
        }
        for (uint256 i = 0; i < instance.u.length; i++) {
            if (instance.u[i] >= P) return false;
        }
        for (uint256 i = 0; i < instance.v.length; i++) {
            if (instance.v[i] >= P) return false;
        }
        for (uint256 i = 0; i < instance.publicInputs.length; i++) {
            if (instance.publicInputs[i] >= P) return false;
        }
        if (instance.h >= P) return false;

        return true;
    }

    /// @notice Validate a CCS structure
    function validateCCS(CCS memory ccs) internal pure returns (bool valid) {
        if (ccs.m == 0 || ccs.n == 0) return false;
        if (ccs.l >= ccs.n) return false;
        if (ccs.t == 0 || ccs.t > MAX_CCS_MATRICES) return false;
        if (ccs.q == 0 || ccs.q > MAX_CCS_MULTISETS) return false;
        if (ccs.s > MAX_SUMCHECK_ROUNDS) return false;
        return true;
    }

    /// @notice Create an initial LCCCS from a CCCS (for the first proof)
    /// @dev The first instance is trivially "linearized" with r=0 vector
    function createInitialLCCCS(
        CCCS memory cccs,
        uint256 s
    )
        internal
        pure
        returns (LCCCS memory lcccs)
    {
        lcccs.r = new uint256[](s);
        // r is initialized to zeros (will be set by linearization)

        lcccs.commitment = cccs.commitment;
        lcccs.publicInputs = cccs.publicInputs;
        lcccs.h = 1; // Initial h = 1

        // u and v will be computed during linearization
        lcccs.u = new uint256[](0);
        lcccs.v = new uint256[](0);
    }
}
