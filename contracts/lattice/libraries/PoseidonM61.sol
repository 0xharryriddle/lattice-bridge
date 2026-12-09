// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { Mersenne61Math } from "./Mersenne61Math.sol";

/// @title PoseidonM61
/// @notice Algebraic hash function over Mersenne-61 field matching the Rust prover
/// @dev Implements Poseidon hash with parameters:
///      - State width: 3 (capacity=1, rate=2)
///      - Full rounds: 8 (4 + 4)
///      - Partial rounds: 56
///      - S-box: x^5 (α=5)
///      - Field: Mersenne-61 (p = 2^61 - 1)
///      - MDS: [[2,1,1],[1,2,1],[1,1,2]]
///
/// State layout: [state[0]=capacity, state[1]=rate0, state[2]=rate1]
///   - Capacity (state[0]): domain separation, never read as output
///   - Rate (state[1..2]): absorb inputs, squeeze outputs
///
/// Round constants generated using Splitmix64 PRNG seeded with 0x506f736569646f6e
/// ("Poseidon" in ASCII). Each constant is masked to 61 bits.
///
/// Reference: https://eprint.iacr.org/2019/458.pdf
///
/// @custom:security-contact security@latticebridge.xyz
library PoseidonM61 {
    using Mersenne61Math for uint256;

    // ═══════════════════════════════════════════════════════════════════════════
    // CONSTANTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Mersenne-61 prime modulus
    uint256 internal constant P = 0x1FFFFFFFFFFFFFFF;

    /// @notice State width (t = rate + capacity)
    uint256 internal constant WIDTH = 3;

    /// @notice Capacity elements (first 1 element)
    uint256 internal constant CAPACITY = 1;

    /// @notice Rate elements (last 2 elements)
    uint256 internal constant RATE = 2;

    /// @notice Number of full rounds per half
    uint256 internal constant RF_HALF = 4;

    /// @notice Number of partial rounds
    uint256 internal constant RP = 56;

    /// @notice Total rounds = RF_HALF * 2 + RP = 64
    uint256 internal constant TOTAL_ROUNDS = 64;

    /// @notice S-box exponent (x^5)
    uint256 internal constant ALPHA = 5;

    /// @notice Domain separator for Merkle tree hashing
    uint256 internal constant DOMAIN_MERKLE = 0x4d65726b6c65; // "Merkle" in ASCII

    // ═══════════════════════════════════════════════════════════════════════════
    // MDS MATRIX (3x3 Cauchy matrix)
    // ═══════════════════════════════════════════════════════════════════════════
    // [2, 1, 1]
    // [1, 2, 1]
    // [1, 1, 2]

    // ═══════════════════════════════════════════════════════════════════════════
    // ROUND CONSTANTS (Splitmix64 PRNG, seed = 0x506f736569646f6e)
    // ═══════════════════════════════════════════════════════════════════════════
    // Generated using Splitmix64-like PRNG matching the Rust prover:
    //   state = state.wrapping_add(0x9e3779b97f4a7c15)
    //   z = state
    //   z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9)
    //   z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb)
    //   z = z ^ (z >> 31)
    //   constant = z & 0x1FFFFFFFFFFFFFFF  (mask to 61 bits)
    //
    // Total: 64 rounds × 3 = 192 constants

    // ═══════════════════════════════════════════════════════════════════════════
    // ROUND CONSTANT FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Get round constants for first 4 full rounds (rounds 0-3)
    function _getFullRoundConstants1(uint256 round)
        internal
        pure
        returns (uint256 c0, uint256 c1, uint256 c2)
    {
        if (round == 0) {
            c0 = 0x07D7087BFC1BE185;
            c1 = 0x0E4A273E8E0C435E;
            c2 = 0x1F401302C6F91FD3;
        } else if (round == 1) {
            c0 = 0x1993116F0B34FEC8;
            c1 = 0x17F92C450F3DB6DE;
            c2 = 0x016C95EC5E6DF7B1;
        } else if (round == 2) {
            c0 = 0x14AAC25AD8F5F2F8;
            c1 = 0x0159DECB046BA5FA;
            c2 = 0x0D9D7B3113D06C5E;
        } else if (round == 3) {
            c0 = 0x07E1F5D58B4815C9;
            c1 = 0x06406C5B83C4AA3C;
            c2 = 0x0BD44E85E372415D;
        } else {
            revert("PoseidonM61: invalid full round 1");
        }
    }

    /// @notice Get round constants for last 4 full rounds (rounds 60-63)
    function _getFullRoundConstants2(uint256 round)
        internal
        pure
        returns (uint256 c0, uint256 c1, uint256 c2)
    {
        uint256 localRound = round - RF_HALF - RP; // 60→0, 61→1, 62→2, 63→3

        if (localRound == 0) {
            c0 = 0x16C550A4A59FFEAC;
            c1 = 0x192B5360F5A24497;
            c2 = 0x1A34B96E25788DB6;
        } else if (localRound == 1) {
            c0 = 0x1D7636B7966439C4;
            c1 = 0x113A236178FACC24;
            c2 = 0x1243FA80316381A1;
        } else if (localRound == 2) {
            c0 = 0x046B4791659F0705;
            c1 = 0x0E22C0E65ECA2C05;
            c2 = 0x0D784AF3503652D4;
        } else if (localRound == 3) {
            c0 = 0x1FB42A4BDCBCC70E;
            c1 = 0x0D6398CDFCB2D65D;
            c2 = 0x0A4A4184A9C60930;
        } else {
            revert("PoseidonM61: invalid full round 2");
        }
    }

    /// @notice Get all 56 partial round constants in memory
    /// @dev Constants generated by Splitmix64 PRNG (rounds 4-59, c0 only)
    function _getPartialRoundConstants() internal pure returns (uint256[56] memory pc) {
        pc[0]  = 0x0B1E9C4453C5AD19;
        pc[1]  = 0x137502D361861D72;
        pc[2]  = 0x1B3578B832FD0B1F;
        pc[3]  = 0x01BCE8F3AE167BDC;
        pc[4]  = 0x149C559EB6130866;
        pc[5]  = 0x094170D01DAE04DD;
        pc[6]  = 0x007A88915217D6BD;
        pc[7]  = 0x0D248346D0D4C758;
        pc[8]  = 0x1EC1F89FAD10D4E1;
        pc[9]  = 0x0C45769B9234F2AB;
        pc[10] = 0x0503F02511C791DD;
        pc[11] = 0x1B9356BD4B9E7C61;
        pc[12] = 0x0833438AABB1366C;
        pc[13] = 0x12242DDED50AF8D0;
        pc[14] = 0x0C057EE9E4DB454E;
        pc[15] = 0x1A7417BE3FC072D0;
        pc[16] = 0x16AA4345E5C3A7B2;
        pc[17] = 0x19AD75118EB40768;
        pc[18] = 0x0D0EF14FE304089A;
        pc[19] = 0x0861D9FC92BEA3F8;
        pc[20] = 0x1CC1F2EAD1D2F665;
        pc[21] = 0x077019BFD631F36A;
        pc[22] = 0x09325139A2CF38E2;
        pc[23] = 0x158E23D0B536DA64;
        pc[24] = 0x13E73536C0EAB026;
        pc[25] = 0x01063C3AEB2FB625;
        pc[26] = 0x1C8BE373B08785CE;
        pc[27] = 0x1F80FBA39BCF45A2;
        pc[28] = 0x1F8568DA476FC7C9;
        pc[29] = 0x0DA6C1BFB29E52A0;
        pc[30] = 0x0CFA53494FA40B7B;
        pc[31] = 0x1B06ADA84E58A99B;
        pc[32] = 0x1A8EA9D57A0A49BF;
        pc[33] = 0x078827C29ABC15E0;
        pc[34] = 0x06E27FEE2AE077E5;
        pc[35] = 0x0DB24F7986796B3D;
        pc[36] = 0x130F8DF1D4297F18;
        pc[37] = 0x19274F7D6D2CE2BD;
        pc[38] = 0x132E052B1B7168C6;
        pc[39] = 0x0F0408896B998FBF;
        pc[40] = 0x0507E592E5AE8BB6;
        pc[41] = 0x138723668FCA7273;
        pc[42] = 0x1A7AC0EE48E5BEFD;
        pc[43] = 0x117F664C691D3802;
        pc[44] = 0x07333D8F4F7E2005;
        pc[45] = 0x17FF157F2611F85B;
        pc[46] = 0x1EABD8E18C02F855;
        pc[47] = 0x067303E36AB63EB2;
        pc[48] = 0x19917538CAAC1DE5;
        pc[49] = 0x0260AD6607F64931;
        pc[50] = 0x188D4D9F47E2751D;
        pc[51] = 0x090FE3724558841C;
        pc[52] = 0x05443613C4826842;
        pc[53] = 0x0623B80188BCED03;
        pc[54] = 0x146ABC67B4D18769;
        pc[55] = 0x0B4907C021B9B73A;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // CORE PERMUTATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Apply the full Poseidon permutation to state [s0, s1, s2]
    /// @dev State layout: s0=capacity, s1=rate0, s2=rate1
    function _permute(uint256 s0, uint256 s1, uint256 s2)
        internal
        pure
        returns (uint256, uint256, uint256)
    {
        // Phase 1: First RF_HALF full rounds (rounds 0-3)
        unchecked {
            for (uint256 r = 0; r < RF_HALF; ++r) {
                (uint256 c0, uint256 c1, uint256 c2) = _getFullRoundConstants1(r);
                (s0, s1, s2) = _fullRound(s0, s1, s2, c0, c1, c2);
            }

            // Phase 2: RP partial rounds (rounds 4-59)
            uint256[56] memory pc = _getPartialRoundConstants();
            for (uint256 r = 0; r < RP; ++r) {
                (s0, s1, s2) = _partialRound(s0, s1, s2, pc[r]);
            }

            // Phase 3: Last RF_HALF full rounds (rounds 60-63)
            for (uint256 r = RF_HALF + RP; r < TOTAL_ROUNDS; ++r) {
                (uint256 c0, uint256 c1, uint256 c2) = _getFullRoundConstants2(r);
                (s0, s1, s2) = _fullRound(s0, s1, s2, c0, c1, c2);
            }
        }

        return (s0, s1, s2);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // CORE HASH FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Hash two field elements and return both rate elements
    /// @dev State: [capacity=0, rate0=a, rate1=b] → permute → output (rate0, rate1)
    ///      Used for Merkle leaf hashing where both digest elements are needed.
    /// @param a First input (reduced to M61 field)
    /// @param b Second input (reduced to M61 field)
    /// @return out0 rate[0] (state[1]) after permutation
    /// @return out1 rate[1] (state[2]) after permutation
    function hashFull(uint256 a, uint256 b) internal pure returns (uint256 out0, uint256 out1) {
        uint256 s0 = 0;
        uint256 s1 = a & P;
        uint256 s2 = b & P;
        if (s1 == P) s1 = 0;
        if (s2 == P) s2 = 0;
        (s0, s1, s2) = _permute(s0, s1, s2);
        out0 = s1;
        out1 = s2;
    }

    /// @notice Hash two field elements into one (matching Rust hash_field_elements)
    /// @dev State: [capacity=0, rate0=a, rate1=b] → permute → output rate0
    /// @param a First input (reduced to M61 field)
    /// @param b Second input (reduced to M61 field)
    /// @return result The hash output (single field element from rate[0])
    function hash(uint256 a, uint256 b) internal pure returns (uint256 result) {
        // State layout: [capacity, rate0, rate1]
        uint256 s0 = 0;              // capacity = 0
        uint256 s1 = a & P;          // rate0 = a
        uint256 s2 = b & P;          // rate1 = b

        // Ensure inputs < P
        if (s1 == P) s1 = 0;
        if (s2 == P) s2 = 0;

        // Apply permutation
        (s0, s1, s2) = _permute(s0, s1, s2);

        // Output from rate[0] = s1 (matching Rust PoseidonState::output())
        result = s1;
    }

    /// @notice Hash two field elements with domain separation
    /// @dev State: [capacity=domain, rate0=a, rate1=b] → permute → output rate0
    /// @param a First input
    /// @param b Second input
    /// @param domain Domain separation constant
    /// @return result The hash output
    function hashWithDomain(uint256 a, uint256 b, uint256 domain)
        internal
        pure
        returns (uint256 result)
    {
        uint256 s0 = domain & P;     // capacity = domain separator
        uint256 s1 = a & P;          // rate0 = a
        uint256 s2 = b & P;          // rate1 = b

        if (s0 == P) s0 = 0;
        if (s1 == P) s1 = 0;
        if (s2 == P) s2 = 0;

        (s0, s1, s2) = _permute(s0, s1, s2);

        result = s1;
    }

    /// @notice Merkle tree hash: hash two digests matching Rust hash_two()
    /// @dev Rust hash_two converts each 32-byte digest to 4 M61 field elements
    ///      (8 bytes each, little-endian), absorbs all 8 elements in the sponge,
    ///      then squeezes. Since imaginary parts are 0 for base-field inputs,
    ///      each digest effectively carries 2 meaningful values (real parts of
    ///      state[1] and state[2]).
    ///
    ///      For on-chain verification, we pass the 2 real parts per child:
    ///      left = (left0, left1), right = (right0, right1)
    ///
    ///      Sponge construction with domain "Merkle" (0x4d65726b6c65):
    ///      1. capacity = DOMAIN_MERKLE, rate = [0, 0]
    ///      2. Absorb [left0, 0]: rate0 += left0, rate1 += 0, permute
    ///      3. Absorb [left1, 0]: rate0 += left1, rate1 += 0, permute
    ///      4. Absorb [right0, 0]: rate0 += right0, rate1 += 0, permute
    ///      5. Absorb [right1, 0]: rate0 += right1, rate1 += 0, permute
    ///      6. Squeeze: output (rate0, rate1)
    ///
    /// @param left0 First real part of left child (state[1].real)
    /// @param left1 Second real part of left child (state[2].real)
    /// @param right0 First real part of right child (state[1].real)
    /// @param right1 Second real part of right child (state[2].real)
    /// @return out0 rate0 output (state[1].real of result)
    /// @return out1 rate1 output (state[2].real of result)
    function hashMerkle(
        uint256 left0,
        uint256 left1,
        uint256 right0,
        uint256 right1
    )
        internal
        pure
        returns (uint256 out0, uint256 out1)
    {
        // Initialize with Merkle domain separator
        uint256 s0 = DOMAIN_MERKLE;  // capacity
        uint256 s1 = 0;              // rate0
        uint256 s2 = 0;              // rate1

        // Absorb left digest element 0 (left0) and element 1 (img=0)
        s1 = s1.add(left0 & P);
        // s2 += 0 (imaginary part is zero)
        (s0, s1, s2) = _permute(s0, s1, s2);

        // Absorb left digest element 2 (left1) and element 3 (img=0)
        s1 = s1.add(left1 & P);
        // s2 += 0
        (s0, s1, s2) = _permute(s0, s1, s2);

        // Absorb right digest element 0 (right0) and element 1 (img=0)
        s1 = s1.add(right0 & P);
        // s2 += 0
        (s0, s1, s2) = _permute(s0, s1, s2);

        // Absorb right digest element 2 (right1) and element 3 (img=0)
        s1 = s1.add(right1 & P);
        // s2 += 0
        (s0, s1, s2) = _permute(s0, s1, s2);

        // Squeeze: output both rate elements
        out0 = s1;
        out1 = s2;
    }

    /// @notice Simplified Merkle hash for single-element comparison
    /// @dev Returns only rate0 for cases where a single field element suffices
    function hashMerkleSingle(
        uint256 left0,
        uint256 left1,
        uint256 right0,
        uint256 right1
    )
        internal
        pure
        returns (uint256 result)
    {
        (result, ) = hashMerkle(left0, left1, right0, right1);
    }

    /// @notice Hash two bytes32 values (backward-compatible interface)
    /// @param a First input
    /// @param b Second input
    /// @return result Hash as bytes32
    function hashTwo(bytes32 a, bytes32 b) internal pure returns (bytes32 result) {
        uint256 aField = uint256(a) & P;
        uint256 bField = uint256(b) & P;
        if (aField == P) aField = 0;
        if (bField == P) bField = 0;
        return bytes32(hash(aField, bField));
    }

    /// @notice Hash a single field element
    /// @param input The field element to hash
    /// @return result The hash output
    function hashSingle(uint256 input) internal pure returns (uint256 result) {
        return hash(input, 0);
    }

    /// @notice Hash a single bytes32
    /// @param input The bytes32 to hash
    /// @return result Hash as bytes32
    function hashSingleBytes(bytes32 input) internal pure returns (bytes32 result) {
        uint256 inputField = uint256(input) & P;
        if (inputField == P) inputField = 0;
        return bytes32(hashSingle(inputField));
    }

    /// @notice Hash multiple field elements using sponge construction
    /// @dev Matches Rust PoseidonHasher::hash_field_elements for variable inputs.
    ///      Absorbs inputs in pairs into rate positions, permutes after each pair.
    ///      Domain separation by input length in capacity.
    /// @param inputs Array of field elements to hash
    /// @return result The hash output (rate[0] after final squeeze)
    function hashMany(uint256[] memory inputs) internal pure returns (uint256 result) {
        uint256 len = inputs.length;
        if (len == 0) {
            return hashSingle(0);
        }

        // Initialize state with length domain separation
        uint256 s0 = len & P;  // capacity = length
        uint256 s1 = 0;        // rate0
        uint256 s2 = 0;        // rate1

        unchecked {
            // Absorb phase: process inputs in pairs (rate = 2)
            for (uint256 i = 0; i < len; i += 2) {
                // Add to rate positions
                s1 = s1.add(inputs[i] & P);
                if (i + 1 < len) {
                    s2 = s2.add(inputs[i + 1] & P);
                }

                // Apply permutation after each absorption
                (s0, s1, s2) = _permute(s0, s1, s2);
            }
        }

        // Squeeze: output from rate[0]
        return s1;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FIAT-SHAMIR CHALLENGE GENERATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Generate a Fiat-Shamir challenge from transcript
    /// @dev Used for FRI query generation and NIFS verification
    /// @param transcript Array of field elements representing the transcript
    /// @return challenge The challenge in M61 field
    function computeChallenge(uint256[] memory transcript) internal pure returns (uint256 challenge) {
        return hashMany(transcript);
    }

    /// @notice Generate multiple challenges from a seed
    /// @dev For generating FRI query indices
    /// @param seed Initial seed
    /// @param count Number of challenges to generate
    /// @return challenges Array of challenges
    function generateChallenges(uint256 seed, uint256 count) internal pure returns (uint256[] memory challenges) {
        challenges = new uint256[](count);
        uint256 current = seed;

        unchecked {
            for (uint256 i = 0; i < count; ++i) {
                current = hashSingle(current);
                challenges[i] = current;
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // INTERNAL ROUND FUNCTIONS (Assembly-optimized)
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Apply a full round (S-box on all elements + MDS + constants)
    /// @dev State layout: s0=capacity, s1=rate0, s2=rate1
    ///      Operations: AddConstant → S-box(x^5) → MDS([[2,1,1],[1,2,1],[1,1,2]])
    function _fullRound(
        uint256 s0,
        uint256 s1,
        uint256 s2,
        uint256 c0,
        uint256 c1,
        uint256 c2
    )
        internal
        pure
        returns (uint256, uint256, uint256)
    {
        assembly {
            // Add round constants
            s0 := add(s0, c0)
            if iszero(lt(s0, 0x1FFFFFFFFFFFFFFF)) { s0 := sub(s0, 0x1FFFFFFFFFFFFFFF) }

            s1 := add(s1, c1)
            if iszero(lt(s1, 0x1FFFFFFFFFFFFFFF)) { s1 := sub(s1, 0x1FFFFFFFFFFFFFFF) }

            s2 := add(s2, c2)
            if iszero(lt(s2, 0x1FFFFFFFFFFFFFFF)) { s2 := sub(s2, 0x1FFFFFFFFFFFFFFF) }

            // S-box: s0 = s0^5
            let x2 := mul(s0, s0)
            let lo := and(x2, 0x1FFFFFFFFFFFFFFF)
            let hi := shr(61, x2)
            x2 := add(hi, lo)
            if iszero(lt(x2, 0x1FFFFFFFFFFFFFFF)) { x2 := sub(x2, 0x1FFFFFFFFFFFFFFF) }

            let x4 := mul(x2, x2)
            lo := and(x4, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x4)
            x4 := add(hi, lo)
            if iszero(lt(x4, 0x1FFFFFFFFFFFFFFF)) { x4 := sub(x4, 0x1FFFFFFFFFFFFFFF) }

            let x5 := mul(s0, x4)
            lo := and(x5, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x5)
            x5 := add(hi, lo)
            lo := and(x5, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x5)
            x5 := add(hi, lo)
            if iszero(lt(x5, 0x1FFFFFFFFFFFFFFF)) { x5 := sub(x5, 0x1FFFFFFFFFFFFFFF) }
            s0 := x5

            // S-box: s1 = s1^5
            x2 := mul(s1, s1)
            lo := and(x2, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x2)
            x2 := add(hi, lo)
            if iszero(lt(x2, 0x1FFFFFFFFFFFFFFF)) { x2 := sub(x2, 0x1FFFFFFFFFFFFFFF) }

            x4 := mul(x2, x2)
            lo := and(x4, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x4)
            x4 := add(hi, lo)
            if iszero(lt(x4, 0x1FFFFFFFFFFFFFFF)) { x4 := sub(x4, 0x1FFFFFFFFFFFFFFF) }

            x5 := mul(s1, x4)
            lo := and(x5, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x5)
            x5 := add(hi, lo)
            lo := and(x5, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x5)
            x5 := add(hi, lo)
            if iszero(lt(x5, 0x1FFFFFFFFFFFFFFF)) { x5 := sub(x5, 0x1FFFFFFFFFFFFFFF) }
            s1 := x5

            // S-box: s2 = s2^5
            x2 := mul(s2, s2)
            lo := and(x2, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x2)
            x2 := add(hi, lo)
            if iszero(lt(x2, 0x1FFFFFFFFFFFFFFF)) { x2 := sub(x2, 0x1FFFFFFFFFFFFFFF) }

            x4 := mul(x2, x2)
            lo := and(x4, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x4)
            x4 := add(hi, lo)
            if iszero(lt(x4, 0x1FFFFFFFFFFFFFFF)) { x4 := sub(x4, 0x1FFFFFFFFFFFFFFF) }

            x5 := mul(s2, x4)
            lo := and(x5, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x5)
            x5 := add(hi, lo)
            lo := and(x5, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x5)
            x5 := add(hi, lo)
            if iszero(lt(x5, 0x1FFFFFFFFFFFFFFF)) { x5 := sub(x5, 0x1FFFFFFFFFFFFFFF) }
            s2 := x5

            // MDS: [[2,1,1],[1,2,1],[1,1,2]]
            // t0 = 2*s0 + s1 + s2
            let t0 := add(s0, s0)
            if iszero(lt(t0, 0x1FFFFFFFFFFFFFFF)) { t0 := sub(t0, 0x1FFFFFFFFFFFFFFF) }
            t0 := add(t0, s1)
            if iszero(lt(t0, 0x1FFFFFFFFFFFFFFF)) { t0 := sub(t0, 0x1FFFFFFFFFFFFFFF) }
            t0 := add(t0, s2)
            if iszero(lt(t0, 0x1FFFFFFFFFFFFFFF)) { t0 := sub(t0, 0x1FFFFFFFFFFFFFFF) }

            // t1 = s0 + 2*s1 + s2
            let t1 := add(s0, s1)
            if iszero(lt(t1, 0x1FFFFFFFFFFFFFFF)) { t1 := sub(t1, 0x1FFFFFFFFFFFFFFF) }
            t1 := add(t1, s1)
            if iszero(lt(t1, 0x1FFFFFFFFFFFFFFF)) { t1 := sub(t1, 0x1FFFFFFFFFFFFFFF) }
            t1 := add(t1, s2)
            if iszero(lt(t1, 0x1FFFFFFFFFFFFFFF)) { t1 := sub(t1, 0x1FFFFFFFFFFFFFFF) }

            // t2 = s0 + s1 + 2*s2
            let t2 := add(s0, s1)
            if iszero(lt(t2, 0x1FFFFFFFFFFFFFFF)) { t2 := sub(t2, 0x1FFFFFFFFFFFFFFF) }
            t2 := add(t2, s2)
            if iszero(lt(t2, 0x1FFFFFFFFFFFFFFF)) { t2 := sub(t2, 0x1FFFFFFFFFFFFFFF) }
            t2 := add(t2, s2)
            if iszero(lt(t2, 0x1FFFFFFFFFFFFFFF)) { t2 := sub(t2, 0x1FFFFFFFFFFFFFFF) }

            s0 := t0
            s1 := t1
            s2 := t2
        }

        return (s0, s1, s2);
    }

    /// @notice Apply a partial round (S-box on first element only + MDS + constant)
    /// @dev Only state[0] (capacity) gets the S-box, matching Rust behavior
    function _partialRound(
        uint256 s0,
        uint256 s1,
        uint256 s2,
        uint256 c0
    )
        internal
        pure
        returns (uint256, uint256, uint256)
    {
        assembly {
            // Add round constant only to s0 (capacity)
            s0 := add(s0, c0)
            if iszero(lt(s0, 0x1FFFFFFFFFFFFFFF)) { s0 := sub(s0, 0x1FFFFFFFFFFFFFFF) }

            // S-box only on s0
            let x2 := mul(s0, s0)
            let lo := and(x2, 0x1FFFFFFFFFFFFFFF)
            let hi := shr(61, x2)
            x2 := add(hi, lo)
            if iszero(lt(x2, 0x1FFFFFFFFFFFFFFF)) { x2 := sub(x2, 0x1FFFFFFFFFFFFFFF) }

            let x4 := mul(x2, x2)
            lo := and(x4, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x4)
            x4 := add(hi, lo)
            if iszero(lt(x4, 0x1FFFFFFFFFFFFFFF)) { x4 := sub(x4, 0x1FFFFFFFFFFFFFFF) }

            let x5 := mul(s0, x4)
            lo := and(x5, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x5)
            x5 := add(hi, lo)
            lo := and(x5, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x5)
            x5 := add(hi, lo)
            if iszero(lt(x5, 0x1FFFFFFFFFFFFFFF)) { x5 := sub(x5, 0x1FFFFFFFFFFFFFFF) }
            s0 := x5

            // MDS: [[2,1,1],[1,2,1],[1,1,2]]
            let t0 := add(s0, s0)
            if iszero(lt(t0, 0x1FFFFFFFFFFFFFFF)) { t0 := sub(t0, 0x1FFFFFFFFFFFFFFF) }
            t0 := add(t0, s1)
            if iszero(lt(t0, 0x1FFFFFFFFFFFFFFF)) { t0 := sub(t0, 0x1FFFFFFFFFFFFFFF) }
            t0 := add(t0, s2)
            if iszero(lt(t0, 0x1FFFFFFFFFFFFFFF)) { t0 := sub(t0, 0x1FFFFFFFFFFFFFFF) }

            let t1 := add(s0, s1)
            if iszero(lt(t1, 0x1FFFFFFFFFFFFFFF)) { t1 := sub(t1, 0x1FFFFFFFFFFFFFFF) }
            t1 := add(t1, s1)
            if iszero(lt(t1, 0x1FFFFFFFFFFFFFFF)) { t1 := sub(t1, 0x1FFFFFFFFFFFFFFF) }
            t1 := add(t1, s2)
            if iszero(lt(t1, 0x1FFFFFFFFFFFFFFF)) { t1 := sub(t1, 0x1FFFFFFFFFFFFFFF) }

            let t2 := add(s0, s1)
            if iszero(lt(t2, 0x1FFFFFFFFFFFFFFF)) { t2 := sub(t2, 0x1FFFFFFFFFFFFFFF) }
            t2 := add(t2, s2)
            if iszero(lt(t2, 0x1FFFFFFFFFFFFFFF)) { t2 := sub(t2, 0x1FFFFFFFFFFFFFFF) }
            t2 := add(t2, s2)
            if iszero(lt(t2, 0x1FFFFFFFFFFFFFFF)) { t2 := sub(t2, 0x1FFFFFFFFFFFFFFF) }

            s0 := t0
            s1 := t1
            s2 := t2
        }

        return (s0, s1, s2);
    }
}
