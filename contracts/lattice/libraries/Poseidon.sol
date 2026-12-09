// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { GoldilocksMath } from "./GoldilocksMath.sol";

/// @title Poseidon
/// @notice Algebraic hash function over Goldilocks field matching the Rust prover
/// @dev Implements Poseidon hash with parameters:
///      - State width: 3 (capacity=1, rate=2)
///      - Full rounds: 8 (4 + 4)
///      - Partial rounds: 56
///      - S-box: x^5 (α=5)
///      - Field: Goldilocks (p = 2^64 - 2^32 + 1)
///      - MDS: [[2,1,1],[1,2,1],[1,1,2]]
///
/// State layout: [state[0]=capacity, state[1]=rate0, state[2]=rate1]
///   - Capacity (state[0]): domain separation, never read as output
///   - Rate (state[1..2]): absorb inputs, squeeze outputs
///
/// Round constants generated using Splitmix64 PRNG seeded with 0x506f736569646f6e
/// ("Poseidon" in ASCII). Each constant reduced modulo Goldilocks prime.
///
/// Used for Layer 2 (LatticeFold) NIFS verification and Ajtai commitments.
///
/// Reference: https://eprint.iacr.org/2019/458.pdf
///
/// @custom:security-contact security@latticebridge.xyz
library Poseidon {
    using GoldilocksMath for uint256;

    // ═══════════════════════════════════════════════════════════════════════════
    // CONSTANTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Goldilocks prime modulus
    uint256 internal constant P = 0xFFFFFFFF00000001;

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

    // ═══════════════════════════════════════════════════════════════════════════
    // MDS MATRIX (3x3 Cauchy matrix)
    // ═══════════════════════════════════════════════════════════════════════════
    // [2, 1, 1]
    // [1, 2, 1]
    // [1, 1, 2]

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
            c0 = 0xD32F13262469CD6F;
            c1 = 0x6CE2C83C479B05A3;
            c2 = 0x6C48E3F116D0C5F2;
        } else if (round == 1) {
            c0 = 0xE4AE72FC514B8573;
            c1 = 0x96CB53153D85CF86;
            c2 = 0x7973A8EA7D2885C6;
        } else if (round == 2) {
            c0 = 0xAE8F5DF02F4F7749;
            c1 = 0x9F137845E512FDBA;
            c2 = 0xD1C7BFA997229627;
        } else if (round == 3) {
            c0 = 0xB1805ECCE9F58A9A;
            c1 = 0xB7F1D74CBF5A55D6;
            c2 = 0xF7B7F1E59111C60F;
        } else {
            revert("Poseidon: invalid full round 1");
        }
    }

    /// @notice Get round constants for last 4 full rounds (rounds 60-63)
    function _getFullRoundConstants2(uint256 round)
        internal
        pure
        returns (uint256 c0, uint256 c1, uint256 c2)
    {
        uint256 localRound = round - RF_HALF - RP;

        if (localRound == 0) {
            c0 = 0xB127143B6241C776;
            c1 = 0xC48533CA012D0BA3;
            c2 = 0xCB186F62D401E520;
        } else if (localRound == 1) {
            c0 = 0x55159B73F17D20C9;
            c1 = 0x23EC208C91CCEF2F;
            c2 = 0x6BC83371AC8A8AC6;
        } else if (localRound == 2) {
            c0 = 0x908BC276420F7BB8;
            c1 = 0x8F71DD075DB69779;
            c2 = 0x42CAC8BC57276FBF;
        } else if (localRound == 3) {
            c0 = 0x57C5DCE59B348FD7;
            c1 = 0x3FD63D61B1EEACA5;
            c2 = 0xDAF7748170F791D4;
        } else {
            revert("Poseidon: invalid full round 2");
        }
    }

    /// @notice Get all 56 partial round constants in memory
    function _getPartialRoundConstants() internal pure returns (uint256[56] memory pc) {
        pc[0]  = 0x7829CE156DE00A40;
        pc[1]  = 0xC3D805A18C049B9E;
        pc[2]  = 0xF31726BF7EC0AD85;
        pc[3]  = 0x6EF6A10BC6A09636;
        pc[4]  = 0xCE8D12F36004AB9F;
        pc[5]  = 0x68BC4EE29CEA7E80;
        pc[6]  = 0xEF8BB699F772118A;
        pc[7]  = 0x9C9E0230C40AB0E5;
        pc[8]  = 0x68CD1597CAEB936A;
        pc[9]  = 0xA502F9A80A86CB45;
        pc[10] = 0xA276ADBC6634E032;
        pc[11] = 0x890F808B4E86A4FA;
        pc[12] = 0x6D1426B1229A1601;
        pc[13] = 0x515B8BE107669407;
        pc[14] = 0xED03E9B40D39C580;
        pc[15] = 0xCAC274C0AE83FE05;
        pc[16] = 0xC6D61DF501F25431;
        pc[17] = 0x7043B9307EE7D910;
        pc[18] = 0xB72BF65F4C91F7CF;
        pc[19] = 0x7DCEECB5589B2CDE;
        pc[20] = 0x1AFDEC03CED57787;
        pc[21] = 0xA14DBE0310AE5C3F;
        pc[22] = 0xB236334B8DAED6BD;
        pc[23] = 0xAAAE982ED401759B;
        pc[24] = 0x0A3D91316CE5982C;
        pc[25] = 0x88F6139C9A25A287;
        pc[26] = 0x78C97FB7C2398CFE;
        pc[27] = 0x4C0AD14E808D5C8B;
        pc[28] = 0x5F7A473312CD68CD;
        pc[29] = 0x90AB524104120FA6;
        pc[30] = 0xBEE52C344EA2445F;
        pc[31] = 0x3CEF5583C474FFFF;
        pc[32] = 0x3E9955EE03471D60;
        pc[33] = 0x3733047A198C6373;
        pc[34] = 0xF5F9150BCBF3E9DD;
        pc[35] = 0xB7CCE9C68B2A366B;
        pc[36] = 0xDA77066CDAAB3100;
        pc[37] = 0x79EF47994D830D6E;
        pc[38] = 0x0486CF2674110E5C;
        pc[39] = 0xFF034AA24247F0A3;
        pc[40] = 0x88C08385DAAC5E1C;
        pc[41] = 0x6E29D5556E81EECF;
        pc[42] = 0xA641AF7BE2B65BBA;
        pc[43] = 0xAD5A75A494FBF7D8;
        pc[44] = 0x7374C3D6C43DFBEA;
        pc[45] = 0x8299938A1EBEB910;
        pc[46] = 0x9570B70AAA0B477C;
        pc[47] = 0x9762462194741A00;
        pc[48] = 0x2518A7A9387096EE;
        pc[49] = 0xAD1814595F27FD39;
        pc[50] = 0xF69785E1BDDC8C84;
        pc[51] = 0x57A152A6C52D51E1;
        pc[52] = 0x5C13EDDE458DF8DA;
        pc[53] = 0xCCB4362EF8943895;
        pc[54] = 0x586E4DDDA92F4CB3;
        pc[55] = 0xE1BFE6992B15B4A7;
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
        for (uint256 r = 0; r < RF_HALF; r++) {
            (uint256 c0, uint256 c1, uint256 c2) = _getFullRoundConstants1(r);
            (s0, s1, s2) = _fullRound(s0, s1, s2, c0, c1, c2);
        }

        // Phase 2: RP partial rounds (rounds 4-59)
        uint256[56] memory pc = _getPartialRoundConstants();
        for (uint256 r = 0; r < RP; r++) {
            (s0, s1, s2) = _partialRound(s0, s1, s2, pc[r]);
        }

        // Phase 3: Last RF_HALF full rounds (rounds 60-63)
        for (uint256 r = RF_HALF + RP; r < TOTAL_ROUNDS; r++) {
            (uint256 c0, uint256 c1, uint256 c2) = _getFullRoundConstants2(r);
            (s0, s1, s2) = _fullRound(s0, s1, s2, c0, c1, c2);
        }

        return (s0, s1, s2);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // CORE HASH FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Hash two field elements into one (matching Rust sponge construction)
    /// @dev State: [capacity=0, rate0=a, rate1=b] → permute → output rate0
    /// @param inputs Array of 2 field elements to hash
    /// @return result The hash output (single field element from rate[0])
    function hash(uint256[2] memory inputs) internal pure returns (uint256 result) {
        // State layout: [capacity, rate0, rate1]
        uint256 s0 = 0;                    // capacity = 0
        uint256 s1 = inputs[0] % P;        // rate0
        uint256 s2 = inputs[1] % P;        // rate1

        (s0, s1, s2) = _permute(s0, s1, s2);

        // Output from rate[0]
        result = s1;
    }

    /// @notice Hash two uint256 values directly
    /// @param a First input
    /// @param b Second input
    /// @return result The hash output
    function hashPair(uint256 a, uint256 b) internal pure returns (uint256 result) {
        uint256 s0 = 0;
        uint256 s1 = a % P;
        uint256 s2 = b % P;
        (s0, s1, s2) = _permute(s0, s1, s2);
        result = s1;
    }

    /// @notice Hash a single field element (domain separation)
    /// @param input The field element to hash
    /// @return result The hash output
    function hashSingle(uint256 input) internal pure returns (uint256 result) {
        uint256 s0 = 0;
        uint256 s1 = input % P;
        uint256 s2 = 0;
        (s0, s1, s2) = _permute(s0, s1, s2);
        result = s1;
    }

    /// @notice Hash multiple field elements using sponge construction
    /// @dev Absorbs inputs in pairs into rate positions, permutes after each pair.
    ///      Domain separation by input length in capacity.
    /// @param inputs Array of field elements to hash
    /// @return result The hash output (rate[0] after final squeeze)
    function hashMany(uint256[] memory inputs) internal pure returns (uint256 result) {
        uint256 len = inputs.length;
        if (len == 0) {
            return hashSingle(0);
        }

        // Initialize state with length domain separation
        uint256 s0 = len % P;  // capacity = length
        uint256 s1 = 0;        // rate0
        uint256 s2 = 0;        // rate1

        for (uint256 i = 0; i < len; i += 2) {
            s1 = s1.add(inputs[i] % P);
            if (i + 1 < len) {
                s2 = s2.add(inputs[i + 1] % P);
            }
            (s0, s1, s2) = _permute(s0, s1, s2);
        }

        // Squeeze: output from rate[0]
        return s1;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FIAT-SHAMIR CHALLENGE GENERATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Compute Fiat-Shamir challenge from transcript
    /// @param transcript Array of field elements representing the transcript
    /// @return challenge The computed challenge
    function computeChallenge(uint256[] memory transcript) internal pure returns (uint256 challenge) {
        return hashMany(transcript);
    }

    /// @notice Compute multiple Fiat-Shamir challenges
    /// @param transcript Base transcript
    /// @param count Number of challenges needed
    /// @return challenges Array of computed challenges
    function computeChallenges(
        uint256[] memory transcript,
        uint256 count
    )
        internal
        pure
        returns (uint256[] memory challenges)
    {
        challenges = new uint256[](count);
        uint256 seed = hashMany(transcript);

        for (uint256 i = 0; i < count; i++) {
            // Hash(seed, i) for each challenge
            uint256 s0 = 0;
            uint256 s1 = seed;
            uint256 s2 = i;
            (s0, s1, s2) = _permute(s0, s1, s2);
            challenges[i] = s1;
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // INTERNAL ROUND FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Apply a full round (S-box on all elements + MDS + constants)
    /// @dev State layout: s0=capacity, s1=rate0, s2=rate1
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
        // Add round constants
        s0 = s0.add(c0);
        s1 = s1.add(c1);
        s2 = s2.add(c2);

        // Apply S-box (x^5) to all elements
        s0 = _sbox(s0);
        s1 = _sbox(s1);
        s2 = _sbox(s2);

        // MDS matrix multiplication
        return _mds(s0, s1, s2);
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
        // Add round constant only to s0 (capacity)
        s0 = s0.add(c0);

        // Apply S-box only to first element
        s0 = _sbox(s0);

        // MDS matrix multiplication
        return _mds(s0, s1, s2);
    }

    /// @notice S-box: x^5 mod p
    function _sbox(uint256 x) internal pure returns (uint256) {
        uint256 x2 = x.mul(x);
        uint256 x4 = x2.mul(x2);
        return x.mul(x4);
    }

    /// @notice MDS matrix multiplication: [[2,1,1],[1,2,1],[1,1,2]]
    function _mds(
        uint256 s0,
        uint256 s1,
        uint256 s2
    )
        internal
        pure
        returns (uint256 r0, uint256 r1, uint256 r2)
    {
        r0 = s0.add(s0).add(s1).add(s2);
        r1 = s0.add(s1).add(s1).add(s2);
        r2 = s0.add(s1).add(s2).add(s2);
    }
}
