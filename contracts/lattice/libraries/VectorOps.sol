// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { GoldilocksMath } from "./GoldilocksMath.sol";

/// @title VectorOps
/// @notice Gas-optimized vector operations for LatticeFold verification
/// @dev Optimized for sparse operations on vectors of dimension N = 2048
///
/// Key Optimizations:
///   1. Sparse representation: Only store non-zero indices and values
///   2. Calldata usage: All inputs via calldata to avoid memory copies
///   3. Batch operations: Process multiple elements per loop iteration
///   4. Yul assembly: Low-level control for gas efficiency
///
/// @custom:security-contact security@latticebridge.xyz
library VectorOps {
    using GoldilocksMath for uint256;

    // ═══════════════════════════════════════════════════════════════════════════
    // CONSTANTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice The Goldilocks prime
    uint256 internal constant P = 0xFFFFFFFF00000001;

    /// @notice Vector dimension
    uint256 internal constant DIMENSION = 2048;

    /// @notice Maximum sparse density (25% of DIMENSION)
    uint256 internal constant MAX_SPARSE_ELEMENTS = 512;

    // ═══════════════════════════════════════════════════════════════════════════
    // ERRORS
    // ═══════════════════════════════════════════════════════════════════════════

    error InvalidVectorLength(uint256 expected, uint256 actual);
    error InvalidSparseIndex(uint256 index, uint256 max);
    error UnsortedIndices();
    error TooManySparseElements(uint256 count, uint256 max);
    error InvalidFieldElement(uint256 value);

    // ═══════════════════════════════════════════════════════════════════════════
    // SPARSE VECTOR OPERATIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Computes sparse dot product: sum(a[indices[i]] * values[i]) mod p
    /// @dev For the Split-Verifier, we only verify one row at a time
    ///      The row is provided as sparse (indices, values) pairs
    /// @param indices Sorted array of non-zero indices
    /// @param rowValues Values at those indices in the matrix row
    /// @param witnessVector The full witness vector z
    /// @return result The dot product mod p
    function sparseDotProduct(
        uint256[] calldata indices,
        uint256[] calldata rowValues,
        uint256[] calldata witnessVector
    )
        internal
        pure
        returns (uint256 result)
    {
        uint256 len = indices.length;
        if (len != rowValues.length) revert InvalidVectorLength(len, rowValues.length);
        if (len > MAX_SPARSE_ELEMENTS) revert TooManySparseElements(len, MAX_SPARSE_ELEMENTS);
        if (witnessVector.length != DIMENSION) revert InvalidVectorLength(DIMENSION, witnessVector.length);

        assembly {
            result := 0
            let indicesOffset := indices.offset
            let rowValuesOffset := rowValues.offset
            let witnessOffset := witnessVector.offset

            let prevIndex := 0

            for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                let idx := calldataload(add(indicesOffset, mul(i, 32)))

                // Validate index bounds
                if iszero(lt(idx, 2048)) {
                    // InvalidSparseIndex
                    mstore(0, 0x5c3c06fc) // selector
                    mstore(4, idx)
                    mstore(36, 2048)
                    revert(0, 68)
                }

                // Validate sorted order (for i > 0)
                if and(gt(i, 0), iszero(gt(idx, prevIndex))) {
                    // UnsortedIndices
                    mstore(0, 0x7c3d65e8)
                    revert(0, 4)
                }
                prevIndex := idx

                // Get row value and witness value
                let rowVal := calldataload(add(rowValuesOffset, mul(i, 32)))
                let witnessVal := calldataload(add(witnessOffset, mul(idx, 32)))

                // Validate field elements
                if iszero(lt(rowVal, 0xFFFFFFFF00000001)) {
                    mstore(0, 0x8a0dac4a) // InvalidFieldElement
                    mstore(4, rowVal)
                    revert(0, 36)
                }
                if iszero(lt(witnessVal, 0xFFFFFFFF00000001)) {
                    mstore(0, 0x8a0dac4a)
                    mstore(4, witnessVal)
                    revert(0, 36)
                }

                // Multiply using Goldilocks multiplication
                // rowVal * witnessVal
                let a0 := and(rowVal, 0xFFFFFFFF)
                let a1 := shr(32, rowVal)
                let b0 := and(witnessVal, 0xFFFFFFFF)
                let b1 := shr(32, witnessVal)

                let p00 := mul(a0, b0)
                let p01 := mul(a0, b1)
                let p10 := mul(a1, b0)
                let p11 := mul(a1, b1)

                let mid := add(p01, p10)
                let lo := add(p00, shl(32, and(mid, 0xFFFFFFFF)))
                let carry := shr(64, lo)
                lo := and(lo, 0xFFFFFFFFFFFFFFFF)
                let hi := add(add(p11, shr(32, mid)), carry)

                // Goldilocks reduction of product
                let prod := add(lo, mul(hi, 0xFFFFFFFF))
                lo := and(prod, 0xFFFFFFFFFFFFFFFF)
                hi := shr(64, prod)
                prod := add(lo, mul(hi, 0xFFFFFFFF))
                if iszero(lt(prod, 0xFFFFFFFF00000001)) { prod := sub(prod, 0xFFFFFFFF00000001) }

                // Add to result
                result := add(result, prod)

                // Periodic reduction every 64 iterations
                if and(eq(and(i, 0x3F), 0x3F), gt(i, 0)) {
                    lo := and(result, 0xFFFFFFFFFFFFFFFF)
                    hi := shr(64, result)
                    result := add(lo, mul(hi, 0xFFFFFFFF))
                    lo := and(result, 0xFFFFFFFFFFFFFFFF)
                    hi := shr(64, result)
                    result := add(lo, mul(hi, 0xFFFFFFFF))
                    if iszero(lt(result, 0xFFFFFFFF00000001)) { result := sub(result, 0xFFFFFFFF00000001) }
                }
            }

            // Final reduction
            let lo := and(result, 0xFFFFFFFFFFFFFFFF)
            let hi := shr(64, result)
            result := add(lo, mul(hi, 0xFFFFFFFF))
            lo := and(result, 0xFFFFFFFFFFFFFFFF)
            hi := shr(64, result)
            result := add(lo, mul(hi, 0xFFFFFFFF))
            if iszero(lt(result, 0xFFFFFFFF00000001)) { result := sub(result, 0xFFFFFFFF00000001) }
        }
    }

    /// @notice Computes full dot product of two dense vectors
    /// @dev Used when sparse representation is not beneficial
    /// @param a First vector (length DIMENSION)
    /// @param b Second vector (length DIMENSION)
    /// @return result The dot product mod p
    function denseDotProduct(uint256[] calldata a, uint256[] calldata b) internal pure returns (uint256 result) {
        if (a.length != DIMENSION) revert InvalidVectorLength(DIMENSION, a.length);
        if (b.length != DIMENSION) revert InvalidVectorLength(DIMENSION, b.length);

        // Delegate to GoldilocksMath for optimized implementation
        return GoldilocksMath.dotProduct(a, b);
    }

    /// @notice Verifies a single row of the relation A * z = t
    /// @dev Core function for the Split-Verifier challenge response
    /// @param rowIndex The row index to verify
    /// @param sparseIndices Non-zero column indices in row
    /// @param sparseValues Values at those indices
    /// @param witnessVector The witness vector z
    /// @param expectedResult The expected value t[rowIndex]
    /// @return True if the row check passes
    function verifySparseRow(
        uint256 rowIndex,
        uint256[] calldata sparseIndices,
        uint256[] calldata sparseValues,
        uint256[] calldata witnessVector,
        uint256 expectedResult
    )
        internal
        pure
        returns (bool)
    {
        if (rowIndex >= DIMENSION) revert InvalidSparseIndex(rowIndex, DIMENSION);
        if (expectedResult >= P) revert InvalidFieldElement(expectedResult);

        uint256 computed = sparseDotProduct(sparseIndices, sparseValues, witnessVector);
        return computed == expectedResult;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // VECTOR COMMITMENT (Merkle)
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Computes Merkle root of a vector
    /// @dev Used to commit to vectors without storing them on-chain
    /// @param vector The vector to commit
    /// @return root The Merkle root
    function computeMerkleRoot(uint256[] calldata vector) internal pure returns (bytes32 root) {
        uint256 len = vector.length;
        if (len == 0) return bytes32(0);

        // For power-of-two length, build tree bottom-up
        assembly {
            // Allocate memory for leaf hashes
            let memPtr := mload(0x40)
            let leafCount := len

            // Hash each leaf: keccak256(abi.encode(index, value))
            for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                let val := calldataload(add(vector.offset, mul(i, 32)))
                mstore(memPtr, i)
                mstore(add(memPtr, 32), val)
                let leafHash := keccak256(memPtr, 64)
                mstore(add(memPtr, mul(i, 32)), leafHash)
            }

            // Pad to power of 2 if needed
            let paddedLen := 1
            for { } lt(paddedLen, leafCount) { } { paddedLen := shl(1, paddedLen) }

            // Fill padding with zero hashes
            for { let i := leafCount } lt(i, paddedLen) { i := add(i, 1) } { mstore(add(memPtr, mul(i, 32)), 0) }

            // Build tree levels
            let levelLen := paddedLen
            for { } gt(levelLen, 1) { } {
                let nextLevelLen := shr(1, levelLen)
                for { let i := 0 } lt(i, nextLevelLen) { i := add(i, 1) } {
                    let left := mload(add(memPtr, mul(mul(i, 2), 32)))
                    let right := mload(add(memPtr, mul(add(mul(i, 2), 1), 32)))
                    mstore(memPtr, left)
                    mstore(add(memPtr, 32), right)
                    mstore(add(memPtr, mul(i, 32)), keccak256(memPtr, 64))
                }
                levelLen := nextLevelLen
            }

            root := mload(memPtr)
        }
    }

    /// @notice Verifies a Merkle proof for a vector element
    /// @param root The Merkle root
    /// @param index The element index
    /// @param value The element value
    /// @param proof The Merkle proof (sibling hashes)
    /// @return True if the proof is valid
    function verifyMerkleProof(
        bytes32 root,
        uint256 index,
        uint256 value,
        bytes32[] calldata proof
    )
        internal
        pure
        returns (bool)
    {
        assembly {
            // Compute leaf hash
            let memPtr := mload(0x40)
            mstore(memPtr, index)
            mstore(add(memPtr, 32), value)
            let hash := keccak256(memPtr, 64)

            let proofLen := proof.length
            let proofOffset := proof.offset
            let idx := index

            // Walk up the tree
            for { let i := 0 } lt(i, proofLen) { i := add(i, 1) } {
                let sibling := calldataload(add(proofOffset, mul(i, 32)))

                // Determine order based on index parity
                switch and(idx, 1)
                case 0 {
                    mstore(memPtr, hash)
                    mstore(add(memPtr, 32), sibling)
                }
                default {
                    mstore(memPtr, sibling)
                    mstore(add(memPtr, 32), hash)
                }

                hash := keccak256(memPtr, 64)
                idx := shr(1, idx)
            }

            // Return comparison result
            mstore(0, eq(hash, root))
            return(0, 32)
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MODULE-LWE OPERATIONS (Privacy Primitives)
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verifies Module-LWE relation: A * s + e = u (mod p)
    /// @dev Used for privacy pool nullifier verification
    ///      s and e are "small" vectors (typically ±1 or small Gaussian)
    /// @param matrixA Packed representation of matrix A (row-major)
    /// @param secretS Secret vector s (small elements)
    /// @param errorE Error vector e (small elements)
    /// @param targetU Target vector u
    /// @return True if the relation holds
    function verifyModuleLWE(
        uint256[] calldata matrixA,
        int256[] calldata secretS,
        int256[] calldata errorE,
        uint256[] calldata targetU
    )
        internal
        pure
        returns (bool)
    {
        uint256 n = targetU.length;
        if (secretS.length != n) revert InvalidVectorLength(n, secretS.length);
        if (errorE.length != n) revert InvalidVectorLength(n, errorE.length);
        if (matrixA.length != n * n) revert InvalidVectorLength(n * n, matrixA.length);

        // For each row i: sum(A[i][j] * s[j]) + e[i] = u[i]
        for (uint256 i = 0; i < n;) {
            uint256 sum = 0;

            // Compute A[i] * s
            for (uint256 j = 0; j < n;) {
                uint256 aij = matrixA[i * n + j];
                int256 sj = secretS[j];

                // Convert signed to field element
                uint256 sjField;
                if (sj >= 0) {
                    sjField = uint256(sj);
                } else {
                    // Negative: p - |sj|
                    sjField = P - uint256(-sj);
                }

                // Multiply and add
                uint256 prod = aij.mul(sjField);
                sum = sum.add(prod);

                unchecked {
                    ++j;
                }
            }

            // Add error term
            int256 ei = errorE[i];
            uint256 eiField;
            if (ei >= 0) {
                eiField = uint256(ei);
            } else {
                eiField = P - uint256(-ei);
            }
            sum = sum.add(eiField);

            // Check against target
            if (sum != targetU[i]) {
                return false;
            }

            unchecked {
                ++i;
            }
        }

        return true;
    }

    /// @notice Packs small integers into a single uint256 for storage efficiency
    /// @dev Each element is 8 bits signed, allowing 32 elements per slot
    /// @param elements Array of small integers (must be in [-128, 127])
    /// @return packed The packed representation
    function packSmallIntegers(int8[] calldata elements) internal pure returns (uint256 packed) {
        uint256 len = elements.length;
        if (len > 32) revert InvalidVectorLength(32, len);

        assembly {
            packed := 0
            let offset := elements.offset

            for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                let elem := signextend(0, calldataload(add(offset, mul(i, 32))))
                // Store as unsigned byte
                let unsignedByte := and(elem, 0xFF)
                packed := or(packed, shl(mul(i, 8), unsignedByte))
            }
        }
    }

    /// @notice Unpacks small integers from a uint256
    /// @param packed The packed representation
    /// @param count Number of elements to unpack
    /// @return elements Array of unpacked integers
    function unpackSmallIntegers(uint256 packed, uint256 count) internal pure returns (int8[] memory elements) {
        if (count > 32) revert InvalidVectorLength(32, count);

        elements = new int8[](count);

        assembly {
            let elemPtr := add(elements, 32) // Skip length slot

            for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                let unsignedByte := and(shr(mul(i, 8), packed), 0xFF)
                // Sign extend from 8 bits
                let signedVal := signextend(0, unsignedByte)
                mstore8(add(elemPtr, i), signedVal)
            }
        }
    }
}
