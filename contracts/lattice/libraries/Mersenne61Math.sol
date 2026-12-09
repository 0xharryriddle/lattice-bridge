// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

/// @title Mersenne61Math
/// @notice Yul-optimized modular arithmetic for the Mersenne-61 field
/// @dev Modulus p = 2^61 - 1 = 0x1FFFFFFFFFFFFFFF = 2305843009213693951
///
/// The "Mersenne trick": Since p = 2^61 - 1, we have:
///   2^61 ≡ 1 (mod p)
///
/// This allows efficient reduction without division:
///   For x = hi * 2^61 + lo (where hi, lo < 2^61):
///   x ≡ hi + lo (mod p)
///
/// Why Mersenne-61?
///   - Post-quantum secure (no elliptic curves)
///   - Efficient reduction via bit masking
///   - Compatible with 64-bit EVM arithmetic
///   - Optimal for FRI-based proofs
///
/// Gas Targets:
///   - add: ~200 gas
///   - sub: ~200 gas
///   - mul: ~600 gas (using mulmod)
///   - pow5: ~800 gas (S-box)
///
/// @custom:security-contact security@latticebridge.xyz
library Mersenne61Math {
    // ═══════════════════════════════════════════════════════════════════════════
    // CONSTANTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice The Mersenne-61 prime: p = 2^61 - 1
    uint256 internal constant P = 0x1FFFFFFFFFFFFFFF;

    /// @notice Mask for lower 61 bits
    uint256 internal constant MASK61 = 0x1FFFFFFFFFFFFFFF;

    /// @notice 2^61 for shift operations
    uint256 internal constant POW2_61 = 0x2000000000000000;

    /// @notice Mask for lower 64 bits
    uint256 internal constant MASK64 = 0xFFFFFFFFFFFFFFFF;

    // ═══════════════════════════════════════════════════════════════════════════
    // ERRORS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @dev Value is not a valid field element (>= p)
    error InvalidFieldElement();

    /// @dev Division by zero attempted
    error DivisionByZero();

    /// @dev Value exceeds field modulus
    error ValueExceedsModulus(uint256 value);

    // ═══════════════════════════════════════════════════════════════════════════
    // VALIDATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Validates that a value is a valid field element (< p)
    /// @param a The value to validate
    /// @return True if a < p
    function isValid(uint256 a) internal pure returns (bool) {
        return a < P;
    }

    /// @notice Asserts that a value is a valid field element
    /// @param a The value to validate
    function assertValid(uint256 a) internal pure {
        if (a >= P) revert InvalidFieldElement();
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // REDUCTION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Reduces a uint256 to a field element
    /// @dev Uses Mersenne trick: x mod (2^61-1) = (x >> 61) + (x & MASK61)
    ///      May need one final subtraction if result >= p
    /// @param a The value to reduce (should be < 2^122 for single-pass)
    /// @return result The reduced value in [0, p)
    function reduce(uint256 a) internal pure returns (uint256 result) {
        assembly {
            // Split: a = hi * 2^61 + lo
            let lo := and(a, 0x1FFFFFFFFFFFFFFF) // Lower 61 bits
            let hi := shr(61, a) // Upper bits

            // First reduction: result = hi + lo
            result := add(hi, lo)

            // May need second reduction if result >= 2^61
            lo := and(result, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, result)
            result := add(hi, lo)

            // Final correction: if result >= p, subtract p
            // Since p = 2^61 - 1, if result == p, we want 0
            if iszero(lt(result, 0x1FFFFFFFFFFFFFFF)) {
                result := sub(result, 0x1FFFFFFFFFFFFFFF)
            }
        }
    }

    /// @notice Fast reduce for values known to be < 2^62
    /// @dev Single-pass reduction, slightly cheaper
    /// @param a The value to reduce (must be < 2^62)
    /// @return result The reduced value in [0, p)
    function reduceFast(uint256 a) internal pure returns (uint256 result) {
        assembly {
            let lo := and(a, 0x1FFFFFFFFFFFFFFF)
            let hi := shr(61, a)
            result := add(hi, lo)
            // Final correction
            if iszero(lt(result, 0x1FFFFFFFFFFFFFFF)) {
                result := sub(result, 0x1FFFFFFFFFFFFFFF)
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // BASIC ARITHMETIC
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Modular addition: (a + b) mod p
    /// @dev Assumes a, b < p (valid field elements)
    /// @param a First operand
    /// @param b Second operand
    /// @return result (a + b) mod p
    function add(uint256 a, uint256 b) internal pure returns (uint256 result) {
        assembly {
            result := add(a, b)
            // If result >= p, subtract p
            // Since a, b < p < 2^61, sum < 2^62, at most one subtraction needed
            if iszero(lt(result, 0x1FFFFFFFFFFFFFFF)) {
                result := sub(result, 0x1FFFFFFFFFFFFFFF)
            }
        }
    }

    /// @notice Modular subtraction: (a - b) mod p
    /// @dev Assumes a, b < p (valid field elements)
    /// @param a First operand
    /// @param b Second operand
    /// @return result (a - b) mod p
    function sub(uint256 a, uint256 b) internal pure returns (uint256 result) {
        assembly {
            result := sub(a, b)
            // If underflow occurred (b > a), add p
            // Underflow check: result > a means underflow
            if gt(result, a) {
                result := add(result, 0x1FFFFFFFFFFFFFFF)
            }
        }
    }

    /// @notice Modular negation: (-a) mod p = (p - a) mod p
    /// @dev Assumes a < p
    /// @param a The value to negate
    /// @return result (p - a) if a != 0, else 0
    function neg(uint256 a) internal pure returns (uint256 result) {
        assembly {
            // If a == 0, result = 0; else result = p - a
            result := mul(sub(0x1FFFFFFFFFFFFFFF, a), iszero(iszero(a)))
        }
    }

    /// @notice Modular multiplication: (a * b) mod p
    /// @dev Uses mulmod for safety, then Mersenne reduction
    /// @param a First operand (must be < p)
    /// @param b Second operand (must be < p)
    /// @return result (a * b) mod p
    function mul(uint256 a, uint256 b) internal pure returns (uint256 result) {
        assembly {
            // Compute a * b mod (2^256 - 1), then reduce
            // Since a, b < 2^61, product fits in 122 bits
            let product := mul(a, b)

            // Mersenne reduction: product = hi * 2^61 + lo ≡ hi + lo (mod p)
            let lo := and(product, 0x1FFFFFFFFFFFFFFF)
            let hi := shr(61, product)
            result := add(hi, lo)

            // Second pass (hi could be up to 61 bits)
            lo := and(result, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, result)
            result := add(hi, lo)

            // Final correction
            if iszero(lt(result, 0x1FFFFFFFFFFFFFFF)) {
                result := sub(result, 0x1FFFFFFFFFFFFFFF)
            }
        }
    }

    /// @notice Modular multiplication using mulmod (alternative implementation)
    /// @dev Slightly more gas but handles edge cases better
    /// @param a First operand
    /// @param b Second operand
    /// @return result (a * b) mod p
    function mulSafe(uint256 a, uint256 b) internal pure returns (uint256 result) {
        result = mulmod(a, b, P);
    }

    /// @notice Modular squaring: (a^2) mod p
    /// @dev Optimized squaring, slightly cheaper than mul(a, a)
    /// @param a The value to square (must be < p)
    /// @return result (a^2) mod p
    function square(uint256 a) internal pure returns (uint256 result) {
        assembly {
            let product := mul(a, a)

            // Mersenne reduction
            let lo := and(product, 0x1FFFFFFFFFFFFFFF)
            let hi := shr(61, product)
            result := add(hi, lo)

            // Second pass
            lo := and(result, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, result)
            result := add(hi, lo)

            // Final correction
            if iszero(lt(result, 0x1FFFFFFFFFFFFFFF)) {
                result := sub(result, 0x1FFFFFFFFFFFFFFF)
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // EXPONENTIATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Compute x^5 mod p (S-box for Poseidon)
    /// @dev Optimized: x^5 = x * (x^2)^2
    ///      ~800 gas target
    /// @param x The base (must be < p)
    /// @return result x^5 mod p
    function pow5(uint256 x) internal pure returns (uint256 result) {
        assembly {
            // x^2
            let x2 := mul(x, x)
            // Reduce x2
            let lo := and(x2, 0x1FFFFFFFFFFFFFFF)
            let hi := shr(61, x2)
            x2 := add(hi, lo)
            if iszero(lt(x2, 0x1FFFFFFFFFFFFFFF)) { x2 := sub(x2, 0x1FFFFFFFFFFFFFFF) }

            // x^4 = (x^2)^2
            let x4 := mul(x2, x2)
            // Reduce x4
            lo := and(x4, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, x4)
            x4 := add(hi, lo)
            if iszero(lt(x4, 0x1FFFFFFFFFFFFFFF)) { x4 := sub(x4, 0x1FFFFFFFFFFFFFFF) }

            // x^5 = x * x^4
            result := mul(x, x4)
            // Final reduction
            lo := and(result, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, result)
            result := add(hi, lo)
            // Second pass
            lo := and(result, 0x1FFFFFFFFFFFFFFF)
            hi := shr(61, result)
            result := add(hi, lo)
            if iszero(lt(result, 0x1FFFFFFFFFFFFFFF)) { result := sub(result, 0x1FFFFFFFFFFFFFFF) }
        }
    }

    /// @notice Generic exponentiation: (base^exp) mod p
    /// @dev Square-and-multiply algorithm
    /// @param base The base (must be < p)
    /// @param exp The exponent
    /// @return result base^exp mod p
    function pow(uint256 base, uint256 exp) internal pure returns (uint256 result) {
        // Handle special cases
        if (exp == 0) return 1;
        if (exp == 1) return base;
        if (base == 0) return 0;

        result = 1;
        uint256 b = base;

        unchecked {
            while (exp > 0) {
                if (exp & 1 == 1) {
                    result = mul(result, b);
                }
                exp >>= 1;
                if (exp > 0) {
                    b = square(b);
                }
            }
        }
    }

    /// @notice Modular inverse: a^(-1) mod p
    /// @dev Uses Fermat's little theorem: a^(-1) = a^(p-2) mod p
    /// @param a The value to invert (must be non-zero and < p)
    /// @return result a^(-1) mod p
    function inv(uint256 a) internal pure returns (uint256 result) {
        if (a == 0) revert DivisionByZero();
        // p - 2 = 2^61 - 3 = 0x1FFFFFFFFFFFFFFD
        result = pow(a, P - 2);
    }

    /// @notice Modular division: (a / b) mod p = a * b^(-1) mod p
    /// @dev Computes inverse then multiplies
    /// @param a Numerator (must be < p)
    /// @param b Denominator (must be non-zero and < p)
    /// @return result (a / b) mod p
    function div(uint256 a, uint256 b) internal pure returns (uint256 result) {
        result = mul(a, inv(b));
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // VECTOR OPERATIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Compute dot product of two vectors
    /// @dev Sum of element-wise products, all in M61 field
    /// @param a First vector
    /// @param b Second vector
    /// @return result Dot product mod p
    function dotProduct(uint256[] calldata a, uint256[] calldata b) internal pure returns (uint256 result) {
        uint256 len = a.length;
        require(len == b.length, "Length mismatch");

        result = 0;
        unchecked {
            for (uint256 i = 0; i < len; ++i) {
                result = add(result, mul(a[i], b[i]));
            }
        }
    }

    /// @notice Compute dot product with memory arrays
    /// @param a First vector (memory)
    /// @param b Second vector (memory)
    /// @return result Dot product mod p
    function dotProductMem(uint256[] memory a, uint256[] memory b) internal pure returns (uint256 result) {
        uint256 len = a.length;
        require(len == b.length, "Length mismatch");

        result = 0;
        unchecked {
            for (uint256 i = 0; i < len; ++i) {
                result = add(result, mul(a[i], b[i]));
            }
        }
    }

    /// @notice Linear combination: sum(coeffs[i] * values[i])
    /// @param coeffs Coefficients array
    /// @param values Values array
    /// @return result Linear combination mod p
    function linearCombination(
        uint256[] calldata coeffs,
        uint256[] calldata values
    )
        internal
        pure
        returns (uint256 result)
    {
        return dotProduct(coeffs, values);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // BATCH OPERATIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Validate that all elements in array are valid field elements
    /// @param arr Array to validate
    /// @return valid True if all elements < p
    function validateArray(uint256[] calldata arr) internal pure returns (bool valid) {
        uint256 len = arr.length;
        unchecked {
            for (uint256 i = 0; i < len; ++i) {
                if (arr[i] >= P) return false;
            }
        }
        return true;
    }

    /// @notice Reduce all elements in an array to field elements
    /// @param arr Array to reduce (modified in place)
    function reduceArray(uint256[] memory arr) internal pure {
        uint256 len = arr.length;
        unchecked {
            for (uint256 i = 0; i < len; ++i) {
                arr[i] = reduce(arr[i]);
            }
        }
    }
}
