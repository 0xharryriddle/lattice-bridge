// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

/// @title GoldilocksMath
/// @notice Yul-optimized modular arithmetic for the Goldilocks field
/// @dev Modulus p = 2^64 - 2^32 + 1 = 0xFFFFFFFF00000001 = 18446744069414584321
///
/// The "Goldilocks trick": Since p = 2^64 - 2^32 + 1, we have:
///   2^64 ≡ 2^32 - 1 (mod p)
///
/// This allows efficient reduction without division:
///   For x = hi * 2^64 + lo (where hi < 2^64, lo < 2^64):
///   x ≡ hi * (2^32 - 1) + lo (mod p)
///   x ≡ lo + hi * 2^32 - hi (mod p)
///
/// @custom:security-contact security@latticebridge.xyz
library GoldilocksMath {
    /// @notice The Goldilocks prime: p = 2^64 - 2^32 + 1
    uint256 internal constant P = 0xFFFFFFFF00000001;

    /// @notice 2^32 - 1, used in reduction
    uint256 internal constant EPSILON = 0xFFFFFFFF;

    /// @notice Mask for lower 64 bits
    uint256 internal constant MASK64 = 0xFFFFFFFFFFFFFFFF;

    /// @notice Mask for lower 32 bits
    uint256 internal constant MASK32 = 0xFFFFFFFF;

    /// @notice Vector dimension for LatticeFold
    uint256 internal constant DIMENSION = 2048;

    /// @dev Custom errors for gas-efficient reverts
    error InvalidFieldElement();
    error DivisionByZero();

    /// @notice Validates that a value is a valid field element (< p)
    /// @param a The value to validate
    /// @return True if a < p
    function isValid(uint256 a) internal pure returns (bool) {
        return a < P;
    }

    /// @notice Reduces a uint256 to a field element
    /// @dev Uses iterative Goldilocks reduction for values up to 2^128
    /// @param a The value to reduce (must be < 2^128 for correctness)
    /// @return result The reduced value in [0, p)
    function reduce(uint256 a) internal pure returns (uint256 result) {
        assembly {
            // First reduction: a = lo + hi * (2^32 - 1)
            // where hi = a >> 64, lo = a & MASK64
            let lo := and(a, 0xFFFFFFFFFFFFFFFF)
            let hi := shr(64, a)

            // result = lo + hi * 2^32 - hi = lo + hi * EPSILON
            // Since EPSILON = 2^32 - 1
            result := add(lo, mul(hi, 0xFFFFFFFF))

            // Second reduction may be needed if result >= 2^64
            lo := and(result, 0xFFFFFFFFFFFFFFFF)
            hi := shr(64, result)
            result := add(lo, mul(hi, 0xFFFFFFFF))

            // Final correction: if result >= p, subtract p
            // p is 0xFFFFFFFF00000001
            if iszero(lt(result, 0xFFFFFFFF00000001)) { result := sub(result, 0xFFFFFFFF00000001) }
        }
    }

    /// @notice Modular addition: (a + b) mod p
    /// @dev Assumes a, b < p (valid field elements)
    /// @param a First operand
    /// @param b Second operand
    /// @return result (a + b) mod p
    function add(uint256 a, uint256 b) internal pure returns (uint256 result) {
        assembly {
            result := add(a, b)
            // If overflow occurred OR result >= p, subtract p
            // Overflow check: result < a means overflow
            // Since a, b < p < 2^64, sum < 2^65, so at most one subtraction needed
            if or(lt(result, a), iszero(lt(result, 0xFFFFFFFF00000001))) { result := sub(result, 0xFFFFFFFF00000001) }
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
            // Underflow check: result > a means underflow (since result = a - b should be <= a)
            if gt(result, a) { result := add(result, 0xFFFFFFFF00000001) }
        }
    }

    /// @notice Modular negation: (-a) mod p = (p - a) mod p
    /// @dev Assumes a < p
    /// @param a The value to negate
    /// @return result (p - a) if a != 0, else 0
    function neg(uint256 a) internal pure returns (uint256 result) {
        assembly {
            // If a == 0, result = 0; else result = p - a
            result := mul(sub(0xFFFFFFFF00000001, a), iszero(iszero(a)))
        }
    }

    /// @notice Modular multiplication: (a * b) mod p
    /// @dev Uses the Goldilocks trick for efficient reduction
    ///      Product a * b fits in 128 bits since a, b < 2^64
    /// @param a First operand (must be < p)
    /// @param b Second operand (must be < p)
    /// @return result (a * b) mod p
    function mul(uint256 a, uint256 b) internal pure returns (uint256 result) {
        assembly {
            // Step 1: Compute full 128-bit product
            // We split a and b into 32-bit limbs for schoolbook multiplication
            // a = a1 * 2^32 + a0, b = b1 * 2^32 + b0
            // a * b = a1*b1*2^64 + (a1*b0 + a0*b1)*2^32 + a0*b0

            let a0 := and(a, 0xFFFFFFFF) // Lower 32 bits of a
            let a1 := shr(32, a) // Upper bits of a (up to 32 bits since a < p < 2^64)
            let b0 := and(b, 0xFFFFFFFF) // Lower 32 bits of b
            let b1 := shr(32, b) // Upper bits of b

            // Partial products
            let p00 := mul(a0, b0) // a0 * b0 (up to 64 bits)
            let p01 := mul(a0, b1) // a0 * b1 (up to 64 bits)
            let p10 := mul(a1, b0) // a1 * b0 (up to 64 bits)
            let p11 := mul(a1, b1) // a1 * b1 (up to 64 bits)

            // Combine: result = p11 * 2^64 + (p01 + p10) * 2^32 + p00
            // But we need to handle carries properly

            // Middle term
            let mid := add(p01, p10) // May overflow into bit 65

            // Low 64 bits: p00 + (mid & MASK32) * 2^32
            let lo := add(p00, shl(32, and(mid, 0xFFFFFFFF)))

            // Handle carry from lo
            let carry := shr(64, lo)
            lo := and(lo, 0xFFFFFFFFFFFFFFFF)

            // High 64 bits: p11 + (mid >> 32) + carry
            let hi := add(add(p11, shr(32, mid)), carry)

            // Step 2: Reduce using Goldilocks trick
            // x = hi * 2^64 + lo ≡ lo + hi * (2^32 - 1) (mod p)
            // = lo + hi * 2^32 - hi

            // First reduction
            result := add(lo, mul(hi, 0xFFFFFFFF))

            // Second reduction if result >= 2^64
            lo := and(result, 0xFFFFFFFFFFFFFFFF)
            hi := shr(64, result)
            result := add(lo, mul(hi, 0xFFFFFFFF))

            // Final correction
            if iszero(lt(result, 0xFFFFFFFF00000001)) { result := sub(result, 0xFFFFFFFF00000001) }
        }
    }

    /// @notice Modular squaring: (a * a) mod p
    /// @dev Optimized version of mul(a, a) with fewer partial products
    /// @param a The value to square (must be < p)
    /// @return result (a^2) mod p
    function square(uint256 a) internal pure returns (uint256 result) {
        assembly {
            // a = a1 * 2^32 + a0
            // a^2 = a1^2 * 2^64 + 2*a1*a0 * 2^32 + a0^2

            let a0 := and(a, 0xFFFFFFFF)
            let a1 := shr(32, a)

            let p00 := mul(a0, a0) // a0^2
            let p01 := mul(a0, a1) // a0 * a1 (will be doubled)
            let p11 := mul(a1, a1) // a1^2

            // Middle term: 2 * a0 * a1
            let mid := shl(1, p01)

            // Low 64 bits
            let lo := add(p00, shl(32, and(mid, 0xFFFFFFFF)))
            let carry := shr(64, lo)
            lo := and(lo, 0xFFFFFFFFFFFFFFFF)

            // High 64 bits
            let hi := add(add(p11, shr(32, mid)), carry)

            // Goldilocks reduction
            result := add(lo, mul(hi, 0xFFFFFFFF))

            lo := and(result, 0xFFFFFFFFFFFFFFFF)
            hi := shr(64, result)
            result := add(lo, mul(hi, 0xFFFFFFFF))

            if iszero(lt(result, 0xFFFFFFFF00000001)) { result := sub(result, 0xFFFFFFFF00000001) }
        }
    }

    /// @notice Modular exponentiation: (base^exponent) mod p
    /// @dev Uses square-and-multiply algorithm
    /// @param base The base (must be < p)
    /// @param exponent The exponent
    /// @return result (base^exponent) mod p
    function pow(uint256 base, uint256 exponent) internal pure returns (uint256 result) {
        result = 1;

        // Handle base = 0 case
        if (base == 0) {
            return exponent == 0 ? 1 : 0;
        }

        assembly {
            // Square-and-multiply
            for { } gt(exponent, 0) { } {
                // If exponent is odd, multiply result by base
                if and(exponent, 1) {
                    // result = mul(result, base) - inline the multiplication
                    let a := result
                    let b := base

                    let a0 := and(a, 0xFFFFFFFF)
                    let a1 := shr(32, a)
                    let b0 := and(b, 0xFFFFFFFF)
                    let b1 := shr(32, b)

                    let p00 := mul(a0, b0)
                    let p01 := mul(a0, b1)
                    let p10 := mul(a1, b0)
                    let p11 := mul(a1, b1)

                    let mid := add(p01, p10)
                    let lo := add(p00, shl(32, and(mid, 0xFFFFFFFF)))
                    let carry := shr(64, lo)
                    lo := and(lo, 0xFFFFFFFFFFFFFFFF)
                    let hi := add(add(p11, shr(32, mid)), carry)

                    result := add(lo, mul(hi, 0xFFFFFFFF))
                    lo := and(result, 0xFFFFFFFFFFFFFFFF)
                    hi := shr(64, result)
                    result := add(lo, mul(hi, 0xFFFFFFFF))
                    if iszero(lt(result, 0xFFFFFFFF00000001)) { result := sub(result, 0xFFFFFFFF00000001) }
                }

                // Square base
                let a := base
                let a0 := and(a, 0xFFFFFFFF)
                let a1 := shr(32, a)

                let p00 := mul(a0, a0)
                let p01 := mul(a0, a1)
                let p11 := mul(a1, a1)

                let mid := shl(1, p01)
                let lo := add(p00, shl(32, and(mid, 0xFFFFFFFF)))
                let carry := shr(64, lo)
                lo := and(lo, 0xFFFFFFFFFFFFFFFF)
                let hi := add(add(p11, shr(32, mid)), carry)

                base := add(lo, mul(hi, 0xFFFFFFFF))
                lo := and(base, 0xFFFFFFFFFFFFFFFF)
                hi := shr(64, base)
                base := add(lo, mul(hi, 0xFFFFFFFF))
                if iszero(lt(base, 0xFFFFFFFF00000001)) { base := sub(base, 0xFFFFFFFF00000001) }

                exponent := shr(1, exponent)
            }
        }
    }

    /// @notice Modular multiplicative inverse: a^(-1) mod p
    /// @dev Uses Fermat's little theorem: a^(-1) = a^(p-2) mod p
    /// @param a The value to invert (must be non-zero and < p)
    /// @return The multiplicative inverse of a
    function inv(uint256 a) internal pure returns (uint256) {
        if (a == 0) revert DivisionByZero();
        // p - 2 = 0xFFFFFFFF00000001 - 2 = 0xFFFFFFFEFFFFFFFF
        return pow(a, 0xFFFFFFFEFFFFFFFF);
    }

    /// @notice Modular division: (a / b) mod p = a * b^(-1) mod p
    /// @param a Numerator (must be < p)
    /// @param b Denominator (must be non-zero and < p)
    /// @return (a * b^(-1)) mod p
    function div(uint256 a, uint256 b) internal pure returns (uint256) {
        return mul(a, inv(b));
    }

    /// @notice Batch addition of field elements
    /// @dev Gas-optimized for summing vectors
    /// @param values Array of field elements
    /// @return result Sum of all elements mod p
    function sum(uint256[] calldata values) internal pure returns (uint256 result) {
        assembly {
            result := 0
            let len := values.length
            let offset := values.offset

            for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                let val := calldataload(add(offset, mul(i, 32)))

                result := add(result, val)

                // Reduce if approaching overflow
                if gt(result, 0xFFFFFFFFFFFFFFFE00000002) {
                    // Goldilocks reduction
                    let lo := and(result, 0xFFFFFFFFFFFFFFFF)
                    let hi := shr(64, result)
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

    /// @notice Dot product of two vectors: sum(a[i] * b[i]) mod p
    /// @dev Optimized for the Split-Verifier sparse check
    /// @param a First vector (calldata for gas efficiency)
    /// @param b Second vector (calldata for gas efficiency)
    /// @return result The dot product mod p
    function dotProduct(uint256[] calldata a, uint256[] calldata b) internal pure returns (uint256 result) {
        uint256 len = a.length;
        require(len == b.length, "Length mismatch");

        assembly {
            result := 0
            let aOffset := a.offset
            let bOffset := b.offset

            for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                let ai := calldataload(add(aOffset, mul(i, 32)))
                let bi := calldataload(add(bOffset, mul(i, 32)))

                // Multiply ai * bi using Goldilocks multiplication
                let a0 := and(ai, 0xFFFFFFFF)
                let a1 := shr(32, ai)
                let b0 := and(bi, 0xFFFFFFFF)
                let b1 := shr(32, bi)

                let p00 := mul(a0, b0)
                let p01 := mul(a0, b1)
                let p10 := mul(a1, b0)
                let p11 := mul(a1, b1)

                let mid := add(p01, p10)
                let lo := add(p00, shl(32, and(mid, 0xFFFFFFFF)))
                let carry := shr(64, lo)
                lo := and(lo, 0xFFFFFFFFFFFFFFFF)
                let hi := add(add(p11, shr(32, mid)), carry)

                // Reduce product
                let prod := add(lo, mul(hi, 0xFFFFFFFF))
                lo := and(prod, 0xFFFFFFFFFFFFFFFF)
                hi := shr(64, prod)
                prod := add(lo, mul(hi, 0xFFFFFFFF))
                if iszero(lt(prod, 0xFFFFFFFF00000001)) { prod := sub(prod, 0xFFFFFFFF00000001) }

                // Add to result
                result := add(result, prod)

                // Periodic reduction to prevent overflow
                if and(eq(and(i, 0xFF), 0xFF), gt(i, 0)) {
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
}
