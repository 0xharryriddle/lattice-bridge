//! Mersenne-61 Prime Field Implementation
//!
//! This implements the base field F_p where p = 2^61 - 1 (Mersenne prime).
//! The field element is represented as a single u64 in the range [0, p).
//!
//! ## Modular Reduction
//!
//! For x in [0, 2^64), we have:
//! x mod p = (x >> 61) + (x & p)
//!
//! This works because 2^61 ≡ 1 (mod p), so the high bits can be "folded" back.

use super::Field;
use crate::constants::MERSENNE_61_PRIME;
use crate::error::{DeVirgoError, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::{Add, AddAssign, Div, DivAssign, Mul, MulAssign, Neg, Sub, SubAssign};

/// The Mersenne-61 prime: p = 2^61 - 1
pub const MODULUS: u64 = MERSENNE_61_PRIME;

/// Marker type for the Mersenne-61 field
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MersenneField;

/// A field element in the Mersenne-61 prime field
///
/// The value is stored as a u64 in the range [0, MODULUS).
/// For the quadratic extension field, we use two components: real and imaginary.
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldElement {
    /// Real component
    pub real: u64,
    /// Imaginary component (for quadratic extension, where i^2 = -1)
    pub img: u64,
}

impl FieldElement {
    /// Create a new field element from real part only
    #[inline(always)]
    pub const fn new(real: u64) -> Self {
        Self {
            real: real % MODULUS,
            img: 0,
        }
    }

    /// Create a new field element with both real and imaginary parts
    #[inline(always)]
    pub const fn new_ext(real: u64, img: u64) -> Self {
        Self {
            real: real % MODULUS,
            img: img % MODULUS,
        }
    }

    /// Fast exponentiation: compute base^exp
    /// This is an associated function for convenience (matching C++ fast_pow)
    #[inline]
    pub fn fast_pow(base: &Self, mut exp: u64) -> Self {
        let mut result = Self::one();
        let mut b = *base;

        while exp > 0 {
            if exp & 1 == 1 {
                result *= b;
            }
            b = b * b;
            exp >>= 1;
        }

        result
    }

    /// Fast modular reduction for values in [0, 2^64)
    /// Uses the property: x mod p = (x >> 61) + (x & p)
    #[inline(always)]
    pub(crate) fn reduce(x: u64) -> u64 {
        let reduced = (x >> 61) + (x & MODULUS);
        // May need one more reduction if result >= MODULUS
        if reduced >= MODULUS {
            reduced - MODULUS
        } else {
            reduced
        }
    }

    /// Deferred Mersenne reduction for accumulators wider than 64 bits.
    ///
    /// Bagad-style deferred-reduction optimizations accumulate many small
    /// values in a machine-wide integer and reduce only at chunk boundaries.
    /// For p = 2^61 - 1, every fold `(x >> 61) + (x & p)` preserves the value
    /// modulo p. Repeating until the accumulator is below p gives the canonical
    /// field representative.
    #[inline(always)]
    pub(crate) fn reduce_u128(mut x: u128) -> u64 {
        let modulus = MODULUS as u128;
        while x >= modulus {
            x = (x >> 61) + (x & modulus);
        }
        x as u64
    }

    /// Sum field elements using deferred reduction.
    ///
    /// This is the safe first Layer-1 GKR optimization slice: it does not alter
    /// transcript syntax or verifier equations, but it avoids one modular
    /// reduction per add in sumcheck hot paths.
    #[inline]
    pub(crate) fn sum_deferred(values: &[FieldElement]) -> FieldElement {
        let mut acc_real = 0u128;
        let mut acc_img = 0u128;
        for value in values {
            acc_real += value.real as u128;
            acc_img += value.img as u128;
        }
        Self {
            real: Self::reduce_u128(acc_real),
            img: Self::reduce_u128(acc_img),
        }
    }

    /// Multiply two u64 values and reduce modulo p
    /// Uses 128-bit intermediate to avoid overflow
    #[inline(always)]
    pub(crate) fn mul_reduce(a: u64, b: u64) -> u64 {
        let prod = (a as u128) * (b as u128);
        // Extract high and low parts
        let hi = (prod >> 61) as u64;
        let lo = (prod as u64) & MODULUS;
        Self::reduce(hi + lo)
    }

    /// Compute the multiplicative inverse using Fermat's little theorem
    /// a^(-1) = a^(p-2) mod p
    pub fn inv(&self) -> Option<Self> {
        if self.is_zero() {
            return None;
        }

        // For extension field: (a + bi)^(-1) = (a - bi) / (a^2 + b^2)
        if self.img != 0 {
            // norm = a^2 + b^2 (in base field)
            let a2 = Self::mul_reduce(self.real, self.real);
            let b2 = Self::mul_reduce(self.img, self.img);
            let norm = Self::reduce(a2 + b2);

            // Invert the norm in base field
            let norm_inv = Self::pow_base(norm, MODULUS - 2);

            // Result = (a - bi) * norm_inv
            let real = Self::mul_reduce(self.real, norm_inv);
            let img_neg = if self.img == 0 { 0 } else { MODULUS - self.img };
            let img = Self::mul_reduce(img_neg, norm_inv);

            Some(Self { real, img })
        } else {
            // Base field inversion
            let inv = Self::pow_base(self.real, MODULUS - 2);
            Some(Self { real: inv, img: 0 })
        }
    }

    /// Compute x^exp in base field only
    #[inline]
    fn pow_base(x: u64, mut exp: u64) -> u64 {
        let mut result = 1u64;
        let mut base = x;

        while exp > 0 {
            if exp & 1 == 1 {
                result = Self::mul_reduce(result, base);
            }
            base = Self::mul_reduce(base, base);
            exp >>= 1;
        }

        result
    }

    /// Get a primitive root of unity of order 2^log_order
    ///
    /// The primitive root of unity for Mersenne-61 extension field has order 2^62.
    /// We compute ω = g^((p^2 - 1) / 2^order) where g is a generator.
    pub fn get_root_of_unity(log_order: usize) -> Self {
        assert!(log_order <= 62, "Order too large for Mersenne-61 extension");

        // Generator for the extension field multiplicative group
        // This has been precomputed for Mersenne-61
        // ω = 2147483648 + 1033321771269002680*i has order 2^61
        let mut rou = Self {
            real: 2147483648u64,
            img: 1033321771269002680u64,
        };

        // Square (62 - log_order) times to get root of order 2^log_order
        for _ in 0..(62 - log_order) {
            rou = rou * rou;
        }

        rou
    }

    /// Check if this is a real element (img = 0)
    #[inline]
    pub fn is_real(&self) -> bool {
        self.img == 0
    }

    /// Get the real part as a base field element
    #[inline]
    pub fn real_part(&self) -> u64 {
        self.real
    }

    /// Get the imaginary part as a base field element
    #[inline]
    pub fn img_part(&self) -> u64 {
        self.img
    }

    /// Convert to u64 (returns real part)
    ///
    /// Note: For extension field elements with non-zero imaginary part,
    /// this only returns the real component. Use `real_part()` and `img_part()`
    /// for full access to extension field elements.
    #[inline(always)]
    pub fn to_u64(&self) -> u64 {
        self.real
    }

    /// Batch multiply-accumulate: result += a * b for slices of equal length.
    /// This is the hot path for sumcheck evaluation.
    #[inline]
    pub fn batch_mul_acc(result: &mut FieldElement, a: &[FieldElement], b: &[FieldElement]) {
        debug_assert_eq!(a.len(), b.len());
        let mut acc_real = result.real as u128;
        let mut acc_img = result.img as u128;

        for i in 0..a.len() {
            if a[i].img == 0 && b[i].img == 0 {
                acc_real += (a[i].real as u128) * (b[i].real as u128);
                // Periodically reduce to prevent overflow
                if i & 3 == 3 {
                    let hi = (acc_real >> 61) as u64;
                    let lo = (acc_real as u64) & MODULUS;
                    acc_real = Self::reduce(hi + lo) as u128;
                }
            } else {
                // Fallback for extension field
                let prod = a[i] * b[i];
                acc_real += prod.real as u128;
                acc_img += prod.img as u128;
            }
        }

        let hi = (acc_real >> 61) as u64;
        let lo = (acc_real as u64) & MODULUS;
        result.real = Self::reduce(hi + lo);

        let hi = (acc_img >> 61) as u64;
        let lo = (acc_img as u64) & MODULUS;
        result.img = Self::reduce(hi + lo);
    }
}

impl Field for FieldElement {
    #[inline]
    fn zero() -> Self {
        Self { real: 0, img: 0 }
    }

    #[inline]
    fn one() -> Self {
        Self { real: 1, img: 0 }
    }

    #[inline]
    fn is_zero(&self) -> bool {
        self.real == 0 && self.img == 0
    }

    fn inverse(&self) -> Option<Self> {
        self.inv()
    }

    fn pow(&self, mut exp: u64) -> Self {
        let mut result = Self::one();
        let mut base = *self;

        while exp > 0 {
            if exp & 1 == 1 {
                result *= base;
            }
            base = base * base;
            exp >>= 1;
        }

        result
    }

    fn random() -> Self {
        let mut rng = rand::thread_rng();
        Self {
            real: rng.gen::<u64>() % MODULUS,
            img: rng.gen::<u64>() % MODULUS,
        }
    }

    fn from_u64(val: u64) -> Self {
        Self::new(val)
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16);
        bytes.extend_from_slice(&self.real.to_le_bytes());
        bytes.extend_from_slice(&self.img.to_le_bytes());
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 16 {
            return Err(DeVirgoError::SerializationError(
                "Not enough bytes for FieldElement".to_string(),
            ));
        }
        let real = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let img = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        Ok(Self {
            real: Self::reduce(real),
            img: Self::reduce(img),
        })
    }
}

// Arithmetic operations

impl Add for FieldElement {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self {
        let real = Self::reduce(self.real + rhs.real);
        let img = Self::reduce(self.img + rhs.img);
        Self { real, img }
    }
}

impl AddAssign for FieldElement {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl Sub for FieldElement {
    type Output = Self;

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Use XOR trick for negation in Mersenne field: -x = x XOR MODULUS (when x != 0)
        let neg_real = if rhs.real == 0 { 0 } else { MODULUS - rhs.real };
        let neg_img = if rhs.img == 0 { 0 } else { MODULUS - rhs.img };
        let real = Self::reduce(self.real + neg_real);
        let img = Self::reduce(self.img + neg_img);
        Self { real, img }
    }
}

impl SubAssign for FieldElement {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl Mul for FieldElement {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        if self.img == 0 && rhs.img == 0 {
            // Base field multiplication
            Self {
                real: Self::mul_reduce(self.real, rhs.real),
                img: 0,
            }
        } else {
            // Extension field: (a + bi)(c + di) = (ac - bd) + (ad + bc)i
            // Since i^2 = -1
            let ac = Self::mul_reduce(self.real, rhs.real);
            let bd = Self::mul_reduce(self.img, rhs.img);
            let ad = Self::mul_reduce(self.real, rhs.img);
            let bc = Self::mul_reduce(self.img, rhs.real);

            // real = ac - bd
            let real = if ac >= bd {
                Self::reduce(ac - bd)
            } else {
                Self::reduce(MODULUS + ac - bd)
            };

            // img = ad + bc
            let img = Self::reduce(ad + bc);

            Self { real, img }
        }
    }
}

impl MulAssign for FieldElement {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl Neg for FieldElement {
    type Output = Self;

    #[inline]
    fn neg(self) -> Self {
        Self {
            real: if self.real == 0 {
                0
            } else {
                MODULUS - self.real
            },
            img: if self.img == 0 { 0 } else { MODULUS - self.img },
        }
    }
}

impl Div for FieldElement {
    type Output = Self;

    fn div(self, rhs: Self) -> Self {
        self * rhs.inv().expect("Division by zero")
    }
}

impl DivAssign for FieldElement {
    fn div_assign(&mut self, rhs: Self) {
        *self = *self / rhs;
    }
}

impl fmt::Debug for FieldElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.img == 0 {
            write!(f, "F({})", self.real)
        } else {
            write!(f, "F({} + {}i)", self.real, self.img)
        }
    }
}

impl fmt::Display for FieldElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.img == 0 {
            write!(f, "{}", self.real)
        } else {
            write!(f, "{} + {}i", self.real, self.img)
        }
    }
}

impl From<u64> for FieldElement {
    fn from(val: u64) -> Self {
        Self::new(val)
    }
}

impl From<u32> for FieldElement {
    fn from(val: u32) -> Self {
        Self::new(val as u64)
    }
}

impl From<usize> for FieldElement {
    fn from(val: usize) -> Self {
        Self::new(val as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_field_element_basic() {
        let a = FieldElement::new(5);
        let b = FieldElement::new(3);

        // Addition
        let c = a + b;
        assert_eq!(c.real, 8);
        assert_eq!(c.img, 0);

        // Subtraction
        let d = a - b;
        assert_eq!(d.real, 2);

        // Multiplication
        let e = a * b;
        assert_eq!(e.real, 15);
    }

    #[test]
    fn test_field_element_modular() {
        let a = FieldElement::new(MODULUS - 1);
        let b = FieldElement::new(2);

        let c = a + b;
        assert_eq!(c.real, 1); // (p-1) + 2 = p + 1 = 1 mod p
    }

    #[test]
    fn test_field_element_inverse() {
        let a = FieldElement::new(7);
        let a_inv = a.inv().unwrap();
        let prod = a * a_inv;
        assert_eq!(prod, FieldElement::one());
    }

    #[test]
    fn test_field_element_pow() {
        let a = FieldElement::new(2);
        let b = a.pow(10);
        assert_eq!(b.real, 1024);
    }

    #[test]
    fn test_root_of_unity() {
        // Test that ω^(2^n) = 1 for various n
        for log_order in 1..20 {
            let rou = FieldElement::get_root_of_unity(log_order);
            let order = 1u64 << log_order;
            let result = rou.pow(order);
            assert_eq!(
                result,
                FieldElement::one(),
                "Failed for log_order={}",
                log_order
            );
        }
    }

    #[test]
    fn test_extension_field_mul() {
        // Test (1 + i) * (1 + i) = 2i
        let a = FieldElement::new_ext(1, 1);
        let b = a * a;
        assert_eq!(b.real, 0);
        assert_eq!(b.img, 2);

        // Test (1 + i) * (1 - i) = 2
        let c = FieldElement::new_ext(1, 1);
        let d = FieldElement::new_ext(1, MODULUS - 1); // 1 - i
        let e = c * d;
        assert_eq!(e.real, 2);
        assert_eq!(e.img, 0);
    }
}
