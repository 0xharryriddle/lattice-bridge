//! Packed (SIMD-style) field elements for parallel operations
//!
//! This module provides vectorized operations on multiple field elements
//! simultaneously. While true SIMD requires platform-specific intrinsics,
//! this abstraction allows for efficient batch operations.

use super::mersenne61::FieldElement;
use super::Field;
use crate::constants::PACKED_SIZE;

/// A packed representation of multiple field elements
///
/// This allows batch operations that can be optimized with SIMD
/// instructions or simply executed in parallel.
/// Uses PACKED_SIZE (8 for AVX-512, 4 for AVX2).
#[derive(Clone, Copy, Debug, Default)]
pub struct PackedFieldElement {
    pub elements: [FieldElement; PACKED_SIZE],
}

impl PackedFieldElement {
    /// Create a new packed element from individual field elements
    pub fn new(e0: FieldElement, e1: FieldElement, e2: FieldElement, e3: FieldElement) -> Self {
        let mut elements = [FieldElement::zero(); PACKED_SIZE];
        elements[0] = e0;
        elements[1] = e1;
        elements[2] = e2;
        elements[3] = e3;
        Self { elements }
    }

    /// Create a packed element with all components set to zero
    pub fn zero() -> Self {
        Self {
            elements: [FieldElement::zero(); PACKED_SIZE],
        }
    }

    /// Create a packed element with all components set to one
    pub fn one() -> Self {
        Self {
            elements: [FieldElement::one(); PACKED_SIZE],
        }
    }

    /// Create a packed element from a slice
    pub fn from_slice(slice: &[FieldElement]) -> Self {
        assert!(slice.len() >= PACKED_SIZE);
        let mut elements = [FieldElement::zero(); PACKED_SIZE];
        elements[..PACKED_SIZE].copy_from_slice(&slice[..PACKED_SIZE]);
        Self { elements }
    }

    /// Broadcast a single element to all positions
    pub fn broadcast(elem: FieldElement) -> Self {
        Self {
            elements: [elem; PACKED_SIZE],
        }
    }

    /// Extract individual elements to a slice
    pub fn to_slice(&self, dst: &mut [FieldElement]) {
        assert!(dst.len() >= PACKED_SIZE);
        dst[..PACKED_SIZE].copy_from_slice(&self.elements);
    }

    /// Pointwise addition
    #[inline]
    pub fn add(&self, other: &Self) -> Self {
        let mut result = [FieldElement::zero(); PACKED_SIZE];
        for i in 0..PACKED_SIZE {
            result[i] = self.elements[i] + other.elements[i];
        }
        Self { elements: result }
    }

    /// Pointwise subtraction
    #[inline]
    pub fn sub(&self, other: &Self) -> Self {
        let mut result = [FieldElement::zero(); PACKED_SIZE];
        for i in 0..PACKED_SIZE {
            result[i] = self.elements[i] - other.elements[i];
        }
        Self { elements: result }
    }

    /// Pointwise multiplication
    #[inline]
    pub fn mul(&self, other: &Self) -> Self {
        let mut result = [FieldElement::zero(); PACKED_SIZE];
        for i in 0..PACKED_SIZE {
            result[i] = self.elements[i] * other.elements[i];
        }
        Self { elements: result }
    }

    /// Horizontal sum (reduce all elements)
    #[inline]
    pub fn horizontal_sum(&self) -> FieldElement {
        let mut sum = FieldElement::zero();
        for i in 0..PACKED_SIZE {
            sum += self.elements[i];
        }
        sum
    }
}

impl std::ops::Add for PackedFieldElement {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        PackedFieldElement::add(&self, &rhs)
    }
}

impl std::ops::Sub for PackedFieldElement {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        PackedFieldElement::sub(&self, &rhs)
    }
}

impl std::ops::Mul for PackedFieldElement {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        PackedFieldElement::mul(&self, &rhs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packed_basic() {
        let a = PackedFieldElement::new(
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        );
        let b = PackedFieldElement::new(
            FieldElement::new(5),
            FieldElement::new(6),
            FieldElement::new(7),
            FieldElement::new(8),
        );

        let sum = a + b;
        assert_eq!(sum.elements[0].real, 6);
        assert_eq!(sum.elements[1].real, 8);
        assert_eq!(sum.elements[2].real, 10);
        assert_eq!(sum.elements[3].real, 12);
    }

    #[test]
    fn test_horizontal_sum() {
        let a = PackedFieldElement::new(
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        );
        // With PACKED_SIZE=8, elements 4-7 are zero, sum = 1+2+3+4 = 10
        let sum = a.horizontal_sum();
        assert_eq!(sum.real, 10);
    }
}
