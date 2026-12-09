//! Finite Field Arithmetic for deVirgo
//!
//! This module implements arithmetic over the Mersenne-61 prime field,
//! which is defined as F_p where p = 2^61 - 1.
//!
//! The field also supports an extension field (quadratic extension) for
//! roots of unity of higher order.
//!
//! ## Why Mersenne-61?
//!
//! - Fast modular reduction using bit operations
//! - Efficient multiplication using 128-bit intermediate results
//! - Supports roots of unity up to order 2^62
//! - Well-suited for FFT operations

mod extension;
mod mersenne61;
mod packed;

pub use extension::ExtensionField;
pub use mersenne61::{FieldElement, MersenneField};
pub use packed::PackedFieldElement;

use crate::error::Result;
use std::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

/// Trait for field elements
pub trait Field:
    Sized
    + Copy
    + Clone
    + Default
    + PartialEq
    + Eq
    + Add<Output = Self>
    + Sub<Output = Self>
    + Mul<Output = Self>
    + Neg<Output = Self>
    + AddAssign
    + SubAssign
    + MulAssign
    + std::fmt::Debug
{
    /// The zero element of the field
    fn zero() -> Self;

    /// The one element of the field
    fn one() -> Self;

    /// Check if this element is zero
    fn is_zero(&self) -> bool;

    /// Compute the multiplicative inverse (returns None for zero)
    fn inverse(&self) -> Option<Self>;

    /// Compute self^exp using square-and-multiply
    fn pow(&self, exp: u64) -> Self;

    /// Generate a random field element
    fn random() -> Self;

    /// Convert from a u64 value
    fn from_u64(val: u64) -> Self;

    /// Convert to bytes (for hashing)
    fn to_bytes(&self) -> Vec<u8>;

    /// Convert from bytes
    fn from_bytes(bytes: &[u8]) -> Result<Self>;
}
