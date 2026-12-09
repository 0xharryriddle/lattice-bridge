use super::Error;
use crate::{constants::MERSENNE_61_PRIME as P, field::FieldElement};
use std::ops::{Add, Mul, Sub};

/// Element of Fp2[w]/(w^4 - (4+i)), with i^2 = -1 and p = 2^61-1.
///
/// This is a component-specific basis, not a basis implied by the P128 analysis.
/// The norm of a=4+i is 17, a nonsquare in Fp (p mod 17 = 14, a nonsquare
/// mod 17, and 17 = 1 mod 4). Thus a is a nonsquare in Fp2. If v^2=a,
/// the norm of v down to Fp2 is -a, also nonsquare since i^2=-1. Adjoining
/// square roots v and then w of v therefore gives two quadratic extensions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fp8([FieldElement; 4]);

impl Fp8 {
    /// Coefficients in the order 1, i, w, iw, w^2, iw^2, w^3, iw^3.
    /// Returns an error for representatives >= p; wire decoding never reduces aliases.
    pub fn from_coordinates(coordinates: [u64; 8]) -> Result<Self, Error> {
        if coordinates.iter().any(|&c| c >= P) {
            return Err(Error::Coordinate);
        }
        Ok(Self::from_reduced(coordinates))
    }

    fn from_reduced(c: [u64; 8]) -> Self {
        Self(std::array::from_fn(|j| FieldElement {
            real: c[2 * j],
            img: c[2 * j + 1],
        }))
    }

    pub(super) fn from_xof(bytes: &[u8; 384]) -> Self {
        let mut coords = [0; 8];
        for (coord, chunk) in coords.iter_mut().zip(bytes.chunks_exact(48)) {
            let mut acc = 0u128;
            for word in chunk.chunks_exact(8) {
                let limb = u64::from_be_bytes(word.try_into().expect("eight-byte XOF limb"));
                acc = ((acc << 64) | u128::from(limb)) % u128::from(P);
            }
            *coord = acc as u64;
        }
        Self::from_reduced(coords)
    }

    /// Returns all eight canonical base-field coordinates in wire order.
    pub fn coordinates(self) -> [u64; 8] {
        let mut coordinates = [0; 8];
        for (dst, c) in coordinates.chunks_exact_mut(2).zip(self.0) {
            dst.copy_from_slice(&[c.real, c.img]);
        }
        coordinates
    }

    /// Encodes each canonical coordinate as a big-endian u64 (64 bytes total).
    pub fn to_bytes(self) -> [u8; 64] {
        let mut bytes = [0; 64];
        for (out, c) in bytes.chunks_exact_mut(8).zip(self.coordinates()) {
            out.copy_from_slice(&c.to_be_bytes());
        }
        bytes
    }

    /// Decodes exactly eight canonical big-endian coordinates.
    pub fn from_bytes(bytes: &[u8; 64]) -> Result<Self, Error> {
        let mut coordinates = [0; 8];
        for (c, word) in coordinates.iter_mut().zip(bytes.chunks_exact(8)) {
            *c = u64::from_be_bytes(word.try_into().expect("eight-byte coordinate"));
        }
        Self::from_coordinates(coordinates)
    }

    pub(crate) fn embed(c: FieldElement) -> Self {
        let mut element = Self::default();
        element.0[0] = c;
        element
    }

    pub(crate) fn scale(self, c: FieldElement) -> Self {
        Self(self.0.map(|x| x * c))
    }

    /// Inverse by Fermat, `x^(p^8 - 2)`; `None` for zero.
    pub(crate) fn inv(self) -> Option<Self> {
        // p^8 - 2 for p = 2^61 - 1, little-endian 64-bit limbs (488 bits).
        const EXP: [u64; 8] = [0xffffffffffffffff, 0x6ffffffffffffffe, 0xe400000000000000, 0x045fffffffffffff,
            0xff90000000000000, 0x0006ffffffffffff, 0xffffc00000000000, 0x000000ffffffffff];
        if self == Self::default() {
            return None;
        }
        let mut acc = Self::from(1);
        for limb in EXP.iter().rev() {
            for bit in (0..64).rev() {
                acc = acc * acc;
                if limb >> bit & 1 == 1 {
                    acc = acc * self;
                }
            }
        }
        Some(acc)
    }
}

impl From<u64> for Fp8 {
    fn from(value: u64) -> Self {
        Self::embed(FieldElement::new(value))
    }
}

impl Add for Fp8 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(std::array::from_fn(|j| self.0[j] + rhs.0[j]))
    }
}

impl Sub for Fp8 {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self(std::array::from_fn(|j| self.0[j] - rhs.0[j]))
    }
}

impl Mul for Fp8 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        let mut product = [FieldElement::new(0); 7];
        for (j, a) in self.0.into_iter().enumerate() {
            for (k, b) in rhs.0.iter().enumerate() {
                product[j + k] += a * *b;
            }
        }
        for k in 4..7 {
            let carry = product[k] * FieldElement::new_ext(4, 1);
            product[k - 4] += carry;
        }
        Self([product[0], product[1], product[2], product[3]])
    }
}
