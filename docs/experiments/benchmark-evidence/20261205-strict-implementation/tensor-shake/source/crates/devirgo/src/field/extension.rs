//! Extension field for Mersenne-61
//!
//! The quadratic extension F_{p^2} is implemented via the FieldElement struct
//! with both real and imaginary components. This module provides additional
//! utilities specific to extension field operations.

use super::mersenne61::FieldElement;

/// Type alias for extension field elements
pub type ExtensionField = FieldElement;

impl FieldElement {
    /// Conjugate: (a + bi) -> (a - bi)
    #[inline]
    pub fn conjugate(&self) -> Self {
        Self {
            real: self.real,
            img: if self.img == 0 {
                0
            } else {
                super::mersenne61::MODULUS - self.img
            },
        }
    }

    /// Norm: |a + bi|^2 = a^2 + b^2
    #[inline]
    pub fn norm(&self) -> u64 {
        let a2 = Self::mul_reduce(self.real, self.real);
        let b2 = Self::mul_reduce(self.img, self.img);
        Self::reduce(a2 + b2)
    }

    /// Multiply by imaginary unit i
    /// (a + bi) * i = -b + ai
    #[inline]
    pub fn mul_by_i(&self) -> Self {
        Self {
            real: if self.img == 0 {
                0
            } else {
                super::mersenne61::MODULUS - self.img
            },
            img: self.real,
        }
    }

    /// Multiply by -i
    /// (a + bi) * (-i) = b - ai
    #[inline]
    pub fn mul_by_neg_i(&self) -> Self {
        Self {
            real: self.img,
            img: if self.real == 0 {
                0
            } else {
                super::mersenne61::MODULUS - self.real
            },
        }
    }

    /// Create from real value only (base field element)
    #[inline]
    pub fn from_real(real: u64) -> Self {
        Self::new(real)
    }

    /// Create purely imaginary element
    #[inline]
    pub fn from_img(img: u64) -> Self {
        Self {
            real: 0,
            img: img % super::mersenne61::MODULUS,
        }
    }

    /// Frobenius automorphism (for extension fields over F_p, this is x -> x^p)
    /// For F_{p^2}, this is simply the conjugate
    #[inline]
    pub fn frobenius(&self) -> Self {
        self.conjugate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_conjugate() {
        let a = FieldElement::new_ext(5, 3);
        let conj = a.conjugate();
        assert_eq!(conj.real, 5);
        // img should be -3 mod p
        let expected_img = super::super::mersenne61::MODULUS - 3;
        assert_eq!(conj.img, expected_img);

        // a * conj(a) should equal norm(a) in base field
        let prod = a * conj;
        assert_eq!(prod.img, 0); // Should be real
        assert_eq!(prod.real, a.norm());
    }

    #[test]
    fn test_mul_by_i() {
        let a = FieldElement::new_ext(3, 4);
        let ai = a.mul_by_i();
        // (3 + 4i) * i = -4 + 3i
        let expected_real = super::super::mersenne61::MODULUS - 4;
        assert_eq!(ai.real, expected_real);
        assert_eq!(ai.img, 3);
    }

    #[test]
    fn test_frobenius() {
        let a = FieldElement::new_ext(5, 7);
        let frob = a.frobenius();
        assert_eq!(frob, a.conjugate());
    }
}
