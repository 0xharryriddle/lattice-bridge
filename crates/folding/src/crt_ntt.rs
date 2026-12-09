//! Arithmetic in `(Z/(Q1*Q2))[X]/(X^d + 1)`, for power-of-two `d <= 4096`.
//!
//! Coefficients are canonical integers in `[0, Q1*Q2)`, not residues of
//! `2^128 - 159`. This standalone kernel and the four-digit integer codec
//! are not a folding proof, a range proof, or an enabled bridge profile.
//! The arithmetic is not designed to be constant-time.

use std::fmt;

/// First prime; `8192` divides `Q1 - 1`.
pub const Q1: u128 = 18_446_744_073_709_436_929;
/// Second prime; `8192` divides `Q2 - 1`. Its residues need up to 65 bits.
pub const Q2: u128 = 18_446_744_073_709_608_961;
/// The coefficient modulus itself (not an auxiliary CRT reconstruction bound).
pub const MODULUS: u128 = Q1 * Q2;
/// Largest degree supported by both negacyclic transforms.
pub const MAX_DEGREE: usize = 4096;

// For canonical a, b, these also work when q is close to u128::MAX.
const fn add_mod(a: u128, b: u128, q: u128) -> u128 {
    if a >= q - b {
        a - (q - b)
    } else {
        a + b
    }
}

const fn sub_mod(a: u128, b: u128, q: u128) -> u128 {
    if a >= b {
        a - b
    } else {
        q - (b - a)
    }
}

/// Canonical CRT components, one per named prime. Neither component is truncated to `u64`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Residues {
    r1: u128,
    r2: u128,
}

impl Residues {
    const ONE: Self = Self { r1: 1, r2: 1 };

    /// Splits a coefficient; rejects aliases rather than reducing an incoming representation.
    pub fn from_canonical(value: u128) -> Option<Self> {
        (value < MODULUS).then(|| Self::split(value))
    }

    fn split(value: u128) -> Self {
        Self {
            r1: value % Q1,
            r2: value % Q2,
        }
    }

    /// Accepts only a canonical residue in each respective prime field.
    pub fn from_components(r1: u128, r2: u128) -> Option<Self> {
        (r1 < Q1 && r2 < Q2).then_some(Self { r1, r2 })
    }

    /// Returns residues in `(Q1, Q2)` order.
    pub fn components(self) -> (u128, u128) {
        (self.r1, self.r2)
    }

    /// Garner reconstruction in `[0, MODULUS)`, without reduction into another ring.
    pub fn reconstruct(self) -> u128 {
        // Start with r2, so the digit product is below Q1^2 < 2^128. The
        // final sum is at most (Q2 - 1) + Q2*(Q1 - 1) = MODULUS - 1.
        let delta = sub_mod(self.r1, self.r2 % Q1, Q1);
        self.r2 + Q2 * ((delta * Q2_INV_MOD_Q1) % Q1)
    }

    fn add(self, rhs: Self) -> Self {
        Self {
            r1: add_mod(self.r1, rhs.r1, Q1),
            r2: add_mod(self.r2, rhs.r2, Q2),
        }
    }

    fn sub(self, rhs: Self) -> Self {
        Self {
            r1: sub_mod(self.r1, rhs.r1, Q1),
            r2: sub_mod(self.r2, rhs.r2, Q2),
        }
    }

    const fn mul(self, rhs: Self) -> Self {
        // Q2^2 < 2^129: overflowing_mul loses at most one bit. In this
        // field 2^128 = (2^64)^2 = (Q2 - 2^64)^2 (mod Q2).
        const GAP: u128 = Q2 - (1 << 64);
        let (low, carry) = self.r2.overflowing_mul(rhs.r2);
        let r2 = add_mod(low % Q2, (carry as u128) * GAP * GAP, Q2);
        Self {
            r1: self.r1 * rhs.r1 % Q1,
            r2,
        }
    }

    const fn pow(mut self, mut exponent: usize) -> Self {
        let mut result = Self::ONE;
        while exponent != 0 {
            if exponent & 1 != 0 {
                result = result.mul(self);
            }
            self = self.mul(self);
            exponent >>= 1;
        }
        result
    }
}

const Q2_INV_MOD_Q1: u128 = 10_540_889_384_985_693_234;
// 7^((qi - 1)/8192) mod qi. A power-of-two order is exact iff the
// half-order power is -1, hence these also generate roots for every smaller degree.
const PSI_8192: Residues = Residues {
    r1: 5_975_861_664_659_593_359,
    r2: 7_504_266_935_598_476_853,
};
const _: () = {
    assert!((Q2 % Q1) * Q2_INV_MOD_Q1 % Q1 == 1);
    let half = PSI_8192.pow(MAX_DEGREE);
    assert!(half.r1 == Q1 - 1 && half.r2 == Q2 - 1);
};

/// Rejection at the canonical polynomial boundary shared by both kernels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingError {
    /// Operand arrays do not describe elements of the same degree.
    DegreeMismatch,
    /// The degree is not a power of two in `1..=MAX_DEGREE`.
    UnsupportedDegree(usize),
    /// A coefficient was at least `MODULUS`.
    NoncanonicalCoefficient,
}

impl fmt::Display for RingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DegreeMismatch => f.write_str("operand degrees differ"),
            Self::UnsupportedDegree(d) => write!(f, "unsupported negacyclic degree {d}"),
            Self::NoncanonicalCoefficient => {
                f.write_str("coefficient is not canonical modulo Q1*Q2")
            }
        }
    }
}

impl std::error::Error for RingError {}

fn degree(a: &[u128], b: &[u128]) -> Result<usize, RingError> {
    let n = a.len();
    if n != b.len() {
        return Err(RingError::DegreeMismatch);
    }
    if !n.is_power_of_two() || n > MAX_DEGREE {
        return Err(RingError::UnsupportedDegree(n));
    }
    if a.iter().chain(b).any(|&c| c >= MODULUS) {
        return Err(RingError::NoncanonicalCoefficient);
    }
    Ok(n)
}

// Radix-2 cyclic NTT with root psi^2. The table contains psi^j, so a
// butterfly at width 2h takes its j-th twiddle at index j*n/h.
fn ntt(values: &mut [Residues], powers: &[Residues]) {
    let n = values.len();
    let shift = usize::BITS - n.trailing_zeros();
    for i in 1..n {
        let j = i.reverse_bits() >> shift;
        if j > i {
            values.swap(i, j);
        }
    }
    let mut half = 1;
    while half < n {
        for block in values.chunks_exact_mut(2 * half) {
            let (left, right) = block.split_at_mut(half);
            let twiddles = powers.iter().step_by(n / half);
            for ((x, y), &w) in left.iter_mut().zip(right).zip(twiddles) {
                let (u, v) = (*x, y.mul(w));
                *x = u.add(v);
                *y = u.sub(v);
            }
        }
        half *= 2;
    }
}

/// Negacyclic multiplication via two forward transforms and an inverse in each prime field.
///
/// Returns [`RingError`] for a degree mismatch, unsupported degree, or noncanonical input.
pub fn mul_crt_ntt(a: &[u128], b: &[u128]) -> Result<Vec<u128>, RingError> {
    let n = degree(a, b)?;
    let psi = PSI_8192.pow(MAX_DEGREE / n);
    let mut powers = Vec::with_capacity(n);
    powers.push(Residues::ONE);
    for i in 1..n {
        powers.push(powers[i - 1].mul(psi));
    }
    let twist = |v: &[u128]| -> Vec<_> {
        v.iter()
            .zip(&powers)
            .map(|(&c, &w)| Residues::split(c).mul(w))
            .collect()
    };
    let mut left = twist(a);
    let mut right = twist(b);
    ntt(&mut left, &powers);
    ntt(&mut right, &powers);
    for (x, y) in left.iter_mut().zip(right) {
        *x = x.mul(y);
    }

    // Reuse the twist table: psi^(-i) = -psi^(n-i) for 0 < i < n.
    powers[1..].reverse();
    for w in &mut powers[1..] {
        *w = Residues {
            r1: Q1 - w.r1,
            r2: Q2 - w.r2,
        };
    }
    ntt(&mut left, &powers);
    // n divides qi - 1, so -((qi - 1)/n) is the inverse of n modulo qi.
    let inv_n = Residues {
        r1: Q1 - (Q1 - 1) / n as u128,
        r2: Q2 - (Q2 - 1) / n as u128,
    };
    Ok(left
        .into_iter()
        .zip(powers)
        .map(|(c, w)| c.mul(w).mul(inv_n).reconstruct())
        .collect())
}

// Exact 128 x 128 product, returned as (low 128 bits, high 128 bits).
fn wide_mul(a: u128, b: u128) -> (u128, u128) {
    const MASK: u128 = u64::MAX as u128;
    let (a0, a1) = (a & MASK, a >> 64);
    let (b0, b1) = (b & MASK, b >> 64);
    let low = a0 * b0;
    let mid1 = a1 * b0 + (low >> 64);
    let mid2 = a0 * b1 + (mid1 & MASK);
    let high = a1 * b1 + (mid1 >> 64) + (mid2 >> 64);
    ((mid2 << 64) | (low & MASK), high)
}

fn mul_coefficient(a: u128, b: u128) -> u128 {
    // Fold hi*2^128 + lo to hi*(2^128 - MODULUS) + lo. Each fold of a
    // nonzero high limb decreases the integer by a positive multiple of MODULUS.
    let (mut low, mut high) = wide_mul(a, b);
    while high != 0 {
        let (lo, hi) = wide_mul(high, MODULUS.wrapping_neg());
        let (sum, carry) = low.overflowing_add(lo);
        (low, high) = (sum, hi + carry as u128);
    }
    if low >= MODULUS {
        low - MODULUS
    } else {
        low
    }
}

/// Independent schoolbook convolution directly modulo `Q1*Q2`, without CRT or transforms.
///
/// Accepts the same canonical inputs and returns the same representation as [`mul_crt_ntt`].
pub fn mul_schoolbook(a: &[u128], b: &[u128]) -> Result<Vec<u128>, RingError> {
    let n = degree(a, b)?;
    let mut out = vec![0; n];
    for (i, &x) in a.iter().enumerate() {
        let (direct, wrapped) = b.split_at(n - i);
        for (slot, &y) in out[i..].iter_mut().zip(direct) {
            *slot = add_mod(*slot, mul_coefficient(x, y), MODULUS);
        }
        for (slot, &y) in out[..i].iter_mut().zip(wrapped) {
            *slot = sub_mod(*slot, mul_coefficient(x, y), MODULUS);
        }
    }
    Ok(out)
}

/// Four little-endian balanced base-2^16 digits of a signed lifted value or quotient.
/// Returns `None` if a fifth digit would be needed. This is not a codec for all of `R_q`.
pub fn balanced_digits(mut value: i128) -> Option<[i32; 4]> {
    let mut digits = [0; 4];
    for digit in &mut digits {
        // Interpret the low 16 bits as signed, carrying into the next limb
        // whenever the representative is negative. Shifting first handles i128::MAX.
        let low = value as i16;
        *digit = i32::from(low);
        value = (value >> 16) + if low < 0 { 1 } else { 0 };
    }
    (value == 0).then_some(digits)
}

/// Decodes four digits only if every signed limb is in `[-32768, 32767]`.
pub fn balanced_value(digits: [i32; 4]) -> Option<i128> {
    digits.into_iter().rev().try_fold(0i128, |acc, digit| {
        Some((acc << 16) + i128::from(i16::try_from(digit).ok()?))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garner_preserves_full_width_and_rejects_aliases() {
        for value in [0, 1, Q1, 1 << 64, Q2 - 1, Q2, MODULUS / 2, MODULUS - 1] {
            let residues = Residues::from_canonical(value).unwrap();
            assert_eq!(residues.components(), (value % Q1, value % Q2));
            assert_eq!(residues.reconstruct(), value);
        }
        for (a, b) in [(0, Q2 - 1), (Q1 - 1, 0), (1, 1 << 64)] {
            let value = Residues::from_components(a, b).unwrap().reconstruct();
            assert!(value < MODULUS);
            assert_eq!((value % Q1, value % Q2), (a, b));
        }
        assert_eq!(Residues::from_canonical(MODULUS), None);
        assert_eq!(Residues::from_components(Q1, 0), None);
        assert_eq!(Residues::from_components(0, Q2), None);
    }

    #[test]
    fn full_width_products_match_integer_convolution() {
        let a = [Q1, (1 << 64) + 1, MODULUS - 1, Q2 - 1];
        let b = [Q2, Q1 - 1, MODULUS - 2, MODULUS / 2];
        // Integer convolution reduced by X^4 = -1 and the exact product Q1*Q2.
        let expected = [
            170_141_183_460_468_702_891_204_826_570_315_182_080_u128,
            170_141_183_460_467_645_053_442_547_685_529_890_815,
            340_282_366_920_936_347_815_520_165_720_148_234_237,
            170_141_183_460_471_876_192_354_106_465_797_271_549,
        ];
        assert_eq!(mul_schoolbook(&a, &b).unwrap(), expected);
        assert_eq!(mul_crt_ntt(&a, &b).unwrap(), expected);
        assert_eq!(mul_crt_ntt(&[MODULUS - 1], &[MODULUS - 1]).unwrap(), [1]);
        assert_eq!(
            mul_schoolbook(&[MODULUS - 1], &[MODULUS - 1]).unwrap(),
            [1]
        );
        assert_eq!(mul_crt_ntt(&[Q1], &[Q2]).unwrap(), [0]);
    }

    #[test]
    fn transforms_match_schoolbook_at_compatible_degrees() {
        let a: Vec<_> = (0..64u128)
            .map(|i| MODULUS - 1 - (i << 96) - i * i)
            .collect();
        let b: Vec<_> = (0..64u128).map(|i| (i + 1) * Q2 + i * i * i).collect();
        for n in [1, 2, 4, 8, 16, 32, 64] {
            assert_eq!(
                mul_crt_ntt(&a[..n], &b[..n]).unwrap(),
                mul_schoolbook(&a[..n], &b[..n]).unwrap(),
                "degree {n}"
            );
        }
    }

    #[test]
    fn degree_4096_wraps_monomial_to_minus_one() {
        let mut a = vec![0; 4096];
        let mut b = vec![0; 4096];
        a[4095] = 1;
        b[1] = 1;
        let result = mul_crt_ntt(&a, &b).unwrap();
        assert_eq!(result[0], MODULUS - 1);
        assert!(result[1..].iter().all(|&c| c == 0));
    }

    #[test]
    fn both_kernels_reject_noncanonical_coefficients_and_shapes() {
        let oversized = vec![0; MAX_DEGREE * 2];
        for mul in [mul_crt_ntt as Kernel, mul_schoolbook] {
            assert_eq!(mul(&[], &[]), Err(RingError::UnsupportedDegree(0)));
            assert_eq!(mul(&[1; 3], &[1; 3]), Err(RingError::UnsupportedDegree(3)));
            assert_eq!(
                mul(&oversized, &oversized),
                Err(RingError::UnsupportedDegree(8192))
            );
            assert_eq!(mul(&[1], &[1, 0]), Err(RingError::DegreeMismatch));
            assert_eq!(
                mul(&[MODULUS], &[1]),
                Err(RingError::NoncanonicalCoefficient)
            );
            assert_eq!(
                mul(&[1], &[u128::MAX]),
                Err(RingError::NoncanonicalCoefficient)
            );
        }
    }

    type Kernel = fn(&[u128], &[u128]) -> Result<Vec<u128>, RingError>;

    #[test]
    fn balanced_digits_carry_and_enforce_signed_limits() {
        let place_sum = (1i128 << 48) + (1 << 32) + (1 << 16) + 1;
        let min = -32_768 * place_sum;
        let max = 32_767 * place_sum;
        for (value, digits) in [
            (min, [-32_768; 4]),
            (max, [32_767; 4]),
            (-32_769, [32_767, -1, 0, 0]),
            (-32_768, [-32_768, 0, 0, 0]),
            (32_767, [32_767, 0, 0, 0]),
            (32_768, [-32_768, 1, 0, 0]),
            ((1 << 48) - 1, [-1, 0, 0, 1]),
            ((1 << 60) - 1, [-1, 0, 0, 4096]),
            (1 - (1 << 60), [1, 0, 0, -4096]),
        ] {
            assert_eq!(balanced_digits(value), Some(digits));
            assert_eq!(balanced_value(digits), Some(value));
        }
        for value in [i128::MIN, min - 1, max + 1, i128::MAX] {
            assert_eq!(balanced_digits(value), None);
        }
        assert_eq!(balanced_value([0, 32_768, 0, 0]), None);
        assert_eq!(balanced_value([0, 0, 0, -32_769]), None);
    }
}
