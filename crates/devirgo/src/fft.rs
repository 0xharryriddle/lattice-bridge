//! Fast Fourier Transform (FFT) over Finite Fields
//!
//! This module implements the FFT and inverse FFT for polynomial evaluation
//! and interpolation over the Mersenne-61 field.
//!
//! ## Algorithm
//!
//! We use the Cooley-Tukey radix-2 decimation-in-frequency FFT algorithm.
//! Given a polynomial p(x) of degree < n, we compute its evaluations at
//! the n-th roots of unity: {ω^0, ω^1, ..., ω^(n-1)}.
//!
//! ## Performance
//!
//! The algorithm runs in O(n log n) time and uses O(n) space.
//! With the `parallel` feature enabled, it uses multi-threading for large FFTs.

use crate::error::{DeVirgoError, Result};
use crate::field::{Field, FieldElement};

#[cfg(feature = "parallel")]
use rayon::prelude::*;

/// Precomputed twiddle factors for FFT
#[derive(Clone)]
pub struct FFTDomain {
    /// Size of the domain (must be a power of 2)
    pub size: usize,
    /// Log base 2 of the size
    pub log_size: usize,
    /// Root of unity with order = size
    pub root_of_unity: FieldElement,
    /// Precomputed powers of the root of unity
    pub twiddle_factors: Vec<FieldElement>,
    /// Precomputed powers for inverse FFT (ω^(-i))
    pub inv_twiddle_factors: Vec<FieldElement>,
    /// Multiplicative inverse of size (for inverse FFT normalization)
    pub size_inv: FieldElement,
}

impl FFTDomain {
    /// Create a new FFT domain of the given size
    ///
    /// Size must be a power of 2 and at most 2^62.
    pub fn new(log_size: usize) -> Result<Self> {
        if log_size > 62 {
            return Err(DeVirgoError::FFTError(format!(
                "FFT size 2^{} is too large (max 2^62)",
                log_size
            )));
        }

        let size = 1 << log_size;
        let root_of_unity = FieldElement::get_root_of_unity(log_size);

        // Precompute twiddle factors: ω^0, ω^1, ..., ω^(n-1)
        let mut twiddle_factors = Vec::with_capacity(size);
        let mut current = FieldElement::one();
        for _ in 0..size {
            twiddle_factors.push(current);
            current *= root_of_unity;
        }

        // Verify that ω^n = 1
        debug_assert!(current == FieldElement::one(), "Root of unity check failed");

        // Precompute inverse twiddle factors
        let inv_root = root_of_unity
            .inverse()
            .expect("Root of unity has no inverse");
        let mut inv_twiddle_factors = Vec::with_capacity(size);
        current = FieldElement::one();
        for _ in 0..size {
            inv_twiddle_factors.push(current);
            current *= inv_root;
        }

        // Compute size inverse for normalization
        let size_inv = FieldElement::from_u64(size as u64)
            .inverse()
            .expect("Size has no inverse");

        Ok(Self {
            size,
            log_size,
            root_of_unity,
            twiddle_factors,
            inv_twiddle_factors,
            size_inv,
        })
    }

    /// Perform FFT: convert coefficients to evaluations
    ///
    /// Input: coefficients [a_0, a_1, ..., a_{n-1}] (can be shorter, padded with zeros)
    /// Output: evaluations [p(ω^0), p(ω^1), ..., p(ω^{n-1})]
    pub fn fft(&self, coefficients: &[FieldElement]) -> Vec<FieldElement> {
        let mut result = self.prepare_input(coefficients);
        self.fft_in_place(&mut result);
        result
    }

    /// Perform inverse FFT: convert evaluations to coefficients
    ///
    /// Input: evaluations [p(ω^0), p(ω^1), ..., p(ω^{n-1})]
    /// Output: coefficients [a_0, a_1, ..., a_{n-1}]
    pub fn ifft(&self, evaluations: &[FieldElement]) -> Vec<FieldElement> {
        let mut result = self.prepare_input(evaluations);
        self.ifft_in_place(&mut result);
        result
    }

    /// FFT in place
    pub fn fft_in_place(&self, data: &mut [FieldElement]) {
        assert_eq!(data.len(), self.size);
        self.fft_core(data, &self.twiddle_factors);
    }

    /// Inverse FFT in place (with normalization)
    pub fn ifft_in_place(&self, data: &mut [FieldElement]) {
        assert_eq!(data.len(), self.size);
        self.fft_core(data, &self.inv_twiddle_factors);

        // Normalize by dividing by n
        for elem in data.iter_mut() {
            *elem *= self.size_inv;
        }
    }

    /// Core FFT routine using Cooley-Tukey DIF
    fn fft_core(&self, data: &mut [FieldElement], twiddles: &[FieldElement]) {
        let n = data.len();
        if n == 1 {
            return;
        }

        // Iterative Cooley-Tukey FFT
        let mut m = n;
        let mut k = 1;

        while m > 1 {
            let half_m = m >> 1;

            for i in 0..k {
                let twiddle_step = n / m;
                for j in 0..half_m {
                    let idx1 = i * m + j;
                    let idx2 = idx1 + half_m;

                    let u = data[idx1];
                    let v = data[idx2];

                    data[idx1] = u + v;
                    data[idx2] = (u - v) * twiddles[j * twiddle_step];
                }
            }

            m = half_m;
            k <<= 1;
        }

        // Bit-reversal permutation
        self.bit_reverse_permute(data);
    }

    /// Bit-reverse permutation
    fn bit_reverse_permute(&self, data: &mut [FieldElement]) {
        let n = data.len();
        let log_n = self.log_size;

        for i in 0..n {
            let j = bit_reverse(i, log_n);
            if i < j {
                data.swap(i, j);
            }
        }
    }

    /// Prepare input by padding or truncating to domain size
    fn prepare_input(&self, input: &[FieldElement]) -> Vec<FieldElement> {
        let mut result = vec![FieldElement::zero(); self.size];
        let copy_len = input.len().min(self.size);
        result[..copy_len].copy_from_slice(&input[..copy_len]);
        result
    }
}

/// Reverse the bits of an index
#[inline]
fn bit_reverse(x: usize, log_n: usize) -> usize {
    x.reverse_bits() >> (usize::BITS as usize - log_n)
}

/// Simple FFT without precomputation (for one-off use)
pub fn fft_simple(coefficients: &[FieldElement], log_size: usize) -> Result<Vec<FieldElement>> {
    let domain = FFTDomain::new(log_size)?;
    Ok(domain.fft(coefficients))
}

/// Simple inverse FFT without precomputation
pub fn ifft_simple(evaluations: &[FieldElement], log_size: usize) -> Result<Vec<FieldElement>> {
    let domain = FFTDomain::new(log_size)?;
    Ok(domain.ifft(evaluations))
}

/// Multiply two polynomials using FFT
///
/// Given polynomials p and q represented by their coefficients,
/// compute the coefficients of p * q.
pub fn poly_mul_fft(p: &[FieldElement], q: &[FieldElement]) -> Result<Vec<FieldElement>> {
    if p.is_empty() || q.is_empty() {
        return Ok(vec![]);
    }

    // Result degree is deg(p) + deg(q), so we need at least len(p) + len(q) - 1 coefficients
    let result_len = p.len() + q.len() - 1;
    let log_size = (result_len.next_power_of_two()).trailing_zeros() as usize;

    let domain = FFTDomain::new(log_size)?;

    // Transform both polynomials
    let mut p_evals = domain.fft(p);
    let q_evals = domain.fft(q);

    // Pointwise multiplication
    for (pe, qe) in p_evals.iter_mut().zip(q_evals.iter()) {
        *pe *= *qe;
    }

    // Inverse transform
    let mut result = domain.ifft(&p_evals);
    result.truncate(result_len);

    Ok(result)
}

/// Batch FFT for multiple polynomials of the same size
#[cfg(feature = "parallel")]
pub fn batch_fft(
    polynomials: &[Vec<FieldElement>],
    log_size: usize,
) -> Result<Vec<Vec<FieldElement>>> {
    let domain = FFTDomain::new(log_size)?;

    Ok(polynomials.par_iter().map(|p| domain.fft(p)).collect())
}

/// Coset FFT: evaluate polynomial at {g*ω^0, g*ω^1, ..., g*ω^(n-1)}
/// where g is the coset generator
pub fn coset_fft(
    domain: &FFTDomain,
    coefficients: &[FieldElement],
    coset_gen: FieldElement,
) -> Vec<FieldElement> {
    // Multiply coefficient i by g^i
    let mut scaled: Vec<FieldElement> = coefficients
        .iter()
        .enumerate()
        .map(|(i, c)| *c * coset_gen.pow(i as u64))
        .collect();

    // Pad to domain size
    scaled.resize(domain.size, FieldElement::zero());

    domain.fft(&scaled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fft_roundtrip() {
        let domain = FFTDomain::new(4).unwrap(); // Size 16

        let coeffs: Vec<FieldElement> = (0..8).map(|i| FieldElement::new(i as u64)).collect();

        let evals = domain.fft(&coeffs);
        let recovered = domain.ifft(&evals);

        // Check first 8 coefficients match
        for i in 0..8 {
            assert_eq!(coeffs[i], recovered[i], "Mismatch at index {}", i);
        }

        // Check remaining are zero
        for i in 8..16 {
            assert!(recovered[i].is_zero(), "Expected zero at index {}", i);
        }
    }

    #[test]
    fn test_poly_mul() {
        // (1 + 2x) * (3 + 4x) = 3 + 10x + 8x²
        let p = vec![FieldElement::new(1), FieldElement::new(2)];
        let q = vec![FieldElement::new(3), FieldElement::new(4)];

        let result = poly_mul_fft(&p, &q).unwrap();

        assert_eq!(result[0].real, 3);
        assert_eq!(result[1].real, 10);
        assert_eq!(result[2].real, 8);
    }

    #[test]
    fn test_fft_unity_check() {
        // Verify root of unity properties
        let log_size = 8;
        let domain = FFTDomain::new(log_size).unwrap();

        // ω^n should equal 1
        let omega_n = domain.root_of_unity.pow(domain.size as u64);
        assert_eq!(omega_n, FieldElement::one());

        // ω^(n/2) should equal -1 (for n > 1)
        let omega_half = domain.root_of_unity.pow((domain.size / 2) as u64);
        let neg_one = -FieldElement::one();
        assert_eq!(omega_half, neg_one);
    }
}
