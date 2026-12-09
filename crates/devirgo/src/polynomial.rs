//! Polynomial Representations and Operations
//!
//! This module provides various polynomial representations used throughout
//! the deVirgo proof system:
//!
//! - `LinearPoly`: f(x) = ax + b
//! - `QuadraticPoly`: f(x) = ax² + bx + c
//! - `CubicPoly`: f(x) = ax³ + bx² + cx + d
//! - `Polynomial`: Dense polynomial representation
//!
//! These are used extensively in the sumcheck protocol where we need to
//! evaluate and interpolate low-degree polynomials.

use crate::field::{Field, FieldElement};
use serde::{Deserialize, Serialize};
use std::ops::{Add, Mul, Sub};

/// Dense polynomial representation
///
/// Coefficients are stored in ascending order of degree:
/// coeffs[i] is the coefficient of x^i
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Polynomial {
    pub coeffs: Vec<FieldElement>,
}

impl Polynomial {
    /// Create a new polynomial from coefficients (lowest degree first)
    pub fn new(coeffs: Vec<FieldElement>) -> Self {
        Self { coeffs }
    }

    /// Create the zero polynomial
    pub fn zero() -> Self {
        Self { coeffs: vec![] }
    }

    /// Create a constant polynomial
    pub fn constant(c: FieldElement) -> Self {
        if c.is_zero() {
            Self::zero()
        } else {
            Self { coeffs: vec![c] }
        }
    }

    /// Get the degree of the polynomial (-1 for zero polynomial)
    pub fn degree(&self) -> isize {
        let mut d = self.coeffs.len() as isize - 1;
        while d >= 0 && self.coeffs[d as usize].is_zero() {
            d -= 1;
        }
        d
    }

    /// Evaluate the polynomial at a point using Horner's method
    pub fn eval(&self, x: FieldElement) -> FieldElement {
        if self.coeffs.is_empty() {
            return FieldElement::zero();
        }

        let mut result = *self.coeffs.last().unwrap();
        for i in (0..self.coeffs.len() - 1).rev() {
            result = result * x + self.coeffs[i];
        }
        result
    }

    /// Add two polynomials
    pub fn add(&self, other: &Self) -> Self {
        let max_len = self.coeffs.len().max(other.coeffs.len());
        let mut result = vec![FieldElement::zero(); max_len];

        for (i, c) in self.coeffs.iter().enumerate() {
            result[i] += *c;
        }
        for (i, c) in other.coeffs.iter().enumerate() {
            result[i] += *c;
        }

        Self { coeffs: result }
    }

    /// Multiply two polynomials
    pub fn mul(&self, other: &Self) -> Self {
        if self.coeffs.is_empty() || other.coeffs.is_empty() {
            return Self::zero();
        }

        let result_len = self.coeffs.len() + other.coeffs.len() - 1;
        let mut result = vec![FieldElement::zero(); result_len];

        for (i, a) in self.coeffs.iter().enumerate() {
            for (j, b) in other.coeffs.iter().enumerate() {
                result[i + j] += *a * *b;
            }
        }

        Self { coeffs: result }
    }

    /// Scale polynomial by a constant
    pub fn scale(&self, c: FieldElement) -> Self {
        Self {
            coeffs: self.coeffs.iter().map(|a| *a * c).collect(),
        }
    }
}

/// Linear polynomial: f(x) = ax + b
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct LinearPoly {
    /// Coefficient of x
    pub a: FieldElement,
    /// Constant term
    pub b: FieldElement,
}

impl LinearPoly {
    /// Create a new linear polynomial
    pub fn new(a: FieldElement, b: FieldElement) -> Self {
        Self { a, b }
    }

    /// Create zero polynomial
    pub fn zero() -> Self {
        Self {
            a: FieldElement::zero(),
            b: FieldElement::zero(),
        }
    }

    /// Create constant polynomial
    pub fn constant(b: FieldElement) -> Self {
        Self {
            a: FieldElement::zero(),
            b,
        }
    }

    /// Evaluate at a point
    #[inline(always)]
    pub fn eval(&self, x: FieldElement) -> FieldElement {
        self.a * x + self.b
    }
}

impl Add for LinearPoly {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self {
            a: self.a + rhs.a,
            b: self.b + rhs.b,
        }
    }
}

impl Sub for LinearPoly {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self {
            a: self.a - rhs.a,
            b: self.b - rhs.b,
        }
    }
}

impl Mul for LinearPoly {
    type Output = QuadraticPoly;

    /// Multiply two linear polynomials to get a quadratic
    fn mul(self, rhs: Self) -> QuadraticPoly {
        // (ax + b)(cx + d) = acx² + (ad + bc)x + bd
        QuadraticPoly {
            a: self.a * rhs.a,
            b: self.a * rhs.b + self.b * rhs.a,
            c: self.b * rhs.b,
        }
    }
}

/// Quadratic polynomial: f(x) = ax² + bx + c
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct QuadraticPoly {
    /// Coefficient of x²
    pub a: FieldElement,
    /// Coefficient of x
    pub b: FieldElement,
    /// Constant term
    pub c: FieldElement,
}

impl QuadraticPoly {
    /// Create a new quadratic polynomial
    pub fn new(a: FieldElement, b: FieldElement, c: FieldElement) -> Self {
        Self { a, b, c }
    }

    /// Create zero polynomial
    pub fn zero() -> Self {
        Self {
            a: FieldElement::zero(),
            b: FieldElement::zero(),
            c: FieldElement::zero(),
        }
    }

    /// Create constant polynomial
    pub fn constant(c: FieldElement) -> Self {
        Self {
            a: FieldElement::zero(),
            b: FieldElement::zero(),
            c,
        }
    }

    /// Evaluate at a point: ax² + bx + c
    #[inline(always)]
    pub fn eval(&self, x: FieldElement) -> FieldElement {
        (self.a * x + self.b) * x + self.c
    }
}

impl Add for QuadraticPoly {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self {
            a: self.a + rhs.a,
            b: self.b + rhs.b,
            c: self.c + rhs.c,
        }
    }
}

impl Sub for QuadraticPoly {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self {
            a: self.a - rhs.a,
            b: self.b - rhs.b,
            c: self.c - rhs.c,
        }
    }
}

impl Mul<LinearPoly> for QuadraticPoly {
    type Output = CubicPoly;

    /// Multiply quadratic by linear to get cubic
    fn mul(self, rhs: LinearPoly) -> CubicPoly {
        // (ax² + bx + c)(dx + e) = adx³ + (ae + bd)x² + (be + cd)x + ce
        CubicPoly {
            a: self.a * rhs.a,
            b: self.a * rhs.b + self.b * rhs.a,
            c: self.b * rhs.b + self.c * rhs.a,
            d: self.c * rhs.b,
        }
    }
}

/// Cubic polynomial: f(x) = ax³ + bx² + cx + d
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct CubicPoly {
    /// Coefficient of x³
    pub a: FieldElement,
    /// Coefficient of x²
    pub b: FieldElement,
    /// Coefficient of x
    pub c: FieldElement,
    /// Constant term
    pub d: FieldElement,
}

impl CubicPoly {
    /// Create a new cubic polynomial
    pub fn new(a: FieldElement, b: FieldElement, c: FieldElement, d: FieldElement) -> Self {
        Self { a, b, c, d }
    }

    /// Create zero polynomial
    pub fn zero() -> Self {
        Self {
            a: FieldElement::zero(),
            b: FieldElement::zero(),
            c: FieldElement::zero(),
            d: FieldElement::zero(),
        }
    }

    /// Evaluate at a point: ax³ + bx² + cx + d
    #[inline]
    pub fn eval(&self, x: FieldElement) -> FieldElement {
        ((self.a * x + self.b) * x + self.c) * x + self.d
    }
}

impl Add for CubicPoly {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self {
            a: self.a + rhs.a,
            b: self.b + rhs.b,
            c: self.c + rhs.c,
            d: self.d + rhs.d,
        }
    }
}

/// Quartic polynomial: f(x) = ax⁴ + bx³ + cx² + dx + e
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct QuarticPoly {
    pub a: FieldElement,
    pub b: FieldElement,
    pub c: FieldElement,
    pub d: FieldElement,
    pub e: FieldElement,
}

impl QuarticPoly {
    pub fn new(
        a: FieldElement,
        b: FieldElement,
        c: FieldElement,
        d: FieldElement,
        e: FieldElement,
    ) -> Self {
        Self { a, b, c, d, e }
    }

    pub fn zero() -> Self {
        Self {
            a: FieldElement::zero(),
            b: FieldElement::zero(),
            c: FieldElement::zero(),
            d: FieldElement::zero(),
            e: FieldElement::zero(),
        }
    }

    /// Evaluate at a point
    #[inline]
    pub fn eval(&self, x: FieldElement) -> FieldElement {
        (((self.a * x + self.b) * x + self.c) * x + self.d) * x + self.e
    }
}

impl Add for QuarticPoly {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self {
            a: self.a + rhs.a,
            b: self.b + rhs.b,
            c: self.c + rhs.c,
            d: self.d + rhs.d,
            e: self.e + rhs.e,
        }
    }
}

/// Multilinear extension polynomial
///
/// Represents a multilinear polynomial over n variables:
/// f(x_1, ..., x_n) where each variable appears with degree at most 1.
///
/// The evaluations are stored in lexicographic order over the Boolean hypercube.
#[derive(Clone, Debug, Default)]
pub struct MultilinearPoly {
    /// Number of variables
    pub num_vars: usize,
    /// Evaluations over the Boolean hypercube {0,1}^n
    pub evals: Vec<FieldElement>,
}

impl MultilinearPoly {
    /// Create a new multilinear polynomial from evaluations
    pub fn new(num_vars: usize, evals: Vec<FieldElement>) -> Self {
        assert_eq!(evals.len(), 1 << num_vars);
        Self { num_vars, evals }
    }

    /// Evaluate at a point in the extension field
    ///
    /// Uses an efficient streaming/folding evaluation:
    /// Repeatedly fold the evaluation table by binding one variable at a time.
    /// point[i] corresponds to bit i (LSB-first) of the evaluation index.
    /// This is O(n * 2^{n-1}) total multiplications instead of O(n * 2^n).
    pub fn eval(&self, point: &[FieldElement]) -> FieldElement {
        assert_eq!(point.len(), self.num_vars);
        if self.num_vars == 0 {
            return self.evals[0];
        }

        // Use in-place folding with stride-1 (even/odd) pairs
        let mut buf = self.evals.clone();
        let mut size = buf.len();

        for &r in point.iter() {
            let half = size >> 1;
            let one_minus_r = FieldElement::one() - r;
            for j in 0..half {
                buf[j] = buf[2 * j] * one_minus_r + buf[2 * j + 1] * r;
            }
            size = half;
        }

        buf[0]
    }

    /// Fix the first variable to a value and return a polynomial with n-1 variables
    pub fn fix_variable(&self, val: FieldElement) -> Self {
        if self.num_vars == 0 {
            return self.clone();
        }

        let half = self.evals.len() / 2;
        let mut new_evals = Vec::with_capacity(half);

        // f(val, x_2, ..., x_n) = (1-val) * f(0, x_2, ..., x_n) + val * f(1, x_2, ..., x_n)
        let one_minus_val = FieldElement::one() - val;
        for i in 0..half {
            new_evals.push(self.evals[i] * one_minus_val + self.evals[i + half] * val);
        }

        Self {
            num_vars: self.num_vars - 1,
            evals: new_evals,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_linear_poly() {
        let p = LinearPoly::new(FieldElement::new(2), FieldElement::new(3));
        // 2*5 + 3 = 13
        assert_eq!(p.eval(FieldElement::new(5)).real, 13);
    }

    #[test]
    fn test_quadratic_poly() {
        let p = QuadraticPoly::new(
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
        );
        // 1*4 + 2*2 + 3 = 4 + 4 + 3 = 11
        assert_eq!(p.eval(FieldElement::new(2)).real, 11);
    }

    #[test]
    fn test_linear_mul() {
        let p1 = LinearPoly::new(FieldElement::new(1), FieldElement::new(2)); // x + 2
        let p2 = LinearPoly::new(FieldElement::new(1), FieldElement::new(3)); // x + 3
        let q = p1 * p2; // x² + 5x + 6

        assert_eq!(q.a.real, 1);
        assert_eq!(q.b.real, 5);
        assert_eq!(q.c.real, 6);
    }

    #[test]
    fn test_multilinear_eval() {
        // f(x,y) = 1 - x - y + 2xy
        // Evals: f(0,0)=1, f(1,0)=0, f(0,1)=0, f(1,1)=1
        let evals = vec![
            FieldElement::new(1),
            FieldElement::new(0),
            FieldElement::new(0),
            FieldElement::new(1),
        ];
        let p = MultilinearPoly::new(2, evals);

        // f(0,0) = 1
        let r = p.eval(&[FieldElement::new(0), FieldElement::new(0)]);
        assert_eq!(r.real, 1);

        // f(1,1) = 1
        let r = p.eval(&[FieldElement::new(1), FieldElement::new(1)]);
        assert_eq!(r.real, 1);
    }
}
