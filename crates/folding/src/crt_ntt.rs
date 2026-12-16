//! Arithmetic in `(Z/(Q1*Q2))[X]/(X^d + 1)`, for power-of-two `d <= 4096`.
//!
//! Q1 and Q2 are the P128 primes. Both are congruent to 33 modulo 64 and have
//! order 256 modulo 8192, so `X^4096 + 1` splits modulo each into 16
//! irreducible factors of degree 256. This partial splitting makes differences
//! of short folding challenges invertible (Lyubashevsky-Seiler), but it rules
//! out a complete negacyclic NTT modulo Q1 or Q2. [`mul_crt_ntt`] therefore
//! computes the product exactly over the integers, from centred
//! representatives, by negacyclic NTTs modulo up to five auxiliary 64-bit
//! primes congruent to 1 modulo 8192, Garner reconstruction, and a final
//! reduction modulo `Q1*Q2`. The number of auxiliary primes follows from the
//! operand norms: one for ternary operands, three for a full operand times
//! balanced base-2^16 digits, five for two full operands.
//!
//! Coefficients are canonical integers in `[0, Q1*Q2)`. This standalone
//! kernel and the four-digit integer codec are not a folding proof, a range
//! proof, or an enabled bridge profile. The arithmetic is not designed to be
//! constant-time.

use std::fmt;

use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

/// First P128 prime, `2^64 - 95`; congruent to 33 modulo 64.
pub const Q1: u128 = 18_446_744_073_709_551_521;
/// Second P128 prime, `2^64 - 2463`; congruent to 33 modulo 64.
pub const Q2: u128 = 18_446_744_073_709_549_153;
/// The coefficient modulus itself.
pub const MODULUS: u128 = Q1 * Q2;
/// Largest degree supported by the auxiliary negacyclic transforms.
pub const MAX_DEGREE: usize = 4096;
/// Exact Hamming weight of P128 ternary folding challenges (`|C| = C(4096, 33) * 2^33 ~ 2^306.11`).
pub const CHALLENGE_WEIGHT: usize = 33;
/// Domain separator for the SHAKE256 folding-challenge sampler.
const CHALLENGE_DOMAIN: &[u8] = b"LatticeBridge-P128-Challenge-v1";
/// Auxiliary primes below `2^64`, each congruent to 1 modulo `2 * MAX_DEGREE`.
/// They are used only to compute integer products exactly; their product
/// exceeds `2^319 > 2 * MAX_DEGREE * (MODULUS / 2)^2`.
pub const NTT_PRIMES: [u64; 5] = [
    18_446_744_073_709_436_929,
    18_446_744_073_709_314_049,
    18_446_744_073_709_305_857,
    18_446_744_073_709_264_897,
    18_446_744_073_708_797_953,
];
/// `g^((p - 1)/8192) mod p` for a small `g`: primitive 8192-th roots of unity.
const NTT_ROOTS: [u64; 5] = [
    5_975_861_664_659_593_359,
    5_129_056_663_318_589_468,
    16_683_066_894_333_136_922,
    629_197_918_744_413_966,
    12_901_908_067_621_459_464,
];
// Every auxiliary prime exceeds 2^63, so k primes cover 63k bits.
const BITS_PER_PRIME: u32 = 63;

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

const fn add_mod64(a: u64, b: u64, p: u64) -> u64 {
    add_mod(a as u128, b as u128, p as u128) as u64
}

const fn sub_mod64(a: u64, b: u64, p: u64) -> u64 {
    sub_mod(a as u128, b as u128, p as u128) as u64
}

const fn mul_mod64(a: u64, b: u64, p: u64) -> u64 {
    ((a as u128 * b as u128) % p as u128) as u64
}

const fn pow_mod64(mut base: u64, mut exponent: u64, p: u64) -> u64 {
    let mut result = 1 % p;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = mul_mod64(result, base, p);
        }
        base = mul_mod64(base, base, p);
        exponent >>= 1;
    }
    result
}

/// Canonical CRT components modulo Q1 and Q2. Both fit in `u64`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Residues {
    r1: u128,
    r2: u128,
}

impl Residues {
    /// Splits a coefficient; rejects aliases rather than reducing an incoming representation.
    pub fn from_canonical(value: u128) -> Option<Self> {
        (value < MODULUS).then(|| Self {
            r1: value % Q1,
            r2: value % Q2,
        })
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
}

const Q2_INV_MOD_Q1: u128 = 7_236_919_444_457_843_481;

// Order of q modulo 8192, the multiplicative order that fixes the factor degree.
#[allow(dead_code)]
const fn order_mod_8192(q: u128) -> u32 {
    let base = q % 8192;
    let mut x = base;
    let mut order = 1;
    while x != 1 {
        x = x * base % 8192;
        order += 1;
    }
    order
}

const _: () = {
    assert!((Q2 % Q1) * Q2_INV_MOD_Q1 % Q1 == 1);
    // Partial splitting: 16 = 4096/256 irreducible factors of degree 256.
    assert!(Q1 % 64 == 33 && Q2 % 64 == 33);
    assert!(order_mod_8192(Q1) == 256 && order_mod_8192(Q2) == 256);
    assert!(Q1 < 1 << 64 && Q2 < 1 << 64);
    let mut i = 0;
    while i < NTT_PRIMES.len() {
        let p = NTT_PRIMES[i];
        assert!(p % (2 * MAX_DEGREE as u64) == 1 && p > 1 << 63);
        // A power-of-two order is exact iff the half-order power is -1.
        assert!(pow_mod64(NTT_ROOTS[i], MAX_DEGREE as u64, p) == p - 1);
        i += 1;
    }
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

// Absolute value of the centred representative in (-MODULUS/2, MODULUS/2].
fn centred_magnitude(c: u128) -> u128 {
    if c <= MODULUS / 2 {
        c
    } else {
        MODULUS - c
    }
}

fn centred_bits(v: &[u128]) -> u32 {
    v.iter()
        .map(|&c| u128::BITS - centred_magnitude(c).leading_zeros())
        .max()
        .unwrap_or(0)
}

/// Number of auxiliary primes whose product exceeds twice the largest
/// possible integer coefficient `n * max|a_i| * max|b_j|`.
fn primes_needed(n: usize, a: &[u128], b: &[u128]) -> usize {
    let bound_bits = n.trailing_zeros() + centred_bits(a) + centred_bits(b) + 1;
    let k = bound_bits.div_ceil(BITS_PER_PRIME).max(1) as usize;
    debug_assert!(k <= NTT_PRIMES.len());
    k.min(NTT_PRIMES.len())
}

// Radix-2 cyclic NTT with root psi^2 modulo p. The table contains psi^j, so a
// butterfly at width 2h takes its j-th twiddle at index j*n/h.
fn ntt(values: &mut [u64], powers: &[u64], p: u64) {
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
                let (u, v) = (*x, mul_mod64(*y, w, p));
                *x = add_mod64(u, v, p);
                *y = sub_mod64(u, v, p);
            }
        }
        half *= 2;
    }
}

// Residue modulo p of the centred representative of a canonical coefficient.
fn centred_residue(c: u128, p: u64) -> u64 {
    let r = (c % p as u128) as u64;
    if c <= MODULUS / 2 {
        r
    } else {
        sub_mod64(r, (MODULUS % p as u128) as u64, p)
    }
}

// Exact negacyclic product of the centred operands, reduced modulo one auxiliary prime.
fn negacyclic_mod_prime(a: &[u128], b: &[u128], prime: usize) -> Vec<u64> {
    let (p, root) = (NTT_PRIMES[prime], NTT_ROOTS[prime]);
    let n = a.len();
    let psi = pow_mod64(root, (MAX_DEGREE / n) as u64, p);
    let mut powers = Vec::with_capacity(n);
    powers.push(1);
    for i in 1..n {
        powers.push(mul_mod64(powers[i - 1], psi, p));
    }
    let twist = |v: &[u128]| -> Vec<u64> {
        v.iter()
            .zip(&powers)
            .map(|(&c, &w)| mul_mod64(centred_residue(c, p), w, p))
            .collect()
    };
    let mut left = twist(a);
    let mut right = twist(b);
    ntt(&mut left, &powers, p);
    ntt(&mut right, &powers, p);
    for (x, y) in left.iter_mut().zip(right) {
        *x = mul_mod64(*x, y, p);
    }

    // Reuse the twist table: psi^(-i) = -psi^(n-i) for 0 < i < n.
    powers[1..].reverse();
    for w in &mut powers[1..] {
        *w = p - *w;
    }
    ntt(&mut left, &powers, p);
    // n divides p - 1, so -((p - 1)/n) is the inverse of n modulo p.
    let inv_n = p - (p - 1) / n as u64;
    left.iter()
        .zip(&powers)
        .map(|(&c, &w)| mul_mod64(mul_mod64(c, w, p), inv_n, p))
        .collect()
}

/// Mixed-radix (Garner) reconstruction over the first `k` auxiliary primes.
struct Garner {
    k: usize,
    // inverse[i][j] = NTT_PRIMES[j]^(-1) mod NTT_PRIMES[i], for j < i.
    inverse: [[u64; 5]; 5],
    // Mixed-radix digits of (P - 1)/2, P the product of the k primes.
    half: [u64; 5],
    // P mod MODULUS.
    product_mod_q: u128,
}

impl Garner {
    fn new(k: usize) -> Self {
        let mut inverse = [[0; 5]; 5];
        for i in 0..k {
            let p = NTT_PRIMES[i];
            for j in 0..i {
                inverse[i][j] = pow_mod64(NTT_PRIMES[j] % p, p - 2, p);
            }
        }
        let mut garner = Self {
            k,
            inverse,
            half: [0; 5],
            product_mod_q: 1,
        };
        // P is odd and P = 0 mod p_i, so (P - 1)/2 = (p_i - 1)/2 mod p_i.
        let mut half_residues = [0; 5];
        for (r, &p) in half_residues.iter_mut().zip(&NTT_PRIMES).take(k) {
            *r = (p - 1) / 2;
            garner.product_mod_q = mul_coefficient(garner.product_mod_q, p as u128);
        }
        garner.half = garner.digits(&half_residues);
        garner
    }

    fn digits(&self, residues: &[u64; 5]) -> [u64; 5] {
        let mut v = [0; 5];
        for i in 0..self.k {
            let p = NTT_PRIMES[i];
            let mut x = residues[i];
            for j in 0..i {
                x = mul_mod64(sub_mod64(x, v[j] % p, p), self.inverse[i][j], p);
            }
            v[i] = x;
        }
        v
    }

    /// The integer with these residues in `(-P/2, P/2]`, reduced modulo `MODULUS`.
    fn to_coefficient(&self, residues: &[u64; 5]) -> u128 {
        let v = self.digits(residues);
        let k = self.k;
        // V = v0 + p0*(v1 + p1*(v2 + ...)); V > (P - 1)/2 means a negative integer.
        let negative = v[..k].iter().rev().cmp(self.half[..k].iter().rev()).is_gt();
        let mut acc = v[k - 1] as u128;
        for i in (0..k - 1).rev() {
            acc = add_mod(mul_coefficient(acc, NTT_PRIMES[i] as u128), v[i] as u128, MODULUS);
        }
        if negative {
            sub_mod(acc, self.product_mod_q, MODULUS)
        } else {
            acc
        }
    }
}

/// Number of auxiliary NTT primes required by [`mul_crt_ntt`] for the given canonical operands.
///
/// Returns 1 for ternary × ternary, 3 for full × balanced base-2^16 digits (`A * u`),
/// and 5 for full × full at degree 4096.
pub fn auxiliary_prime_count(a: &[u128], b: &[u128]) -> Result<usize, RingError> {
    let n = degree(a, b)?;
    Ok(primes_needed(n, a, b))
}

/// Negacyclic multiplication modulo `Q1*Q2`: an exact integer product of the
/// centred operands by auxiliary-prime NTTs, then reduction modulo `Q1*Q2`.
///
/// Returns [`RingError`] for a degree mismatch, unsupported degree, or noncanonical input.
pub fn mul_crt_ntt(a: &[u128], b: &[u128]) -> Result<Vec<u128>, RingError> {
    let n = degree(a, b)?;
    let k = primes_needed(n, a, b);
    let columns: Vec<Vec<u64>> = (0..k).map(|i| negacyclic_mod_prime(a, b, i)).collect();
    let garner = Garner::new(k);
    Ok((0..n)
        .map(|c| {
            let mut residues = [0; 5];
            for (r, column) in residues.iter_mut().zip(&columns) {
                *r = column[c];
            }
            garner.to_coefficient(&residues)
        })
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

/// Samples a signed ternary polynomial in `{-1, 0, +1}^degree` with exact Hamming weight `weight`
/// using unbiased partial Fisher-Yates selection and sign bits drawn from SHAKE256.
///
/// Returns `None` if `degree` is not a power of two in `1..=MAX_DEGREE` or `weight > degree`.
/// Because `degree <= 4096`, each rejection-sampled `u16` selects uniformly from `0..(degree - i)`
/// with zero modulo bias, giving the exact uniform distribution over all `C(degree, weight) * 2^weight`
/// ternary challenges.
pub fn sample_ternary_challenge_signed(
    transcript_seed: &[u8],
    degree: usize,
    weight: usize,
) -> Option<Vec<i8>> {
    if !degree.is_power_of_two() || degree > MAX_DEGREE || weight > degree {
        return None;
    }
    let mut hasher = Shake256::default();
    hasher.update(CHALLENGE_DOMAIN);
    hasher.update(&(degree as u64).to_le_bytes());
    hasher.update(&(weight as u64).to_le_bytes());
    hasher.update(&(transcript_seed.len() as u64).to_le_bytes());
    hasher.update(transcript_seed);
    let mut reader = hasher.finalize_xof();

    let mut indices: Vec<usize> = (0..degree).collect();
    for i in 0..weight {
        let rem = (degree - i) as u32;
        let span = u16::MAX as u32 + 1;
        let limit = span - (span % rem);
        let offset = loop {
            let mut buf = [0u8; 2];
            reader.read(&mut buf);
            let sample = u16::from_le_bytes(buf) as u32;
            if sample < limit {
                break (sample % rem) as usize;
            }
        };
        indices.swap(i, i + offset);
    }

    let mut sign_bytes = vec![0u8; weight.div_ceil(8)];
    reader.read(&mut sign_bytes);

    let mut out = vec![0i8; degree];
    for i in 0..weight {
        let bit = (sign_bytes[i / 8] >> (i % 8)) & 1;
        out[indices[i]] = if bit == 0 { 1 } else { -1 };
    }
    Some(out)
}

/// Converts signed ternary coefficients in `{-1, 0, +1}` into canonical residues in `[0, MODULUS)`.
/// Returns `None` if any coefficient lies outside `{-1, 0, +1}`.
pub fn challenge_to_canonical(signed: &[i8]) -> Option<Vec<u128>> {
    signed
        .iter()
        .map(|&c| match c {
            -1 => Some(MODULUS - 1),
            0 => Some(0),
            1 => Some(1),
            _ => None,
        })
        .collect()
}

/// Samples a P128 folding challenge at degree `MAX_DEGREE` (4096) with exact weight
/// `CHALLENGE_WEIGHT` (33) in `{0, 1, MODULUS - 1}` from SHAKE256.
pub fn sample_folding_challenge(transcript_seed: &[u8]) -> Vec<u128> {
    let signed = sample_ternary_challenge_signed(transcript_seed, MAX_DEGREE, CHALLENGE_WEIGHT)
        .expect("MAX_DEGREE and CHALLENGE_WEIGHT are valid");
    challenge_to_canonical(&signed).expect("ternary sampler emits only -1, 0, +1")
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
        for (a, b) in [(0, Q2 - 1), (Q1 - 1, 0), (1, 1 << 63)] {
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
            170_141_183_460_469_208_184_418_493_625_641_582_336_u128,
            170_141_183_460_469_253_609_525_775_135_411_973_055,
            45_388_213_793_362_351_518_508,
            170_141_183_460_469_164_373_401_318_565_462_331_885,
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
        let a: Vec<_> = (0..256u128)
            .map(|i| MODULUS - 1 - (i << 96) - i * i)
            .collect();
        let b: Vec<_> = (0..256u128).map(|i| (i + 1) * Q2 + i * i * i).collect();
        // Balanced digits below 2^15 in magnitude, and ternary challenges.
        let digits: Vec<_> = (0..256u128)
            .map(|i| (i * 7919 % 65_536 + MODULUS - 32_768) % MODULUS)
            .collect();
        let ternary: Vec<_> = (0..256u128)
            .map(|i| [0, 1, MODULUS - 1][(i * i % 3) as usize])
            .collect();
        for n in [1, 2, 4, 8, 16, 32, 64, 256] {
            for (x, y) in [(&a, &b), (&a, &digits), (&ternary, &digits), (&ternary, &a)] {
                assert_eq!(
                    mul_crt_ntt(&x[..n], &y[..n]).unwrap(),
                    mul_schoolbook(&x[..n], &y[..n]).unwrap(),
                    "degree {n}"
                );
            }
        }
    }

    #[test]
    fn prime_count_follows_operand_norms() {
        let full = vec![MODULUS / 2; MAX_DEGREE];
        let digits = vec![MODULUS - 32_768; MAX_DEGREE];
        let ternary = vec![MODULUS - 1; MAX_DEGREE];
        assert_eq!(primes_needed(MAX_DEGREE, &ternary, &ternary), 1);
        assert_eq!(primes_needed(MAX_DEGREE, &full, &digits), 3);
        assert_eq!(primes_needed(MAX_DEGREE, &full, &full), 5);
    }

    #[test]
    fn degree_4096_worst_case_matches_closed_form() {
        // Every coefficient (MODULUS - 1)/2: coefficient j of the negacyclic
        // square is (2j + 2 - n) * c^2, which needs all five primes.
        let c = (MODULUS - 1) / 2;
        let n = MAX_DEGREE;
        let square = mul_coefficient(c, c);
        let result = mul_crt_ntt(&vec![c; n], &vec![c; n]).unwrap();
        for (j, &value) in result.iter().enumerate() {
            let factor = 2 * j as i128 + 2 - n as i128;
            let magnitude = mul_coefficient(factor.unsigned_abs(), square);
            let expected = if factor < 0 {
                sub_mod(0, magnitude, MODULUS)
            } else {
                magnitude
            };
            assert_eq!(value, expected, "coefficient {j}");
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

    #[test]
    fn folding_challenge_has_exact_weight_33_and_valid_ternary_values() {
        let mut total_pos = 0usize;
        let mut total_neg = 0usize;
        for seed in 0u64..16 {
            let signed =
                sample_ternary_challenge_signed(&seed.to_le_bytes(), MAX_DEGREE, CHALLENGE_WEIGHT)
                    .unwrap();
            assert_eq!(signed.len(), MAX_DEGREE);
            let pos = signed.iter().filter(|&&c| c == 1).count();
            let neg = signed.iter().filter(|&&c| c == -1).count();
            let zero = signed.iter().filter(|&&c| c == 0).count();
            assert_eq!(pos + neg, CHALLENGE_WEIGHT);
            assert_eq!(zero, MAX_DEGREE - CHALLENGE_WEIGHT);
            total_pos += pos;
            total_neg += neg;

            let canonical = sample_folding_challenge(&seed.to_le_bytes());
            assert_eq!(canonical, challenge_to_canonical(&signed).unwrap());
            assert!(canonical
                .iter()
                .all(|&c| c == 0 || c == 1 || c == MODULUS - 1));
        }
        assert!(total_pos > 0 && total_neg > 0);
        assert_eq!(
            sample_folding_challenge(b"same-seed"),
            sample_folding_challenge(b"same-seed")
        );
        assert_ne!(
            sample_folding_challenge(b"seed-a"),
            sample_folding_challenge(b"seed-b")
        );
    }

    #[test]
    fn folding_challenge_differences_satisfy_ls_bounds_and_one_prime_product() {
        let s1 = sample_ternary_challenge_signed(b"round-1", MAX_DEGREE, CHALLENGE_WEIGHT).unwrap();
        let s2 = sample_ternary_challenge_signed(b"round-2", MAX_DEGREE, CHALLENGE_WEIGHT).unwrap();
        assert_ne!(s1, s2);

        // Differences of weight-33 ternary challenges have l_inf <= 2 (< LS bound 4.0)
        // and l_1 <= 66, ensuring invertibility in R_q under partial splitting.
        let l_inf = s1
            .iter()
            .zip(&s2)
            .map(|(&a, &b)| (i16::from(a) - i16::from(b)).abs())
            .max()
            .unwrap();
        let l_1: i32 = s1
            .iter()
            .zip(&s2)
            .map(|(&a, &b)| i32::from((i16::from(a) - i16::from(b)).abs()))
            .sum();
        assert!(l_inf >= 1 && l_inf <= 2);
        assert!(l_1 <= 2 * CHALLENGE_WEIGHT as i32);

        let c1 = challenge_to_canonical(&s1).unwrap();
        let c2 = challenge_to_canonical(&s2).unwrap();
        assert_eq!(auxiliary_prime_count(&c1, &c2).unwrap(), 1);

        // Verify degree-4096 NTT product against exact sparse negacyclic convolution.
        let nz1: Vec<(usize, i32)> = s1
            .iter()
            .enumerate()
            .filter_map(|(i, &v)| (v != 0).then_some((i, i32::from(v))))
            .collect();
        let nz2: Vec<(usize, i32)> = s2
            .iter()
            .enumerate()
            .filter_map(|(i, &v)| (v != 0).then_some((i, i32::from(v))))
            .collect();
        let mut sparse = vec![0i32; MAX_DEGREE];
        for &(i, vi) in &nz1 {
            for &(j, vj) in &nz2 {
                let sum = i + j;
                if sum < MAX_DEGREE {
                    sparse[sum] += vi * vj;
                } else {
                    sparse[sum - MAX_DEGREE] -= vi * vj;
                }
            }
        }
        let expected: Vec<u128> = sparse
            .into_iter()
            .map(|v| {
                if v >= 0 {
                    v as u128
                } else {
                    MODULUS - (-v) as u128
                }
            })
            .collect();
        assert_eq!(mul_crt_ntt(&c1, &c2).unwrap(), expected);
    }

    #[test]
    fn ternary_challenge_sampler_rejects_invalid_shapes() {
        assert_eq!(sample_ternary_challenge_signed(b"x", 0, 0), None);
        assert_eq!(sample_ternary_challenge_signed(b"x", 3, 1), None);
        assert_eq!(sample_ternary_challenge_signed(b"x", MAX_DEGREE * 2, 1), None);
        assert_eq!(sample_ternary_challenge_signed(b"x", 16, 17), None);
        assert_eq!(challenge_to_canonical(&[0, 2, -1]), None);
        assert_eq!(challenge_to_canonical(&[-2]), None);
        // Edge case: full weight == degree has every coordinate in {-1, +1}.
        let full = sample_ternary_challenge_signed(b"full", 16, 16).unwrap();
        assert!(full.iter().all(|&c| c == 1 || c == -1));
        // Edge case: weight == 0 is the zero polynomial.
        let zero = sample_ternary_challenge_signed(b"zero", 16, 0).unwrap();
        assert!(zero.iter().all(|&c| c == 0));
    }
}
