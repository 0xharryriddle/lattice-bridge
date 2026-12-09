//! Bit-level utilities for Keccak circuit construction.
//!
//! Represents bits as field elements in {0, 1}. Provides:
//! - Decomposition of integers to bit arrays
//! - Recomposition of bit arrays to integers
//! - Boolean constraint enforcement (b * (b - 1) = 0)
//! - Bitwise operations (XOR, NOT, AND) as arithmetic gates

use devirgo::FieldElement;

/// Number of bits in a u64
pub const BITS_PER_U64: usize = 64;

pub(super) fn is_bit(value: &FieldElement) -> bool {
    *value == FieldElement::new(0) || *value == FieldElement::new(1)
}

/// Evaluate the Boolean polynomial `b * (b - 1)`; zero means the element is a bit.
pub fn enforce_boolean(b: &FieldElement) -> FieldElement {
    // b * (b - 1) == 0 for b ∈ {0,1}
    // Returns the constraint value; zero means valid.
    let one = FieldElement::new(1);
    *b * (*b - one)
}

/// Decompose a u64 value into an array of 64 bit field elements.
///
/// Least significant bit first: bits[0] = bit 0 (1's place).
pub fn decompose_u64(value: u64) -> [FieldElement; BITS_PER_U64] {
    let mut bits = [FieldElement::new(0); BITS_PER_U64];
    for i in 0..BITS_PER_U64 {
        let bit = (value >> i) & 1;
        bits[i] = FieldElement::new(bit as u64);
    }
    bits
}

/// Recombine 64 bit field elements into a u64.
///
/// Assumes all bits are 0 or 1. Least significant bit first.
pub fn recompose_u64(bits: &[FieldElement; BITS_PER_U64]) -> u64 {
    let mut value: u64 = 0;
    for i in 0..BITS_PER_U64 {
        value |= (bits[i].real as u64) << i;
    }
    value
}

/// Decompose a byte array into bits (LSB-first within each byte).
pub fn decompose_bytes(bytes: &[u8]) -> Vec<FieldElement> {
    bytes
        .iter()
        .flat_map(|&b| (0..8).map(move |i| FieldElement::new(((b >> i) & 1) as u64)))
        .collect()
}

/// Recombine bits into bytes (LSB-first within each byte).
///
/// Panics if length is not a multiple of 8.
pub fn recompose_bytes(bits: &[FieldElement]) -> Vec<u8> {
    assert!(bits.len() % 8 == 0, "bit length must be multiple of 8");
    let mut bytes = Vec::with_capacity(bits.len() / 8);
    for chunk in bits.chunks_exact(8) {
        let mut b: u8 = 0;
        for (i, bit) in chunk.iter().enumerate() {
            b |= (bit.real as u8) << i;
        }
        bytes.push(b);
    }
    bytes
}

/// Convert a slice of bits to a single field element using binary encoding.
///
/// Bits are LSB-first. Result = Σ bits[i] * 2^i.
pub fn bits_to_field(bits: &[FieldElement]) -> FieldElement {
    let mut result = FieldElement::new(0);
    let mut power = FieldElement::new(1); // 2^0
    for bit in bits {
        result = result + (*bit * power);
        power = power + power; // multiply by 2
    }
    result
}

/// Convert a field element to its bit representation (LSB-first).
///
/// Returns exactly 64 bits.
pub fn field_to_bits(value: FieldElement) -> [FieldElement; BITS_PER_U64] {
    decompose_u64(value.real as u64)
}

/// Construct an XOR gate: result = a + b - 2*a*b.
///
/// Using arithmetic identity: a⊕b = a + b - 2ab
/// Build a single XOR gate using the native GateType::Xor.
/// XOR = a + b - 2*a*b
pub fn xor_gate(a: usize, b: usize) -> devirgo::Gate {
    devirgo::Gate::new(devirgo::GateType::Xor, a, b)
}

/// Sum Boolean residuals for diagnostics. A nonzero sum implies a non-bit input;
/// a zero sum is not a bitness check, since field residuals can cancel.
pub fn enforce_bit_vector(bits: &[FieldElement]) -> FieldElement {
    bits.iter().fold(FieldElement::new(0), |sum, b| sum + enforce_boolean(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decompose_recompose_u64() {
        let test_values = [0u64, 1, 2, 3, 0xFFFF_FFFF_FFFF_FFFF, 0x1234_5678_90AB_CDEF];
        for &val in &test_values {
            let bits = decompose_u64(val);
            assert_eq!(bits.len(), BITS_PER_U64);
            let recovered = recompose_u64(&bits);
            assert_eq!(recovered, val);
        }
    }

    #[test]
    fn test_decompose_recompose_bytes() {
        let data = b"Hello, Keccak!";
        let bits = decompose_bytes(data);
        assert_eq!(bits.len(), data.len() * 8);
        let recovered = recompose_bytes(&bits);
        assert_eq!(&recovered[..], data);
    }

    #[test]
    fn test_bits_to_field() {
        // 13 = 0b1101
        let bits = decompose_u64(13);
        let field_val = bits_to_field(&bits[0..8]);
        assert_eq!(field_val.real, 13u64);
    }

    #[test]
    fn test_enforce_boolean() {
        let zero = FieldElement::new(0);
        let one = FieldElement::new(1);
        assert_eq!(enforce_boolean(&zero).real, 0);
        assert_eq!(enforce_boolean(&one).real, 0);

        let two = FieldElement::new(2);
        assert_ne!(enforce_boolean(&two).real, 0);
    }
}

/// Convert a byte slice into a vector of field elements, one per bit (LSB-first).
pub fn field_from_bytes(bytes: &[u8]) -> Vec<FieldElement> {
    decompose_bytes(bytes)
}
