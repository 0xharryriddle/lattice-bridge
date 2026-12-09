//! Small-field adapter for small-field proving (M10 WS-3).
//!
//! Provides parameterization over field sizes (61, 77, 91 bits) with digit
//! decomposition into base 2^32 and centered representation for range/norm
//! checking.
//!
//! ## Status
//!
//! **Constraint-structure placeholder.** The digit decomposition and centered
//! representation logic is defined but not wired into a full proof system
//! backend. Native SuperNeo-style small-field proving is deferred to post-M10.

use crate::capacity::LatticeParameters;

/// Parameter set for small-field arithmetic.
#[derive(Debug, Clone, Copy)]
pub struct SmallFieldParams {
    /// Field size in bits (61, 77, or 91)
    pub field_bits: u64,
    /// Decomposition base (typically 2^32)
    pub decomposition_base: u64,
    /// Number of digits after decomposition
    pub num_digits: usize,
}

impl Default for SmallFieldParams {
    fn default() -> Self {
        Self {
            field_bits: 61,
            decomposition_base: 1u64.rotate_left(32),
            num_digits: 3,
        }
    }
}

impl From<SmallFieldParams> for LatticeParameters {
    fn from(p: SmallFieldParams) -> Self {
        LatticeParameters {
            ring_degree_d: 4096,
            modulus_q_bits: p.field_bits as u32,
            decomposition_base: p.decomposition_base,
        }
    }
}

/// Decompose a field element into digits in base `decomposition_base`.
pub fn decompose_field_element(value: &[u8], _params: &SmallFieldParams) -> Vec<u64> {
    // Placeholder: convert bytes to u64 digits
    // Real implementation would perform non-adjacent form (NAF) digit
    // decomposition with centered representation.
    value
        .chunks(8)
        .map(|chunk| {
            let mut buf = [0u8; 8];
            let len = chunk.len().min(8);
            buf[..len].copy_from_slice(chunk);
            u64::from_le_bytes(buf)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_small_field_default_params() {
        let params = SmallFieldParams::default();
        assert_eq!(params.field_bits, 61);
        assert_eq!(params.num_digits, 3);
    }

    #[test]
    fn test_decompose_empty() {
        let params = SmallFieldParams::default();
        let result = decompose_field_element(&[], &params);
        assert!(result.is_empty());
    }

    #[test]
    fn test_small_field_params_to_lattice() {
        let params = SmallFieldParams::default();
        let lattice: LatticeParameters = params.into();
        assert_eq!(lattice.modulus_q_bits, 61);
        assert_eq!(lattice.ring_degree_d, 4096);
    }
}
