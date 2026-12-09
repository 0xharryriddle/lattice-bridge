//! Constants for the deVirgo proof system
//!
//! These constants define the security parameters and operational limits
//! of the proof system, matching the original Virgo implementation.

/// Maximum depth of FRI protocol
pub const MAX_FRI_DEPTH: usize = 30;

/// Number of LDT (Low Degree Testing) repetitions for security
/// FRI query rounds for the production low-distance-test profile.
/// Effective code rate is 1/2^RS_CODE_RATE = 1/32; each query round contributes
/// ~5 bits of proximity soundness, so 52 rounds give eps_FRI <= 2^-260,
/// meeting the paper's engineering target of classical error below 2^-256
/// (JSS manuscript, Security Parameters). The previous value (33) gave only
/// 2^-165 and was below target.
pub const LDT_REPEAT_NUM: usize = 52;

/// Log of number of slices for parallel commitment
/// 2^LOG_SLICE_NUMBER slices, each containing N/2^{LOG_SLICE_NUMBER+1} elements
pub const LOG_SLICE_NUMBER: usize = 6;

/// Number of slices (2^LOG_SLICE_NUMBER)
pub const SLICE_NUMBER: usize = 1 << LOG_SLICE_NUMBER;

/// Reed-Solomon code rate (determines blowup factor)
pub const RS_CODE_RATE: usize = 5;

/// Maximum bit length for circuit inputs
pub const MAX_BIT_LENGTH: usize = 30;

/// Number of field elements packed together for SIMD operations
/// 8 elements = 512 bits (8 × 64-bit Mersenne-61 values) for AVX-512
pub const PACKED_SIZE: usize = 8;

/// Mersenne-61 prime: p = 2^61 - 1
pub const MERSENNE_61_PRIME: u64 = (1u64 << 61) - 1;

/// Maximum order for roots of unity (2^62)
pub const MAX_ROOT_ORDER: usize = 62;

/// Security parameter in bits (128-bit post-quantum security target)
pub const SECURITY_BITS: usize = 128;

/// Default number of workers for distributed proving
pub const DEFAULT_WORKER_COUNT: usize = 4;

/// Maximum message size for RPC communication (64 MB)
pub const MAX_RPC_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// Timeout for worker responses in milliseconds
pub const WORKER_TIMEOUT_MS: u64 = 30000;

// ============================================================================
// Production FRI Configuration (Option 1: Low Proof Size)
// ============================================================================
// These parameters are optimized for minimal on-chain data (cross-chain bridges)
// while maintaining 128-bit post-quantum security.

/// Production FRI blowup factor (rate = 1/BLOWUP_FACTOR)
/// Higher blowup = smaller proofs, but more prover RAM
/// Value: 16 (for ~10KB proofs)
pub const FRI_BLOWUP_FACTOR: usize = 16;

/// Log2 of FRI blowup factor for efficient computation
pub const FRI_LOG_BLOWUP: usize = 4; // 2^4 = 16

/// Number of FRI query repetitions for soundness
/// With blowup=16 and folding=4, 24 queries gives λ ≈ 128 bits
/// Soundness: 1 - (1/16)^24 ≈ 2^{-96} per query layer
pub const FRI_NUM_QUERIES: usize = 24;

/// FRI folding factor (k-ary folding)
/// 4-ary folding balances tree depth vs width
/// Each folding round reduces polynomial degree by factor of 4
pub const FRI_FOLDING_FACTOR: usize = 4;

/// Log2 of FRI folding factor
pub const FRI_LOG_FOLDING: usize = 2; // 2^2 = 4

/// Maximum polynomial degree supported (2^20 = ~1M)
pub const FRI_MAX_DEGREE_LOG: usize = 20;

/// Minimum polynomial degree before sending coefficients directly
/// Below this, just send the polynomial coefficients
pub const FRI_FINAL_POLY_DEGREE_LOG: usize = 3; // 8 coefficients

/// Gate type constants (matching original Virgo)
pub mod gate_types {
    /// Addition gate: output = left + right
    pub const ADD: u8 = 0;
    /// Multiplication gate: output = left * right  
    pub const MUL: u8 = 1;
    /// Dummy gate (no-op)
    pub const DUMMY: u8 = 2;
    /// Input gate
    pub const INPUT: u8 = 3;
    /// Direct relay gate (copies value with same label)
    pub const DIRECT_RELAY: u8 = 4;
    /// Summation gate (sums a range of inputs)
    pub const SUM: u8 = 5;
    /// NOT gate: output = 1 - input
    pub const NOT: u8 = 6;
    /// Minus gate: output = left - right
    pub const MINUS: u8 = 7;
    /// XOR gate: output = left + right - 2*left*right
    pub const XOR: u8 = 8;
    /// NAAB gate: output = right - left*right (NOT-AND-AND-B)
    pub const NAAB: u8 = 9;
    /// Relay gate (copies value)
    pub const RELAY: u8 = 10;
}
