//! Ethereum Keccak-256 over LSB-first bit wires, with a 1088-bit rate and 512-bit capacity.
//! The builder takes raw bits; its public input is their canonical [`pad_message`]
//! encoding. The final layer contains the 256 digest bits, not a supplied digest.

pub mod bits;
mod circuit;
#[cfg(feature = "keccacheck")]
pub mod keccack;
mod lanes;
mod round;
pub mod sumcheck_lookup;

use devirgo::FieldElement;

pub use bits::{
    BITS_PER_U64, bits_to_field, decompose_u64, enforce_bit_vector, field_from_bytes,
    field_to_bits, xor_gate,
};
pub use circuit::{KeccakCircuit, KeccakConfig, keccak256_circuit};
#[cfg(feature = "keccacheck")]
pub use keccack::{KeccackConfig, keccack256_native};
pub use lanes::{LANE_COUNT, LANE_SIZE, STATE_SIZE, lane_index, rotate_left, rotate_right};
pub use round::{
    apply_chi_eval, apply_chi_row_circuit, apply_iota_inplace, apply_pi_eval, apply_rho_eval,
    apply_theta_eval, keccak_round_eval,
};

pub const KECCAK_RATE: usize = 1088;
pub const KECCAK_CAPACITY: usize = 512;
pub const KECCAK_OUTPUT_BITS: usize = 256;
pub const KECCAK_BLOCK_SIZE: usize = KECCAK_RATE;

fn padded_bit_len(raw_bit_len: usize) -> usize {
    (raw_bit_len + 2).div_ceil(KECCAK_RATE) * KECCAK_RATE
}

/// Encode raw LSB-first message bits with Ethereum Keccak's pad10*1 (not SHA-3's 0x06).
/// For byte strings this sets 0x01 in the first free byte and 0x80 in the last.
pub fn pad_message(bits: &[FieldElement]) -> Vec<FieldElement> {
    let len = padded_bit_len(bits.len());
    let mut padded = Vec::with_capacity(len);
    padded.extend_from_slice(bits);
    padded.push(FieldElement::new(1));
    padded.resize(len - 1, FieldElement::new(0));
    padded.push(FieldElement::new(1));
    padded
}

use crate::ir::KeccakWitness;
use serde::{Deserialize, Serialize};

/// Trace of a Keccak256 computation — cost-model data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeccakTrace {
    /// Number of distinct Keccak permutations (blocks) absorbed.
    pub invocations: usize,
    /// Total bytes absorbed into the sponge (after padding).
    pub absorbed_bytes: usize,
    /// Number of full Keccak-f[1600] permutations, each consisting of 24 rounds.
    pub permutation_count: usize,
}

impl KeccakWitness {
    /// Derive a `KeccakTrace` from this witness.
    pub fn trace(&self) -> KeccakTrace {
        let padded = padded_bit_len(self.message_bits.len());
        let blocks = padded / KECCAK_RATE;
        KeccakTrace {
            invocations: blocks,
            absorbed_bytes: padded / 8,
            permutation_count: blocks,
        }
    }

    /// Estimate the R1CS cost of bitsliced Keccak-256 using the conservative
    /// R1CS multiplier from the Pi_univ paper (~25,000 constraints per Keccak
    /// permutation). This is a stress baseline, not an optimized figure.
    pub fn raw_bitsliced_gate_estimate(&self) -> u64 {
        let trace = self.trace();
        trace.permutation_count as u64 * 25_000
    }
}

/// Profile selector for Keccak constraint accounting.
///
/// Two modes:
/// - `RawBitsliced`: conservative ~25K constraints/perm estimate (R1CS baseline)
/// - `KeccacheckCostModel`: projected savings from ePrint 2025/1764 via SNACK sum-check
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeccakProfile {
    RawBitsliced,
    KeccacheckCostModel,
}
