//! Keccak lane indexing and rotation helpers.
//!
//! Keccak state is a 5×5 grid of 64-bit lanes (1600 bits total).
//! This module provides index calculations and rotation primitives
//! for the Rho and Pi round steps.

use devirgo::FieldElement;

/// Number of rows in Keccak state
pub const LANE_COUNT: usize = 5;
/// Number of columns in Keccak state
pub const COL_COUNT: usize = 5;
/// Number of bits per lane
pub const LANE_SIZE: usize = 64;
/// Total state size in bits
pub const STATE_SIZE: usize = LANE_COUNT * COL_COUNT * LANE_SIZE;

/// Index into the 5×5 state grid.
///
/// `(x, y)` coordinates where:
/// - x ∈ [0,4] column index
/// - y ∈ [0,4] row index
/// Keccak serializes lanes at index `x + 5*y`, with `x` varying fastest.
#[inline]
pub fn lane_index(x: usize, y: usize) -> usize {
    debug_assert!(x < COL_COUNT && y < LANE_COUNT);
    x + COL_COUNT * y
}

/// Convert a flat state array to 5×5 grid indexing.
///
/// Returns a closure that maps (x,y) → state array index.
pub fn state_indexer(_state: &[FieldElement]) -> impl Fn(usize, usize) -> usize + '_ {
    move |x, y| {
        let idx = lane_index(x, y);
        // Each lane contains LANE_SIZE bits stored as field elements
        // Base offset for lane * LANE_SIZE + bit offset within lane
        idx * LANE_SIZE
    }
}

/// Rho rotation offsets indexed by column `x`, then row `y`.
///
/// Keccak uses predefined offsets ρ[x,y] for each lane.
pub const RHO_OFFSETS: [[usize; LANE_COUNT]; LANE_COUNT] = [
    [0, 36, 3, 41, 18],   // x=0, y=0..4
    [1, 44, 10, 45, 2],   // x=1
    [62, 6, 43, 15, 61],  // x=2
    [28, 55, 25, 21, 56], // x=3
    [27, 20, 39, 8, 14],  // x=4
];

/// Get the rho rotation offset for lane (x, y).
///
/// The offset is taken directly from the Keccak specification table
/// (no +1 adjustment). For lane (0, 0) the offset is 0 (identity).
#[inline]
pub fn rho_offset(x: usize, y: usize) -> usize {
    RHO_OFFSETS[x][y]
}

/// Left-rotate a 64-bit lane by `offset` bits.
///
/// Input and output are arrays of 64 field element bits, LSB first.
/// Rotation is on the 64-bit word (bit indices 0..64).
pub fn rotate_left(lane: &[FieldElement; LANE_SIZE], offset: usize) -> [FieldElement; LANE_SIZE] {
    let offset = offset % LANE_SIZE;
    std::array::from_fn(|z| lane[(z + LANE_SIZE - offset) % LANE_SIZE])
}

/// Right-rotate a 64-bit lane by `offset` bits.
pub fn rotate_right(lane: &[FieldElement; LANE_SIZE], offset: usize) -> [FieldElement; LANE_SIZE] {
    let offset = offset % LANE_SIZE;
    std::array::from_fn(|z| lane[(z + offset) % LANE_SIZE])
}

/// Destination lane of Pi: `(x, y)` is sent to `(y, (2*x + 3*y) mod 5)`.
#[inline]
pub fn pi_lane_index(x: usize, y: usize) -> usize {
    lane_index(y, (2 * x + 3 * y) % LANE_COUNT)
}

/// Apply the Chi non-linear transformation to a row (5 lanes).
///
/// Chi: A'[x,y] = A[x,y] XOR ((A[x+1,y] XOR 1) AND A[x+2,y])
/// where indices are taken mod 5.
///
/// Input: row of 5 lanes × bit arrays; Output: transformed row.
pub fn apply_chi_row(
    lane0: &[FieldElement; LANE_SIZE],
    lane1: &[FieldElement; LANE_SIZE],
    lane2: &[FieldElement; LANE_SIZE],
    _lane3: &[FieldElement; LANE_SIZE],
    _lane4: &[FieldElement; LANE_SIZE],
) -> [FieldElement; LANE_SIZE] {
    // Chi: out_i = a_i XOR ((NOT b_i) AND c_i)
    // For field elements in {0,1}: out = a + c - b*c - 2*a*(c - b*c)
    let mut out = [FieldElement::new(0); LANE_SIZE];
    for i in 0..LANE_SIZE {
        let a = lane0[i];
        let b = lane1[i];
        let c = lane2[i];
        let bc = b * c; // b*c
        let not_b_and_c = c - bc; // c - b*c = (NOT b) ∧ c
        let a_and_not_b_and_c = a * not_b_and_c; // a * (c - b*c)
        let xor_result = a + not_b_and_c - a_and_not_b_and_c - a_and_not_b_and_c;
        // ^^^ a + (c - bc) - a*(c - bc) - a*(c - bc)
        //   = a + c - bc - 2*a*(c - bc)
        out[i] = xor_result;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keccak::bits::{decompose_u64, recompose_u64};

    #[test]
    fn test_lane_index() {
        assert_eq!(lane_index(0, 0), 0);
        assert_eq!(lane_index(1, 0), 1);
        assert_eq!(lane_index(0, 1), 5);
        assert_eq!(lane_index(2, 3), 2 + 5 * 3); // 17
    }

    #[test]
    fn test_rho_offset_bounds() {
        for x in 0..LANE_COUNT {
            for y in 0..LANE_COUNT {
                let offset = rho_offset(x, y);
                assert!(
                    offset < LANE_SIZE,
                    "offset {} out of bounds at ({},{})",
                    offset,
                    x,
                    y
                );
            }
        }
    }

    #[test]
    fn bit_lane_rotations_match_u64() {
        let word = 0x0123_4567_89ab_cdefu64;
        let bits = decompose_u64(word);
        for offset in [0, 1, 8, 63, 64, 65, 137] {
            assert_eq!(recompose_u64(&rotate_left(&bits, offset)), word.rotate_left(offset as u32));
            assert_eq!(recompose_u64(&rotate_right(&bits, offset)), word.rotate_right(offset as u32));
        }
    }

    #[test]
    fn test_pi_permutation() {
        // Pi: (0,0) → (0,0) because: new_x=0, new_y=(2*0+3*0)%5=0 → (0,0)
        assert_eq!(pi_lane_index(0, 0), lane_index(0, 0));
        // (1,2) → (2, (2*1+3*2)%5 = (2+6)%5 = 3) → (2,3)
        assert_eq!(pi_lane_index(1, 2), lane_index(2, 3));
    }
}
