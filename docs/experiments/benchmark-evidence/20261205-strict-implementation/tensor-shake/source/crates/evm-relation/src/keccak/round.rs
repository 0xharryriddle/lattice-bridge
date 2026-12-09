//! Concrete bit-level round evaluation and a two-layer Chi lane gadget.
//! The digest circuit emits its own fused Theta/Rho/Pi and Chi/Iota layers.

use crate::keccak::decompose_u64;
use crate::keccak::lanes::{LANE_COUNT, LANE_SIZE, STATE_SIZE, lane_index, pi_lane_index, rho_offset};
use crate::keccak::rotate_left;
use devirgo::FieldElement;

/// Iota round constants (Keccak-f[1600]) — 24 rounds, each a 64-bit word.
///
/// Source: FIPS-202 / Keccak reference.
pub const IOTA_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Get the iota round constant for a given round (0-indexed) as a u64.
pub fn iota_rc(round: usize) -> u64 {
    IOTA_RC[round % 24]
}

/// XOR of two field elements assuming they represent bits {0,1}.
/// XOR(a,b) = a + b - 2ab over the field.
#[inline]
fn xor_field(a: FieldElement, b: FieldElement) -> FieldElement {
    let two = FieldElement::new(2);
    a + b - two * a * b
}

/// NOT of a bit: 1 - a
#[inline]
fn not_field(a: FieldElement) -> FieldElement {
    FieldElement::new(1) - a
}

/// XOR two 64-bit lanes (represented as bit arrays), bitwise.
#[inline]
fn xor_lane(
    a: &[FieldElement; LANE_SIZE],
    b: &[FieldElement; LANE_SIZE],
) -> [FieldElement; LANE_SIZE] {
    let mut out = [FieldElement::new(0); LANE_SIZE];
    for i in 0..LANE_SIZE {
        out[i] = xor_field(a[i], b[i]);
    }
    out
}

/// Apply Theta step (concrete evaluation).
///
/// C[x] = ⊕_{y=0..4} A[x,y]  (column-wise XOR across rows)
/// D[x] = C[x-1] ⊕ rot(C[x+1], 1)
/// A'[x,y] = A[x,y] ⊕ D[x]
///
/// Returns new state array.
pub fn apply_theta_eval(state: &[FieldElement; STATE_SIZE]) -> [FieldElement; STATE_SIZE] {
    // Extract lanes
    let mut c = [[FieldElement::new(0); LANE_SIZE]; LANE_COUNT];
    for x in 0..LANE_COUNT {
        // XOR across y
        let mut acc = [FieldElement::new(0); LANE_SIZE];
        for y in 0..LANE_COUNT {
            let idx = lane_index(x, y);
            let lane = &state[idx * LANE_SIZE..(idx + 1) * LANE_SIZE];
            // Convert slice to array ref
            let lane_arr: &[FieldElement; LANE_SIZE] = lane.try_into().unwrap();
            if y == 0 {
                acc = *lane_arr;
            } else {
                acc = xor_lane(&acc, lane_arr);
            }
        }
        c[x] = acc;
    }

    // Compute D[x] = C[x-1] ⊕ rot(C[x+1], 1)
    let mut d = [[FieldElement::new(0); LANE_SIZE]; LANE_COUNT];
    for x in 0..LANE_COUNT {
        let x_minus = (x + LANE_COUNT - 1) % LANE_COUNT;
        let x_plus = (x + 1) % LANE_COUNT;
        // rotate left the plus lane by 1
        let rot_plus = rotate_left(&c[x_plus], 1);
        d[x] = xor_lane(&c[x_minus], &rot_plus);
    }

    // New state
    let mut new_state = [FieldElement::new(0); STATE_SIZE];
    for x in 0..LANE_COUNT {
        for y in 0..LANE_COUNT {
            let idx = lane_index(x, y);
            let src_lane = &state[idx * LANE_SIZE..(idx + 1) * LANE_SIZE];
            let src_arr: &[FieldElement; LANE_SIZE] = src_lane.try_into().unwrap();
            for bit in 0..LANE_SIZE {
                new_state[idx * LANE_SIZE + bit] = xor_field(src_arr[bit], d[x][bit]);
            }
        }
    }
    new_state
}

/// Apply Rho step: rotate each lane left by its offset.
pub fn apply_rho_eval(state: &[FieldElement; STATE_SIZE]) -> [FieldElement; STATE_SIZE] {
    let mut out = [FieldElement::new(0); STATE_SIZE];
    for x in 0..LANE_COUNT {
        for y in 0..LANE_COUNT {
            let src_idx = lane_index(x, y);
            let dst_idx = lane_index(x, y);
            let src_lane_slice = &state[src_idx * LANE_SIZE..(src_idx + 1) * LANE_SIZE];
            let src_lane: &[FieldElement; LANE_SIZE] = src_lane_slice.try_into().unwrap();
            let rotated = rotate_left(src_lane, rho_offset(x, y));
            for bit in 0..LANE_SIZE {
                out[dst_idx * LANE_SIZE + bit] = rotated[bit];
            }
        }
    }
    out
}

/// Apply Pi step: lane permutation.
pub fn apply_pi_eval(state: &[FieldElement; STATE_SIZE]) -> [FieldElement; STATE_SIZE] {
    let mut out = [FieldElement::new(0); STATE_SIZE];
    for x in 0..LANE_COUNT {
        for y in 0..LANE_COUNT {
            let src = lane_index(x, y) * LANE_SIZE;
            let dst = pi_lane_index(x, y) * LANE_SIZE;
            out[dst..dst + LANE_SIZE].copy_from_slice(&state[src..src + LANE_SIZE]);
        }
    }
    out
}

/// Apply Chi step (on entire state) — row-wise non-linear mixing.
///
/// For each row y (all x), computes:
///   Chi_x = A[x,y] ⊕ ((A[x+1,y] ⊕ 1) ∧ A[x+2,y])
///   where indices taken mod 5.
pub fn apply_chi_eval(state: &[FieldElement; STATE_SIZE]) -> [FieldElement; STATE_SIZE] {
    let mut out = [FieldElement::new(0); STATE_SIZE];
    for y in 0..LANE_COUNT {
        // Gather the 5 lanes for this row as arrays of 64 bits
        let mut row = [[FieldElement::new(0); LANE_SIZE]; LANE_COUNT];
        for x in 0..LANE_COUNT {
            let idx = lane_index(x, y);
            row[x] = state[idx * LANE_SIZE..(idx + 1) * LANE_SIZE]
                .try_into()
                .unwrap();
        }

        // Compute Chi for each bit position
        for bit in 0..LANE_SIZE {
            for x in 0..LANE_COUNT {
                let a = row[x][bit];
                let x1 = (x + 1) % LANE_COUNT;
                let x2 = (x + 2) % LANE_COUNT;
                let a1 = row[x1][bit];
                let a2 = row[x2][bit];

                let not_a1 = not_field(a1);
                let and_term = a2 * not_a1; // a2 ∧ (¬a1)
                out[lane_index(x, y) * LANE_SIZE + bit] = xor_field(a, and_term);
            }
        }
    }
    out
}

/// Execute one full Keccak round on a state buffer (concrete evaluation).
///
/// Theta → Rho → Pi → Chi → Iota, all in place.
pub fn keccak_round_eval(state: &mut [FieldElement; STATE_SIZE], round: usize) {
    // Theta
    let s_theta = apply_theta_eval(state);
    // Rho
    let s_rho = apply_rho_eval(&s_theta);
    // Pi
    let s_pi = apply_pi_eval(&s_rho);
    // Chi
    let mut s_chi = apply_chi_eval(&s_pi);
    // Iota
    apply_iota_inplace(&mut s_chi, round);
    *state = s_chi;
}

/// Apply Iota step in place: add round constant to lane (0,0).
pub fn apply_iota_inplace(state: &mut [FieldElement; STATE_SIZE], round: usize) {
    let rc = iota_rc(round);
    let rc_bits = decompose_u64(rc);
    let base = lane_index(0, 0) * LANE_SIZE;
    for (i, &rc_bit) in rc_bits.iter().enumerate() {
        let rc_fe = FieldElement::new(rc_bit.real);
        // XOR: state = state ⊕ rc_bit
        // using XOR arithmetic: a + b - 2ab
        let cur = state[base + i];
        let two = FieldElement::new(2);
        state[base + i] = cur + rc_fe - two * cur * rc_fe;
    }
}

/// Append the two layers computing Chi's first output lane for a row of five lanes.
/// Input indices refer to the builder's current layer. Returns the new output wires.
pub fn apply_chi_row_circuit(
    row_indices: &[usize; LANE_COUNT * LANE_SIZE],
    builder: &mut devirgo::CircuitBuilder,
) -> [usize; LANE_SIZE] {
    use devirgo::{Gate, GateType};
    let terms = (0..LANE_SIZE).map(|z| {
        Gate::new(GateType::Naab, row_indices[LANE_SIZE + z], row_indices[2 * LANE_SIZE + z])
    });
    let a = row_indices[..LANE_SIZE].iter().map(|&i| Gate::new(GateType::Relay, i, 0));
    builder.add_layer(terms.chain(a).collect());
    builder.add_layer((0..LANE_SIZE).map(|z| super::xor_gate(z, LANE_SIZE + z)).collect());
    std::array::from_fn(|i| i)
}

// --- Tests ---

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keccak::bits::decompose_u64;

    #[test]
    fn test_xor_field() {
        let zero = FieldElement::new(0);
        let one = FieldElement::new(1);
        assert_eq!(xor_field(zero, zero).real, 0);
        assert_eq!(xor_field(zero, one).real, 1);
        assert_eq!(xor_field(one, zero).real, 1);
        assert_eq!(xor_field(one, one).real, 0);
    }

    #[test]
    fn test_rho_eval_identity() {
        let mut state = [FieldElement::new(0); STATE_SIZE];
        // Fill with pattern: lane (x,y) contains bits with offset base to differentiate
        for x in 0..LANE_COUNT {
            for y in 0..LANE_COUNT {
                let idx = lane_index(x, y);
                for bit in 0..LANE_SIZE {
                    state[idx * LANE_SIZE + bit] =
                        FieldElement::new(((x * 5 + y) * 64 + bit) as u64);
                }
            }
        }
        let rotated = apply_rho_eval(&state);
        // Spot-check: lane (0,0) after rotation should be original lane rotated by rho_offset(0,0)=0 => same
        let idx00 = lane_index(0, 0);
        for bit in 0..LANE_SIZE {
            assert_eq!(
                rotated[idx00 * LANE_SIZE + bit].real,
                state[idx00 * LANE_SIZE + bit].real
            );
        }
        // Lane (1,0) rotates left by one bit.
        let idx10 = lane_index(1, 0);
        // original bit at position i goes to position (i + offset) % 64
        let offset = rho_offset(1, 0);
        for i in 0..LANE_SIZE {
            let expected = state[idx10 * LANE_SIZE + ((i + LANE_SIZE - offset) % LANE_SIZE)].real;
            assert_eq!(rotated[idx10 * LANE_SIZE + i].real, expected);
        }
    }

    #[test]
    fn test_pi_eval_permutation() {
        let mut state = [FieldElement::new(0); STATE_SIZE];
        // Set each lane to a unique marker bit pattern based on its index
        for x in 0..LANE_COUNT {
            for y in 0..LANE_COUNT {
                let idx = lane_index(x, y);
                let marker = (idx as u64).wrapping_mul(0x1111111111111111u64);
                let bits = decompose_u64(marker);
                for bit in 0..LANE_SIZE {
                    state[idx * LANE_SIZE + bit] = bits[bit];
                }
            }
        }
        let pi = apply_pi_eval(&state);
        // Pi sends (x,y) to (y, 2*x+3*y), not the other way around.
        for x in 0..LANE_COUNT {
            for y in 0..LANE_COUNT {
                let src_idx = lane_index(x, y);
                let dst_idx = lane_index(y, (2 * x + 3 * y) % LANE_COUNT);
                for bit in 0..LANE_SIZE {
                    assert_eq!(
                        pi[dst_idx * LANE_SIZE + bit].real,
                        state[src_idx * LANE_SIZE + bit].real
                    );
                }
            }
        }
    }

    #[test]
    fn test_chi_eval_known() {
        // Test Chi on a simple all-ones row should produce zeros? Actually Chi(1,1,1,1,1) on bits all 1: each out[x] = 1 XOR ((1⊕1)∧1) = 1 XOR (0 ∧ 1) = 1 XOR 0 = 1. So all ones stay ones.
        // Let's create a state where for a fixed y row, all 5 lanes have all bits=1; for other rows zeros.
        let mut state = [FieldElement::new(0); STATE_SIZE];
        let one = FieldElement::new(1);
        let y = 2;
        for x in 0..LANE_COUNT {
            let idx = lane_index(x, y);
            for bit in 0..LANE_SIZE {
                state[idx * LANE_SIZE + bit] = one;
            }
        }
        let chi = apply_chi_eval(&state);
        // Row y should remain all ones
        for x in 0..LANE_COUNT {
            let idx = lane_index(x, y);
            for bit in 0..LANE_SIZE {
                assert_eq!(chi[idx * LANE_SIZE + bit].real, 1);
            }
        }
    }

    #[test]
    fn test_iota_inplace() {
        let mut state = [FieldElement::new(0); STATE_SIZE];
        apply_iota_inplace(&mut state, 0);
        // Should have RC bits in lane (0,0)
        let rc0_bits = decompose_u64(iota_rc(0));
        let base = lane_index(0, 0) * LANE_SIZE;
        for (i, &bit) in rc0_bits.iter().enumerate() {
            assert_eq!(state[base + i], bit);
        }
    }

    #[test]
    fn permutation_of_zero_matches_xkcp_lanes() {
        // First four serialized lanes of Keccak-f[1600](0), XKCP intermediate-values vector.
        let mut state = [FieldElement::new(0); STATE_SIZE];
        for round in 0..IOTA_RC.len() {
            keccak_round_eval(&mut state, round);
        }
        for (i, lane) in [0xf1258f7940e1dde7, 0x84d5ccf933c0478a,
                          0xd598261ea65aa9ee, 0xbd1547306f80494d].into_iter().enumerate() {
            assert_eq!(state[i * LANE_SIZE..(i + 1) * LANE_SIZE], decompose_u64(lane));
        }
    }

    #[test]
    fn chi_lane_circuit_matches_boolean_truth_table() {
        let indices = std::array::from_fn(|i| i);
        let mut builder = devirgo::CircuitBuilder::new();
        builder.add_input_layer(indices.len());
        let wires = apply_chi_row_circuit(&indices, &mut builder);
        let inputs: Vec<_> = indices.iter().map(|&i| {
            FieldElement::new((((i % LANE_SIZE) >> (i / LANE_SIZE)) & 1) as u64)
        }).collect();
        let layers = builder.build().evaluate(&inputs).unwrap();
        let output = layers.last().unwrap();
        for (z, wire) in wires.into_iter().enumerate() {
            let (a, b, c) = (z & 1, (z >> 1) & 1, (z >> 2) & 1);
            assert_eq!(output[wire], FieldElement::new((a ^ (!b & c)) as u64));
        }
    }
}
