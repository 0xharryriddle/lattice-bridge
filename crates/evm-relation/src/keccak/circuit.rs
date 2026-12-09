//! Bitsliced Ethereum Keccak-256. Every gate reads only the preceding layer.

use super::{
    KECCAK_OUTPUT_BITS, KECCAK_RATE,
    bits::{is_bit, xor_gate},
    lanes::{LANE_COUNT, LANE_SIZE, STATE_SIZE, lane_index, pi_lane_index, rho_offset},
    padded_bit_len,
    round::IOTA_RC,
};
use devirgo::{CircuitBuilder, FieldElement, Gate, GateType, LayeredCircuit};
use std::ops::Range;

const ROW_BITS: usize = LANE_COUNT * LANE_SIZE;

fn relay(i: usize) -> Gate {
    Gate::new(GateType::Relay, i, 0)
}

/// Keep still-needed wires (including unabsorbed message blocks) after the new gates.
fn layer(builder: &mut CircuitBuilder, gates: impl Iterator<Item = Gate>, carry: Range<usize>) {
    builder.add_layer(gates.chain(carry.map(relay)).collect());
}

/// Invert the wiring B[y, 2x+3y] = ROTL(A[x,y], rho[x,y]), with LSB-first lane bits.
fn rho_pi_sources() -> [usize; STATE_SIZE] {
    let mut sources = [0; STATE_SIZE];
    for y in 0..LANE_COUNT {
        for x in 0..LANE_COUNT {
            let src = lane_index(x, y) * LANE_SIZE;
            let dst = pi_lane_index(x, y) * LANE_SIZE;
            let rot = rho_offset(x, y);
            for z in 0..LANE_SIZE {
                sources[dst + (z + rot) % LANE_SIZE] = src + z;
            }
        }
    }
    sources
}

fn add_round(
    builder: &mut CircuitBuilder,
    rho_pi: &[usize; STATE_SIZE],
    rc: u64,
    pending: usize,
    output_bits: usize,
) {
    let state_and_tail = STATE_SIZE + pending;

    // Theta: column parity C[x,z] is the XOR of rows 0..5. Keep A until D is ready.
    let pairs = (0..2 * ROW_BITS).map(|i| {
        let a = (i / ROW_BITS) * 2 * ROW_BITS + i % ROW_BITS;
        xor_gate(a, a + ROW_BITS)
    });
    layer(builder, pairs, 0..state_and_tail);
    layer(
        builder,
        (0..ROW_BITS).map(|c| xor_gate(c, ROW_BITS + c)),
        2 * ROW_BITS..2 * ROW_BITS + state_and_tail,
    );
    layer(
        builder,
        (0..ROW_BITS).map(|c| xor_gate(c, ROW_BITS + 4 * ROW_BITS + c)),
        ROW_BITS..ROW_BITS + state_and_tail,
    );

    // D[x,z] = C[x-1,z] XOR C[x+1,z-1].
    let d = (0..ROW_BITS).map(|c| {
        let (x, z) = (c / LANE_SIZE, c % LANE_SIZE);
        let left = ((x + LANE_COUNT - 1) % LANE_COUNT) * LANE_SIZE + z;
        let right = ((x + 1) % LANE_COUNT) * LANE_SIZE + (z + LANE_SIZE - 1) % LANE_SIZE;
        xor_gate(left, right)
    });
    layer(builder, d, ROW_BITS..ROW_BITS + state_and_tail);

    // Emit each A[x,y,z] XOR D[x,z] directly at its post-Rho/Pi position.
    layer(
        builder,
        rho_pi.iter().map(|&src| xor_gate(ROW_BITS + src, src % ROW_BITS)),
        ROW_BITS + STATE_SIZE..ROW_BITS + state_and_tail,
    );

    // Chi: a XOR ((NOT b) AND c). Carry a through the term layer. Flipping a
    // at the set Iota bits flips the final XOR without an extra relay layer.
    let terms = (0..output_bits).map(|i| {
        let row = i / ROW_BITS * ROW_BITS;
        let b = row + (i + LANE_SIZE) % ROW_BITS;
        let c = row + (i + 2 * LANE_SIZE) % ROW_BITS;
        Gate::new(GateType::Naab, b, c)
    });
    let a = (0..output_bits).map(|i| {
        if i < LANE_SIZE && (rc >> i) & 1 != 0 {
            Gate::new(GateType::Not, i, 0)
        } else {
            relay(i)
        }
    });
    layer(builder, terms.chain(a), STATE_SIZE..state_and_tail);
    layer(
        builder,
        (0..output_bits).map(|i| xor_gate(i, output_bits + i)),
        2 * output_bits..2 * output_bits + pending,
    );
}

/// Build a digest circuit for the length of the **raw** message (LSB-first per byte).
///
/// Layer 0 must be exactly [`super::pad_message`] of those bits. Bitness and the
/// pad10*1 suffix are public encoding requirements, not outputs or witness checks
/// of this bare permutation circuit. No digest or intermediate state is an input.
/// Returns the 256 digest wires of the final layer in byte order, LSB-first per byte.
/// Later blocks are relayed through the earlier rounds; bound untrusted lengths before building.
pub fn keccak256_circuit(message_bits: &[FieldElement]) -> (LayeredCircuit, Vec<usize>) {
    let padded = padded_bit_len(message_bits.len());
    let mut builder = CircuitBuilder::new();
    builder.add_input_layer(padded);
    let rho_pi = rho_pi_sources();

    for offset in (0..padded).step_by(KECCAK_RATE) {
        let pending = padded - offset - KECCAK_RATE;
        if offset == 0 {
            // The zero initial state makes the first rate portion just the first block.
            let capacity = (KECCAK_RATE..STATE_SIZE).map(|_| Gate::new(GateType::Minus, 0, 0));
            layer(
                &mut builder,
                (0..KECCAK_RATE).map(relay).chain(capacity),
                KECCAK_RATE..padded,
            );
        } else {
            let rate = (0..KECCAK_RATE).map(|i| xor_gate(i, STATE_SIZE + i));
            layer(
                &mut builder,
                rate.chain((KECCAK_RATE..STATE_SIZE).map(relay)),
                STATE_SIZE + KECCAK_RATE..STATE_SIZE + KECCAK_RATE + pending,
            );
        }
        for (round, &rc) in IOTA_RC.iter().enumerate() {
            let squeeze = pending == 0 && round + 1 == IOTA_RC.len();
            let output_bits = if squeeze { KECCAK_OUTPUT_BITS } else { STATE_SIZE };
            add_round(&mut builder, &rho_pi, rc, pending, output_bits);
        }
    }
    (builder.build(), (0..KECCAK_OUTPUT_BITS).collect())
}

/// Configuration for Keccak256 circuit construction.
///
/// Only the bitsliced backend is available.
#[derive(Debug, Clone, Default)]
pub struct KeccakConfig {
    /// Request an optimized backend; construction returns `None` if requested.
    pub optimized: bool,
}

/// High-level Keccak256 circuit wrapper.
///
/// Wraps the underlying `LayeredCircuit` and provides convenient construction
/// and verification methods.
#[derive(Debug, Clone)]
pub struct KeccakCircuit {
    /// The underlying layered circuit representation
    pub circuit: LayeredCircuit,
    /// Indices of output wires (256-bit hash)
    pub output_indices: Vec<usize>,
    raw_bit_len: usize,
}

impl KeccakCircuit {
    /// Build a new KeccakCircuit for the given message bits.
    ///
    /// Returns `None` for a non-bit field value or an unavailable optimized backend.
    pub fn new(message_bits: &[FieldElement], config: &KeccakConfig) -> Option<Self> {
        if config.optimized || !message_bits.iter().all(is_bit) {
            return None;
        }
        let (circuit, output_indices) = keccak256_circuit(message_bits);
        Some(Self {
            circuit,
            output_indices,
            raw_bit_len: message_bits.len(),
        })
    }

    /// Check canonical padded public inputs and compare all 256 computed digest bits.
    /// This is direct circuit evaluation, not verification of a proof.
    pub fn verify(&self, inputs: &[FieldElement], expected_hash: &[FieldElement]) -> bool {
        let n = self.raw_bit_len;
        if inputs.len() != padded_bit_len(n)
            || expected_hash.len() != KECCAK_OUTPUT_BITS
            || self.output_indices.len() != KECCAK_OUTPUT_BITS
            || !inputs[..n].iter().all(is_bit)
            || inputs[n] != FieldElement::new(1)
            || inputs[n + 1..inputs.len() - 1]
                .iter()
                .any(|&b| b != FieldElement::new(0))
            || inputs[inputs.len() - 1] != FieldElement::new(1)
        {
            return false;
        }
        self.circuit.evaluate(inputs).is_ok_and(|layers| {
            layers.last().is_some_and(|last| {
                self.output_indices
                    .iter()
                    .zip(expected_hash)
                    .all(|(&i, b)| last.get(i) == Some(b))
            })
        })
    }
}
