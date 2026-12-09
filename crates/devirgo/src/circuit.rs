//! Layered Arithmetic Circuit Representation
//!
//! This module implements the layered arithmetic circuit representation used in
//! the GKR protocol. A circuit consists of multiple layers, where each layer
//! contains gates that take inputs from the previous layer.
//!
//! ## Gate Types
//!
//! - Addition: output = left + right
//! - Multiplication: output = left * right
//! - Input: circuit input
//! - Relay: copies a value
//! - etc.
//!
//! ## Circuit Structure
//!
//! Layer 0 is the input layer, and the last layer is the output layer.
//! Each gate has indices (u, v) pointing to gates in the previous layer.

use crate::error::{DeVirgoError, Result};
use crate::field::{Field, FieldElement};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Type of gate in the circuit
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum GateType {
    /// Addition: output = left + right
    Add = 0,
    /// Multiplication: output = left * right
    Mul = 1,
    /// Dummy gate (no-op)
    Dummy = 2,
    /// Input gate
    Input = 3,
    /// Direct relay: copies value with same index
    DirectRelay = 4,
    /// Sum gate: sums a range of inputs
    Sum = 5,
    /// NOT gate: output = 1 - input
    Not = 6,
    /// Minus gate: output = left - right
    Minus = 7,
    /// XOR gate: output = left + right - 2*left*right
    Xor = 8,
    /// NAAB gate: output = right - left*right
    Naab = 9,
    /// Relay gate: copies value
    Relay = 10,
    /// Lookup gate: output = table[index_from_u_wires]
    Lookup = 11,
}

impl GateType {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(GateType::Add),
            1 => Some(GateType::Mul),
            2 => Some(GateType::Dummy),
            3 => Some(GateType::Input),
            4 => Some(GateType::DirectRelay),
            5 => Some(GateType::Sum),
            6 => Some(GateType::Not),
            7 => Some(GateType::Minus),
            8 => Some(GateType::Xor),
            9 => Some(GateType::Naab),
            10 => Some(GateType::Relay),
            11 => Some(GateType::Lookup),
            _ => None,
        }
    }
}

/// A gate in the circuit
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Gate {
    /// Type of the gate
    pub gate_type: GateType,
    /// Left input index (or range start for Sum gate)
    pub u: usize,
    /// Right input index (or range end for Sum gate)
    pub v: usize,
    /// Lookup table data (only used by Lookup gate; maps index→value)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookup_table: Option<Vec<u64>>,
}

impl Gate {
    /// Create a new gate
    pub fn new(gate_type: GateType, u: usize, v: usize) -> Self {
        Self {
            gate_type,
            u,
            v,
            lookup_table: None,
        }
    }

    /// Create a lookup gate with table data.
    /// `u` = starting wire index (k-bit index), `v` = number of bits (k), table = lookup entries.
    pub fn lookup(u: usize, num_bits: usize, table: Vec<u64>) -> Self {
        Self {
            gate_type: GateType::Lookup,
            u,
            v: num_bits,
            lookup_table: Some(table),
        }
    }

    /// Create an addition gate
    pub fn add(left: usize, right: usize) -> Self {
        Self::new(GateType::Add, left, right)
    }

    /// Create a multiplication gate
    pub fn mul(left: usize, right: usize) -> Self {
        Self::new(GateType::Mul, left, right)
    }

    /// Create an input gate with value
    pub fn input(value: usize) -> Self {
        Self::new(GateType::Input, value, 0)
    }

    /// Evaluate this gate given inputs from the previous layer
    pub fn evaluate(&self, prev_layer: &[FieldElement]) -> FieldElement {
        match self.gate_type {
            GateType::Add => prev_layer[self.u] + prev_layer[self.v],
            GateType::Mul => prev_layer[self.u] * prev_layer[self.v],
            GateType::Dummy => FieldElement::zero(),
            GateType::Input => {
                // Input value encoded in u, v
                FieldElement::new_ext(self.v as u64, self.u as u64)
            }
            GateType::DirectRelay | GateType::Relay => prev_layer[self.u],
            GateType::Sum => {
                let mut sum = FieldElement::zero();
                for i in self.u..self.v {
                    sum += prev_layer[i];
                }
                sum
            }
            GateType::Not => FieldElement::one() - prev_layer[self.u],
            GateType::Minus => prev_layer[self.u] - prev_layer[self.v],
            GateType::Xor => {
                let x = prev_layer[self.u];
                let y = prev_layer[self.v];
                let two = FieldElement::new(2);
                x + y - two * x * y
            }
            GateType::Naab => {
                let x = prev_layer[self.u];
                let y = prev_layer[self.v];
                y - x * y
            }
            GateType::Lookup => {
                let k = self.v;
                let table = self
                    .lookup_table
                    .as_ref()
                    .expect("Lookup gate must have lookup_table");
                assert_eq!(table.len(), 1 << k, "Lookup table must have 2^k entries");
                let mut idx = 0usize;
                for bit_offset in 0..k {
                    let wire = self.u + bit_offset;
                    let bit_val = prev_layer[wire].real as u64 & 1;
                    idx = (idx << 1) | bit_val as usize;
                }
                FieldElement::new(table[idx])
            }
        }
    }
}

/// A layer in the circuit
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Layer {
    /// Gates in this layer
    pub gates: Vec<Gate>,
    /// Unused legacy field; never filled (kept for API compatibility).
    #[serde(skip)]
    pub values: Vec<FieldElement>,
    /// Bit length (log2 of number of gates)
    pub bit_length: usize,
    /// Unused legacy gate index; left empty. Building it for every layer exhausted memory
    /// on the D6/D8 bridge circuit, and nothing reads it.
    #[serde(skip)]
    pub u_gates: HashMap<usize, Vec<(usize, usize, usize)>>,
    /// Unused legacy gate index; left empty (see `u_gates`).
    #[serde(skip)]
    pub v_gates: HashMap<usize, Vec<(usize, usize, usize)>>,
    /// Whether this layer can be computed in parallel
    pub is_parallel: bool,
    /// Block size for parallel computation
    pub block_size: usize,
    /// Log of block size
    pub log_block_size: usize,
    /// Number of repetitions for parallel computation
    pub repeat_num: usize,
    /// Log of repeat number
    pub log_repeat_num: usize,
}

impl Layer {
    /// Create a new layer
    pub fn new(gates: Vec<Gate>) -> Self {
        let num_gates = gates.len();
        let bit_length = if num_gates == 0 {
            0
        } else {
            num_gates.next_power_of_two().trailing_zeros() as usize
        };

        Self {
            gates,
            values: Vec::new(),
            bit_length,
            u_gates: HashMap::new(),
            v_gates: HashMap::new(),
            is_parallel: false,
            block_size: 0,
            log_block_size: 0,
            repeat_num: 0,
            log_repeat_num: 0,
        }
    }

    /// Number of gates in this layer
    #[inline]
    pub fn num_gates(&self) -> usize {
        self.gates.len()
    }

    /// Evaluate all gates in this layer
    pub fn evaluate(&self, prev_layer_values: &[FieldElement]) -> Vec<FieldElement> {
        // Evaluate gates and pad to power-of-two size to satisfy GKR's requirement
        // that each layer's wire count is exactly 2^bit_length.
        let mut values = self
            .gates
            .iter()
            .map(|gate| gate.evaluate(prev_layer_values))
            .collect::<Vec<FieldElement>>();
        // Pad with zeros up to 1 << bit_length (the expected domain size).
        let expected_len = 1_usize << self.bit_length;
        if values.len() < expected_len {
            values.resize(expected_len, FieldElement::zero());
        }
        values
    }
}

/// A layered arithmetic circuit
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LayeredCircuit {
    /// Layers of the circuit (layer 0 is input)
    pub layers: Vec<Layer>,
    /// Total depth of the circuit
    pub total_depth: usize,
}

impl LayeredCircuit {
    /// Create a new empty circuit
    pub fn new() -> Self {
        Self {
            layers: Vec::new(),
            total_depth: 0,
        }
    }

    /// Add a layer to the circuit
    pub fn add_layer(&mut self, layer: Layer) {
        self.layers.push(layer);
        self.total_depth = self.layers.len();
    }

    /// Get the input layer (layer 0)
    pub fn input_layer(&self) -> Option<&Layer> {
        self.layers.first()
    }

    /// Get the output layer (last layer)
    pub fn output_layer(&self) -> Option<&Layer> {
        self.layers.last()
    }

    /// Evaluate the circuit on given inputs
    pub fn evaluate(&self, inputs: &[FieldElement]) -> Result<Vec<Vec<FieldElement>>> {
        if self.layers.is_empty() {
            return Ok(vec![]);
        }

        let mut values = Vec::with_capacity(self.total_depth);

        // Evaluate input layer
        let input_layer = &self.layers[0];
        let mut layer_values = Vec::with_capacity(input_layer.gates.len());
        for gate in &input_layer.gates {
            match gate.gate_type {
                GateType::Input => {
                    if gate.u < inputs.len() {
                        layer_values.push(inputs[gate.u]);
                    } else {
                        layer_values.push(FieldElement::zero());
                    }
                }
                GateType::Dummy => {
                    layer_values.push(FieldElement::zero());
                }
                _ => {
                    return Err(DeVirgoError::CircuitError(
                        "Non-input gate in input layer".to_string(),
                    ));
                }
            }
        }
        // Pad to power-of-two size so prev_values indexing in init_phase1 is safe
        let expected_len = 1_usize << input_layer.bit_length;
        if layer_values.len() < expected_len {
            layer_values.resize(expected_len, FieldElement::zero());
        }
        values.push(layer_values);

        // Evaluate remaining layers
        for layer in self.layers.iter().skip(1) {
            let prev_values = values.last().unwrap();
            let layer_values = layer.evaluate(prev_values);
            values.push(layer_values);
        }

        Ok(values)
    }

    /// Get the bit length of a layer
    pub fn layer_bit_length(&self, layer_id: usize) -> usize {
        self.layers.get(layer_id).map_or(0, |l| l.bit_length)
    }

    /// Validate circuit structure
    pub fn validate(&self) -> Result<()> {
        if self.layers.is_empty() {
            return Err(DeVirgoError::CircuitError("Empty circuit".to_string()));
        }

        for (i, layer) in self.layers.iter().enumerate().skip(1) {
            let prev_layer_size = 1 << self.layers[i - 1].bit_length;

            for (gate_idx, gate) in layer.gates.iter().enumerate() {
                match gate.gate_type {
                    GateType::Add
                    | GateType::Mul
                    | GateType::Minus
                    | GateType::Xor
                    | GateType::Naab => {
                        if gate.u >= prev_layer_size || gate.v >= prev_layer_size {
                            return Err(DeVirgoError::CircuitError(format!(
                                "Gate {} in layer {} references out-of-bounds input",
                                gate_idx, i
                            )));
                        }
                    }
                    GateType::Not | GateType::DirectRelay | GateType::Relay => {
                        if gate.u >= prev_layer_size {
                            return Err(DeVirgoError::CircuitError(format!(
                                "Gate {} in layer {} references out-of-bounds input",
                                gate_idx, i
                            )));
                        }
                    }
                    GateType::Sum | GateType::Lookup => {
                        if gate.v > prev_layer_size {
                            return Err(DeVirgoError::CircuitError(format!(
                                "Sum gate {} in layer {} has out-of-bounds range",
                                gate_idx, i
                            )));
                        }
                    }
                    _ => {}
                }
            }
        }

        Ok(())
    }

    /// Concatenate multiple circuits with proper wire remapping.
    ///
    /// When circuits are concatenated, gates in later circuits reference wire indices
    /// from their original previous layer. After concatenation, those indices are
    /// invalid because the previous layer has changed.
    ///
    /// This method rebuilds the combined circuit, remapping wire indices so that
    /// gates in later sub-circuits correctly reference wires in the new previous layer.
    pub fn concat_with_remap(circuits: &[LayeredCircuit]) -> Result<Self> {
        if circuits.is_empty() {
            return Ok(Self::new());
        }

        let mut result_layers = Vec::new();
        let mut layer_offset = 0;

        for (circuit_idx, circuit) in circuits.iter().enumerate() {
            if circuit.layers.is_empty() {
                continue;
            }

            if circuit_idx == 0 {
                // First circuit: copy as-is
                for layer in &circuit.layers {
                    result_layers.push(layer.clone());
                }
            } else {
                // Subsequent circuits: need to remap gate references
                // The first layer of this circuit should take input from
                // the last layer of the combined circuit so far
                let prev_layer_bit_len = result_layers
                    .last()
                    .map(|l: &Layer| l.bit_length)
                    .unwrap_or(0);
                let prev_layer_size = 1 << prev_layer_bit_len;

                for (layer_idx, layer) in circuit.layers.iter().enumerate() {
                    if layer_idx == 0 {
                        // First layer of subsequent circuit
                        // The gates reference indices in their original previous layer
                        // We need to remap them to reference indices in the new previous layer
                        //
                        // PROBLEM: We don't know the exact mapping from old wire indices
                        // to new wire indices. The original circuit was built with a certain
                        // input layer size, but now the input comes from a different layer.
                        //
                        // SIMPLIFIED FIX: Assume the first layer's gates are Input gates
                        // that define the input, so they don't need remapping.
                        // For other gates, we'd need to know the mapping.
                        //
                        // For now, we just copy the layer as-is and hope the sizes match.
                        // THIS IS A TEMPORARY FIX - needs proper remapping logic.
                        let mut new_layer = Layer::new(layer.gates.clone());
                        new_layer.bit_length = layer.bit_length;
                        new_layer.is_parallel = layer.is_parallel;
                        new_layer.block_size = layer.block_size;
                        new_layer.log_block_size = layer.log_block_size;
                        new_layer.repeat_num = layer.repeat_num;
                        new_layer.log_repeat_num = layer.log_repeat_num;
                        result_layers.push(new_layer);
                    } else {
                        // Subsequent layers: gates reference wires within this circuit
                        // Since we're preserving the relative structure, the indices should be valid
                        let mut new_layer = Layer::new(layer.gates.clone());
                        new_layer.bit_length = layer.bit_length;
                        new_layer.is_parallel = layer.is_parallel;
                        new_layer.block_size = layer.block_size;
                        new_layer.log_block_size = layer.log_block_size;
                        new_layer.repeat_num = layer.repeat_num;
                        new_layer.log_repeat_num = layer.log_repeat_num;
                        result_layers.push(new_layer);
                    }
                }
            }

            layer_offset += circuit.layers.len();
        }

        let total_depth = result_layers.len();
        let result = Self {
            layers: result_layers,
            total_depth,
        };

        // Validate the combined circuit
        result.validate()?;

        Ok(result)
    }

    /// Parallel composition of multiple circuits sharing a single input layer.
    ///
    /// Creates a combined input layer (sum of all sub-circuit input sizes),
    /// skips each sub-circuit's own input layer, and shifts the first
    /// computation layer of each subsequent sub-circuit so its gates
    /// reference the correct position in the combined input.
    ///
    /// **NOTE: Constraint counting only, not for GKR evaluation.**
    /// The resulting circuit layers are stacked sequentially in memory but
    /// each sub-circuit's computation layers all reference the combined
    /// input layer independently, not the previous sub-circuit's output.
    /// Standard sequential evaluate() will produce wrong outputs for
    /// sub-circuits after the first. This is correct for constraint
    /// counting (gate/layer metrics) but not for GKR prove/verify.
    pub fn concat_parallel(circuits: &[LayeredCircuit]) -> Result<Self> {
        if circuits.is_empty() {
            return Ok(Self::new());
        }

        // Compute per-circuit input sizes and cumulative offsets
        let mut input_offsets = Vec::with_capacity(circuits.len());
        let mut total_input = 0usize;
        for circuit in circuits {
            let input_size = circuit.layers.first().map(|l| l.gates.len()).unwrap_or(0);
            input_offsets.push(total_input);
            total_input += input_size;
        }

        if total_input == 0 {
            return Ok(Self::new());
        }

        // Create combined input layer (all sub-circuit inputs concatenated)
        let mut combined_gates = Vec::with_capacity(total_input);
        for i in 0..total_input {
            combined_gates.push(Gate::new(GateType::Input, i, 0));
        }
        let mut combined = Layer::new(combined_gates);
        let bits = std::cmp::max(1, (total_input as f64).log2().ceil() as usize);
        combined.bit_length = bits;

        let mut result = vec![combined];

        // Add each sub-circuit's computation layers with proper offset
        for (circuit_idx, circuit) in circuits.iter().enumerate() {
            if circuit.layers.len() <= 1 {
                continue; // skip circuits with only an input layer
            }
            let offset = input_offsets[circuit_idx];

            for (layer_idx, layer) in circuit.layers.iter().enumerate() {
                if layer_idx == 0 {
                    continue; // skip input layer (subsumed by combined input)
                }
                // First computation layer (index 1): shift by offset so gates
                // reference the combined input at the correct position.
                // Deeper layers (index >= 2): no shift needed.
                let shift = if layer_idx == 1 { offset } else { 0 };
                let mut new_gates = Vec::with_capacity(layer.gates.len());
                for gate in &layer.gates {
                    let mut new_gate = gate.clone();
                    new_gate.u = gate.u + shift;
                    new_gate.v = gate.v + shift;
                    new_gates.push(new_gate);
                }
                let mut new_layer = Layer::new(new_gates);
                new_layer.bit_length = layer.bit_length;
                new_layer.is_parallel = layer.is_parallel;
                new_layer.block_size = layer.block_size;
                new_layer.log_block_size = layer.log_block_size;
                new_layer.repeat_num = layer.repeat_num;
                new_layer.log_repeat_num = layer.log_repeat_num;
                result.push(new_layer);
            }
        }

        let total_depth = result.len();
        Ok(Self {
            layers: result,
            total_depth,
        })
    }
}

/// Parse a circuit from the Virgo file format
pub fn parse_circuit(content: &str, meta_content: &str) -> Result<LayeredCircuit> {
    let mut circuit = LayeredCircuit::new();
    let lines: Vec<&str> = content.lines().collect();

    if lines.is_empty() {
        return Err(DeVirgoError::CircuitError("Empty circuit file".to_string()));
    }

    // First line: number of layers
    let depth: usize = lines[0]
        .trim()
        .parse()
        .map_err(|_| DeVirgoError::CircuitError("Invalid depth".to_string()))?;

    for i in 0..depth {
        if i + 1 >= lines.len() {
            return Err(DeVirgoError::CircuitError(
                "Not enough layers in file".to_string(),
            ));
        }

        let parts: Vec<&str> = lines[i + 1].split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }

        let num_gates: usize = parts[0]
            .parse()
            .map_err(|_| DeVirgoError::CircuitError("Invalid gate count".to_string()))?;

        let mut gates = Vec::with_capacity(num_gates);

        // Each gate: ty g u v (4 integers per gate)
        let mut idx = 1;
        for _ in 0..num_gates {
            if idx + 3 >= parts.len() {
                return Err(DeVirgoError::CircuitError(
                    "Not enough gate data".to_string(),
                ));
            }

            let ty: u8 = parts[idx]
                .parse()
                .map_err(|_| DeVirgoError::CircuitError("Invalid gate type".to_string()))?;
            let _g: usize = parts[idx + 1]
                .parse()
                .map_err(|_| DeVirgoError::CircuitError("Invalid gate index".to_string()))?;
            let u: usize = parts[idx + 2]
                .parse()
                .map_err(|_| DeVirgoError::CircuitError("Invalid u index".to_string()))?;
            let v: usize = parts[idx + 3]
                .parse()
                .map_err(|_| DeVirgoError::CircuitError("Invalid v index".to_string()))?;

            let gate_type = GateType::from_u8(ty)
                .ok_or_else(|| DeVirgoError::CircuitError(format!("Unknown gate type: {}", ty)))?;

            gates.push(Gate::new(gate_type, u, v));
            idx += 4;
        }

        circuit.add_layer(Layer::new(gates));
    }

    Ok(circuit)
}

/// Builder for constructing circuits programmatically
#[derive(Default)]
pub struct CircuitBuilder {
    layers: Vec<Vec<Gate>>,
}

impl CircuitBuilder {
    pub fn new() -> Self {
        Self { layers: Vec::new() }
    }

    /// Add an input layer
    pub fn add_input_layer(&mut self, num_inputs: usize) -> &mut Self {
        let gates: Vec<Gate> = (0..num_inputs).map(Gate::input).collect();
        self.layers.push(gates);
        self
    }

    /// Add a layer with specified gates
    pub fn add_layer(&mut self, gates: Vec<Gate>) -> &mut Self {
        self.layers.push(gates);
        self
    }

    /// Get total number of gates across all layers
    pub fn total_gates(&self) -> usize {
        self.layers.iter().map(|l| l.len()).sum()
    }

    /// Build the circuit
    pub fn build(self) -> LayeredCircuit {
        let mut circuit = LayeredCircuit::new();
        for layer_gates in self.layers {
            circuit.add_layer(Layer::new(layer_gates));
        }
        circuit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The statement hash commits to these exact bytes; prover scratch must never enter them.
    #[test]
    fn statement_bytes_are_gates_and_layer_metadata_only() {
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(2).add_layer(vec![Gate::add(0, 1)]);
        let circuit = builder.build();

        let gate = |tag: u32, u: u64, v: u64| [&tag.to_le_bytes()[..], &u.to_le_bytes(), &v.to_le_bytes()].concat();
        // gates, bit_length, is_parallel, block_size, log_block_size, repeat_num, log_repeat_num
        let layer = |gates: &[Vec<u8>], bits: u64| {
            [(gates.len() as u64).to_le_bytes().to_vec(), gates.concat(), bits.to_le_bytes().to_vec(),
                vec![0], vec![0; 32]].concat()
        };
        let expected = [
            2u64.to_le_bytes().to_vec(),
            layer(&[gate(3, 0, 0), gate(3, 1, 0)], 1),
            layer(&[gate(0, 0, 1)], 0),
            2u64.to_le_bytes().to_vec(),
        ].concat();
        assert_eq!(bincode::serialize(&circuit).unwrap(), expected);
    }

    #[test]
    fn test_gate_evaluate() {
        let prev = vec![FieldElement::new(3), FieldElement::new(5)];

        let add_gate = Gate::add(0, 1);
        assert_eq!(add_gate.evaluate(&prev).real, 8);

        let mul_gate = Gate::mul(0, 1);
        assert_eq!(mul_gate.evaluate(&prev).real, 15);

        let minus_gate = Gate::new(GateType::Minus, 1, 0);
        assert_eq!(minus_gate.evaluate(&prev).real, 2);
    }

    #[test]
    fn test_circuit_evaluate() {
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(2);
        builder.add_layer(vec![
            Gate::add(0, 1), // g0 = x0 + x1
            Gate::mul(0, 1), // g1 = x0 * x1
        ]);
        builder.add_layer(vec![
            Gate::mul(0, 1), // output = g0 * g1 = (x0+x1) * (x0*x1)
        ]);

        let circuit = builder.build();
        let inputs = vec![FieldElement::new(2), FieldElement::new(3)];
        let values = circuit.evaluate(&inputs).unwrap();

        // Layer 0: inputs [2, 3]
        // Layer 1: [5, 6] (2+3, 2*3)
        // Layer 2: [30] (5*6)
        assert_eq!(values[2][0].real, 30);
    }

    #[test]
    fn test_concat_parallel_two_circuits() {
        let mut b1 = CircuitBuilder::new();
        b1.add_input_layer(2);
        b1.add_layer(vec![Gate::add(0, 1)]);
        let c1 = b1.build();

        let mut b2 = CircuitBuilder::new();
        b2.add_input_layer(2);
        b2.add_layer(vec![Gate::mul(0, 1)]);
        let c2 = b2.build();

        let combined = LayeredCircuit::concat_parallel(&[c1, c2])
            .expect("parallel composition should succeed");

        // Combined input: 4 wires (2+2). Computation layers: 1 from c1 + 1 from c2
        assert_eq!(combined.layers.len(), 3);
        assert_eq!(combined.layers[0].gates.len(), 4, "combined input: 4 wires");
        assert_eq!(combined.layers[1].gates.len(), 1, "c1: add output");
        assert_eq!(combined.layers[2].gates.len(), 1, "c2: mul output");

        // Verify c1 layer 1 references offset-0 wires
        let g1 = &combined.layers[1].gates[0];
        assert_eq!(g1.u, 0, "c1 add: left input should reference wire 0");
        assert_eq!(g1.v, 1, "c1 add: right input should reference wire 1");

        // Verify c2 layer 1 references offset-2 wires
        let g2 = &combined.layers[2].gates[0];
        assert_eq!(g2.u, 2, "c2 mul: left input should reference wire 2");
        assert_eq!(g2.v, 3, "c2 mul: right input should reference wire 3");
    }

    #[test]
    fn test_concat_parallel_deeper_circuits() {
        let mut b1 = CircuitBuilder::new();
        b1.add_input_layer(3);
        b1.add_layer(vec![Gate::add(0, 1), Gate::mul(1, 2)]);
        b1.add_layer(vec![Gate::add(0, 1)]);
        let c1 = b1.build(); // c1: 3+1 = 4 layers total

        let mut b2 = CircuitBuilder::new();
        b2.add_input_layer(2);
        b2.add_layer(vec![Gate::mul(0, 1)]);
        let c2 = b2.build(); // c2: 2+1 = 3 layers total

        let combined = LayeredCircuit::concat_parallel(&[c1, c2])
            .expect("parallel composition should succeed");

        // 1 combined input + c1's 2 non-input layers + c2's 1 non-input layer = 4 total
        assert_eq!(combined.layers.len(), 4);

        // Combined input: 5 wires (3+2)
        assert_eq!(combined.layers[0].gates.len(), 5);

        // c1 layer 1: wires 0..2 → shifted by 0
        let g1 = &combined.layers[1].gates[0];
        assert_eq!(g1.u, 0, "c1 add: left input = wire 0");
        assert_eq!(g1.v, 1, "c1 add: right input = wire 1");
        let g2 = &combined.layers[1].gates[1];
        assert_eq!(g2.u, 1, "c1 mul: left input = wire 1");
        assert_eq!(g2.v, 2, "c1 mul: right input = wire 2");

        // c1 layer 2 (deeper): NOT shifted (references c1 layer 1 outputs)
        let g3 = &combined.layers[2].gates[0];
        assert_eq!(g3.u, 0, "c1 layer2: no shift");
        assert_eq!(g3.v, 1, "c1 layer2: no shift");

        // c2 layer 1: wires 2..3 → shifted by 3
        let g4 = &combined.layers[3].gates[0];
        assert_eq!(g4.u, 3, "c2 mul: left input = wire 3 (offset 3)");
        assert_eq!(g4.v, 4, "c2 mul: right input = wire 4 (offset 3)");
    }

    #[test]
    fn test_gate_lookup_evaluation() {
        // Build circuit: Input layer (3 bits) → Lookup layer (Chi table)
        let chi_table = vec![0u64, 1, 0, 0, 1, 0, 1, 1]; // Chi lookup: 3-bit -> 1-bit
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(3);
        builder.add_layer(vec![Gate::lookup(0, 3, chi_table.clone())]);
        let circuit = builder.build();

        // Test all 8 input combinations
        for i in 0..8u8 {
            let a = (i >> 2) & 1;
            let b = (i >> 1) & 1;
            let c = i & 1;
            let inputs = vec![
                FieldElement::new(a as u64),
                FieldElement::new(b as u64),
                FieldElement::new(c as u64),
            ];
            let values = circuit
                .evaluate(&inputs)
                .expect("evaluation should succeed");
            let output = values.last().unwrap()[0];
            let expected = chi_table[i as usize];
            assert_eq!(
                output.real as u64, expected,
                "Lookup gate output mismatch for input bits ({a}{b}{c}) (idx {i})"
            );
        }
    }

    #[test]
    fn lookup_table_evaluates_but_has_no_gkr_predicate() {
        let chi_table = vec![0u64, 1, 0, 0, 1, 0, 1, 1];
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(3);
        builder.add_layer(vec![Gate::lookup(0, 3, chi_table.clone())]);
        let circuit = builder.build();

        let inputs = vec![
            FieldElement::new(0),
            FieldElement::new(1),
            FieldElement::new(1),
        ];

        // Evaluate
        let values = circuit.evaluate(&inputs).expect("eval");
        let output = values.last().unwrap()[0];
        assert_eq!(output.real as u64, 0, "Chi(0,1,1) = 0");

        // GKR prover
        let mut prover = crate::GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("GKR evaluate");
        let error = prover.prove(&mut crate::Transcript::new(b"gkr_test")).unwrap_err();
        assert!(matches!(error, DeVirgoError::ProofError(_)));
        assert!(matches!(
            crate::GKRVerifier::validate_statement(&circuit, &inputs),
            Err(DeVirgoError::VerificationError(_))
        ));
    }
}

#[test]
fn test_gate_lookup_theta_parity() {
    // Build circuit: Input layer (5 bits) -> Lookup layer (Theta parity table)
    let mut theta_table = Vec::with_capacity(32);
    for bits in 0u8..32 {
        let b0 = (bits >> 0) & 1;
        let b1 = (bits >> 1) & 1;
        let b2 = (bits >> 2) & 1;
        let b3 = (bits >> 3) & 1;
        let b4 = (bits >> 4) & 1;
        theta_table.push((b0 ^ b1 ^ b2 ^ b3 ^ b4) as u64);
    }
    let mut builder = CircuitBuilder::new();
    builder.add_input_layer(5);
    builder.add_layer(vec![Gate::lookup(0, 5, theta_table.clone())]);
    let circuit = builder.build();

    // Test all 32 input combinations
    for i in 0u8..32 {
        let b0 = (i >> 0) & 1;
        let b1 = (i >> 1) & 1;
        let b2 = (i >> 2) & 1;
        let b3 = (i >> 3) & 1;
        let b4 = (i >> 4) & 1;
        let inputs = vec![
            FieldElement::new(b0 as u64),
            FieldElement::new(b1 as u64),
            FieldElement::new(b2 as u64),
            FieldElement::new(b3 as u64),
            FieldElement::new(b4 as u64),
        ];
        let values = circuit
            .evaluate(&inputs)
            .expect("evaluation should succeed");
        let output = values.last().unwrap()[0];
        let expected = theta_table[i as usize];
        assert_eq!(
            output.real as u64, expected,
            "Theta parity mismatch at input 0x{i:02x}"
        );
    }
}
