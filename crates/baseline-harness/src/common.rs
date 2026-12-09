//! Shared utilities for baseline runners.
//!
//! Prepares the canonical bridge circuit, public inputs, and verifier statement
//! from a `BridgeFixture`. These components are reused across all baseline
//! adapters to ensure a fair, reproducible comparison.

use anyhow::Result;
use devirgo::{field::FieldElement as DeVirgoField, LayeredCircuit, DEFAULT_GKR_TRANSCRIPT_DOMAIN};
use folding::GKRVerifierStatement;

use crate::BridgeFixture;

/// Materialize the fixed research relation and the required all-zero residual output.
/// The output is prescribed independently of evaluating or trusting this witness.
pub fn prepare_bridge(
    fixture: &BridgeFixture,
) -> Result<(
    LayeredCircuit,
    Vec<DeVirgoField>,
    GKRVerifierStatement,
    Vec<DeVirgoField>,
)> {
    let witness = fixture.basic_witness()?;
    let (circuit, public_inputs) = witness.circuit_with_inputs()?;
    anyhow::ensure!(circuit.layers[0].gates.len() == public_inputs.len(), "incomplete public wire assignment");
    // The folding adapter consumes the padded MLE domain. A public GKR verifier
    // takes the prefix ending at the last real output gate.
    let output = circuit.output_layer().expect("constructed relation has an output layer");
    let public_output = vec![DeVirgoField::new(0); 1 << output.bit_length];
    let statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        public_inputs.clone(),
        DEFAULT_GKR_TRANSCRIPT_DOMAIN,
    );

    Ok((circuit, public_inputs, statement, public_output))
}

/// Calculate total number of gates in a circuit (used for constraint-count metric).
pub fn count_gates(circuit: &LayeredCircuit) -> u64 {
    circuit.layers.iter().map(|l| l.gates.len() as u64).sum()
}
