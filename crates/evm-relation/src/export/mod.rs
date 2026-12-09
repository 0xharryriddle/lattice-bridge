//! Public component evidence: an exact circuit instance, its layer-zero assignment,
//! and an all-zero required output. No separate private witness or finality proof.

use crate::ir::BridgeWitness;
use devirgo::{LayeredCircuit, field::FieldElement};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Public research circuit bundle. No transfer or exit application predicate is implied.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportedCircuit {
    pub circuit: LayeredCircuit,
    /// The complete assignment, in circuit input-gate order.
    pub inputs: Vec<FieldElement>,
}

impl ExportedCircuit {
    /// The required predicate, never an output selected by evaluating a prover's input.
    pub fn required_output(&self) -> Vec<FieldElement> {
        vec![FieldElement::new(0); self.circuit.output_layer().map_or(0, |l| l.gates.len())]
    }
}

/// Export configuration flags.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportConfig {
    pub emit_json: bool,
    pub out_dir: PathBuf,
    pub dry_run: bool,
}

impl Default for ExportConfig {
    fn default() -> Self {
        Self {
            emit_json: false,
            out_dir: PathBuf::from("output/circuits"),
            dry_run: false,
        }
    }
}

/// Export local public component evidence. Token and exit applications have separate
/// component projections; they do not have an authorization predicate to export.
pub fn export_bridge_witness(
    witness: BridgeWitness,
    config: ExportConfig,
) -> Result<ExportedCircuit, ExportError> {
    if matches!(&witness, BridgeWitness::Token(_) | BridgeWitness::Exit(_)) {
        return Err(ExportError::CircuitError("token/exit authorization is not implemented; use component_circuit for local evidence".into()));
    }
    let (circuit, inputs) = witness.circuit_with_inputs().map_err(|e| ExportError::CircuitError(e.to_string()))?;
    let bundle = ExportedCircuit { circuit, inputs };
    if config.emit_json && !config.dry_run {
        use std::io::Write;
        std::fs::create_dir_all(&config.out_dir)?;
        let file = std::fs::File::create_new(config.out_dir.join("bridge-circuit.json"))?;
        let mut writer = std::io::BufWriter::new(file);
        serde_json::to_writer(&mut writer, &bundle)?;
        writer.flush()?;
    }
    Ok(bundle)
}

/// Exported circuit bundle error conditions.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serde error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("Circuit construction unsupported: {0}")]
    CircuitError(String),
}
