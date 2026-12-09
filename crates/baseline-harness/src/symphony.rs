//! Symphony baseline — high-arity lattice folding with external hash commitments.
//!
//! Status: **Cost model only**.
//! Reference: ePrint 2025/1905 (Chen).
//!
//! Symphony can keep Keccak outside the circuit via commitment chaining.

use crate::cost_model::{FixtureShape, Projection};
use crate::metrics::{
    BaselineAssumption, BaselineConfig, BaselineMetrics, BaselineRunner, BaselineStatus,
};
use crate::BridgeFixture;
use anyhow::Result;

/// Symphony cost-model adapter.
#[derive(Debug, Clone, Copy)]
pub struct SymphonyRunner;

impl SymphonyRunner {
    pub fn new() -> Self {
        Self
    }
}

impl BaselineRunner for SymphonyRunner {
    fn name(&self) -> &'static str {
        "symphony"
    }

    fn assumption(&self) -> BaselineAssumption {
        BaselineAssumption::PostQuantumLattice
    }

    fn status(&self) -> BaselineStatus {
        BaselineStatus::PaperCostModel
    }

    fn run(&self, fixture: &BridgeFixture, _config: &BaselineConfig) -> Result<BaselineMetrics> {
        let shape = FixtureShape::from_fixture(fixture);
        let projection = Projection::symphony(shape);
        let mut metrics = BaselineMetrics::new(
            format!("depth{}", fixture.depth),
            self.name(),
            self.assumption(),
            self.status(),
            false,
            true,
            format!(
                "Symphony (ePrint 2025/1905) deterministic cost model. High-arity lattice folding with external commitment chains; keccak_outside_circuit_count={}; keccak_inside_circuit_count=0; native integration not available.",
                shape.keccak_permutations
            ),
        );
        metrics.prover_ms = Some(projection.prover_ms);
        metrics.verifier_ms = Some(projection.verifier_ms);
        metrics.proof_bytes = Some(projection.proof_bytes);
        metrics.constraint_count = Some(projection.constraint_count);
        Ok(metrics)
    }
}
