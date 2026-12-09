//! Neo / SuperNeo baseline — SIMD-friendly CCS folding.
//!
//! Status: **Cost model only** (no native integration).
//! Reference: ePrint 2026/242 (Nguyen & Setty).
//!
//! Neo requires SIMD-shaped witnesses; SuperNeo removes that restriction.
//! For the EVM bridge relation, expressing constraints in CCS may be non-trivial.

use crate::cost_model::{FixtureShape, Projection};
use crate::metrics::{
    BaselineAssumption, BaselineConfig, BaselineMetrics, BaselineRunner, BaselineStatus,
};
use crate::BridgeFixture;
use anyhow::Result;

/// Neo / SuperNeo cost-model adapter.
#[derive(Debug, Clone, Copy)]
pub struct NeoSuperNeoRunner;

impl NeoSuperNeoRunner {
    pub fn new() -> Self {
        Self
    }
}

impl BaselineRunner for NeoSuperNeoRunner {
    fn name(&self) -> &'static str {
        "neo_superneo"
    }

    fn assumption(&self) -> BaselineAssumption {
        BaselineAssumption::PostQuantumLattice
    }

    fn status(&self) -> BaselineStatus {
        BaselineStatus::PaperCostModel
    }

    fn run(&self, fixture: &BridgeFixture, _config: &BaselineConfig) -> Result<BaselineMetrics> {
        let shape = FixtureShape::from_fixture(fixture);
        let ccs_conversion_feasible = fixture.variant == "basic";
        let projection = Projection::neo_superneo(shape, ccs_conversion_feasible);
        let variant = if ccs_conversion_feasible {
            "neo_cost_model"
        } else {
            "superneo_cost_model"
        };
        let mut metrics = BaselineMetrics::new(
            format!("depth{}", fixture.depth),
            self.name(),
            self.assumption(),
            self.status(),
            false,
            true,
            format!(
                "Neo/SuperNeo (ePrint 2026/242) deterministic cost model. variant={variant}; ccs_conversion_feasible={ccs_conversion_feasible}; simd_restriction={}; native measurement not available in this repo.",
                ccs_conversion_feasible
            ),
        );
        metrics.prover_ms = Some(projection.prover_ms);
        metrics.verifier_ms = Some(projection.verifier_ms);
        metrics.proof_bytes = Some(projection.proof_bytes);
        metrics.constraint_count = Some(projection.constraint_count);
        Ok(metrics)
    }
}
