//! HyperNova / ProtoStar baseline — classical recursion cost model.
//!
//! Status: **Not natively implemented**. Uses per-constraint cost extrapolation from
//! published Nova/HyperNova papers (ePrint 2021/1027 and follow-ups).
//!
//! This baseline is **not post-quantum secure** (ClassicalDiscreteLog assumption).

use crate::cost_model::{FixtureShape, Projection};
use crate::metrics::{
    BaselineAssumption, BaselineConfig, BaselineMetrics, BaselineRunner, BaselineStatus,
};
use crate::BridgeFixture;
use anyhow::Result;

/// HyperNova/ProtoStar cost-model adapter.
#[derive(Debug, Clone, Copy)]
pub struct HyperNovaRunner;

impl HyperNovaRunner {
    pub fn new() -> Self {
        Self
    }
}

impl BaselineRunner for HyperNovaRunner {
    fn name(&self) -> &'static str {
        "hypernova"
    }

    fn assumption(&self) -> BaselineAssumption {
        BaselineAssumption::ClassicalDiscreteLog
    }

    fn status(&self) -> BaselineStatus {
        BaselineStatus::PaperCostModel
    }

    fn run(&self, fixture: &BridgeFixture, _config: &BaselineConfig) -> Result<BaselineMetrics> {
        let shape = FixtureShape::from_fixture(fixture);
        let projection = Projection::hypernova(shape);
        let mut metrics = BaselineMetrics::new(
            format!("depth{}", fixture.depth),
            self.name(),
            self.assumption(),
            self.status(),
            false, // implemented_native
            true,  // cost_model_only
            format!(
                "Classical recursion baseline (Nova/HyperNova/ProtoStar). Deterministic cost model; NOT post-quantum secure. Native integration not attempted because adapting the EVM bridge relation to a Nova-style R1CS instance remains a separate circuit engineering task. relation_constraints={}, raw_keccak_constraints={}",
                shape.relation_constraints, shape.raw_keccak_constraints
            ),
        );
        metrics.prover_ms = Some(projection.prover_ms);
        metrics.verifier_ms = Some(projection.verifier_ms);
        metrics.proof_bytes = Some(projection.proof_bytes);
        metrics.constraint_count = Some(projection.constraint_count);
        Ok(metrics)
    }
}
