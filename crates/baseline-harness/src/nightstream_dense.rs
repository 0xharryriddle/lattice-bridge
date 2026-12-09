//! Bare Nightstream reduction over a 4,000-row dense zero R1CS at both depths.
//! These timings are neither Symphony nor a bridge proof.
//!
//! ## Features
//! - `nightstream`: enables the Nightstream git dependency chain

use crate::metrics::{
    BaselineAssumption, BaselineConfig, BaselineMetrics, BaselineRunner, BaselineStatus,
};
use crate::BridgeFixture;
use anyhow::Result;
#[cfg(feature = "nightstream")]
use anyhow::Context;

pub const SCENARIO: &str = "nightstream_dense_zero_r1cs_4000_bare_reduction";

#[cfg(feature = "nightstream")]
fn run_dense() -> Result<(f64, f64, usize, usize)> {
    use neo_ccs::{r1cs_to_ccs, Mat};
    use neo_math::F;
    use p3_field::PrimeCharacteristicRing;
    let n = 4_000usize;
    let zero = Mat::zero(n, n.next_power_of_two(), F::ZERO);
    let ccs = r1cs_to_ccs(zero.clone(), zero.clone(), zero);
    // Retain the historical transcript domain for this separately labelled bare workload.
    crate::superneo_native::native::run_bare(&ccs, b"latticeguard-symphony")
}

impl NightstreamDenseRunner {
    pub fn new() -> Self {
        Self
    }

    pub fn run_native(&self, fixture: &BridgeFixture) -> Result<BaselineMetrics> {
        #[cfg(not(feature = "nightstream"))]
        {
            let mut m = BaselineMetrics::new(format!("depth{}", fixture.depth), self.name(),
                self.assumption(), self.status(), false, false, "requires --features nightstream");
            m.scenario = Some(SCENARIO.into());
            return Ok(m);
        }
        #[cfg(feature = "nightstream")]
        {
            let revision = crate::metrics::nightstream_revision()?;
            let (prove_ms, verify_ms, proof_size, constraints) =
                run_dense().context("Nightstream capped zero-R1CS run")?;
            let mut m = BaselineMetrics::new(
                format!("depth{}", fixture.depth),
                self.name(),
                BaselineAssumption::PostQuantumLattice,
                BaselineStatus::NativeMeasured,
                true,  // native implementation exists
                false, // not a cost model
                format!(
                    "Bare reduction only, no opening. Nightstream dense zero R1CS, setup seed 42; {constraints} rows identical at both depths. Not Symphony or a bridge proof."
                ),
            );
            m.prover_ms = Some(prove_ms);
            m.verifier_ms = Some(verify_ms);
            m.proof_bytes = Some(proof_size as u64);
            m.constraint_count = Some(constraints as u64);
            m.scenario = Some(SCENARIO.into());
            m.nightstream_revision = Some(revision.into());
            m.proof_encoding = Some("nightstream_reduction_only_bincode".into());
            Ok(m)
        }
    }
}

#[derive(Default)]
pub struct NightstreamDenseRunner;

impl BaselineRunner for NightstreamDenseRunner {
    fn name(&self) -> &'static str {
        "nightstream_dense_stress"
    }
    fn assumption(&self) -> BaselineAssumption {
        BaselineAssumption::PostQuantumLattice
    }
    fn status(&self) -> BaselineStatus {
        if cfg!(feature = "nightstream") { BaselineStatus::NativeMeasured } else { BaselineStatus::NotAvailable }
    }
    fn run(&self, fixture: &BridgeFixture, _config: &BaselineConfig) -> Result<BaselineMetrics> {
        self.run_native(fixture)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg_attr(feature = "nightstream", ignore = "requires explicit dense stress-run admission")]
    fn dense_stress_is_unavailable_without_backend() {
        let runner = NightstreamDenseRunner::new();
        let fixture = BridgeFixture {
            seed: 0,
            variant: "basic".into(),
            depth: 6,
        };
        let result = runner.run_native(&fixture);
        assert!(result.is_ok(), "Nightstream dense stress: {:?}", result.err());
        let m = result.unwrap();
        #[cfg(not(feature = "nightstream"))]
        {
            assert_eq!(m.status, BaselineStatus::NotAvailable);
            assert!(!m.implemented_native);
            assert!(m.prover_ms.is_none() && m.verifier_ms.is_none() && m.proof_bytes.is_none());
        }
        #[cfg(feature = "nightstream")]
        {
            assert_eq!(m.status, BaselineStatus::NativeMeasured);
            assert!(m.prover_ms.unwrap() > 0.0);
            assert!(m.verifier_ms.unwrap() > 0.0);
            assert!(m.proof_bytes.unwrap() > 0);
        }
    }
}
