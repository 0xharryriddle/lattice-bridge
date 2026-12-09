//! Bare Nightstream reduction over empty sparse matrices at historical row dimensions.
//! This stress workload has no terminal opening and encodes no bridge relation.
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

pub const SCENARIO: &str = "nightstream_empty_sparse_ccs_bare_reduction";

#[cfg(feature = "nightstream")]
pub(crate) mod native {
    use anyhow::{Context, Result};
    use neo_ajtai::{setup as ajtai_setup, AjtaiSModule};
    use neo_ccs::{
        traits::SModuleHomomorphism, CcsClaim, CcsMatrix, CcsStructure, CcsWitness, CscMat, Mat,
        SparsePoly, Term,
    };
    use neo_math::{D, F};
    use neo_params::NeoParams;
    use neo_reductions::api::{prove, verify, FoldingMode};
    use neo_transcript::{Poseidon2Transcript, Transcript};
    use p3_field::PrimeCharacteristicRing;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha8Rng;
    use std::sync::Arc;
    use std::time::Instant;

    pub fn run_superneo_native(depth: usize) -> Result<(f64, f64, usize, usize)> {
        let shape = crate::cost_model::FixtureShape::from_fixture(&crate::BridgeFixture {
            seed: 42,
            variant: "basic".into(),
            depth,
        });
        let n = shape.relation_constraints as usize; // ~392K
        let m = n.next_power_of_two().max(D);
        // Zero R1CS via sparse CCS: three empty CSC matrices, f = X0*X1 - X2
        let empty_csc = CscMat {
            nrows: n,
            ncols: m,
            col_ptr: vec![0usize; m + 1],
            row_idx: vec![],
            vals: vec![],
        };
        let zero_mat = CcsMatrix::Csc(empty_csc);
        let f = SparsePoly::new(
            3,
            vec![
                Term {
                    coeff: F::ONE,
                    exps: vec![1, 1, 0],
                },
                Term {
                    coeff: -F::ONE,
                    exps: vec![0, 0, 1],
                },
            ],
        );
        let ccs = CcsStructure::new_sparse(
            vec![zero_mat.clone(), zero_mat.clone(), zero_mat],
            f,
        )
        .context("CCS new_sparse")?;

        run_bare(&ccs, b"latticeguard-superneo")
    }

    pub(crate) fn run_bare(ccs: &CcsStructure<F>, domain: &'static [u8]) -> Result<(f64, f64, usize, usize)> {
        let (n, m) = (ccs.n, ccs.m);
        let public_in = 10;
        let params = NeoParams::goldilocks_auto_r1cs_ccs(n).context("auto params")?;
        // Preserve the historical commitment dimensions, including the dense compatibility layout.
        let m_commit = if m % D == 0 { m / D } else { m };
        let kappa = params.kappa as usize;
        let mut rng = ChaCha8Rng::seed_from_u64(42);
        let pp = ajtai_setup(&mut rng, D, kappa, m_commit).context("Ajtai setup")?;
        let log = AjtaiSModule::new(Arc::new(pp));

        // The zero matrices admit this all-ones witness at either fixture dimension.
        let x = vec![F::ONE; public_in];
        let w = vec![F::ONE; m - public_in];
        let mut Z = Mat::zero(D, m_commit, F::ZERO);
        for c in 0..m {
            let block = if m % D == 0 { c / D } else { c };
            Z[(c % D, block)] = F::ONE;
        }
        let c = log.commit(&Z);
        let claim = CcsClaim {
            m_in: public_in,
            x,
            c,
        };
        let witness = CcsWitness { w, Z };

        // Prove
        let mut tr = Poseidon2Transcript::new(domain);
        let t0 = Instant::now();
        let (outputs, proof) = prove(
            FoldingMode::Optimized,
            &mut tr,
            &params,
            ccs,
            std::slice::from_ref(&claim),
            &[witness],
            &[],
            &[],
            &log,
        )
        .context("prove")?;
        let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

        // Verify
        let mut tr2 = Poseidon2Transcript::new(domain);
        let t1 = Instant::now();
        let valid = verify(
            FoldingMode::Optimized,
            &mut tr2,
            &params,
            ccs,
            &[claim],
            &[],
            &outputs,
            &proof,
        )
        .context("verify")?;
        let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;

        anyhow::ensure!(valid, "SuperNeo verify false");

        let proof_size = bincode::serialized_size(&proof)? as usize;
        Ok((prove_ms, verify_ms, proof_size, n))
    }
}

impl SuperNeoNativeRunner {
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
                native::run_superneo_native(fixture.depth).context("SuperNeo native run")?;
            let mut m = BaselineMetrics::new(
                format!("depth{}", fixture.depth),
                self.name(),
                BaselineAssumption::PostQuantumLattice,
                BaselineStatus::NativeMeasured,
                true,  // native implementation exists
                false, // not a cost model
                format!(
                    "Bare reduction only, no opening. Empty sparse CCS, setup seed 42; {constraints} historical rows; not a bridge proof."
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

pub struct SuperNeoNativeRunner;

impl BaselineRunner for SuperNeoNativeRunner {
    fn name(&self) -> &'static str {
        "nightstream_sparse_stress"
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
    #[cfg_attr(feature = "nightstream", ignore = "requires explicit multi-GiB stress-run admission")]
    fn test_superneo_native_prove_and_verify() {
        let runner = SuperNeoNativeRunner::new();
        let fixture = BridgeFixture {
            seed: 0,
            variant: "basic".into(),
            depth: 6,
        };
        let result = runner.run_native(&fixture);
        assert!(
            result.is_ok(),
            "SuperNeo native run failed: {:?}",
            result.err()
        );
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
            assert!(m.prover_ms.unwrap() > 0.0, "prover must run");
            assert!(m.verifier_ms.unwrap() > 0.0, "verifier must run");
        }
    }
}
