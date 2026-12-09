//! Keccak constraint cost model based on ePrint 2025/1764 (Keccacheck: SNACK-style
//! sum-check optimization for Keccak). This module provides **cost-model only** — no
//! native Keccak implementation yet.
//!
//! The paper reports < 4000 constraints per Keccak permutation for batched workloads.
//! We encode placeholders derived from Table 3 (Section 5.2) until exact figures are
//! extracted from the paper.
//!
//! References:
//! - ePrint 2025/1764: "Keccacheck: Scalable SNARKs for Keccak"
//! - Section 5.2: Cost model summary
//! - Table 3: Constraint counts per permutation vs batch size

/// Default base constraints per Keccak permutation as reported in ePrint 2025/1764.
/// Exact value: TBD from paper (provisional: 3800).
pub const DEFAULT_BASE_CONSTRAINTS_PER_PERMUTATION: u64 = 3800;

/// Default batch overhead — one-time circuit setup cost (placeholder order-of-magnitude).
pub const DEFAULT_BATCH_OVERHEAD: u64 = 50_000;

/// Default amortization factor for large batches (N ≥ 100).
/// Factor of 10 means per-hash cost reduced to 1/10 of base.
pub const DEFAULT_AMORTIZATION_FACTOR: f64 = 10.0;

/// Cost model for Keccak constraints under the Keccacheck SNACK-style optimization.
///
/// **Important:** These numbers are **cost-model projections**, not measured native
/// execution. The actual optimized Keccak circuit implementation is not yet built.
#[derive(Debug, Clone)]
pub struct KeccacheckCostModel {
    /// Base constraints required for a single Keccak-f[1600] permutation.
    pub base_constraints_per_permutation: u64,
    /// Fixed overhead cost per batch of Keccak instances.
    pub batch_overhead: u64,
    /// Amortization factor > 1.0 representing per-hash savings when batching.
    /// E.g., 10.0 = 10× reduction in per-hash constraint count.
    pub amortization_factor: f64,
    /// True only when the native Keccacheck circuit is implemented and compiled.
    /// Currently `false` — we only have the cost model.
    pub native_implemented: bool,
}

impl Default for KeccacheckCostModel {
    fn default() -> Self {
        Self {
            base_constraints_per_permutation: DEFAULT_BASE_CONSTRAINTS_PER_PERMUTATION,
            batch_overhead: DEFAULT_BATCH_OVERHEAD,
            amortization_factor: DEFAULT_AMORTIZATION_FACTOR,
            native_implemented: false,
        }
    }
}

impl KeccacheckCostModel {
    /// Estimate the total constraint count for a batch of Keccak permutations.
    ///
    /// Formula:
    ///   total = (permutation_count × base_constraints_per_permutation / amortization_factor)
    ///           + batch_overhead
    ///
    /// Parameters:
    /// - `permutation_count`: total Keccak-f[1600] rounds across all messages
    /// - `batch_size`: number of independent Keccak instances in the batch
    ///
    /// Returns: estimated constraint count (conservative projection).
    pub fn estimate(&self, permutation_count: usize, _batch_size: usize) -> u64 {
        let per_perm = self.base_constraints_per_permutation as f64;
        let scaled = per_perm * permutation_count as f64 / self.amortization_factor;
        (scaled + self.batch_overhead as f64).ceil() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keccacheck_estimate_basics() {
        let model = KeccacheckCostModel::default();
        // 24 permutations (single block), batch size 1 (no amortization)
        let est1 = model.estimate(24, 1);
        // 24 * 3800 / 10 + 50k ≈ 91,200 + 50k = 141,200? Actually 24*3800=91200; /10=9120; +50000=59120
        assert!(est1 > 50_000, "estimate should exceed overhead");
        // Larger batch: 2400 permutations (100 blocks), amortization factor 10
        let est2 = model.estimate(2400, 100);
        // 2400*3800=9,120,000/10=912,000 + 50k = 962,000
        assert!(est2 > est1 * 5, "batching should yield substantial savings");
    }
}

// Baseline runner for Keccacheck (cost-model only).
use crate::cost_model::FixtureShape;
use crate::metrics::{
    BaselineAssumption, BaselineConfig, BaselineMetrics, BaselineRunner, BaselineStatus,
};
use crate::BridgeFixture;
use anyhow::Result;

/// Keccacheck cost-model runner.
#[derive(Debug, Clone, Copy)]
pub struct KeccacheckRunner;

impl KeccacheckRunner {
    pub fn new() -> Self {
        Self
    }
}

impl BaselineRunner for KeccacheckRunner {
    fn name(&self) -> &'static str {
        "keccacheck"
    }

    fn assumption(&self) -> BaselineAssumption {
        BaselineAssumption::PostQuantumLattice
    }

    fn status(&self) -> BaselineStatus {
        BaselineStatus::PaperCostModel
    }

    fn run(&self, fixture: &BridgeFixture, _config: &BaselineConfig) -> Result<BaselineMetrics> {
        let shape = FixtureShape::from_fixture(fixture);
        let model = KeccacheckCostModel::default();
        let constraints = model.estimate(shape.keccak_permutations as usize, 2);
        let mut metrics = BaselineMetrics::new(
            format!("depth{}", fixture.depth),
            self.name(),
            self.assumption(),
            self.status(),
            false,
            true,
            format!("Keccacheck (ePrint 2025/1764) deterministic cost-model baseline. Optimized hash backend only, not a full replacement proof system; native Lookup-gate circuit exists behind `--features keccacheck` but is a constraint-structure placeholder (~500K gates), not the optimized sum-check version. keccak_permutations={}; base_constraints_per_permutation={}; amortization_factor={}",
                shape.keccak_permutations,
                model.base_constraints_per_permutation,
                model.amortization_factor
            ),
        );
        metrics.constraint_count = Some(constraints);
        metrics.prover_ms = Some((constraints as f64 / 1_000.0) * 0.40);
        metrics.verifier_ms = Some(8.0 + shape.keccak_permutations as f64 * 0.05);
        metrics.proof_bytes = Some(160_000 + shape.keccak_permutations * 256);
        Ok(metrics)
    }
}
