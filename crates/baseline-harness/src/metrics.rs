//! Baseline metrics and runner trait definitions for SOTA baseline harness.
//!
//! This module defines the common types used to represent baseline assumptions,
//! execution status, measured metrics, and the `BaselineRunner` trait that all
//! baseline adapters must implement.
//!
//! ## Design
//!
//! - `BaselineAssumption`: Classifies the cryptographic hardness assumption behind
//!   the proof system (post-quantum lattice, classical discrete log, hybrid, or unknown).
//! - `BaselineStatus`: Records how the metric row was obtained (native measurement,
//!   external reproduction, paper cost model, or unavailable).
//! - `BaselineMetrics`: Complete row for a single `(fixture, baseline)` pair.
//! - `BaselineConfig`: Configuration options passed to runners (timeouts, external binary paths).
//! - `BaselineRunner`: Trait that each baseline adapter implements to produce metrics.

use anyhow::Result;
use evm_relation::fixture::BridgeFixture;
use serde::{Deserialize, Serialize};

/// The two Group B scenarios use the same locked engine, not two implementations.
pub fn nightstream_revision() -> Result<&'static str> {
    const REVISION: &str = "90f179e5609a0207c1c3c2be6f4b5a3557d4cf46";
    const SOURCE: &str = "source = \"git+https://github.com/LFDT-Nightstream/Nightstream.git#";
    let lock = include_str!("../../../Cargo.lock");
    for name in ["neo-ajtai", "neo-ccs", "neo-math", "neo-params", "neo-reductions", "neo-transcript"] {
        let name_line = format!("name = \"{name}\"");
        let package = lock.split("[[package]]").find(|p| p.lines().any(|l| l == name_line));
        let revision = package.and_then(|p| p.lines().find_map(|l| l.strip_prefix(SOURCE)))
            .and_then(|s| s.strip_suffix('"'));
        anyhow::ensure!(revision == Some(REVISION), "Group B requires {name} locked to {REVISION}");
    }
    Ok(REVISION)
}

/// Cryptographic assumption class for the baseline proof system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BaselineAssumption {
    /// Classical discrete-log based systems (e.g., Groth16, Nova, HyperNova).
    /// These are **not** post-quantum secure.
    ClassicalDiscreteLog,
    /// Public field-arithmetic GKR transcript; no lattice proof or security-level claim.
    FieldGkr,
    /// Lattice-based backends (e.g., LatticeFold+, Neo, SuperNeo, Symphony).
    PostQuantumLattice,
    /// Hybrid constructions (e.g., classical recursion layered atop a lattice inner proof).
    Hybrid,
    /// Unknown or not yet classified.
    Unknown,
}

/// Evidence status for this baseline row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BaselineStatus {
    /// Ran locally on the same hardware, with the same fixture inputs.
    NativeMeasured,
    /// Executed externally by another research group; raw logs available.
    ExternalReproduced,
    /// Computed from published formulas and parameter tables in the primary paper.
    PaperCostModel,
    /// Implementation is not public or cannot be adapted to the bridge relation.
    NotAvailable,
    /// An attempted execution failed; never a successful timing sample.
    ExecutionFailed,
}

/// Metrics row for one baseline on one fixture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineMetrics {
    /// Fixture identifier (e.g., "depth6", "depth8", or filename stem).
    pub fixture_id: String,
    /// Baseline name (e.g., "pi_univ", "hypernova", "latticefold_plus").
    pub baseline: String,
    /// Cryptographic assumption class.
    pub assumption: BaselineAssumption,
    /// Evidence status for this row.
    pub status: BaselineStatus,
    /// True if native code was executed locally.
    pub implemented_native: bool,
    /// True if this row is a paper cost model only (no native execution).
    pub cost_model_only: bool,
    /// Actual work performed, distinct from the family or adapter name.
    pub scenario: Option<String>,
    /// One-based repetition in the requested scenario.
    pub repetition: Option<usize>,
    /// Pinned upstream source revision for the Nightstream backend stress scenarios.
    pub nightstream_revision: Option<String>,
    /// Prover wall-clock time in milliseconds (including circuit build if applicable).
    pub prover_ms: Option<f64>,
    /// Native verifier time only on success, or a projection on `PaperCostModel` rows.
    pub verifier_ms: Option<f64>,
    /// Result of public GKR proof verification; `None` means not attempted.
    pub gkr_public_verify_ok: Option<bool>,
    /// Statement hash/domain binding check, not a proof verification.
    pub statement_hash_check_ok: Option<bool>,
    pub statement_hash_check_ms: Option<f64>,
    /// Peak RSS memory usage during prover in megabytes.
    pub peak_rss_mb: Option<f64>,
    /// Binary proof bytes in `proof_encoding`, or projected bytes for a cost-model row.
    pub proof_bytes: Option<u64>,
    pub proof_encoding: Option<String>,
    /// Presentation only; not binary proof bytes and not ABI calldata.
    pub proof_json_pretty_bytes: Option<u64>,
    /// Bytes of an actual encoded on-chain call. `None` if not produced.
    pub calldata_bytes: Option<u64>,
    /// Total constraint count (R1CS/LR1CS gates) of the proven relation.
    pub constraint_count: Option<u64>,
    /// Human-readable notes (paper citation, integration blockers, etc.).
    pub notes: String,
}

impl BaselineMetrics {
    /// Create a new metrics row with all fields.
    pub fn new(
        fixture_id: impl Into<String>,
        baseline: impl Into<String>,
        assumption: BaselineAssumption,
        status: BaselineStatus,
        implemented_native: bool,
        cost_model_only: bool,
        notes: impl Into<String>,
    ) -> Self {
        Self {
            fixture_id: fixture_id.into(),
            baseline: baseline.into(),
            assumption,
            status,
            implemented_native,
            cost_model_only,
            scenario: None,
            repetition: None,
            nightstream_revision: None,
            prover_ms: None,
            verifier_ms: None,
            gkr_public_verify_ok: None,
            statement_hash_check_ok: None,
            statement_hash_check_ms: None,
            peak_rss_mb: None,
            proof_bytes: None,
            proof_encoding: None,
            proof_json_pretty_bytes: None,
            calldata_bytes: None,
            constraint_count: None,
            notes: notes.into(),
        }
    }
}

/// Configuration passed to baseline runners.
#[derive(Debug, Clone, Default)]
pub struct BaselineConfig {
    /// Timeout in seconds for the prover run.
    pub timeout_secs: Option<u64>,
    /// Path to any external binary needed by the baseline (if applicable).
    pub external_binary_path: Option<std::path::PathBuf>,
    /// Whether cost-model fallback is allowed if native execution fails.
    pub allow_cost_model_fallback: bool,
}

/// Trait that all baseline adapters must implement.
///
/// Each adapter is responsible for either:
/// - Running a native implementation on the given fixture and measuring performance, or
/// - Computing a paper-based cost model estimate when native execution is unavailable.
pub trait BaselineRunner {
    /// Human-readable baseline name (e.g., "pi_univ", "hypernova").
    fn name(&self) -> &'static str;

    /// Cryptographic assumption class for this baseline.
    fn assumption(&self) -> BaselineAssumption;

    /// Default evidence status for this runner; may be overridden per-fixture in `run`.
    fn status(&self) -> BaselineStatus;

    /// Run the baseline on the given fixture, returning metrics.
    ///
    /// Implementations should set `implemented_native` and `cost_model_only` to
    /// accurately reflect how the metrics were produced.
    fn run(&self, fixture: &BridgeFixture, config: &BaselineConfig) -> Result<BaselineMetrics>;
}
