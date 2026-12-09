//! # Baseline Harness
//!
//! Unified benchmarking framework for comparing the Pi_univ bridge prover against
//! state-of-the-art zero-knowledge proof systems.
//!
//! ## Architecture
//!
//! The harness defines a `BaselineRunner` trait that all baseline adapters implement.
//! A runner consumes a `BridgeFixture`, produces `BaselineMetrics`, and writes a
//! comparison CSV via the `baseline_compare` binary.
//!
//! ## Baseline Adapters
//!
//! - **pi_univ** — our own system (native measured)
//! - **hypernova** — classical Nova/HyperNova/ProtoStar (paper cost model)
//! - **latticefold_plus** — LatticeFold+ (cost model or native if available)
//! - **neo_superneo** — Neo/SuperNeo CCS-based folding (cost model)
//! - **symphony** — Symphony external hash commitments (cost model)
//! - **keccacheck** — optimized Keccak primitives (cost model only)
//!
//! ## Usage
//!
//! ```bash
//! # Generate comparison for depth-6 and depth-8 fixtures
//! cargo run --release --bin baseline_compare -- \
//!   --fixtures fixtures/evm-bridge/depth6.json,fixtures/evm-bridge/depth8.json \
//!   --out output/publication-evidence/manual-baselines
//! ```
//!
//! Output: `baseline_comparison.csv` + `baseline_notes.md`.

#![allow(dead_code)]
#![allow(unused_variables)]

/// Baseline metrics, configuration, and runner trait.
pub mod common;
pub mod cost_model;
pub mod metrics;
pub use metrics::{
    BaselineAssumption, BaselineConfig, BaselineMetrics, BaselineRunner, BaselineStatus,
};

/// Pi_univ native runner — our own bridge prover.
pub mod pi_univ;

/// LayeredCircuit → R1CS adapter module.
#[cfg(feature = "nightstream")]
pub mod r1cs_converter;

/// Historical sparse Nightstream dimension stress (bare reduction).
pub mod superneo_native;

/// Historical dense Nightstream dimension stress (not Symphony).
pub mod nightstream_dense;

/// Classical Nova/HyperNova/ProtoStar baseline (cost model).
pub mod hypernova;

/// LatticeFold+ baseline (cost model; native TBD).
pub mod latticefold_plus;

/// Neo/SuperNeo CCS-compatible folding baseline (cost model).
pub mod neo_superneo;

/// Symphony high-arity lattice folding baseline (cost model).
pub mod symphony;

/// Keccacheck optimized hash backend (cost model).
pub mod keccacheck;

// Re-export evm-relation types needed by runners and CLI.
pub use evm_relation::fixture::BridgeFixture;
pub use evm_relation::ir::BridgeWitness;
