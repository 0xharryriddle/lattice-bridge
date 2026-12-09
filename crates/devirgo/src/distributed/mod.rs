//! Distributed Proving Infrastructure for deVirgo
//!
//! This module implements the master-worker distributed architecture that allows
//! linear scaling of proof generation across multiple machines.
//!
//! ## Architecture
//!
//! - **Master (P0)**: Coordinates proof generation, aggregates partial proofs
//! - **Workers (P1..PN)**: Compute partial proofs on circuit shards
//! - **Verifier**: Verifies the aggregated proof (distribution-transparent)
//!
//! ## Protocol
//!
//! 1. Master shards the circuit trace into N parts
//! 2. Each worker computes partial sumcheck polynomials h_i(x)
//! 3. Master aggregates: h(x) = Σ h_i(x)
//! 4. Master produces final proof (verifier unaware of distribution)

mod aggregator;
mod master;
mod messages;
mod verifier;
mod worker;

pub(crate) const DISTRIBUTED_GKR_TRANSCRIPT_LABEL: &[u8] = b"devirgo_distributed_gkr";
pub(crate) const DISTRIBUTED_FRI_TRANSCRIPT_LABEL: &[u8] = b"devirgo_distributed_fri";

pub use aggregator::{Aggregator, AggregatorTrait};
pub use master::{DistributedGKRProof, MasterConfig, MasterNode};
pub use messages::*;
pub use verifier::{
    verify_aggregated_fri, verify_sumcheck_aggregation, DistributedVerifier,
    DistributedVerifierConfig,
};
pub use worker::{Worker, WorkerConfig, WorkerTrait};

use crate::circuit::LayeredCircuit;
use crate::error::Result;
use crate::field::FieldElement;
use crate::gkr::GKRProof;

/// Trait for distributed prover implementations
pub trait DistributedProver {
    /// Generate a proof using distributed workers
    fn prove_distributed(
        &mut self,
        circuit: &LayeredCircuit,
        inputs: &[FieldElement],
        num_workers: usize,
    ) -> Result<GKRProof>;
}

/// Worker identifier
pub type WorkerId = u32;

/// Shard identifier for partitioned data
pub type ShardId = u32;
