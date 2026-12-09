//! Pi_univ EVM bridge relation subcrate — witness-complete EVM relation logic.
//! Does **not** replace typed boundary in `lattice-prover/src/`. Provides witness
//! generator and constraint-builder that turns a full EVM execution into a
//! `BridgeProofRequest` compatible with the existing strict `BridgeSubmissionBundle`.

pub mod amb;
pub mod exit;
pub mod export;
pub mod finality;
pub mod fixture;
pub mod ir;
pub mod keccak;
pub mod message;
pub mod mpt;
pub mod receipt;
pub mod relation;
pub mod rlp;
pub mod token;

// Re-export the six subcrates — each has its own pub use inside.
pub use amb::AmbStorageWitness;
pub use exit::*;
pub use finality::*;
pub use fixture::*;
pub use ir::*;
pub use keccak::*;
pub use message::*;
pub use mpt::*;
pub use rlp::*;
pub use token::*;

pub use receipt::*;

#[cfg(test)]
mod relation_tests;

#[derive(Debug, thiserror::Error)]
pub enum EvmRelationError {
    #[error("fixture error: {0}")]
    Fixture(String),
    #[error("RLP error: {0}")]
    Rlp(String),
    #[error("MPT error: {0}")]
    Mpt(String),
    #[error("Keccak overflow: {count} > {limit}")]
    KeccakOverflow { count: u64, limit: u64 },
    #[error("finality: {0}")]
    Finality(String),
    #[error("export: {0}")]
    Export(String),
}
