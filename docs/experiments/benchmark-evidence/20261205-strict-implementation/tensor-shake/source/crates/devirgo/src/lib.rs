//! # deVirgo - Distributed Virgo Zero-Knowledge Proof System
//!
//! This crate implements a distributed version of the Virgo zero-knowledge proof system,
//! designed for linear scalability across multiple machines.
//!
//! ## Architecture
//!
//! The system follows a Master-Worker architecture:
//! - **Master (P0)**: Coordinates the proof generation, aggregates partial proofs
//! - **Workers (P1..PN)**: Compute partial proofs on circuit shards
//!
//! ## Modules
//!
//! - `field`: Finite field arithmetic (Mersenne-61 prime field)
//! - `polynomial`: Polynomial representations and operations
//! - `fft`: Fast Fourier Transform for polynomial evaluation/interpolation
//! - `hash`: Cryptographic hash functions (SHA3, BLAKE3, Poseidon)
//! - `merkle`: Merkle tree commitment scheme
//! - `circuit`: Layered arithmetic circuit representation
//! - `gkr`: GKR interactive proof protocol
//! - `fri`: FRI polynomial commitment scheme (simplified/legacy)
//! - `fri_production`: FRI production implementation with full slice management (legacy)
//! - `fri_poseidon`: **Production FRI with Poseidon hashing** (Option 1: Low Proof Size) - RECOMMENDED
//! - `sumcheck`: Sumcheck protocol implementation
//! - `vpd`: Verifiable Polynomial Delegation commitment scheme
//! - `poly_commit`: Production polynomial commitment with masks and slices
//! - `distributed`: Distributed prover components (Master/Worker/Verifier)
//!
//! ## Production Status
//!
//! | Component | Status | Notes |
//! |-----------|--------|-------|
//! | Field arithmetic | ✅ Production | Mersenne-61, fully tested |
//! | GKR Prover | ✅ Production | Full implementation |
//! | GKR Verifier | ⚠️ Development | Transcript synchronization pending |
//! | FRI (Poseidon) | ✅ Production | Option 1 parameters |
//! | Sumcheck | ✅ Production | Both phases implemented |
//! | Distributed | ⚠️ Development | Basic structure, needs RPC integration |

// Allow unused for development modules that are being built out
#![allow(dead_code)] // TODO: Remove when distributed module is complete
#![allow(unused_variables)] // TODO: Remove when all parameters are used
#![allow(clippy::needless_range_loop)] // Explicit indexing preferred for clarity in crypto code
#![allow(clippy::too_many_arguments)] // Protocol functions require many parameters
#![allow(clippy::suspicious_arithmetic_impl)] // Field arithmetic intentionally wraps
#![allow(clippy::manual_memcpy)] // Explicit loops preferred in protocol code

pub mod circuit;
pub mod circuits;
pub mod constants;
pub mod distributed;
pub mod error;
pub mod fft;
pub mod field;
pub mod fri;
pub mod fri_poseidon;
pub mod fri_production;
pub mod gkr;
pub mod hash;
pub mod merkle;
pub mod poly_commit;
pub mod polynomial;
pub mod poseidon;
pub mod proof_format;
pub mod research_fri;
pub mod research_tensor;
pub mod sumcheck;
pub mod vpd;

// Re-exports for convenience
pub use circuit::{CircuitBuilder, Gate, GateType, Layer, LayeredCircuit};
pub use circuits::{DilithiumCircuit, ECDSACircuit, FalconCircuit, MerkleCircuit};
pub use distributed::{
    Aggregator, DistributedGKRProof, DistributedVerifier, DistributedVerifierConfig, MasterConfig,
    MasterNode, Worker, WorkerConfig,
};
pub use error::{DeVirgoError, Result};
pub use field::{Field, FieldElement};
pub use fri::{FRIProof, FRIProver, FRIVerifier};
pub use fri_poseidon::{
    FRIConfig, FRIPoseidonCommitment, FRIPoseidonProof, FRIPoseidonProver, FRIPoseidonVerifier,
    FRIQueryResponse, FRIRoundCommitment, FRIVerificationWitness,
};
pub use fri_production::{
    CommitPhaseData, FRICommitment, FRIProverProduction, FRIVerifierProduction, QueryResponse,
};
pub use gkr::{GKRProof, GKRProver, GKRVerifier};
pub use hash::{HashDigest, Transcript};
pub use merkle::MerkleTree;
pub use poly_commit::{LDTCommitment, PolyCommitProver, PolyCommitState, PolyCommitVerifier};
pub use polynomial::{LinearPoly, MultilinearPoly, QuadraticPoly};
pub use poseidon::{PoseidonHasher, PoseidonTranscript};
pub use proof_format::{
    compute_statement_hash, GKRProofBundle, DEFAULT_GKR_TRANSCRIPT_DOMAIN, GKR_PROOF_FORMAT_VERSION,
};
pub use sumcheck::{SumcheckProver, SumcheckVerifier};
pub use vpd::{PolyCommit, VPDCommitment, VPDEvalProof, VPDProver, VPDVerifier};

/// Version information
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
