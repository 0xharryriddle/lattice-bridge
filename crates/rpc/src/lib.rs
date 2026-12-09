//! # RPC Crate - Distributed deVirgo Communication Layer
//!
//! This crate provides both HTTP/JSON and gRPC infrastructure for coordinating
//! distributed proof generation between Master (Orchestrator) and Worker nodes.
//!
//! ## Features
//!
//! - **http** (default): HTTP/JSON REST API - simple, works with curl, no protobuf
//! - **grpc** (optional): gRPC binary protocol - efficient, but requires protobuf compilation
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────┐
//! │                        Master Node (Orchestrator)                        │
//! │  ┌─────────────────────────────────────────────────────────────────┐   │
//! │  │                         Orchestrator                              │   │
//! │  │  - Manages worker connections                                    │   │
//! │  │  - Broadcasts tasks with barrier sync                            │   │
//! │  │  - Aggregates partial proofs                                     │   │
//! │  └─────────────────────────────────────────────────────────────────┘   │
//! └───────────────────────────────┬─────────────────────────────────────────┘
//!                                 │ gRPC (tonic)
//!          ┌──────────────────────┼──────────────────────┐
//!          │                      │                      │
//!          ▼                      ▼                      ▼
//! ┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐
//! │   Worker 0      │   │   Worker 1      │   │   Worker N      │
//! │ DeVirgoWorker   │   │ DeVirgoWorker   │   │ DeVirgoWorker   │
//! │   Service       │   │   Service       │   │   Service       │
//! └─────────────────┘   └─────────────────┘   └─────────────────┘
//! ```
//!
//! ## Trace Configuration (Hybrid Mode)
//!
//! The system supports two trace generation modes:
//!
//! 1. **DETERMINISTIC_SEED**: Workers generate traces from a seed (for benchmarks)
//! 2. **INPUT_STREAM**: Workers receive input data and expand locally (for production)
//!
//! ## Usage
//!
//! ### Starting a Worker
//!
//! ```rust,ignore
//! use rpc::server::{WorkerServerConfig, start_worker_server};
//!
//! #[tokio::main]
//! async fn main() {
//!     let config = WorkerServerConfig {
//!         bind_addr: "0.0.0.0:50051".parse().unwrap(),
//!         worker_id: 0,
//!         total_workers: 4,
//!         name: "worker-0".to_string(),
//!         max_concurrent_requests: 100,
//!     };
//!     start_worker_server(config).await.unwrap();
//! }
//! ```
//!
//! ### Using the Orchestrator
//!
//! ```rust,ignore
//! use rpc::client::{Orchestrator, OrchestratorConfig};
//! use rpc::proto::TraceConfig;
//!
//! #[tokio::main]
//! async fn main() {
//!     let config = OrchestratorConfig {
//!         worker_endpoints: vec![
//!             "http://worker-0:50051".to_string(),
//!             "http://worker-1:50051".to_string(),
//!         ],
//!         ..Default::default()
//!     };
//!
//!     let mut orchestrator = Orchestrator::new(config);
//!     orchestrator.connect().await.unwrap();
//!
//!     let result = orchestrator.generate_distributed_proof(
//!         8,        // num_layers
//!         1 << 16,  // gates_per_layer
//!         TraceConfig::DeterministicSeed,
//!         12345,    // seed
//!     ).await.unwrap();
//!
//!     println!("Proof generated in {:?}", result.total_time);
//! }
//! ```

#![allow(dead_code)]
#![allow(unused_variables)]
#![allow(clippy::derive_partial_eq_without_eq)]
#![allow(clippy::manual_clamp)]
#![allow(clippy::needless_range_loop)]

// HTTP/JSON server (default)
pub mod admission_metrics;
pub mod admission_middleware;
pub mod http_server;
pub mod transport_guard;

// Poseidon M61 hash (matches on-chain verifier)
pub mod poseidon_m61;

// Metrics
pub mod metrics;

// gRPC server (optional, feature-gated)
#[cfg(feature = "grpc")]
pub mod proto {
    tonic::include_proto!("devirgo");
}

#[cfg(feature = "grpc")]
pub mod client;
#[cfg(feature = "grpc")]
pub mod server;

pub mod codec;

pub const DEVIRGO_TRANSCRIPT_DOMAIN: &[u8] = b"latticebridge";

/// Create a standard Fiat-Shamir transcript for proof generation/verification.
pub fn devirgo_transcript() -> devirgo::Transcript {
    devirgo::Transcript::new(DEVIRGO_TRANSCRIPT_DOMAIN)
}

// HTTP re-exports (default)
pub use http_server::{
    start_http_server, AggregateExactBatchPartitionedResponse, AggregateExactBatchRequest,
    AggregateExactBatchResponse, AggregateExactSingleRequest, AggregateExactSingleResponse,
    CircuitShard, CommitPolyRequest, CommitPolyResponse, ComputeLayerRequest, ComputeLayerResponse,
    FieldElementJson, FriCommitment, FriLayer, FriQueryResponse, HealthRequest, HealthResponse,
    HttpServerConfig, LayerProof, MerkleProof, PolynomialData, ProveRequest, ProveResponse,
    SumcheckRound, SyncRequest, SyncResponse, TraceConfig, VerifyAggregatedRequest,
    VerifyAggregatedResponse, VerifyRequest, VerifyResponse, WorkerIdentity,
};

// gRPC re-exports (optional)
#[cfg(feature = "grpc")]
pub use client::{DistributedProofResult, Orchestrator, OrchestratorConfig, OrchestratorError};
#[cfg(feature = "grpc")]
pub use server::{start_worker_server, DeVirgoWorkerService, WorkerServerConfig};

#[cfg(feature = "grpc")]
pub use proto::{
    CommitRequest, CommitResponse, FieldElementBytes, HealthRequest as GrpcHealthRequest,
    HealthResponse as GrpcHealthResponse, LayerRequest, LayerResponse,
};

// Codec is shared between HTTP and gRPC
pub use codec::{
    CodecError, FieldElementBatch, IntermediateLayerData, SerializableFieldElement,
    SerializablePolynomial, WorkerIntermediateData,
};

/// Version information
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Prelude for common imports
pub mod prelude {
    // HTTP exports (default)
    pub use super::http_server::{
        start_http_server, CommitPolyRequest, CommitPolyResponse, ComputeLayerRequest,
        ComputeLayerResponse, HealthRequest, HealthResponse, HttpServerConfig, TraceConfig,
        WorkerIdentity,
    };

    // gRPC exports (optional)
    #[cfg(feature = "grpc")]
    pub use super::client::{Orchestrator, OrchestratorConfig};
    #[cfg(feature = "grpc")]
    pub use super::server::{start_worker_server, WorkerServerConfig};
}
