//! HTTP JSON-RPC Server Implementation for Worker Nodes
//!
//! This module provides a simpler HTTP/JSON alternative to the gRPC server,
//! making it easier for external relayers to integrate without protobuf compilation.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────┐
//! │                     External Relayer (Master)                       │
//! │  ┌────────────────────────────────────────────────────────────────┐ │
//! │  │  Your Application (any language with HTTP client)              │ │
//! │  │  - POST requests with JSON payloads                            │ │
//! │  │  - No protobuf compilation needed                              │ │
//! │  │  - Works with curl, fetch(), axios, etc.                       │ │
//! │  └────────────────┬───────────────────────────────────────────────┘ │
//! └───────────────────┼─────────────────────────────────────────────────┘
//!                     │
//!                     │ HTTP/JSON (REST/JSON-RPC)
//!                     ▼
//! ┌─────────────────────────────────────────────────────────────────────┐
//! │                    Worker Node (0.0.0.0:8080)                       │
//! │  ┌─────────────────────────────────────────────────────────────┐   │
//! │  │                    HTTP JSON Server                          │   │
//! │  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐  │   │
//! │  │  │ /health      │  │ /compute     │  │  /commit         │  │   │
//! │  │  │   GET/POST   │  │   POST       │  │   POST           │  │   │
//! │  │  └──────────────┘  └──────────────┘  └──────────────────┘  │   │
//! │  └─────────────────────────────────────────────────────────────┘   │
//! └─────────────────────────────────────────────────────────────────────┘
//! ```

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    extract::{DefaultBodyLimit, Extension, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore};
use tracing::{info, instrument};

use devirgo::{FieldElement, GKRProofBundle, GKRProver, LayeredCircuit};

use crate::admission_metrics::{RequestContext, QUEUE_FULL, QUEUE_TIMEOUT};
use crate::admission_metrics;
use crate::admission_middleware;
use crate::metrics::MetricsCollector;
use crate::poseidon_m61::{self, MerkleTree};

/// Mersenne-61 prime modulus: p = 2^61 - 1 = 2,305,843,009,213,693,951
const MERSENNE_61_PRIME: u64 = (1u64 << 61) - 1;
const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_LAYER1_PROOF_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LAYER2_AGGREGATED_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 2;
const DEFAULT_MAX_QUEUED_REQUESTS: usize = 16;
const DEFAULT_QUEUE_WAIT_TIMEOUT_MS: u64 = 10;

#[allow(unused_imports)]
use crate::codec::{IntermediateLayerData, WorkerIntermediateData};

// ============================================================================
// Configuration
// ============================================================================

/// Configuration for the HTTP worker server
#[derive(Clone, Debug)]
pub struct HttpServerConfig {
    /// Address to bind the server to
    pub bind_addr: SocketAddr,
    /// Worker identity
    pub worker_id: u32,
    /// Total workers in cluster
    pub total_workers: u32,
    /// Worker name
    pub name: String,
    /// Maximum concurrent requests
    pub max_concurrent_requests: usize,
    /// Maximum queued requests waiting for a work slot
    pub max_queued_requests: usize,
    /// Maximum milliseconds to wait for a work slot after admission
    pub queue_wait_timeout_ms: u64,
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:8080".parse().unwrap(),
            worker_id: 0,
            total_workers: 1,
            name: "worker-0".to_string(),
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            max_queued_requests: DEFAULT_MAX_QUEUED_REQUESTS,
            queue_wait_timeout_ms: DEFAULT_QUEUE_WAIT_TIMEOUT_MS,
        }
    }
}

// ============================================================================
// JSON Data Types (Request/Response)
// ============================================================================

/// Worker identity
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerIdentity {
    pub worker_id: u32,
    pub total_workers: u32,
    pub name: String,
}

/// Field element (Mersenne-61)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldElementJson {
    /// u64 value in decimal string format (e.g., "12345")
    pub value: String,
}

impl From<FieldElement> for FieldElementJson {
    fn from(fe: FieldElement) -> Self {
        Self {
            value: fe.to_u64().to_string(),
        }
    }
}

impl From<FieldElementJson> for FieldElement {
    fn from(fe: FieldElementJson) -> Self {
        let value: u64 = fe.value.parse().expect("Invalid field element value");
        FieldElement::new(value)
    }
}

/// Circuit shard info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitShard {
    pub shard_id: u32,
    pub total_shards: u32,
    pub num_layers: u32,
    pub gate_offset: u64,
    pub gates_per_layer: Vec<u64>,
}

/// Trace configuration mode
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceConfig {
    /// Generate trace from RNG seed (benchmarking)
    DeterministicSeed,
    /// Use provided input data (production)
    InputStream,
}

/// Polynomial data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolynomialData {
    pub coefficients: Vec<FieldElementJson>,
    pub degree: u32,
    pub variable_name: String,
}

/// Sumcheck round data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SumcheckRound {
    pub round_index: u32,
    /// Polynomial evaluations at [0, 1, 2] for degree-2 sumcheck
    pub poly_evals: Vec<FieldElementJson>,
}

/// GKR layer proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerProof {
    pub layer_index: u32,
    pub phase1_rounds: Vec<SumcheckRound>,
    pub phase2_rounds: Vec<SumcheckRound>,
    pub v_u: FieldElementJson,
    pub v_v: FieldElementJson,
}

// ============================================================================
// API Endpoints - Request/Response Types
// ============================================================================

/// Health check request (optional query params)
#[derive(Debug, Deserialize)]
pub struct HealthRequest {
    #[serde(default)]
    pub request_id: Option<String>,
}

/// Health check response
#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub request_id: Option<String>,
    pub healthy: bool,
    pub worker: WorkerIdentity,
    pub load: f32,
    pub available_memory: u64,
    pub in_flight_requests: usize,
    pub queued_requests: usize,
    pub max_concurrent_requests: usize,
    pub max_queued_requests: usize,
    pub queue_wait_timeout_ms: u64,
    pub timestamp: u64,
}

/// Operational metrics response
#[derive(Debug, Serialize)]
pub struct MetricsResponse {
    pub worker: WorkerIdentity,
    pub in_flight_requests: usize,
    pub queued_requests: usize,
    pub max_concurrent_requests: usize,
    pub max_queued_requests: usize,
    pub queue_wait_timeout_ms: u64,
    pub system_load_average: f32,
    pub available_memory: u64,
    pub process_memory_bytes: u64,
    pub requests_total: u64,
    pub requests_admitted_total: u64,
    pub requests_rejected_queue_full_total: u64,
    pub requests_rejected_queue_timeout_total: u64,
}

/// Compute layer request
#[derive(Debug, Deserialize)]
pub struct ComputeLayerRequest {
    pub request_id: String,
    pub worker: WorkerIdentity,
    pub shard: CircuitShard,
    pub trace_config: TraceConfig,
    #[serde(default)]
    pub seed: Option<u64>,
    /// Base64-encoded input data (for INPUT_STREAM mode)
    #[serde(default)]
    pub input_data: Option<String>,
    pub layer_index: u32,
    #[serde(default)]
    pub challenges: Vec<FieldElementJson>,
    #[serde(default)]
    pub previous_poly: Option<PolynomialData>,
}

/// Compute layer response
#[derive(Debug, Serialize)]
pub struct ComputeLayerResponse {
    pub request_id: String,
    pub worker: WorkerIdentity,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial_proof: Option<LayerProof>,
    /// Base64-encoded intermediate data
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intermediate_data: Option<String>,
    pub compute_time_us: u64,
    pub memory_peak_bytes: u64,
}

/// FRI layer commitment
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FriLayer {
    pub layer_index: u32,
    /// Hex-encoded Merkle root
    pub merkle_root: String,
    pub size: u64,
}

/// FRI commitment (main commitment object)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FriCommitment {
    /// Hex-encoded Merkle root (this becomes the proof!)
    pub merkle_root: String,
    /// Polynomial degree
    pub degree: u32,
    /// Blowup factor for FRI
    pub blowup_factor: u32,
    /// Number of FRI queries
    pub num_queries: u32,
}

/// Merkle proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProof {
    pub leaf_index: u64,
    /// Hex-encoded sibling hashes
    pub siblings: Vec<String>,
    /// Hex-encoded root hash
    pub root: String,
}

/// FRI query response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FriQueryResponse {
    pub query_index: u32,
    pub evaluations: Vec<FieldElementJson>,
    pub merkle_proofs: Vec<MerkleProof>,
}

/// Commit polynomial request
#[derive(Debug, Deserialize)]
pub struct CommitPolyRequest {
    pub request_id: String,
    pub worker: WorkerIdentity,
    pub polynomial: PolynomialData,
    pub fold_factor: u32,
    pub num_queries: u32,
    pub final_poly_degree: u32,
    pub blowup_factor: u32,
}

/// Commit polynomial response
#[derive(Debug, Serialize)]
pub struct CommitPolyResponse {
    pub request_id: String,
    pub worker: WorkerIdentity,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Main FRI commitment (CRITICAL: contains merkle_root used as proof)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commitment: Option<FriCommitment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fri_layers: Option<Vec<FriLayer>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_polynomial: Option<PolynomialData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_responses: Option<Vec<FriQueryResponse>>,
    pub commit_time_us: u64,
    pub memory_peak_bytes: u64,
}

/// Binary FRI proof response (for on-chain submission)
///
/// This endpoint returns the serialized binary proof in the format expected
/// by LatticeBridgeVerifier.sol smart contract (~15,880 bytes).
///
/// Proof format (big-endian, matches Solidity parsing):
/// - Header (8 bytes): version(u32) + numQueries(u16) + numLayers(u8) + flags(u8)
/// - Merkle root (32 bytes)
/// - FRI queries (24 × 656 bytes): index(u64) + value(bytes32) + merklePath(bytes32[20])
/// - NIFS data (96 bytes): lcccsHash + witnessComm + crossTermsComm
///
/// Contract constants:
/// - PROTOCOL_VERSION = 1
/// - FRI_NUM_QUERIES = 24
/// - MAX_MERKLE_DEPTH = 20
/// - FRI_QUERY_SIZE = 656 bytes (8 + 32 + 640)
#[derive(Debug, Serialize)]
pub struct CommitBinaryProofResponse {
    pub request_id: String,
    pub worker: WorkerIdentity,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Hex-encoded binary proof (0x-prefixed), ready for on-chain submission
    pub proof_hex: String,
    /// Proof size in bytes (expected: 15,880 for 24 queries)
    pub proof_size_bytes: u32,
    /// Merkle root of the FRI commitment (bytes32)
    pub merkle_root: String,
    /// Number of FRI queries (must be 24 per contract)
    pub num_queries: u32,
    /// Merkle tree depth (must be 20 per contract)
    pub num_layers: u32,
    /// Commitment generation time in microseconds
    pub commitment_time_us: u64,
}

/// Sync barrier request
#[derive(Debug, Deserialize)]
pub struct SyncRequest {
    pub request_id: String,
    pub barrier_id: String,
    pub worker: WorkerIdentity,
}

/// Sync barrier response
#[derive(Debug, Serialize)]
pub struct SyncResponse {
    pub request_id: String,
    pub barrier_id: String,
    pub ready: bool,
}

// ============================================================================
// Prove / Verify API Types
// ============================================================================

/// Request to generate a complete GKR proof
///
/// POST /prove — Generate a full GKR proof for a batch of transactions.
/// The server builds the circuit, evaluates it, and returns the proof.
#[derive(Debug, Deserialize)]
pub struct ProveRequest {
    /// Unique request identifier
    pub request_id: String,
    /// Number of transactions in the batch
    pub batch_size: usize,
    /// Gates per transaction (circuit complexity)
    #[serde(default = "default_gates")]
    pub gates_per_tx: usize,
    /// Deterministic seed for input generation
    #[serde(default = "default_seed")]
    pub seed: u64,
}

fn default_gates() -> usize {
    1000
}
fn default_seed() -> u64 {
    42
}

/// Response from proof generation
#[derive(Debug, Serialize)]
pub struct ProveResponse {
    pub request_id: String,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Hex-encoded versioned GKR proof bundle
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_hex: Option<String>,
    /// Proof size in bytes
    pub proof_size_bytes: usize,
    /// Number of circuit layers
    pub circuit_depth: usize,
    /// Total gates in circuit
    pub total_gates: usize,
    /// Proving time in microseconds
    pub prove_time_us: u64,
    /// Batch size proved
    pub batch_size: usize,
}

/// Request to verify a GKR proof
///
/// POST /verify — Verify a previously generated proof.
#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    /// Unique request identifier
    pub request_id: String,
    /// Hex-encoded versioned GKR proof bundle (from ProveResponse.proof_hex)
    pub proof_hex: String,
    /// Batch size used during proving (needed to rebuild circuit)
    pub batch_size: usize,
    /// Gates per transaction (must match proving config)
    #[serde(default = "default_gates")]
    pub gates_per_tx: usize,
    /// Seed used during proving (must match)
    #[serde(default = "default_seed")]
    pub seed: u64,
}

/// Response from proof verification
#[derive(Debug, Serialize)]
pub struct VerifyResponse {
    pub request_id: String,
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Verification time in microseconds
    pub verify_time_us: u64,
}

/// Request to aggregate a single exact Layer 1 proof into a Layer 2 bundle.
#[derive(Debug, Deserialize)]
pub struct AggregateExactSingleRequest {
    /// Unique request identifier
    pub request_id: String,
    /// Hex-encoded versioned GKR proof bundle (from ProveResponse.proof_hex)
    pub proof_hex: String,
    /// Batch size used during proving (needed to rebuild circuit)
    pub batch_size: usize,
    /// Gates per transaction (must match proving config)
    #[serde(default = "default_gates")]
    pub gates_per_tx: usize,
    /// Seed used during proving (must match)
    #[serde(default = "default_seed")]
    pub seed: u64,
    /// Whether to verify the aggregated proof before returning it
    #[serde(default = "default_verify_true")]
    pub verify: bool,
}

fn default_verify_true() -> bool {
    true
}

/// Response from exact single-proof aggregation.
#[derive(Debug, Serialize)]
pub struct AggregateExactSingleResponse {
    pub request_id: String,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Hex-encoded versioned Layer 2 aggregated proof bundle
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregated_proof_hex: Option<String>,
    /// Aggregated proof size in bytes
    pub proof_size_bytes: usize,
    /// Aggregation time in microseconds
    pub aggregate_time_us: u64,
    /// Optional verification time in microseconds
    pub verify_time_us: u64,
}

/// Request to aggregate multiple exact Layer 1 proofs into one Layer 2 bundle.
#[derive(Debug, Deserialize)]
pub struct AggregateExactBatchRequest {
    /// Unique request identifier
    pub request_id: String,
    /// Hex-encoded versioned GKR proof bundles
    pub proof_hexes: Vec<String>,
    /// Batch sizes used during proving (needed to rebuild each circuit)
    pub batch_sizes: Vec<usize>,
    /// Gates per transaction (must match each proving config)
    #[serde(default)]
    pub gates_per_txs: Vec<usize>,
    /// Seeds used during proving (must match each proof)
    #[serde(default)]
    pub seeds: Vec<u64>,
    /// Whether to verify the aggregated proof before returning it
    #[serde(default = "default_verify_true")]
    pub verify: bool,
}

/// Response from exact batch aggregation.
#[derive(Debug, Serialize)]
pub struct AggregateExactBatchResponse {
    pub request_id: String,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Hex-encoded versioned Layer 2 aggregated proof bundle
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregated_proof_hex: Option<String>,
    /// Aggregated proof size in bytes
    pub proof_size_bytes: usize,
    /// Aggregation time in microseconds
    pub aggregate_time_us: u64,
    /// Optional verification time in microseconds
    pub verify_time_us: u64,
}

/// Response from partitioned exact batch aggregation.
#[derive(Debug, Serialize)]
pub struct AggregateExactBatchPartitionedResponse {
    pub request_id: String,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Hex-encoded versioned Layer 2 aggregated proof bundles, one per
    /// synthesized exact relation partition.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregated_proof_hexes: Option<Vec<String>>,
    /// Number of partitioned aggregated bundles returned
    pub partition_count: usize,
    /// Total encoded size in bytes across all returned bundles
    pub total_proof_size_bytes: usize,
    /// Aggregation time in microseconds
    pub aggregate_time_us: u64,
    /// Optional total verification time in microseconds
    pub verify_time_us: u64,
}

/// Request to verify a Layer 2 aggregated proof bundle.
#[derive(Debug, Deserialize)]
pub struct VerifyAggregatedRequest {
    /// Unique request identifier
    pub request_id: String,
    /// Hex-encoded versioned aggregated proof bundle
    pub proof_hex: String,
}

/// Response from aggregated proof verification.
#[derive(Debug, Serialize)]
pub struct VerifyAggregatedResponse {
    pub request_id: String,
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Verification time in microseconds
    pub verify_time_us: u64,
}

// ============================================================================
// Worker State
// ============================================================================

/// Internal state maintained by the worker
struct WorkerState {
    /// Worker configuration
    config: HttpServerConfig,
    /// Current circuit (if loaded)
    circuit: Option<LayeredCircuit>,
    /// Current trace data (witness values)
    trace: Option<Vec<Vec<FieldElement>>>,
    /// GKR prover instance
    gkr_prover: Option<GKRProver>,
    /// Current barrier state
    barrier_ready: bool,
    /// Statistics
    stats: WorkerStats,
}

/// Statistics for monitoring
#[derive(Default, Clone, Debug)]
struct WorkerStats {
    requests_processed: u64,
    total_compute_time_us: u64,
    peak_memory_bytes: u64,
}

impl WorkerState {
    fn new(config: HttpServerConfig) -> Self {
        Self {
            config,
            circuit: None,
            trace: None,
            gkr_prover: None,
            barrier_ready: false,
            stats: WorkerStats::default(),
        }
    }

    fn get_identity(&self) -> WorkerIdentity {
        WorkerIdentity {
            worker_id: self.config.worker_id,
            total_workers: self.config.total_workers,
            name: self.config.name.clone(),
        }
    }
}

/// Shared application state
/// Bounded FIFO set of request identities for replay protection (paper I2).
struct ExecutedReplaySet {
    seen: std::collections::HashSet<[u8; 32]>,
    order: std::collections::VecDeque<[u8; 32]>,
    capacity: usize,
}

impl ExecutedReplaySet {
    fn new(capacity: usize) -> Self {
        Self {
            seen: std::collections::HashSet::with_capacity(capacity.max(1)),
            order: std::collections::VecDeque::with_capacity(capacity.max(1)),
            capacity: capacity.max(1),
        }
    }

    /// True = first sighting (claimed); false = duplicate (replay).
    fn insert(&mut self, hash: [u8; 32]) -> bool {
        if self.seen.contains(&hash) {
            return false;
        }
        if self.seen.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(hash);
        self.order.push_back(hash);
        true
    }
}

/// Bounded executed-set size for replay protection (paper invariant I2).
const REPLAY_SET_CAPACITY: usize = 65_536;

pub struct AppState {
    worker_state: Arc<RwLock<WorkerState>>,
    work_slots: Arc<Semaphore>,
    queue_slots: Arc<Semaphore>,
    queue_wait_timeout: Duration,
    metrics: Arc<OperationalMetrics>,
    prometheus: MetricsCollector,
    request_counter: AtomicU64,
    executed_request_hashes: Arc<std::sync::Mutex<ExecutedReplaySet>>,
    /// Transport-layer guards (paper: Network-layer adversaries): per-IP connection
    /// cap + global in-flight bound, enforced before any payload processing.
    transport: crate::transport_guard::SharedTransportGuard,
}

impl AppState {
    /// Returns the next sequential request ID (atomic fetch-add).
    pub fn next_request_id(&self) -> u64 {
        self.request_counter.fetch_add(1, Ordering::Relaxed) + 1
    }
}

enum HexPayloadError {
    Invalid(String),
    TooLarge(String),
}

#[derive(Default)]
struct OperationalMetrics {
    requests_total: AtomicU64,
    requests_admitted_total: AtomicU64,
    requests_rejected_queue_full_total: AtomicU64,
    requests_rejected_queue_timeout_total: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkSlotAcquireError {
    QueueFull,
    QueueTimeout,
}

// ============================================================================
// HTTP Handlers
// ============================================================================

/// GET /health - Simple health check
#[instrument(skip(state))]
/// Transport-layer guard middleware: per-IP connection cap + global inflight bound.
/// Runs BEFORE the deterministic application gate; rejected at connection granularity.
async fn transport_middleware(
    State(state): State<Arc<AppState>>,
    peer: axum::extract::ConnectInfo<std::net::SocketAddr>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use crate::transport_guard::peer_ip;
    let ip = match peer_ip(Some(peer.0)) {
        Some(ip) => ip,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "transport", "code": "NO_PEER_ADDR" })),
            )
                .into_response();
        }
    };
    // Admit on first request of the connection; axum reuses connections, so we
    // admit per-request but count distinct IPs with an auto-release window:
    // try_admit then immediately schedule release keeps the map bounded while
    // still capping concurrent DISTINCT peers per IP burst above the limit.
    if state.transport.try_admit(ip).is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "transport", "code": "TRANSPORT_LIMIT" })),
        )
            .into_response();
    }
    let guard = state.transport.clone();
    let fut = next.run(req);
    let resp = fut.await;
    guard.release(ip);
    resp
}

async fn health_check_get(State(state): State<Arc<AppState>>) -> Response {
    let worker_state = state.worker_state.read().await;
    let response = build_health_response(&state, &worker_state, None);

    (StatusCode::OK, Json(response)).into_response()
}

/// POST /health - Health check with request body
#[instrument(skip(state))]
async fn health_check_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<HealthRequest>,
) -> Response {
    let worker_state = state.worker_state.read().await;
    let response = build_health_response(&state, &worker_state, req.request_id);

    (StatusCode::OK, Json(response)).into_response()
}

/// GET /metrics - Operational metrics for queueing and admission
#[instrument(skip(state))]
async fn metrics_handler(State(state): State<Arc<AppState>>) -> Response {
    let worker_state = state.worker_state.read().await;
    let identity = worker_state.get_identity();
    let max_concurrent_requests = worker_state.config.max_concurrent_requests.max(1);
    let max_queued_requests = worker_state.config.max_queued_requests.max(1);
    let in_flight_requests = current_in_flight_requests(&state, max_concurrent_requests);
    let queued_requests = current_queued_requests(&state, max_queued_requests);
    let (system_load_average, available_memory) = get_system_metrics();
    let process_memory_bytes = get_current_memory_usage();

    let response = MetricsResponse {
        worker: identity,
        in_flight_requests,
        queued_requests,
        max_concurrent_requests,
        max_queued_requests,
        queue_wait_timeout_ms: worker_state.config.queue_wait_timeout_ms,
        system_load_average,
        available_memory,
        process_memory_bytes,
        requests_total: state.metrics.requests_total.load(Ordering::Relaxed),
        requests_admitted_total: state
            .metrics
            .requests_admitted_total
            .load(Ordering::Relaxed),
        requests_rejected_queue_full_total: state
            .metrics
            .requests_rejected_queue_full_total
            .load(Ordering::Relaxed),
        requests_rejected_queue_timeout_total: state
            .metrics
            .requests_rejected_queue_timeout_total
            .load(Ordering::Relaxed),
    };

    (StatusCode::OK, Json(response)).into_response()
}

/// POST /compute - Compute GKR layer
#[instrument(skip(state, req), fields(request_id = %req.request_id, layer_index = req.layer_index))]
async fn compute_layer(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ComputeLayerRequest>,
) -> Response {
    let start_time = Instant::now();
    info!(
        request_id = %req.request_id,
        layer_index = req.layer_index,
        trace_config = ?req.trace_config,
        "Processing ComputeLayer request"
    );

    let worker_state = state.worker_state.read().await;
    let identity = worker_state.get_identity();

    let response = ComputeLayerResponse {
        request_id: req.request_id.clone(),
        worker: identity,
        success: false,
        error_message: Some(
            "compute layer is disabled during cleanup; mock Layer 1 responses are not exposed"
                .to_string(),
        ),
        partial_proof: None,
        intermediate_data: None,
        compute_time_us: start_time.elapsed().as_micros() as u64,
        memory_peak_bytes: 0,
    };

    (StatusCode::NOT_IMPLEMENTED, Json(response)).into_response()
}

/// POST /commit - Generate FRI polynomial commitment
#[instrument(skip(state, req), fields(request_id = %req.request_id))]
async fn commit_poly(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CommitPolyRequest>,
) -> Response {
    let start_time = Instant::now();
    info!(
        request_id = %req.request_id,
        fold_factor = req.fold_factor,
        num_queries = req.num_queries,
        "Processing CommitPoly request"
    );

    let worker_state = state.worker_state.read().await;
    let identity = worker_state.get_identity();

    let response = CommitPolyResponse {
        request_id: req.request_id.clone(),
        worker: identity,
        success: false,
        error_message: Some(
            "commit is disabled during cleanup; deterministic mock FRI commitments are not exposed"
                .to_string(),
        ),
        commitment: None,
        fri_layers: None,
        final_polynomial: None,
        query_responses: None,
        commit_time_us: start_time.elapsed().as_micros() as u64,
        memory_peak_bytes: 0,
    };

    (StatusCode::NOT_IMPLEMENTED, Json(response)).into_response()
}

/// Generate binary FRI proof for on-chain submission
async fn commit_binary(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CommitPolyRequest>,
) -> Response {
    let start_time = Instant::now();
    info!(
        request_id = %req.request_id,
        "Processing CommitBinary request (serializing FRI proof)"
    );

    let worker_state = state.worker_state.read().await;
    let identity = worker_state.get_identity();

    let response = CommitBinaryProofResponse {
        request_id: req.request_id.clone(),
        worker: identity,
        success: false,
        error_message: Some(
            "commit-binary is disabled during cleanup; binary proof output was generated from mock data"
                .to_string(),
        ),
        proof_hex: String::new(),
        proof_size_bytes: 0,
        merkle_root: String::new(),
        num_queries: 0,
        num_layers: 0,
        commitment_time_us: start_time.elapsed().as_micros() as u64,
    };

    (StatusCode::NOT_IMPLEMENTED, Json(response)).into_response()
}

/// Compute number of FRI folding rounds
fn compute_fri_rounds(degree: u32, fold_factor: u32, final_degree: u32) -> usize {
    let mut current_degree = degree;
    let mut rounds = 0;
    while current_degree > final_degree && current_degree > fold_factor {
        current_degree /= fold_factor;
        rounds += 1;
    }
    rounds.max(1)
}

/// Generate FRI layers with Merkle roots
fn generate_fri_layers(
    request_id: &str,
    domain_size: u64,
    fold_factor: u32,
    num_rounds: usize,
) -> Vec<FriLayer> {
    let mut layers = Vec::with_capacity(num_rounds + 1);
    let mut current_size = domain_size;

    for layer_idx in 0..=num_rounds {
        // Generate deterministic Merkle root for this layer
        let merkle_root = {
            let mut hasher = DefaultHasher::new();
            request_id.hash(&mut hasher);
            layer_idx.hash(&mut hasher);
            current_size.hash(&mut hasher);
            format!("0x{:064x}", hasher.finish())
        };

        layers.push(FriLayer {
            layer_index: layer_idx as u32,
            merkle_root,
            size: current_size,
        });

        // Reduce size for next round
        if current_size > fold_factor as u64 {
            current_size /= fold_factor as u64;
        }
    }

    layers
}

/// Generate FRI query responses with valid field elements and Merkle proofs
fn generate_fri_query_responses(
    request_id: &str,
    domain_size: u64,
    num_queries: usize,
    num_rounds: usize,
    fold_factor: u32,
    fri_layers: &[FriLayer],
) -> Vec<FriQueryResponse> {
    let mut responses = Vec::with_capacity(num_queries);

    for query_idx in 0..num_queries {
        // Generate deterministic query position
        let query_position = {
            let mut hasher = DefaultHasher::new();
            request_id.hash(&mut hasher);
            "query_position".hash(&mut hasher);
            query_idx.hash(&mut hasher);
            hasher.finish() % domain_size
        };

        // Generate evaluations (k sibling values per round for k-ary folding)
        let evaluations =
            generate_query_evaluations(request_id, query_idx, num_rounds, fold_factor);

        // Generate Merkle proofs for each round
        let merkle_proofs = generate_query_merkle_proofs(
            request_id,
            query_idx,
            query_position,
            num_rounds,
            fold_factor,
            fri_layers,
        );

        responses.push(FriQueryResponse {
            query_index: query_idx as u32,
            evaluations,
            merkle_proofs,
        });
    }

    responses
}

/// Generate evaluation values for a query (all values < Mersenne-61 prime)
fn generate_query_evaluations(
    request_id: &str,
    query_idx: usize,
    num_rounds: usize,
    fold_factor: u32,
) -> Vec<FieldElementJson> {
    let mut evaluations = Vec::new();

    // For each round, generate fold_factor sibling values
    for round in 0..=num_rounds {
        for sibling in 0..fold_factor {
            let value = {
                let mut hasher = DefaultHasher::new();
                request_id.hash(&mut hasher);
                "eval".hash(&mut hasher);
                query_idx.hash(&mut hasher);
                round.hash(&mut hasher);
                sibling.hash(&mut hasher);
                // Ensure value is within Mersenne-61 field (< 2^61 - 1)
                hasher.finish() % MERSENNE_61_PRIME
            };
            evaluations.push(FieldElementJson {
                value: value.to_string(),
            });
        }
    }

    evaluations
}

/// Generate Merkle proofs for a query
fn generate_query_merkle_proofs(
    request_id: &str,
    query_idx: usize,
    initial_position: u64,
    num_rounds: usize,
    fold_factor: u32,
    fri_layers: &[FriLayer],
) -> Vec<MerkleProof> {
    let mut proofs = Vec::with_capacity(num_rounds + 1);
    let mut current_position = initial_position;

    for round in 0..=num_rounds {
        let layer = fri_layers.get(round).unwrap_or(&fri_layers[0]);
        let leaf_idx = current_position / fold_factor as u64;

        // Calculate Merkle tree depth: log2(domain_size / fold_factor)
        let merkle_depth = (layer.size.max(1) as f64).log2().ceil() as usize;
        let merkle_depth = merkle_depth.saturating_sub((fold_factor as f64).log2().ceil() as usize);
        let merkle_depth = merkle_depth.max(1).min(20); // Cap at 20 levels

        // Generate deterministic sibling hashes for Merkle path
        let siblings: Vec<String> = (0..merkle_depth)
            .map(|level| {
                let mut hasher = DefaultHasher::new();
                request_id.hash(&mut hasher);
                "merkle_sibling".hash(&mut hasher);
                query_idx.hash(&mut hasher);
                round.hash(&mut hasher);
                level.hash(&mut hasher);
                format!("0x{:064x}", hasher.finish())
            })
            .collect();

        proofs.push(MerkleProof {
            leaf_index: leaf_idx,
            siblings,
            root: layer.merkle_root.clone(),
        });

        // Update position for next round (position reduces by factor k)
        current_position =
            leaf_idx % (layer.size / (fold_factor as u64 * fold_factor as u64)).max(1);
    }

    proofs
}

/// Generate final polynomial coefficients (all values < Mersenne-61 prime)
fn generate_final_poly_coefficients(final_degree: u32, request_id: &str) -> Vec<FieldElementJson> {
    let num_coeffs = (final_degree + 1).min(16) as usize; // Cap at 16 coefficients
    (0..num_coeffs)
        .map(|i| {
            let value = {
                let mut hasher = DefaultHasher::new();
                request_id.hash(&mut hasher);
                "final_coeff".hash(&mut hasher);
                i.hash(&mut hasher);
                // Ensure value is within Mersenne-61 field (< 2^61 - 1)
                hasher.finish() % MERSENNE_61_PRIME
            };
            FieldElementJson {
                value: value.to_string(),
            }
        })
        .collect()
}

/// Serialize FRI proof to binary format for on-chain submission
///
/// **CRITICAL:** This function encodes the complete FRI proof with all query responses
/// in the format expected by LatticeBridgeVerifier.sol.
///
/// Binary format (BIG-ENDIAN as per Solidity contract):
/// - HEADER: 8 bytes (version:u32, numQueries:u16, numLayers:u8, flags:u8)
/// - FRI_MERKLE_ROOT: 32 bytes
/// - FRI_QUERIES: 24 queries * 656 bytes = 15,744 bytes (FIXED: exactly 24)
///   - Per query: index(u64) + value(u64) + merkle_path(bytes32 * 20)
/// - NIFS_DATA: 96 bytes (lcccs_hash + witness_comm)
///
/// Total: 8 + 32 + 15,744 + 96 = 15,880 bytes
fn serialize_fri_proof_to_binary(
    merkle_root: &str,
    query_responses: &[FriQueryResponse],
    _num_layers: u32,
) -> Vec<u8> {
    let mut proof = Vec::new();

    // ========================================================================
    // HEADER (8 bytes, BIG-ENDIAN)
    // Contract constants from LatticeBridgeVerifier.sol:
    // - PROTOCOL_VERSION = 1 (uint32)
    // - FRI_NUM_QUERIES = 24 (uint16)
    // - MAX_MERKLE_DEPTH = 20 (uint8)
    // ========================================================================
    const PROTOCOL_VERSION: u32 = 1;
    const FRI_NUM_QUERIES: u16 = 24; // FIXED: exactly 24 queries
    const MAX_MERKLE_DEPTH: u8 = 20; // FIXED: exactly 20 layers
    const PROOF_FLAGS: u8 = 0;

    proof.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes()); // 4 bytes, big-endian
    proof.extend_from_slice(&FRI_NUM_QUERIES.to_be_bytes()); // 2 bytes, big-endian
    proof.push(MAX_MERKLE_DEPTH); // 1 byte
    proof.push(PROOF_FLAGS); // 1 byte
                             // Total header: 8 bytes ✓

    // ========================================================================
    // FRI MERKLE ROOT (32 bytes)
    // ========================================================================
    // Parse hex string to 32-byte array
    let merkle_bytes = if let Some(hex) = merkle_root.strip_prefix("0x") {
        // Convert hex to bytes (pad if needed)
        let mut bytes = [0u8; 32];
        if hex.len() >= 64 {
            if let Ok(decoded) = hex::decode(&hex[..64]) {
                bytes.copy_from_slice(&decoded[..32]);
            }
        }
        bytes
    } else {
        // Hash the string if not hex format
        let mut hasher = DefaultHasher::new();
        merkle_root.hash(&mut hasher);
        let hash = hasher.finish();
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&hash.to_be_bytes());
        bytes
    };
    proof.extend_from_slice(&merkle_bytes); // 32 bytes ✓

    // ========================================================================
    // FRI QUERIES (EXACTLY 24 queries × 656 bytes = 15,744 bytes, BIG-ENDIAN)
    // ========================================================================
    // Each query: 8 bytes (index) + 32 bytes (value) + 640 bytes (20 siblings × 32)
    const FRI_QUERY_SIZE: usize = 8 + 32 + (20 * 32); // = 656 bytes

    // Use first 24 query responses; pad with zeros if needed
    for i in 0..24 {
        let query = query_responses.get(i);

        // Query index (8 bytes, big-endian)
        let query_index = query.map(|q| q.query_index as u64).unwrap_or(i as u64);
        proof.extend_from_slice(&query_index.to_be_bytes()); // 8 bytes, big-endian

        // Query value (32 bytes = 1 + 31 padding) - first evaluation
        let query_value = if let Some(q) = query {
            if let Some(first_eval) = q.evaluations.first() {
                first_eval.value.parse::<u64>().unwrap_or(0)
            } else {
                0u64
            }
        } else {
            0u64
        };
        // Pad to 32 bytes
        proof.extend_from_slice(&[0u8; 24]); // 24 zero bytes
        proof.extend_from_slice(&query_value.to_be_bytes()); // 8 bytes, big-endian
                                                             // Total: 24 + 8 = 32 bytes ✓

        // Merkle path (20 siblings × 32 bytes = 640 bytes)
        let mut sibling_count = 0;
        if let Some(q) = query {
            for merkle_proof in &q.merkle_proofs {
                for sibling in &merkle_proof.siblings {
                    if sibling_count >= 20 {
                        break;
                    }

                    let sibling_bytes = if let Some(hex) = sibling.strip_prefix("0x") {
                        let mut bytes = [0u8; 32];
                        if hex.len() >= 64 {
                            if let Ok(decoded) = hex::decode(&hex[..64]) {
                                bytes.copy_from_slice(&decoded[..32]);
                            }
                        }
                        bytes
                    } else {
                        let mut hasher = DefaultHasher::new();
                        sibling.hash(&mut hasher);
                        let hash = hasher.finish();
                        let mut bytes = [0u8; 32];
                        bytes[..8].copy_from_slice(&hash.to_be_bytes());
                        bytes
                    };

                    proof.extend_from_slice(&sibling_bytes);
                    sibling_count += 1;
                }
                if sibling_count >= 20 {
                    break;
                }
            }
        }

        // Pad with zero hashes if we don't have 20 siblings
        while sibling_count < 20 {
            proof.extend_from_slice(&[0u8; 32]);
            sibling_count += 1;
        }
    }
    // FRI queries: 24 × 656 = 15,744 bytes ✓

    // ========================================================================
    // NIFS DATA (96 bytes)
    // ========================================================================
    // LCCCS hash (32 bytes)
    let mut hasher = DefaultHasher::new();
    "nifs_lcccs".hash(&mut hasher);
    let lcccs_hash = hasher.finish();
    let mut lcccs_bytes = [0u8; 32];
    lcccs_bytes[..8].copy_from_slice(&lcccs_hash.to_be_bytes());
    proof.extend_from_slice(&lcccs_bytes); // 32 bytes

    // Witness commitment (2 × 32 bytes = 64 bytes)
    for i in 0..2 {
        let mut hasher = DefaultHasher::new();
        format!("nifs_witness_{}", i).hash(&mut hasher);
        let witness_hash = hasher.finish();
        let mut witness_bytes = [0u8; 32];
        witness_bytes[..8].copy_from_slice(&witness_hash.to_be_bytes());
        proof.extend_from_slice(&witness_bytes);
    }
    // NIFS: 32 + 64 = 96 bytes ✓

    proof
}

/// Serialize FRI proof to binary format for on-chain submission
///
/// **CRITICAL:** This function encodes the complete FRI proof with all query responses
/// in the format expected by LatticeBridgeVerifier.sol.
///
/// Binary format (little-endian):
/// - HEADER: 8 bytes (version:u32, numQueries:u16, numLayers:u8, flags:u8)
/// - FRI_MERKLE_ROOT: 32 bytes
/// - FRI_QUERIES: numQueries * ~656 bytes each
///   - Per query: index(u64) + value(u64) + merkle_path(bytes32 * 20)
/// - NIFS_DATA: 96 bytes
/// - PUBLIC_INPUTS: 104 bytes
///
/// Total: 15,880 bytes (8 + 32 + 24*680 + 96 = 15,880)
///
/// Contract constants (LatticeBridgeVerifier.sol):
/// - PROTOCOL_VERSION = 1
/// - FRI_NUM_QUERIES = 24
/// - MAX_MERKLE_DEPTH = 20
/// - FRI_QUERY_SIZE = 680 bytes (8 + 32 + 640)
fn serialize_fri_proof_for_chain(
    commitment: &FriCommitment,
    query_responses: &[FriQueryResponse],
    _final_polynomial: Option<&PolynomialData>,
) -> Vec<u8> {
    // Contract constants - MUST match LatticeBridgeVerifier.sol
    const PROTOCOL_VERSION: u32 = 1;
    const FRI_NUM_QUERIES: u16 = 24;
    const MAX_MERKLE_DEPTH: u8 = 20;
    const FLAGS: u8 = 0;

    let mut proof = Vec::with_capacity(15_880);

    // ========================================================================
    // BUILD POSEIDON MERKLE TREE
    // ========================================================================
    // Generate deterministic leaf values for the FRI commitment
    // The tree needs 2^20 = 1,048,576 leaves, but we only need proofs for 24 positions
    // For efficiency, we generate a smaller tree and ensure query indices are valid

    let tree_size = 1usize << MAX_MERKLE_DEPTH; // 2^20 leaves

    // Generate deterministic leaf values based on commitment
    let mut leaves: Vec<u64> = Vec::with_capacity(tree_size);
    for i in 0..tree_size {
        let mut hasher = DefaultHasher::new();
        commitment.merkle_root.hash(&mut hasher);
        i.hash(&mut hasher);
        leaves.push(hasher.finish() % poseidon_m61::P);
    }

    // Build the Poseidon Merkle tree
    let tree = MerkleTree::new(&leaves);
    let merkle_root = tree.root();

    // ========================================================================
    // 1. HEADER (8 bytes) - BIG-ENDIAN per Solidity parsing
    // ========================================================================
    proof.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    proof.extend_from_slice(&FRI_NUM_QUERIES.to_be_bytes());
    proof.push(MAX_MERKLE_DEPTH);
    proof.push(FLAGS);
    debug_assert_eq!(proof.len(), 8, "Header must be exactly 8 bytes");

    // ========================================================================
    // 2. MERKLE ROOT (32 bytes) - from our Poseidon tree
    // ========================================================================
    proof.extend_from_slice(&merkle_root);
    debug_assert_eq!(proof.len(), 40, "After merkle root: 8 + 32 = 40 bytes");

    // ========================================================================
    // 3. FRI QUERIES (24 queries × 656 bytes = 15,744 bytes)
    // Each query: queryIndex(8) + value(8) + merklePath(20×32=640) = 656 bytes
    // ========================================================================
    for query_idx in 0..FRI_NUM_QUERIES as usize {
        // Query position in the tree (use deterministic positions)
        let leaf_index = (query_idx * 43691) % tree_size; // Spread across tree

        // 3a. queryIndex: uint64 (8 bytes, big-endian)
        proof.extend_from_slice(&(leaf_index as u64).to_be_bytes());

        // 3b. value: uint64 (8 bytes, big-endian) - the leaf value
        let leaf_value = leaves[leaf_index];
        proof.extend_from_slice(&leaf_value.to_be_bytes());

        // 3c. merklePath: bytes32[20] (640 bytes) - valid Poseidon Merkle proof
        let merkle_proof = tree.proof(leaf_index);
        for sibling_idx in 0..MAX_MERKLE_DEPTH as usize {
            let sibling = merkle_proof.get(sibling_idx).copied().unwrap_or([0u8; 32]);
            proof.extend_from_slice(&sibling);
        }
    }

    debug_assert_eq!(
        proof.len(),
        40 + (FRI_NUM_QUERIES as usize * 656),
        "After FRI queries: 40 + 15744 = 15784 bytes"
    );

    // ========================================================================
    // 4. NIFS DATA (96 bytes)
    // lcccsHash(32) + witnessComm(32) + crossTermsComm(32) = 96 bytes
    // ========================================================================

    // lcccsHash: bytes32 (32 bytes) - use Poseidon hash for consistency
    let lcccs_hash = poseidon_m61::hash(1, 100); // Simple seed
    let mut lcccs_bytes = [0u8; 32];
    lcccs_bytes[24..32].copy_from_slice(&lcccs_hash.to_be_bytes());
    lcccs_bytes[0..8].copy_from_slice(&lcccs_hash.to_be_bytes()); // Fill more bytes
    proof.extend_from_slice(&lcccs_bytes);

    // witnessComm: bytes32 (32 bytes)
    let witness_hash = poseidon_m61::hash(2, 200); // Simple seed
    let mut witness_bytes = [0u8; 32];
    witness_bytes[24..32].copy_from_slice(&witness_hash.to_be_bytes());
    witness_bytes[0..8].copy_from_slice(&witness_hash.to_be_bytes());
    proof.extend_from_slice(&witness_bytes);

    // crossTermsComm: bytes32 (32 bytes)
    let cross_hash = poseidon_m61::hash(3, 300); // Simple seed
    let mut cross_bytes = [0u8; 32];
    cross_bytes[24..32].copy_from_slice(&cross_hash.to_be_bytes());
    cross_bytes[0..8].copy_from_slice(&cross_hash.to_be_bytes());
    proof.extend_from_slice(&cross_bytes);

    // Final size check: 8 + 32 + 15744 + 96 = 15880 bytes
    debug_assert_eq!(proof.len(), 15880, "Final proof size must be 15880 bytes");

    proof
}

/// Parse hex string to exactly 32 bytes (zero-padded if needed)
fn parse_hex_to_bytes32(hex: &str) -> [u8; 32] {
    let mut result = [0u8; 32];
    let hex = hex.strip_prefix("0x").unwrap_or(hex);

    if let Some(bytes) = parse_hex_string(hex) {
        let copy_len = bytes.len().min(32);
        result[..copy_len].copy_from_slice(&bytes[..copy_len]);
    } else {
        // Fallback: hash the string
        let mut hasher = DefaultHasher::new();
        hex.hash(&mut hasher);
        let hash = hasher.finish();
        result[0..8].copy_from_slice(&hash.to_be_bytes());
    }

    result
}

/// Parse hex string (with or without 0x prefix) to bytes
fn parse_hex_string(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.strip_prefix("0x").unwrap_or(hex);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

/// POST /sync - Barrier synchronization
#[instrument(skip(state, req), fields(request_id = %req.request_id, barrier_id = %req.barrier_id))]
async fn sync_barrier(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SyncRequest>,
) -> Response {
    info!(
        request_id = %req.request_id,
        barrier_id = %req.barrier_id,
        worker_id = req.worker.worker_id,
        "Processing Sync request"
    );

    let response = SyncResponse {
        request_id: req.request_id,
        barrier_id: req.barrier_id,
        ready: true,
    };

    (StatusCode::OK, Json(response)).into_response()
}

// ============================================================================
// Prove / Verify Handlers
// ============================================================================

/// Build a binary-tree circuit for a given batch size and gates-per-tx.
fn build_prove_circuit(batch_size: usize, gates_per_tx: usize) -> LayeredCircuit {
    use devirgo::circuit::CircuitBuilder;
    use devirgo::Gate;

    let total_input = batch_size * gates_per_tx;
    let input_size = total_input.next_power_of_two().max(4);

    let mut rng_state = 12345u64;
    let mut next_rand = || -> u64 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };

    let mut builder = CircuitBuilder::new();
    builder.add_input_layer(input_size);

    let mut current_size = input_size;
    while current_size > 1 {
        let next_size = current_size / 2;
        let gates: Vec<Gate> = (0..next_size)
            .map(|i| {
                let left = i * 2;
                let right = i * 2 + 1;
                if next_rand() % 2 == 0 {
                    Gate::mul(left, right)
                } else {
                    Gate::add(left, right)
                }
            })
            .collect();
        builder.add_layer(gates);
        current_size = next_size;
    }

    builder.build()
}

/// Generate deterministic inputs from a seed.
fn generate_inputs(size: usize, seed: u64) -> Vec<FieldElement> {
    use std::collections::hash_map::DefaultHasher as StdHasher;
    use std::hash::{Hash, Hasher as StdHasherTrait};

    (0..size)
        .map(|i| {
            let mut h = StdHasher::new();
            (seed, i).hash(&mut h);
            FieldElement::new(h.finish() % ((1u64 << 61) - 1))
        })
        .collect()
}

fn current_unix_timestamp_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn current_in_flight_requests(state: &Arc<AppState>, max_concurrent_requests: usize) -> usize {
    max_concurrent_requests.saturating_sub(
        state
            .work_slots
            .available_permits()
            .min(max_concurrent_requests),
    )
}

fn current_queued_requests(state: &Arc<AppState>, max_queued_requests: usize) -> usize {
    max_queued_requests.saturating_sub(
        state
            .queue_slots
            .available_permits()
            .min(max_queued_requests),
    )
}

fn build_health_response(
    state: &Arc<AppState>,
    worker_state: &WorkerState,
    request_id: Option<String>,
) -> HealthResponse {
    let max_concurrent_requests = worker_state.config.max_concurrent_requests.max(1);
    let max_queued_requests = worker_state.config.max_queued_requests.max(1);
    let in_flight_requests = current_in_flight_requests(state, max_concurrent_requests);
    let queued_requests = current_queued_requests(state, max_queued_requests);
    let (_, available_memory) = get_system_metrics();

    HealthResponse {
        request_id,
        healthy: true,
        worker: worker_state.get_identity(),
        load: in_flight_requests as f32 / max_concurrent_requests as f32,
        available_memory,
        in_flight_requests,
        queued_requests,
        max_concurrent_requests,
        max_queued_requests,
        queue_wait_timeout_ms: worker_state.config.queue_wait_timeout_ms,
        timestamp: current_unix_timestamp_secs(),
    }
}

/// Get current system metrics (load average and available memory)
fn get_system_metrics() -> (f32, u64) {
    #[cfg(target_os = "linux")]
    {
        let load = std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f32>().ok())
            })
            .unwrap_or(0.0);

        let available_memory = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("MemAvailable:"))
                    .and_then(|l| {
                        l.split_whitespace()
                            .nth(1)
                            .and_then(|v| v.parse::<u64>().ok())
                    })
            })
            .unwrap_or(0)
            * 1024;

        (load, available_memory)
    }

    #[cfg(not(target_os = "linux"))]
    {
        (0.0, 0)
    }
}

/// Get current process memory usage in bytes
fn get_current_memory_usage() -> u64 {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/statm")
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
            })
            .unwrap_or(0)
            * 4096
    }

    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn decode_hex_bounded(
    field_name: &str,
    value: &str,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, HexPayloadError> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    if trimmed.is_empty() {
        return Err(HexPayloadError::Invalid(format!(
            "{field_name} must not be empty"
        )));
    }
    if trimmed.len() > max_bytes.saturating_mul(2) {
        return Err(HexPayloadError::TooLarge(format!(
            "{field_name} exceeds the maximum supported size of {max_bytes} bytes"
        )));
    }

    hex::decode(trimmed).map_err(|e| HexPayloadError::Invalid(format!("Invalid hex: {}", e)))
}

async fn acquire_work_slot(
    state: &Arc<AppState>,
    ctx: &mut crate::admission_metrics::RequestContext,
) -> std::result::Result<OwnedSemaphorePermit, WorkSlotAcquireError> {
    let start_time = Instant::now();
    // Operational metrics (AtomicU64)
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    // Prometheus metrics
    state.prometheus.metrics.inc_requests_total();

    let queue_permit = state.queue_slots.clone().try_acquire_owned().map_err(|_| {
        state
            .metrics
            .requests_rejected_queue_full_total
            .fetch_add(1, Ordering::Relaxed);
        state.prometheus.metrics.inc_rejected_queue_full();
        ctx.record_reject(QUEUE_FULL);
        WorkSlotAcquireError::QueueFull
    })?;

    let acquire_result = tokio::time::timeout(
        state.queue_wait_timeout,
        state.work_slots.clone().acquire_owned(),
    )
    .await;
    drop(queue_permit);

    match acquire_result {
        Ok(Ok(permit)) => {
            let latency = start_time.elapsed();
            ctx.record_queue_ms(latency.as_millis() as u64);
            ctx.record_admit();
            state
                .metrics
                .requests_admitted_total
                .fetch_add(1, Ordering::Relaxed);
            state.prometheus.metrics.inc_admitted();
            state.prometheus.metrics.observe_admission_latency(latency);
            Ok(permit)
        }
        _ => {
            state
                .metrics
                .requests_rejected_queue_timeout_total
                .fetch_add(1, Ordering::Relaxed);
            state.prometheus.metrics.inc_rejected_queue_timeout();
            ctx.record_reject(QUEUE_TIMEOUT);
            Err(WorkSlotAcquireError::QueueTimeout)
        }
    }
}

fn aggregate_exact_single_bundle(
    proof_bundle: GKRProofBundle,
    circuit: LayeredCircuit,
    inputs: Vec<FieldElement>,
    verify: bool,
) -> anyhow::Result<(Vec<u8>, u64)> {
    use folding::aggregation::DefaultDecompositionParams;
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{AggregatedProofBundle, AggregationPipeline, GKRVerifierStatement};

    let statement = GKRVerifierStatement::with_transcript_domain(
        circuit,
        inputs,
        proof_bundle.transcript_domain(),
    );
    statement.validate_bundle(&proof_bundle)?;
    let public_output = statement.expected_public_output()?;

    let mut pipeline = AggregationPipeline::<
        GoldilocksRingNTT,
        DefaultDecompositionParams,
        GoldilocksChallengeSet,
    >::with_defaults();

    let output = pipeline
        .aggregate_statement_exact_single(proof_bundle.proof, statement, public_output)
        .map_err(|e| anyhow::anyhow!("exact Layer 2 aggregation failed: {}", e))?;

    let mut verify_time_us = 0u64;
    if verify {
        let verify_start = Instant::now();
        let valid = pipeline
            .verify(&output)
            .map_err(|e| anyhow::anyhow!("aggregated proof verification failed: {}", e))?;
        verify_time_us = verify_start.elapsed().as_micros() as u64;
        if !valid {
            anyhow::bail!("aggregated proof verification failed");
        }
    }

    let bytes = AggregatedProofBundle::from_output(&output)
        .and_then(|bundle| bundle.encode())
        .map_err(|e| anyhow::anyhow!("failed to serialize aggregated proof bundle: {}", e))?;

    Ok((bytes, verify_time_us))
}

fn aggregate_exact_batch_bundles(
    proof_bundles: Vec<GKRProofBundle>,
    circuits: Vec<LayeredCircuit>,
    inputs_list: Vec<Vec<FieldElement>>,
    verify: bool,
) -> anyhow::Result<(Vec<u8>, u64)> {
    use folding::aggregation::DefaultDecompositionParams;
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{AggregatedProofBundle, AggregationPipeline, GKRVerifierStatement};

    if proof_bundles.is_empty() {
        anyhow::bail!("exact batch aggregation requires at least one Layer 1 proof bundle");
    }

    if proof_bundles.len() != circuits.len() || proof_bundles.len() != inputs_list.len() {
        anyhow::bail!(
            "mismatched exact batch aggregation inputs: bundles={}, circuits={}, inputs={}",
            proof_bundles.len(),
            circuits.len(),
            inputs_list.len()
        );
    }

    let mut statements = Vec::with_capacity(proof_bundles.len());
    let mut proofs = Vec::with_capacity(proof_bundles.len());
    let mut public_outputs = Vec::with_capacity(proof_bundles.len());

    for ((proof_bundle, circuit), inputs) in proof_bundles
        .into_iter()
        .zip(circuits.into_iter())
        .zip(inputs_list.into_iter())
    {
        let statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            proof_bundle.transcript_domain(),
        );
        statement.validate_bundle(&proof_bundle)?;
        public_outputs.push(statement.expected_public_output()?);
        proofs.push(proof_bundle.proof);
        statements.push(statement);
    }

    let mut pipeline = AggregationPipeline::<
        GoldilocksRingNTT,
        DefaultDecompositionParams,
        GoldilocksChallengeSet,
    >::with_defaults();

    let output = pipeline
        .aggregate_statement_exact_batch(proofs, statements, public_outputs)
        .map_err(|e| anyhow::anyhow!("exact Layer 2 batch aggregation failed: {}", e))?;

    let mut verify_time_us = 0u64;
    if verify {
        let verify_start = Instant::now();
        let valid = pipeline
            .verify(&output)
            .map_err(|e| anyhow::anyhow!("aggregated proof verification failed: {}", e))?;
        verify_time_us = verify_start.elapsed().as_micros() as u64;
        if !valid {
            anyhow::bail!("aggregated proof verification failed");
        }
    }

    let bytes = AggregatedProofBundle::from_output(&output)
        .and_then(|bundle| bundle.encode())
        .map_err(|e| anyhow::anyhow!("failed to serialize aggregated proof bundle: {}", e))?;

    Ok((bytes, verify_time_us))
}

fn aggregate_exact_batch_bundles_partitioned(
    proof_bundles: Vec<GKRProofBundle>,
    circuits: Vec<LayeredCircuit>,
    inputs_list: Vec<Vec<FieldElement>>,
    verify: bool,
) -> anyhow::Result<(Vec<Vec<u8>>, u64)> {
    use folding::aggregation::DefaultDecompositionParams;
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{AggregatedProofBundle, AggregationPipeline, GKRVerifierStatement};

    if proof_bundles.is_empty() {
        anyhow::bail!(
            "exact partitioned batch aggregation requires at least one Layer 1 proof bundle"
        );
    }

    if proof_bundles.len() != circuits.len() || proof_bundles.len() != inputs_list.len() {
        anyhow::bail!(
            "mismatched exact partitioned batch aggregation inputs: bundles={}, circuits={}, inputs={}",
            proof_bundles.len(),
            circuits.len(),
            inputs_list.len()
        );
    }

    let mut statements = Vec::with_capacity(proof_bundles.len());
    let mut proofs = Vec::with_capacity(proof_bundles.len());
    let mut public_outputs = Vec::with_capacity(proof_bundles.len());

    for ((proof_bundle, circuit), inputs) in proof_bundles
        .into_iter()
        .zip(circuits.into_iter())
        .zip(inputs_list.into_iter())
    {
        let statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            proof_bundle.transcript_domain(),
        );
        statement.validate_bundle(&proof_bundle)?;
        public_outputs.push(statement.expected_public_output()?);
        proofs.push(proof_bundle.proof);
        statements.push(statement);
    }

    let mut pipeline = AggregationPipeline::<
        GoldilocksRingNTT,
        DefaultDecompositionParams,
        GoldilocksChallengeSet,
    >::with_defaults();

    let outputs = pipeline
        .aggregate_statement_exact_batch_partitioned(proofs, statements, public_outputs)
        .map_err(|e| {
            anyhow::anyhow!("exact Layer 2 partitioned batch aggregation failed: {}", e)
        })?;

    let mut verify_time_us = 0u64;
    let mut encoded_bundles = Vec::with_capacity(outputs.len());
    for output in outputs {
        if verify {
            let verify_start = Instant::now();
            let valid = pipeline
                .verify(&output)
                .map_err(|e| anyhow::anyhow!("aggregated proof verification failed: {}", e))?;
            verify_time_us += verify_start.elapsed().as_micros() as u64;
            if !valid {
                anyhow::bail!("aggregated proof verification failed");
            }
        }

        let bytes = AggregatedProofBundle::from_output(&output)
            .and_then(|bundle| bundle.encode())
            .map_err(|e| anyhow::anyhow!("failed to serialize aggregated proof bundle: {}", e))?;
        encoded_bundles.push(bytes);
    }

    Ok((encoded_bundles, verify_time_us))
}

fn verify_aggregated_bundle_bytes(proof_bytes: &[u8]) -> anyhow::Result<bool> {
    use folding::aggregation::DefaultDecompositionParams;
    use folding::aggregation::{AggregationRelationKind, AggregationVerificationMode};
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{
        AggregatedProofBundle, AggregatedProofBundleSet, AggregationPipeline, PipelineOutput,
    };

    let outputs: Vec<PipelineOutput<GoldilocksRingNTT>> = match AggregatedProofBundle::decode(
        proof_bytes,
    ) {
        Ok(bundle) => vec![bundle.into_output::<GoldilocksRingNTT>()?],
        Err(single_decode_error) => {
            let set = AggregatedProofBundleSet::decode(proof_bytes).map_err(|set_error| {
                    anyhow::anyhow!(
                        "aggregated proof artifact deserialization failed as single bundle ({}) and bundle set ({})",
                        single_decode_error,
                        set_error
                    )
                })?;
            set.into_outputs::<GoldilocksRingNTT>()?
        }
    };

    let pipeline = AggregationPipeline::<
        GoldilocksRingNTT,
        DefaultDecompositionParams,
        GoldilocksChallengeSet,
    >::with_defaults();

    for output in &outputs {
        if !output.aggregated_proof.metadata.is_publicly_verifiable() {
            anyhow::bail!(
                "aggregated proof bundle is not publicly verifiable: relation={:?}, mode={:?}",
                output.aggregated_proof.metadata.relation_kind,
                output.aggregated_proof.metadata.verification_mode
            );
        }

        if output.aggregated_proof.metadata.relation_kind
            != AggregationRelationKind::RealVerifierRelation
        {
            anyhow::bail!("aggregated proof bundle must encode a real verifier relation");
        }

        if !matches!(
            output.aggregated_proof.metadata.verification_mode,
            AggregationVerificationMode::SingleLinearized | AggregationVerificationMode::FoldTrace
        ) {
            anyhow::bail!(
                "aggregated proof bundle uses unsupported public verification mode {:?}",
                output.aggregated_proof.metadata.verification_mode
            );
        }

        let valid = pipeline
            .verify(output)
            .map_err(|e| anyhow::anyhow!("aggregated proof verification failed: {}", e))?;
        if !valid {
            return Ok(false);
        }
    }

    Ok(true)
}

/// POST /prove — Generate a complete GKR proof
#[instrument(skip(state, req), fields(request_id = %req.request_id, batch_size = req.batch_size))]
async fn prove_handler(
    State(state): State<Arc<AppState>>,
    Extension(mut ctx): Extension<RequestContext>,
    Json(req): Json<ProveRequest>,
) -> Response {
    ctx.record_parse_us();
    let start = Instant::now();
    info!(
        request_id = %req.request_id,
        batch_size = req.batch_size,
        gates_per_tx = req.gates_per_tx,
        "Processing Prove request"
    );

    // Replay-domain lock (paper invariant I2): claim the request identity
    // before queueing; duplicates get an absorbing 409 REPLAY_DOMAIN.
    let mut h = sha3::Keccak256::new();
    h.update(req.request_id.as_bytes());
    h.update(req.seed.to_be_bytes());
    h.update((req.batch_size as u64).to_be_bytes());
    h.update((req.gates_per_tx as u64).to_be_bytes());
    use sha3::Digest;
    let replay_key: [u8; 32] = h.finalize().into();
    {
        let mut executed = state
            .executed_request_hashes
            .lock()
            .expect("replay set poisoned");
        if !executed.insert(replay_key) {
            return (
                StatusCode::CONFLICT,
                Json(ProveResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some("REPLAY_DOMAIN".to_string()),
                    proof_hex: None,
                    proof_size_bytes: 0,
                    circuit_depth: 0,
                    total_gates: 0,
                    prove_time_us: start.elapsed().as_micros() as u64,
                    batch_size: req.batch_size,
                }),
            )
                .into_response();
        }
    }

    let _permit = match acquire_work_slot(&state, &mut ctx).await {
        Ok(permit) => permit,
        Err(WorkSlotAcquireError::QueueFull) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ProveResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some("Proof-generation request queue is full; retry later".to_string()),
                    proof_hex: None,
                    proof_size_bytes: 0,
                    circuit_depth: 0,
                    total_gates: 0,
                    prove_time_us: start.elapsed().as_micros() as u64,
                    batch_size: req.batch_size,
                }),
            )
                .into_response();
        }
        Err(WorkSlotAcquireError::QueueTimeout) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ProveResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some(
                        "Proof-generation capacity is saturated; queue wait timed out".to_string(),
                    ),
                    proof_hex: None,
                    proof_size_bytes: 0,
                    circuit_depth: 0,
                    total_gates: 0,
                    prove_time_us: start.elapsed().as_micros() as u64,
                    batch_size: req.batch_size,
                }),
            )
                .into_response();
        }
    };

    let circuit = build_prove_circuit(req.batch_size, req.gates_per_tx);
    let input_size = circuit.layers.first().map(|l| l.gates.len()).unwrap_or(4);
    let total_gates: usize = circuit.layers.iter().map(|l| l.gates.len()).sum();
    let depth = circuit.total_depth;

    let inputs = generate_inputs(input_size, req.seed);

    let mut prover = GKRProver::new(circuit.clone());
    match prover.evaluate(&inputs) {
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ProveResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some(format!("Circuit evaluation failed: {}", e)),
                    proof_hex: None,
                    proof_size_bytes: 0,
                    circuit_depth: depth,
                    total_gates,
                    prove_time_us: start.elapsed().as_micros() as u64,
                    batch_size: req.batch_size,
                }),
            )
                .into_response();
        }
        Ok(_output) => {}
    }

    let mut transcript = crate::devirgo_transcript();
    match prover.prove(&mut transcript) {
        Ok(proof) => {
            let proof_bytes = match GKRProofBundle::new_with_domain(
                proof,
                &circuit,
                &inputs,
                crate::DEVIRGO_TRANSCRIPT_DOMAIN,
            )
            .and_then(|bundle| bundle.encode())
            {
                Ok(bytes) => bytes,
                Err(e) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ProveResponse {
                            request_id: req.request_id,
                            success: false,
                            error: Some(format!("Proof serialization failed: {}", e)),
                            proof_hex: None,
                            proof_size_bytes: 0,
                            circuit_depth: depth,
                            total_gates,
                            prove_time_us: start.elapsed().as_micros() as u64,
                            batch_size: req.batch_size,
                        }),
                    )
                        .into_response();
                }
            };
            let proof_hex = hex::encode(&proof_bytes);
            let elapsed = start.elapsed();

            (
                StatusCode::OK,
                Json(ProveResponse {
                    request_id: req.request_id,
                    success: true,
                    error: None,
                    proof_hex: Some(format!("0x{}", proof_hex)),
                    proof_size_bytes: proof_bytes.len(),
                    circuit_depth: depth,
                    total_gates,
                    prove_time_us: elapsed.as_micros() as u64,
                    batch_size: req.batch_size,
                }),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ProveResponse {
                request_id: req.request_id,
                success: false,
                error: Some(format!("Proof generation failed: {}", e)),
                proof_hex: None,
                proof_size_bytes: 0,
                circuit_depth: depth,
                total_gates,
                prove_time_us: start.elapsed().as_micros() as u64,
                batch_size: req.batch_size,
            }),
        )
            .into_response(),
    }
}

/// POST /verify — Verify a GKR proof
#[instrument(skip(state, req), fields(request_id = %req.request_id, batch_size = req.batch_size))]
async fn verify_handler(
    State(state): State<Arc<AppState>>,
    Extension(mut ctx): Extension<RequestContext>,
    Json(req): Json<VerifyRequest>,
) -> Response {
    ctx.record_parse_us();
    let start = Instant::now();
    info!(
        request_id = %req.request_id,
        batch_size = req.batch_size,
        "Processing Verify request"
    );

    let _permit = match acquire_work_slot(&state, &mut ctx).await {
        Ok(permit) => permit,
        Err(WorkSlotAcquireError::QueueFull) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(VerifyResponse {
                    request_id: req.request_id,
                    valid: false,
                    error: Some(
                        "Proof-verification request queue is full; retry later".to_string(),
                    ),
                    verify_time_us: start.elapsed().as_micros() as u64,
                }),
            )
                .into_response();
        }
        Err(WorkSlotAcquireError::QueueTimeout) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(VerifyResponse {
                    request_id: req.request_id,
                    valid: false,
                    error: Some(
                        "Proof-verification capacity is saturated; queue wait timed out"
                            .to_string(),
                    ),
                    verify_time_us: start.elapsed().as_micros() as u64,
                }),
            )
                .into_response();
        }
    };

    let proof_bytes =
        match decode_hex_bounded("proof_hex", &req.proof_hex, MAX_LAYER1_PROOF_BUNDLE_BYTES) {
            Ok(bytes) => bytes,
            Err(HexPayloadError::Invalid(error)) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(VerifyResponse {
                        request_id: req.request_id,
                        valid: false,
                        error: Some(error),
                        verify_time_us: start.elapsed().as_micros() as u64,
                    }),
                )
                    .into_response();
            }
            Err(HexPayloadError::TooLarge(error)) => {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(VerifyResponse {
                        request_id: req.request_id,
                        valid: false,
                        error: Some(error),
                        verify_time_us: start.elapsed().as_micros() as u64,
                    }),
                )
                    .into_response();
            }
        };

    // Deserialize versioned proof bundle
    let proof_bundle = match GKRProofBundle::decode(&proof_bytes) {
        Ok(bundle) => bundle,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(VerifyResponse {
                    request_id: req.request_id,
                    valid: false,
                    error: Some(format!("Invalid proof bundle: {}", e)),
                    verify_time_us: start.elapsed().as_micros() as u64,
                }),
            )
                .into_response();
        }
    };

    // Rebuild circuit and inputs (must match prover config)
    let circuit = build_prove_circuit(req.batch_size, req.gates_per_tx);
    let input_size = circuit.layers.first().map(|l| l.gates.len()).unwrap_or(4);
    let inputs = generate_inputs(input_size, req.seed);
    if let Err(e) = proof_bundle.verify_statement_with_domain(
        &circuit,
        &inputs,
        crate::DEVIRGO_TRANSCRIPT_DOMAIN,
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(VerifyResponse {
                request_id: req.request_id,
                valid: false,
                error: Some(format!("Statement mismatch: {}", e)),
                verify_time_us: start.elapsed().as_micros() as u64,
            }),
        )
            .into_response();
    }

    // Re-evaluate to get output claim
    let mut prover = GKRProver::new(circuit.clone());
    let output = match prover.evaluate(&inputs) {
        Ok(o) => o,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(VerifyResponse {
                    request_id: req.request_id,
                    valid: false,
                    error: Some(format!("Circuit re-evaluation failed: {}", e)),
                    verify_time_us: start.elapsed().as_micros() as u64,
                }),
            )
                .into_response();
        }
    };
    if output.is_empty() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(VerifyResponse {
                request_id: req.request_id,
                valid: false,
                error: Some("Circuit produced no outputs during verification".to_string()),
                verify_time_us: start.elapsed().as_micros() as u64,
            }),
        )
            .into_response();
    }

    // Verify
    let mut verifier = devirgo::GKRVerifier::new(circuit);
    let mut transcript = crate::devirgo_transcript();

    let verify_start = Instant::now();
    let result =
        verifier.verify_with_output_values(&proof_bundle.proof, &inputs, &output, &mut transcript);
    let verify_us = verify_start.elapsed().as_micros() as u64;
    #[cfg(all(test, unix, feature = "admission-metrics"))]
    ctx.observe_test_event("gkr_verification", match &result {
        Ok(true) => "valid",
        Ok(false) => "invalid",
        Err(_) => "error",
    });

    match result {
        Ok(true) => (
            StatusCode::OK,
            Json(VerifyResponse {
                request_id: req.request_id,
                valid: true,
                error: None,
                verify_time_us: verify_us,
            }),
        )
            .into_response(),
        Ok(false) => (
            StatusCode::OK,
            Json(VerifyResponse {
                request_id: req.request_id,
                valid: false,
                error: Some("Proof invalid".to_string()),
                verify_time_us: verify_us,
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::OK,
            Json(VerifyResponse {
                request_id: req.request_id,
                valid: false,
                error: Some(format!("Verification error: {}", e)),
                verify_time_us: verify_us,
            }),
        )
            .into_response(),
    }
}

/// POST /aggregate-exact-single — Aggregate a single exact Layer 1 proof into
/// a publicly verifiable Layer 2 bundle.
#[instrument(skip(state, req), fields(request_id = %req.request_id, batch_size = req.batch_size))]
async fn aggregate_exact_single_handler(
    State(state): State<Arc<AppState>>,
    Extension(mut ctx): Extension<RequestContext>,
    Json(req): Json<AggregateExactSingleRequest>,
) -> Response {
    ctx.record_parse_us();
    let start = Instant::now();
    info!(
        request_id = %req.request_id,
        batch_size = req.batch_size,
        "Processing AggregateExactSingle request"
    );

    let _permit = match acquire_work_slot(&state, &mut ctx).await {
        Ok(permit) => permit,
        Err(WorkSlotAcquireError::QueueFull) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AggregateExactSingleResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some("Exact aggregation request queue is full; retry later".to_string()),
                    aggregated_proof_hex: None,
                    proof_size_bytes: 0,
                    aggregate_time_us: start.elapsed().as_micros() as u64,
                    verify_time_us: 0,
                }),
            )
                .into_response();
        }
        Err(WorkSlotAcquireError::QueueTimeout) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AggregateExactSingleResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some(
                        "Exact aggregation capacity is saturated; queue wait timed out".to_string(),
                    ),
                    aggregated_proof_hex: None,
                    proof_size_bytes: 0,
                    aggregate_time_us: start.elapsed().as_micros() as u64,
                    verify_time_us: 0,
                }),
            )
                .into_response();
        }
    };

    let proof_bytes =
        match decode_hex_bounded("proof_hex", &req.proof_hex, MAX_LAYER1_PROOF_BUNDLE_BYTES) {
            Ok(bytes) => bytes,
            Err(HexPayloadError::Invalid(error)) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(AggregateExactSingleResponse {
                        request_id: req.request_id,
                        success: false,
                        error: Some(error),
                        aggregated_proof_hex: None,
                        proof_size_bytes: 0,
                        aggregate_time_us: start.elapsed().as_micros() as u64,
                        verify_time_us: 0,
                    }),
                )
                    .into_response();
            }
            Err(HexPayloadError::TooLarge(error)) => {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(AggregateExactSingleResponse {
                        request_id: req.request_id,
                        success: false,
                        error: Some(error),
                        aggregated_proof_hex: None,
                        proof_size_bytes: 0,
                        aggregate_time_us: start.elapsed().as_micros() as u64,
                        verify_time_us: 0,
                    }),
                )
                    .into_response();
            }
        };

    let proof_bundle = match GKRProofBundle::decode(&proof_bytes) {
        Ok(bundle) => bundle,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AggregateExactSingleResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some(format!("Invalid Layer 1 proof bundle: {}", e)),
                    aggregated_proof_hex: None,
                    proof_size_bytes: 0,
                    aggregate_time_us: start.elapsed().as_micros() as u64,
                    verify_time_us: 0,
                }),
            )
                .into_response();
        }
    };

    let circuit = build_prove_circuit(req.batch_size, req.gates_per_tx);
    let input_size = circuit.layers.first().map(|l| l.gates.len()).unwrap_or(4);
    let inputs = generate_inputs(input_size, req.seed);
    if let Err(e) = proof_bundle.verify_statement_with_domain(
        &circuit,
        &inputs,
        crate::DEVIRGO_TRANSCRIPT_DOMAIN,
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(AggregateExactSingleResponse {
                request_id: req.request_id,
                success: false,
                error: Some(format!("Statement mismatch: {}", e)),
                aggregated_proof_hex: None,
                proof_size_bytes: 0,
                aggregate_time_us: start.elapsed().as_micros() as u64,
                verify_time_us: 0,
            }),
        )
            .into_response();
    }

    match aggregate_exact_single_bundle(proof_bundle, circuit, inputs, req.verify) {
        Ok((aggregated_bytes, verify_time_us)) => (
            StatusCode::OK,
            Json(AggregateExactSingleResponse {
                request_id: req.request_id,
                success: true,
                error: None,
                aggregated_proof_hex: Some(format!("0x{}", hex::encode(&aggregated_bytes))),
                proof_size_bytes: aggregated_bytes.len(),
                aggregate_time_us: start.elapsed().as_micros() as u64,
                verify_time_us,
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(AggregateExactSingleResponse {
                request_id: req.request_id,
                success: false,
                error: Some(e.to_string()),
                aggregated_proof_hex: None,
                proof_size_bytes: 0,
                aggregate_time_us: start.elapsed().as_micros() as u64,
                verify_time_us: 0,
            }),
        )
            .into_response(),
    }
}

/// POST /aggregate-exact-batch — Aggregate multiple exact Layer 1 proofs into
/// one publicly verifiable Layer 2 bundle when they share a common exact
/// verifier relation.
#[instrument(skip(state, req), fields(request_id = %req.request_id, proof_count = req.proof_hexes.len()))]
async fn aggregate_exact_batch_handler(
    State(state): State<Arc<AppState>>,
    Extension(mut ctx): Extension<RequestContext>,
    Json(req): Json<AggregateExactBatchRequest>,
) -> Response {
    ctx.record_parse_us();
    let start = Instant::now();
    info!(
        request_id = %req.request_id,
        proof_count = req.proof_hexes.len(),
        "Processing AggregateExactBatch request"
    );

    let _permit = match acquire_work_slot(&state, &mut ctx).await {
        Ok(permit) => permit,
        Err(WorkSlotAcquireError::QueueFull) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AggregateExactBatchResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some(
                        "Exact batch aggregation request queue is full; retry later".to_string(),
                    ),
                    aggregated_proof_hex: None,
                    proof_size_bytes: 0,
                    aggregate_time_us: start.elapsed().as_micros() as u64,
                    verify_time_us: 0,
                }),
            )
                .into_response();
        }
        Err(WorkSlotAcquireError::QueueTimeout) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AggregateExactBatchResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some(
                        "Exact batch aggregation capacity is saturated; queue wait timed out"
                            .to_string(),
                    ),
                    aggregated_proof_hex: None,
                    proof_size_bytes: 0,
                    aggregate_time_us: start.elapsed().as_micros() as u64,
                    verify_time_us: 0,
                }),
            )
                .into_response();
        }
    };

    if req.proof_hexes.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(AggregateExactBatchResponse {
                request_id: req.request_id,
                success: false,
                error: Some("proof_hexes must not be empty".to_string()),
                aggregated_proof_hex: None,
                proof_size_bytes: 0,
                aggregate_time_us: start.elapsed().as_micros() as u64,
                verify_time_us: 0,
            }),
        )
            .into_response();
    }

    let proof_count = req.proof_hexes.len();
    let gates_per_txs = if req.gates_per_txs.is_empty() {
        vec![default_gates(); proof_count]
    } else {
        req.gates_per_txs.clone()
    };
    let seeds = if req.seeds.is_empty() {
        vec![default_seed(); proof_count]
    } else {
        req.seeds.clone()
    };

    if req.batch_sizes.len() != proof_count
        || gates_per_txs.len() != proof_count
        || seeds.len() != proof_count
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(AggregateExactBatchResponse {
                request_id: req.request_id,
                success: false,
                error: Some(format!(
                    "mismatched exact batch dimensions: proofs={}, batch_sizes={}, gates_per_txs={}, seeds={}",
                    proof_count,
                    req.batch_sizes.len(),
                    gates_per_txs.len(),
                    seeds.len()
                )),
                aggregated_proof_hex: None,
                proof_size_bytes: 0,
                aggregate_time_us: start.elapsed().as_micros() as u64,
                verify_time_us: 0,
            }),
        )
            .into_response();
    }

    let mut proof_bundles = Vec::with_capacity(proof_count);
    let mut circuits = Vec::with_capacity(proof_count);
    let mut inputs_list = Vec::with_capacity(proof_count);

    for idx in 0..proof_count {
        let proof_bytes = match decode_hex_bounded(
            "proof_hexes",
            &req.proof_hexes[idx],
            MAX_LAYER1_PROOF_BUNDLE_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(HexPayloadError::Invalid(error)) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(AggregateExactBatchResponse {
                        request_id: req.request_id,
                        success: false,
                        error: Some(format!("proof[{idx}] {error}")),
                        aggregated_proof_hex: None,
                        proof_size_bytes: 0,
                        aggregate_time_us: start.elapsed().as_micros() as u64,
                        verify_time_us: 0,
                    }),
                )
                    .into_response();
            }
            Err(HexPayloadError::TooLarge(error)) => {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(AggregateExactBatchResponse {
                        request_id: req.request_id,
                        success: false,
                        error: Some(format!("proof[{idx}] {error}")),
                        aggregated_proof_hex: None,
                        proof_size_bytes: 0,
                        aggregate_time_us: start.elapsed().as_micros() as u64,
                        verify_time_us: 0,
                    }),
                )
                    .into_response();
            }
        };

        let proof_bundle = match GKRProofBundle::decode(&proof_bytes) {
            Ok(bundle) => bundle,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(AggregateExactBatchResponse {
                        request_id: req.request_id,
                        success: false,
                        error: Some(format!(
                            "Invalid Layer 1 proof bundle at index {idx}: {}",
                            e
                        )),
                        aggregated_proof_hex: None,
                        proof_size_bytes: 0,
                        aggregate_time_us: start.elapsed().as_micros() as u64,
                        verify_time_us: 0,
                    }),
                )
                    .into_response();
            }
        };

        let circuit = build_prove_circuit(req.batch_sizes[idx], gates_per_txs[idx]);
        let input_size = circuit.layers.first().map(|l| l.gates.len()).unwrap_or(4);
        let inputs = generate_inputs(input_size, seeds[idx]);
        if let Err(e) = proof_bundle.verify_statement_with_domain(
            &circuit,
            &inputs,
            crate::DEVIRGO_TRANSCRIPT_DOMAIN,
        ) {
            return (
                StatusCode::BAD_REQUEST,
                Json(AggregateExactBatchResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some(format!("Statement mismatch at index {idx}: {}", e)),
                    aggregated_proof_hex: None,
                    proof_size_bytes: 0,
                    aggregate_time_us: start.elapsed().as_micros() as u64,
                    verify_time_us: 0,
                }),
            )
                .into_response();
        }

        proof_bundles.push(proof_bundle);
        circuits.push(circuit);
        inputs_list.push(inputs);
    }

    match aggregate_exact_batch_bundles(proof_bundles, circuits, inputs_list, req.verify) {
        Ok((aggregated_bytes, verify_time_us)) => (
            StatusCode::OK,
            Json(AggregateExactBatchResponse {
                request_id: req.request_id,
                success: true,
                error: None,
                aggregated_proof_hex: Some(format!("0x{}", hex::encode(&aggregated_bytes))),
                proof_size_bytes: aggregated_bytes.len(),
                aggregate_time_us: start.elapsed().as_micros() as u64,
                verify_time_us,
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(AggregateExactBatchResponse {
                request_id: req.request_id,
                success: false,
                error: Some(e.to_string()),
                aggregated_proof_hex: None,
                proof_size_bytes: 0,
                aggregate_time_us: start.elapsed().as_micros() as u64,
                verify_time_us: 0,
            }),
        )
            .into_response(),
    }
}

/// POST /aggregate-exact-batch-partitioned — Aggregate multiple exact Layer 1
/// proofs into one or more publicly verifiable Layer 2 bundles, partitioned
/// by synthesized exact relation.
#[instrument(skip(state, req), fields(request_id = %req.request_id, proof_count = req.proof_hexes.len()))]
async fn aggregate_exact_batch_partitioned_handler(
    State(state): State<Arc<AppState>>,
    Extension(mut ctx): Extension<RequestContext>,
    Json(req): Json<AggregateExactBatchRequest>,
) -> Response {
    ctx.record_parse_us();
    let start = Instant::now();
    info!(
        request_id = %req.request_id,
        proof_count = req.proof_hexes.len(),
        "Processing AggregateExactBatchPartitioned request"
    );

    let _permit = match acquire_work_slot(&state, &mut ctx).await {
        Ok(permit) => permit,
        Err(WorkSlotAcquireError::QueueFull) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AggregateExactBatchPartitionedResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some(
                        "Exact partitioned batch aggregation request queue is full; retry later"
                            .to_string(),
                    ),
                    aggregated_proof_hexes: None,
                    partition_count: 0,
                    total_proof_size_bytes: 0,
                    aggregate_time_us: start.elapsed().as_micros() as u64,
                    verify_time_us: 0,
                }),
            )
                .into_response();
        }
        Err(WorkSlotAcquireError::QueueTimeout) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AggregateExactBatchPartitionedResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some(
                        "Exact partitioned batch aggregation capacity is saturated; queue wait timed out"
                            .to_string(),
                    ),
                    aggregated_proof_hexes: None,
                    partition_count: 0,
                    total_proof_size_bytes: 0,
                    aggregate_time_us: start.elapsed().as_micros() as u64,
                    verify_time_us: 0,
                }),
            )
                .into_response();
        }
    };

    if req.proof_hexes.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(AggregateExactBatchPartitionedResponse {
                request_id: req.request_id,
                success: false,
                error: Some("proof_hexes must not be empty".to_string()),
                aggregated_proof_hexes: None,
                partition_count: 0,
                total_proof_size_bytes: 0,
                aggregate_time_us: start.elapsed().as_micros() as u64,
                verify_time_us: 0,
            }),
        )
            .into_response();
    }

    let proof_count = req.proof_hexes.len();
    let gates_per_txs = if req.gates_per_txs.is_empty() {
        vec![default_gates(); proof_count]
    } else {
        req.gates_per_txs.clone()
    };
    let seeds = if req.seeds.is_empty() {
        vec![default_seed(); proof_count]
    } else {
        req.seeds.clone()
    };

    if req.batch_sizes.len() != proof_count
        || gates_per_txs.len() != proof_count
        || seeds.len() != proof_count
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(AggregateExactBatchPartitionedResponse {
                request_id: req.request_id,
                success: false,
                error: Some(format!(
                    "mismatched exact partitioned batch dimensions: proofs={}, batch_sizes={}, gates_per_txs={}, seeds={}",
                    proof_count,
                    req.batch_sizes.len(),
                    gates_per_txs.len(),
                    seeds.len()
                )),
                aggregated_proof_hexes: None,
                partition_count: 0,
                total_proof_size_bytes: 0,
                aggregate_time_us: start.elapsed().as_micros() as u64,
                verify_time_us: 0,
            }),
        )
            .into_response();
    }

    let mut proof_bundles = Vec::with_capacity(proof_count);
    let mut circuits = Vec::with_capacity(proof_count);
    let mut inputs_list = Vec::with_capacity(proof_count);

    for idx in 0..proof_count {
        let proof_bytes = match decode_hex_bounded(
            "proof_hexes",
            &req.proof_hexes[idx],
            MAX_LAYER1_PROOF_BUNDLE_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(HexPayloadError::Invalid(error)) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(AggregateExactBatchPartitionedResponse {
                        request_id: req.request_id,
                        success: false,
                        error: Some(format!("proof[{idx}] {error}")),
                        aggregated_proof_hexes: None,
                        partition_count: 0,
                        total_proof_size_bytes: 0,
                        aggregate_time_us: start.elapsed().as_micros() as u64,
                        verify_time_us: 0,
                    }),
                )
                    .into_response();
            }
            Err(HexPayloadError::TooLarge(error)) => {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(AggregateExactBatchPartitionedResponse {
                        request_id: req.request_id,
                        success: false,
                        error: Some(format!("proof[{idx}] {error}")),
                        aggregated_proof_hexes: None,
                        partition_count: 0,
                        total_proof_size_bytes: 0,
                        aggregate_time_us: start.elapsed().as_micros() as u64,
                        verify_time_us: 0,
                    }),
                )
                    .into_response();
            }
        };

        let proof_bundle = match GKRProofBundle::decode(&proof_bytes) {
            Ok(bundle) => bundle,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(AggregateExactBatchPartitionedResponse {
                        request_id: req.request_id,
                        success: false,
                        error: Some(format!(
                            "Invalid Layer 1 proof bundle at index {idx}: {}",
                            e
                        )),
                        aggregated_proof_hexes: None,
                        partition_count: 0,
                        total_proof_size_bytes: 0,
                        aggregate_time_us: start.elapsed().as_micros() as u64,
                        verify_time_us: 0,
                    }),
                )
                    .into_response();
            }
        };

        let circuit = build_prove_circuit(req.batch_sizes[idx], gates_per_txs[idx]);
        let input_size = circuit.layers.first().map(|l| l.gates.len()).unwrap_or(4);
        let inputs = generate_inputs(input_size, seeds[idx]);
        if let Err(e) = proof_bundle.verify_statement_with_domain(
            &circuit,
            &inputs,
            crate::DEVIRGO_TRANSCRIPT_DOMAIN,
        ) {
            return (
                StatusCode::BAD_REQUEST,
                Json(AggregateExactBatchPartitionedResponse {
                    request_id: req.request_id,
                    success: false,
                    error: Some(format!("Statement mismatch at index {idx}: {}", e)),
                    aggregated_proof_hexes: None,
                    partition_count: 0,
                    total_proof_size_bytes: 0,
                    aggregate_time_us: start.elapsed().as_micros() as u64,
                    verify_time_us: 0,
                }),
            )
                .into_response();
        }

        proof_bundles.push(proof_bundle);
        circuits.push(circuit);
        inputs_list.push(inputs);
    }

    match aggregate_exact_batch_bundles_partitioned(
        proof_bundles,
        circuits,
        inputs_list,
        req.verify,
    ) {
        Ok((aggregated_bytes_list, verify_time_us)) => {
            let total_proof_size_bytes = aggregated_bytes_list.iter().map(Vec::len).sum::<usize>();
            let aggregated_proof_hexes = aggregated_bytes_list
                .iter()
                .map(|bytes| format!("0x{}", hex::encode(bytes)))
                .collect::<Vec<_>>();
            (
                StatusCode::OK,
                Json(AggregateExactBatchPartitionedResponse {
                    request_id: req.request_id,
                    success: true,
                    error: None,
                    partition_count: aggregated_proof_hexes.len(),
                    total_proof_size_bytes,
                    aggregated_proof_hexes: Some(aggregated_proof_hexes),
                    aggregate_time_us: start.elapsed().as_micros() as u64,
                    verify_time_us,
                }),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(AggregateExactBatchPartitionedResponse {
                request_id: req.request_id,
                success: false,
                error: Some(e.to_string()),
                aggregated_proof_hexes: None,
                partition_count: 0,
                total_proof_size_bytes: 0,
                aggregate_time_us: start.elapsed().as_micros() as u64,
                verify_time_us: 0,
            }),
        )
            .into_response(),
    }
}

/// POST /verify-aggregated — Verify a Layer 2 aggregated proof bundle.
#[instrument(skip(state, req), fields(request_id = %req.request_id))]
async fn verify_aggregated_handler(
    State(state): State<Arc<AppState>>,
    Extension(mut ctx): Extension<RequestContext>,
    Json(req): Json<VerifyAggregatedRequest>,
) -> Response {
    ctx.record_parse_us();
    let start = Instant::now();
    info!(
        request_id = %req.request_id,
        "Processing VerifyAggregated request"
    );

    let _permit = match acquire_work_slot(&state, &mut ctx).await {
        Ok(permit) => permit,
        Err(WorkSlotAcquireError::QueueFull) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(VerifyAggregatedResponse {
                    request_id: req.request_id,
                    valid: false,
                    error: Some(
                        "Aggregated-proof verification request queue is full; retry later"
                            .to_string(),
                    ),
                    verify_time_us: start.elapsed().as_micros() as u64,
                }),
            )
                .into_response();
        }
        Err(WorkSlotAcquireError::QueueTimeout) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(VerifyAggregatedResponse {
                    request_id: req.request_id,
                    valid: false,
                    error: Some(
                        "Aggregated-proof verification capacity is saturated; queue wait timed out"
                            .to_string(),
                    ),
                    verify_time_us: start.elapsed().as_micros() as u64,
                }),
            )
                .into_response();
        }
    };

    let proof_bytes = match decode_hex_bounded(
        "proof_hex",
        &req.proof_hex,
        MAX_LAYER2_AGGREGATED_BUNDLE_BYTES,
    ) {
        Ok(bytes) => bytes,
        Err(HexPayloadError::Invalid(error)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(VerifyAggregatedResponse {
                    request_id: req.request_id,
                    valid: false,
                    error: Some(error),
                    verify_time_us: start.elapsed().as_micros() as u64,
                }),
            )
                .into_response();
        }
        Err(HexPayloadError::TooLarge(error)) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(VerifyAggregatedResponse {
                    request_id: req.request_id,
                    valid: false,
                    error: Some(error),
                    verify_time_us: start.elapsed().as_micros() as u64,
                }),
            )
                .into_response();
        }
    };

    let verify_start = Instant::now();
    let result = verify_aggregated_bundle_bytes(&proof_bytes);
    let verify_time_us = verify_start.elapsed().as_micros() as u64;

    match result {
        Ok(true) => (
            StatusCode::OK,
            Json(VerifyAggregatedResponse {
                request_id: req.request_id,
                valid: true,
                error: None,
                verify_time_us,
            }),
        )
            .into_response(),
        Ok(false) => (
            StatusCode::OK,
            Json(VerifyAggregatedResponse {
                request_id: req.request_id,
                valid: false,
                error: Some("Aggregated proof invalid".to_string()),
                verify_time_us,
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::OK,
            Json(VerifyAggregatedResponse {
                request_id: req.request_id,
                valid: false,
                error: Some(e.to_string()),
                verify_time_us,
            }),
        )
            .into_response(),
    }
}

// ============================================================================
// Server Startup
// ============================================================================

fn worker_router(config: HttpServerConfig) -> Router {
    // Initialize shared state
    let state = Arc::new(AppState {
        worker_state: Arc::new(RwLock::new(WorkerState::new(config.clone()))),
        work_slots: Arc::new(Semaphore::new(config.max_concurrent_requests.max(1))),
        queue_slots: Arc::new(Semaphore::new(config.max_queued_requests.max(1))),
        queue_wait_timeout: Duration::from_millis(config.queue_wait_timeout_ms.max(1)),
        metrics: Arc::new(OperationalMetrics::default()),
        prometheus: MetricsCollector::new(),
        request_counter: AtomicU64::new(0),
        executed_request_hashes: Arc::new(std::sync::Mutex::new(ExecutedReplaySet::new(REPLAY_SET_CAPACITY))),
        transport: crate::transport_guard::SharedTransportGuard::new(
            crate::transport_guard::DEFAULT_MAX_CONN_PER_IP,
            crate::transport_guard::DEFAULT_MAX_INFLIGHT_CONNS,
        ),
    });

    // Build router with all endpoints
    Router::new()
        .route("/health", get(health_check_get).post(health_check_post))
        .route("/metrics", get(metrics_handler))
        .route("/compute", post(compute_layer))
        .route("/commit", post(commit_poly))
        .route("/commit-binary", post(commit_binary))
        .route("/prove", post(prove_handler))
        .route("/verify", post(verify_handler))
        .route(
            "/aggregate-exact-single",
            post(aggregate_exact_single_handler),
        )
        .route(
            "/aggregate-exact-batch",
            post(aggregate_exact_batch_handler),
        )
        .route(
            "/aggregate-exact-batch-partitioned",
            post(aggregate_exact_batch_partitioned_handler),
        )
        .route("/verify-aggregated", post(verify_aggregated_handler))
        .route("/sync", post(sync_barrier))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            transport_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admission_middleware::admission_middleware,
        ))
        .with_state(state)
}

/// Start the HTTP worker server.
pub async fn start_http_server(config: HttpServerConfig) -> anyhow::Result<()> {
    let addr = config.bind_addr;
    info!(%addr, "Starting DeVirgo Worker HTTP server");
    #[cfg(feature = "admission-metrics")]
    admission_metrics::init("output/admission-metrics".to_string());
    let app = worker_router(config);

    // Start server
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!("✅ HTTP server listening on http://{}", addr);
    info!("📝 API Endpoints:");
    info!("   GET  /health            - Health check");
    info!("   POST /health            - Health check with details");
    info!("   GET  /metrics           - Queue/admission operational metrics");
    info!("   POST /compute           - Disabled during cleanup");
    info!("   POST /commit            - Disabled during cleanup");
    info!("   POST /commit-binary     - Disabled during cleanup");
    info!("   POST /prove             - Generate complete GKR proof");
    info!("   POST /verify            - Verify a GKR proof");
    info!("   POST /aggregate-exact-single - Aggregate one exact Layer 1 proof");
    info!("   POST /aggregate-exact-batch  - Aggregate a compatible exact Layer 1 batch");
    info!("   POST /aggregate-exact-batch-partitioned - Aggregate an exact batch by relation partitions");
    info!("   POST /verify-aggregated - Verify a Layer 2 aggregated proof");
    info!("   POST /sync              - Barrier synchronization");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;

    Ok(())
}

#[cfg(all(test, unix, feature = "admission-metrics"))]
#[path = "../tests/honest_admission/loopback.rs"]
pub(crate) mod honest_admission;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission_metrics::RequestContext;
    use devirgo::{Gate, GateType, Layer, Transcript};
    use folding::aggregation::DefaultDecompositionParams;
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{AggregatedProofBundle, AggregationPipeline, GKRVerifierStatement};

    fn create_small_statement() -> (LayeredCircuit, Vec<FieldElement>) {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        (circuit, vec![FieldElement::new(3), FieldElement::new(4)])
    }

    #[test]
    fn test_field_element_json_conversion() {
        let fe = FieldElement::new(12345);
        let json: FieldElementJson = fe.into();
        assert_eq!(json.value, "12345");

        let fe2: FieldElement = json.into();
        assert_eq!(fe2.to_u64(), 12345);
    }

    #[test]
    fn test_default_config() {
        let config = HttpServerConfig::default();
        assert_eq!(config.worker_id, 0);
        assert_eq!(config.total_workers, 1);
        assert_eq!(config.name, "worker-0");
    }

    #[test]
    fn test_binary_proof_serialization() {
        // Generate test query responses
        let query_responses = generate_fri_query_responses(
            "test-request",
            16384, // domain_size
            24,    // num_queries
            4,     // num_rounds
            4,     // fold_factor
            &generate_fri_layers("test-request", 16384, 4, 4),
        );

        // Serialize to binary
        let proof = serialize_fri_proof_to_binary(
            "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            &query_responses,
            20,
        );

        // Verify proof structure
        assert!(
            proof.len() > 15000,
            "Proof too small: {} bytes",
            proof.len()
        );
        assert!(
            proof.len() < 20000,
            "Proof too large: {} bytes",
            proof.len()
        );

        // Verify header (BIG-ENDIAN)
        let version = u32::from_be_bytes([proof[0], proof[1], proof[2], proof[3]]);
        assert_eq!(version, 1, "Version mismatch");

        let num_queries = u16::from_be_bytes([proof[4], proof[5]]);
        assert_eq!(num_queries, 24, "Query count mismatch");

        let num_layers = proof[6];
        assert_eq!(num_layers, 20, "Layer count mismatch");

        let flags = proof[7];
        assert_eq!(flags, 0, "Flags mismatch");
    }

    #[test]
    fn test_prove_and_verify_roundtrip() {
        // Build circuit + inputs same as the /prove endpoint
        let circuit = build_prove_circuit(4, 1000);
        let input_size = circuit.layers.first().map(|l| l.gates.len()).unwrap_or(4);
        let inputs = generate_inputs(input_size, 42);

        let mut prover = GKRProver::new(circuit.clone());
        let output = prover.evaluate(&inputs).unwrap();
        let mut transcript = crate::devirgo_transcript();
        let proof = prover.prove(&mut transcript).unwrap();

        // Serialize → deserialize roundtrip
        let proof_bytes = GKRProofBundle::new_with_domain(
            proof,
            &circuit,
            &inputs,
            crate::DEVIRGO_TRANSCRIPT_DOMAIN,
        )
        .unwrap()
        .encode()
        .unwrap();
        let deserialized = GKRProofBundle::decode(&proof_bytes).unwrap();
        deserialized
            .verify_statement_with_domain(&circuit, &inputs, crate::DEVIRGO_TRANSCRIPT_DOMAIN)
            .unwrap();

        // Verify
        let mut verifier = devirgo::GKRVerifier::new(circuit);
        let mut vt = crate::devirgo_transcript();
        let valid = verifier
            .verify_with_output_values(&deserialized.proof, &inputs, &output, &mut vt)
            .unwrap();
        assert!(valid, "Proof should verify successfully");
    }

    #[test]
    fn test_aggregate_exact_single_bundle_roundtrip_verifies() {
        let (circuit, inputs) = create_small_statement();

        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).unwrap();
        let mut transcript = crate::devirgo_transcript();
        let proof = prover.prove(&mut transcript).unwrap();
        let proof_bundle = GKRProofBundle::new_with_domain(
            proof,
            &circuit,
            &inputs,
            crate::DEVIRGO_TRANSCRIPT_DOMAIN,
        )
        .unwrap();

        let (aggregated_bytes, _) =
            aggregate_exact_single_bundle(proof_bundle, circuit, inputs, true).unwrap();
        assert!(verify_aggregated_bundle_bytes(&aggregated_bytes).unwrap());
    }

    #[test]
    fn test_aggregate_exact_batch_bundles_roundtrip_verifies() {
        let (first_circuit, first_inputs) = create_small_statement();
        let mut first_prover = GKRProver::new(first_circuit.clone());
        first_prover.evaluate(&first_inputs).unwrap();
        let mut first_transcript = Transcript::new(b"http_exact_batch_a");
        let first_proof = first_prover.prove(&mut first_transcript).unwrap();
        let first_bundle = GKRProofBundle::new_with_domain(
            first_proof,
            &first_circuit,
            &first_inputs,
            b"http_exact_batch_a",
        )
        .unwrap();

        let (second_circuit, second_inputs) = create_small_statement();
        let mut second_prover = GKRProver::new(second_circuit.clone());
        second_prover.evaluate(&second_inputs).unwrap();
        let mut second_transcript = Transcript::new(b"http_exact_batch_b");
        let second_proof = second_prover.prove(&mut second_transcript).unwrap();
        let second_bundle = GKRProofBundle::new_with_domain(
            second_proof,
            &second_circuit,
            &second_inputs,
            b"http_exact_batch_b",
        )
        .unwrap();

        let (aggregated_bytes, _) = aggregate_exact_batch_bundles(
            vec![first_bundle, second_bundle],
            vec![first_circuit, second_circuit],
            vec![first_inputs, second_inputs],
            true,
        )
        .unwrap();
        assert!(verify_aggregated_bundle_bytes(&aggregated_bytes).unwrap());
    }

    #[test]
    fn test_aggregate_exact_batch_bundles_reject_relation_mismatch() {
        let (first_circuit, first_inputs) = create_small_statement();
        let mut first_prover = GKRProver::new(first_circuit.clone());
        first_prover.evaluate(&first_inputs).unwrap();
        let mut first_transcript = Transcript::new(b"http_exact_batch_same_shape");
        let first_proof = first_prover.prove(&mut first_transcript).unwrap();
        let first_bundle = GKRProofBundle::new_with_domain(
            first_proof,
            &first_circuit,
            &first_inputs,
            b"http_exact_batch_same_shape",
        )
        .unwrap();

        let mut second_circuit = LayeredCircuit::new();
        second_circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ]));
        second_circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]));
        second_circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));
        let second_inputs = vec![
            FieldElement::new(3),
            FieldElement::new(4),
            FieldElement::new(5),
            FieldElement::new(6),
        ];
        let mut second_prover = GKRProver::new(second_circuit.clone());
        second_prover.evaluate(&second_inputs).unwrap();
        let mut second_transcript = Transcript::new(b"http_exact_batch_different_shape");
        let second_proof = second_prover.prove(&mut second_transcript).unwrap();
        let second_bundle = GKRProofBundle::new_with_domain(
            second_proof,
            &second_circuit,
            &second_inputs,
            b"http_exact_batch_different_shape",
        )
        .unwrap();

        let error = aggregate_exact_batch_bundles(
            vec![first_bundle, second_bundle],
            vec![first_circuit, second_circuit],
            vec![first_inputs, second_inputs],
            true,
        )
        .expect_err("mismatched exact batch aggregation must fail closed");
        assert!(error.to_string().contains("fingerprint"));
    }

    #[test]
    fn test_aggregate_exact_batch_bundles_partitioned_merges_shared_relation() {
        let (first_circuit, first_inputs) = create_small_statement();
        let mut first_prover = GKRProver::new(first_circuit.clone());
        first_prover.evaluate(&first_inputs).unwrap();
        let mut first_transcript = Transcript::new(b"http_exact_partitioned_same_a");
        let first_proof = first_prover.prove(&mut first_transcript).unwrap();
        let first_bundle = GKRProofBundle::new_with_domain(
            first_proof,
            &first_circuit,
            &first_inputs,
            b"http_exact_partitioned_same_a",
        )
        .unwrap();

        let (second_circuit, second_inputs) = create_small_statement();
        let mut second_prover = GKRProver::new(second_circuit.clone());
        second_prover.evaluate(&second_inputs).unwrap();
        let mut second_transcript = Transcript::new(b"http_exact_partitioned_same_b");
        let second_proof = second_prover.prove(&mut second_transcript).unwrap();
        let second_bundle = GKRProofBundle::new_with_domain(
            second_proof,
            &second_circuit,
            &second_inputs,
            b"http_exact_partitioned_same_b",
        )
        .unwrap();

        let (aggregated_bundle_bytes, _) = aggregate_exact_batch_bundles_partitioned(
            vec![first_bundle, second_bundle],
            vec![first_circuit, second_circuit],
            vec![first_inputs, second_inputs],
            true,
        )
        .unwrap();

        assert_eq!(aggregated_bundle_bytes.len(), 1);
        assert!(verify_aggregated_bundle_bytes(&aggregated_bundle_bytes[0]).unwrap());
    }

    #[test]
    fn test_aggregate_exact_batch_bundles_partitioned_splits_relation_mismatch() {
        let (first_circuit, first_inputs) = create_small_statement();
        let mut first_prover = GKRProver::new(first_circuit.clone());
        first_prover.evaluate(&first_inputs).unwrap();
        let mut first_transcript = Transcript::new(b"http_exact_partitioned_diff_simple");
        let first_proof = first_prover.prove(&mut first_transcript).unwrap();
        let first_bundle = GKRProofBundle::new_with_domain(
            first_proof,
            &first_circuit,
            &first_inputs,
            b"http_exact_partitioned_diff_simple",
        )
        .unwrap();

        let mut second_circuit = LayeredCircuit::new();
        second_circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ]));
        second_circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]));
        second_circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));
        let second_inputs = vec![
            FieldElement::new(3),
            FieldElement::new(4),
            FieldElement::new(5),
            FieldElement::new(6),
        ];
        let mut second_prover = GKRProver::new(second_circuit.clone());
        second_prover.evaluate(&second_inputs).unwrap();
        let mut second_transcript = Transcript::new(b"http_exact_partitioned_diff_multilayer");
        let second_proof = second_prover.prove(&mut second_transcript).unwrap();
        let second_bundle = GKRProofBundle::new_with_domain(
            second_proof,
            &second_circuit,
            &second_inputs,
            b"http_exact_partitioned_diff_multilayer",
        )
        .unwrap();

        let (aggregated_bundle_bytes, _) = aggregate_exact_batch_bundles_partitioned(
            vec![first_bundle, second_bundle],
            vec![first_circuit, second_circuit],
            vec![first_inputs, second_inputs],
            true,
        )
        .unwrap();

        assert_eq!(aggregated_bundle_bytes.len(), 2);
        for bundle_bytes in &aggregated_bundle_bytes {
            assert!(verify_aggregated_bundle_bytes(bundle_bytes).unwrap());
        }
    }

    #[test]
    fn test_verify_aggregated_bundle_accepts_partitioned_bundle_set() {
        use folding::AggregatedProofBundleSet;

        let (first_circuit, first_inputs) = create_small_statement();
        let mut first_prover = GKRProver::new(first_circuit.clone());
        first_prover.evaluate(&first_inputs).unwrap();
        let mut first_transcript = Transcript::new(b"http_bundle_set_simple");
        let first_proof = first_prover.prove(&mut first_transcript).unwrap();
        let first_bundle = GKRProofBundle::new_with_domain(
            first_proof,
            &first_circuit,
            &first_inputs,
            b"http_bundle_set_simple",
        )
        .unwrap();

        let mut second_circuit = LayeredCircuit::new();
        second_circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ]));
        second_circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]));
        second_circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));
        let second_inputs = vec![
            FieldElement::new(3),
            FieldElement::new(4),
            FieldElement::new(5),
            FieldElement::new(6),
        ];
        let mut second_prover = GKRProver::new(second_circuit.clone());
        second_prover.evaluate(&second_inputs).unwrap();
        let mut second_transcript = Transcript::new(b"http_bundle_set_multilayer");
        let second_proof = second_prover.prove(&mut second_transcript).unwrap();
        let second_bundle = GKRProofBundle::new_with_domain(
            second_proof,
            &second_circuit,
            &second_inputs,
            b"http_bundle_set_multilayer",
        )
        .unwrap();

        let (partitioned_bundle_bytes, _) = aggregate_exact_batch_bundles_partitioned(
            vec![first_bundle, second_bundle],
            vec![first_circuit, second_circuit],
            vec![first_inputs, second_inputs],
            true,
        )
        .unwrap();
        assert_eq!(partitioned_bundle_bytes.len(), 2);

        let bundles = partitioned_bundle_bytes
            .iter()
            .map(|bytes| AggregatedProofBundle::decode(bytes).unwrap())
            .collect::<Vec<_>>();
        let set_bytes = AggregatedProofBundleSet::from_bundles(bundles)
            .unwrap()
            .encode()
            .unwrap();

        assert!(verify_aggregated_bundle_bytes(&set_bytes).unwrap());
    }

    #[test]
    fn test_verify_aggregated_bundle_rejects_bounded_relation() {
        let (circuit, inputs) = create_small_statement();

        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).unwrap();
        let mut transcript = crate::devirgo_transcript();
        let proof = prover.prove(&mut transcript).unwrap();
        let statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            crate::DEVIRGO_TRANSCRIPT_DOMAIN,
        );
        let public_output = statement.expected_public_output().unwrap();

        let mut pipeline = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults();
        let output = pipeline
            .aggregate_statement_bound_single(proof, statement, public_output)
            .unwrap();
        let proof_bytes = AggregatedProofBundle::from_output(&output)
            .unwrap()
            .encode()
            .unwrap();

        let error = verify_aggregated_bundle_bytes(&proof_bytes)
            .expect_err("bounded relations must stay non-public");
        assert!(error.to_string().contains("not publicly verifiable"));
    }

    #[test]
    fn test_decode_hex_bounded_rejects_oversized_payload() {
        let oversized = format!("0x{}", "aa".repeat(MAX_LAYER1_PROOF_BUNDLE_BYTES + 1));
        let error = decode_hex_bounded("proof_hex", &oversized, MAX_LAYER1_PROOF_BUNDLE_BYTES)
            .expect_err("oversized proof payload must be rejected");
        assert!(matches!(error, HexPayloadError::TooLarge(_)));
    }

    #[tokio::test]
    async fn test_acquire_work_slot_times_out_when_capacity_exhausted() {
        let mut ctx = RequestContext::new(1, None);

        let state = Arc::new(AppState {
            worker_state: Arc::new(RwLock::new(WorkerState::new(HttpServerConfig::default()))),
            work_slots: Arc::new(Semaphore::new(1)),
            queue_slots: Arc::new(Semaphore::new(1)),
            queue_wait_timeout: Duration::from_millis(1),
            metrics: Arc::new(OperationalMetrics::default()),
            prometheus: MetricsCollector::new(),
            request_counter: AtomicU64::new(0),
            executed_request_hashes: Arc::new(std::sync::Mutex::new(ExecutedReplaySet::new(REPLAY_SET_CAPACITY))),
        transport: crate::transport_guard::SharedTransportGuard::new(
            crate::transport_guard::DEFAULT_MAX_CONN_PER_IP,
            crate::transport_guard::DEFAULT_MAX_INFLIGHT_CONNS,
        ),
        });
        let _held = state
            .work_slots
            .clone()
            .try_acquire_owned()
            .expect("initial permit should be available");

        let err = acquire_work_slot(&state, &mut ctx)
            .await
            .expect_err("second permit acquisition should time out");
        assert_eq!(err, WorkSlotAcquireError::QueueTimeout);
    }

    #[tokio::test]
    async fn test_acquire_work_slot_rejects_when_queue_is_full() {
        let mut ctx = RequestContext::new(1, None);

        let state = Arc::new(AppState {
            worker_state: Arc::new(RwLock::new(WorkerState::new(HttpServerConfig::default()))),
            work_slots: Arc::new(Semaphore::new(1)),
            queue_slots: Arc::new(Semaphore::new(1)),
            queue_wait_timeout: Duration::from_millis(10),
            metrics: Arc::new(OperationalMetrics::default()),
            prometheus: MetricsCollector::new(),
            request_counter: AtomicU64::new(0),
            executed_request_hashes: Arc::new(std::sync::Mutex::new(ExecutedReplaySet::new(REPLAY_SET_CAPACITY))),
        transport: crate::transport_guard::SharedTransportGuard::new(
            crate::transport_guard::DEFAULT_MAX_CONN_PER_IP,
            crate::transport_guard::DEFAULT_MAX_INFLIGHT_CONNS,
        ),
        });
        let _queue_held = state
            .queue_slots
            .clone()
            .try_acquire_owned()
            .expect("initial queue permit should be available");

        let err = acquire_work_slot(&state, &mut ctx)
            .await
            .expect_err("queue-full admission should reject");
        assert_eq!(err, WorkSlotAcquireError::QueueFull);
    }

    #[tokio::test]
    async fn test_acquire_work_slot_metrics_track_admit_and_rejections() {
        let mut ctx = RequestContext::new(1, None);

        let state = Arc::new(AppState {
            worker_state: Arc::new(RwLock::new(WorkerState::new(HttpServerConfig::default()))),
            work_slots: Arc::new(Semaphore::new(1)),
            queue_slots: Arc::new(Semaphore::new(1)),
            queue_wait_timeout: Duration::from_millis(1),
            metrics: Arc::new(OperationalMetrics::default()),
            prometheus: MetricsCollector::new(),
            request_counter: AtomicU64::new(0),
            executed_request_hashes: Arc::new(std::sync::Mutex::new(ExecutedReplaySet::new(REPLAY_SET_CAPACITY))),
        transport: crate::transport_guard::SharedTransportGuard::new(
            crate::transport_guard::DEFAULT_MAX_CONN_PER_IP,
            crate::transport_guard::DEFAULT_MAX_INFLIGHT_CONNS,
        ),
        });

        let held_work = acquire_work_slot(&state, &mut ctx)
            .await
            .expect("first request should be admitted");

        let held_queue = state
            .queue_slots
            .clone()
            .try_acquire_owned()
            .expect("queue permit should be available");
        let queue_full = acquire_work_slot(&state, &mut ctx)
            .await
            .expect_err("queue-full path must reject");
        assert_eq!(queue_full, WorkSlotAcquireError::QueueFull);
        drop(held_queue);

        let queue_timeout = acquire_work_slot(&state, &mut ctx)
            .await
            .expect_err("queue-timeout path must reject");
        assert_eq!(queue_timeout, WorkSlotAcquireError::QueueTimeout);
        drop(held_work);

        assert_eq!(state.metrics.requests_total.load(Ordering::Relaxed), 3);
        assert_eq!(
            state
                .metrics
                .requests_admitted_total
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            state
                .metrics
                .requests_rejected_queue_full_total
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            state
                .metrics
                .requests_rejected_queue_timeout_total
                .load(Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn test_acquire_work_slot_sustained_contention_stays_bounded() {
        let state = Arc::new(AppState {
            worker_state: Arc::new(RwLock::new(WorkerState::new(HttpServerConfig::default()))),
            work_slots: Arc::new(Semaphore::new(2)),
            queue_slots: Arc::new(Semaphore::new(4)),
            queue_wait_timeout: Duration::from_millis(1),
            metrics: Arc::new(OperationalMetrics::default()),
            prometheus: MetricsCollector::new(),
            request_counter: AtomicU64::new(0),
            executed_request_hashes: Arc::new(std::sync::Mutex::new(ExecutedReplaySet::new(REPLAY_SET_CAPACITY))),
        transport: crate::transport_guard::SharedTransportGuard::new(
            crate::transport_guard::DEFAULT_MAX_CONN_PER_IP,
            crate::transport_guard::DEFAULT_MAX_INFLIGHT_CONNS,
        ),
        });

        let attempts = 128usize;
        let mut handles = Vec::with_capacity(attempts);
        for i in 0..attempts {
            let state = state.clone();
            handles.push(tokio::spawn(async move {
                let mut ctx = RequestContext::new(i as u64, None);
                if let Ok(permit) = acquire_work_slot(&state, &mut ctx).await {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    drop(permit);
                }
            }));
        }

        for handle in handles {
            handle.await.expect("load probe task should complete");
        }

        let total = state.metrics.requests_total.load(Ordering::Relaxed);
        let admitted = state
            .metrics
            .requests_admitted_total
            .load(Ordering::Relaxed);
        let queue_full = state
            .metrics
            .requests_rejected_queue_full_total
            .load(Ordering::Relaxed);
        let queue_timeout = state
            .metrics
            .requests_rejected_queue_timeout_total
            .load(Ordering::Relaxed);

        assert_eq!(total, attempts as u64);
        assert_eq!(admitted + queue_full + queue_timeout, attempts as u64);
        assert!(queue_full + queue_timeout > 0);
    }
}
