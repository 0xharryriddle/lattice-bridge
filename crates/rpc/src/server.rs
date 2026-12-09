//! gRPC Server Implementation for Worker Nodes
//!
//! This module implements the `DeVirgoWorker` service that runs on each
//! worker node in the distributed proving cluster.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────┐
//! │                        Worker Node                                   │
//! │  ┌─────────────────────────────────────────────────────────────┐   │
//! │  │                    DeVirgoWorkerService                      │   │
//! │  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │   │
//! │  │  │ComputeLayer │  │ CommitPoly  │  │   HealthCheck       │  │   │
//! │  │  │  Handler    │  │  Handler    │  │   Handler           │  │   │
//! │  │  └──────┬──────┘  └──────┬──────┘  └─────────────────────┘  │   │
//! │  │         │                │                                    │   │
//! │  │         ▼                ▼                                    │   │
//! │  │  ┌─────────────────────────────────────────────────────────┐  │   │
//! │  │  │               WorkerState (Arc<RwLock>)                  │  │   │
//! │  │  │  - GKRProver instance                                   │  │   │
//! │  │  │  - Circuit shard                                        │  │   │
//! │  │  │  - Trace data (generated or received)                   │  │   │
//! │  │  └─────────────────────────────────────────────────────────┘  │   │
//! │  └─────────────────────────────────────────────────────────────┘   │
//! └─────────────────────────────────────────────────────────────────────┘
//! ```

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore};
use tonic::{Request, Response, Status};
use tracing::{info, instrument};

use devirgo::{FieldElement, GKRProver, LayeredCircuit};

use crate::codec;
use crate::proto::de_virgo_worker_server::{DeVirgoWorker, DeVirgoWorkerServer};
use crate::proto::{
    CommitRequest, CommitResponse, FieldElementBytes, FriLayer, FriQueryResponse, HealthRequest,
    HealthResponse, LayerRequest, LayerResponse, PolynomialData, SumcheckRound, SyncRequest,
    SyncResponse, TraceConfig, WorkerIdentity,
};

/// Configuration for the worker server
#[derive(Clone, Debug)]
pub struct WorkerServerConfig {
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
}

impl Default for WorkerServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:50051".parse().unwrap(),
            worker_id: 0,
            total_workers: 1,
            name: "worker-0".to_string(),
            max_concurrent_requests: 100,
        }
    }
}

/// Internal state maintained by the worker
struct WorkerState {
    /// Worker configuration
    config: WorkerServerConfig,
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
    fn new(config: WorkerServerConfig) -> Self {
        Self {
            config,
            circuit: None,
            trace: None,
            gkr_prover: None,
            barrier_ready: false,
            stats: WorkerStats::default(),
        }
    }

    /// Generate deterministic trace from seed
    fn generate_deterministic_trace(
        &mut self,
        seed: u64,
        num_layers: usize,
        gates_per_layer: usize,
    ) {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut trace = Vec::with_capacity(num_layers);
        let mut current_seed = seed;

        for layer_idx in 0..num_layers {
            let mut layer_values = Vec::with_capacity(gates_per_layer);
            for gate_idx in 0..gates_per_layer {
                // Deterministic pseudo-random generation
                let mut hasher = DefaultHasher::new();
                (current_seed, layer_idx, gate_idx).hash(&mut hasher);
                current_seed = hasher.finish();

                // Ensure value is in Mersenne-61 field
                let value = current_seed % ((1u64 << 61) - 1);
                layer_values.push(FieldElement::new(value));
            }
            trace.push(layer_values);
        }

        self.trace = Some(trace);
    }

    /// Generate trace from input data (block headers)
    fn generate_trace_from_input(
        &mut self,
        input_data: &[u8],
        num_layers: usize,
        gates_per_layer: usize,
    ) {
        // In production, this would:
        // 1. Parse block headers from input_data
        // 2. Execute the circuit to generate the full witness
        // For now, we use the input as a seed for deterministic generation
        let seed = if input_data.len() >= 8 {
            u64::from_le_bytes(input_data[..8].try_into().unwrap())
        } else {
            0
        };
        self.generate_deterministic_trace(seed, num_layers, gates_per_layer);
    }
}

/// The gRPC service implementation
pub struct DeVirgoWorkerService {
    state: Arc<RwLock<WorkerState>>,
    work_slots: Arc<Semaphore>,
    max_concurrent_requests: usize,
    metrics: Arc<OperationalMetrics>,
}

#[derive(Default)]
struct OperationalMetrics {
    requests_total: AtomicU64,
    requests_rejected_capacity_total: AtomicU64,
}

impl DeVirgoWorkerService {
    /// Create a new worker service
    pub fn new(config: WorkerServerConfig) -> Self {
        let max_concurrent_requests = config.max_concurrent_requests.max(1);
        Self {
            state: Arc::new(RwLock::new(WorkerState::new(config))),
            work_slots: Arc::new(Semaphore::new(max_concurrent_requests)),
            max_concurrent_requests,
            metrics: Arc::new(OperationalMetrics::default()),
        }
    }

    /// Get worker identity message
    async fn get_identity(&self) -> WorkerIdentity {
        let state = self.state.read().await;
        WorkerIdentity {
            worker_id: state.config.worker_id,
            total_workers: state.config.total_workers,
            name: state.config.name.clone(),
        }
    }

    fn current_in_flight_requests(&self) -> usize {
        self.max_concurrent_requests.saturating_sub(
            self.work_slots
                .available_permits()
                .min(self.max_concurrent_requests),
        )
    }

    fn try_acquire_work_slot(&self) -> Result<OwnedSemaphorePermit, Status> {
        self.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
        self.work_slots.clone().try_acquire_owned().map_err(|_| {
            self.metrics
                .requests_rejected_capacity_total
                .fetch_add(1, Ordering::Relaxed);
            Status::resource_exhausted("worker capacity exhausted; retry later")
        })
    }
}

#[tonic::async_trait]
impl DeVirgoWorker for DeVirgoWorkerService {
    #[instrument(skip(self, request), fields(request_id))]
    async fn compute_layer(
        &self,
        request: Request<LayerRequest>,
    ) -> Result<Response<LayerResponse>, Status> {
        let _slot = self.try_acquire_work_slot()?;
        let start_time = Instant::now();
        let req = request.into_inner();
        let request_id = req.request_id;

        tracing::Span::current().record("request_id", &request_id);
        info!(
            layer_index = req.layer_index,
            trace_config = ?TraceConfig::try_from(req.trace_config).unwrap_or(TraceConfig::DeterministicSeed),
            "Processing ComputeLayer request"
        );
        let compute_time = start_time.elapsed().as_micros() as u64;
        {
            let mut state = self.state.write().await;
            state.stats.requests_processed = state.stats.requests_processed.saturating_add(1);
            state.stats.total_compute_time_us = state
                .stats
                .total_compute_time_us
                .saturating_add(compute_time);
            state.stats.peak_memory_bytes = state
                .stats
                .peak_memory_bytes
                .max(get_current_memory_usage());
        }
        info!(compute_time_us = compute_time, request_id = %request_id, "ComputeLayer rejected during cleanup");
        Err(Status::unimplemented(
            "compute_layer is disabled during cleanup; mock distributed Layer 1 responses are not exposed",
        ))
    }

    #[instrument(skip(self, request), fields(request_id))]
    async fn commit_poly(
        &self,
        request: Request<CommitRequest>,
    ) -> Result<Response<CommitResponse>, Status> {
        let _slot = self.try_acquire_work_slot()?;
        let start_time = Instant::now();
        let req = request.into_inner();
        let request_id = req.request_id.clone();

        tracing::Span::current().record("request_id", &request_id);
        info!(
            fold_factor = req.fold_factor,
            num_queries = req.num_queries,
            "Processing CommitPoly request"
        );

        let commit_time = start_time.elapsed().as_micros() as u64;
        {
            let mut state = self.state.write().await;
            state.stats.requests_processed = state.stats.requests_processed.saturating_add(1);
            state.stats.total_compute_time_us = state
                .stats
                .total_compute_time_us
                .saturating_add(commit_time);
            state.stats.peak_memory_bytes = state
                .stats
                .peak_memory_bytes
                .max(get_current_memory_usage());
        }
        info!(commit_time_us = commit_time, request_id = %request_id, "CommitPoly rejected during cleanup");
        Err(Status::unimplemented(
            "commit_poly is disabled during cleanup; mock FRI commitments are not exposed",
        ))
    }

    async fn health_check(
        &self,
        request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        let req = request.into_inner();
        let state = self.state.read().await;
        let (_, available_memory) = get_system_metrics();
        let in_flight_requests = self.current_in_flight_requests();
        let load = in_flight_requests as f32 / self.max_concurrent_requests as f32;

        let response = HealthResponse {
            request_id: req.request_id,
            healthy: true,
            worker: Some(WorkerIdentity {
                worker_id: state.config.worker_id,
                total_workers: state.config.total_workers,
                name: state.config.name.clone(),
            }),
            load,
            available_memory,
        };

        Ok(Response::new(response))
    }

    async fn sync(&self, request: Request<SyncRequest>) -> Result<Response<SyncResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state.write().await;

        info!(
            barrier_id = %req.barrier_id,
            "Worker reached barrier"
        );

        state.barrier_ready = true;

        let response = SyncResponse {
            request_id: req.request_id,
            barrier_id: req.barrier_id,
            ready: true,
        };

        Ok(Response::new(response))
    }
}

// ============================================================================
// Helper Functions (Simulation)
// ============================================================================

/// Simulate computing a layer proof
fn compute_layer_proof(
    state: &WorkerState,
    layer_index: u32,
    challenges: &[FieldElement],
    shard_id: u32,
) -> (
    Vec<SumcheckRound>,
    Vec<SumcheckRound>,
    FieldElement,
    FieldElement,
) {
    // Generate deterministic "proof" data based on inputs
    let seed = (layer_index as u64) ^ (shard_id as u64) ^ 0xDEADBEEF;

    let mut phase1_rounds = Vec::new();
    let mut phase2_rounds = Vec::new();

    // Generate sumcheck rounds (3 evaluations per round for degree-2)
    for round in 0..4 {
        let round_seed = seed.wrapping_add(round as u64);
        phase1_rounds.push(SumcheckRound {
            round_index: round,
            poly_evals: (0..3)
                .map(|i| FieldElementBytes {
                    value: codec::field_to_proto(&FieldElement::new(
                        round_seed.wrapping_mul((i + 1) as u64) % ((1u64 << 61) - 1),
                    )),
                })
                .collect(),
        });
        phase2_rounds.push(SumcheckRound {
            round_index: round,
            poly_evals: (0..3)
                .map(|i| FieldElementBytes {
                    value: codec::field_to_proto(&FieldElement::new(
                        round_seed.wrapping_mul((i + 4) as u64) % ((1u64 << 61) - 1),
                    )),
                })
                .collect(),
        });
    }

    let v_u = FieldElement::new(seed % ((1u64 << 61) - 1));
    let v_v = FieldElement::new(seed.wrapping_mul(2) % ((1u64 << 61) - 1));

    (phase1_rounds, phase2_rounds, v_u, v_v)
}

/// Simulate FRI commitment
fn compute_fri_commitment(
    poly_data: Option<&PolynomialData>,
    fold_factor: u32,
    num_queries: u32,
) -> (Vec<FriLayer>, PolynomialData, Vec<FriQueryResponse>) {
    let seed = poly_data.map(|p| p.num_vars as u64).unwrap_or(12345);

    // Generate FRI layers
    let mut fri_layers = Vec::new();
    let mut size = 1u64 << 16; // Start with 2^16 evaluations

    for layer_idx in 0..8 {
        fri_layers.push(FriLayer {
            layer_index: layer_idx,
            merkle_root: format!("root_{}", layer_idx).into_bytes(),
            size,
        });
        size /= fold_factor as u64;
    }

    // Final polynomial (low degree)
    let final_poly = PolynomialData {
        num_vars: 4,
        coefficients: (0..16)
            .map(|i| {
                let val = seed.wrapping_add(i) % ((1u64 << 61) - 1);
                val.to_le_bytes().to_vec()
            })
            .flatten()
            .collect(),
        compressed: false,
    };

    // Query responses
    let query_responses: Vec<FriQueryResponse> = (0..num_queries)
        .map(|q| FriQueryResponse {
            query_index: q,
            evaluations: (0..8)
                .map(|_| FieldElementBytes { value: vec![0; 8] })
                .collect(),
            merkle_proofs: vec![],
        })
        .collect();

    (fri_layers, final_poly, query_responses)
}

// ============================================================================
// Server Startup
// ============================================================================

/// Get current system metrics (load average and available memory)
///
/// Returns (load_average, available_memory_bytes)
fn get_system_metrics() -> (f32, u64) {
    // Simple implementation - returns reasonable defaults
    // In production, this would use sysinfo or similar crate
    #[cfg(target_os = "linux")]
    {
        // Try to read from /proc/loadavg on Linux
        let load = std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f32>().ok())
            })
            .unwrap_or(0.0);

        // Try to read from /proc/meminfo on Linux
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
            * 1024; // Convert KB to bytes

        (load, available_memory)
    }

    #[cfg(not(target_os = "linux"))]
    {
        // Fallback for non-Linux systems
        (0.0, 0)
    }
}

/// Get current process memory usage in bytes
fn get_current_memory_usage() -> u64 {
    // Simple implementation - returns reasonable default
    // In production, this would track actual memory usage
    #[cfg(target_os = "linux")]
    {
        // Try to read from /proc/self/statm on Linux
        std::fs::read_to_string("/proc/self/statm")
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .nth(1) // RSS in pages
                    .and_then(|v| v.parse::<u64>().ok())
            })
            .unwrap_or(0)
            * 4096 // Page size is typically 4KB
    }

    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Start the worker gRPC server
pub async fn start_worker_server(
    config: WorkerServerConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let addr = config.bind_addr;
    let service = DeVirgoWorkerService::new(config);

    info!(%addr, "Starting DeVirgo Worker gRPC server");

    tonic::transport::Server::builder()
        .add_service(DeVirgoWorkerServer::new(service))
        .serve(addr)
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_layer_request(request_id: &str) -> Request<LayerRequest> {
        Request::new(LayerRequest {
            request_id: request_id.to_string(),
            worker: Some(WorkerIdentity {
                worker_id: 0,
                total_workers: 1,
                name: "test".to_string(),
            }),
            shard: Some(crate::proto::CircuitShard {
                shard_id: 0,
                total_shards: 1,
                num_layers: 4,
                gate_offset: 0,
                gates_per_layer: 16,
            }),
            trace_config: TraceConfig::DeterministicSeed as i32,
            seed: 12345,
            input_data: vec![],
            layer_index: 0,
            challenges: vec![],
            previous_poly: None,
        })
    }

    #[tokio::test]
    async fn test_worker_service_health_check() {
        let config = WorkerServerConfig::default();
        let service = DeVirgoWorkerService::new(config);

        let request = Request::new(HealthRequest {
            request_id: "test-1".to_string(),
        });

        let response = service.health_check(request).await.unwrap();
        let resp = response.into_inner();

        assert!(resp.healthy);
        assert_eq!(resp.worker.unwrap().worker_id, 0);
    }

    #[tokio::test]
    async fn test_worker_health_reports_current_load() {
        let config = WorkerServerConfig {
            max_concurrent_requests: 2,
            ..WorkerServerConfig::default()
        };
        let service = DeVirgoWorkerService::new(config);
        let _held = service
            .work_slots
            .clone()
            .acquire_owned()
            .await
            .expect("work slot should be available");

        let request = Request::new(HealthRequest {
            request_id: "test-load".to_string(),
        });
        let response = service.health_check(request).await.unwrap();
        let resp = response.into_inner();

        assert!((resp.load - 0.5).abs() < f32::EPSILON);
    }

    #[tokio::test]
    async fn test_worker_compute_layer_rejects_when_capacity_is_exhausted() {
        let config = WorkerServerConfig {
            max_concurrent_requests: 1,
            ..WorkerServerConfig::default()
        };
        let service = DeVirgoWorkerService::new(config);
        let _held = service
            .work_slots
            .clone()
            .acquire_owned()
            .await
            .expect("work slot should be available");

        let err = service
            .compute_layer(sample_layer_request("test-capacity"))
            .await
            .expect_err("capacity-exhausted requests must reject");
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
    }

    #[tokio::test]
    async fn test_worker_compute_layer_is_fail_closed_during_cleanup() {
        let config = WorkerServerConfig::default();
        let service = DeVirgoWorkerService::new(config);

        let err = service
            .compute_layer(sample_layer_request("test-cleanup"))
            .await
            .expect_err("compute_layer must remain disabled during cleanup");
        assert_eq!(err.code(), tonic::Code::Unimplemented);
    }
}
