//! gRPC Client Implementation for Master/Orchestrator Node
//!
//! This module implements the client-side logic for the Master node to
//! coordinate with Worker nodes in the distributed proving cluster.
//!
//! # Orchestration Pattern
//!
//! The Orchestrator uses a **Barrier Synchronization** pattern:
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────┐
//! │                         Orchestrator                                 │
//! │                                                                      │
//! │   1. Broadcast ComputeLayer to all Workers                          │
//! │   2. Await ALL responses (Barrier)                                  │
//! │   3. Aggregate partial proofs                                       │
//! │   4. If more layers: goto 1 with next layer_index                   │
//! │   5. Else: Finalize and send to Layer 2                             │
//! │                                                                      │
//! └─────────────────────────────────────────────────────────────────────┘
//!
//! Error Handling: Fail Fast
//! - If ANY worker fails, abort immediately
//! - Report which worker failed and why
//! ```

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::future::join_all;
use tokio::sync::RwLock;
use tonic::transport::Channel;
use tracing::{debug, error, info, instrument, warn};
use uuid::Uuid;

use devirgo::FieldElement;

use crate::codec::{self, WorkerIntermediateData};
use crate::proto::de_virgo_worker_client::DeVirgoWorkerClient;
use crate::proto::{
    CircuitShard, CommitRequest, CommitResponse, FieldElementBytes, HealthRequest, LayerRequest,
    LayerResponse, PolynomialData, TraceConfig, WorkerIdentity,
};

/// Configuration for the orchestrator
#[derive(Clone, Debug)]
pub struct OrchestratorConfig {
    /// Worker endpoints (address:port)
    pub worker_endpoints: Vec<String>,
    /// Request timeout
    pub request_timeout: Duration,
    /// Whether to verify proofs during aggregation
    pub verify_during_aggregation: bool,
    /// Retry configuration
    pub max_retries: u32,
    pub retry_delay: Duration,
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        Self {
            worker_endpoints: vec!["http://127.0.0.1:50051".to_string()],
            request_timeout: Duration::from_secs(300),
            verify_during_aggregation: true,
            max_retries: 3,
            retry_delay: Duration::from_millis(100),
        }
    }
}

/// Error types for orchestration
#[derive(Debug, thiserror::Error)]
pub enum OrchestratorError {
    #[error("Worker {worker_id} failed: {message}")]
    WorkerFailed { worker_id: u32, message: String },

    #[error("Connection failed to {endpoint}: {message}")]
    ConnectionFailed { endpoint: String, message: String },

    #[error("Timeout waiting for workers")]
    Timeout,

    #[error("Aggregation failed: {0}")]
    AggregationFailed(String),

    #[error("All workers must complete, but {failed}/{total} failed")]
    BarrierFailed { failed: usize, total: usize },

    #[error("Transport error: {0}")]
    Transport(#[from] tonic::transport::Error),

    #[error("RPC error: {0}")]
    Rpc(#[from] tonic::Status),
}

pub type Result<T> = std::result::Result<T, OrchestratorError>;

/// Worker connection state
struct WorkerConnection {
    endpoint: String,
    client: DeVirgoWorkerClient<Channel>,
    identity: Option<WorkerIdentity>,
    healthy: bool,
}

/// The Orchestrator client for coordinating distributed proofs
pub struct Orchestrator {
    config: OrchestratorConfig,
    workers: Arc<RwLock<Vec<WorkerConnection>>>,
    connected: bool,
}

impl Orchestrator {
    /// Create a new orchestrator
    pub fn new(config: OrchestratorConfig) -> Self {
        Self {
            config,
            workers: Arc::new(RwLock::new(Vec::new())),
            connected: false,
        }
    }

    /// Connect to all workers
    #[instrument(skip(self))]
    pub async fn connect(&mut self) -> Result<()> {
        info!(
            num_workers = self.config.worker_endpoints.len(),
            "Connecting to workers"
        );

        let mut workers = Vec::new();

        for (idx, endpoint) in self.config.worker_endpoints.iter().enumerate() {
            debug!(endpoint = %endpoint, worker_id = idx, "Connecting to worker");

            match DeVirgoWorkerClient::connect(endpoint.clone()).await {
                Ok(client) => {
                    workers.push(WorkerConnection {
                        endpoint: endpoint.clone(),
                        client,
                        identity: None,
                        healthy: true,
                    });
                    info!(endpoint = %endpoint, "Connected to worker");
                }
                Err(e) => {
                    error!(endpoint = %endpoint, error = %e, "Failed to connect to worker");
                    return Err(OrchestratorError::ConnectionFailed {
                        endpoint: endpoint.clone(),
                        message: e.to_string(),
                    });
                }
            }
        }

        *self.workers.write().await = workers;
        self.connected = true;

        info!("Connected to all workers");
        Ok(())
    }

    /// Check health of all workers
    #[instrument(skip(self))]
    pub async fn health_check(&self) -> Result<Vec<bool>> {
        let mut workers = self.workers.write().await;
        let mut results = Vec::new();

        for (idx, worker) in workers.iter_mut().enumerate() {
            let request_id = Uuid::new_v4().to_string();
            let request = tonic::Request::new(HealthRequest { request_id });

            match worker.client.health_check(request).await {
                Ok(response) => {
                    let resp = response.into_inner();
                    worker.healthy = resp.healthy;
                    worker.identity = resp.worker;
                    results.push(resp.healthy);
                    debug!(
                        worker_id = idx,
                        healthy = resp.healthy,
                        "Health check result"
                    );
                }
                Err(e) => {
                    worker.healthy = false;
                    results.push(false);
                    warn!(worker_id = idx, error = %e, "Health check failed");
                }
            }
        }

        Ok(results)
    }

    /// Execute distributed layer computation with barrier synchronization
    #[instrument(skip(self, challenges, previous_poly))]
    pub async fn compute_layer_distributed(
        &self,
        layer_index: u32,
        num_layers: u32,
        gates_per_layer: u64,
        trace_config: TraceConfig,
        seed: u64,
        input_data: Option<Vec<u8>>,
        challenges: Vec<FieldElement>,
        previous_poly: Option<PolynomialData>,
    ) -> Result<Vec<LayerResponse>> {
        let workers = self.workers.read().await;
        let num_workers = workers.len();

        info!(
            layer_index,
            num_workers,
            trace_config = ?trace_config,
            "Starting distributed layer computation"
        );

        let start_time = Instant::now();

        // Prepare requests for all workers
        let request_id = Uuid::new_v4().to_string();
        let mut futures = Vec::new();

        for (idx, worker) in workers.iter().enumerate() {
            let shard = CircuitShard {
                shard_id: idx as u32,
                total_shards: num_workers as u32,
                num_layers,
                gate_offset: (idx as u64) * (gates_per_layer / num_workers as u64),
                gates_per_layer: gates_per_layer / num_workers as u64,
            };

            let request = LayerRequest {
                request_id: format!("{}-{}", request_id, idx),
                worker: Some(WorkerIdentity {
                    worker_id: idx as u32,
                    total_workers: num_workers as u32,
                    name: format!("worker-{}", idx),
                }),
                shard: Some(shard),
                trace_config: trace_config as i32,
                seed,
                input_data: input_data.clone().unwrap_or_default(),
                layer_index,
                challenges: challenges
                    .iter()
                    .map(|c| FieldElementBytes {
                        value: codec::field_to_proto(c),
                    })
                    .collect(),
                previous_poly: previous_poly.clone(),
            };

            // Clone client for async move
            let mut client = worker.client.clone();
            let endpoint = worker.endpoint.clone();
            let timeout = self.config.request_timeout;

            futures.push(async move {
                let result = tokio::time::timeout(
                    timeout,
                    client.compute_layer(tonic::Request::new(request)),
                )
                .await;

                match result {
                    Ok(Ok(response)) => Ok(response.into_inner()),
                    Ok(Err(status)) => Err(OrchestratorError::Rpc(status)),
                    Err(_) => Err(OrchestratorError::Timeout),
                }
            });
        }

        // Barrier: Wait for ALL workers
        let results: Vec<Result<LayerResponse>> = join_all(futures).await;

        // Check for failures (Fail Fast)
        let mut responses = Vec::new();
        let mut failed_count = 0;

        for (idx, result) in results.into_iter().enumerate() {
            match result {
                Ok(response) => {
                    if response.success {
                        responses.push(response);
                    } else {
                        error!(
                            worker_id = idx,
                            error = %response.error_message,
                            "Worker returned error"
                        );
                        return Err(OrchestratorError::WorkerFailed {
                            worker_id: idx as u32,
                            message: response.error_message,
                        });
                    }
                }
                Err(e) => {
                    error!(worker_id = idx, error = %e, "Worker request failed");
                    failed_count += 1;
                }
            }
        }

        if failed_count > 0 {
            return Err(OrchestratorError::BarrierFailed {
                failed: failed_count,
                total: num_workers,
            });
        }

        let elapsed = start_time.elapsed();
        info!(
            layer_index,
            elapsed_ms = elapsed.as_millis(),
            "Layer computation completed"
        );

        Ok(responses)
    }

    /// Execute distributed polynomial commitment
    #[instrument(skip(self, polynomial))]
    pub async fn commit_poly_distributed(
        &self,
        polynomial: PolynomialData,
        fold_factor: u32,
        num_queries: u32,
        final_poly_degree: u32,
        blowup_factor: u32,
    ) -> Result<Vec<CommitResponse>> {
        let workers = self.workers.read().await;
        let num_workers = workers.len();

        info!(
            num_workers,
            fold_factor, num_queries, "Starting distributed polynomial commitment"
        );

        let start_time = Instant::now();
        let request_id = Uuid::new_v4().to_string();
        let mut futures = Vec::new();

        for (idx, worker) in workers.iter().enumerate() {
            let request = CommitRequest {
                request_id: format!("{}-{}", request_id, idx),
                worker: Some(WorkerIdentity {
                    worker_id: idx as u32,
                    total_workers: num_workers as u32,
                    name: format!("worker-{}", idx),
                }),
                polynomial: Some(polynomial.clone()),
                fold_factor,
                num_queries,
                final_poly_degree,
                blowup_factor,
            };

            let mut client = worker.client.clone();
            let timeout = self.config.request_timeout;

            futures.push(async move {
                let result =
                    tokio::time::timeout(timeout, client.commit_poly(tonic::Request::new(request)))
                        .await;

                match result {
                    Ok(Ok(response)) => Ok(response.into_inner()),
                    Ok(Err(status)) => Err(OrchestratorError::Rpc(status)),
                    Err(_) => Err(OrchestratorError::Timeout),
                }
            });
        }

        // Barrier: Wait for ALL workers
        let results: Vec<Result<CommitResponse>> = join_all(futures).await;

        let mut responses = Vec::new();
        let mut failed_count = 0;

        for (idx, result) in results.into_iter().enumerate() {
            match result {
                Ok(response) => {
                    if response.success {
                        responses.push(response);
                    } else {
                        return Err(OrchestratorError::WorkerFailed {
                            worker_id: idx as u32,
                            message: response.error_message,
                        });
                    }
                }
                Err(e) => {
                    error!(worker_id = idx, error = %e, "Worker commit failed");
                    failed_count += 1;
                }
            }
        }

        if failed_count > 0 {
            return Err(OrchestratorError::BarrierFailed {
                failed: failed_count,
                total: num_workers,
            });
        }

        let elapsed = start_time.elapsed();
        info!(
            elapsed_ms = elapsed.as_millis(),
            "Polynomial commitment completed"
        );

        Ok(responses)
    }

    /// Aggregate partial proofs from workers into a complete GKR proof
    pub fn aggregate_layer_proofs(
        &self,
        responses: &[LayerResponse],
    ) -> Result<(Vec<FieldElement>, Vec<FieldElement>)> {
        // Collect intermediate data from all workers
        let mut all_partial_sums = Vec::new();
        let mut all_challenges = Vec::new();

        for response in responses {
            if !response.intermediate_data.is_empty() {
                let intermediate: WorkerIntermediateData =
                    codec::deserialize(&response.intermediate_data)
                        .map_err(|e| OrchestratorError::AggregationFailed(e.to_string()))?;

                all_partial_sums.extend(
                    intermediate
                        .layer_data
                        .partial_sums
                        .iter()
                        .map(|&v| FieldElement::new(v)),
                );
                all_challenges.extend(
                    intermediate
                        .layer_data
                        .challenges
                        .iter()
                        .map(|&v| FieldElement::new(v)),
                );
            }
        }

        Ok((all_partial_sums, all_challenges))
    }

    /// Run complete distributed proof generation
    #[instrument(skip(self))]
    pub async fn generate_distributed_proof(
        &self,
        num_layers: u32,
        gates_per_layer: u64,
        trace_config: TraceConfig,
        seed: u64,
    ) -> Result<DistributedProofResult> {
        info!(
            num_layers,
            gates_per_layer,
            trace_config = ?trace_config,
            "Starting distributed proof generation"
        );

        let total_start = Instant::now();
        let mut layer_times = Vec::new();
        let mut all_layer_responses = Vec::new();
        let mut challenges = Vec::new();

        // Iterate from output layer (0) to input layer (num_layers - 1)
        for layer_idx in 0..num_layers {
            let layer_start = Instant::now();

            let responses = self
                .compute_layer_distributed(
                    layer_idx,
                    num_layers,
                    gates_per_layer,
                    trace_config,
                    seed,
                    None,
                    challenges.clone(),
                    None,
                )
                .await?;

            // Aggregate and generate new challenges
            let (partial_sums, _) = self.aggregate_layer_proofs(&responses)?;

            // Generate Fiat-Shamir challenges from partial sums
            // (In production, this would use proper hash-based challenge generation)
            for (i, sum) in partial_sums.iter().enumerate() {
                challenges.push(FieldElement::new(
                    sum.to_u64().wrapping_add(i as u64) % ((1u64 << 61) - 1),
                ));
            }

            layer_times.push(layer_start.elapsed());
            all_layer_responses.push(responses);

            debug!(
                layer_idx,
                elapsed_ms = layer_times.last().unwrap().as_millis(),
                "Layer completed"
            );
        }

        let total_time = total_start.elapsed();

        info!(
            total_time_ms = total_time.as_millis(),
            num_layers, "Distributed proof generation completed"
        );

        Ok(DistributedProofResult {
            layer_responses: all_layer_responses,
            layer_times,
            total_time,
            final_challenges: challenges,
        })
    }
}

/// Result of distributed proof generation
#[derive(Debug)]
pub struct DistributedProofResult {
    /// Responses from each layer
    pub layer_responses: Vec<Vec<LayerResponse>>,
    /// Time taken for each layer
    pub layer_times: Vec<Duration>,
    /// Total proving time
    pub total_time: Duration,
    /// Final challenges (for verification)
    pub final_challenges: Vec<FieldElement>,
}

impl DistributedProofResult {
    /// Get total compute time across all workers
    pub fn total_worker_compute_time_us(&self) -> u64 {
        self.layer_responses
            .iter()
            .flatten()
            .map(|r| r.compute_time_us)
            .sum()
    }

    /// Get average layer time
    pub fn avg_layer_time(&self) -> Duration {
        if self.layer_times.is_empty() {
            Duration::ZERO
        } else {
            self.layer_times.iter().sum::<Duration>() / self.layer_times.len() as u32
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_orchestrator_config_default() {
        let config = OrchestratorConfig::default();
        assert_eq!(config.worker_endpoints.len(), 1);
        assert_eq!(config.max_retries, 3);
    }

    #[test]
    fn test_distributed_proof_result_stats() {
        let result = DistributedProofResult {
            layer_responses: vec![vec![LayerResponse {
                request_id: "test".to_string(),
                worker: None,
                success: true,
                error_message: String::new(),
                partial_proof: None,
                intermediate_data: vec![],
                compute_time_us: 1000,
                memory_peak_bytes: 0,
            }]],
            layer_times: vec![Duration::from_millis(100)],
            total_time: Duration::from_millis(100),
            final_challenges: vec![],
        };

        assert_eq!(result.total_worker_compute_time_us(), 1000);
        assert_eq!(result.avg_layer_time(), Duration::from_millis(100));
    }
}
