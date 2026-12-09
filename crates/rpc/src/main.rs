//! RPC Binary Entry Point
//!
//! This binary can run as either a Worker node or an Orchestrator,
//! controlled by command-line arguments.
//!
//! # Features
//!
//! - **Default (HTTP)**: Runs HTTP/JSON worker server
//! - **grpc**: Enables gRPC server and Orchestrator functionality
//!
//! # Usage
//!
//! ```bash
//! # Run HTTP worker (default)
//! cargo run --bin rpc -- worker --bind 0.0.0.0:8080
//!
//! # Run gRPC worker (requires grpc feature)
//! cargo run --bin rpc --features grpc -- worker --bind 0.0.0.0:50051
//!
//! # Run Orchestrator (requires grpc feature)
//! cargo run --bin rpc --features grpc -- orchestrate --workers http://127.0.0.1:50051
//! ```

use clap::{Parser, Subcommand};

/// LatticeBridge RPC Node
#[derive(Parser)]
#[command(name = "lattice-rpc")]
#[command(about = "Distributed deVirgo RPC node")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run as a Worker node (HTTP server by default, gRPC with --features grpc)
    Worker {
        /// Address to bind the server
        #[arg(short, long, default_value = "0.0.0.0:8080")]
        bind: String,

        /// Worker ID (0-indexed)
        #[arg(short = 'i', long, default_value = "0")]
        worker_id: u32,

        /// Total number of workers in cluster
        #[arg(short, long, default_value = "1")]
        total_workers: u32,

        /// Worker name
        #[arg(short, long)]
        name: Option<String>,
    },

    /// Run as Orchestrator (for testing, requires grpc feature)
    #[cfg(feature = "grpc")]
    Orchestrate {
        /// Worker endpoints (comma-separated)
        #[arg(short, long, default_value = "http://127.0.0.1:50051")]
        workers: String,

        /// Number of layers to prove
        #[arg(short, long, default_value = "4")]
        num_layers: u32,

        /// Gates per layer (power of 2)
        #[arg(short, long, default_value = "65536")]
        gates: u64,

        /// Random seed for deterministic traces
        #[arg(short, long, default_value = "12345")]
        seed: u64,
    },
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
}

#[cfg(not(feature = "grpc"))]
fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing
    tracing_subscriber::fmt::init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Worker {
            bind,
            worker_id,
            total_workers,
            name,
        } => {
            // Use HTTP server by default
            #[cfg(not(feature = "grpc"))]
            {
                let max_concurrent_requests = env_usize("RPC_HTTP_MAX_CONCURRENT_REQUESTS", 2);
                let max_queued_requests = env_usize("RPC_HTTP_MAX_QUEUED_REQUESTS", 16);
                let queue_wait_timeout_ms = env_u64("RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS", 10);
                let config = rpc::HttpServerConfig {
                    bind_addr: bind.parse()?,
                    worker_id,
                    total_workers,
                    name: name.unwrap_or_else(|| format!("worker-{}", worker_id)),
                    max_concurrent_requests,
                    max_queued_requests,
                    queue_wait_timeout_ms,
                };

                tracing::info!(
                    worker_id,
                    total_workers,
                    bind = %bind,
                    max_concurrent_requests,
                    max_queued_requests,
                    queue_wait_timeout_ms,
                    "Starting HTTP Worker node"
                );

                rpc::start_http_server(config).await?;
            }

            // Use gRPC server when feature is enabled
            #[cfg(feature = "grpc")]
            {
                let max_concurrent_requests = env_usize("RPC_GRPC_MAX_CONCURRENT_REQUESTS", 8);
                let config = rpc::WorkerServerConfig {
                    bind_addr: bind.parse()?,
                    worker_id,
                    total_workers,
                    name: name.unwrap_or_else(|| format!("worker-{}", worker_id)),
                    max_concurrent_requests,
                };

                tracing::info!(
                    worker_id,
                    total_workers,
                    bind = %bind,
                    max_concurrent_requests,
                    "Starting gRPC Worker node"
                );

                rpc::start_worker_server(config).await?;
            }
        }

        #[cfg(feature = "grpc")]
        Commands::Orchestrate {
            workers,
            num_layers,
            gates,
            seed,
        } => {
            let endpoints: Vec<String> = workers.split(',').map(|s| s.trim().to_string()).collect();

            let config = rpc::OrchestratorConfig {
                worker_endpoints: endpoints,
                ..Default::default()
            };

            tracing::info!(
                num_workers = config.worker_endpoints.len(),
                num_layers,
                gates,
                "Starting Orchestrator"
            );

            let mut orchestrator = rpc::Orchestrator::new(config);
            orchestrator.connect().await?;

            // Run health check
            let health = orchestrator.health_check().await?;
            tracing::info!(?health, "Worker health status");

            // Generate proof
            let result = orchestrator
                .generate_distributed_proof(
                    num_layers,
                    gates,
                    rpc::proto::TraceConfig::DeterministicSeed.into(),
                    seed,
                )
                .await?;

            tracing::info!(
                total_time_ms = result.total_time.as_millis(),
                avg_layer_time_ms = result.avg_layer_time().as_millis(),
                "Distributed proof generation completed"
            );
        }
    }

    Ok(())
}
