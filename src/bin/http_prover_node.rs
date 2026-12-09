//! HTTP-based Distributed Prover Node
//!
//! This binary runs a distributed prover worker node that listens for
//! proving tasks via HTTP/JSON REST API (simpler than gRPC).
//!
//! # Usage
//!
//! ```bash
//! # Start a worker node with default config
//! http_prover_node --config configs/default.toml
//!
//! # Start with custom host/port
//! http_prover_node --config configs/ci.toml --host 0.0.0.0 --port 8080
//!
//! # Start with heavy config
//! http_prover_node --config configs/heavy.toml --worker-id 1
//!
//! # Override via environment
//! LATTICE_NUM_WORKERS=8 http_prover_node --config configs/heavy.toml
//! RPC_HTTP_MAX_CONCURRENT_REQUESTS=200 \
//! RPC_HTTP_MAX_QUEUED_REQUESTS=512 \
//! RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS=250 \
//! http_prover_node --config configs/heavy.toml
//! ```
//!
//! # API Endpoints
//!
//! - `GET  /health` - Health check (simple)
//! - `POST /health` - Health check (with details)
//! - `POST /compute` - Compute GKR layer
//! - `POST /commit` - Generate FRI commitment
//! - `POST /sync` - Barrier synchronization
//!
//! # Example Requests
//!
//! ```bash
//! # Health check
//! curl http://localhost:8080/health
//!
//! # Compute layer
//! curl -X POST http://localhost:8080/compute \
//!   -H "Content-Type: application/json" \
//!   -d '{
//!     "request_id": "layer-0",
//!     "worker": {"worker_id": 0, "total_workers": 1, "name": "worker-0"},
//!     "shard": {
//!       "shard_id": 0,
//!       "total_shards": 1,
//!       "num_layers": 16,
//!       "gate_offset": 0,
//!       "gates_per_layer": [4096]
//!     },
//!     "trace_config": "deterministic_seed",
//!     "seed": 12345,
//!     "layer_index": 0
//!   }'
//! ```

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use tracing::{Level, info};
use tracing_subscriber::fmt;

use lattice_prover::config::SystemConfig;
use rpc::http_server::{HttpServerConfig, start_http_server};

#[derive(Parser, Debug)]
#[command(name = "http_prover_node")]
#[command(author = "LatticeBridge Team")]
#[command(version = "0.1.0")]
#[command(about = "Distributed prover worker node (HTTP/JSON server)")]
struct Args {
    /// Configuration file path (TOML format)
    #[arg(long, short = 'c', default_value = "configs/default.toml")]
    config: PathBuf,

    /// Worker ID (unique identifier for this node)
    #[arg(long, default_value = "0")]
    worker_id: usize,

    /// Host address to bind to
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// Port to bind to
    #[arg(long, default_value = "8080")]
    port: u16,

    /// Enable verbose output
    #[arg(short, long)]
    verbose: bool,
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    // Initialize logging
    if args.verbose {
        fmt::Subscriber::builder()
            .with_max_level(Level::DEBUG)
            .init();
    } else {
        fmt::Subscriber::builder()
            .with_max_level(Level::INFO)
            .init();
    }

    // Load configuration
    let config = match SystemConfig::load_with_env(&args.config) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!(
                "❌ Failed to load config from '{}': {}",
                args.config.display(),
                e
            );
            std::process::exit(1);
        }
    };

    info!("🚀 Starting HTTP-based Prover Node");
    info!("📋 Configuration:");
    info!("   Worker ID: {}", args.worker_id);
    info!("   Total Workers: {}", config.network.num_workers);
    info!("   Host: {}", args.host);
    info!("   Port: {}", args.port);
    info!(
        "   Max Circuit Depth: {}",
        config.prover.layer1.max_circuit_depth
    );
    info!("   Hash Function: {:?}", config.prover.layer1.hash_function);
    let max_concurrent_requests = env_usize("RPC_HTTP_MAX_CONCURRENT_REQUESTS", 2);
    let max_queued_requests = env_usize("RPC_HTTP_MAX_QUEUED_REQUESTS", 16);
    let queue_wait_timeout_ms = env_u64("RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS", 10);
    info!("   Max Concurrent Requests: {}", max_concurrent_requests);
    info!("   Max Queued Requests: {}", max_queued_requests);
    info!("   Queue Wait Timeout (ms): {}", queue_wait_timeout_ms);

    // Build server config
    let server_config = HttpServerConfig {
        bind_addr: format!("{}:{}", args.host, args.port)
            .parse::<SocketAddr>()
            .expect("Invalid host:port"),
        worker_id: args.worker_id as u32,
        total_workers: config.network.num_workers as u32,
        name: format!("worker-{}", args.worker_id),
        max_concurrent_requests,
        max_queued_requests,
        queue_wait_timeout_ms,
    };

    // Start server
    if let Err(e) = start_http_server(server_config).await {
        eprintln!("❌ Server error: {}", e);
        std::process::exit(1);
    }
}
