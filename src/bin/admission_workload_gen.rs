//! Admission DoS Workload Generator
//!
//! Generates adversarial HTTP request workloads against the instrumented RPC server.
//! Six workload patterns:
//!   - valid-but-expensive-depth8: valid proof request that induces deep circuit (depth 8)
//!   - rlp-bomb-malformed: deeply nested JSON array to stress parser
//!   - high-entropy-random: 1 MB of pseudo-random bytes (invalid JSON)
//!   - replay-payload: same valid request sent repeatedly
//!   - saturated-partition: high-concurrency valid depth-6 requests to saturate queue
//!   - oversized-proof: >5 MB Content-Length to trigger early reject
//!
//! Outputs one JSON line per request to the specified file.
//! Fields: request_id, workload, timestamp_utc, latency_ms, status, content_length, error

use clap::Parser;
use reqwest::Client;
use serde_json::json;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use uuid::Uuid;

#[derive(Parser, Debug)]
struct Args {
    /// Target URL of the proof endpoint (e.g., http://localhost:8080/prove)
    #[arg(long, default_value = "http://127.0.0.1:8080/prove")]
    target: String,

    /// Workload pattern name
    #[arg(long)]
    workload: String,

    /// Number of concurrent tasks
    #[arg(long, default_value_t = 16)]
    concurrency: usize,

    /// Duration in seconds
    #[arg(long, default_value_t = 120)]
    duration_secs: u64,

    /// Output JSONL file path
    #[arg(long, default_value = "output/admission-workloads/run.jsonl")]
    out: PathBuf,
}

#[derive(Clone)]
enum WorkloadKind {
    ValidDepth8,
    ValidDepth6,
    RlpBombMalformed,
    HighEntropyRandom,
    ReplayPayload,
    SaturatedPartition,
    OversizedProof,
}

fn parse_workload(s: &str) -> Result<WorkloadKind, String> {
    match s {
        "valid-but-expensive-depth8" => Ok(WorkloadKind::ValidDepth8),
        "rlp-bomb-malformed" => Ok(WorkloadKind::RlpBombMalformed),
        "high-entropy-random" => Ok(WorkloadKind::HighEntropyRandom),
        "replay-payload" => Ok(WorkloadKind::ReplayPayload),
        "saturated-partition" => Ok(WorkloadKind::SaturatedPartition),
        "oversized-proof" => Ok(WorkloadKind::OversizedProof),
        _ => Err(format!("Unknown workload: {}", s)),
    }
}

/// Precomputed bodies for static workloads
#[derive(Clone)]
struct WorkloadAssets {
    rlp_bomb_body: Vec<u8>,         // deeply nested JSON array
    high_entropy_body: Vec<u8>,     // 1 MB pseudo-random bytes
    oversized_body: Vec<u8>,        // 6 MB zeros
    replay_body: serde_json::Value, // valid depth8 JSON object
}

impl WorkloadAssets {
    fn new() -> Self {
        // rlp-bomb: deeply nested JSON arrays depth 1000
        let depth = 1000usize;
        let mut s = String::new();
        for _ in 0..depth {
            s.push('[');
        }
        for _ in 0..depth {
            s.push(']');
        }
        let rlp_bomb_body = s.into_bytes();

        // high-entropy: 1 MB deterministic varying pattern
        let mut rng_vec = Vec::with_capacity(1_048_576);
        for i in 0..1_048_576 {
            rng_vec.push(i as u8);
        }
        let high_entropy_body = rng_vec;

        // oversized: 6 MB zeros (triggers Content-Length > 5 MB)
        let oversize_vec = vec![0u8; 6 * 1024 * 1024];
        let oversized_body = oversize_vec;

        // replay payload: fixed valid request (depth8)
        let replay_body = json!({
            "request_id": "replay-fixed-id",
            "batch_size": 16,
            "gates_per_tx": 16,
            "seed": 0
        });

        Self {
            rlp_bomb_body,
            high_entropy_body,
            oversized_body,
            replay_body,
        }
    }
}

#[derive(serde::Serialize)]
struct RequestMetric {
    request_id: String,
    workload: String,
    timestamp_utc: u64,
    latency_ms: u64,
    status: Option<u16>,
    content_length: Option<u64>,
    error: Option<String>,
}

async fn send_request(
    client: &Client,
    url: &str,
    kind: &WorkloadKind,
    assets: &WorkloadAssets,
    request_counter: &AtomicU64,
) -> RequestMetric {
    let start = Instant::now();
    let (resp, content_length) = match kind {
        WorkloadKind::ValidDepth8 => {
            let body = json!({
                "request_id": Uuid::new_v4().to_string(),
                "batch_size": 16,
                "gates_per_tx": 16,
                "seed": 0
            });
            (client.post(url).json(&body).send().await, None)
        }
        WorkloadKind::ValidDepth6 => {
            let body = json!({
                "request_id": Uuid::new_v4().to_string(),
                "batch_size": 8,
                "gates_per_tx": 8,
                "seed": 0
            });
            (client.post(url).json(&body).send().await, None)
        }
        WorkloadKind::ReplayPayload => (
            client.post(url).json(&assets.replay_body).send().await,
            None,
        ),
        WorkloadKind::RlpBombMalformed => {
            let bytes = assets.rlp_bomb_body.clone();
            let cl = bytes.len() as u64;
            (
                client
                    .post(url)
                    .header("content-type", "application/json")
                    .body(bytes)
                    .send()
                    .await,
                Some(cl),
            )
        }
        WorkloadKind::HighEntropyRandom => {
            let bytes = assets.high_entropy_body.clone();
            let cl = bytes.len() as u64;
            (
                client
                    .post(url)
                    .header("content-type", "application/json")
                    .body(bytes)
                    .send()
                    .await,
                Some(cl),
            )
        }
        WorkloadKind::OversizedProof => {
            let bytes = assets.oversized_body.clone();
            let cl = bytes.len() as u64;
            (client.post(url).body(bytes).send().await, Some(cl))
        }
        WorkloadKind::SaturatedPartition => {
            let body = json!({
                "request_id": Uuid::new_v4().to_string(),
                "batch_size": 8,
                "gates_per_tx": 8,
                "seed": 0
            });
            (client.post(url).json(&body).send().await, None)
        }
    };

    let latency = start.elapsed().as_millis() as u64;
    let local_req_id = request_counter.fetch_add(1, Ordering::Relaxed) + 1;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    match resp {
        Ok(response) => RequestMetric {
            request_id: local_req_id.to_string(),
            workload: kind.to_string(),
            timestamp_utc: timestamp,
            latency_ms: latency,
            status: Some(response.status().as_u16()),
            content_length,
            error: None,
        },
        Err(e) => RequestMetric {
            request_id: local_req_id.to_string(),
            workload: kind.to_string(),
            timestamp_utc: timestamp,
            latency_ms: latency,
            status: None,
            content_length,
            error: Some(e.to_string()),
        },
    }
}

impl std::fmt::Display for WorkloadKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WorkloadKind::ValidDepth8 => write!(f, "valid-but-expensive-depth8"),
            WorkloadKind::ValidDepth6 => write!(f, "valid-depth6"),
            WorkloadKind::RlpBombMalformed => write!(f, "rlp-bomb-malformed"),
            WorkloadKind::HighEntropyRandom => write!(f, "high-entropy-random"),
            WorkloadKind::ReplayPayload => write!(f, "replay-payload"),
            WorkloadKind::SaturatedPartition => write!(f, "saturated-partition"),
            WorkloadKind::OversizedProof => write!(f, "oversized-proof"),
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let workload_kind = parse_workload(&args.workload).map_err(anyhow::Error::msg)?;

    // Ensure output directory exists
    if let Some(parent) = args.out.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("build reqwest client");
    let assets = WorkloadAssets::new();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let request_counter = Arc::new(AtomicU64::new(0));

    // Writer task
    let out_path = args.out.clone();
    let writer_handle = tokio::spawn(async move {
        let file = File::create(&out_path).expect("create output file");
        let mut writer = BufWriter::new(file);
        while let Some(metric) = rx.recv().await {
            let line = serde_json::to_string(&metric).expect("serialize metric");
            writeln!(writer, "{}", line).expect("write line");
        }
        writer.flush().expect("flush writer");
        println!("Writer done: metrics -> {:?}", out_path);
    });

    let deadline = Instant::now() + std::time::Duration::from_secs(args.duration_secs);
    let mut tasks = JoinSet::new();

    for _ in 0..args.concurrency {
        let tx = tx.clone();
        let client = client.clone();
        let url = args.target.clone();
        let kind = workload_kind.clone();
        let assets = assets.clone();
        let rc = request_counter.clone();

        tasks.spawn(async move {
            while Instant::now() < deadline {
                let metric = send_request(&client, &url, &kind, &assets, &*rc).await;
                let _ = tx.send(metric);
                // Yield to allow fair scheduling
                tokio::task::yield_now().await;
            }
        });
    }

    // Wait for all workers
    while let Some(res) = tasks.join_next().await {
        if let Err(e) = res {
            eprintln!("Worker task failed: {:?}", e);
        }
    }

    // Close channel and await writer
    drop(tx);
    writer_handle.await.expect("writer task completed");

    println!(
        "✅ Workload '{}' finished after {} sec, concurrency {}",
        args.workload, args.duration_secs, args.concurrency
    );
    Ok(())
}
