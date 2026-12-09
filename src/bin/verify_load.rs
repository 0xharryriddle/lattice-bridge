//! Load generator for the research `/api/v1/proof/verify-tgk` route (see bridge_prover).
//!
//! `verify_load pool --fixture depth6.json --dir D --count N [--threads T]` writes `D/<nonce>.tgk`,
//! valid LB-TGK-2 frames whose contexts the server derives from the nonce.
//! `verify_load run --url U --workload W --pool D --out F [--concurrency C] [--duration-secs S] [--rate R]`
//! sends requests for S seconds over at most C in-flight connections, closed-loop when R = 0 and
//! open-loop at R requests/s otherwise (latency measured from the scheduled send time).
//! Workloads: valid-d6, malformed, high-entropy-random, replay-payload, saturated-partition, oversized-proof.
//! One JSON line per request: request id, workload, nonce, scheduled/sent offsets, latency, status, server tier.
use anyhow::{bail, ensure, Context, Result};
use clap::{Parser, Subcommand};
use devirgo::{gkr::tensor_gkr, FieldElement, GKRProver};
use std::{
    collections::HashSet,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Pool {
        #[arg(long)]
        fixture: PathBuf,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        count: u64,
        #[arg(long, default_value_t = 1)]
        threads: u64,
    },
    Run {
        #[arg(long)]
        url: String,
        #[arg(long)]
        workload: String,
        #[arg(long)]
        pool: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 16)]
        concurrency: usize,
        #[arg(long, default_value_t = 10)]
        duration_secs: u64,
        #[arg(long, default_value_t = 0.0)]
        rate: f64,
    },
}

/// Same derivation as the server route; duplicated so the generator never links server code.
fn context(nonce: u64) -> [u8; 64] {
    use sha3::{Digest, Sha3_512};
    Sha3_512::digest(format!("LB/load/tensor-gkr/v2/depth6/seed42/nonce/{nonce}")).into()
}

fn pool(fixture: PathBuf, dir: PathBuf, count: u64, threads: u64) -> Result<()> {
    let f: evm_relation::fixture::BridgeFixture = serde_json::from_slice(&std::fs::read(&fixture)?)?;
    ensure!(f.seed == 42 && f.depth == 6 && f.variant == "basic", "expected the public seed-42 D6 fixture");
    std::fs::create_dir_all(&dir)?;
    std::thread::scope(|s| -> Result<()> {
        let workers: Vec<_> = (0..threads).map(|t| {
            let (f, dir) = (&f, &dir);
            s.spawn(move || -> Result<()> {
                let (circuit, inputs) = f.basic_witness()?.circuit_with_inputs()?;
                let public: Vec<_> = inputs.iter().copied().enumerate().collect();
                let zeros = vec![FieldElement::new(0); circuit.output_layer().context("residuals")?.num_gates()];
                let mut prover = GKRProver::new(circuit);
                for nonce in (t..count).step_by(threads as usize) {
                    let proof = tensor_gkr::prove(&mut prover, &context(nonce), &inputs, &public, &zeros)?;
                    std::fs::write(dir.join(format!("{nonce}.tgk")), proof.as_bytes())?;
                }
                Ok(())
            })
        }).collect();
        for w in workers { w.join().map_err(|_| anyhow::anyhow!("pool worker panicked"))??; }
        Ok(())
    })
}

struct Body {
    bytes: Vec<u8>,
    nonce: Option<u64>,
    content_type: &'static str,
}

struct Source {
    workload: String,
    frames: Vec<(u64, Arc<Vec<u8>>)>,
    accepted: Mutex<HashSet<u64>>,
    cursor: Mutex<usize>,
    rng: Mutex<u64>,
}

impl Source {
    fn next_random(&self) -> u64 {
        // xorshift64*; deterministic per run, not cryptographic.
        let mut s = self.rng.lock().unwrap();
        *s ^= *s >> 12;
        *s ^= *s << 25;
        *s ^= *s >> 27;
        s.wrapping_mul(0x2545F4914F6CDD1D)
    }

    /// Next valid frame. Except for `sweep-d6` (replay lock off), skip nonces the client saw accepted.
    fn valid(&self) -> Option<Body> {
        let accepted = self.accepted.lock().unwrap();
        let mut c = self.cursor.lock().unwrap();
        for _ in 0..self.frames.len() {
            let (nonce, frame) = &self.frames[*c % self.frames.len()];
            *c += 1;
            if self.workload == "sweep-d6" || !accepted.contains(nonce) {
                return Some(Body { bytes: frame.to_vec(), nonce: Some(*nonce), content_type: "application/octet-stream" });
            }
        }
        None
    }

    fn body(&self) -> Option<Body> {
        let frame_len = self.frames[0].1.len();
        Some(match self.workload.as_str() {
            "valid-d6" | "saturated-partition" | "sweep-d6" => return self.valid(),
            "replay-payload" => Body { bytes: self.frames[0].1.to_vec(), nonce: Some(self.frames[0].0), content_type: "application/octet-stream" },
            // Deeply nested JSON list, sent as a frame: wrong tag and length.
            "malformed" => {
                let mut b = vec![b'['; 512 * 1024];
                b.extend(std::iter::repeat_n(b']', 512 * 1024));
                Body { bytes: b, nonce: Some(self.next_random()), content_type: "application/octet-stream" }
            }
            // Correct tag and exact length, random everything else: fails canonical decoding.
            "high-entropy-random" => {
                let mut b: Vec<u8> = (0..frame_len.div_ceil(8)).flat_map(|_| self.next_random().to_be_bytes()).collect();
                b.truncate(frame_len);
                b[..8].copy_from_slice(b"LB-TGK-2");
                Body { bytes: b, nonce: Some(self.next_random()), content_type: "application/octet-stream" }
            }
            "oversized-proof" => Body { bytes: vec![0x42; 9 * 1024 * 1024], nonce: Some(self.next_random()), content_type: "application/octet-stream" },
            other => panic!("unknown workload {other}"),
        })
    }
}

async fn run(url: String, workload: String, pool_dir: PathBuf, out: PathBuf, concurrency: usize, duration: u64, rate: f64) -> Result<()> {
    // Local benchmark only: plain-HTTP loopback target, matrix-sized bounds.
    let target = reqwest::Url::parse(&url)?;
    ensure!(target.scheme() == "http" && matches!(target.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")),
        "verify_load only targets a local loopback server");
    ensure!((1..=64).contains(&concurrency) && (1..=600).contains(&duration) && (0.0..=256.0).contains(&rate),
        "concurrency 1..=64, duration 1..=600 s and rate 0..=256 req/s");
    let mut frames = Vec::new();
    for entry in std::fs::read_dir(&pool_dir)? {
        let path = entry?.path();
        if let Some(n) = path.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u64>().ok()) {
            frames.push((n, Arc::new(std::fs::read(&path)?)));
        }
    }
    frames.sort_by_key(|f| f.0);
    if frames.is_empty() { bail!("empty valid-frame pool"); }
    let source = Arc::new(Source { workload: workload.clone(), frames, accepted: Mutex::default(), cursor: Mutex::new(0), rng: Mutex::new(0x9E3779B97F4A7C15) });
    let client = reqwest::Client::builder().pool_max_idle_per_host(concurrency).timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::none()).no_proxy().build()?;
    let log = Arc::new(Mutex::new(std::io::BufWriter::new(std::fs::File::create_new(&out)?)));
    let slots = Arc::new(Semaphore::new(concurrency));
    let start = Instant::now();
    let end = start + Duration::from_secs(duration);
    let mut tasks = tokio::task::JoinSet::new();
    let mut seq = 0u64;
    loop {
        let scheduled = if rate > 0.0 { start + Duration::from_secs_f64(seq as f64 / rate) } else { Instant::now() };
        if scheduled >= end { break; }
        if rate > 0.0 { tokio::time::sleep_until(scheduled.into()).await; }
        let permit = if rate > 0.0 { None } else { Some(slots.clone().acquire_owned().await?) };
        if Instant::now() >= end { break; }
        if source.workload != "sweep-d6" && source.accepted.lock().unwrap().len() >= source.frames.len() {
            eprintln!("valid frame pool exhausted after {seq} requests; stopping early");
            break;
        }
        let (client, url, source, log, slots, workload) = (client.clone(), url.clone(), source.clone(), log.clone(), slots.clone(), workload.clone());
        let id = format!("{workload}-{seq}");
        seq += 1;
        tasks.spawn(async move {
            // Open loop: wait for a connection slot here, so queueing at the client counts toward latency.
            let permit = match permit { Some(p) => p, None => slots.acquire_owned().await.expect("semaphore") };
            // A request that only gets a connection after the window closes is recorded, never sent.
            let body = if Instant::now() >= end { Err("window_closed") } else { source.body().ok_or("pool_exhausted") };
            let body = match body {
                Ok(body) => body,
                Err(why) => {
                    let line = serde_json::json!({"request_id": id, "workload": workload, "nonce": null,
                        "scheduled_offset_us": (scheduled - start).as_micros() as u64, "sent_offset_us": null,
                        "latency_us": null, "service_us": null, "status": null, "tier": "", "error": why});
                    writeln!(log.lock().unwrap(), "{line}").expect("client log");
                    return;
                }
            };
            let sent = Instant::now();
            let mut request = client.post(&url).header("content-type", body.content_type).header("x-request-id", &id)
                .header("x-workload", &workload);
            if let Some(n) = body.nonce { request = request.header("x-nonce", n.to_string()); }
            let response = request.body(body.bytes).send().await;
            let (status, tier, error) = match response {
                Ok(r) => {
                    let tier = r.headers().get("x-tier").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
                    let status = r.status().as_u16();
                    let _ = r.bytes().await;
                    (Some(status), tier, None)
                }
                Err(e) => (None, String::new(), Some(e.to_string())),
            };
            drop(permit);
            if status == Some(200) { if let Some(n) = body.nonce { source.accepted.lock().unwrap().insert(n); } }
            let done = Instant::now();
            let line = serde_json::json!({"request_id": id, "workload": workload, "nonce": body.nonce,
                "scheduled_offset_us": (scheduled - start).as_micros() as u64, "sent_offset_us": (sent - start).as_micros() as u64,
                "latency_us": (done - scheduled).as_micros() as u64, "service_us": (done - sent).as_micros() as u64,
                "status": status, "tier": tier, "error": error});
            writeln!(log.lock().unwrap(), "{line}").expect("client log");
        });
        while tasks.try_join_next().is_some() {}
    }
    while tasks.join_next().await.is_some() {}
    log.lock().unwrap().flush()?;
    Ok(())
}

fn main() -> Result<()> {
    match Args::parse().command {
        Command::Pool { fixture, dir, count, threads } => pool(fixture, dir, count, threads.max(1)),
        Command::Run { url, workload, pool, out, concurrency, duration_secs, rate } => tokio::runtime::Runtime::new()?
            .block_on(run(url, workload, pool, out, concurrency, duration_secs, rate)),
    }
}
