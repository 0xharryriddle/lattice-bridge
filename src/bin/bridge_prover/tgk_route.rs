//! Research route: verify one original LB-TGK-2 frame for the public seed-42 D6 state-inclusion
//! fixture under the service's admission queue, logging one JSON line per request.
//!
//! Body: raw frame, `Content-Type: application/octet-stream`. `x-nonce` (u64) selects the
//! verifier-derived context, so distinct nonces have distinct valid frames. Tiers, in order:
//! `http` (body limit 413, content type 415), `frame` (nonce header, tag, exact length and
//! canonical arithmetic words: 400), `replay` (nonce in flight or already accepted: 409), `queue` (503),
//! `verifier` (200 accepted, 422 rejected). Only the verifier tier executes GKR work.
//! There is no gateway in this HTTP path; on-chain settlement is out of scope.
use super::{acquire_proof_slot, AppState, ProofSlotAcquireError};
use axum::{
    body::Bytes,
    extract::{Request, State},
    http::{header::CONTENT_TYPE, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use devirgo::{gkr::tensor_gkr, FieldElement, GKRVerifier};
use sha3::{Digest, Sha3_512};
use std::{
    collections::HashSet,
    fs::File,
    future::Future,
    io::{LineWriter, Write},
    path::Path,
    pin::Pin,
    sync::{atomic::{AtomicU64, Ordering}, Arc, Mutex},
    task::{Context, Poll},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub const ROUTE: &str = "/api/v1/proof/verify-tgk";

pub struct TgkState {
    public: Vec<(usize, FieldElement)>,
    zeros: Vec<FieldElement>,
    policy: tensor_gkr::FramePolicy,
    verifiers: Mutex<Vec<GKRVerifier>>,
    /// Nonces in flight or accepted; claimed before queueing, released if not accepted.
    claimed: Mutex<HashSet<u64>>,
    replay_lock: bool,
    log: Mutex<LineWriter<File>>,
    seq: AtomicU64,
}

/// Verifier-derived context for one nonce; the load generator uses the same derivation.
pub fn context(nonce: u64) -> [u8; 64] {
    Sha3_512::digest(format!("LB/load/tensor-gkr/v2/depth6/seed42/nonce/{nonce}")).into()
}

pub fn load(fixture: &Path, slots: usize, log: &Path, replay_lock: bool) -> anyhow::Result<TgkState> {
    let f: evm_relation::fixture::BridgeFixture = serde_json::from_slice(&std::fs::read(fixture)?)?;
    anyhow::ensure!(f.seed == 42 && f.depth == 6 && f.variant == "basic", "expected the public seed-42 D6 fixture");
    let (circuit, inputs) = f.basic_witness()?.circuit_with_inputs()?;
    let public: Vec<_> = inputs.iter().copied().enumerate().collect();
    let width = circuit.output_layer().ok_or_else(|| anyhow::anyhow!("no residual layer"))?.num_gates();
    let zeros = vec![FieldElement::new(0); width];
    let policy = tensor_gkr::FramePolicy::new(&circuit, &public, &zeros)?;
    let verifiers = (0..slots).map(|_| GKRVerifier::new(circuit.clone())).collect();
    Ok(TgkState { public, zeros, policy, verifiers: Mutex::new(verifiers), claimed: Mutex::default(), replay_lock,
        log: Mutex::new(LineWriter::new(File::create_new(log)?)), seq: AtomicU64::new(0) })
}

/// Handler outcome, carried to the logging layer in the response extensions.
#[derive(Clone, Copy)]
struct Outcome {
    tier: &'static str,
    reason: &'static str,
    executed: bool,
    nonce: Option<u64>,
    verify_cpu_us: u64,
    verify_wall_us: u64,
}

impl Outcome {
    fn at(tier: &'static str, reason: &'static str, nonce: Option<u64>) -> Self {
        Self { tier, reason, executed: false, nonce, verify_cpu_us: 0, verify_wall_us: 0 }
    }
}

fn reply(status: StatusCode, outcome: Outcome) -> Response {
    let mut response = (status, outcome.reason).into_response();
    response.extensions_mut().insert(outcome);
    response
}

fn thread_cpu_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid pointer to a timespec; CLOCK_THREAD_CPUTIME_ID is supported on Linux.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

pub async fn handler(State((app, tgk)): State<(Arc<AppState>, Arc<TgkState>)>, headers: HeaderMap, body: Bytes) -> Response {
    if headers.get(CONTENT_TYPE) != Some(&HeaderValue::from_static("application/octet-stream")) {
        return reply(StatusCode::UNSUPPORTED_MEDIA_TYPE, Outcome::at("http", "content_type", None));
    }
    let Some(nonce) = headers.get("x-nonce").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok()) else {
        return reply(StatusCode::BAD_REQUEST, Outcome::at("frame", "nonce_header", None));
    };
    if tgk.policy.check(&body).is_err() {
        return reply(StatusCode::BAD_REQUEST, Outcome::at("frame", "frame_shape_or_encoding", Some(nonce)));
    }
    // Claim the nonce atomically before any work; concurrent duplicates must not both verify.
    if tgk.replay_lock && !tgk.claimed.lock().expect("replay set").insert(nonce) {
        return reply(StatusCode::CONFLICT, Outcome::at("replay", "nonce_claimed_or_accepted", Some(nonce)));
    }
    let release = |tgk: &TgkState| if tgk.replay_lock { tgk.claimed.lock().expect("replay set").remove(&nonce); };
    let permit = match acquire_proof_slot(&app).await {
        Ok(permit) => permit,
        Err(e) => {
            release(&tgk);
            let reason = if e == ProofSlotAcquireError::QueueFull { "queue_full" } else { "queue_timeout" };
            return reply(StatusCode::SERVICE_UNAVAILABLE, Outcome::at("queue", reason, Some(nonce)));
        }
    };
    let mut verifier = tgk.verifiers.lock().expect("verifier pool").pop().expect("one verifier per proof slot");
    let state = tgk.clone();
    let (accepted, cpu_ns, wall, verifier) = tokio::task::spawn_blocking(move || {
        let (cpu, wall) = (thread_cpu_ns(), Instant::now());
        let ok = tensor_gkr::verify(&mut verifier, &context(nonce), &state.public, &state.zeros, &body).is_ok();
        (ok, thread_cpu_ns() - cpu, wall.elapsed(), verifier)
    })
    .await
    .expect("verification task");
    tgk.verifiers.lock().expect("verifier pool").push(verifier);
    drop(permit);
    if !accepted {
        release(&tgk);
    }
    let outcome = Outcome { tier: "verifier", reason: if accepted { "accepted" } else { "rejected" }, executed: true,
        nonce: Some(nonce), verify_cpu_us: cpu_ns / 1000, verify_wall_us: wall.as_micros() as u64 };
    reply(if accepted { StatusCode::OK } else { StatusCode::UNPROCESSABLE_ENTITY }, outcome)
}

/// Thread CPU spent polling the wrapped request future, on whichever worker thread polls it.
/// Excludes connection-level header parsing before routing and the blocking verifier thread.
struct CpuTimed<F> {
    inner: Pin<Box<F>>,
    cpu_ns: u64,
}

impl<F: Future> Future for CpuTimed<F> {
    type Output = F::Output;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let start = thread_cpu_ns();
        let out = self.inner.as_mut().poll(cx);
        self.cpu_ns += thread_cpu_ns() - start;
        out
    }
}

pub async fn log_layer(State(tgk): State<Arc<TgkState>>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let seq = tgk.seq.fetch_add(1, Ordering::Relaxed);
    let request_id = headers.get("x-request-id").and_then(|v| v.to_str().ok()).map_or_else(|| format!("srv-{seq}"), str::to_owned);
    let workload = headers.get("x-workload").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let content_length = headers.get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    let received_us = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_micros() as u64);
    let wall = Instant::now();
    let mut timed = CpuTimed { inner: Box::pin(next.run(request)), cpu_ns: 0 };
    let mut response = (&mut timed).await;
    let status = response.status();
    let outcome = response.extensions().get::<Outcome>().copied().unwrap_or_else(|| {
        Outcome::at("http", if status == StatusCode::PAYLOAD_TOO_LARGE { "body_limit" } else { "extractor" }, None)
    });
    let line = serde_json::json!({
        "request_id": request_id, "workload": workload, "received_unix_us": received_us, "status": status.as_u16(),
        "tier": outcome.tier, "reason": outcome.reason, "executed": outcome.executed, "nonce": outcome.nonce,
        "content_length": content_length, "server_wall_us": wall.elapsed().as_micros() as u64,
        "request_cpu_us": timed.cpu_ns / 1000, "verify_cpu_us": outcome.verify_cpu_us, "verify_wall_us": outcome.verify_wall_us,
    });
    let _ = writeln!(tgk.log.lock().expect("request log"), "{line}");
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("x-request-id", v);
    }
    response.headers_mut().insert("x-tier", HeaderValue::from_static(outcome.tier));
    response
}
