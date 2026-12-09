use anyhow::Result as AnyhowResult;
use axum::{
    Router,
    extract::DefaultBodyLimit,
    extract::{Json as AxumJson, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
#[cfg(test)]
use ethabi::ParamType;
use ethabi::{Token, ethereum_types::U256};
#[cfg(feature = "pq-signing")]
use lattice_prover::bridge_bundle::PqSignedBridgeSubmissionBundle;
use lattice_prover::bridge_bundle::{BridgeSubmissionBundle, BridgeSubmissionInspection};
use lattice_prover::bridge_request::{
    BridgeProofRequest, BridgeProofRequestStatement, BridgeWitness,
};
use lattice_prover::bridge_statement::{
    BRIDGE_FRI_NUM_QUERIES, BRIDGE_MAX_MERKLE_DEPTH, BRIDGE_PROTOCOL_VERSION,
    BridgeBinaryProofLayout, BridgeExactBindingMode, BridgeProofHeader, BridgePublicInputs,
    GOLDILOCKS_MODULUS,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::info;
use tracing_subscriber::fmt;
#[cfg(feature = "strict-bridge")]
#[path = "bridge_prover/tgk_route.rs"]
mod tgk_route;

#[derive(Clone)]
struct AppState {
    proof_slots: Arc<Semaphore>,
    queue_slots: Arc<Semaphore>,
    queue_wait_timeout: Duration,
    max_concurrent_proof_work: usize,
    max_queued_proof_work: usize,
    metrics: Arc<OperationalMetrics>,
    /// Executed-set for replay protection (paper invariant I2): a bounded
    /// ring of recently seen request hashes. A request whose request_hash is
    /// already present is rejected with REPLAY_DOMAIN before any work; the
    /// rejection is absorbing (no transition back to acceptance for the same
    /// identity). Bounded so memory stays O(capacity) under adversarial load.
    executed_request_hashes: Arc<std::sync::Mutex<ExecutedReplaySet>>,
    /// Admission-time profile gate (paper invariant I3): allowlist + per-profile
    /// token buckets. Fixed finite-state policy; no learned components.
    profile_gate: Arc<std::sync::Mutex<ProfileGate>>,
}

/// Bounded FIFO set of request hashes (paper I2 replay-domain lock).
/// Capacity-bounded: inserting beyond capacity evicts the oldest entry, so
/// the structure can never grow unbounded (resource safety), while duplicate
/// submissions within the window are deterministically rejected.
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

    /// Returns true if the hash was newly inserted (first sighting);
    /// false if it was already present (replay detected).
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

/// Relation-fingerprint derivation (paper: "relation fingerprint" gate I3).
/// The relation is identified by the protocol version, the FRI query count,
/// and the structured circuit version — the tuple that selects which verifier
/// relation will discharge the proof. Requests declaring a tuple outside the
/// prototype allowlist are rejected. Admission does not authorize execution.
fn relation_fingerprint(
    version: u32,
    num_queries: u16,
    num_layers: u8,
) -> [u8; 32] {
    let mut h = sha3::Keccak256::new();
    h.update(version.to_be_bytes());
    h.update(num_queries.to_be_bytes());
    h.update(num_layers.to_be_bytes());
    h.update(STRUCTURED_BRIDGE_CIRCUIT_VERSION.as_bytes());
    use sha3::Digest;
    h.finalize().into()
}

/// Per-profile token bucket (paper: "per-profile token buckets").
/// Each allowed profile class gets its own refillable bucket so one profile's
/// traffic cannot exhaust another profile's admission budget. Refill is lazy:
/// computed from elapsed time on each try_acquire.
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill_secs: u64,
}

impl TokenBucket {
    fn new(capacity: u32, refill_per_sec: u32) -> Self {
        Self {
            tokens: capacity as f64,
            capacity: capacity as f64,
            refill_per_sec: refill_per_sec as f64,
            last_refill_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        }
    }

    fn try_acquire(&mut self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let elapsed = now.saturating_sub(self.last_refill_secs) as f64;
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill_secs = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Admission-time profile gate (paper invariant I3): a fixed finite-state
/// policy. The allowlist and bucket parameters are configuration constants,
/// not learned or runtime-adaptive values.
struct ProfileGate {
    /// Allowed (version, num_queries) tuples; num_layers bounded separately.
    allowed_profiles: Vec<(u32, u16)>,
    /// Max Merkle depth admitted by the local prototype.
    max_merkle_depth: u8,
    buckets: std::collections::HashMap<(u32, u16), TokenBucket>,
}

impl ProfileGate {
    fn prototype_v1() -> Self {
        // This tuple selects the v1 transport format, not a P128 proof system.
        // Bucket: burst 256, sustained 64 req/s per profile class.
        let mut buckets = std::collections::HashMap::new();
        let key = (BRIDGE_PROTOCOL_VERSION, BRIDGE_FRI_NUM_QUERIES);
        buckets.insert(key, TokenBucket::new(256, 64));
        Self {
            allowed_profiles: vec![key],
            max_merkle_depth: 8,
            buckets,
        }
    }

    /// Ok(()) if admissible; Err(code) with an absorbing rejection reason.
    fn check_and_take(&mut self, version: u32, num_queries: u16, num_layers: u8)
        -> Result<(), &'static str>
    {
        if num_layers == 0 || num_layers > self.max_merkle_depth {
            return Err("REJECTED_PROFILE");
        }
        let key = (version, num_queries);
        if !self.allowed_profiles.contains(&key) {
            return Err("REJECTED_PROFILE");
        }
        match self.buckets.get_mut(&key) {
            Some(bucket) => {
                if bucket.try_acquire() {
                    Ok(())
                } else {
                    Err("REJECTED_PROFILE_RATE")
                }
            }
            None => Err("REJECTED_PROFILE_RATE"),
        }
    }
}

impl AppState {
    fn new(
        max_concurrent_proof_work: usize,
        max_queued_proof_work: usize,
        queue_wait_timeout_ms: u64,
    ) -> Self {
        let max_concurrent_proof_work = max_concurrent_proof_work.max(1);
        let max_queued_proof_work = max_queued_proof_work.max(1);
        Self {
            proof_slots: Arc::new(Semaphore::new(max_concurrent_proof_work)),
            queue_slots: Arc::new(Semaphore::new(max_queued_proof_work)),
            queue_wait_timeout: Duration::from_millis(queue_wait_timeout_ms.max(1)),
            max_concurrent_proof_work,
            max_queued_proof_work,
            metrics: Arc::new(OperationalMetrics::default()),
            executed_request_hashes: Arc::new(std::sync::Mutex::new(ExecutedReplaySet::new(
                DEFAULT_REPLAY_SET_CAPACITY,
            ))),
            profile_gate: Arc::new(std::sync::Mutex::new(ProfileGate::prototype_v1())),
        }
    }
}

const DEFAULT_MAX_CONCURRENT_PROOF_WORK: usize = 4;
/// Bounded executed-set size for replay protection (paper invariant I2).
const DEFAULT_REPLAY_SET_CAPACITY: usize = 65_536;
const DEFAULT_MAX_QUEUED_PROOF_REQUESTS: usize = 32;
const DEFAULT_QUEUE_WAIT_TIMEOUT_MS: u64 = 50;
const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_BRIDGE_SUBMISSION_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_RLP_BYTES: usize = 512 * 1024;
const MERSENNE61_MODULUS: u64 = 0x1FFF_FFFF_FFFF_FFFF;
const STRUCTURED_BRIDGE_CIRCUIT_VERSION: &str = "bridge-structured-v1";

fn env_u16(name: &str, default: u16) -> u16 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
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

#[derive(Default)]
struct OperationalMetrics {
    requests_total: AtomicU64,
    requests_admitted_total: AtomicU64,
    requests_rejected_queue_full_total: AtomicU64,
    requests_rejected_queue_timeout_total: AtomicU64,
    requests_rejected_replay_domain_total: AtomicU64,
    requests_rejected_profile_total: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProofSlotAcquireError {
    QueueFull,
    QueueTimeout,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct Witness {
    chain_id: String,
    number: u64,
    parent_hash: String,
    header_rlp: String,
    #[serde(default)]
    extra: std::collections::HashMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct ProofRequest {
    witness: Witness,
    statement: BridgeStatementRequest,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct InspectRequestPayload {
    witness: Witness,
    statement: BridgeStatementRequest,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct InspectProofRequest {
    proof_hex: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct VerifySubmissionRequest {
    bundle_hex: String,
}

#[cfg(feature = "pq-signing")]
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct VerifySignedSubmissionRequest {
    signed_bundle_hex: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct VerifySubmissionForRequestRequest {
    bundle_hex: String,
    witness: Witness,
    statement: BridgeStatementRequest,
    #[serde(default)]
    allow_legacy: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct InspectSubmissionRequest {
    bundle_hex: String,
    #[serde(default)]
    allow_legacy: bool,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
    code: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct GenerateProofResponse {
    proof_bytes: String,
    public_inputs: Vec<String>,
    circuit_version: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct BridgeStatementRequest {
    public_inputs: BridgePublicInputs,
    proof_header: BridgeProofHeader,
}

#[derive(Debug)]
struct ValidatedProofRequest {
    header_rlp: Vec<u8>,
    parent_hash: [u8; 32],
    public_inputs_hash: [u8; 32],
    witness_hash: [u8; 32],
    statement_hash: [u8; 32],
    request_hash: [u8; 32],
}

#[derive(Debug, Clone)]
struct GeneratedStructuredProof {
    encoded: Vec<u8>,
    fri_root: [u8; 32],
    fri_root_binding_goldilocks: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct InspectProofResponse {
    header: BridgeProofHeader,
    fri_root: String,
    query_data_size: usize,
    query_data_end: usize,
    has_explicit_public_inputs_tail: bool,
    canonical_size: usize,
    fri_root_binding_goldilocks: u64,
    binary_proof_hash: String,
    structured_proof_hash: String,
    public_inputs_hash: String,
    public_inputs: InspectPublicInputsResponse,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct InspectPublicInputsResponse {
    src_root: String,
    dst_root: String,
    msg_hash: String,
    timestamp: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct InspectRequestResponse {
    chain_id: String,
    block_number: u64,
    parent_hash: String,
    header_rlp_size: usize,
    header_rlp_hash: String,
    public_inputs_hash: String,
    statement_hash: String,
    witness_hash: String,
    request_hash: String,
    proof_header: BridgeProofHeader,
}

/// Describes the v1 artifact check performed; none of these scopes permits settlement.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum SubmissionScope {
    PrototypeExactBinding,
    PrototypeLegacyCompatibleBinding,
    #[cfg(feature = "pq-signing")]
    PrototypeSignedExactBinding,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct VerifySubmissionResponse {
    verified: bool,
    verification_scope: SubmissionScope,
    bridge_statement_hash: String,
    bridge_binary_proof_hash: String,
    aggregated_bundle_hash: String,
}

#[cfg(feature = "pq-signing")]
#[derive(Debug, Serialize, PartialEq, Eq)]
struct VerifySignedSubmissionResponse {
    verified: bool,
    verification_scope: SubmissionScope,
    bridge_statement_hash: String,
    bridge_binary_proof_hash: String,
    aggregated_bundle_hash: String,
    signature_calldata_gas: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct VerifySubmissionForRequestResponse {
    verified: bool,
    verification_scope: SubmissionScope,
    bridge_statement_hash: String,
    bridge_binary_proof_hash: String,
    aggregated_bundle_hash: String,
    statement_hash: String,
    witness_hash: String,
    request_hash: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct InspectSubmissionResponse {
    bridge_statement_hash: String,
    bridge_binary_proof_hash: String,
    aggregated_bundle_hash: String,
    binding_mode: BridgeExactBindingMode,
    relation_bound: bool,
    strict_relation_bound: bool,
    fri_root_binding_goldilocks: u64,
    aggregated_public_input_len: usize,
    external_binding_hash: String,
}

#[derive(Debug, Serialize, PartialEq)]
struct BridgeMetricsResponse {
    in_flight_requests: usize,
    queued_requests: usize,
    max_concurrent_requests: usize,
    max_queued_requests: usize,
    queue_wait_timeout_ms: u64,
    system_load_average: f32,
    available_memory: u64,
    process_memory_bytes: u64,
    requests_total: u64,
    requests_admitted_total: u64,
    requests_rejected_queue_full_total: u64,
    requests_rejected_queue_timeout_total: u64,
    requests_rejected_replay_domain_total: u64,
    requests_rejected_profile_total: u64,
}

#[tokio::main]
async fn main() -> AnyhowResult<()> {
    // Initialize logging
    fmt::Subscriber::builder()
        .with_max_level(tracing::Level::INFO)
        .init();

    info!("🚀 Starting Bridge Prover Master Node");
    // ---------------------------------------------------------------------------
    // Fixture export mode — used for generating on-chain gas measurement fixtures
    // ---------------------------------------------------------------------------
    if let Ok(_export_mode) = std::env::var("EXPORT_FIXTURE") {
        // Optional depth override (default 12)
        let depth: u8 = std::env::var("FIXTURE_DEPTH")
            .map(|v| v.parse().expect("FIXTURE_DEPTH must be a number"))
            .unwrap_or(12);

        // Build a deterministic sample request that passes validation
        let req = ProofRequest {
            witness: Witness {
                chain_id: "ethereum-mainnet".to_string(),
                number: 123,
                parent_hash: format!("0x{}", "11".repeat(32)),
                header_rlp: format!("0x{}", "ab".repeat(32)),
                extra: std::collections::HashMap::new(),
            },
            statement: BridgeStatementRequest {
                public_inputs: BridgePublicInputs {
                    src_root: [0x22; 32],
                    dst_root: [0x33; 32],
                    msg_hash: [0x44; 32],
                    timestamp: 123456789,
                },
                proof_header: BridgeProofHeader {
                    version: BRIDGE_PROTOCOL_VERSION,
                    num_queries: BRIDGE_FRI_NUM_QUERIES,
                    num_layers: depth,
                    flags: 0,
                },
            },
        };

        let validated = validate_request(&req).expect("sample request should validate");
        let generated = build_generated_structured_proof(&req, &validated)
            .expect("proof generation should succeed");

        // Determine output path
        let default_path = format!("output/fixtures/evm-bridge/proof_depth{}.bin", depth);
        let out_path = std::env::var("FIXTURE_OUT").unwrap_or(default_path);

        // Ensure directory exists
        if let Some(parent) = std::path::Path::new(&out_path).parent() {
            std::fs::create_dir_all(parent).expect("create fixture directory");
        }

        std::fs::write(&out_path, &generated.encoded).expect("write proof fixture");
        println!("✅ Exported structured proof fixture to {}", out_path);
        return Ok(());
    }

    let max_concurrent_proof_work = env_usize(
        "BRIDGE_MAX_CONCURRENT_PROOF_WORK",
        DEFAULT_MAX_CONCURRENT_PROOF_WORK,
    );
    let max_queued_proof_work = env_usize(
        "BRIDGE_MAX_QUEUED_PROOF_REQUESTS",
        DEFAULT_MAX_QUEUED_PROOF_REQUESTS,
    );
    let queue_wait_timeout_ms = env_u64(
        "BRIDGE_QUEUE_WAIT_TIMEOUT_MS",
        DEFAULT_QUEUE_WAIT_TIMEOUT_MS,
    );
    let port = env_u16("BRIDGE_PROVER_PORT", 8081);

    let state = Arc::new(AppState::new(
        max_concurrent_proof_work,
        max_queued_proof_work,
        queue_wait_timeout_ms,
    ));
    info!(
        max_concurrent_proof_work,
        max_queued_proof_work, queue_wait_timeout_ms, port, "Bridge prover admission configuration"
    );

    let app = Router::new()
        .route("/api/v1/proof/generate", post(generate_proof))
        .route("/api/v1/proof/inspect-request", post(inspect_request))
        .route("/api/v1/proof/inspect", post(inspect_proof))
        .route("/api/v1/proof/inspect-submission", post(inspect_submission))
        .route("/api/v1/proof/verify-submission", post(verify_submission))
        .route(
            "/api/v1/proof/verify-submission-request",
            post(verify_submission_for_request),
        );
    #[cfg(feature = "pq-signing")]
    let app = app.route(
        "/api/v1/proof/verify-signed-submission",
        post(verify_signed_submission),
    );
    let app = app
        .route("/metrics", axum::routing::get(metrics))
        .route("/health", axum::routing::get(health_check))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .with_state(state.clone());
    // Research load route, mounted only when its verifier-owned D6 fixture is configured.
    #[cfg(feature = "strict-bridge")]
    let app = match std::env::var_os("BRIDGE_TGK_FIXTURE") {
        None => app,
        Some(fixture) => {
            let log = std::env::var_os("BRIDGE_TGK_REQUEST_LOG")
                .ok_or_else(|| anyhow::anyhow!("BRIDGE_TGK_REQUEST_LOG is required with BRIDGE_TGK_FIXTURE"))?;
            let replay_lock = std::env::var("BRIDGE_TGK_REPLAY_LOCK").map_or(true, |v| v != "0");
            let tgk = Arc::new(tgk_route::load(fixture.as_ref(), max_concurrent_proof_work, log.as_ref(), replay_lock)?);
            info!(replay_lock, frame_route = tgk_route::ROUTE, "LB-TGK-2 research route mounted");
            app.merge(
                Router::new()
                    .route(tgk_route::ROUTE, post(tgk_route::handler))
                    .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
                    .with_state((state, tgk.clone()))
                    .layer(axum::middleware::from_fn_with_state(tgk, tgk_route::log_layer)),
            )
        }
    };

    // The research load route is local-only: bind loopback whenever it is mounted.
    let research_route = cfg!(feature = "strict-bridge") && std::env::var_os("BRIDGE_TGK_FIXTURE").is_some();
    let addr = SocketAddr::from((if research_route { [127, 0, 0, 1] } else { [0, 0, 0, 0] }, port));
    info!("✅ Listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn generate_proof(
    State(state): State<Arc<AppState>>,
    AxumJson(req): AxumJson<ProofRequest>,
) -> Response {
    let _permit = match acquire_proof_slot(&state).await {
        Ok(permit) => permit,
        Err(ProofSlotAcquireError::QueueFull) => {
            return service_unavailable(
                "bridge proof generation request queue is full; retry later",
                "SERVER_BUSY_QUEUE_FULL",
            );
        }
        Err(ProofSlotAcquireError::QueueTimeout) => {
            return service_unavailable(
                "bridge proof generation capacity is saturated; queue wait timed out",
                "SERVER_BUSY_QUEUE_TIMEOUT",
            );
        }
    };

    let w = &req.witness;
    let statement = &req.statement;

    info!("📝 Received Proof Generation Request");
    info!("   Chain: {}", w.chain_id);
    info!("   Block: {}", w.number);
    info!("   Parent: {}", w.parent_hash);
    info!("   RLP Length: {}", w.header_rlp.len());
    info!("   FRI Queries: {}", statement.proof_header.num_queries);
    info!("   FRI Layers: {}", statement.proof_header.num_layers);

    let validated = match validate_request(&req) {
        Ok(validated) => validated,
        Err(err) => return bad_request(err, "INVALID_BRIDGE_REQUEST"),
    };

    // Replay-domain lock (paper invariant I2): the request_hash is the replay
    // key. First sighting claims it; any later sighting is rejected with an
    // absorbing REPLAY_DOMAIN outcome before witness construction or proving.
    {
        let mut executed = state.executed_request_hashes.lock().expect("replay set poisoned");
        if !executed.insert(validated.request_hash) {
            state
                .metrics
                .requests_rejected_replay_domain_total
                .fetch_add(1, Ordering::Relaxed);
            return (
                axum::http::StatusCode::CONFLICT,
                axum::Json(serde_json::json!({
                    "error": "replay_domain",
                    "code": "REPLAY_DOMAIN",
                    "request_hash": hex::encode(validated.request_hash),
                })),
            )
                .into_response();
        }
    }

    // Profile allowlist + per-profile token bucket (paper invariant I3):
    // absorbing REJECTED_PROFILE before witness construction or proving.
    {
        let ph = &req.statement.proof_header;
        let mut gate = state.profile_gate.lock().expect("profile gate poisoned");
        if let Err(code) = gate.check_and_take(ph.version, ph.num_queries, ph.num_layers) {
            state
                .metrics
                .requests_rejected_profile_total
                .fetch_add(1, Ordering::Relaxed);
            return (
                axum::http::StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "error": "rejected_profile",
                    "code": code,
                    "version": ph.version,
                    "num_queries": ph.num_queries,
                    "num_layers": ph.num_layers,
                })),
            )
                .into_response();
        }
    }

    info!(
        "   Parent Hash Bytes: {} | Header Bytes: {} | Public Inputs Hash: 0x{}",
        validated.parent_hash.len(),
        validated.header_rlp.len(),
        hex::encode(validated.public_inputs_hash)
    );
    info!(
        "   Witness Hash: 0x{} | Statement Hash: 0x{} | Request Hash: 0x{}",
        hex::encode(validated.witness_hash),
        hex::encode(validated.statement_hash),
        hex::encode(validated.request_hash)
    );

    if w.chain_id.trim().is_empty() {
        return bad_request("chain_id must not be empty", "INVALID_WITNESS");
    }

    let generated = match build_generated_structured_proof(&req, &validated) {
        Ok(generated) => generated,
        Err(err) => return bad_request(err, "BRIDGE_PROOF_GENERATION_FAILED"),
    };
    let response = build_generated_proof_response(&req, &generated);

    info!(
        "   Generated structured bridge proof bytes: {} | FRI root: 0x{} | FRI binding (Goldilocks): {}",
        generated.encoded.len(),
        hex::encode(generated.fri_root),
        generated.fri_root_binding_goldilocks,
    );

    (StatusCode::OK, AxumJson(response)).into_response()
}

async fn inspect_request(AxumJson(req): AxumJson<InspectRequestPayload>) -> Response {
    match inspect_request_payload(&req) {
        Ok(response) => (StatusCode::OK, AxumJson(response)).into_response(),
        Err(err) => bad_request(err, "INVALID_BRIDGE_REQUEST"),
    }
}

async fn inspect_proof(AxumJson(req): AxumJson<InspectProofRequest>) -> Response {
    let proof =
        match decode_hex_bounded("proof_hex", &req.proof_hex, max_bridge_binary_proof_bytes()) {
            Ok(proof) => proof,
            Err(err) => return hex_request_error(err, "INVALID_BRIDGE_PROOF"),
        };

    match inspect_proof_bytes(&proof) {
        Ok(response) => (StatusCode::OK, AxumJson(response)).into_response(),
        Err(err) => bad_request(err, "INVALID_BRIDGE_PROOF"),
    }
}

async fn verify_submission(
    State(state): State<Arc<AppState>>,
    AxumJson(req): AxumJson<VerifySubmissionRequest>,
) -> Response {
    let _permit = match acquire_proof_slot(&state).await {
        Ok(permit) => permit,
        Err(ProofSlotAcquireError::QueueFull) => {
            return service_unavailable(
                "bridge proof verification request queue is full; retry later",
                "SERVER_BUSY_QUEUE_FULL",
            );
        }
        Err(ProofSlotAcquireError::QueueTimeout) => {
            return service_unavailable(
                "bridge proof verification capacity is saturated; queue wait timed out",
                "SERVER_BUSY_QUEUE_TIMEOUT",
            );
        }
    };

    let bundle_bytes = match decode_hex_bounded(
        "bundle_hex",
        &req.bundle_hex,
        MAX_BRIDGE_SUBMISSION_BUNDLE_BYTES,
    ) {
        Ok(bytes) => bytes,
        Err(err) => return hex_request_error(err, "INVALID_BRIDGE_SUBMISSION"),
    };

    match verify_submission_bytes(&bundle_bytes) {
        Ok(response) => (StatusCode::OK, AxumJson(response)).into_response(),
        Err(err) => bad_request(err, "INVALID_BRIDGE_SUBMISSION"),
    }
}

#[cfg(feature = "pq-signing")]
async fn verify_signed_submission(
    State(state): State<Arc<AppState>>,
    AxumJson(req): AxumJson<VerifySignedSubmissionRequest>,
) -> Response {
    let _permit = match acquire_proof_slot(&state).await {
        Ok(permit) => permit,
        Err(ProofSlotAcquireError::QueueFull) => {
            return service_unavailable(
                "bridge signed-submission verification request queue is full; retry later",
                "SERVER_BUSY_QUEUE_FULL",
            );
        }
        Err(ProofSlotAcquireError::QueueTimeout) => {
            return service_unavailable(
                "bridge signed-submission verification capacity is saturated; queue wait timed out",
                "SERVER_BUSY_QUEUE_TIMEOUT",
            );
        }
    };

    let signed_bundle_bytes = match decode_hex_bounded(
        "signed_bundle_hex",
        &req.signed_bundle_hex,
        MAX_BRIDGE_SUBMISSION_BUNDLE_BYTES,
    ) {
        Ok(bytes) => bytes,
        Err(err) => return hex_request_error(err, "INVALID_PQ_SIGNED_BRIDGE_SUBMISSION"),
    };

    match verify_signed_submission_bytes(&signed_bundle_bytes) {
        Ok(response) => (StatusCode::OK, AxumJson(response)).into_response(),
        Err(err) => bad_request(err, "INVALID_PQ_SIGNED_BRIDGE_SUBMISSION"),
    }
}

async fn verify_submission_for_request(
    State(state): State<Arc<AppState>>,
    AxumJson(req): AxumJson<VerifySubmissionForRequestRequest>,
) -> Response {
    let _permit = match acquire_proof_slot(&state).await {
        Ok(permit) => permit,
        Err(ProofSlotAcquireError::QueueFull) => {
            return service_unavailable(
                "bridge proof verification request queue is full; retry later",
                "SERVER_BUSY_QUEUE_FULL",
            );
        }
        Err(ProofSlotAcquireError::QueueTimeout) => {
            return service_unavailable(
                "bridge proof verification capacity is saturated; queue wait timed out",
                "SERVER_BUSY_QUEUE_TIMEOUT",
            );
        }
    };

    let bundle_bytes = match decode_hex_bounded(
        "bundle_hex",
        &req.bundle_hex,
        MAX_BRIDGE_SUBMISSION_BUNDLE_BYTES,
    ) {
        Ok(bytes) => bytes,
        Err(err) => return hex_request_error(err, "INVALID_BRIDGE_SUBMISSION"),
    };

    let typed_request = match build_typed_request(&req.witness, &req.statement) {
        Ok(request) => request,
        Err(err) => return bad_request(err, "INVALID_BRIDGE_REQUEST"),
    };

    match verify_submission_bytes_for_request(&bundle_bytes, &typed_request, req.allow_legacy) {
        Ok(response) => (StatusCode::OK, AxumJson(response)).into_response(),
        Err(err) => bad_request(err, "INVALID_BRIDGE_SUBMISSION"),
    }
}

async fn inspect_submission(
    State(state): State<Arc<AppState>>,
    AxumJson(req): AxumJson<InspectSubmissionRequest>,
) -> Response {
    let _permit = match acquire_proof_slot(&state).await {
        Ok(permit) => permit,
        Err(ProofSlotAcquireError::QueueFull) => {
            return service_unavailable(
                "bridge proof inspection request queue is full; retry later",
                "SERVER_BUSY_QUEUE_FULL",
            );
        }
        Err(ProofSlotAcquireError::QueueTimeout) => {
            return service_unavailable(
                "bridge proof inspection capacity is saturated; queue wait timed out",
                "SERVER_BUSY_QUEUE_TIMEOUT",
            );
        }
    };

    let bundle_bytes = match decode_hex_bounded(
        "bundle_hex",
        &req.bundle_hex,
        MAX_BRIDGE_SUBMISSION_BUNDLE_BYTES,
    ) {
        Ok(bytes) => bytes,
        Err(err) => return hex_request_error(err, "INVALID_BRIDGE_SUBMISSION"),
    };

    match inspect_submission_bytes(&bundle_bytes, req.allow_legacy) {
        Ok(response) => (StatusCode::OK, AxumJson(response)).into_response(),
        Err(err) => bad_request(err, "INVALID_BRIDGE_SUBMISSION"),
    }
}

fn validate_request(req: &ProofRequest) -> std::result::Result<ValidatedProofRequest, String> {
    let typed_request = build_typed_request(&req.witness, &req.statement)?;
    typed_request.validate().map_err(|err| err.to_string())?;

    let public_inputs_hash = typed_request.statement.public_inputs.public_inputs_hash();
    let witness_hash = typed_request
        .witness
        .witness_hash()
        .map_err(|err| err.to_string())?;
    let statement_hash = typed_request
        .statement
        .statement_hash()
        .map_err(|err| err.to_string())?;
    let request_hash = typed_request
        .request_hash()
        .map_err(|err| err.to_string())?;

    Ok(ValidatedProofRequest {
        header_rlp: typed_request.witness.header_rlp.clone(),
        parent_hash: typed_request.witness.parent_hash,
        public_inputs_hash,
        witness_hash,
        statement_hash,
        request_hash,
    })
}

fn inspect_request_payload(
    req: &InspectRequestPayload,
) -> std::result::Result<InspectRequestResponse, String> {
    let typed_request = build_typed_request(&req.witness, &req.statement)?;
    typed_request.validate().map_err(|err| err.to_string())?;

    Ok(InspectRequestResponse {
        chain_id: typed_request.witness.chain_id.clone(),
        block_number: typed_request.witness.number,
        parent_hash: hex_prefixed(&typed_request.witness.parent_hash),
        header_rlp_size: typed_request.witness.header_rlp.len(),
        header_rlp_hash: hex_prefixed(&typed_request.witness.header_rlp_hash()),
        public_inputs_hash: hex_prefixed(
            &typed_request.statement.public_inputs.public_inputs_hash(),
        ),
        statement_hash: hex_prefixed(
            &typed_request
                .statement
                .statement_hash()
                .map_err(|err| err.to_string())?,
        ),
        witness_hash: hex_prefixed(
            &typed_request
                .witness
                .witness_hash()
                .map_err(|err| err.to_string())?,
        ),
        request_hash: hex_prefixed(
            &typed_request
                .request_hash()
                .map_err(|err| err.to_string())?,
        ),
        proof_header: typed_request.statement.proof_header,
    })
}

fn inspect_proof_bytes(proof: &[u8]) -> std::result::Result<InspectProofResponse, String> {
    let layout = BridgeBinaryProofLayout::parse(proof).map_err(|err| err.to_string())?;
    let binary_proof_hash = BridgePublicInputs::binary_proof_hash(proof);
    let public_inputs = InspectPublicInputsResponse {
        src_root: hex_prefixed(&layout.public_inputs.src_root),
        dst_root: hex_prefixed(&layout.public_inputs.dst_root),
        msg_hash: hex_prefixed(&layout.public_inputs.msg_hash),
        timestamp: layout.public_inputs.timestamp,
    };

    Ok(InspectProofResponse {
        header: layout.header,
        fri_root: hex_prefixed(&layout.fri_root),
        query_data_size: layout.query_data_size,
        query_data_end: layout.query_data_end,
        has_explicit_public_inputs_tail: layout.has_explicit_public_inputs_tail,
        canonical_size: BridgeBinaryProofLayout::canonical_size(layout.header),
        fri_root_binding_goldilocks: layout.fri_root_binding_goldilocks(),
        binary_proof_hash: hex_prefixed(&binary_proof_hash),
        structured_proof_hash: hex_prefixed(&layout.structured_proof_hash()),
        public_inputs_hash: hex_prefixed(&layout.public_inputs.public_inputs_hash()),
        public_inputs,
    })
}

fn verify_submission_bytes(
    bundle_bytes: &[u8],
) -> std::result::Result<VerifySubmissionResponse, String> {
    let bundle = BridgeSubmissionBundle::decode(bundle_bytes).map_err(|err| err.to_string())?;
    bundle.verify().map_err(|err| err.to_string())?;

    Ok(VerifySubmissionResponse {
        verified: true,
        verification_scope: SubmissionScope::PrototypeExactBinding,
        bridge_statement_hash: hex_prefixed(&bundle.bridge_statement_hash),
        bridge_binary_proof_hash: hex_prefixed(&bundle.bridge_binary_proof_hash),
        aggregated_bundle_hash: hex_prefixed(&bundle.aggregated_bundle_hash),
    })
}

#[cfg(feature = "pq-signing")]
fn verify_signed_submission_bytes(
    signed_bundle_bytes: &[u8],
) -> std::result::Result<VerifySignedSubmissionResponse, String> {
    let signed = PqSignedBridgeSubmissionBundle::decode(signed_bundle_bytes)
        .map_err(|err| err.to_string())?;
    let signature_calldata_gas = signed.signature_calldata_gas;
    let bundle = signed.verify().map_err(|err| err.to_string())?;

    Ok(VerifySignedSubmissionResponse {
        verified: true,
        verification_scope: SubmissionScope::PrototypeSignedExactBinding,
        bridge_statement_hash: hex_prefixed(&bundle.bridge_statement_hash),
        bridge_binary_proof_hash: hex_prefixed(&bundle.bridge_binary_proof_hash),
        aggregated_bundle_hash: hex_prefixed(&bundle.aggregated_bundle_hash),
        signature_calldata_gas,
    })
}

fn verify_submission_bytes_for_request(
    bundle_bytes: &[u8],
    request: &BridgeProofRequest,
    allow_legacy: bool,
) -> std::result::Result<VerifySubmissionForRequestResponse, String> {
    let bundle = BridgeSubmissionBundle::decode(bundle_bytes).map_err(|err| err.to_string())?;
    if allow_legacy {
        bundle
            .verify_legacy_compatible_with_request(request)
            .map_err(|err| err.to_string())?;
    } else {
        bundle
            .verify_with_request(request)
            .map_err(|err| err.to_string())?;
    }

    Ok(VerifySubmissionForRequestResponse {
        verified: true,
        verification_scope: if allow_legacy {
            SubmissionScope::PrototypeLegacyCompatibleBinding
        } else {
            SubmissionScope::PrototypeExactBinding
        },
        bridge_statement_hash: hex_prefixed(&bundle.bridge_statement_hash),
        bridge_binary_proof_hash: hex_prefixed(&bundle.bridge_binary_proof_hash),
        aggregated_bundle_hash: hex_prefixed(&bundle.aggregated_bundle_hash),
        statement_hash: hex_prefixed(
            &request
                .statement
                .statement_hash()
                .map_err(|err| err.to_string())?,
        ),
        witness_hash: hex_prefixed(
            &request
                .witness
                .witness_hash()
                .map_err(|err| err.to_string())?,
        ),
        request_hash: hex_prefixed(&request.request_hash().map_err(|err| err.to_string())?),
    })
}

fn inspect_submission_bytes(
    bundle_bytes: &[u8],
    allow_legacy: bool,
) -> std::result::Result<InspectSubmissionResponse, String> {
    let bundle = BridgeSubmissionBundle::decode(bundle_bytes).map_err(|err| err.to_string())?;
    let inspection = if allow_legacy {
        bundle.inspect_legacy_compatible()
    } else {
        bundle.inspect()
    }
    .map_err(|err| err.to_string())?;
    Ok(map_submission_inspection(&inspection))
}

fn build_generated_proof_response(
    req: &ProofRequest,
    generated: &GeneratedStructuredProof,
) -> GenerateProofResponse {
    let public_inputs = &req.statement.public_inputs;
    GenerateProofResponse {
        proof_bytes: hex_prefixed(&generated.encoded),
        public_inputs: vec![
            hex_prefixed(&public_inputs.src_root),
            hex_prefixed(&public_inputs.dst_root),
            hex_prefixed(&public_inputs.msg_hash),
            format!("0x{:x}", public_inputs.timestamp),
        ],
        circuit_version: STRUCTURED_BRIDGE_CIRCUIT_VERSION.to_string(),
    }
}

fn build_generated_structured_proof(
    req: &ProofRequest,
    validated: &ValidatedProofRequest,
) -> std::result::Result<GeneratedStructuredProof, String> {
    let proof_header = req.statement.proof_header;
    let tree_depth = proof_header.num_layers;
    if tree_depth == 0 || tree_depth > BRIDGE_MAX_MERKLE_DEPTH {
        return Err(format!(
            "proof_header.num_layers must be in 1..={}, got {}",
            BRIDGE_MAX_MERKLE_DEPTH, tree_depth
        ));
    }
    if proof_header.num_queries != BRIDGE_FRI_NUM_QUERIES {
        return Err(format!(
            "proof_header.num_queries must equal {}, got {}",
            BRIDGE_FRI_NUM_QUERIES, proof_header.num_queries
        ));
    }
    let query_count = usize::from(proof_header.num_queries);

    let index_seed = u64::from_be_bytes(validated.witness_hash[..8].try_into().expect("len"));
    let index_mask = if tree_depth >= 64 {
        u64::MAX
    } else {
        (1u64 << tree_depth) - 1
    };
    let query_index = index_seed & index_mask;
    let mut query_value = u64::from_be_bytes(
        validated.request_hash[validated.request_hash.len() - 8..]
            .try_into()
            .expect("len"),
    );
    query_value %= MERSENNE61_MODULUS;

    let siblings = derive_fri_siblings(validated, tree_depth);
    let fri_root = derive_fri_root(query_index, query_value, &siblings);
    let fri_root_binding_goldilocks = reduce_u256_mod_u64(&fri_root, GOLDILOCKS_MODULUS);

    let u_a = 1u64;
    let u_b = fri_root_binding_goldilocks;
    let u_c = mul_mod_u64(u_a, u_b, GOLDILOCKS_MODULUS);
    let mut witness_eval = u64::from_be_bytes(
        validated.statement_hash[validated.statement_hash.len() - 8..]
            .try_into()
            .expect("len"),
    );
    witness_eval %= GOLDILOCKS_MODULUS;
    if witness_eval == 0 {
        witness_eval = 1;
    }
    let ajtai_a_evals = [1u64, 2, 3, 4];
    let ajtai_c_evals = ajtai_a_evals
        .iter()
        .map(|a| mul_mod_u64(*a, witness_eval, GOLDILOCKS_MODULUS))
        .collect::<Vec<_>>();
    let alpha = u64::from_be_bytes(validated.request_hash[..8].try_into().expect("len"))
        % GOLDILOCKS_MODULUS;

    let sibling_tokens = siblings
        .iter()
        .map(|sibling| Token::FixedBytes(sibling.to_vec()))
        .collect::<Vec<_>>();
    let query_token = Token::Tuple(vec![
        Token::Uint(U256::from(query_index)),
        Token::Uint(U256::from(query_value)),
        Token::Array(sibling_tokens.clone()),
    ]);
    let queries = std::iter::repeat_n(query_token, query_count).collect::<Vec<_>>();

    let fri = Token::Tuple(vec![
        Token::FixedBytes(fri_root.to_vec()),
        Token::Array(queries),
        Token::Uint(U256::from(tree_depth)),
    ]);

    let decider = Token::Tuple(vec![
        Token::Tuple(vec![
            Token::Array(Vec::new()),
            Token::Array(Vec::new()),
            Token::FixedBytes(validated.statement_hash.to_vec()),
            Token::Array(vec![
                Token::Uint(U256::from(u_a)),
                Token::Uint(U256::from(u_b)),
                Token::Uint(U256::from(u_c)),
            ]),
            Token::Array(vec![Token::Uint(U256::from(fri_root_binding_goldilocks))]),
            Token::Uint(U256::from(u64::from_be_bytes(
                validated.request_hash[validated.request_hash.len() - 8..]
                    .try_into()
                    .expect("len"),
            ))),
        ]),
        Token::Array(Vec::new()),
        Token::Tuple(vec![
            Token::Uint(U256::from(1u64)),
            Token::Uint(U256::from(2u64)),
            Token::Uint(U256::from(1u64)),
            Token::Uint(U256::from(3u64)),
            Token::Uint(U256::from(2u64)),
            Token::Uint(U256::from(2u64)),
            Token::Uint(U256::from(0u64)),
            Token::Uint(U256::from(0u64)),
        ]),
    ]);

    let ajtai = Token::Tuple(vec![
        Token::Uint(U256::from(alpha)),
        Token::Array(
            ajtai_c_evals
                .iter()
                .map(|value| Token::Uint(U256::from(*value)))
                .collect::<Vec<_>>(),
        ),
        Token::Array(vec![Token::Uint(U256::from(witness_eval))]),
        Token::Array(
            ajtai_a_evals
                .iter()
                .map(|value| Token::Uint(U256::from(*value)))
                .collect::<Vec<_>>(),
        ),
    ]);

    let public_inputs = &req.statement.public_inputs;
    let inputs = Token::Tuple(vec![
        Token::FixedBytes(public_inputs.src_root.to_vec()),
        Token::FixedBytes(public_inputs.dst_root.to_vec()),
        Token::FixedBytes(public_inputs.msg_hash.to_vec()),
        Token::Uint(U256::from(public_inputs.timestamp)),
    ]);

    let proof = Token::Tuple(vec![fri, decider, ajtai, inputs]);
    let encoded = ethabi::encode(&[proof]);
    if encoded.is_empty() {
        return Err("generated structured bridge proof payload must not be empty".to_string());
    }

    Ok(GeneratedStructuredProof {
        encoded,
        fri_root,
        fri_root_binding_goldilocks,
    })
}

#[cfg(test)]
fn bridge_proof_param_type() -> ParamType {
    ParamType::Tuple(vec![
        ParamType::Tuple(vec![
            ParamType::FixedBytes(32),
            ParamType::Array(Box::new(ParamType::Tuple(vec![
                ParamType::Uint(64),
                ParamType::Uint(64),
                ParamType::Array(Box::new(ParamType::FixedBytes(32))),
            ]))),
            ParamType::Uint(8),
        ]),
        ParamType::Tuple(vec![
            ParamType::Tuple(vec![
                ParamType::Array(Box::new(ParamType::Uint(256))),
                ParamType::Array(Box::new(ParamType::Uint(256))),
                ParamType::FixedBytes(32),
                ParamType::Array(Box::new(ParamType::Uint(256))),
                ParamType::Array(Box::new(ParamType::Uint(256))),
                ParamType::Uint(256),
            ]),
            ParamType::Array(Box::new(ParamType::Uint(256))),
            ParamType::Tuple(vec![
                ParamType::Uint(256),
                ParamType::Uint(256),
                ParamType::Uint(256),
                ParamType::Uint(256),
                ParamType::Uint(256),
                ParamType::Uint(256),
                ParamType::Uint(256),
                ParamType::Uint(256),
            ]),
        ]),
        ParamType::Tuple(vec![
            ParamType::Uint(256),
            ParamType::Array(Box::new(ParamType::Uint(256))),
            ParamType::Array(Box::new(ParamType::Uint(256))),
            ParamType::Array(Box::new(ParamType::Uint(256))),
        ]),
        ParamType::Tuple(vec![
            ParamType::FixedBytes(32),
            ParamType::FixedBytes(32),
            ParamType::FixedBytes(32),
            ParamType::Uint(64),
        ]),
    ])
}

fn derive_fri_siblings(validated: &ValidatedProofRequest, tree_depth: u8) -> Vec<[u8; 32]> {
    (0..usize::from(tree_depth))
        .map(|layer| {
            let mut hasher = Keccak256::new();
            hasher.update(b"bridge_prover_structured_fri_sibling_v1");
            hasher.update(validated.witness_hash);
            hasher.update(validated.statement_hash);
            hasher.update(validated.request_hash);
            hasher.update((layer as u64).to_be_bytes());
            hasher.finalize().into()
        })
        .collect()
}

fn derive_fri_root(query_index: u64, query_value: u64, siblings: &[[u8; 32]]) -> [u8; 32] {
    let mut leaf_preimage = Vec::with_capacity(1 + std::mem::size_of::<u64>());
    leaf_preimage.push(0x00);
    leaf_preimage.extend_from_slice(&query_value.to_be_bytes());
    let mut current: [u8; 32] = Keccak256::digest(leaf_preimage).into();

    for (layer, sibling) in siblings.iter().enumerate() {
        let mut node_preimage = Vec::with_capacity(1 + 32 + 32);
        node_preimage.push(0x01);
        if ((query_index >> layer) & 1) == 0 {
            node_preimage.extend_from_slice(&current);
            node_preimage.extend_from_slice(sibling);
        } else {
            node_preimage.extend_from_slice(sibling);
            node_preimage.extend_from_slice(&current);
        }
        current = Keccak256::digest(node_preimage).into();
    }

    current
}

fn reduce_u256_mod_u64(value: &[u8; 32], modulus: u64) -> u64 {
    let mut acc = 0u128;
    let m = modulus as u128;
    for byte in value {
        acc = ((acc << 8) + u128::from(*byte)) % m;
    }
    acc as u64
}

fn mul_mod_u64(a: u64, b: u64, modulus: u64) -> u64 {
    ((u128::from(a) * u128::from(b)) % u128::from(modulus)) as u64
}

fn build_typed_request(
    witness: &Witness,
    statement: &BridgeStatementRequest,
) -> std::result::Result<BridgeProofRequest, String> {
    let header_rlp = decode_hex_bounded("header_rlp", &witness.header_rlp, MAX_HEADER_RLP_BYTES)?;
    if header_rlp.is_empty() {
        return Err("header_rlp must not be empty".to_string());
    }

    let parent_hash = decode_fixed_hex::<32>("parent_hash", &witness.parent_hash)?;
    Ok(BridgeProofRequest {
        witness: BridgeWitness {
            chain_id: witness.chain_id.clone(),
            number: witness.number,
            parent_hash,
            header_rlp,
        },
        statement: BridgeProofRequestStatement {
            public_inputs: statement.public_inputs.clone(),
            proof_header: statement.proof_header,
        },
    })
}

fn map_submission_inspection(inspection: &BridgeSubmissionInspection) -> InspectSubmissionResponse {
    InspectSubmissionResponse {
        bridge_statement_hash: hex_prefixed(&inspection.bridge_statement_hash),
        bridge_binary_proof_hash: hex_prefixed(&inspection.bridge_binary_proof_hash),
        aggregated_bundle_hash: hex_prefixed(&inspection.aggregated_bundle_hash),
        binding_mode: inspection.binding.mode,
        relation_bound: inspection.binding.mode.is_relation_bound(),
        strict_relation_bound: inspection.binding.mode.is_strict(),
        fri_root_binding_goldilocks: inspection.binding.fri_root_binding_goldilocks,
        aggregated_public_input_len: inspection.binding.aggregated_public_input_len,
        external_binding_hash: hex_prefixed(&inspection.binding.external_binding_hash),
    }
}

fn decode_hex_bounded(
    field_name: &str,
    value: &str,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, String> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    if trimmed.is_empty() {
        return Err(format!("{field_name} must not be empty"));
    }
    if trimmed.len() > max_bytes.saturating_mul(2) {
        return Err(format!(
            "{field_name} exceeds the maximum supported size of {max_bytes} bytes"
        ));
    }
    hex::decode(trimmed).map_err(|_| format!("{field_name} must be valid hex"))
}

fn decode_fixed_hex<const N: usize>(
    field_name: &str,
    value: &str,
) -> std::result::Result<[u8; N], String> {
    let bytes = decode_hex_bounded(field_name, value, N)?;
    if bytes.len() != N {
        return Err(format!(
            "{field_name} must decode to exactly {N} bytes, got {}",
            bytes.len()
        ));
    }

    let mut fixed = [0u8; N];
    fixed.copy_from_slice(&bytes);
    Ok(fixed)
}

fn bad_request(message: impl Into<String>, code: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        AxumJson(ErrorResponse {
            error: message.into(),
            code: code.to_string(),
        }),
    )
        .into_response()
}

fn payload_error(message: impl Into<String>, code: &str) -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        AxumJson(ErrorResponse {
            error: message.into(),
            code: code.to_string(),
        }),
    )
        .into_response()
}

fn hex_request_error(message: String, code: &str) -> Response {
    if message.contains("exceeds the maximum supported size") {
        payload_error(message, code)
    } else {
        bad_request(message, code)
    }
}

fn service_unavailable(message: impl Into<String>, code: &str) -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        AxumJson(ErrorResponse {
            error: message.into(),
            code: code.to_string(),
        }),
    )
        .into_response()
}

fn max_bridge_binary_proof_bytes() -> usize {
    BridgeBinaryProofLayout::canonical_size(BridgeProofHeader::canonical(BRIDGE_MAX_MERKLE_DEPTH))
}

async fn acquire_proof_slot(
    state: &Arc<AppState>,
) -> std::result::Result<OwnedSemaphorePermit, ProofSlotAcquireError> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    let queue_permit = state.queue_slots.clone().try_acquire_owned().map_err(|_| {
        state
            .metrics
            .requests_rejected_queue_full_total
            .fetch_add(1, Ordering::Relaxed);
        ProofSlotAcquireError::QueueFull
    })?;

    let acquire_result = tokio::time::timeout(
        state.queue_wait_timeout,
        state.proof_slots.clone().acquire_owned(),
    )
    .await;
    drop(queue_permit);

    match acquire_result {
        Ok(Ok(permit)) => {
            state
                .metrics
                .requests_admitted_total
                .fetch_add(1, Ordering::Relaxed);
            Ok(permit)
        }
        _ => {
            state
                .metrics
                .requests_rejected_queue_timeout_total
                .fetch_add(1, Ordering::Relaxed);
            Err(ProofSlotAcquireError::QueueTimeout)
        }
    }
}

fn hex_prefixed(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

async fn health_check() -> StatusCode {
    StatusCode::OK
}

async fn metrics(State(state): State<Arc<AppState>>) -> Response {
    let max_concurrent_requests = state.max_concurrent_proof_work.max(1);
    let max_queued_requests = state.max_queued_proof_work.max(1);
    let in_flight_requests = max_concurrent_requests.saturating_sub(
        state
            .proof_slots
            .available_permits()
            .min(max_concurrent_requests),
    );
    let queued_requests = max_queued_requests.saturating_sub(
        state
            .queue_slots
            .available_permits()
            .min(max_queued_requests),
    );
    let (system_load_average, available_memory) = get_system_metrics();
    let response = BridgeMetricsResponse {
        in_flight_requests,
        queued_requests,
        max_concurrent_requests,
        max_queued_requests,
        queue_wait_timeout_ms: state.queue_wait_timeout.as_millis() as u64,
        system_load_average,
        available_memory,
        process_memory_bytes: get_current_memory_usage(),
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
        requests_rejected_replay_domain_total: state
            .metrics
            .requests_rejected_replay_domain_total
            .load(Ordering::Relaxed),
        requests_rejected_profile_total: state
            .metrics
            .requests_rejected_profile_total
            .load(Ordering::Relaxed),
    };
    (StatusCode::OK, AxumJson(response)).into_response()
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use devirgo::{
        DEFAULT_GKR_TRANSCRIPT_DOMAIN, FieldElement, GKRProver, Gate, GateType, Layer,
        LayeredCircuit, Transcript,
    };
    use folding::{
        AggregatedProofBundle, AggregationPipeline, GKRVerifierStatement,
        aggregation::DefaultDecompositionParams,
        ark_ff::{PrimeField, Zero},
        cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT},
    };
    use lattice_prover::bridge_bundle::{BridgeStatement, BridgeSubmissionBundle};
    use lattice_prover::bridge_statement::{
        BRIDGE_FRI_NUM_QUERIES, BRIDGE_PROTOCOL_VERSION, BridgeBinaryProof, BridgeExactBindingMode,
        aggregate_exact_single_bridge_bound_bundle,
        aggregate_exact_single_bridge_statement_bound_bundle_legacy,
    };
    use stark_rings::PolyRing;

    fn sample_request() -> ProofRequest {
        ProofRequest {
            witness: Witness {
                chain_id: "ethereum-mainnet".to_string(),
                number: 123,
                parent_hash: format!("0x{}", "11".repeat(32)),
                header_rlp: format!("0x{}", "ab".repeat(32)),
                extra: std::collections::HashMap::new(),
            },
            statement: BridgeStatementRequest {
                public_inputs: BridgePublicInputs {
                    src_root: [0x22; 32],
                    dst_root: [0x33; 32],
                    msg_hash: [0x44; 32],
                    timestamp: 123456789,
                },
                proof_header: BridgeProofHeader {
                    version: BRIDGE_PROTOCOL_VERSION,
                    num_queries: BRIDGE_FRI_NUM_QUERIES,
                    num_layers: 12,
                    flags: 0,
                },
            },
        }
    }

    fn build_exact_aggregated_bundle() -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");

        let mut transcript = Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");

        let statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            DEFAULT_GKR_TRANSCRIPT_DOMAIN,
        );
        let public_output = statement
            .expected_public_output()
            .expect("statement output should evaluate");
        let preview_output = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults()
        .aggregate_statement_exact_single(proof.clone(), statement.clone(), public_output.clone())
        .expect("preview exact bridge aggregation should succeed");
        let binding = goldilocks_public_input_to_u64(
            preview_output
                .public_inputs
                .first()
                .cloned()
                .expect("preview exact bridge output should expose first public input"),
        );
        let header = BridgeProofHeader::canonical(1);
        let mut fri_root = [0u8; 32];
        fri_root[24..32].copy_from_slice(&binding.to_be_bytes());
        let bridge_proof = BridgeBinaryProof {
            header,
            fri_root,
            query_data: vec![0xAA; BridgeBinaryProofLayout::query_data_size(header)],
            public_inputs: sample_request().statement.public_inputs,
        };

        aggregate_exact_single_bridge_bound_bundle(proof, statement, public_output, &bridge_proof)
            .expect("bundle should encode")
    }

    fn build_submission_bundle_bytes() -> Vec<u8> {
        let aggregated_bundle = build_exact_aggregated_bundle();
        let bundle =
            AggregatedProofBundle::decode(&aggregated_bundle).expect("bundle should decode");
        let output = bundle
            .into_output::<GoldilocksRingNTT>()
            .expect("bundle should validate");
        let binding = goldilocks_public_input_to_u64(
            output
                .public_inputs
                .first()
                .cloned()
                .expect("bundle should expose first public input"),
        );

        let mut fri_root = [0u8; 32];
        fri_root[24..32].copy_from_slice(&binding.to_be_bytes());
        let header = BridgeProofHeader::canonical(1);
        let statement = BridgeStatement {
            bridge_proof: BridgeBinaryProof {
                header,
                fri_root,
                query_data: vec![0xAA; BridgeBinaryProofLayout::query_data_size(header)],
                public_inputs: sample_request().statement.public_inputs,
            },
        };

        BridgeSubmissionBundle::new(statement, aggregated_bundle)
            .expect("submission bundle should build")
            .encode()
            .expect("submission bundle should encode")
    }

    #[cfg(feature = "pq-signing")]
    fn build_signed_submission_bundle_bytes() -> Vec<u8> {
        let bundle = BridgeSubmissionBundle::decode(&build_submission_bundle_bytes())
            .expect("submission bundle should decode");
        let keypair = pq_signing::PqKeypair::from_seed(
            pq_signing::PqAlgorithm::Dilithium3,
            b"bridge-prover-signed-submission-test",
        );
        PqSignedBridgeSubmissionBundle::new(&bundle, &keypair)
            .expect("signed submission bundle should build")
            .encode()
            .expect("signed submission bundle should encode")
    }

    fn build_submission_bundle_bytes_statement_legacy() -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");

        let mut transcript = Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");

        let statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            DEFAULT_GKR_TRANSCRIPT_DOMAIN,
        );
        let public_output = statement
            .expected_public_output()
            .expect("statement output should evaluate");
        let preview_output = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults()
        .aggregate_statement_exact_single(proof.clone(), statement.clone(), public_output.clone())
        .expect("preview exact bridge aggregation should succeed");
        let binding = goldilocks_public_input_to_u64(
            preview_output
                .public_inputs
                .first()
                .cloned()
                .expect("preview exact bridge output should expose first public input"),
        );
        let header = BridgeProofHeader::canonical(1);
        let mut fri_root = [0u8; 32];
        fri_root[24..32].copy_from_slice(&binding.to_be_bytes());
        let bridge_proof = BridgeBinaryProof {
            header,
            fri_root,
            query_data: vec![0xAA; BridgeBinaryProofLayout::query_data_size(header)],
            public_inputs: sample_request().statement.public_inputs,
        };

        let aggregated_bundle = aggregate_exact_single_bridge_statement_bound_bundle_legacy(
            proof,
            statement,
            public_output,
            &bridge_proof,
        )
        .expect("legacy statement-bound bundle should encode");

        let statement = BridgeStatement { bridge_proof };
        BridgeSubmissionBundle::new_legacy_compatible(statement, aggregated_bundle)
            .expect("legacy submission bundle should build")
            .encode()
            .expect("legacy submission bundle should encode")
    }

    fn request_for_submission_bundle(bundle_bytes: &[u8]) -> ProofRequest {
        let bundle =
            BridgeSubmissionBundle::decode(bundle_bytes).expect("submission bundle should decode");
        ProofRequest {
            witness: sample_request().witness,
            statement: BridgeStatementRequest {
                public_inputs: bundle.bridge_statement.bridge_proof.public_inputs.clone(),
                proof_header: bundle.bridge_statement.bridge_proof.header,
            },
        }
    }

    fn goldilocks_public_input_to_u64(value: GoldilocksRingNTT) -> u64 {
        let coeff = value.coeffs()[0];
        debug_assert!(coeff.c1.is_zero());
        debug_assert!(coeff.c2.is_zero());
        coeff.c0.into_bigint().0[0]
    }

    #[test]
    fn validate_request_accepts_typed_bridge_statement() {
        let req = sample_request();

        let validated = validate_request(&req).expect("request should validate");
        assert_eq!(validated.parent_hash, [0x11; 32]);
        assert_eq!(validated.header_rlp, vec![0xab; 32]);
        assert_eq!(
            validated.public_inputs_hash,
            req.statement.public_inputs.public_inputs_hash()
        );
        assert_ne!(validated.witness_hash, [0u8; 32]);
        assert_ne!(validated.statement_hash, [0u8; 32]);
        assert_ne!(validated.request_hash, [0u8; 32]);
    }

    #[test]
    fn validate_request_rejects_invalid_parent_hash_length() {
        let mut req = sample_request();
        req.witness.parent_hash = "0x1234".to_string();

        let err = validate_request(&req).expect_err("short parent hash must fail");
        assert!(err.contains("parent_hash"));
    }

    #[test]
    fn validate_request_rejects_invalid_bridge_header() {
        let mut req = sample_request();
        req.statement.proof_header.version += 1;

        let err = validate_request(&req).expect_err("invalid header must fail");
        assert!(err.contains("protocol version"));
    }

    #[test]
    fn inspect_request_payload_reports_typed_request_hashes() {
        let req = InspectRequestPayload {
            witness: sample_request().witness,
            statement: sample_request().statement,
        };

        let response = inspect_request_payload(&req).expect("request should inspect");
        assert_eq!(response.chain_id, "ethereum-mainnet");
        assert_eq!(response.block_number, 123);
        assert_eq!(response.header_rlp_size, 32);
        assert!(response.parent_hash.starts_with("0x"));
        assert!(response.header_rlp_hash.starts_with("0x"));
        assert!(response.public_inputs_hash.starts_with("0x"));
        assert!(response.statement_hash.starts_with("0x"));
        assert!(response.witness_hash.starts_with("0x"));
        assert!(response.request_hash.starts_with("0x"));
    }

    #[test]
    fn generate_structured_bridge_proof_is_abi_decodable_and_request_bound() {
        let req = sample_request();
        let validated = validate_request(&req).expect("request should validate");
        let generated = build_generated_structured_proof(&req, &validated)
            .expect("structured bridge proof should generate");

        assert!(!generated.encoded.is_empty());
        assert_ne!(generated.fri_root, [0u8; 32]);
        assert!(generated.fri_root_binding_goldilocks < GOLDILOCKS_MODULUS);

        let decoded = ethabi::decode(&[bridge_proof_param_type()], &generated.encoded)
            .expect("generated proof must decode as a BridgeProof tuple");
        let Token::Tuple(proof) = decoded.first().cloned().expect("proof tuple must exist") else {
            panic!("decoded proof must be a tuple");
        };

        let Token::Tuple(fri) = proof[0].clone() else {
            panic!("FRI section must be a tuple");
        };
        let Token::Array(queries) = fri[1].clone() else {
            panic!("FRI queries must be an array");
        };
        assert_eq!(queries.len(), usize::from(BRIDGE_FRI_NUM_QUERIES));
        let Token::Uint(depth) = fri[2].clone() else {
            panic!("FRI depth must be uint");
        };
        assert_eq!(
            depth.as_u32(),
            u32::from(req.statement.proof_header.num_layers)
        );

        let Token::Tuple(decider) = proof[1].clone() else {
            panic!("Decider section must be a tuple");
        };
        let Token::Tuple(accumulator) = decider[0].clone() else {
            panic!("Accumulator must be a tuple");
        };
        let Token::Array(acc_public_inputs) = accumulator[4].clone() else {
            panic!("Accumulator public inputs must be an array");
        };
        assert_eq!(acc_public_inputs.len(), 1);
        let Token::Uint(binding) = acc_public_inputs[0].clone() else {
            panic!("Accumulator binding must be uint");
        };
        assert_eq!(binding, U256::from(generated.fri_root_binding_goldilocks));

        let Token::Tuple(inputs) = proof[3].clone() else {
            panic!("Bridge inputs must be a tuple");
        };
        let Token::FixedBytes(msg_hash) = inputs[2].clone() else {
            panic!("msg_hash must be bytes32");
        };
        assert_eq!(msg_hash, req.statement.public_inputs.msg_hash.to_vec());
        let Token::Uint(timestamp) = inputs[3].clone() else {
            panic!("timestamp must be uint64");
        };
        assert_eq!(timestamp.as_u64(), req.statement.public_inputs.timestamp);
    }

    #[test]
    fn generate_proof_response_matches_relayer_shape() {
        let req = sample_request();
        let validated = validate_request(&req).expect("request should validate");
        let generated = build_generated_structured_proof(&req, &validated)
            .expect("structured bridge proof should generate");
        let response = build_generated_proof_response(&req, &generated);

        assert!(response.proof_bytes.starts_with("0x"));
        assert_eq!(response.public_inputs.len(), 4);
        assert_eq!(response.public_inputs[0], format!("0x{}", "22".repeat(32)));
        assert_eq!(response.public_inputs[1], format!("0x{}", "33".repeat(32)));
        assert_eq!(response.public_inputs[2], format!("0x{}", "44".repeat(32)));
        assert_eq!(
            response.public_inputs[3],
            format!("0x{:x}", req.statement.public_inputs.timestamp)
        );
        assert_eq!(
            response.circuit_version,
            STRUCTURED_BRIDGE_CIRCUIT_VERSION.to_string()
        );
    }

    #[test]
    fn inspect_proof_bytes_reports_canonical_bridge_layout() {
        let header = BridgeProofHeader::canonical(2);
        let proof = BridgeBinaryProof {
            header,
            fri_root: [0x55; 32],
            query_data: vec![0xAA; BridgeBinaryProofLayout::query_data_size(header)],
            public_inputs: sample_request().statement.public_inputs,
        }
        .encode()
        .expect("canonical proof should encode");

        let response = inspect_proof_bytes(&proof).expect("proof should inspect");
        assert_eq!(response.header, header);
        assert!(response.has_explicit_public_inputs_tail);
        assert_eq!(
            response.query_data_size,
            BridgeBinaryProofLayout::query_data_size(header)
        );
        assert_eq!(
            response.canonical_size,
            BridgeBinaryProofLayout::canonical_size(header)
        );
        assert_eq!(response.public_inputs.timestamp, 123456789);
    }

    #[test]
    fn inspect_proof_bytes_detects_overlapping_tail_layout() {
        let header = BridgeProofHeader::canonical(1);
        let query_data = vec![0x77; BridgeBinaryProofLayout::query_data_size(header)];

        let mut proof = Vec::with_capacity(40 + query_data.len());
        proof.extend_from_slice(&header.encode());
        proof.extend_from_slice(&[0x88; 32]);
        proof.extend_from_slice(&query_data);

        let response = inspect_proof_bytes(&proof).expect("proof should inspect");
        assert!(!response.has_explicit_public_inputs_tail);
        assert_eq!(
            response.public_inputs.src_root,
            format!("0x{}", "77".repeat(32))
        );
    }

    #[test]
    fn verify_submission_bytes_accepts_valid_bridge_submission_bundle() {
        let bytes = build_submission_bundle_bytes();

        let response = verify_submission_bytes(&bytes).expect("submission bundle should verify");
        assert!(response.verified);
        assert_eq!(response.verification_scope, SubmissionScope::PrototypeExactBinding);
        assert!(response.bridge_statement_hash.starts_with("0x"));
        assert!(response.bridge_binary_proof_hash.starts_with("0x"));
        assert!(response.aggregated_bundle_hash.starts_with("0x"));
    }

    #[test]
    #[cfg(feature = "pq-signing")]
    fn verify_signed_submission_bytes_accepts_pq_signed_bridge_submission_bundle() {
        let bytes = build_signed_submission_bundle_bytes();

        let response =
            verify_signed_submission_bytes(&bytes).expect("signed submission bundle should verify");
        assert!(response.verified);
        assert_eq!(response.verification_scope, SubmissionScope::PrototypeSignedExactBinding);
        assert!(response.bridge_statement_hash.starts_with("0x"));
        assert!(response.bridge_binary_proof_hash.starts_with("0x"));
        assert!(response.aggregated_bundle_hash.starts_with("0x"));
        assert!(response.signature_calldata_gas > 0);
    }

    #[test]
    #[cfg(feature = "pq-signing")]
    fn verify_signed_submission_bytes_rejects_unsigned_bridge_submission_bundle() {
        let bytes = build_submission_bundle_bytes();

        let error = verify_signed_submission_bytes(&bytes)
            .expect_err("unsigned bridge submission must be rejected by signed endpoint");
        assert!(
            error.contains("serialization error")
                || error.contains("unsupported PQ signed submission version"),
            "unexpected unsigned-submission error: {error}"
        );
    }

    #[test]
    #[cfg(feature = "pq-signing")]
    fn verify_signed_submission_bytes_rejects_mutated_signature() {
        let mut signed =
            PqSignedBridgeSubmissionBundle::decode(&build_signed_submission_bundle_bytes())
                .expect("signed submission should decode");
        signed.signature[0] ^= 0x01;
        let bytes = signed
            .encode()
            .expect("mutated signed bundle should encode");

        let error = verify_signed_submission_bytes(&bytes)
            .expect_err("signed endpoint must reject mutated signatures");
        assert!(error.contains("signature verification failed"));
    }

    #[test]
    fn verify_submission_bytes_for_request_accepts_matching_typed_request() {
        let bytes = build_submission_bundle_bytes();
        let req = request_for_submission_bundle(&bytes);
        let typed_request =
            build_typed_request(&req.witness, &req.statement).expect("typed request should build");

        let response = verify_submission_bytes_for_request(&bytes, &typed_request, false)
            .expect("submission bundle should verify against the matching typed request");
        assert!(response.verified);
        assert_eq!(response.verification_scope, SubmissionScope::PrototypeExactBinding);
        assert!(response.statement_hash.starts_with("0x"));
        assert!(response.witness_hash.starts_with("0x"));
        assert!(response.request_hash.starts_with("0x"));
    }

    #[test]
    fn verify_submission_bytes_for_request_rejects_mismatched_typed_request_statement() {
        let bytes = build_submission_bundle_bytes();
        let mut req = request_for_submission_bundle(&bytes);
        req.statement.public_inputs.timestamp ^= 1;
        let typed_request =
            build_typed_request(&req.witness, &req.statement).expect("typed request should build");

        let error = verify_submission_bytes_for_request(&bytes, &typed_request, false)
            .expect_err("submission bundle must reject a mismatched typed request statement");
        assert!(error.contains("bridge public inputs"));
    }

    #[test]
    fn inspect_submission_bytes_reports_strict_binding_mode() {
        let bytes = build_submission_bundle_bytes();

        let response =
            inspect_submission_bytes(&bytes, false).expect("submission bundle should inspect");
        assert_eq!(
            response.binding_mode,
            BridgeExactBindingMode::RelationBoundTypedBinaryProof
        );
        assert!(response.relation_bound);
        assert!(response.strict_relation_bound);
        assert!(response.external_binding_hash.starts_with("0x"));
    }

    #[test]
    fn inspect_submission_bytes_reports_legacy_statement_binding_when_allowed() {
        let bytes = build_submission_bundle_bytes_statement_legacy();

        let response = inspect_submission_bytes(&bytes, true)
            .expect("legacy submission bundle should inspect when legacy is allowed");
        assert_eq!(
            response.binding_mode,
            BridgeExactBindingMode::RelationBoundTypedStatementLegacy
        );
        assert!(response.relation_bound);
        assert!(!response.strict_relation_bound);

        let error = inspect_submission_bytes(&bytes, false)
            .expect_err("strict submission inspection should reject legacy bindings");
        assert!(error.contains("relation-bound"));
    }

    #[test]
    fn verify_submission_bytes_rejects_mismatched_fri_binding() {
        let mut bundle = BridgeSubmissionBundle::decode(&build_submission_bundle_bytes())
            .expect("submission bundle should decode");
        bundle.bridge_statement.bridge_proof.fri_root[31] ^= 0x01;
        bundle.bridge_statement_hash = bundle
            .bridge_statement
            .statement_hash()
            .expect("statement hash should recompute");
        bundle.bridge_binary_proof_hash = bundle
            .bridge_statement
            .bridge_proof
            .binary_proof_hash()
            .expect("bridge proof hash should recompute");
        let bytes = bundle.encode().expect("tampered bundle should encode");

        let error =
            verify_submission_bytes(&bytes).expect_err("mismatched FRI binding must be rejected");
        assert!(error.contains("FRI root binding mismatch"));
    }

    #[test]
    fn decode_hex_bounded_rejects_oversized_payload() {
        let oversized = format!("0x{}", "aa".repeat(max_bridge_binary_proof_bytes() + 1));
        let error = decode_hex_bounded("proof_hex", &oversized, max_bridge_binary_proof_bytes())
            .expect_err("oversized proof payload must be rejected");
        assert!(error.contains("exceeds the maximum supported size"));
    }

    #[tokio::test]
    async fn acquire_proof_slot_times_out_when_capacity_is_exhausted() {
        let state = Arc::new(AppState {
            proof_slots: Arc::new(Semaphore::new(1)),
            queue_slots: Arc::new(Semaphore::new(1)),
            queue_wait_timeout: Duration::from_millis(1),
            max_concurrent_proof_work: 1,
            max_queued_proof_work: 1,
            metrics: Arc::new(OperationalMetrics::default()),
            executed_request_hashes: Arc::new(std::sync::Mutex::new(ExecutedReplaySet::new(16))),
            profile_gate: Arc::new(std::sync::Mutex::new(ProfileGate::prototype_v1())),
        });
        let _held = state
            .proof_slots
            .clone()
            .try_acquire_owned()
            .expect("initial permit should be available");

        let error = acquire_proof_slot(&state)
            .await
            .expect_err("second permit must be rejected");
        assert_eq!(error, ProofSlotAcquireError::QueueTimeout);
    }

    #[tokio::test]
    async fn acquire_proof_slot_rejects_when_queue_is_full() {
        let state = Arc::new(AppState {
            proof_slots: Arc::new(Semaphore::new(1)),
            queue_slots: Arc::new(Semaphore::new(1)),
            queue_wait_timeout: Duration::from_millis(10),
            max_concurrent_proof_work: 1,
            max_queued_proof_work: 1,
            metrics: Arc::new(OperationalMetrics::default()),
            executed_request_hashes: Arc::new(std::sync::Mutex::new(ExecutedReplaySet::new(16))),
            profile_gate: Arc::new(std::sync::Mutex::new(ProfileGate::prototype_v1())),
        });
        let _queued = state
            .queue_slots
            .clone()
            .try_acquire_owned()
            .expect("queue permit should be available");

        let error = acquire_proof_slot(&state)
            .await
            .expect_err("queue-full requests must be rejected");
        assert_eq!(error, ProofSlotAcquireError::QueueFull);
    }

    #[tokio::test]
    async fn acquire_proof_slot_metrics_track_admit_and_rejections() {
        let state = Arc::new(AppState {
            proof_slots: Arc::new(Semaphore::new(1)),
            queue_slots: Arc::new(Semaphore::new(1)),
            queue_wait_timeout: Duration::from_millis(1),
            max_concurrent_proof_work: 1,
            max_queued_proof_work: 1,
            metrics: Arc::new(OperationalMetrics::default()),
            executed_request_hashes: Arc::new(std::sync::Mutex::new(ExecutedReplaySet::new(16))),
            profile_gate: Arc::new(std::sync::Mutex::new(ProfileGate::prototype_v1())),
        });

        let held_work = acquire_proof_slot(&state)
            .await
            .expect("first request should be admitted");

        let held_queue = state
            .queue_slots
            .clone()
            .try_acquire_owned()
            .expect("queue permit should be available");
        let queue_full = acquire_proof_slot(&state)
            .await
            .expect_err("queue-full path must reject");
        assert_eq!(queue_full, ProofSlotAcquireError::QueueFull);
        drop(held_queue);

        let queue_timeout = acquire_proof_slot(&state)
            .await
            .expect_err("queue-timeout path must reject");
        assert_eq!(queue_timeout, ProofSlotAcquireError::QueueTimeout);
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
    async fn acquire_proof_slot_sustained_contention_stays_bounded() {
        let state = Arc::new(AppState {
            proof_slots: Arc::new(Semaphore::new(2)),
            queue_slots: Arc::new(Semaphore::new(4)),
            queue_wait_timeout: Duration::from_millis(1),
            max_concurrent_proof_work: 2,
            max_queued_proof_work: 4,
            metrics: Arc::new(OperationalMetrics::default()),
            executed_request_hashes: Arc::new(std::sync::Mutex::new(ExecutedReplaySet::new(16))),
            profile_gate: Arc::new(std::sync::Mutex::new(ProfileGate::prototype_v1())),
        });

        let attempts = 128usize;
        let mut handles = Vec::with_capacity(attempts);
        for _ in 0..attempts {
            let state = state.clone();
            handles.push(tokio::spawn(async move {
                if let Ok(permit) = acquire_proof_slot(&state).await {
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

    #[test]
    fn verify_submission_rejects_oversized_bundle_payload() {
        let oversized = VerifySubmissionRequest {
            bundle_hex: format!("0x{}", "aa".repeat(MAX_BRIDGE_SUBMISSION_BUNDLE_BYTES + 1)),
        };

        let error = decode_hex_bounded(
            "bundle_hex",
            &oversized.bundle_hex,
            MAX_BRIDGE_SUBMISSION_BUNDLE_BYTES,
        )
        .expect_err("oversized bundle payload must be rejected");
        assert!(error.contains("exceeds the maximum supported size"));
    }

    #[test]
    fn executed_replay_set_accepts_first_and_rejects_duplicate() {
        let mut set = ExecutedReplaySet::new(16);
        let h = [7u8; 32];
        assert!(set.insert(h), "first sighting must claim the slot");
        assert!(!set.insert(h), "duplicate must be rejected (invariant I2)");
    }

    #[test]
    fn executed_replay_set_is_bounded_fifo() {
        let cap = 4;
        let mut set = ExecutedReplaySet::new(cap);
        for k in 0..cap as u8 {
            assert!(set.insert([k; 32]));
        }
        // Inserting one more evicts the oldest ([0u8;32]) -> it may be re-inserted,
        // but recent entries stay rejected.
        assert!(set.insert([99u8; 32]));
        assert!(!set.insert([3u8; 32]), "recent entry stays locked");
    }

    #[test]
    fn executed_replay_set_capacity_never_exceeded() {
        let cap = 8;
        let mut set = ExecutedReplaySet::new(cap);
        for k in 0..1000u32 {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&k.to_be_bytes());
            set.insert(h);
            assert!(set.seen.len() <= cap, "bounded memory guarantee violated");
            assert_eq!(set.order.len(), set.seen.len());
        }
    }

    #[test]
    fn revision_profile_does_not_downgrade_explicit_p128() {
        let request = serde_json::to_value(sample_request()).unwrap();
        for pointer in [
            "", "/statement", "/statement/proof_header", "/statement/public_inputs",
        ] {
            let mut value = request.clone();
            value.pointer_mut(pointer).unwrap()["profile"] = serde_json::json!("P128");
            assert!(
                serde_json::from_value::<ProofRequest>(value).is_err(),
                "accepted unknown profile at {pointer}",
            );
        }
        assert!(serde_json::from_value::<VerifySubmissionRequest>(serde_json::json!({
            "bundle_hex": "00", "required_scope": "settlement"
        })).is_err());
    }

    #[test]
    fn profile_gate_allows_prototype_v1() {
        let mut gate = ProfileGate::prototype_v1();
        assert!(gate
            .check_and_take(BRIDGE_PROTOCOL_VERSION, BRIDGE_FRI_NUM_QUERIES, 6)
            .is_ok());
        assert!(gate
            .check_and_take(BRIDGE_PROTOCOL_VERSION, BRIDGE_FRI_NUM_QUERIES, 8)
            .is_ok());
    }

    #[test]
    fn profile_gate_rejects_unknown_profile_absorbing() {
        let mut gate = ProfileGate::prototype_v1();
        assert_eq!(
            gate.check_and_take(BRIDGE_PROTOCOL_VERSION, 147, 6),
            Err("REJECTED_PROFILE")
        );
        assert_eq!(
            gate.check_and_take(BRIDGE_PROTOCOL_VERSION, 96, 6),
            Err("REJECTED_PROFILE")
        );
        // Wrong protocol version -> not on allowlist.
        assert_eq!(
            gate.check_and_take(2, BRIDGE_FRI_NUM_QUERIES, 6),
            Err("REJECTED_PROFILE")
        );
        // Depth beyond the prototype bound.
        assert_eq!(
            gate.check_and_take(BRIDGE_PROTOCOL_VERSION, BRIDGE_FRI_NUM_QUERIES, 9),
            Err("REJECTED_PROFILE")
        );
    }

    #[test]
    fn profile_gate_token_bucket_bursts_then_rate_limits() {
        let mut gate = ProfileGate::prototype_v1();
        // Prototype bucket: burst 256. Drain it.
        for _ in 0..256 {
            assert!(gate
                .check_and_take(BRIDGE_PROTOCOL_VERSION, BRIDGE_FRI_NUM_QUERIES, 6)
                .is_ok());
        }
        // 257th immediate request must hit the rate limit.
        assert_eq!(
            gate.check_and_take(BRIDGE_PROTOCOL_VERSION, BRIDGE_FRI_NUM_QUERIES, 6),
            Err("REJECTED_PROFILE_RATE")
        );
    }

    #[test]
    fn relation_fingerprint_is_deterministic_and_discriminating() {
        let a = relation_fingerprint(1, 24, 6);
        let b = relation_fingerprint(1, 24, 6);
        assert_eq!(a, b, "same profile must map to same fingerprint");
        let c = relation_fingerprint(1, 24, 8);
        let d = relation_fingerprint(2, 24, 6);
        let e = relation_fingerprint(1, 96, 6);
        assert_ne!(a, c);
        assert_ne!(a, d);
        assert_ne!(a, e);
    }
}
