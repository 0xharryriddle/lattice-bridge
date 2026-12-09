//! Shared types for publication artifact reporting.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fixture {
    pub filename: String,
    pub size_bytes: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeRelation {
    pub profile: String,
    pub prover_ms: f64,
    pub verifier_ms: f64,
    pub proof_bytes: u64,
    pub calldata_bytes: u64,
    pub peak_rss_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub baseline: String,
    pub assumption: String,
    pub prover_ms: Option<f64>,
    pub verifier_ms: Option<f64>,
    pub proof_bytes: Option<u64>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamSweep {
    pub fixture: String,
    pub d: u32,
    pub q_bits: u8,
    pub norm_slack: Option<f64>,
    pub fits: bool,
    pub proof_bytes: u64,
    pub calldata_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionSummary {
    pub workload: String,
    pub total: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub p99_latency_ms: Option<f64>,
    pub p99_cpu_us: u64,
    pub p99_queue_ms: u64,
    pub dominant_reject_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub fixtures: Vec<Fixture>,
    pub bridge_relation: Vec<BridgeRelation>,
    pub baselines: Vec<Baseline>,
    pub param_sweep: Vec<ParamSweep>,
    pub admission: Vec<AdmissionSummary>,
}
