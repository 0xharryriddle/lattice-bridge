//! Distributed FRI completion module (M10 WS-6).
//!
//! This crate is intentionally still a simulation harness, not a native
//! distributed FRI prover. The goal is to make the distributed-proof API,
//! health model, metrics, and failure semantics compile and test cleanly while
//! preserving honest placeholder boundaries for the M10 comparison sprint.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::cmp::min;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime};

/// Real distributed proof generation using devirgo's distributed module.
mod real;

/// Distributed FRI prover configuration.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DistributedFriConfig {
    pub num_nodes: usize,
    pub fri_rate: usize,
    pub max_degree: u32,
    pub timeout_seconds: u64,
    pub security_level: SecurityLevel,
}

impl Default for DistributedFriConfig {
    fn default() -> Self {
        Self {
            num_nodes: 4,
            fri_rate: 2,
            max_degree: 1024,
            timeout_seconds: 300,
            security_level: SecurityLevel::Medium,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum SecurityLevel {
    Low,
    Medium,
    High,
}

/// Distributed FRI prover simulation facade.
pub struct DistributedFriProver {
    config: DistributedFriConfig,
    nodes: HashMap<String, NodeInfo>,
    metrics: Arc<Mutex<ProverMetrics>>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    pub id: String,
    pub endpoint: String,
    #[serde(default)]
    pub status: NodeStatus,
    #[serde(default)]
    pub last_heartbeat: Option<u64>, // milliseconds since UNIX epoch
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum NodeStatus {
    Healthy,
    Busy,
    Offline,
}

impl Default for NodeStatus {
    fn default() -> Self {
        NodeStatus::Healthy
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProverMetrics {
    pub proofs_completed: usize,
    pub proofs_failed: usize,
    pub avg_proof_time_ms: f64,
    pub last_reset: SystemTime,
}

impl Default for ProverMetrics {
    fn default() -> Self {
        Self {
            proofs_completed: 0,
            proofs_failed: 0,
            avg_proof_time_ms: 0.0,
            last_reset: SystemTime::now(),
        }
    }
}

impl DistributedFriProver {
    pub fn new() -> Self {
        Self::with_config(DistributedFriConfig::default())
    }

    pub fn with_config(config: DistributedFriConfig) -> Self {
        Self {
            config,
            nodes: HashMap::new(),
            metrics: Arc::new(Mutex::new(ProverMetrics::default())),
        }
    }

    pub fn config(&self) -> &DistributedFriConfig {
        &self.config
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Add or replace a node in the distributed FRI network.
    pub fn add_node(&mut self, id: impl Into<String>, endpoint: impl Into<String>) {
        let id = id.into();
        self.nodes.insert(
            id.clone(),
            NodeInfo {
                id,
                endpoint: endpoint.into(),
                status: NodeStatus::Healthy,
                last_heartbeat: Some(now_millis()),
            },
        );
    }

    /// Remove a node from the distributed FRI network.
    pub fn remove_node(&mut self, id: &str) -> Option<NodeInfo> {
        self.nodes.remove(id)
    }

    /// Mark a node status. Returns an error for unknown nodes so callers cannot
    /// silently assume capacity that is not registered.
    pub fn set_node_status(&mut self, id: &str, status: NodeStatus) -> Result<()> {
        let node = self
            .nodes
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown distributed FRI node: {id}"))?;
        node.status = status;
        node.last_heartbeat = Some(now_millis());
        Ok(())
    }

    /// Get node status.
    pub fn node_status(&self, id: &str) -> Option<NodeStatus> {
        self.nodes.get(id).map(|n| n.status.clone())
    }

    /// Run distributed FRI proving.
    ///
    /// This currently produces a deterministic simulation proof. It is not a
    /// cryptographic FRI transcript and must not be used as publication evidence
    /// beyond harness/API validation.
    pub fn prove_distributed(&self, data: &[u8]) -> Result<Vec<u8>> {
        let node_id = self.select_healthy_node().ok_or_else(|| {
            self.record_failure();
            anyhow!("no healthy nodes available for distributed FRI proving")
        })?;

        let start_time = SystemTime::now();
        let proof = match self.simulate_proof_generation(data, &node_id) {
            Ok(proof) => proof,
            Err(err) => {
                self.record_failure();
                return Err(err);
            }
        };

        let elapsed_ms = start_time
            .elapsed()
            .map(|d| d.as_millis() as f64)
            .unwrap_or(0.0);
        self.record_success(elapsed_ms);

        Ok(proof)
    }

    pub fn select_healthy_node(&self) -> Option<String> {
        self.nodes
            .iter()
            .find_map(|(id, node)| (node.status == NodeStatus::Healthy).then(|| id.clone()))
    }

    /// Simulate proof generation on a node.
    fn simulate_proof_generation(&self, data: &[u8], node_id: &str) -> Result<Vec<u8>> {
        let simulated_delay = match self.config.security_level {
            SecurityLevel::Low => Duration::from_millis(10),
            SecurityLevel::Medium => Duration::from_millis(25),
            SecurityLevel::High => Duration::from_millis(50),
        };
        thread::sleep(simulated_delay);

        let node = self
            .nodes
            .get(node_id)
            .ok_or_else(|| anyhow!("assigned distributed FRI node disappeared: {node_id}"))?;
        if node.status != NodeStatus::Healthy {
            return Err(anyhow!("node {node_id} is no longer healthy"));
        }

        let mut proof = b"DFRI_SIM_V1".to_vec();
        proof.extend_from_slice(&(data.len() as u64).to_le_bytes());
        proof.extend_from_slice(&data[..min(data.len(), 128)]);
        proof.push(0x00);
        Ok(proof)
    }

    /// Get prover metrics.
    pub fn metrics(&self) -> ProverMetrics {
        self.metrics.lock().expect("metrics mutex poisoned").clone()
    }

    /// Reset metrics.
    pub fn reset_metrics(&self) {
        *self.metrics.lock().expect("metrics mutex poisoned") = ProverMetrics::default();
    }

    pub fn record_success(&self, elapsed_ms: f64) {
        let mut metrics = self.metrics.lock().expect("metrics mutex poisoned");
        let completed_before = metrics.proofs_completed as f64;
        metrics.proofs_completed += 1;
        metrics.avg_proof_time_ms = if completed_before == 0.0 {
            elapsed_ms
        } else {
            ((metrics.avg_proof_time_ms * completed_before) + elapsed_ms) / (completed_before + 1.0)
        };
    }

    fn record_failure(&self) {
        self.metrics
            .lock()
            .expect("metrics mutex poisoned")
            .proofs_failed += 1;
    }
}

impl Default for DistributedFriProver {
    fn default() -> Self {
        Self::new()
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distributed_fri_proof_contains_simulation_prefix_and_payload_len() -> Result<()> {
        let mut prover = DistributedFriProver::new();
        prover.add_node("node1", "http://127.0.0.1:8001");
        prover.add_node("node2", "http://127.0.0.1:8002");

        assert_eq!(prover.node_count(), 2);

        let payload = b"test data";
        let proof = prover.prove_distributed(payload)?;
        assert!(proof.starts_with(b"DFRI_SIM_V1"));
        let len_start = b"DFRI_SIM_V1".len();
        let encoded_len = u64::from_le_bytes(proof[len_start..len_start + 8].try_into().unwrap());
        assert_eq!(encoded_len, payload.len() as u64);
        assert!(proof.ends_with(&[0x00]));

        let metrics = prover.metrics();
        assert_eq!(metrics.proofs_completed, 1);
        assert_eq!(metrics.proofs_failed, 0);
        Ok(())
    }

    #[test]
    fn node_management_is_explicit_and_fail_closed() -> Result<()> {
        let mut prover = DistributedFriProver::new();
        prover.add_node("node1", "http://127.0.0.1:8001");
        assert_eq!(prover.node_count(), 1);
        assert_eq!(prover.node_status("node1"), Some(NodeStatus::Healthy));

        prover.set_node_status("node1", NodeStatus::Offline)?;
        assert_eq!(prover.node_status("node1"), Some(NodeStatus::Offline));
        assert!(prover.prove_distributed(b"test data").is_err());
        assert_eq!(prover.metrics().proofs_failed, 1);

        assert!(prover
            .set_node_status("missing", NodeStatus::Healthy)
            .is_err());
        assert!(prover.remove_node("node1").is_some());
        assert_eq!(prover.node_count(), 0);
        Ok(())
    }

    #[test]
    fn metrics_average_and_reset_work() -> Result<()> {
        let mut prover = DistributedFriProver::with_config(DistributedFriConfig {
            security_level: SecurityLevel::Low,
            ..DistributedFriConfig::default()
        });
        prover.add_node("node1", "http://127.0.0.1:8001");

        for _ in 0..3 {
            prover.prove_distributed(b"test data")?;
        }

        let metrics = prover.metrics();
        assert_eq!(metrics.proofs_completed, 3);
        assert_eq!(metrics.proofs_failed, 0);
        assert!(metrics.avg_proof_time_ms >= 0.0);

        prover.reset_metrics();
        let metrics = prover.metrics();
        assert_eq!(metrics.proofs_completed, 0);
        assert_eq!(metrics.proofs_failed, 0);
        assert_eq!(metrics.avg_proof_time_ms, 0.0);
        Ok(())
    }

    #[test]
    fn proof_payload_is_capped_to_keep_simulation_bounded() -> Result<()> {
        let mut prover = DistributedFriProver::with_config(DistributedFriConfig {
            security_level: SecurityLevel::Low,
            ..DistributedFriConfig::default()
        });
        prover.add_node("node1", "http://127.0.0.1:8001");

        let payload = vec![7u8; 1024];
        let proof = prover.prove_distributed(&payload)?;
        assert_eq!(proof.len(), b"DFRI_SIM_V1".len() + 8 + 128 + 1);
        Ok(())
    }
}
