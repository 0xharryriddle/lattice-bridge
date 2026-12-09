//! Configuration System for LatticeBridge Prover
//!
//! This module provides a centralized, configuration-driven approach for all
//! system parameters. Configuration can be loaded from TOML files and overridden
//! via environment variables.
//!
//! # Usage
//!
//! ```rust,ignore
//! use lattice_prover::config::SystemConfig;
//!
//! // Load from file
//! let config = SystemConfig::load("configs/heavy.toml")?;
//!
//! // Or load with environment overrides
//! let config = SystemConfig::load_with_env("configs/default.toml")?;
//! ```
//!
//! # Environment Variable Overrides
//!
//! Environment variables take precedence over TOML values:
//! - `LATTICE_NUM_SIGNATURES` → benchmark.num_signatures
//! - `LATTICE_CIRCUIT_DEPTH` → benchmark.circuit_depth
//! - `LATTICE_GATES_PER_SIG` → benchmark.gates_per_signature
//! - `LATTICE_MEMORY_LIMIT_MB` → benchmark.memory_limit_mb
//! - `LATTICE_FRI_BLOWUP` → prover.fri.blowup_factor
//! - `LATTICE_FRI_QUERIES` → prover.fri.num_queries
//! - `LATTICE_NUM_WORKERS` → network.num_workers

use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::Path;
use thiserror::Error;
use tracing::info;

/// Configuration errors
#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("Config file not found: {0}")]
    FileNotFound(String),

    #[error("Failed to read config file: {0}")]
    ReadError(String),

    #[error("Failed to parse config: {0}")]
    ParseError(String),

    #[error("Invalid configuration: {0}")]
    ValidationError(String),
}

pub type Result<T> = std::result::Result<T, ConfigError>;

// ============================================================================
// Main Configuration Struct
// ============================================================================

/// Root configuration for the entire LatticeBridge system
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SystemConfig {
    /// Prover configuration (Layer 1 + Layer 2)
    #[serde(default)]
    pub prover: ProverConfig,

    /// Benchmark configuration
    #[serde(default)]
    pub benchmark: BenchmarkConfig,

    /// Network configuration for distributed proving
    #[serde(default)]
    pub network: NetworkConfig,

    /// Logging configuration
    #[serde(default)]
    pub logging: LoggingConfig,
}

impl SystemConfig {
    /// Load configuration from a TOML file
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();

        if !path.exists() {
            return Err(ConfigError::FileNotFound(path.display().to_string()));
        }

        let content = fs::read_to_string(path)
            .map_err(|e| ConfigError::ReadError(format!("{}: {}", path.display(), e)))?;

        let config: SystemConfig =
            toml::from_str(&content).map_err(|e| ConfigError::ParseError(e.to_string()))?;

        config.validate()?;

        info!(
            "Loaded config from {}: {} mode ({} signatures, {} gates/sig)",
            path.display(),
            config.benchmark.mode_name(),
            config.benchmark.num_signatures,
            config.benchmark.gates_per_signature
        );

        Ok(config)
    }

    /// Load configuration with environment variable overrides
    pub fn load_with_env<P: AsRef<Path>>(path: P) -> Result<Self> {
        let mut config = Self::load(path)?;
        config.apply_env_overrides();
        config.validate()?;
        Ok(config)
    }

    /// Load default configuration (from configs/default.toml or built-in defaults)
    pub fn load_default() -> Result<Self> {
        let default_path = Path::new("configs/default.toml");
        if default_path.exists() {
            Self::load_with_env(default_path)
        } else {
            let config = Self::default();
            info!(
                "Using built-in default config: {} mode",
                config.benchmark.mode_name()
            );
            Ok(config)
        }
    }

    /// Apply environment variable overrides
    fn apply_env_overrides(&mut self) {
        // Benchmark overrides
        if let Ok(val) = env::var("LATTICE_NUM_SIGNATURES") {
            if let Ok(n) = val.parse() {
                info!("ENV override: num_signatures = {}", n);
                self.benchmark.num_signatures = n;
            }
        }

        if let Ok(val) = env::var("LATTICE_CIRCUIT_DEPTH") {
            if let Ok(n) = val.parse() {
                info!("ENV override: circuit_depth = {}", n);
                self.benchmark.circuit_depth = n;
            }
        }

        if let Ok(val) = env::var("LATTICE_GATES_PER_SIG") {
            if let Ok(n) = val.parse() {
                info!("ENV override: gates_per_signature = {}", n);
                self.benchmark.gates_per_signature = n;
            }
        }

        if let Ok(val) = env::var("LATTICE_MEMORY_LIMIT_MB") {
            if let Ok(n) = val.parse() {
                info!("ENV override: memory_limit_mb = {}", n);
                self.benchmark.memory_limit_mb = n;
            }
        }

        // FRI overrides
        if let Ok(val) = env::var("LATTICE_FRI_BLOWUP") {
            if let Ok(n) = val.parse() {
                info!("ENV override: fri.blowup_factor = {}", n);
                self.prover.fri.blowup_factor = n;
            }
        }

        if let Ok(val) = env::var("LATTICE_FRI_QUERIES") {
            if let Ok(n) = val.parse() {
                info!("ENV override: fri.num_queries = {}", n);
                self.prover.fri.num_queries = n;
            }
        }

        // Network overrides
        if let Ok(val) = env::var("LATTICE_NUM_WORKERS") {
            if let Ok(n) = val.parse() {
                info!("ENV override: num_workers = {}", n);
                self.network.num_workers = n;
            }
        }
    }

    /// Validate configuration
    fn validate(&self) -> Result<()> {
        // Validate benchmark config
        if self.benchmark.num_signatures == 0 {
            return Err(ConfigError::ValidationError(
                "num_signatures must be > 0".to_string(),
            ));
        }

        if self.benchmark.circuit_depth == 0 {
            return Err(ConfigError::ValidationError(
                "circuit_depth must be > 0".to_string(),
            ));
        }

        // Validate FRI config
        if !self.prover.fri.blowup_factor.is_power_of_two() {
            return Err(ConfigError::ValidationError(
                "fri.blowup_factor must be a power of 2".to_string(),
            ));
        }

        if self.prover.fri.num_queries == 0 {
            return Err(ConfigError::ValidationError(
                "fri.num_queries must be > 0".to_string(),
            ));
        }

        // Validate network config
        if self.network.num_workers == 0 {
            return Err(ConfigError::ValidationError(
                "num_workers must be > 0".to_string(),
            ));
        }

        Ok(())
    }

    /// Print configuration summary to stdout
    pub fn print_summary(&self) {
        println!("╔══════════════════════════════════════════════════════════════╗");
        println!(
            "║  LatticeBridge Configuration: {:^30} ║",
            self.benchmark.mode_name()
        );
        println!("╠══════════════════════════════════════════════════════════════╣");
        println!(
            "║  Signatures:     {:>6}    │  Circuit Depth:   {:>6}      ║",
            self.benchmark.num_signatures, self.benchmark.circuit_depth
        );
        println!(
            "║  Gates/Sig:     {:>7}    │  Memory Limit:   {:>6} MB   ║",
            self.benchmark.gates_per_signature, self.benchmark.memory_limit_mb
        );
        println!("╠══════════════════════════════════════════════════════════════╣");
        println!(
            "║  FRI Blowup:        {:>3}    │  FRI Queries:       {:>3}      ║",
            self.prover.fri.blowup_factor, self.prover.fri.num_queries
        );
        println!(
            "║  FRI Folding:         {:>1}    │  Max Sumcheck:       {:>2}      ║",
            self.prover.fri.folding_factor, self.prover.layer2.max_sumcheck_rounds
        );
        println!("╠══════════════════════════════════════════════════════════════╣");
        println!(
            "║  Workers:            {:>2}    │  Timeout:        {:>5} ms   ║",
            self.network.num_workers, self.network.worker_timeout_ms
        );
        println!("╚══════════════════════════════════════════════════════════════╝");
    }
}

// ============================================================================
// Prover Configuration
// ============================================================================

/// Configuration for the prover (Layer 1 + Layer 2)
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ProverConfig {
    /// Layer 1 (deVirgo) configuration
    #[serde(default)]
    pub layer1: Layer1Config,

    /// Layer 2 (LatticeFold) configuration
    #[serde(default)]
    pub layer2: Layer2Config,

    /// FRI polynomial commitment configuration
    #[serde(default)]
    pub fri: FRIConfig,
}

/// Layer 1 (deVirgo) specific configuration
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Layer1Config {
    /// Enable distributed proving
    #[serde(default = "default_true")]
    pub distributed: bool,

    /// Hash function to use ("poseidon", "sha3", "blake3")
    #[serde(default = "default_hash")]
    pub hash_function: String,

    /// Maximum circuit depth supported
    #[serde(default = "default_max_depth")]
    pub max_circuit_depth: usize,
}

impl Default for Layer1Config {
    fn default() -> Self {
        Self {
            distributed: true,
            hash_function: "poseidon".to_string(),
            max_circuit_depth: 64,
        }
    }
}

/// Layer 2 (LatticeFold) specific configuration
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Layer2Config {
    /// Maximum sumcheck rounds
    #[serde(default = "default_sumcheck_rounds")]
    pub max_sumcheck_rounds: usize,

    /// Number of GKR layers to verify in R1CS
    #[serde(default = "default_gkr_layers")]
    pub num_gkr_layers: usize,

    /// Enable intermediate verification (slower but safer)
    #[serde(default)]
    pub verify_intermediate: bool,

    /// Decomposition parameter B
    #[serde(default = "default_decomp_b")]
    pub decomposition_b: usize,

    /// Decomposition parameter L
    #[serde(default = "default_decomp_l")]
    pub decomposition_l: usize,
}

impl Default for Layer2Config {
    fn default() -> Self {
        Self {
            max_sumcheck_rounds: 64,
            num_gkr_layers: 16,
            verify_intermediate: false,
            decomposition_b: 1024,
            decomposition_l: 4,
        }
    }
}

/// FRI polynomial commitment configuration (Option 1: Low Proof Size)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FRIConfig {
    /// Blowup factor (rate = 1/blowup)
    /// Higher = smaller proofs, more prover RAM
    #[serde(default = "default_blowup")]
    pub blowup_factor: usize,

    /// Number of query repetitions for soundness
    /// With blowup=16 and queries=24: λ ≈ 128 bits
    #[serde(default = "default_queries")]
    pub num_queries: usize,

    /// Folding factor (k for k-ary folding)
    #[serde(default = "default_folding")]
    pub folding_factor: usize,

    /// Maximum polynomial degree (log2)
    #[serde(default = "default_max_degree")]
    pub max_degree_log: usize,

    /// Degree threshold for sending coefficients directly
    #[serde(default = "default_final_degree")]
    pub final_poly_degree_log: usize,
}

impl Default for FRIConfig {
    fn default() -> Self {
        Self {
            blowup_factor: 16,
            num_queries: 24,
            folding_factor: 4,
            max_degree_log: 20,
            final_poly_degree_log: 3,
        }
    }
}

// ============================================================================
// Benchmark Configuration
// ============================================================================

/// Configuration for benchmarking
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchmarkConfig {
    /// Number of signatures per batch
    #[serde(default = "default_signatures")]
    pub num_signatures: usize,

    /// Circuit depth (number of layers)
    #[serde(default = "default_depth")]
    pub circuit_depth: usize,

    /// Gates per signature (complexity)
    #[serde(default = "default_gates")]
    pub gates_per_signature: usize,

    /// Memory limit in MB
    #[serde(default = "default_memory")]
    pub memory_limit_mb: usize,

    /// Number of iterations for averaging
    #[serde(default = "default_iterations")]
    pub iterations: usize,

    /// Random seed for reproducibility
    #[serde(default = "default_seed")]
    pub seed: u64,

    /// Batch sizes to test (for scalability experiments)
    #[serde(default = "default_batch_sizes")]
    pub batch_sizes: Vec<usize>,

    /// Worker counts to test (for distributed experiments)
    #[serde(default = "default_worker_counts")]
    pub worker_counts: Vec<usize>,
}

impl BenchmarkConfig {
    /// Get a human-readable mode name
    pub fn mode_name(&self) -> &'static str {
        if self.gates_per_signature >= 100_000 {
            "Heavy"
        } else if self.gates_per_signature >= 10_000 {
            "Medium"
        } else if self.gates_per_signature <= 100 {
            "CI"
        } else {
            "Default"
        }
    }

    /// Check if this is heavy mode
    pub fn is_heavy(&self) -> bool {
        self.gates_per_signature >= 100_000
    }
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            num_signatures: 64,
            circuit_depth: 12,
            gates_per_signature: 64,
            memory_limit_mb: 512,
            iterations: 3,
            seed: 42,
            batch_sizes: vec![8, 16, 32, 64],
            worker_counts: vec![1, 2, 4, 8],
        }
    }
}

// ============================================================================
// Network Configuration
// ============================================================================

/// Configuration for distributed proving network
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Number of worker nodes
    #[serde(default = "default_workers")]
    pub num_workers: usize,

    /// Worker timeout in milliseconds
    #[serde(default = "default_timeout")]
    pub worker_timeout_ms: u64,

    /// Maximum RPC message size in bytes
    #[serde(default = "default_rpc_size")]
    pub max_rpc_message_size: usize,

    /// Master node host
    #[serde(default = "default_host")]
    pub master_host: String,

    /// Master node port
    #[serde(default = "default_port")]
    pub master_port: u16,

    /// Enable TLS for RPC
    #[serde(default)]
    pub use_tls: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            num_workers: 4,
            worker_timeout_ms: 30000,
            max_rpc_message_size: 64 * 1024 * 1024,
            master_host: "127.0.0.1".to_string(),
            master_port: 50051,
            use_tls: false,
        }
    }
}

// ============================================================================
// Logging Configuration
// ============================================================================

/// Configuration for logging
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoggingConfig {
    /// Log level ("trace", "debug", "info", "warn", "error")
    #[serde(default = "default_log_level")]
    pub level: String,

    /// Enable JSON output format
    #[serde(default)]
    pub json_output: bool,

    /// Enable OpenTelemetry tracing
    #[serde(default)]
    pub otlp_enabled: bool,

    /// OTLP endpoint URL
    #[serde(default = "default_otlp_endpoint")]
    pub otlp_endpoint: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            json_output: false,
            otlp_enabled: false,
            otlp_endpoint: "http://localhost:4317".to_string(),
        }
    }
}

// ============================================================================
// Default Value Functions (for serde)
// ============================================================================

fn default_true() -> bool {
    true
}
fn default_hash() -> String {
    "poseidon".to_string()
}
fn default_max_depth() -> usize {
    64
}
fn default_sumcheck_rounds() -> usize {
    64
}
fn default_gkr_layers() -> usize {
    16
}
fn default_decomp_b() -> usize {
    1024
}
fn default_decomp_l() -> usize {
    4
}
fn default_blowup() -> usize {
    16
}
fn default_queries() -> usize {
    24
}
fn default_folding() -> usize {
    4
}
fn default_max_degree() -> usize {
    20
}
fn default_final_degree() -> usize {
    3
}
fn default_signatures() -> usize {
    64
}
fn default_depth() -> usize {
    12
}
fn default_gates() -> usize {
    64
}
fn default_memory() -> usize {
    512
}
fn default_iterations() -> usize {
    3
}
fn default_seed() -> u64 {
    42
}
fn default_batch_sizes() -> Vec<usize> {
    vec![8, 16, 32, 64]
}
fn default_worker_counts() -> Vec<usize> {
    vec![1, 2, 4, 8]
}
fn default_workers() -> usize {
    4
}
fn default_timeout() -> u64 {
    30000
}
fn default_rpc_size() -> usize {
    64 * 1024 * 1024
}
fn default_host() -> String {
    "127.0.0.1".to_string()
}
fn default_port() -> u16 {
    50051
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_otlp_endpoint() -> String {
    "http://localhost:4317".to_string()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = SystemConfig::default();
        assert_eq!(config.benchmark.num_signatures, 64);
        assert_eq!(config.prover.fri.blowup_factor, 16);
        assert_eq!(config.network.num_workers, 4);
    }

    #[test]
    fn test_validation_fails_for_zero_signatures() {
        let mut config = SystemConfig::default();
        config.benchmark.num_signatures = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_validation_fails_for_non_power_of_two_blowup() {
        let mut config = SystemConfig::default();
        config.prover.fri.blowup_factor = 15;
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_mode_name() {
        let mut config = BenchmarkConfig::default();

        config.gates_per_signature = 100_000;
        assert_eq!(config.mode_name(), "Heavy");

        config.gates_per_signature = 10_000;
        assert_eq!(config.mode_name(), "Medium");

        config.gates_per_signature = 1000;
        assert_eq!(config.mode_name(), "Default");

        config.gates_per_signature = 64;
        assert_eq!(config.mode_name(), "CI");
    }

    #[test]
    fn test_parse_toml() {
        let toml_str = r#"
            [benchmark]
            num_signatures = 128
            gates_per_signature = 50000

            [prover.fri]
            blowup_factor = 8
            num_queries = 32
        "#;

        let config: SystemConfig = toml::from_str(toml_str).expect("Failed to parse TOML");
        assert_eq!(config.benchmark.num_signatures, 128);
        assert_eq!(config.benchmark.gates_per_signature, 50000);
        assert_eq!(config.prover.fri.blowup_factor, 8);
        assert_eq!(config.prover.fri.num_queries, 32);
    }
}
