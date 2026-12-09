//! CLI for LatticeBridge Prover
//!
//! This module provides the command-line interface for the LatticeBridge prover,
//! supporting both Layer 1 (deVirgo) proving and Layer 2 (LatticeFold) aggregation.
//!
//! # Configuration
//!
//! The CLI supports TOML configuration files via the `--config` flag:
//!
//! ```bash
//! # Use default config
//! lattice_prover --config configs/default.toml prove --circuit circuit.bin --witness witness.bin
//!
//! # Use heavy config for research benchmarks
//! lattice_prover --config configs/heavy.toml prove --circuit circuit.bin --witness witness.bin --recursive
//!
//! # Override via environment
//! LATTICE_NUM_WORKERS=8 lattice_prover --config configs/heavy.toml prove --workers 8
//! ```

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use eyre::Result;

use crate::config::SystemConfig;

/// The CLI args
#[derive(Debug, Parser)]
#[command(author, about = "LatticeBridge Prover CLI - Hybrid Recursive Post-Quantum ZK Bridge", long_about = None)]
pub struct Args {
    /// The configuration file (TOML format)
    #[arg(
        long,
        short = 'c',
        value_name = "CONFIG",
        default_value = "configs/default.toml"
    )]
    pub config: PathBuf,

    /// Enable verbose output
    #[arg(short, long, default_value = "false")]
    pub verbose: bool,

    /// The command to run
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// CLI subcommands
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Generate a GKR proof (Layer 1)
    Prove {
        /// Path to the circuit file
        #[arg(short, long)]
        circuit: PathBuf,

        /// Path to the witness file
        #[arg(short, long)]
        witness: PathBuf,

        /// Output path for the proof
        #[arg(short, long, default_value = "proof.bin")]
        output: PathBuf,

        /// Enable recursive aggregation (Layer 2)
        #[arg(long, default_value = "false")]
        recursive: bool,

        /// Number of workers for distributed proving
        #[arg(long, default_value = "1")]
        workers: usize,
    },

    /// Aggregate multiple proofs (Layer 2)
    Aggregate {
        /// Input proof files
        #[arg(short, long, num_args = 1..)]
        proofs: Vec<PathBuf>,

        /// Input statement bundles `(LayeredCircuit, Vec<FieldElement>)`
        #[arg(
            short = 'i',
            long = "inputs",
            visible_alias = "public-inputs",
            num_args = 1..
        )]
        inputs: Vec<PathBuf>,

        /// Output path for the aggregated proof
        #[arg(short, long, default_value = "aggregated.bin")]
        output: PathBuf,

        /// Verify proofs during aggregation
        #[arg(long, default_value = "true")]
        verify: bool,

        /// Batch size for folding
        #[arg(long, default_value = "4")]
        batch_size: usize,
    },

    /// Verify a proof with the public input bundle
    Verify {
        /// Path to the proof file
        #[arg(short, long)]
        proof: PathBuf,

        /// Path to the public input bundle `(LayeredCircuit, Vec<FieldElement>)`
        ///
        /// Required for Layer 1 verification. Aggregated Layer 2 bundles carry
        /// their own verifier-side statement material and do not require this.
        #[arg(short = 'i', long = "inputs", visible_alias = "public-inputs")]
        inputs: Option<PathBuf>,

        /// Whether the proof is aggregated (Layer 2)
        #[arg(long, default_value = "false")]
        aggregated: bool,
    },

    /// Start RPC worker server for distributed proving
    StartServer {
        /// Server bind address
        #[arg(long, default_value = "0.0.0.0:50051")]
        address: String,

        /// Worker ID for distributed coordination
        #[arg(long, default_value = "worker-0")]
        worker_id: String,
    },

    /// Show version information
    Version,
}

impl Args {
    /// Run the Lattice prover service with the given arguments
    pub async fn run(self) -> Result<()> {
        // Load configuration from TOML file with environment overrides
        let config = match SystemConfig::load_with_env(&self.config) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!(
                    "❌ Failed to load config from '{}': {}",
                    self.config.display(),
                    e
                );
                eprintln!("   Try: lattice_prover --config configs/default.toml <command>");
                return Err(eyre::eyre!("Config load failed: {}", e));
            }
        };

        // Print config summary if verbose
        if self.verbose {
            println!();
            config.print_summary();
        }

        match self.command {
            Some(Command::Prove {
                circuit,
                witness,
                output,
                recursive,
                workers,
            }) => {
                // Use workers from config if not overridden
                let num_workers = if workers == 1 && config.network.num_workers > 1 {
                    config.network.num_workers
                } else {
                    workers
                };
                run_prove(
                    circuit,
                    witness,
                    output,
                    recursive,
                    num_workers,
                    self.verbose,
                    &config,
                )
                .await
            }

            Some(Command::Aggregate {
                proofs,
                inputs,
                output,
                verify,
                batch_size,
            }) => {
                run_aggregate(
                    proofs,
                    inputs,
                    output,
                    verify,
                    batch_size,
                    self.verbose,
                    &config,
                )
                .await
            }

            Some(Command::Verify {
                proof,
                inputs,
                aggregated,
            }) => run_verify(proof, inputs, aggregated, self.verbose).await,

            Some(Command::StartServer { address, worker_id }) => {
                // Parse worker_id from String (e.g., "worker-0" -> 0)
                let id = worker_id
                    .strip_prefix("worker-")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);

                run_rpc_server(
                    id,
                    config.network.num_workers as u32,
                    &address,
                    Some(worker_id),
                    self.verbose,
                    &config,
                )
                .await
            }

            Some(Command::Version) => {
                println!("LatticeBridge Prover v{}", env!("CARGO_PKG_VERSION"));
                println!("  Layer 1: deVirgo (Distributed GKR)");
                println!("  Layer 2: LatticeFold (PQ Aggregation)");
                println!("  Config: {}", self.config.display());
                Ok(())
            }

            None => {
                // Default behavior: show help
                println!("Use --help for usage information");
                Ok(())
            }
        }
    }
}

/// Run the prove command
async fn run_prove(
    circuit: PathBuf,
    witness: PathBuf,
    output: PathBuf,
    recursive: bool,
    workers: usize,
    verbose: bool,
    _config: &SystemConfig,
) -> Result<()> {
    use devirgo::{
        DEFAULT_GKR_TRANSCRIPT_DOMAIN, GKRProofBundle, GKRProver, LayeredCircuit, Transcript,
    };
    use tracing::{error, info};

    if verbose {
        info!("Proving circuit: {:?} with witness: {:?}", circuit, witness);
    }

    // Load circuit and witness from files
    let circuit_data = std::fs::read(&circuit)?;
    let witness_data = std::fs::read(&witness)?;

    let test_circuit: LayeredCircuit = bincode::deserialize(&circuit_data)
        .map_err(|e| eyre::eyre!("failed to deserialize circuit {:?}: {}", circuit, e))?;

    let test_witness: Vec<devirgo::FieldElement> = bincode::deserialize(&witness_data)
        .map_err(|e| eyre::eyre!("failed to deserialize witness {:?}: {}", witness, e))?;

    if workers > 1 {
        error!("distributed proving is disabled during cleanup");
        return Err(eyre::eyre!(
            "distributed proving is disabled until plan M2 completes"
        ));
    } else {
        if recursive {
            error!("recursive aggregation is disabled during cleanup");
            return Err(eyre::eyre!(
                "recursive aggregation is disabled until plans M3 and M4 complete"
            ));
        }

        // Single-machine proving
        let mut prover = GKRProver::new(test_circuit.clone());
        let mut transcript = Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN);

        if verbose {
            info!("Running single-prover GKR");
        }

        // Evaluate the circuit first
        prover.evaluate(&test_witness)?;

        // Generate proof
        let proof = prover.prove(&mut transcript)?;

        // Save the versioned Layer 1 proof bundle.
        let proof_bytes = GKRProofBundle::new(proof, &test_circuit, &test_witness)?.encode()?;
        std::fs::write(&output, proof_bytes)?;
    }

    if verbose {
        info!("Proof written to {:?}", output);
    }

    Ok(())
}

fn decode_input_bundle(
    input_bytes: &[u8],
    input_path: &Path,
) -> Result<(devirgo::LayeredCircuit, Vec<devirgo::FieldElement>)> {
    bincode::deserialize(input_bytes).map_err(|e| {
        eyre::eyre!(
            "failed to parse public input bundle {:?} as (LayeredCircuit, Vec<FieldElement>): {}",
            input_path,
            e
        )
    })
}

fn build_verifier_statement(
    proof_bundle: &devirgo::GKRProofBundle,
    input_bytes: &[u8],
    input_path: &Path,
) -> Result<folding::GKRVerifierStatement> {
    let (circuit, inputs) = decode_input_bundle(input_bytes, input_path)?;
    let statement = folding::GKRVerifierStatement::with_transcript_domain(
        circuit,
        inputs,
        proof_bundle.transcript_domain(),
    );
    statement.validate_bundle(proof_bundle).map_err(|e| {
        eyre::eyre!(
            "Layer 1 proof bundle does not match the supplied inputs: {}",
            e
        )
    })?;
    Ok(statement)
}

fn aggregate_exact_single_bundle(
    proof_bundle: devirgo::GKRProofBundle,
    statement: folding::GKRVerifierStatement,
    verify: bool,
) -> Result<Vec<u8>> {
    use folding::aggregation::DefaultDecompositionParams;
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{AggregatedProofBundle, AggregationPipeline};

    let public_output = statement
        .expected_public_output()
        .map_err(|e| eyre::eyre!("failed to compute statement output for aggregation: {}", e))?;

    let mut pipeline = AggregationPipeline::<
        GoldilocksRingNTT,
        DefaultDecompositionParams,
        GoldilocksChallengeSet,
    >::with_defaults();

    let output = pipeline
        .aggregate_statement_exact_single(proof_bundle.proof, statement, public_output)
        .map_err(|e| eyre::eyre!("exact Layer 2 aggregation failed: {}", e))?;

    if verify
        && !pipeline
            .verify(&output)
            .map_err(|e| eyre::eyre!("aggregated proof verification failed: {}", e))?
    {
        return Err(eyre::eyre!(
            "aggregated proof verification failed after exact single-proof aggregation"
        ));
    }

    AggregatedProofBundle::from_output(&output)
        .and_then(|bundle| bundle.encode())
        .map_err(|e| eyre::eyre!("failed to serialize aggregated proof bundle: {}", e))
}

#[cfg(test)]
fn aggregate_exact_batch_bundles(
    proof_bundles: Vec<devirgo::GKRProofBundle>,
    statements: Vec<folding::GKRVerifierStatement>,
    verify: bool,
) -> Result<Vec<u8>> {
    use folding::aggregation::DefaultDecompositionParams;
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{AggregatedProofBundle, AggregationPipeline};

    if proof_bundles.is_empty() {
        return Err(eyre::eyre!(
            "exact Layer 2 batch aggregation requires at least one Layer 1 proof bundle"
        ));
    }

    if proof_bundles.len() != statements.len() {
        return Err(eyre::eyre!(
            "mismatched exact batch inputs: proof bundles={}, statements={}",
            proof_bundles.len(),
            statements.len()
        ));
    }

    let public_outputs = statements
        .iter()
        .map(|statement| {
            statement.expected_public_output().map_err(|e| {
                eyre::eyre!(
                    "failed to compute statement output for exact batch aggregation: {}",
                    e
                )
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let proofs = proof_bundles
        .into_iter()
        .map(|bundle| bundle.proof)
        .collect();

    let mut pipeline = AggregationPipeline::<
        GoldilocksRingNTT,
        DefaultDecompositionParams,
        GoldilocksChallengeSet,
    >::with_defaults();

    let output = pipeline
        .aggregate_statement_exact_batch(proofs, statements, public_outputs)
        .map_err(|e| eyre::eyre!("exact Layer 2 batch aggregation failed: {}", e))?;

    if verify
        && !pipeline
            .verify(&output)
            .map_err(|e| eyre::eyre!("aggregated proof verification failed: {}", e))?
    {
        return Err(eyre::eyre!(
            "aggregated proof verification failed after exact batch aggregation"
        ));
    }

    AggregatedProofBundle::from_output(&output)
        .and_then(|bundle| bundle.encode())
        .map_err(|e| eyre::eyre!("failed to serialize aggregated proof bundle: {}", e))
}

fn aggregate_exact_batch_bundles_partitioned(
    proof_bundles: Vec<devirgo::GKRProofBundle>,
    statements: Vec<folding::GKRVerifierStatement>,
    verify: bool,
) -> Result<Vec<folding::AggregatedProofBundle>> {
    use folding::aggregation::DefaultDecompositionParams;
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{AggregatedProofBundle, AggregationPipeline};

    if proof_bundles.is_empty() {
        return Err(eyre::eyre!(
            "exact Layer 2 partitioned batch aggregation requires at least one Layer 1 proof bundle"
        ));
    }

    if proof_bundles.len() != statements.len() {
        return Err(eyre::eyre!(
            "mismatched exact partitioned batch inputs: proof bundles={}, statements={}",
            proof_bundles.len(),
            statements.len()
        ));
    }

    let public_outputs = statements
        .iter()
        .map(|statement| {
            statement.expected_public_output().map_err(|e| {
                eyre::eyre!(
                    "failed to compute statement output for exact partitioned batch aggregation: {}",
                    e
                )
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let proofs = proof_bundles
        .into_iter()
        .map(|bundle| bundle.proof)
        .collect();

    let mut pipeline = AggregationPipeline::<
        GoldilocksRingNTT,
        DefaultDecompositionParams,
        GoldilocksChallengeSet,
    >::with_defaults();

    let outputs = pipeline
        .aggregate_statement_exact_batch_partitioned(proofs, statements, public_outputs)
        .map_err(|e| eyre::eyre!("exact Layer 2 partitioned batch aggregation failed: {}", e))?;

    let mut bundles = Vec::with_capacity(outputs.len());
    for output in outputs {
        if verify
            && !pipeline
                .verify(&output)
                .map_err(|e| eyre::eyre!("aggregated proof verification failed: {}", e))?
        {
            return Err(eyre::eyre!(
                "aggregated proof verification failed after exact partitioned batch aggregation"
            ));
        }

        bundles.push(
            AggregatedProofBundle::from_output(&output)
                .map_err(|e| eyre::eyre!("failed to serialize aggregated proof bundle: {}", e))?,
        );
    }

    Ok(bundles)
}

fn verify_aggregated_bundle_bytes(proof_bytes: &[u8]) -> Result<()> {
    use folding::aggregation::DefaultDecompositionParams;
    use folding::aggregation::{AggregationRelationKind, AggregationVerificationMode};
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{
        AggregatedProofBundle, AggregatedProofBundleSet, AggregationPipeline, PipelineOutput,
    };

    let outputs: Vec<PipelineOutput<GoldilocksRingNTT>> = match AggregatedProofBundle::decode(
        proof_bytes,
    ) {
        Ok(bundle) => vec![
            bundle
                .into_output::<GoldilocksRingNTT>()
                .map_err(|e| eyre::eyre!("aggregated proof bundle is invalid: {}", e))?,
        ],
        Err(single_decode_error) => {
            let set = AggregatedProofBundleSet::decode(proof_bytes).map_err(|set_error| {
                    eyre::eyre!(
                        "aggregated proof artifact deserialization failed as single bundle ({}) and bundle set ({})",
                        single_decode_error,
                        set_error
                    )
                })?;
            set.into_outputs::<GoldilocksRingNTT>()
                .map_err(|e| eyre::eyre!("aggregated proof bundle set is invalid: {}", e))?
        }
    };

    let pipeline = AggregationPipeline::<
        GoldilocksRingNTT,
        DefaultDecompositionParams,
        GoldilocksChallengeSet,
    >::with_defaults();

    for output in &outputs {
        if !output.aggregated_proof.metadata.is_publicly_verifiable() {
            return Err(eyre::eyre!(
                "aggregated proof bundle is not publicly verifiable: relation={:?}, mode={:?}",
                output.aggregated_proof.metadata.relation_kind,
                output.aggregated_proof.metadata.verification_mode
            ));
        }

        if output.aggregated_proof.metadata.relation_kind
            != AggregationRelationKind::RealVerifierRelation
        {
            return Err(eyre::eyre!(
                "aggregated proof bundle must encode a real verifier relation"
            ));
        }

        if !matches!(
            output.aggregated_proof.metadata.verification_mode,
            AggregationVerificationMode::SingleLinearized | AggregationVerificationMode::FoldTrace
        ) {
            return Err(eyre::eyre!(
                "aggregated proof bundle uses unsupported public verification mode {:?}",
                output.aggregated_proof.metadata.verification_mode
            ));
        }

        if !pipeline
            .verify(output)
            .map_err(|e| eyre::eyre!("aggregated proof verification failed: {}", e))?
        {
            return Err(eyre::eyre!("aggregated proof verification failed"));
        }
    }

    Ok(())
}

/// Aggregate a distributed proof
///
/// TODO: This function will be used once the RPC protocol is extended to
/// return DistributedGKRProof structures that can be aggregated via Layer 2.
#[allow(dead_code)]
fn aggregate_single_proof(
    proof: &devirgo::DistributedGKRProof,
    output: &PathBuf,
    verbose: bool,
) -> Result<()> {
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{
        AggregationPipeline, PipelineConfig, PipelineInput, aggregation::DefaultDecompositionParams,
    };
    use tracing::info;

    if verbose {
        info!("Aggregating distributed GKR proof via LatticeFold");
    }

    let config = PipelineConfig::default();
    let mut pipeline = AggregationPipeline::<
        GoldilocksRingNTT,
        DefaultDecompositionParams,
        GoldilocksChallengeSet,
    >::new(config);

    // Create pipeline input
    let input = PipelineInput::Distributed {
        proof: proof.clone(),
        public_output: proof.public_output.clone(),
    };

    // Run aggregation
    let result = pipeline
        .aggregate(input)
        .map_err(|e| eyre::eyre!("{}", e))?;

    if verbose {
        info!("Aggregation stats: {:?}", result.stats);
    }

    // Serialize
    let stats_json = serde_json::to_string(&result.stats)?;
    std::fs::write(output, stats_json)?;

    Ok(())
}

/// Run the aggregate command
async fn run_aggregate(
    proofs: Vec<PathBuf>,
    inputs: Vec<PathBuf>,
    output: PathBuf,
    verify: bool,
    batch_size: usize,
    verbose: bool,
    _config: &SystemConfig,
) -> Result<()> {
    use devirgo::GKRProofBundle;
    use tracing::info;

    if batch_size != 1 && verbose {
        info!(
            "ignoring requested batch_size={} for CLI aggregation; exact aggregation is statement-driven (single proof or relation-partitioned batch)",
            batch_size
        );
    }

    if proofs.is_empty() {
        return Err(eyre::eyre!(
            "exact Layer 2 aggregation requires at least one Layer 1 proof bundle"
        ));
    }

    if proofs.len() != inputs.len() {
        return Err(eyre::eyre!(
            "mismatched aggregation inputs: proofs={}, input bundles={}",
            proofs.len(),
            inputs.len()
        ));
    }

    let mut proof_bundles = Vec::with_capacity(proofs.len());
    let mut statements = Vec::with_capacity(proofs.len());

    for (proof_path, input_path) in proofs.iter().zip(inputs.iter()) {
        let proof_bytes = std::fs::read(proof_path)?;
        let input_bytes = std::fs::read(input_path)?;

        let proof_bundle = GKRProofBundle::decode(&proof_bytes).map_err(|e| {
            eyre::eyre!(
                "failed to deserialize Layer 1 proof bundle {:?}: {}",
                proof_path,
                e
            )
        })?;
        let statement = build_verifier_statement(&proof_bundle, &input_bytes, input_path)?;
        proof_bundles.push(proof_bundle);
        statements.push(statement);
    }

    let aggregated_bytes = if proof_bundles.len() == 1 {
        aggregate_exact_single_bundle(
            proof_bundles
                .into_iter()
                .next()
                .expect("one proof bundle must exist"),
            statements
                .into_iter()
                .next()
                .expect("one verifier statement must exist"),
            verify,
        )?
    } else {
        use folding::AggregatedProofBundleSet;

        if verbose {
            info!(
                "Aggregating {} exact Layer 1 proof bundles using relation-partitioned exact aggregation",
                proof_bundles.len()
            );
        }

        let mut bundles =
            aggregate_exact_batch_bundles_partitioned(proof_bundles, statements, verify)?;
        if bundles.len() == 1 {
            bundles
                .pop()
                .expect("one partitioned bundle must exist")
                .encode()
                .map_err(|e| eyre::eyre!("failed to serialize aggregated proof bundle: {}", e))?
        } else {
            AggregatedProofBundleSet::from_bundles(bundles)
                .and_then(|set| set.encode())
                .map_err(|e| {
                    eyre::eyre!("failed to serialize aggregated proof bundle set: {}", e)
                })?
        }
    };

    std::fs::write(&output, aggregated_bytes)?;

    if verbose {
        info!("Aggregated proof written to {:?}", output);
    }

    Ok(())
}

/// Run the RPC server for distributed proving
async fn run_rpc_server(
    _worker_id: u32,
    _total_workers: u32,
    _bind_addr: &str,
    _name: Option<String>,
    _verbose: bool,
    _config: &SystemConfig,
) -> Result<()> {
    #[cfg(not(feature = "grpc"))]
    {
        tracing::error!("❌ RPC server requires gRPC feature");
        tracing::error!("   Build with: cargo build --features grpc");
        std::process::exit(1);
    }

    #[cfg(feature = "grpc")]
    {
        use rpc::server::{WorkerServerConfig, start_worker_server};
        use tracing::info;

        let worker_id = _worker_id;
        let total_workers = _total_workers;
        let bind_addr = _bind_addr;
        let name = _name;
        let verbose = _verbose;

        let worker_name = name.unwrap_or_else(|| format!("worker-{}", worker_id));

        if verbose {
            info!("Starting RPC worker server...");
            info!("  Worker ID: {}", worker_id);
            info!("  Total Workers: {}", total_workers);
            info!("  Bind Address: {}", bind_addr);
            info!("  Worker Name: {}", worker_name);
        }

        let server_config = WorkerServerConfig {
            bind_addr: bind_addr.parse()?,
            worker_id,
            total_workers,
            name: worker_name.clone(),
            max_concurrent_requests: 100,
        };

        info!("🚀 Worker '{}' ready on {}", worker_name, bind_addr);
        info!("   Cleanup mode: mock compute and commit endpoints are disabled");

        // Start the server (blocks until shutdown)
        start_worker_server(server_config)
            .await
            .map_err(|e| eyre::eyre!("RPC server error: {}", e))?;

        Ok(())
    } // End #[cfg(feature = "grpc")]
}

/// Run the verify command.
///
/// Layer 1 verification currently supports the gate subset implemented by the
/// standalone verifier in `devirgo::GKRVerifier`, including multi-output
/// output layers.
async fn run_verify(
    proof: PathBuf,
    inputs_path: Option<PathBuf>,
    aggregated: bool,
    verbose: bool,
) -> Result<()> {
    use devirgo::{DEFAULT_GKR_TRANSCRIPT_DOMAIN, GKRProofBundle, GKRVerifier, Transcript};
    use tracing::{error, info};

    if verbose {
        info!("Verifying proof: {:?}", proof);
    }

    let proof_bytes = std::fs::read(&proof)?;

    if aggregated {
        if verbose {
            info!("Verifying aggregated Layer 2 proof bundle");
        }

        verify_aggregated_bundle_bytes(&proof_bytes)?;
    } else {
        // Verify Layer 1 GKR proof
        if verbose {
            info!("Verifying GKR (Layer 1) proof");
        }

        // Deserialize versioned GKR proof bundle.
        let proof_bundle = match GKRProofBundle::decode(&proof_bytes) {
            Ok(bundle) => bundle,
            Err(e) => {
                error!("❌ Failed to deserialize GKR proof bundle: {}", e);
                return Err(eyre::eyre!(
                    "GKR proof bundle deserialization failed: {}",
                    e
                ));
            }
        };

        // Deserialize public input bundle (circuit + inputs)
        let inputs_path = inputs_path.ok_or_else(|| {
            eyre::eyre!("Layer 1 verification requires --inputs with the statement bundle")
        })?;
        let input_bytes = std::fs::read(&inputs_path)?;
        let input_bundle = decode_input_bundle(&input_bytes, &inputs_path)?;

        let (circuit, inputs) = input_bundle;
        proof_bundle
            .verify_statement_with_domain(&circuit, &inputs, DEFAULT_GKR_TRANSCRIPT_DOMAIN)
            .map_err(|e| {
                eyre::eyre!(
                    "GKR proof bundle does not match the supplied circuit and inputs: {}",
                    e
                )
            })?;

        GKRVerifier::validate_statement(&circuit, &inputs)?;
        let public_width = circuit.layers.last().expect("validated output layer").gates.len();
        let outputs = circuit.evaluate(&inputs)?.pop().expect("validated output layer");

        // Create verifier and check the proof
        let mut verifier = GKRVerifier::new(circuit);
        let mut transcript = Transcript::new(proof_bundle.transcript_domain());
        match verifier.verify_with_output_values(
            &proof_bundle.proof,
            &inputs,
            &outputs[..public_width],
            &mut transcript,
        ) {
            Ok(true) => {
                info!("✓ GKR proof verified successfully");
            }
            Ok(false) => {
                error!("❌ GKR proof verification failed");
                return Err(eyre::eyre!("proof verification failed"));
            }
            Err(e) => {
                error!("❌ Verification error: {}", e);
                return Err(eyre::eyre!("verification error: {}", e));
            }
        }
    }

    info!("✓ Proof verified successfully");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use devirgo::{
        DEFAULT_GKR_TRANSCRIPT_DOMAIN, FieldElement, GKRProofBundle, GKRProver, Gate, GateType,
        Layer, LayeredCircuit, Transcript,
    };
    use folding::aggregation::DefaultDecompositionParams;
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{AggregatedProofBundle, AggregationPipeline, GKRVerifierStatement};

    fn create_layer1_fixture(transcript_domain: &[u8]) -> (GKRProofBundle, GKRVerifierStatement) {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(transcript_domain);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");
        let bundle = GKRProofBundle::new_with_domain(proof, &circuit, &inputs, transcript_domain)
            .expect("bundle should build");
        let statement =
            GKRVerifierStatement::with_transcript_domain(circuit, inputs, transcript_domain);
        (bundle, statement)
    }

    #[test]
    fn test_cli_parse() {
        // Test basic parsing with new TOML config
        let args = Args::parse_from(["lattice_prover", "--config", "configs/test.toml"]);
        assert_eq!(args.config, PathBuf::from("configs/test.toml"));
    }

    #[test]
    fn test_cli_default_config() {
        // Test default config path
        let args = Args::parse_from(["lattice_prover"]);
        assert_eq!(args.config, PathBuf::from("configs/default.toml"));
    }

    #[test]
    fn test_cli_prove_command() {
        let args = Args::parse_from([
            "lattice_prover",
            "prove",
            "--circuit",
            "circuit.bin",
            "--witness",
            "witness.bin",
            "--recursive",
        ]);
        match args.command {
            Some(Command::Prove {
                circuit, recursive, ..
            }) => {
                assert_eq!(circuit, PathBuf::from("circuit.bin"));
                assert!(recursive);
            }
            _ => panic!("Expected Prove command"),
        }
    }

    #[test]
    fn test_cli_aggregate_command() {
        let args = Args::parse_from([
            "lattice_prover",
            "aggregate",
            "--proofs",
            "proof1.bin",
            "proof2.bin",
            "--inputs",
            "inputs1.bin",
            "inputs2.bin",
            "--batch-size",
            "8",
        ]);
        match args.command {
            Some(Command::Aggregate {
                proofs,
                inputs,
                batch_size,
                ..
            }) => {
                assert_eq!(proofs.len(), 2);
                assert_eq!(inputs.len(), 2);
                assert_eq!(batch_size, 8);
            }
            _ => panic!("Expected Aggregate command"),
        }
    }

    #[test]
    fn test_exact_single_aggregation_bundle_roundtrip_verifies() {
        let (proof_bundle, statement) = create_layer1_fixture(DEFAULT_GKR_TRANSCRIPT_DOMAIN);

        let bytes = aggregate_exact_single_bundle(proof_bundle, statement, true)
            .expect("exact single-proof aggregation should succeed");

        verify_aggregated_bundle_bytes(&bytes)
            .expect("exact aggregated proof bundle should verify successfully");
    }

    #[test]
    fn test_exact_batch_aggregation_bundle_roundtrip_verifies() {
        let (first_bundle, first_statement) = create_layer1_fixture(b"cli_exact_batch_a");
        let (second_bundle, second_statement) = create_layer1_fixture(b"cli_exact_batch_b");

        let bytes = aggregate_exact_batch_bundles(
            vec![first_bundle, second_bundle],
            vec![first_statement, second_statement],
            true,
        )
        .expect("exact batch aggregation should succeed for a shared exact relation");

        verify_aggregated_bundle_bytes(&bytes)
            .expect("exact aggregated batch proof bundle should verify successfully");
    }

    #[test]
    fn test_verify_aggregated_bundle_rejects_bounded_relation() {
        let (proof_bundle, statement) = create_layer1_fixture(b"bounded_cli_bundle_test");
        let public_output = statement
            .expected_public_output()
            .expect("statement output should evaluate");

        let mut pipeline = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults();
        let output = pipeline
            .aggregate_statement_bound_single(proof_bundle.proof, statement, public_output)
            .expect("bounded aggregation should succeed internally");
        let bytes = AggregatedProofBundle::from_output(&output)
            .expect("bounded output should serialize")
            .encode()
            .expect("bounded bundle encoding should succeed");

        let error = verify_aggregated_bundle_bytes(&bytes)
            .expect_err("bounded aggregated bundle must remain non-public");
        assert!(
            error.to_string().contains("not publicly verifiable"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_exact_batch_aggregation_rejects_mismatched_relation() {
        let (first_bundle, first_statement) = create_layer1_fixture(b"cli_exact_batch_same_shape");

        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ]));
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![
            FieldElement::new(3),
            FieldElement::new(4),
            FieldElement::new(5),
            FieldElement::new(6),
        ];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"cli_exact_batch_different_shape");
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");
        let second_bundle = GKRProofBundle::new_with_domain(
            proof,
            &circuit,
            &inputs,
            b"cli_exact_batch_different_shape",
        )
        .expect("bundle should build");
        let second_statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            b"cli_exact_batch_different_shape",
        );

        let error = aggregate_exact_batch_bundles(
            vec![first_bundle, second_bundle],
            vec![first_statement, second_statement],
            true,
        )
        .expect_err("mismatched exact batch aggregation must fail closed");

        assert!(
            error.to_string().contains("fingerprint"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_exact_batch_partitioned_aggregation_splits_mismatched_relation() {
        let (first_bundle, first_statement) =
            create_layer1_fixture(b"cli_exact_partitioned_same_shape");

        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ]));
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![
            FieldElement::new(3),
            FieldElement::new(4),
            FieldElement::new(5),
            FieldElement::new(6),
        ];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"cli_exact_partitioned_different_shape");
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");
        let second_bundle = GKRProofBundle::new_with_domain(
            proof,
            &circuit,
            &inputs,
            b"cli_exact_partitioned_different_shape",
        )
        .expect("bundle should build");
        let second_statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            b"cli_exact_partitioned_different_shape",
        );

        let bundles = aggregate_exact_batch_bundles_partitioned(
            vec![first_bundle, second_bundle],
            vec![first_statement, second_statement],
            true,
        )
        .expect("partitioned exact batch aggregation should succeed");

        assert_eq!(bundles.len(), 2);
        for bundle in bundles {
            let bytes = bundle.encode().expect("bundle encoding should succeed");
            verify_aggregated_bundle_bytes(&bytes)
                .expect("each partitioned exact aggregated bundle should verify");
        }
    }

    #[test]
    fn test_verify_aggregated_bundle_accepts_bundle_set() {
        use folding::AggregatedProofBundleSet;

        let (first_bundle, first_statement) = create_layer1_fixture(b"cli_bundle_set_same_shape");

        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ]));
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![
            FieldElement::new(3),
            FieldElement::new(4),
            FieldElement::new(5),
            FieldElement::new(6),
        ];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(b"cli_bundle_set_different_shape");
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");
        let second_bundle = GKRProofBundle::new_with_domain(
            proof,
            &circuit,
            &inputs,
            b"cli_bundle_set_different_shape",
        )
        .expect("bundle should build");
        let second_statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            b"cli_bundle_set_different_shape",
        );

        let bundles = aggregate_exact_batch_bundles_partitioned(
            vec![first_bundle, second_bundle],
            vec![first_statement, second_statement],
            true,
        )
        .expect("partitioned exact batch aggregation should succeed");
        assert_eq!(bundles.len(), 2);

        let bytes = AggregatedProofBundleSet::from_bundles(bundles)
            .expect("bundle set should build")
            .encode()
            .expect("bundle set encoding should succeed");

        verify_aggregated_bundle_bytes(&bytes)
            .expect("bundle set verification should accept partitioned aggregated outputs");
    }

    #[test]
    fn test_cli_verify_aggregated_command_accepts_missing_inputs() {
        let args = Args::parse_from([
            "lattice_prover",
            "verify",
            "--proof",
            "agg.bin",
            "--aggregated",
        ]);
        match args.command {
            Some(Command::Verify {
                proof,
                inputs,
                aggregated,
            }) => {
                assert_eq!(proof, PathBuf::from("agg.bin"));
                assert!(inputs.is_none());
                assert!(aggregated);
            }
            _ => panic!("Expected Verify command"),
        }
    }
}
