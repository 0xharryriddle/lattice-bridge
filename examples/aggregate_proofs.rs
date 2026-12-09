//! End-to-end example demonstrating the Layer 1 → Layer 2 aggregation pipeline.
//!
//! This example shows:
//! 1. Creating a circuit and witness (Layer 0)
//! 2. Generating a GKR proof using deVirgo (Layer 1)
//! 3. Aggregating the proof using LatticeFold (Layer 2)
//!
//! # Run this example
//!
//! ```bash
//! cargo run --example aggregate_proofs
//! ```

use std::time::Instant;

// Layer 1: deVirgo
use devirgo::{
    FieldElement, MasterConfig, MasterNode, Transcript,
    circuit::{Gate, GateType, LayeredCircuit},
    gkr::GKRProver,
};

// Layer 2: LatticeFold - use re-exports from folding crate
use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
use folding::{
    AggregationPipeline, PipelineBuilder, PipelineInput, aggregation::DefaultDecompositionParams,
};

/// Type alias for our pipeline (for documentation)
#[allow(dead_code)]
type Pipeline =
    AggregationPipeline<GoldilocksRingNTT, DefaultDecompositionParams, GoldilocksChallengeSet>;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("╔════════════════════════════════════════════════════════════════╗");
    println!("║    LatticeBridge: Layer 1 → Layer 2 Aggregation Example        ║");
    println!("╚════════════════════════════════════════════════════════════════╝\n");

    // ==========================================================================
    // Step 0: Create a test circuit and witness
    // ==========================================================================
    println!("📐 Step 0: Creating test circuit...");

    let circuit = create_test_circuit();
    let witness = create_test_witness(&circuit);

    println!("   Circuit layers: {}", circuit.layers.len());
    println!(
        "   Total gates: {}",
        circuit.layers.iter().map(|l| l.gates.len()).sum::<usize>()
    );
    println!("   Witness elements: {}\n", witness.len());

    // ==========================================================================
    // Step 1: Generate Layer 1 proof using deVirgo
    // ==========================================================================
    println!("🔷 Step 1: Generating GKR proof (Layer 1)...");

    let start = Instant::now();

    // Option A: Single-prover GKR
    let mut prover = GKRProver::new(circuit.clone());
    let mut transcript = Transcript::new(b"gkr_example");

    // Evaluate the circuit with the witness
    prover.evaluate(&witness)?;

    // Generate proof
    let gkr_proof = prover.prove(&mut transcript)?;

    let layer1_time = start.elapsed();

    println!("   Proof generated in {:?}", layer1_time);
    println!("   Layer proofs: {}", gkr_proof.layer_proofs.len());
    println!("   Final random point dim: {}\n", gkr_proof.final_r.len());

    // ==========================================================================
    // Step 2: Aggregate using LatticeFold (Layer 2)
    // ==========================================================================
    println!("🔶 Step 2: Aggregating via LatticeFold (Layer 2)...");

    let start = Instant::now();

    // Create the pipeline
    let mut pipeline = PipelineBuilder::<
        GoldilocksRingNTT,
        DefaultDecompositionParams,
        GoldilocksChallengeSet,
    >::new()
    .max_sumcheck_rounds(64)
    .num_gkr_layers(16)
    .verify_intermediate(true)
    .build();

    // Create pipeline input
    let public_output: Vec<FieldElement> = circuit
        .layers
        .last()
        .map(|l| l.values.clone())
        .unwrap_or_default();

    let input = PipelineInput::Single {
        proof: gkr_proof.clone(),
        public_output,
    };

    // Run aggregation
    let output = pipeline.aggregate(input)?;

    let layer2_time = start.elapsed();

    println!("   Aggregation completed in {:?}", layer2_time);
    println!("   Stats: {:?}", output.stats);
    println!();

    // ==========================================================================
    // Step 3: Demonstrate batch aggregation
    // ==========================================================================
    println!("📦 Step 3: Batch aggregation (multiple proofs)...");

    // Generate a few more proofs
    let num_proofs = 4;
    let mut proofs = vec![gkr_proof.clone()];
    let mut outputs = vec![
        circuit
            .layers
            .last()
            .map(|l| l.values.clone())
            .unwrap_or_default(),
    ];

    for _ in 1..num_proofs {
        let mut new_transcript = Transcript::new(b"gkr_batch");
        let p = prover.prove(&mut new_transcript)?;
        proofs.push(p);
        outputs.push(
            circuit
                .layers
                .last()
                .map(|l| l.values.clone())
                .unwrap_or_default(),
        );
    }

    let start = Instant::now();

    // Reset pipeline stats
    pipeline.reset_stats();

    let batch_input = PipelineInput::Batch {
        proofs,
        public_outputs: outputs,
    };

    let batch_output = pipeline.aggregate(batch_input)?;

    let batch_time = start.elapsed();

    println!("   {} proofs aggregated in {:?}", num_proofs, batch_time);
    println!("   Stats: {:?}", batch_output.stats);
    println!();

    // ==========================================================================
    // Step 4: Demonstrate distributed proving + aggregation
    // ==========================================================================
    println!("🌐 Step 4: Distributed proving (multi-worker)...");

    let config = MasterConfig {
        num_workers: 4,
        ..Default::default()
    };
    let mut master = MasterNode::new(config);
    master.init_workers(4);

    let start = Instant::now();

    let distributed_proof = master.prove_distributed(&circuit, &witness)?;

    let distributed_time = start.elapsed();

    println!("   Distributed proof generated in {:?}", distributed_time);
    println!(
        "   Sumcheck proofs: {}",
        distributed_proof.sumcheck_proofs.len()
    );
    println!("   Final claims: {}", distributed_proof.final_claims.len());
    println!();

    // Aggregate distributed proof
    println!("   Aggregating distributed proof...");

    let start = Instant::now();
    pipeline.reset_stats();

    let distributed_input = PipelineInput::Distributed {
        proof: distributed_proof,
        public_output: Vec::new(),
    };

    let distributed_output = pipeline.aggregate(distributed_input)?;

    println!(
        "   Distributed aggregation completed in {:?}",
        start.elapsed()
    );
    println!("   Stats: {:?}", distributed_output.stats);
    println!();

    // ==========================================================================
    // Summary
    // ==========================================================================
    println!("═══════════════════════════════════════════════════════════════════");
    println!("                           Summary                                  ");
    println!("═══════════════════════════════════════════════════════════════════");
    println!("  Layer 1 (GKR) time:        {:?}", layer1_time);
    println!("  Layer 2 (LatticeFold) time: {:?}", layer2_time);
    println!(
        "  Total proof size reduction: ~{:.0}x (estimated)",
        estimate_compression()
    );
    println!("═══════════════════════════════════════════════════════════════════");
    println!();
    println!("✅ All steps completed successfully!");

    Ok(())
}

/// Create a test circuit with arithmetic operations
fn create_test_circuit() -> LayeredCircuit {
    // Create a circuit that computes:
    // Layer 0 (Input): 4 inputs [a, b, c, d]
    // Layer 1: a*b, c+d
    // Layer 2: (a*b) + (c+d)
    use devirgo::circuit::CircuitBuilder;

    let mut builder = CircuitBuilder::new();

    // Layer 0: 4 input gates
    builder.add_input_layer(4);

    // Layer 1: 2 gates operating on inputs
    builder.add_layer(vec![
        Gate::new(GateType::Mul, 0, 1), // gate 0: input[0] * input[1]
        Gate::new(GateType::Add, 2, 3), // gate 1: input[2] + input[3]
    ]);

    // Layer 2 (output): 1 gate
    builder.add_layer(vec![
        Gate::new(GateType::Add, 0, 1), // gate 0: layer1[0] + layer1[1]
    ]);

    builder.build()
}

/// Create test witness values
fn create_test_witness(_circuit: &LayeredCircuit) -> Vec<FieldElement> {
    // Input values for the 4 input gates
    vec![
        FieldElement::new(3), // a
        FieldElement::new(5), // b
        FieldElement::new(7), // c
        FieldElement::new(2), // d
    ]
    // Expected: Layer 1 = [15, 9], Layer 2 = [24]
}

/// Estimate compression ratio (placeholder)
fn estimate_compression() -> f64 {
    // Real compression ratios:
    // - Layer 1 GKR proof: ~1-5 MB depending on circuit size
    // - Layer 2 aggregated: ~10-50 KB
    // - Compression: 20-100x typical
    50.0
}
