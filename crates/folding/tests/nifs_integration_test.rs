//! NIFS Integration Tests
//!
//! Comprehensive tests for the full Layer 1 → Layer 2 NIFS folding pipeline.

use ark_ff::One;
use cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
use devirgo::{FieldElement, GKRProver, Gate, GateType, Layer, LayeredCircuit, Transcript};
use folding::{
    aggregation::DefaultDecompositionParams,
    aggregation::{AggregationRelationKind, AggregationVerificationMode},
    pipeline::{AggregationPipeline, PipelineConfig, PipelineInput},
    GKRVerifierStatement,
};
use latticefold::{
    arith::{Arith, Witness, CCCS, CCS},
    commitment::AjtaiCommitmentScheme,
    decomposition_parameters::DecompositionParams,
    nifs::linearization::{
        LFLinearizationProver, LFLinearizationVerifier, LinearizationProver, LinearizationVerifier,
    },
    transcript::poseidon::PoseidonTranscript,
};
use stark_rings_linalg::Matrix;

// Helper function to create a test circuit
fn create_test_circuit() -> (LayeredCircuit, Vec<FieldElement>) {
    // Circuit: output = (a * b) + (c + d)
    // This matches the pattern from soundness_tests.rs
    let mut circuit = LayeredCircuit::new();

    // Layer 0: Inputs (4 inputs for proper sizing)
    let input_gates = vec![
        Gate::new(GateType::Input, 0, 0),
        Gate::new(GateType::Input, 1, 0),
        Gate::new(GateType::Input, 2, 0),
        Gate::new(GateType::Input, 3, 0),
    ];
    let layer0 = Layer::new(input_gates);
    // DO NOT pre-populate layer0.values - evaluate() will compute them
    circuit.add_layer(layer0);

    // Layer 1: a*b, c+d
    let layer1_gates = vec![
        Gate::new(GateType::Mul, 0, 1),
        Gate::new(GateType::Add, 2, 3),
    ];
    let layer1 = Layer::new(layer1_gates);
    circuit.add_layer(layer1);

    // Layer 2: (a*b) + (c+d)
    let layer2_gates = vec![Gate::new(GateType::Add, 0, 1)];
    let layer2 = Layer::new(layer2_gates);
    circuit.add_layer(layer2);

    // Witness: inputs to the circuit
    // (2 * 3) + (5 + 7) = 6 + 12 = 18
    let witness = vec![
        FieldElement::new(2),
        FieldElement::new(3),
        FieldElement::new(5),
        FieldElement::new(7),
    ];

    (circuit, witness)
}

fn create_simple_statement_bound_fixture(
    transcript_domain: &[u8],
) -> (GKRVerifierStatement, devirgo::GKRProof, Vec<FieldElement>) {
    let mut circuit = LayeredCircuit::new();
    circuit.add_layer(Layer::new(vec![
        Gate::new(GateType::Input, 0, 0),
        Gate::new(GateType::Input, 1, 0),
    ]));
    circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

    let witness = vec![FieldElement::new(3), FieldElement::new(4)];
    let statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        transcript_domain,
    );

    let mut prover = GKRProver::new(circuit);
    prover.evaluate(&witness).expect("Evaluation failed");
    let mut transcript = Transcript::new(statement.transcript_domain());
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    (statement, proof, vec![FieldElement::new(7)])
}

fn create_simple_sum_statement_fixture(
    transcript_domain: &[u8],
) -> (GKRVerifierStatement, devirgo::GKRProof, Vec<FieldElement>) {
    let mut circuit = LayeredCircuit::new();
    circuit.add_layer(Layer::new(vec![
        Gate::new(GateType::Input, 0, 0),
        Gate::new(GateType::Input, 1, 0),
    ]));
    circuit.add_layer(Layer::new(vec![Gate::new(GateType::Sum, 0, 2)]));

    let witness = vec![FieldElement::new(3), FieldElement::new(4)];
    let statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        transcript_domain,
    );

    let mut prover = GKRProver::new(circuit);
    prover.evaluate(&witness).expect("Evaluation failed");
    let mut transcript = Transcript::new(statement.transcript_domain());
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    (statement, proof, vec![FieldElement::new(7)])
}

fn create_nonzero_unary_selector_statement_fixture(
    transcript_domain: &[u8],
) -> (GKRVerifierStatement, devirgo::GKRProof, Vec<FieldElement>) {
    let mut circuit = LayeredCircuit::new();
    circuit.add_layer(Layer::new(vec![
        Gate::new(GateType::Input, 0, 0),
        Gate::new(GateType::Input, 1, 0),
    ]));
    circuit.add_layer(Layer::new(vec![Gate::new(GateType::Relay, 0, 1)]));

    let witness = vec![FieldElement::new(9), FieldElement::new(42)];
    let statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        transcript_domain,
    );

    let mut prover = GKRProver::new(circuit);
    let public_output = prover.evaluate(&witness).expect("Evaluation failed");
    let mut transcript = Transcript::new(statement.transcript_domain());
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    (statement, proof, public_output)
}

fn create_multi_output_statement_fixture(
    transcript_domain: &[u8],
) -> (GKRVerifierStatement, devirgo::GKRProof, Vec<FieldElement>) {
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

    let witness = vec![
        FieldElement::new(3),
        FieldElement::new(4),
        FieldElement::new(5),
        FieldElement::new(6),
    ];
    let statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        transcript_domain,
    );

    let mut prover = GKRProver::new(circuit);
    let public_output = prover.evaluate(&witness).expect("Evaluation failed");
    let mut transcript = Transcript::new(statement.transcript_domain());
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    (statement, proof, public_output)
}

fn create_supported_exact_multilayer_fixture(
    transcript_domain: &[u8],
) -> (GKRVerifierStatement, devirgo::GKRProof, Vec<FieldElement>) {
    let (circuit, witness) = create_test_circuit();
    let statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        transcript_domain,
    );

    let mut prover = GKRProver::new(circuit);
    let public_output = prover.evaluate(&witness).expect("Evaluation failed");
    let mut transcript = Transcript::new(statement.transcript_domain());
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    (statement, proof, public_output)
}

/// Test single proof aggregation with witness creation
#[test]
fn test_single_proof_witness_creation() {
    let (circuit, witness) = create_test_circuit();

    // Generate Layer 1 proof (GKR)
    let mut prover = GKRProver::new(circuit.clone());
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(b"test_single");
    let gkr_proof = prover.prove(&mut transcript).expect("GKR proving failed");
    let public_output = vec![FieldElement::new(18)]; // (2*3) + (5+7) = 6 + 12 = 18

    // Create aggregation pipeline
    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let config = PipelineConfig::default();
    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::new(config);

    // Aggregate the proof
    let input = PipelineInput::Single {
        proof: gkr_proof,
        public_output,
    };

    let result = pipeline.aggregate(input);
    assert!(
        result.is_ok(),
        "Single proof aggregation failed: {:?}",
        result.err()
    );

    let output = result.unwrap();

    // Verify the aggregated proof has a witness
    assert_eq!(output.aggregated_proof.num_proofs_aggregated, 1);
    assert!(
        output.aggregated_proof.witness.is_some(),
        "Witness should be created"
    );
    assert!(!output.aggregated_proof.is_placeholder);

    // Verify the witness
    let witness_result = output.aggregated_proof.witness.unwrap();
    assert!(
        !witness_result.w_ccs.is_empty(),
        "Witness w_ccs should not be empty"
    );

    println!("✅ Single proof witness creation test passed");
    println!("   Witness size: {} elements", witness_result.w_ccs.len());
}

/// Test batch proof folding with LCCCS creation
#[test]
fn test_batch_proof_folding() {
    // Reuse the same proof so the current witness-shaped adapter still yields
    // a common relation across the batch.
    let (circuit, witness) = create_test_circuit();
    let mut prover = GKRProver::new(circuit.clone());
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(b"test_batch");
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    let proofs = vec![proof.clone(), proof.clone(), proof];
    let outputs = vec![
        vec![FieldElement::new(18)],
        vec![FieldElement::new(18)],
        vec![FieldElement::new(18)],
    ];

    // Create aggregation pipeline
    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let config = PipelineConfig::default();
    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::new(config);

    // Aggregate all proofs
    let input = PipelineInput::Batch {
        proofs,
        public_outputs: outputs,
    };

    let result = pipeline.aggregate(input);
    assert!(
        result.is_ok(),
        "Batch proof aggregation failed: {:?}",
        result.err()
    );

    let output = result.unwrap();

    // Verify the aggregated proof structure
    assert_eq!(output.aggregated_proof.num_proofs_aggregated, 3);
    assert!(
        output.aggregated_proof.witness.is_some(),
        "Folded witness should exist"
    );
    assert!(
        output.aggregated_proof.accumulated.is_some(),
        "LCCCS should be created"
    );
    assert!(!output.aggregated_proof.is_placeholder);

    // Verify LCCCS structure
    let lcccs = output.aggregated_proof.accumulated.unwrap();
    assert!(!lcccs.r.is_empty(), "LCCCS random challenges should exist");
    assert!(!lcccs.v.is_empty(), "LCCCS evaluations should exist");
    assert!(!lcccs.cm.is_empty(), "LCCCS commitment should exist");

    // Verify folded witness
    let witness = output.aggregated_proof.witness.unwrap();
    assert!(
        !witness.w_ccs.is_empty(),
        "Folded witness should not be empty"
    );

    println!("✅ Batch proof folding test passed");
    println!(
        "   Folded {} proofs",
        output.aggregated_proof.num_proofs_aggregated
    );
    println!("   LCCCS r: {} elements", lcccs.r.len());
    println!("   LCCCS v: {} elements", lcccs.v.len());
    println!("   LCCCS cm: {} elements", lcccs.cm.len());
    println!("   Witness: {} elements", witness.w_ccs.len());
}

/// Test internal verification of aggregated proof and public fail-closed behavior.
#[test]
fn test_aggregated_proof_verification() {
    let (circuit, witness) = create_test_circuit();

    let mut prover = GKRProver::new(circuit.clone());
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(b"test_verify");
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");
    let proofs = vec![proof.clone(), proof];

    // Create and run pipeline
    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let config = PipelineConfig {
        verify_intermediate: true,
        ..Default::default()
    };
    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::new(config);

    let input = PipelineInput::Batch {
        proofs,
        public_outputs: vec![vec![FieldElement::new(18)], vec![FieldElement::new(18)]],
    };

    let output = pipeline.aggregate(input).expect("Aggregation failed");

    assert_eq!(
        output.aggregated_proof.metadata.relation_kind,
        AggregationRelationKind::DummyWitnessShaped
    );
    assert_eq!(
        output.aggregated_proof.metadata.verification_mode,
        AggregationVerificationMode::FoldTrace
    );

    let verification_result = pipeline.verify_cryptographic(&output);
    assert!(
        verification_result.is_ok(),
        "Internal verification check failed"
    );
    assert!(
        verification_result.unwrap(),
        "Internal aggregated proof verification failed"
    );
    assert!(!pipeline
        .verify(&output)
        .expect("Public verification should fail closed for dummy relation"));

    println!("✅ Aggregated proof verification test passed");
}

/// Test tampering with the recorded NIFS verification trace is rejected
#[test]
fn test_aggregated_proof_rejects_tampered_fold_trace() {
    let (circuit, witness) = create_test_circuit();

    let mut prover = GKRProver::new(circuit.clone());
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(b"test_tamper_trace");
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");
    let proofs = vec![proof.clone(), proof];

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let mut output = pipeline
        .aggregate(PipelineInput::Batch {
            proofs,
            public_outputs: vec![vec![FieldElement::new(18)], vec![FieldElement::new(18)]],
        })
        .expect("Aggregation failed");

    let trace = output
        .aggregated_proof
        .verification_trace
        .as_mut()
        .expect("verification trace should exist for multi-proof aggregation");
    trace.fold_steps[0].incoming_cccs.x_ccs[0] =
        trace.fold_steps[0].incoming_cccs.x_ccs[0].clone() + GoldilocksRingNTT::one();

    assert!(!pipeline
        .verify_cryptographic(&output)
        .expect("Internal verification should fail closed on tampered fold trace"));
}

/// Test exported public inputs stay bound to the recorded verification trace
#[test]
fn test_aggregated_proof_rejects_tampered_public_inputs() {
    let (circuit, witness) = create_test_circuit();

    let mut prover = GKRProver::new(circuit.clone());
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(b"test_tamper_public");
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");
    let proofs = vec![proof.clone(), proof];

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let mut output = pipeline
        .aggregate(PipelineInput::Batch {
            proofs,
            public_outputs: vec![vec![FieldElement::new(18)], vec![FieldElement::new(18)]],
        })
        .expect("Aggregation failed");

    output.public_inputs[0] = output.public_inputs[0].clone() + GoldilocksRingNTT::one();

    assert!(!pipeline
        .verify_cryptographic(&output)
        .expect("Internal verification should fail closed on public input mismatch"));
}

/// Test mismatched adapted relations fail closed in multi-proof folding
#[test]
fn test_batch_proof_folding_rejects_mismatched_relations() {
    let (circuit, witness) = create_test_circuit();

    let mut proofs = Vec::new();
    for i in 1..=2 {
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&witness).expect("Evaluation failed");

        let mut transcript = Transcript::new(format!("test_mismatched_batch_{}", i).as_bytes());
        let proof = prover.prove(&mut transcript).expect("GKR proving failed");
        proofs.push(proof);
    }

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let result = pipeline.aggregate(PipelineInput::Batch {
        proofs,
        public_outputs: vec![vec![FieldElement::new(18)], vec![FieldElement::new(18)]],
    });

    assert!(
        result.is_err(),
        "Multi-proof folding should fail closed when adapted relations differ"
    );
}

/// Test pipeline statistics tracking
#[test]
fn test_pipeline_statistics() {
    let (circuit, witness) = create_test_circuit();

    let mut prover = GKRProver::new(circuit.clone());
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(b"test_stats");
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    // Create pipeline
    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();

    let input = PipelineInput::Single {
        proof,
        public_output: vec![FieldElement::new(18)],
    };

    let output = pipeline.aggregate(input).expect("Aggregation failed");

    // Check statistics
    let stats = &output.stats;
    assert_eq!(stats.proofs_processed, 1);
    assert!(
        stats.total_witness_elements > 0,
        "Should have witness elements"
    );
    assert!(stats.adaptation_time_us > 0, "Should have adaptation time");
    // folding_time_us is u64, always >= 0, so no need to check

    println!("✅ Pipeline statistics test passed");
    println!("   Proofs processed: {}", stats.proofs_processed);
    println!("   Witness elements: {}", stats.total_witness_elements);
    println!("   Adaptation time: {}μs", stats.adaptation_time_us);
    println!("   Folding time: {}μs", stats.folding_time_us);
}

/// Test single-proof aggregation preserves a witness and passes verification
#[test]
fn test_single_proof_verification_path() {
    let (circuit, witness) = create_test_circuit();

    let mut prover = GKRProver::new(circuit.clone());
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(b"test_single_verify");
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let output = pipeline
        .aggregate(PipelineInput::Single {
            proof,
            public_output: vec![FieldElement::new(18)],
        })
        .expect("Aggregation failed");

    assert_eq!(output.aggregated_proof.num_proofs_aggregated, 1);
    assert!(output.aggregated_proof.witness.is_some());
    assert!(output.aggregated_proof.accumulated.is_some());
    assert!(output.aggregated_proof.verification_trace.is_some());
    assert_eq!(
        output.aggregated_proof.metadata.relation_kind,
        AggregationRelationKind::DummyWitnessShaped
    );
    assert_eq!(
        output.aggregated_proof.metadata.verification_mode,
        AggregationVerificationMode::SingleLinearized
    );
    assert!(pipeline
        .verify_cryptographic(&output)
        .expect("Single-proof internal verification should run"));
    assert!(!pipeline
        .verify(&output)
        .expect("Public verification should fail closed for dummy relation"));
}

/// Test statement-bound single-proof aggregation succeeds end-to-end on the
/// bounded verifier relation, while public verification still fails closed.
#[test]
fn test_statement_bound_single_proof_aggregation_succeeds_cryptographically() {
    let (circuit, witness) = create_test_circuit();
    let statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        b"test_statement_bound_single",
    );

    let mut prover = GKRProver::new(circuit);
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(statement.transcript_domain());
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let output = pipeline
        .aggregate_statement_bound_single(proof, statement, vec![FieldElement::new(18)])
        .expect("bounded statement aggregation should succeed");

    assert_eq!(output.aggregated_proof.num_proofs_aggregated, 1);
    assert_eq!(
        output.aggregated_proof.metadata.relation_kind,
        AggregationRelationKind::BoundedVerifierRelation
    );
    assert_eq!(
        output.aggregated_proof.metadata.verification_mode,
        AggregationVerificationMode::SingleLinearized
    );
    assert!(pipeline
        .verify_cryptographic(&output)
        .expect("bounded statement proof should pass internal cryptographic verification"));
    assert!(!pipeline
        .verify(&output)
        .expect("public verification must stay fail-closed for bounded relations"));
}

#[test]
fn test_statement_exact_single_proof_aggregation_is_publicly_verifiable() {
    let (statement, proof, public_output) =
        create_simple_statement_bound_fixture(b"test_statement_exact_single");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let output = pipeline
        .aggregate_statement_exact_single(proof, statement, public_output)
        .expect("exact statement aggregation should succeed on the supported subset");

    assert_eq!(output.aggregated_proof.num_proofs_aggregated, 1);
    assert_eq!(
        output.aggregated_proof.metadata.relation_kind,
        AggregationRelationKind::RealVerifierRelation
    );
    assert_eq!(
        output.aggregated_proof.metadata.verification_mode,
        AggregationVerificationMode::SingleLinearized
    );
    assert!(pipeline
        .verify_cryptographic(&output)
        .expect("exact statement proof should pass internal cryptographic verification"));
    assert!(pipeline
        .verify(&output)
        .expect("public verification should succeed for the exact supported subset"));
}

#[test]
fn test_statement_exact_single_proof_supports_sum_gate_publicly() {
    let (statement, proof, public_output) =
        create_simple_sum_statement_fixture(b"test_statement_exact_single_sum");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let output = pipeline
        .aggregate_statement_exact_single(proof, statement, public_output)
        .expect("exact sum-gate aggregation should succeed on the supported subset");

    assert_eq!(
        output.aggregated_proof.metadata.relation_kind,
        AggregationRelationKind::RealVerifierRelation
    );
    assert_eq!(
        output.aggregated_proof.metadata.verification_mode,
        AggregationVerificationMode::SingleLinearized
    );
    assert!(pipeline
        .verify_cryptographic(&output)
        .expect("exact sum-gate proof should pass internal cryptographic verification"));
    assert!(pipeline
        .verify(&output)
        .expect("public verification should succeed for supported sum-gate exact proofs"));
}

#[test]
fn test_statement_exact_single_proof_supports_nonzero_unary_selector_publicly() {
    let (statement, proof, public_output) =
        create_nonzero_unary_selector_statement_fixture(b"test_statement_exact_single_relay_v1");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let output = pipeline
        .aggregate_statement_exact_single(proof, statement, public_output)
        .expect("exact unary-selector aggregation should succeed on the supported subset");

    assert_eq!(
        output.aggregated_proof.metadata.relation_kind,
        AggregationRelationKind::RealVerifierRelation
    );
    assert_eq!(
        output.aggregated_proof.metadata.verification_mode,
        AggregationVerificationMode::SingleLinearized
    );
    assert!(pipeline.verify_cryptographic(&output).expect(
        "exact nonzero unary-selector proof should pass internal cryptographic verification"
    ));
    assert!(pipeline
        .verify(&output)
        .expect("public verification should succeed for exact nonzero unary selectors"));
}

#[test]
fn test_statement_exact_single_proof_supports_multi_output_publicly() {
    let (statement, proof, public_output) =
        create_multi_output_statement_fixture(b"test_statement_exact_single_multi_output");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let output = pipeline
        .aggregate_statement_exact_single(proof, statement, public_output)
        .expect("exact multi-output aggregation should succeed on the supported subset");

    assert_eq!(
        output.aggregated_proof.metadata.relation_kind,
        AggregationRelationKind::RealVerifierRelation
    );
    assert_eq!(
        output.aggregated_proof.metadata.verification_mode,
        AggregationVerificationMode::SingleLinearized
    );
    assert!(pipeline
        .verify_cryptographic(&output)
        .expect("exact multi-output proof should pass internal cryptographic verification"));
    assert!(pipeline
        .verify(&output)
        .expect("public verification should succeed for supported multi-output exact proofs"));
}

#[test]
fn test_statement_exact_batch_prereq_identical_relations_share_common_r1cs() {
    let (statement, proof, public_output) =
        create_simple_statement_bound_fixture(b"test_statement_exact_batch_identical_prereq");

    let adapter = folding::R1CSAdapter::<GoldilocksRingNTT>::with_defaults();
    let first = adapter
        .convert_gkr_proof_production_with_statement(&proof, &statement, &public_output)
        .expect("first exact conversion should succeed");
    let second = adapter
        .convert_gkr_proof_production_with_statement(&proof, &statement, &public_output)
        .expect("second exact conversion should succeed");

    assert_eq!(
        first.r1cs, second.r1cs,
        "identical exact statements must synthesize the same R1CS relation before batching"
    );
    assert_eq!(
        first.relation_fingerprint, second.relation_fingerprint,
        "identical exact statements must share the same relation fingerprint before batching"
    );
    assert_eq!(first.public_inputs, second.public_inputs);
}

#[test]
#[ignore = "expensive exact multi-proof NIFS smoke test"]
fn test_statement_exact_batch_aggregation_is_publicly_verifiable() {
    let (statement, proof, public_output) =
        create_simple_statement_bound_fixture(b"test_statement_exact_batch_identical");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let output = pipeline
        .aggregate_statement_exact_batch(
            vec![proof.clone(), proof],
            vec![statement.clone(), statement],
            vec![public_output.clone(), public_output],
        )
        .expect("identical exact relations should aggregate successfully");

    assert_eq!(output.aggregated_proof.num_proofs_aggregated, 2);
    assert_eq!(
        output.aggregated_proof.metadata.relation_kind,
        AggregationRelationKind::RealVerifierRelation
    );
    assert_eq!(
        output.aggregated_proof.metadata.verification_mode,
        AggregationVerificationMode::FoldTrace
    );
    assert!(pipeline
        .verify_cryptographic(&output)
        .expect("exact batch proof should pass internal cryptographic verification"));
    assert!(pipeline
        .verify(&output)
        .expect("public verification should succeed for exact batched relations"));
}

#[test]
fn test_statement_exact_batch_aggregation_rejects_relation_mismatch() {
    let (first_statement, first_proof, first_public_output) =
        create_simple_statement_bound_fixture(b"test_statement_exact_batch_mismatch_simple");
    let (second_statement, second_proof, second_public_output) =
        create_supported_exact_multilayer_fixture(
            b"test_statement_exact_batch_mismatch_multilayer",
        );

    let adapter = folding::R1CSAdapter::<GoldilocksRingNTT>::with_defaults();
    let first_adapted = adapter
        .convert_gkr_proof_production_with_statement(
            &first_proof,
            &first_statement,
            &first_public_output,
        )
        .expect("first exact conversion should succeed");
    let second_adapted = adapter
        .convert_gkr_proof_production_with_statement(
            &second_proof,
            &second_statement,
            &second_public_output,
        )
        .expect("second exact conversion should succeed");
    assert_ne!(
        first_adapted.relation_fingerprint, second_adapted.relation_fingerprint,
        "different exact statement shapes must produce different relation fingerprints"
    );

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;
    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let error = match pipeline.aggregate_statement_exact_batch(
        vec![first_proof, second_proof],
        vec![first_statement, second_statement],
        vec![first_public_output, second_public_output],
    ) {
        Ok(_) => panic!("mismatched exact relations must fail closed"),
        Err(error) => error,
    };

    assert!(
        error.to_string().contains("fingerprint"),
        "unexpected exact batch mismatch error: {error}"
    );
}

#[test]
fn test_statement_exact_batch_partitioned_keeps_identical_relations_together() {
    let (statement, proof, public_output) =
        create_simple_statement_bound_fixture(b"test_statement_exact_batch_partitioned_same");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let outputs = pipeline
        .aggregate_statement_exact_batch_partitioned(
            vec![proof.clone(), proof],
            vec![statement.clone(), statement],
            vec![public_output.clone(), public_output],
        )
        .expect("identical exact relations should stay in one partition");

    assert_eq!(outputs.len(), 1);
    let output = &outputs[0];
    assert_eq!(output.aggregated_proof.num_proofs_aggregated, 2);
    assert_eq!(
        output.aggregated_proof.metadata.relation_kind,
        AggregationRelationKind::RealVerifierRelation
    );
    assert!(pipeline
        .verify(output)
        .expect("partitioned exact batch output should remain publicly verifiable"));
}

#[test]
fn test_statement_exact_batch_prereq_same_shape_different_domains_share_common_r1cs() {
    let (first_statement, first_proof, first_public_output) =
        create_supported_exact_multilayer_fixture(b"test_statement_exact_batch_domain_a");
    let (second_statement, second_proof, second_public_output) =
        create_supported_exact_multilayer_fixture(b"test_statement_exact_batch_domain_b");

    let adapter = folding::R1CSAdapter::<GoldilocksRingNTT>::with_defaults();
    let first_adapted = adapter
        .convert_gkr_proof_production_with_statement(
            &first_proof,
            &first_statement,
            &first_public_output,
        )
        .expect("first exact conversion should succeed");
    let second_adapted = adapter
        .convert_gkr_proof_production_with_statement(
            &second_proof,
            &second_statement,
            &second_public_output,
        )
        .expect("second exact conversion should succeed");

    assert_eq!(
        first_adapted.r1cs, second_adapted.r1cs,
        "same-shape exact statements should synthesize one common relation across transcript domains"
    );
    assert_eq!(
        first_adapted.relation_fingerprint, second_adapted.relation_fingerprint,
        "same-shape exact statements should share a stable relation fingerprint across transcript domains"
    );
}

#[test]
fn test_statement_exact_batch_partitioned_splits_relation_mismatch() {
    let (first_statement, first_proof, first_public_output) =
        create_simple_statement_bound_fixture(b"test_statement_exact_partitioned_simple");
    let (second_statement, second_proof, second_public_output) =
        create_supported_exact_multilayer_fixture(b"test_statement_exact_partitioned_multilayer");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;
    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let outputs = pipeline
        .aggregate_statement_exact_batch_partitioned(
            vec![first_proof, second_proof],
            vec![first_statement, second_statement],
            vec![first_public_output, second_public_output],
        )
        .expect("partitioned exact batching should split mismatched relations");

    assert_eq!(outputs.len(), 2);
    for output in &outputs {
        assert_eq!(output.aggregated_proof.num_proofs_aggregated, 1);
        assert_eq!(
            output.aggregated_proof.metadata.relation_kind,
            AggregationRelationKind::RealVerifierRelation
        );
        assert!(pipeline
            .verify(output)
            .expect("each partitioned exact output should remain publicly verifiable"));
    }
}

#[test]
fn test_statement_bound_batch_prereq_identical_relations_share_common_r1cs() {
    let (statement, proof, public_output) =
        create_simple_statement_bound_fixture(b"test_statement_bound_batch_identical_prereq");

    let adapter = folding::R1CSAdapter::<GoldilocksRingNTT>::with_defaults();
    let first = adapter
        .convert_gkr_proof_sumcheck_consistency_with_statement(&proof, &statement, &public_output)
        .expect("first bounded conversion should succeed");
    let second = adapter
        .convert_gkr_proof_sumcheck_consistency_with_statement(&proof, &statement, &public_output)
        .expect("second bounded conversion should succeed");

    assert_eq!(
        first.r1cs, second.r1cs,
        "identical bounded statements must synthesize the same R1CS relation before batching"
    );
    assert_eq!(first.public_inputs, second.public_inputs);
}

#[test]
#[ignore = "expensive bounded multi-proof NIFS smoke test"]
fn test_statement_bound_batch_aggregation_succeeds_for_identical_relations() {
    let (statement, proof, public_output) =
        create_simple_statement_bound_fixture(b"test_statement_bound_batch_identical");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let output = pipeline
        .aggregate_statement_bound_batch(
            vec![proof.clone(), proof],
            vec![statement.clone(), statement],
            vec![public_output.clone(), public_output],
        )
        .expect("identical bounded relations should aggregate successfully");

    assert_eq!(output.aggregated_proof.num_proofs_aggregated, 2);
    assert_eq!(
        output.aggregated_proof.metadata.relation_kind,
        AggregationRelationKind::BoundedVerifierRelation
    );
    assert_eq!(
        output.aggregated_proof.metadata.verification_mode,
        AggregationVerificationMode::FoldTrace
    );
    assert!(pipeline
        .verify_cryptographic(&output)
        .expect("bounded batch proof should pass internal cryptographic verification"));
    assert!(!pipeline
        .verify(&output)
        .expect("public verification must stay fail-closed for bounded batched relations"));
}

#[test]
fn test_statement_bound_batch_aggregation_rejects_relation_mismatch() {
    let (circuit, witness) = create_test_circuit();
    let first_statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        b"test_statement_bound_batch_a",
    );
    let second_statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        b"test_statement_bound_batch_b",
    );

    let mut first_prover = GKRProver::new(circuit.clone());
    first_prover.evaluate(&witness).expect("Evaluation failed");
    let mut first_transcript = Transcript::new(first_statement.transcript_domain());
    let first_proof = first_prover
        .prove(&mut first_transcript)
        .expect("first GKR proving failed");

    let mut second_prover = GKRProver::new(circuit);
    second_prover.evaluate(&witness).expect("Evaluation failed");
    let mut second_transcript = Transcript::new(second_statement.transcript_domain());
    let second_proof = second_prover
        .prove(&mut second_transcript)
        .expect("second GKR proving failed");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let error = match pipeline.aggregate_statement_bound_batch(
        vec![first_proof, second_proof],
        vec![first_statement, second_statement],
        vec![vec![FieldElement::new(18)], vec![FieldElement::new(18)]],
    ) {
        Ok(_) => panic!("mismatched bounded relations must fail closed"),
        Err(error) => error,
    };

    assert!(
        error.to_string().contains("common r1cs relation"),
        "unexpected batch mismatch error: {error}"
    );
}

#[test]
fn test_statement_bound_batch_partitioned_splits_relation_mismatch() {
    let (circuit, witness) = create_test_circuit();
    let first_statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        b"test_statement_bound_partitioned_batch_a",
    );
    let second_statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        b"test_statement_bound_partitioned_batch_b",
    );

    let mut first_prover = GKRProver::new(circuit.clone());
    first_prover.evaluate(&witness).expect("Evaluation failed");
    let mut first_transcript = Transcript::new(first_statement.transcript_domain());
    let first_proof = first_prover
        .prove(&mut first_transcript)
        .expect("first GKR proving failed");

    let mut second_prover = GKRProver::new(circuit);
    second_prover.evaluate(&witness).expect("Evaluation failed");
    let mut second_transcript = Transcript::new(second_statement.transcript_domain());
    let second_proof = second_prover
        .prove(&mut second_transcript)
        .expect("second GKR proving failed");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let outputs = pipeline
        .aggregate_statement_bound_batch_partitioned(
            vec![first_proof, second_proof],
            vec![first_statement, second_statement],
            vec![vec![FieldElement::new(18)], vec![FieldElement::new(18)]],
        )
        .expect("partitioned bounded batching should split mismatched relations");

    assert_eq!(outputs.len(), 2);
    for output in &outputs {
        assert_eq!(output.aggregated_proof.num_proofs_aggregated, 1);
        assert_eq!(
            output.aggregated_proof.metadata.relation_kind,
            AggregationRelationKind::BoundedVerifierRelation
        );
        assert!(pipeline
            .verify_cryptographic(output)
            .expect("each partitioned bounded output should pass internal verification"));
        assert!(!pipeline
            .verify(output)
            .expect("public verification must stay fail-closed for bounded partitioned outputs"));
    }
}

#[test]
fn test_statement_bound_multilayer_adapter_ccs_relation_holds() {
    let (circuit, witness) = create_test_circuit();
    let statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        b"test_statement_bound_single",
    );

    let mut prover = GKRProver::new(circuit);
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(statement.transcript_domain());
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    let adapter = folding::R1CSAdapter::<GoldilocksRingNTT>::with_defaults();
    let adapted = adapter
        .convert_gkr_proof_sumcheck_consistency_with_statement(
            &proof,
            &statement,
            &[FieldElement::new(18)],
        )
        .expect("statement-bound conversion should succeed");

    assert!(
        adapted.r1cs.check_relation(&adapted.z).is_ok(),
        "multilayer bounded statement should satisfy R1CS before CCS conversion"
    );

    let witness = Witness::<GoldilocksRingNTT>::from_w_ccs::<DefaultDecompositionParams>(
        adapted.witness.clone(),
    );
    let ccs = CCS::from_r1cs_padded(
        adapted.r1cs.clone(),
        witness.w_ccs.len(),
        DefaultDecompositionParams::L,
    );

    assert!(
        ccs.check_relation(&adapted.z).is_ok(),
        "multilayer bounded statement should satisfy CCS"
    );
}

#[test]
fn test_statement_bound_multilayer_linearization_roundtrip() {
    let (circuit, witness) = create_test_circuit();
    let statement = GKRVerifierStatement::with_transcript_domain(
        circuit.clone(),
        witness.clone(),
        b"test_statement_bound_single",
    );

    let mut prover = GKRProver::new(circuit);
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(statement.transcript_domain());
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    let adapter = folding::R1CSAdapter::<GoldilocksRingNTT>::with_defaults();
    let adapted = adapter
        .convert_gkr_proof_sumcheck_consistency_with_statement(
            &proof,
            &statement,
            &[FieldElement::new(18)],
        )
        .expect("statement-bound conversion should succeed");

    assert!(
        adapted.r1cs.check_relation(&adapted.z).is_ok(),
        "multilayer bounded statement should satisfy R1CS before linearization"
    );

    let witness = Witness::<GoldilocksRingNTT>::from_w_ccs::<DefaultDecompositionParams>(
        adapted.witness.clone(),
    );
    let ccs = CCS::from_r1cs_padded(
        adapted.r1cs.clone(),
        witness.w_ccs.len(),
        DefaultDecompositionParams::L,
    );

    let mut rng = ark_std::test_rng();
    let scheme = AjtaiCommitmentScheme::new(Matrix::rand(&mut rng, 4, witness.f.len()));
    let cccs = CCCS {
        cm: witness
            .commit::<DefaultDecompositionParams>(&scheme)
            .expect("commitment should succeed"),
        x_ccs: adapted.public_inputs.clone(),
    };

    let mut prover_transcript =
        PoseidonTranscript::<GoldilocksRingNTT, GoldilocksChallengeSet>::default();
    let (accumulator, proof) = LFLinearizationProver::<
        _,
        PoseidonTranscript<GoldilocksRingNTT, GoldilocksChallengeSet>,
    >::prove(&cccs, &witness, &mut prover_transcript, &ccs)
    .expect("multilayer bounded linearization prover should succeed");

    let mut verifier_transcript =
        PoseidonTranscript::<GoldilocksRingNTT, GoldilocksChallengeSet>::default();
    let replayed = LFLinearizationVerifier::<
        _,
        PoseidonTranscript<GoldilocksRingNTT, GoldilocksChallengeSet>,
    >::verify(&cccs, &proof, &mut verifier_transcript, &ccs)
    .expect("multilayer bounded linearization replay should succeed");

    assert_eq!(replayed, accumulator);
}

/// Test single-proof verification rejects tampered exported public inputs on the
/// real linearization path.
#[test]
fn test_single_proof_verification_rejects_tampered_public_inputs() {
    let (circuit, witness) = create_test_circuit();

    let mut prover = GKRProver::new(circuit.clone());
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(b"test_single_verify_tamper");
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let mut output = pipeline
        .aggregate(PipelineInput::Single {
            proof,
            public_output: vec![FieldElement::new(18)],
        })
        .expect("Aggregation failed");

    output.public_inputs[0] = output.public_inputs[0].clone() + GoldilocksRingNTT::one();

    assert!(!pipeline
        .verify_cryptographic(&output)
        .expect("Single-proof internal verification should fail closed on public input mismatch"));
}

/// Test metadata tampering is rejected before the verifier replays the fold trace.
#[test]
fn test_aggregated_proof_rejects_tampered_metadata_hash() {
    let (circuit, witness) = create_test_circuit();

    let mut prover = GKRProver::new(circuit.clone());
    prover.evaluate(&witness).expect("Evaluation failed");

    let mut transcript = Transcript::new(b"test_tamper_metadata");
    let proof = prover.prove(&mut transcript).expect("GKR proving failed");
    let proofs = vec![proof.clone(), proof];

    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();
    let mut output = pipeline
        .aggregate(PipelineInput::Batch {
            proofs,
            public_outputs: vec![vec![FieldElement::new(18)], vec![FieldElement::new(18)]],
        })
        .expect("Aggregation failed");

    output.aggregated_proof.metadata.statement_hash[0] ^= 0x01;

    assert!(!pipeline
        .verify_cryptographic(&output)
        .expect("Internal verification should fail closed on metadata mismatch"));
}

/// Test empty batch handling
#[test]
fn test_empty_batch_error() {
    type Ring = GoldilocksRingNTT;
    type DP = DefaultDecompositionParams;
    type CS = GoldilocksChallengeSet;

    let mut pipeline = AggregationPipeline::<Ring, DP, CS>::with_defaults();

    let input = PipelineInput::Batch {
        proofs: vec![],
        public_outputs: vec![],
    };

    let result = pipeline.aggregate(input);
    assert!(result.is_err(), "Empty batch should produce an error");

    println!("✅ Empty batch error handling test passed");
}
