//! Groth16 Benchmark Harness
//!
//! Provides Groth16 proving as a baseline for comparing against LatticeBridge.

use ark_bn254::{Bn254, Fr};
use ark_ff::Field;
use ark_groth16::Groth16;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use ark_std::rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::time::{Duration, Instant};

/// Result from a Groth16 benchmark run
#[derive(Clone, Debug)]
pub struct Groth16BenchResult {
    /// Number of signature verifications (batch size)
    pub batch_size: usize,
    /// Number of R1CS constraints
    pub num_constraints: usize,
    /// Trusted setup time
    pub setup_time: Duration,
    /// Proof generation time
    pub prove_time: Duration,
    /// Proof verification time
    pub verify_time: Duration,
    /// Proof size in bytes
    pub proof_size: usize,
    /// Whether this result was extrapolated from a smaller batch
    pub extrapolated: bool,
    /// Original batch size if extrapolated
    pub original_batch_size: Option<usize>,
}

/// Poseidon-like hash circuit for BN254
/// Simulates signature verification workload
#[derive(Clone)]
pub struct PoseidonHashCircuit {
    /// Number of hash operations (signatures to verify)
    pub num_hashes: usize,
    /// Input values (private witness)
    pub inputs: Vec<Fr>,
    /// Expected outputs (public)
    pub outputs: Vec<Fr>,
}

impl PoseidonHashCircuit {
    /// Create a new circuit with random inputs
    pub fn new_random(num_hashes: usize, seed: u64) -> Self {
        use ark_std::UniformRand;

        let mut rng = ChaCha20Rng::seed_from_u64(seed);

        // Generate random inputs (2 per hash)
        let inputs: Vec<Fr> = (0..num_hashes * 2).map(|_| Fr::rand(&mut rng)).collect();

        // Compute outputs (simplified Poseidon-like hash)
        let outputs: Vec<Fr> = inputs
            .chunks(2)
            .map(|chunk| {
                // Hash simulation: (a * b + a + b)^5
                let a = chunk[0];
                let b = chunk[1];
                let sum = a * b + a + b;
                sum.pow([5u64])
            })
            .collect();

        Self {
            num_hashes,
            inputs,
            outputs,
        }
    }

    /// Estimate constraints for a given batch size
    pub fn estimate_constraints(num_hashes: usize) -> usize {
        // ~300 constraints per hash + overhead
        num_hashes * 300 + 100
    }
}

impl ConstraintSynthesizer<Fr> for PoseidonHashCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // Allocate input variables (private witness)
        let input_vars: Vec<FpVar<Fr>> = self
            .inputs
            .iter()
            .map(|val| FpVar::new_witness(cs.clone(), || Ok(*val)))
            .collect::<Result<Vec<_>, _>>()?;

        // Allocate output variables (public inputs)
        let output_vars: Vec<FpVar<Fr>> = self
            .outputs
            .iter()
            .map(|val| FpVar::new_input(cs.clone(), || Ok(*val)))
            .collect::<Result<Vec<_>, _>>()?;

        // Generate constraints for each hash
        for (i, output_var) in output_vars.iter().enumerate() {
            let a = &input_vars[i * 2];
            let b = &input_vars[i * 2 + 1];

            // Compute hash: (a * b + a + b)^5
            let ab = a * b;
            let sum = &ab + a + b;

            // Compute x^5 = x * x^4 = x * (x^2)^2
            let sum_sq = &sum * &sum;
            let sum_4 = &sum_sq * &sum_sq;
            let computed = &sum * &sum_4;

            // Enforce equality
            computed.enforce_equal(output_var)?;
        }

        Ok(())
    }
}

/// Run the Groth16 benchmark
pub fn benchmark_groth16(batch_size: usize, seed: u64) -> Result<Groth16BenchResult, String> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);

    // Create circuit
    let circuit = PoseidonHashCircuit::new_random(batch_size, seed);
    let public_inputs = circuit.outputs.clone();

    // Trusted Setup
    println!("  🔧 Running trusted setup for {} hashes...", batch_size);
    let setup_start = Instant::now();

    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit.clone(), &mut rng)
        .map_err(|e| format!("Setup failed: {:?}", e))?;

    let setup_time = setup_start.elapsed();
    println!("  ✅ Setup complete in {:.2}s", setup_time.as_secs_f64());

    // Prepare verifying key
    let pvk =
        Groth16::<Bn254>::process_vk(&vk).map_err(|e| format!("VK processing failed: {:?}", e))?;

    // Generate proof
    println!("  🔐 Generating proof...");
    let prove_start = Instant::now();

    let proof = Groth16::<Bn254>::prove(&pk, circuit.clone(), &mut rng)
        .map_err(|e| format!("Proving failed: {:?}", e))?;

    let prove_time = prove_start.elapsed();
    println!(
        "  ✅ Proof generated in {:.2}ms",
        prove_time.as_secs_f64() * 1000.0
    );

    // Serialize proof
    let mut proof_bytes = Vec::new();
    proof
        .serialize_compressed(&mut proof_bytes)
        .map_err(|e| format!("Serialization failed: {:?}", e))?;
    let proof_size = proof_bytes.len();

    // Verify proof
    println!("  ✔️  Verifying proof...");
    let verify_start = Instant::now();

    let valid = Groth16::<Bn254>::verify_with_processed_vk(&pvk, &public_inputs, &proof)
        .map_err(|e| format!("Verification failed: {:?}", e))?;

    let verify_time = verify_start.elapsed();

    if !valid {
        return Err("Proof verification failed!".to_string());
    }
    println!(
        "  ✅ Verification passed in {:.3}ms",
        verify_time.as_secs_f64() * 1000.0
    );

    // Count constraints
    let cs = ark_relations::r1cs::ConstraintSystem::<Fr>::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let num_constraints = cs.num_constraints();

    Ok(Groth16BenchResult {
        batch_size,
        num_constraints,
        setup_time,
        prove_time,
        verify_time,
        proof_size,
        extrapolated: false,
        original_batch_size: None,
    })
}

/// Run Groth16 benchmark with OOM fallback
pub fn benchmark_groth16_with_fallback(
    target_batch_size: usize,
    seed: u64,
) -> Result<Groth16BenchResult, String> {
    match benchmark_groth16(target_batch_size, seed) {
        Ok(result) => Ok(result),
        Err(e) if e.contains("memory") || e.contains("OOM") || e.contains("alloc") => {
            let fallback_size = std::cmp::min(target_batch_size / 8, 8);
            println!(
                "  ⚠️  OOM detected, falling back to {} hashes",
                fallback_size
            );

            let small_result = benchmark_groth16(fallback_size, seed)?;
            let scale_factor = target_batch_size as f64 / fallback_size as f64;

            Ok(Groth16BenchResult {
                batch_size: target_batch_size,
                num_constraints: small_result.num_constraints * (target_batch_size / fallback_size),
                setup_time: Duration::from_secs_f64(
                    small_result.setup_time.as_secs_f64() * scale_factor,
                ),
                prove_time: Duration::from_secs_f64(
                    small_result.prove_time.as_secs_f64() * scale_factor,
                ),
                verify_time: small_result.verify_time,
                proof_size: small_result.proof_size,
                extrapolated: true,
                original_batch_size: Some(fallback_size),
            })
        }
        Err(e) => Err(e),
    }
}
