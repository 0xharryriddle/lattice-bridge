//! Groth16 Baseline Benchmark (BN254)
//!
//! This binary benchmarks Groth16 proving as a baseline for comparing
//! against LatticeBridge's post-quantum security.
//!
//! **Security Note:** BN254 provides ~100-bit classical security but
//! is NOT quantum-resistant. This is the "legacy baseline" comparison.

use groth16_baseline::benchmark_groth16_with_fallback;

fn main() {
    println!("Groth16 Baseline Benchmark (BN254)");
    println!("==================================");
    println!("⚠️  Security: Pre-Quantum (~100-bit classical)");
    println!();

    // Run benchmark for 64 signatures
    match benchmark_groth16_with_fallback(64, 42) {
        Ok(result) => {
            println!("\n📊 Results:");
            println!("  Batch Size:    {} signatures", result.batch_size);
            println!("  Constraints:   {}", result.num_constraints);
            println!("  Setup Time:    {:.2}s", result.setup_time.as_secs_f64());
            println!(
                "  Prove Time:    {:.2}ms",
                result.prove_time.as_secs_f64() * 1000.0
            );
            println!(
                "  Verify Time:   {:.3}ms",
                result.verify_time.as_secs_f64() * 1000.0
            );
            println!("  Proof Size:    {} bytes", result.proof_size);
            if result.extrapolated {
                println!(
                    "  ⚠️  Note: Extrapolated from {} signatures",
                    result.original_batch_size.unwrap()
                );
            }
        }
        Err(e) => {
            eprintln!("❌ Benchmark failed: {}", e);
            std::process::exit(1);
        }
    }
}
