//! Plonky2 Baseline Benchmark
//!
//! This binary benchmarks Plonky2 recursive proving as a post-quantum baseline.
//! Uses Goldilocks field with 128-bit security FRI parameters.

use plonky2_baseline::benchmark_plonky2_simple;

fn main() {
    println!("Plonky2 Baseline Benchmark (Goldilocks + FRI)");
    println!("==============================================");
    println!("🔒 Security: Post-Quantum (128-bit via FRI)");
    println!();

    // Run benchmark for 64 signatures
    match benchmark_plonky2_simple(64, 42) {
        Ok(result) => {
            println!("\n📊 Results:");
            println!("  Batch Size:        {} signatures", result.batch_size);
            println!("  Gates:             {}", result.num_gates);
            println!(
                "  Build Time:        {:.2}s",
                result.build_time.as_secs_f64()
            );
            println!(
                "  Prove Time:        {:.2}ms",
                result.total_prove_time.as_secs_f64() * 1000.0
            );
            println!(
                "  Verify Time:       {:.3}ms",
                result.verify_time.as_secs_f64() * 1000.0
            );
            println!(
                "  Proof Size:        {} bytes ({:.1} KB)",
                result.recursive_proof_size,
                result.recursive_proof_size as f64 / 1024.0
            );
        }
        Err(e) => {
            eprintln!("❌ Benchmark failed: {}", e);
            std::process::exit(1);
        }
    }
}
