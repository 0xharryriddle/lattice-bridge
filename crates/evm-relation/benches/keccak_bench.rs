//! M3 Benchmark suite for Keccak circuit construction.
//!
//! Measures construction time for Keccak256 circuits of varying message sizes.
//! Also records constraint counts, layer counts, and gate breakdown.
//!
//! If the actual circuit implementation is not ready, a theoretical estimator is used.
//! Enable the `keccak-circuit` feature on `evm-relation` to use the real circuit.

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use devirgo::{FieldElement, Gate, Layer, LayeredCircuit};
use evm_relation::keccak::circuit::{KECCAK_RATE, KeccakCircuit, KeccakConfig};
use std::collections::HashMap;
use std::env;
use std::fs::OpenOptions;
use std::io::Write;

/// Build a KeccakCircuit, using real implementation when the `keccak-circuit` feature
/// is enabled, otherwise a placeholder dummy circuit.
#[cfg(feature = "keccak-circuit")]
fn construct_circuit(bits: &[FieldElement]) -> KeccakCircuit {
    KeccakCircuit::new(bits, KeccakConfig::new())
}

#[cfg(not(feature = "keccak-circuit"))]
fn construct_circuit(bits: &[FieldElement]) -> KeccakCircuit {
    // Dummy circuit: a single input layer with one gate per bit
    let mut circuit = LayeredCircuit::new();
    let mut input_layer = Layer::default();
    for i in 0..bits.len() {
        input_layer.gates.push(Gate::input(i));
    }
    circuit.add_layer(input_layer);
    KeccakCircuit {
        circuit,
        input_indices: (0..bits.len()).collect(),
        output_indices: vec![],
        message_len: bits.len(),
    }
}

/// Record statistics (constraints, layers, gate breakdown) to a TSV file.
fn record_stats(
    size_bytes: usize,
    constraints: usize,
    layers: usize,
    gate_counts: &HashMap<devirgo::GateType, usize>,
) {
    if let Ok(out_dir) = env::var("BENCHMARK_EVIDENCE_DIR") {
        let path = format!("{}/keccak_stats.tsv", out_dir);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .expect("Unable to open stats file for writing");
        // Format gate_counts as "Type:count,Type:count,.."
        let gate_str = {
            let mut parts: Vec<String> = Vec::new();
            for (gt, cnt) in gate_counts.iter() {
                parts.push(format!("{:?}:{}", gt, cnt));
            }
            parts.join(",")
        };
        // Write line: size constraints layers gate_str
        writeln!(
            file,
            "{} {} {} {}",
            size_bytes, constraints, layers, gate_str
        )
        .expect("Unable to write stats line");
    }
}

fn bench_keccak(c: &mut Criterion) {
    let sizes = [0, 32, 64, 128, 256, 512];

    for &size in &sizes {
        let bits_len = size * 8;
        // Create a vector of zero bits (message)
        let bits: Vec<FieldElement> = (0..bits_len).map(|_| FieldElement::new(0)).collect();

        // --- Non-timed phase: collect circuit statistics ---
        let (constraints, layers, gate_counts) = if cfg!(feature = "keccak-circuit") {
            // Build a real circuit to extract actual stats
            let kc = KeccakCircuit::new(&bits, KeccakConfig::new());
            let stats = kc.stats();
            stats
        } else {
            // Use theoretical estimates
            let est_constraints = KeccakConfig::theoretical_gates(bits_len);
            // Estimate layers: input + num_blocks*24 (rounds) + output
            let num_blocks = (bits_len + 2 + KECCAK_RATE - 1) / KECCAK_RATE;
            let est_layers = 1 + num_blocks * 24 + 1; // input + rounds + output
            (est_constraints, est_layers, HashMap::new())
        };

        // Record stats to file for later summary
        record_stats(size, constraints, layers, &gate_counts);

        // --- Timed benchmark: measure construction time ---
        let bench_id = BenchmarkId::new("keccak", size);
        c.bench_with_input(bench_id, &bits, |b, bits| {
            b.iter(|| {
                let circuit = construct_circuit(bits);
                std::hint::black_box(circuit);
            })
        });
    }
}

criterion_group!(keccak, bench_keccak);
criterion_main!(criterion_group);
