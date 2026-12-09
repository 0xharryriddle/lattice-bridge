//! Lattice parameter sweep for the bridge IR sizing model (not measured norms).
//!
//! Sweeps lattice parameters across the capacity envelope for a bridge relation.

use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Context, Result};
use clap::Parser;
use serde_json::json;

use evm_relation::relation::RelationConfig;
use folding::capacity::{CapacityMetrics, LatticeParameters};
use folding::relation::build_bridge_ir;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Bridge relation scenario variant
    #[arg(long, default_value = "basic")]
    scenario: String,

    /// MPT Merkle path depth
    #[arg(long, default_value_t = 6)]
    depth: usize,

    /// Deterministic RNG seed
    #[arg(long, default_value_t = 0)]
    seed: u64,

    /// Ring degrees to explore
    #[arg(long, value_delimiter = ',', num_args = 0.., default_value = "512,1024,2048,4096,6144")]
    ring_degrees: Vec<usize>,

    /// Modulus bit-sizes
    #[arg(long, value_delimiter = ',', num_args = 0.., default_value = "61,77,91")]
    modulus_bits: Vec<u32>,

    /// Decomposition bases (powers of 2)
    #[arg(long, value_delimiter = ',', num_args = 0.., default_value = "4294967296")]
    decomp_bases: Vec<u64>,

    /// Output directory
    #[arg(long)]
    out_dir: Option<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();

    let config = RelationConfig::default();
    let bridge_ir =
        build_bridge_ir(&args.scenario, args.depth, args.seed, &config).with_context(|| {
            format!(
                "build IR (scenario={}, depth={})",
                args.scenario, args.depth
            )
        })?;

    eprintln!("==> Bridge relation counters:");
    eprintln!("   rlp_bytes        = {}", bridge_ir.counters.rlp_bytes);
    eprintln!("   mpt_depth        = {}", bridge_ir.counters.mpt_depth);
    eprintln!(
        "   keccak_perms     = {}",
        bridge_ir.counters.keccak_permutations
    );
    eprintln!(
        "   bool_constraints = {}",
        bridge_ir.counters.boolean_constraints
    );
    eprintln!(
        "   arith_constraints(m61) = {}",
        bridge_ir.counters.arithmetic_constraints_m61
    );
    eprintln!();

    let base_constraints =
        bridge_ir.counters.arithmetic_constraints_m61 + bridge_ir.counters.boolean_constraints;
    let mpt_depth = bridge_ir.counters.mpt_depth;

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock predates Unix epoch")?
        .as_secs();
    let out_dir = args
        .out_dir
        .unwrap_or_else(|| format!("output/publication-evidence/{}-param-sweep", timestamp));
    std::fs::create_dir_all(&out_dir).context("create output dir")?;

    let out_path = PathBuf::from(&out_dir).join("sweep_results.jsonl");
    let file = std::fs::File::create_new(&out_path)
        .with_context(|| format!("create fresh capture {}", out_path.display()))?;
    let mut out_file = std::io::BufWriter::new(file);

    eprintln!("Sweeping lattice parameters...");
    let mut summaries = Vec::new();

    for ring_deg in &args.ring_degrees {
        for modulus_bits in &args.modulus_bits {
            for decomp_base in &args.decomp_bases {
                let params = LatticeParameters {
                    ring_degree_d: *ring_deg,
                    modulus_q_bits: *modulus_bits,
                    decomposition_base: *decomp_base,
                };
                ensure!(
                    *ring_deg > 0
                        && *decomp_base > 0
                        && *modulus_bits <= (*ring_deg as u128).leading_zeros(),
                    "d and B must be positive and d * 2^q_bits must fit in u128"
                );
                let cap = CapacityMetrics::compute(&params, base_constraints, mpt_depth);
                ensure!(
                    cap.max_m_by_calldata > 0,
                    "B_obs is zero; utilization is undefined"
                );
                let bound = cap.max_m_by_calldata.to_string();
                let row = json!({
                    "schema_version": 2,
                    "evidence_kind": "capacity_sizing_model",
                    "timestamp": timestamp,
                    "scenario": args.scenario,
                    "depth": args.depth,
                    "seed": args.seed,
                    "ring_degree_d": ring_deg,
                    "modulus_q_bits": modulus_bits,
                    "decomposition_base": decomp_base,
                    "base_constraints": base_constraints,
                    "mpt_depth": mpt_depth,
                    "m_final": cap.m_final,
                    "B_obs": bound,
                    "max_m_by_calldata": bound,
                    "norm_slack": cap.norm_slack,
                    "capacity_ok": cap.capacity_ok,
                    "compression_ratio": cap.compression_ratio,
                    "estimated_calldata_bytes": cap.calldata_bytes,
                    "calldata_bytes": null,
                });

                serde_json::to_writer(&mut out_file, &row)?;
                writeln!(out_file)?;
                summaries.push((params, cap));
            }
        }
    }
    out_file.flush()?;

    eprintln!(
        "==> Sweep complete. Results written to {}",
        out_path.display()
    );

    println!(
        "\n{:<10} {:<10} {:<12} {:>10} {:>12} {:>12}",
        "ring_d", "q_bits", "decomp_base", "norm_slack", "max_m", "OK?"
    );
    for (params, cap) in &summaries {
        println!(
            "{:<10} {:<10} {:<12} {:>10.4} {:>12} {:>5}",
            params.ring_degree_d,
            params.modulus_q_bits,
            params.decomposition_base,
            cap.norm_slack,
            cap.max_m_by_calldata,
            if cap.capacity_ok { "YES" } else { "NO" }
        );
    }

    Ok(())
}
