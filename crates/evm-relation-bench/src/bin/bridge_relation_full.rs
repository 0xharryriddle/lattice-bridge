//! GKR-only fixture measurements. `--keccak-profile` instead runs a separate cost model.
//! Each successful `depth<N>-basic` directory contains binary and presentation envelopes,
//! public statement inputs, `verify.log`, and `metrics.json`. A rejected attempt produces
//! `failure.json`, a stderr diagnostic and a nonzero exit, never a successful sample.
//!
//! `bridge_relation_full [--depths 6,8] [--seed 42] [--out NEW_DIRECTORY]`
use anyhow::{bail, ensure, Context, Result};
use baseline_harness::{
    common::count_gates, keccacheck::KeccacheckCostModel,
    pi_univ::{measure_bridge_gkr, GkrCheckFailure, GKR_SCENARIO},
};
use evm_relation::{
    fixture::BridgeFixture,
    ir::BridgeWitness,
    keccak::{KeccakProfile, KECCAK_RATE},
};
use serde::Serialize;
use sha3::{Digest, Sha3_256};
use std::{fs, io::{BufWriter, Write}, path::{Path, PathBuf}, process::Command, time::Instant};

#[derive(Serialize)]
struct EnvironmentMeta {
    timestamp: String,
    hostname: String,
    rustc_version: String,
    cargo_version: String,
    cpu_model: String,
    memory_mb: u64,
    cores: usize,
    workspace_head_at_run: String,
    workspace_status_at_run: String,
    debug_assertions: bool,
}

#[derive(Serialize)]
struct DepthMetrics {
    scenario: &'static str,
    variant: String,
    depth: usize,
    seed: u64,
    layers: usize,
    gates: u64,
    input_count: usize,
    residual_count: usize,
    build_time_ms: f64,
    gkr_prove_ms: f64,
    statement_hash_check_ms: f64,
    statement_hash_check_ok: bool,
    gkr_public_verify_ms: f64,
    gkr_public_verify_ok: bool,
    proof_bundle_bincode_bytes: usize,
    proof_bundle_json_pretty_bytes: u64,
    calldata_bytes: Option<u64>,
    fixture_message_keccak_blocks: usize,
    fixture_mpt_keccak_blocks: usize,
}

fn command(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program).current_dir(env!("CARGO_MANIFEST_DIR")).args(args).output()?;
    ensure!(output.status.success(), "{program} {args:?} failed recording provenance");
    Ok(String::from_utf8(output.stdout)?.trim_end().to_owned())
}

fn collect_environment() -> Result<EnvironmentMeta> {
    let timestamp = chrono::Local::now().to_rfc3339();
    let hostname = hostname::get()
        .ok()
        .map(|h| h.into_string().unwrap_or_else(|_| "unknown".into()))
        .unwrap_or_else(|| "unknown".into());
    let rustc = command("rustc", &["--version", "--verbose"])?;
    let cargo = command("cargo", &["--version"])?;
    let cpu_model = if PathBuf::from("/proc/cpuinfo").exists() {
        let content = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        content
            .lines()
            .find(|l| l.starts_with("model name"))
            .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
            .unwrap_or_else(|| "unknown".to_string())
    } else {
        "non-linux".to_string()
    };
    let mem_kb: u64 = if PathBuf::from("/proc/meminfo").exists() {
        let content = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        content
            .lines()
            .find(|l| l.starts_with("MemAvailable"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    } else {
        0
    };
    let memory_mb = mem_kb / 1024;
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    Ok(EnvironmentMeta {
        timestamp,
        hostname,
        rustc_version: rustc,
        cargo_version: cargo,
        cpu_model,
        memory_mb,
        cores,
        workspace_head_at_run: command("git", &["rev-parse", "HEAD"] )?,
        workspace_status_at_run: command("git", &["status", "--short"] )?,
        debug_assertions: cfg!(debug_assertions),
    })
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<u64> {
    let mut out = BufWriter::new(fs::File::create_new(path)?);
    serde_json::to_writer_pretty(&mut out, value)?;
    out.flush()?;
    Ok(out.get_ref().metadata()?.len())
}

/// These counts follow the encoded fixture lengths, not a runtime counter of a proving backend.
fn fixture_keccak_blocks(witness: &BridgeWitness) -> Result<(usize, usize)> {
    let BridgeWitness::Composite { keccak, mpt, .. } = witness else {
        bail!("expected a basic composite fixture");
    };
    let message = keccak.trace().permutation_count;
    let nodes = mpt.proof.account_proof.iter().map(|node| node.len() / (KECCAK_RATE / 8) + 1).sum();
    Ok((message, nodes))
}

fn run_for_depth(fixture: &BridgeFixture, out: &Path) -> Result<DepthMetrics> {
    let witness = fixture.basic_witness()?;
    let (fixture_message_keccak_blocks, fixture_mpt_keccak_blocks) = fixture_keccak_blocks(&witness)?;
    let start = Instant::now();
    let (circuit, inputs) = witness.circuit_with_inputs()?;
    let build_time_ms = start.elapsed().as_secs_f64() * 1000.0;
    let layers = circuit.layers.len();
    let gates = count_gates(&circuit);
    let residual_count = circuit.output_layer().context("missing residual output layer")?.gates.len();
    let run = measure_bridge_gkr(circuit, &inputs)?;

    // Measurements and artifacts below are reachable only on an actual verifier acceptance.
    let proof_bundle_bincode_bytes = {
        let bytes = run.bundle.encode()?;
        fs::write(out.join("proof.bundle.bin"), &bytes)?;
        let hash = hex::encode(Sha3_256::digest(&bytes));
        fs::write(out.join("proof.bundle.bin.sha3-256"), format!("{hash}  proof.bundle.bin\n"))?;
        bytes.len()
    };
    let proof_bundle_json_pretty_bytes = write_json(&out.join("proof.bundle.json"), &run.bundle)?;
    #[derive(Serialize)]
    struct PublicStatement<'a> {
        fixture: &'a BridgeFixture,
        public_inputs: &'a [devirgo::FieldElement],
        expected_outputs: &'static str,
        residual_count: usize,
    }
    write_json(&out.join("layer1_gkr_export.json"), &PublicStatement {
        fixture, public_inputs: &inputs, expected_outputs: "all_zero", residual_count,
    })?;
    let metrics = DepthMetrics {
        scenario: GKR_SCENARIO, variant: fixture.variant.clone(), depth: fixture.depth, seed: fixture.seed,
        layers, gates, input_count: inputs.len(), residual_count, build_time_ms,
        gkr_prove_ms: run.gkr_prove_ms, statement_hash_check_ms: run.statement_hash_check_ms,
        statement_hash_check_ok: true, gkr_public_verify_ms: run.gkr_public_verify_ms,
        gkr_public_verify_ok: true, proof_bundle_bincode_bytes, proof_bundle_json_pretty_bytes,
        calldata_bytes: None, fixture_message_keccak_blocks, fixture_mpt_keccak_blocks,
    };
    fs::write(out.join("verify.log"), "Statement hash and domain: match\nPublic GKR verifier, all-zero residual claim: accepted\n")?;
    write_json(&out.join("metrics.json"), &metrics)?;
    Ok(metrics)
}

fn project_keccak(fixture: &BridgeFixture, profile: KeccakProfile, out: &Path) -> Result<()> {
    let (message, nodes) = fixture_keccak_blocks(&fixture.basic_witness()?)?;
    let permutations = message + nodes;
    let (name, estimate) = match profile {
        KeccakProfile::RawBitsliced => ("raw_bitsliced", 25_000 * permutations as u64),
        KeccakProfile::KeccacheckCostModel => ("keccacheck_cost_model", KeccacheckCostModel::default().estimate(permutations, 1)),
    };
    write_json(&out.join("keccak_projection.json"), &serde_json::json!({
        "evidence_kind": "cost_model", "profile": name, "fixture": fixture,
        "fixture_message_keccak_blocks": message, "fixture_mpt_keccak_blocks": nodes,
        "keccak_permutations": permutations, "keccak_constraint_estimate": estimate,
    }))?;
    Ok(())
}

fn parse_depths(list: &str) -> Result<Vec<usize>> {
    let mut depths = Vec::new();
    for value in list.split(',') {
        let depth = value.trim().parse::<usize>().context("invalid --depths value")?;
        ensure!(depth > 0 && !depths.contains(&depth), "depth must be positive and unique: {depth}");
        depths.push(depth);
    }
    Ok(depths)
}

fn main() -> Result<()> {
    let mut out_root = None;
    let mut depths = vec![6, 8];
    let mut projection = None;
    let mut seed = 42;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        if flag == "--help" || flag == "-h" {
            println!("bridge_relation_full [--depths 6,8] [--seed 42] [--out NEW_DIRECTORY]\n\
                --profile basic is the only supported fixture. --keccak-profile raw-bitsliced|keccacheck-cost-model runs a separate projection only.");
            return Ok(());
        }
        let value = args.next().with_context(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--out" => out_root = Some(PathBuf::from(value)),
            "--depths" => depths = parse_depths(&value)?,
            "--seed" => seed = value.parse().context("invalid fixture seed")?,
            "--profile" => ensure!(value == "basic", "unsupported fixture profile: {value}"),
            "--keccak-profile" => projection = Some(match value.as_str() {
                "raw-bitsliced" | "raw_bitsliced" => KeccakProfile::RawBitsliced,
                "keccacheck-cost-model" | "keccacheck_cost_model" => KeccakProfile::KeccacheckCostModel,
                _ => bail!("unsupported Keccak projection: {value}"),
            }),
            _ => bail!("unknown flag: {flag}"),
        }
    }
    let out = out_root.unwrap_or_else(|| Path::new("output/publication-evidence").join(
        chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()));
    fs::create_dir_all(&out)?;
    let environment = collect_environment()?;
    write_json(&out.join("run.meta.json"), &environment).context("use a fresh --out directory")?;
    let mut summary = if projection.is_none() {
        Some(csv::Writer::from_writer(fs::File::create_new(out.join("summary.csv"))?))
    } else { None };
    for depth in depths {
        let fixture = BridgeFixture { variant: "basic".into(), depth, seed };
        let dir = out.join(format!("depth{depth}-basic"));
        fs::create_dir(&dir).context("refusing to overwrite an existing depth scenario")?;
        if let Some(profile) = projection {
            project_keccak(&fixture, profile, &dir)?;
            println!("depth {depth}: cost model only; no proof or verifier ran");
            continue;
        }
        let metrics = match run_for_depth(&fixture, &dir) {
            Ok(metrics) => metrics,
            Err(error) => {
                let path = dir.join("failure.json");
                write_json(&path, &serde_json::json!({
                    "status": "execution_failed", "scenario": GKR_SCENARIO, "fixture": fixture,
                    "reason": format!("{error:#}"), "verification": error.downcast_ref::<GkrCheckFailure>(),
                }))?;
                return Err(error.context(format!("depth {depth} failed; diagnostic: {}; no successful sample", path.display())));
            }
        };
        if let Some(writer) = &mut summary {
            writer.serialize(&metrics)?;
            writer.flush()?;
        }
        println!("depth {depth}: public GKR verification accepted; {}", dir.display());
    }
    Ok(())
}
