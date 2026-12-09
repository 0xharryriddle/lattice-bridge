//! One measurement point per process: build B accepted LB-TGK-2 originals of one small public
//! circuit, then time strict Layer-2 `produce` and `verify` (LB-FLD-2) on the same frame.
//! Prints one JSON line. Peak RSS (VmHWM) covers the whole process, including Layer 1.
//!
//!   chain:L  one public input, L single-gate multiplication layers
//!   wide:K   2^K public inputs, one layer of 2^(K-1) pairwise multiplications
use std::time::Instant;

use anyhow::{ensure, Context, Result};
use clap::Parser;
use devirgo::{gkr::tensor_gkr, FieldElement, GKRProver, GKRVerifier, Gate, Layer, LayeredCircuit};
use folding::strict::{self, StrictInstance, StrictSetup};
use serde_json::json;

#[derive(Parser)]
struct Args {
    /// chain:L or wide:K
    #[arg(long)]
    circuit: String,
    #[arg(long, default_value_t = 1)]
    batch: usize,
    #[arg(long, default_value_t = 10)]
    reps: usize,
}

fn circuit(spec: &str) -> Result<(LayeredCircuit, usize)> {
    let (kind, n) = spec.split_once(':').context("circuit spec")?;
    let n: usize = n.parse()?;
    let mut c = LayeredCircuit::new();
    let inputs = match kind {
        "chain" => {
            c.add_layer(Layer::new(vec![Gate::input(0)]));
            for _ in 0..n {
                c.add_layer(Layer::new(vec![Gate::mul(0, 0)]));
            }
            1
        }
        "wide" => {
            ensure!(n >= 1, "wide needs K >= 1");
            c.add_layer(Layer::new((0..1 << n).map(Gate::input).collect()));
            c.add_layer(Layer::new((0..1 << (n - 1)).map(|i| Gate::mul(2 * i, 2 * i + 1)).collect()));
            1 << n
        }
        _ => anyhow::bail!("unknown circuit kind"),
    };
    Ok((c, inputs))
}

fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1e3
}

fn peak_rss_kib() -> Result<u64> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).context("VmHWM")?;
    Ok(line.split_whitespace().nth(1).context("VmHWM value")?.parse()?)
}

fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(args.batch >= 1 && args.reps >= 1, "batch and reps must be positive");
    let (base, n_inputs) = circuit(&args.circuit)?;
    let gates_out = base.layers.last().context("layers")?.gates.len();
    let (mut l1_prove, mut l1_verify, mut adapt, mut l1_bytes) = (Vec::new(), Vec::new(), Vec::new(), 0);
    let mut originals = Vec::with_capacity(args.batch);
    for b in 0..args.batch {
        // Distinct accepted originals: different inputs and application contexts, same relation.
        let inputs: Vec<_> = (0..n_inputs).map(|i| FieldElement::new(2 + i as u64 + 7 * b as u64)).collect();
        let public: Vec<_> = inputs.iter().copied().enumerate().collect();
        let mut outputs = base.evaluate(&inputs)?.pop().context("outputs")?;
        outputs.truncate(gates_out);
        let mut context: [u8; 64] = std::array::from_fn(|i| i as u8);
        context[56..].copy_from_slice(&(b as u64).to_le_bytes());
        let t = Instant::now();
        let frame = tensor_gkr::prove(&mut GKRProver::new(base.clone()), &context, &inputs, &public, &outputs)?;
        l1_prove.push(ms(t));
        l1_bytes = frame.as_bytes().len();
        let mut verifier = GKRVerifier::new(base.clone());
        let t = Instant::now();
        let verified = tensor_gkr::verify_for_folding(&mut verifier, &context, &public, &outputs, frame.as_bytes())?;
        l1_verify.push(ms(t));
        let t = Instant::now();
        originals.push(StrictInstance::from_verified_tensor(&verified, verifier.into_circuit(), inputs)?);
        adapt.push(ms(t));
    }
    let width = originals[0].width();
    let setup = StrictSetup::new([5; 32], width, 32_767)?;
    // One untimed warm-up of each stage, then `reps` timed repetitions on identical inputs.
    let frame = strict::produce(&setup, &originals)?;
    strict::verify(&setup, &originals, &frame)?;
    let (mut produce, mut verify) = (Vec::new(), Vec::new());
    for _ in 0..args.reps {
        let t = Instant::now();
        let again = strict::produce(&setup, &originals)?;
        produce.push(ms(t));
        ensure!(again == frame, "strict produce is not deterministic");
        let t = Instant::now();
        strict::verify(&setup, &originals, &frame)?;
        verify.push(ms(t));
    }
    // Negative controls: the same frame must refuse a reordered or truncated original list.
    if args.batch > 1 {
        originals.swap(0, 1);
        ensure!(strict::verify(&setup, &originals, &frame).is_err(), "reordered originals accepted");
        originals.swap(0, 1);
        ensure!(strict::verify(&setup, &originals[..args.batch - 1], &frame).is_err(),
            "truncated original list accepted");
    }
    println!("{}", json!({
        "circuit": args.circuit, "batch": args.batch, "reps": args.reps, "input_wires": n_inputs,
        "layers": base.layers.len(), "width_columns": width, "l1_frame_bytes": l1_bytes,
        "l2_frame_bytes": frame.len(), "l1_prove_ms": l1_prove, "l1_verify_ms": l1_verify,
        "adapter_ms": adapt, "l2_produce_ms": produce, "l2_verify_ms": verify,
        "peak_rss_kib": peak_rss_kib()?, "rayon_threads": std::env::var("RAYON_NUM_THREADS").ok(),
    }));
    Ok(())
}
