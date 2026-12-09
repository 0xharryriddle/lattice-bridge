//! `research_tensor_gkr [--verify | --verify-legacy] FIXTURE PROOF`.
//! Proving and `--verify` use SHAKE256 V2; only `--verify-legacy` accepts Poseidon V1.
//! All real input wires of this public fixture are disclosed. No folding, committee or settlement.
use anyhow::{ensure, Context, Result};
use devirgo::{gkr::tensor_gkr, FieldElement, GKRProver, GKRVerifier};
use evm_relation::fixture::BridgeFixture;
use sha3::{Digest, Sha3_512};
use std::{env, fs::{self, File}, io::Write, path::PathBuf, time::Instant};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1).peekable();
    let flag = args.peek().and_then(|a| a.to_str());
    let legacy = flag == Some("--verify-legacy");
    let replay = legacy || flag == Some("--verify");
    if replay { args.next(); }
    let source = PathBuf::from(args.next().context("missing public fixture path")?);
    let file = PathBuf::from(args.next().context("missing proof path")?);
    ensure!(args.next().is_none(), "expected fixture and proof path");
    let fixture: BridgeFixture = serde_json::from_slice(&fs::read(source)?)?;
    ensure!(fixture.seed == 42 && matches!(fixture.depth, 6 | 8), "expected public seed-42 D6 or D8 fixture");
    let start = Instant::now();
    let witness = fixture.basic_witness()?;
    let fixture_witness_ms = start.elapsed().as_secs_f64() * 1000.;
    let start = Instant::now();
    let (circuit, inputs) = witness.circuit_with_inputs()?;
    let circuit_build_ms = start.elapsed().as_secs_f64() * 1000.;
    let (version, tag, profile) = if legacy {
        (1, "LB-TGK-1", "research-tensor-gkr/v1-poseidon/all-inputs-public")
    } else {
        (2, "LB-TGK-2", "research-tensor-gkr/v2-shake256/all-inputs-public")
    };
    let context: [u8; 64] = Sha3_512::digest(format!("LB/public-fixture/tensor-gkr/v{version}/depth{}/seed42", fixture.depth)).into();
    let public = inputs.iter().copied().enumerate().collect::<Vec<_>>();
    let zeros = vec![FieldElement::new(0); circuit.output_layer().context("missing residuals")?.num_gates()];
    ensure!(!zeros.is_empty(), "empty residual layer");
    let (circuit, bytes, prover_ms) = if replay {
        ensure!(file.metadata()?.len() <= 16 << 20, "oversized proof");
        (circuit, fs::read(&file)?, None)
    } else {
        let mut prover = GKRProver::new(circuit); let start = Instant::now();
        let proof = tensor_gkr::prove(&mut prover, &context, &inputs, &public, &zeros)?;
        let ms = start.elapsed().as_secs_f64() * 1000.;
        (prover.into_circuit(), proof.into_bytes(), Some(ms))
    };
    let mut verifier = GKRVerifier::new(circuit); let start = Instant::now();
    let stats = if legacy {
        tensor_gkr::verify_legacy(&mut verifier, &context, &public, &zeros, &bytes)?
    } else {
        tensor_gkr::verify(&mut verifier, &context, &public, &zeros, &bytes)?
    };
    let verify_ms = start.elapsed().as_secs_f64() * 1000.;
    if !replay { File::create_new(file)?.write_all(&bytes)?; }
    println!("{}", serde_json::json!({"profile":profile, "frame_tag":tag, "depth":fixture.depth,
        "fixture_witness_ms":fixture_witness_ms, "circuit_build_ms":circuit_build_ms, "public_wires":public.len(),
        "input_wires": inputs.len(), "expected_zero_outputs":zeros.len(), "accepted":true, "original_bytes":bytes.len(),
        "opening_bytes":stats.opening_bytes, "disclosed_rows":stats.public_rows, "query_draws":stats.query_count,
        "prove_including_evaluate_commit_open_ms":prover_ms,"verify_original_ms":verify_ms})); Ok(())
}
