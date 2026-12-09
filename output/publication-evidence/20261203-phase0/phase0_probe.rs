//! Phase-0 evidence probe (FGCS-D-26-02703 revision).
//!
//! Prints one JSON object per line for a bridge fixture:
//! - `kind=structure`: per-subcircuit and per-layer gate counts, gate-type
//!   histogram, Keccak permutations actually present in the circuit.
//! - `kind=iter`: per-iteration stage timings. `bundle_check_ms` is what the
//!   pi_univ runner reports as `verifier_ms` (statement-hash check only);
//!   `gkr_verify_ms` runs the public `GKRVerifier`.
//!
//! Usage: cargo run --release -p baseline-harness --example phase0_probe -- <depth> <iters> [seed]
//! No FRI / polynomial commitment and no lattice folding run here (neither does
//! the pi_univ runner).

use std::collections::BTreeMap;
use std::time::Instant;

use baseline_harness::{common, BridgeFixture};
use devirgo::{
    gkr::{GKRProver, GKRVerifier},
    proof_format::GKRProofBundle,
    LayeredCircuit, Transcript, DEFAULT_GKR_TRANSCRIPT_DOMAIN,
};
use evm_relation::{fixture::generate_bridge_witness, ir::BridgeWitness};

const KECCAK_RATE_BITS: usize = 1088;
// keccak256_circuit layout: input, relay, absorb, then 9 layers per round x 24 rounds.
const KECCAK_FIXED_LAYERS: usize = 3;
const KECCAK_LAYERS_PER_PERM: usize = 9 * 24;

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

fn layer_sizes(c: &LayeredCircuit) -> Vec<usize> {
    c.layers.iter().map(|l| l.gates.len()).collect()
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let depth: usize = args.get(1).map(|s| s.parse()).transpose()?.unwrap_or(6);
    let iters: usize = args.get(2).map(|s| s.parse()).transpose()?.unwrap_or(10);
    let seed: u64 = args.get(3).map(|s| s.parse()).transpose()?.unwrap_or(42);
    let fixture = BridgeFixture {
        seed,
        variant: "basic".into(),
        depth,
    };

    // ---- structure ----
    let (rlp, mpt, keccak, fin) = match generate_bridge_witness("basic", seed, depth) {
        BridgeWitness::Composite {
            rlp,
            mpt,
            keccak,
            finality,
        } => (rlp, mpt, keccak, finality),
        _ => anyhow::bail!("expected composite witness"),
    };
    let mpt_nodes = mpt.proof.account_proof.len();
    let mpt_node_bytes: usize = mpt.proof.account_proof.iter().map(|n| n.len()).sum();
    let keccak_msg_bits = keccak.message_bits.len();
    let subs = [
        ("rlp", rlp.into_circuit()?),
        ("mpt", mpt.into_circuit()?),
        ("keccak", keccak.into_circuit()?),
        ("finality", fin.into_circuit()?),
    ];
    let kc = &subs[2].1;
    let keccak_input_bits = kc.layers[0].gates.len();
    let keccak_round_layers = kc.layers.len() - KECCAK_FIXED_LAYERS;
    anyhow::ensure!(
        keccak_round_layers % KECCAK_LAYERS_PER_PERM == 0,
        "unexpected Keccak layer layout"
    );
    let keccak_absorbed_bits = kc.layers[2]
        .gates
        .iter()
        .filter(|g| g.gate_type == devirgo::GateType::Xor)
        .count();
    let sub_json: Vec<_> = subs
        .iter()
        .map(|(n, c)| {
            let s = layer_sizes(c);
            serde_json::json!({"name": n, "layers": s.len(), "gates": s.iter().sum::<usize>(), "input_gates": s[0]})
        })
        .collect();

    let t = Instant::now();
    let (circuit, inputs, _stmt, _out) = common::prepare_bridge(&fixture)?;
    let build_ms = ms(t);
    let sizes = layer_sizes(&circuit);
    let mut hist: BTreeMap<String, usize> = BTreeMap::new();
    for l in circuit.layers.iter().skip(1) {
        for g in &l.gates {
            *hist.entry(format!("{:?}", g.gate_type)).or_default() += 1;
        }
    }
    println!(
        "{}",
        serde_json::json!({
            "kind": "structure", "depth": depth, "seed": seed,
            "total_gates": sizes.iter().sum::<usize>(),
            "layers": sizes.len(), "input_gates": sizes[0],
            "max_layer_gates": sizes.iter().max(),
            "layer_gates": sizes, "gate_types_non_input": hist,
            "public_inputs": inputs.len(),
            "subcircuits": sub_json,
            "mpt_nodes": mpt_nodes, "mpt_node_bytes": mpt_node_bytes,
            "keccak_message_bits_after_fixture_pad": keccak_msg_bits,
            "keccak_circuit_input_bits": keccak_input_bits,
            "keccak_input_blocks_allocated": keccak_input_bits / KECCAK_RATE_BITS,
            "keccak_blocks_absorbed": keccak_absorbed_bits / KECCAK_RATE_BITS,
            "keccak_permutations_in_circuit": keccak_round_layers / KECCAK_LAYERS_PER_PERM,
            "build_ms": build_ms,
        })
    );

    // ---- timing ----
    for it in 0..=iters {
        let mut prover = GKRProver::new(circuit.clone());
        let t = Instant::now();
        let outputs = prover.evaluate(&inputs)?;
        let eval_ms = ms(t);

        let t = Instant::now();
        let proof = prover.prove(&mut Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN))?;
        let prove_ms = ms(t);

        let t = Instant::now();
        let bundle = GKRProofBundle::new(proof.clone(), &circuit, &inputs)?;
        let bundle_new_ms = ms(t);
        let json_bytes = serde_json::to_string_pretty(&bundle)?.len();
        let bincode_bytes = bundle.encode()?.len();

        let t = Instant::now();
        bundle.verify_statement(&circuit, &inputs)?;
        let bundle_check_ms = ms(t);

        let mut verifier = GKRVerifier::new(circuit.clone());
        let t = Instant::now();
        let res = verifier.verify_with_output_values(
            &proof,
            &inputs,
            &outputs,
            &mut Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN),
        );
        let gkr_verify_ms = ms(t);

        println!(
            "{}",
            serde_json::json!({
                "kind": "iter", "depth": depth, "iter": it, "warmup": it == 0,
                "eval_ms": eval_ms, "prove_ms": prove_ms, "bundle_new_ms": bundle_new_ms,
                "bundle_check_ms": bundle_check_ms, "gkr_verify_ms": gkr_verify_ms,
                "gkr_verify_ok": res.as_ref().map(|b| *b).unwrap_or(false),
                "gkr_verify_err": res.err().map(|e| e.to_string()),
                "proof_json_pretty_bytes": json_bytes, "proof_bincode_bytes": bincode_bytes,
                "outputs": outputs.len(),
            })
        );
    }
    Ok(())
}
