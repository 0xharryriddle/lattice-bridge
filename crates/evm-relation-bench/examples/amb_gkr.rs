//! Prove and verify the complete public AMB source circuit; one operation per process.
//!
//! amb_gkr fixture (fixed | d<N>) OUT.json
//! amb_gkr info FIXTURE LAYERS.csv
//! amb_gkr (prove-tgk | prove-gkr) FIXTURE OUT
//! amb_gkr (verify-tgk | verify-gkr) FIXTURE PROOF
//! amb_gkr negative FIXTURE TGK GKR
//!
//! `tgk` is the committed-input LB-TGK-2 frame; `gkr` is the explicit-input public GKR bundle.
//! Every input wire of this synthetic fixture is public. No folding, signature or settlement.
use anyhow::{bail, ensure, Context, Result};
use devirgo::{gkr::{rs_gkr, tensor_gkr}, proof_format::GKRProofBundle, FieldElement, GKRProver, GKRVerifier, GateType,
    LayeredCircuit, Transcript, DEFAULT_GKR_TRANSCRIPT_DOMAIN};
use evm_relation::amb::{synthetic_amb_storage_witness, synthetic_amb_storage_witness_at_depth, AmbStorageWitness};
use evm_relation::keccak::bits::decompose_bytes;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha3::{Digest, Keccak256, Sha3_512};
use std::{env, fs, io::Write, time::Instant};

/// Research admission for the measurements; the strict envelope keeps its own 16-block cap.
const MAX_BLOCKS: usize = 64;
/// FRI draws of the RS-committed frame, the P128 Layer-1 query count.
const QUERIES: u16 = 147;
const AMB: [u8; 20] = [0x11; 20];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    label: String,
    mpt_depth: usize,
    seed: u64,
    source_amb: String,
    nonce: String,
    message: String,
    statement_id: String,
    header_hash: String,
    state_root: String,
    witness: AmbStorageWitness,
}

fn arr<const N: usize>(s: &str) -> Result<[u8; N]> {
    hex::decode(s)?.try_into().map_err(|_| anyhow::anyhow!("expected {N} bytes"))
}

fn vars() -> Vec<u8> {
    // abi.encode(Vars(0, address(1), address(2), 9, 15, bytes(""))), as in amb::tests.
    let mut m = vec![0; 256];
    for (i, b) in [(31, 32), (95, 1), (127, 2), (159, 9), (191, 15), (223, 192)] { m[i] = b; }
    m
}

fn make_fixture(kind: &str) -> Result<Fixture> {
    let message = vars();
    let word: [u8; 32] = Keccak256::digest(&message).into();
    let nonce = [0; 32];
    let (label, depth, seed, (w, header, root)) = match kind {
        "fixed" => ("amb-fixed-leaf".to_string(), 1, 0, synthetic_amb_storage_witness(&AMB, &nonce, &word)?),
        d if d.starts_with('d') => {
            let depth: usize = d[1..].parse().context("depth")?;
            (format!("amb-mpt-d{depth}"), depth, 42, synthetic_amb_storage_witness_at_depth(&AMB, &nonce, &word, depth, 42)?)
        }
        _ => bail!("fixture kind is fixed or d<N>"),
    };
    w.verify(&header, &root, &AMB, &nonce, &word)?;
    Ok(Fixture { label, mpt_depth: depth, seed, source_amb: hex::encode(AMB), nonce: hex::encode(nonce),
        message: hex::encode(&message), statement_id: hex::encode([0xab; 64]), header_hash: hex::encode(header),
        state_root: hex::encode(root), witness: w })
}

struct Statement { circuit: LayeredCircuit, inputs: Vec<FieldElement>, zeros: Vec<FieldElement>, context: [u8; 64], build_ms: f64 }

fn build(f: &Fixture, statement_id: &[u8; 64]) -> Result<Statement> {
    let start = Instant::now();
    let (circuit, inputs) = f.witness.research_circuit_with_inputs(&arr(&f.header_hash)?, &arr(&f.state_root)?,
        &arr(&f.source_amb)?, &arr(&f.nonce)?, &hex::decode(&f.message)?, statement_id, MAX_BLOCKS)?;
    let build_ms = start.elapsed().as_secs_f64() * 1e3;
    let zeros = vec![FieldElement::new(0); circuit.output_layer().context("no residual layer")?.num_gates()];
    let context = Sha3_512::digest(format!("LB/public-fixture/amb-gkr/v2/{}", f.label)).into();
    Ok(Statement { circuit, inputs, zeros, context, build_ms })
}

/// RS-committed frame on either an AMB fixture or a seed-42 `basic` state-inclusion fixture.
fn load_any(path: &str) -> Result<Statement> {
    let value: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
    if value.get("variant").is_none() { return Ok(load(path)?.1); }
    let f: evm_relation::fixture::BridgeFixture = serde_json::from_value(value)?;
    ensure!(f.seed == 42 && f.variant == "basic", "expected a public seed-42 basic fixture");
    let start = Instant::now();
    let (circuit, inputs) = f.basic_witness()?.circuit_with_inputs()?;
    let build_ms = start.elapsed().as_secs_f64() * 1e3;
    let zeros = vec![FieldElement::new(0); circuit.output_layer().context("no residual layer")?.num_gates()];
    let context = Sha3_512::digest(format!("LB/public-fixture/rs-gkr/v1/basic-d{}", f.depth)).into();
    Ok(Statement { circuit, inputs, zeros, context, build_ms })
}

fn load(path: &str) -> Result<(Fixture, Statement)> {
    let f: Fixture = serde_json::from_slice(&fs::read(path)?)?;
    let s = build(&f, &arr(&f.statement_id)?)?;
    Ok((f, s))
}

fn public(inputs: &[FieldElement]) -> Vec<(usize, FieldElement)> { inputs.iter().copied().enumerate().collect() }

fn max_rss_kib() -> i64 {
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) };
    u.ru_maxrss
}

fn keccak_blocks(f: &Fixture) -> Result<usize> {
    let msg = hex::decode(&f.message)?;
    // Same formula as the circuit; recomputed here only to print it.
    let b = |len: usize| len / 136 + 1;
    let w = &f.witness;
    Ok(b(w.header_rlp.len()) + b(msg.len()) + 3 + w.account_proof.iter().chain(&w.storage_proof).map(|n| b(n.len())).sum::<usize>())
}

fn info(f: &Fixture, s: &Statement, csv: &str) -> Result<serde_json::Value> {
    let mut out = fs::File::create_new(csv)?;
    writeln!(out, "layer,gates,bit_length,add,mul,minus,xor,naab,not,relay,direct_relay,input,other")?;
    for (i, l) in s.circuit.layers.iter().enumerate() {
        let mut c = [0usize; 11];
        for g in &l.gates {
            c[match g.gate_type { GateType::Add => 0, GateType::Mul => 1, GateType::Minus => 2, GateType::Xor => 3,
                GateType::Naab => 4, GateType::Not => 5, GateType::Relay => 6, GateType::DirectRelay => 7,
                GateType::Input => 8, _ => 9 }] += 1;
        }
        writeln!(out, "{i},{},{},{}", l.gates.len(), l.bit_length, c[..10].iter().map(usize::to_string).collect::<Vec<_>>().join(","))?;
    }
    let values = s.circuit.evaluate(&s.inputs)?;
    let out_layer = values.last().context("no output")?;
    let w = &f.witness;
    Ok(json!({"label": f.label, "mpt_depth": f.mpt_depth, "layers": s.circuit.layers.len(),
        "gates": s.circuit.layers.iter().map(|l| l.gates.len()).sum::<usize>(),
        "input_wires": s.inputs.len(), "zero_residuals": s.zeros.len(),
        "residuals_nonzero_honest": out_layer[..s.zeros.len()].iter().filter(|v| **v != FieldElement::new(0)).count(),
        "keccak_f_permutations": keccak_blocks(f)?,
        "preimage_bytes": {"header_rlp": w.header_rlp.len(), "account_nodes": w.account_proof.iter().map(Vec::len).collect::<Vec<_>>(),
            "storage_nodes": w.storage_proof.iter().map(Vec::len).collect::<Vec<_>>(), "message": f.message.len() / 2,
            "source_amb": 20, "mapping_preimage": 64, "slot": 32},
        "circuit_build_ms": s.build_ms}))
}

fn prove_tgk(s: Statement, out: &str) -> Result<serde_json::Value> {
    let Statement { circuit, inputs, zeros, context, build_ms } = s;
    let mut prover = GKRProver::new(circuit);
    let start = Instant::now();
    let proof = tensor_gkr::prove(&mut prover, &context, &inputs, &public(&inputs), &zeros)?;
    let ms = start.elapsed().as_secs_f64() * 1e3;
    let bytes = proof.into_bytes();
    fs::File::create_new(out)?.write_all(&bytes)?;
    Ok(json!({"op": "prove-tgk", "frame_tag": "LB-TGK-2", "prove_including_evaluate_commit_open_ms": ms,
        "circuit_build_ms": build_ms, "proof_bytes": bytes.len(), "proof_sha256": hex::encode(sha2_256(&bytes))}))
}

fn prove_gkr(s: Statement, out: &str) -> Result<serde_json::Value> {
    let Statement { circuit, inputs, build_ms, .. } = s;
    let mut prover = GKRProver::new(circuit);
    let start = Instant::now();
    prover.evaluate(&inputs)?;
    let proof = prover.prove(&mut Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN))?;
    let ms = start.elapsed().as_secs_f64() * 1e3;
    let circuit = prover.into_circuit();
    let bytes = GKRProofBundle::new(proof, &circuit, &inputs)?.encode()?;
    fs::File::create_new(out)?.write_all(&bytes)?;
    Ok(json!({"op": "prove-gkr", "prove_including_evaluate_ms": ms, "circuit_build_ms": build_ms,
        "proof_bytes": bytes.len(), "proof_sha256": hex::encode(sha2_256(&bytes))}))
}

fn verify_tgk(s: Statement, bytes: &[u8]) -> Result<(f64, GKRVerifier, Result<()>)> {
    let mut v = GKRVerifier::new(s.circuit);
    let start = Instant::now();
    let r = tensor_gkr::verify(&mut v, &s.context, &public(&s.inputs), &s.zeros, bytes).map(drop).map_err(Into::into);
    Ok((start.elapsed().as_secs_f64() * 1e3, v, r))
}

/// Statement-hash binding plus the public GKR verifier over the explicit inputs.
fn verify_gkr(circuit: LayeredCircuit, inputs: &[FieldElement], zeros: &[FieldElement], bundle: &GKRProofBundle)
    -> (f64, f64, LayeredCircuit, Result<()>, Result<()>)
{
    let start = Instant::now();
    let binding = bundle.verify_statement_with_domain(&circuit, inputs, DEFAULT_GKR_TRANSCRIPT_DOMAIN).map_err(Into::into);
    let binding_ms = start.elapsed().as_secs_f64() * 1e3;
    let mut v = GKRVerifier::new(circuit);
    let start = Instant::now();
    let arith = match v.verify_with_output_values(&bundle.proof, inputs, zeros, &mut Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN)) {
        Ok(true) => Ok(()), Ok(false) => Err(anyhow::anyhow!("public GKR returned false")), Err(e) => Err(e.into()),
    };
    (binding_ms, start.elapsed().as_secs_f64() * 1e3, v.into_circuit(), binding, arith)
}

fn sha2_256(b: &[u8]) -> [u8; 32] { sha2::Sha256::digest(b).into() }

fn verdict(r: &Result<()>) -> serde_json::Value {
    match r { Ok(()) => json!({"accepted": true}), Err(e) => json!({"accepted": false, "error": format!("{e:#}")}) }
}

fn find_unique(inputs: &[FieldElement], bytes: &[u8]) -> Result<usize> {
    let bits = decompose_bytes(bytes);
    let hits: Vec<_> = (0..=inputs.len() - bits.len()).filter(|&i| inputs[i..i + bits.len()] == bits[..]).collect();
    ensure!(hits.len() == 1, "expected one occurrence of the pattern, found {}", hits.len());
    Ok(hits[0])
}

fn flip(inputs: &mut [FieldElement], i: usize) {
    ensure_bit(inputs[i]);
    inputs[i] = FieldElement::new(1) - inputs[i];
}

fn ensure_bit(v: FieldElement) { assert!(v == FieldElement::new(0) || v == FieldElement::new(1), "not a bit wire"); }

fn negative(f: &Fixture, s: Statement, tgk: &[u8], gkr: &[u8]) -> Result<Vec<serde_json::Value>> {
    let Statement { mut circuit, inputs, zeros, context, .. } = s;
    let bundle = GKRProofBundle::decode(gkr)?;
    let w = &f.witness;
    // Input positions, each checked against the fixture bytes rather than assumed.
    let header_at = 10; // 64-byte statement = ten packed 7-byte words, then the header preimage bits.
    ensure!(inputs[header_at..header_at + 8 * w.header_rlp.len()] == decompose_bytes(&w.header_rlp)[..], "header bits not at 10");
    let word: [u8; 32] = Keccak256::digest(hex::decode(&f.message)?).into();
    let word_at = inputs.len() - 256;
    ensure!(inputs[word_at..] == decompose_bytes(&word)[..], "storage word is not the last 256 inputs");
    let leaf = w.storage_proof.last().context("storage leaf")?;
    let leaf_at = find_unique(&inputs, leaf)?;
    let header_byte = 100;
    let cases: Vec<(&str, String, Box<dyn Fn(&mut Vec<FieldElement>)>)> = vec![
        ("statement_word", "input[0] += 1 (first packed statement word)".into(), Box::new(|x: &mut Vec<FieldElement>| x[0] += FieldElement::new(1))),
        ("storage_word", format!("flip bit 0 of byte 31 of the storage word at input {}", word_at + 8 * 31),
            Box::new(move |x: &mut Vec<FieldElement>| flip(x, word_at + 8 * 31))),
        ("keccak_preimage_byte", format!("flip bit 0 of header RLP byte {header_byte} (input {})", header_at + 8 * header_byte),
            Box::new(move |x: &mut Vec<FieldElement>| flip(x, header_at + 8 * header_byte))),
        ("storage_leaf_rlp_byte", format!("flip bit 0 of storage leaf list prefix byte 0x{:02x} (input {leaf_at})", leaf[0]),
            Box::new(move |x: &mut Vec<FieldElement>| flip(x, leaf_at))),
    ];
    let mut rows = Vec::new();
    for (name, what, mutate) in cases {
        let mut bad = inputs.clone();
        mutate(&mut bad);
        let residual = circuit.evaluate(&bad)?;
        let nonzero = residual.last().context("no output")?[..zeros.len()].iter().filter(|v| **v != FieldElement::new(0)).count();
        // An honest prover refuses the mutated assignment before producing any frame.
        let mut prover = GKRProver::new(circuit);
        let refused = tensor_gkr::prove(&mut prover, &context, &bad, &public(&bad), &zeros).map(drop).map_err(Into::into);
        circuit = prover.into_circuit();
        let mut v = GKRVerifier::new(circuit);
        let start = Instant::now();
        let tgk_r = tensor_gkr::verify(&mut v, &context, &public(&bad), &zeros, tgk).map(drop).map_err(Into::into);
        let tgk_ms = start.elapsed().as_secs_f64() * 1e3;
        let (binding_ms, arith_ms, c, binding, arith) = verify_gkr(v.into_circuit(), &bad, &zeros, &bundle);
        circuit = c;
        let all_rejected = tgk_r.is_err() && binding.is_err() && arith.is_err() && refused.is_err() && nonzero > 0;
        rows.push(json!({"case": name, "mutation": what, "nonzero_residuals": nonzero,
            "honest_prover_on_mutated_assignment": verdict(&refused),
            "tgk_verify_original_frame": verdict(&tgk_r), "tgk_verify_ms": tgk_ms,
            "gkr_statement_binding": verdict(&binding), "gkr_statement_binding_ms": binding_ms,
            "gkr_public_verifier": verdict(&arith), "gkr_public_verifier_ms": arith_ms,
            "all_rejected": all_rejected}));
    }
    drop(circuit);
    // Host (out-of-circuit) layer: the same edits applied to the source bytes before any circuit exists.
    let host = |label: &str, what: &str, g: &mut dyn FnMut(&mut Fixture, &mut [u8; 64])| -> Result<serde_json::Value> {
        let mut m: Fixture = serde_json::from_value(serde_json::to_value(f)?)?;
        let mut id = arr::<64>(&f.statement_id)?;
        g(&mut m, &mut id);
        Ok(match build(&m, &id) {
            Err(e) => json!({"case": label, "host_edit": what, "host_preprocessing": {"accepted": false, "error": format!("{e:#}")}}),
            Ok(s) => {
                let (ms, _, r) = verify_tgk(s, tgk)?;
                json!({"case": label, "host_edit": what, "host_preprocessing": {"accepted": true},
                    "tgk_verify_original_frame": verdict(&r), "tgk_verify_ms": ms})
            }
        })
    };
    rows.push(host("statement_word", "statement_id[0] ^= 1", &mut |_, id| id[0] ^= 1)?);
    rows.push(host("storage_word", "message byte 95 ^= 1 (changes the storage word)", &mut |m, _| {
        let mut b = hex::decode(&m.message).unwrap(); b[95] ^= 1; m.message = hex::encode(b);
    })?);
    rows.push(host("keccak_preimage_byte", "header_rlp[100] ^= 1", &mut |m, _| m.witness.header_rlp[header_byte] ^= 1)?);
    rows.push(host("storage_leaf_rlp_byte", "storage leaf byte 0 ^= 1", &mut |m, _| m.witness.storage_proof.last_mut().unwrap()[0] ^= 1)?);
    Ok(rows)
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let a = |i: usize| args.get(i).map(String::as_str).context("missing argument");
    let result = match a(0)? {
        "fixture" => {
            let f = make_fixture(a(1)?)?;
            fs::File::create_new(a(2)?)?.write_all(&serde_json::to_vec_pretty(&f)?)?;
            json!({"op": "fixture", "label": f.label, "keccak_f_permutations": keccak_blocks(&f)?})
        }
        "info" => { let (f, s) = load(a(1)?)?; info(&f, &s, a(2)?)? }
        "prove-tgk" => { let (_, s) = load(a(1)?)?; prove_tgk(s, a(2)?)? }
        "prove-gkr" => { let (_, s) = load(a(1)?)?; prove_gkr(s, a(2)?)? }
        "verify-tgk" => {
            let (_, s) = load(a(1)?)?;
            let bytes = fs::read(a(2)?)?;
            let build_ms = s.build_ms;
            let (ms, _, r) = verify_tgk(s, &bytes)?;
            json!({"op": "verify-tgk", "verify_original_ms": ms, "circuit_build_ms": build_ms, "proof_bytes": bytes.len(), "verdict": verdict(&r)})
        }
        "verify-gkr" => {
            let (_, s) = load(a(1)?)?;
            let bytes = fs::read(a(2)?)?;
            let start = Instant::now();
            let bundle = GKRProofBundle::decode(&bytes)?;
            let decode_ms = start.elapsed().as_secs_f64() * 1e3;
            let (binding_ms, arith_ms, _, binding, arith) = verify_gkr(s.circuit, &s.inputs, &s.zeros, &bundle);
            json!({"op": "verify-gkr", "decode_ms": decode_ms, "statement_binding_ms": binding_ms, "public_verifier_ms": arith_ms,
                "verify_total_ms": decode_ms + binding_ms + arith_ms, "circuit_build_ms": s.build_ms, "proof_bytes": bytes.len(),
                "statement_binding": verdict(&binding), "verdict": verdict(&arith)})
        }
        "prove-rsg" => {
            let s = load_any(a(1)?)?;
            let mut prover = GKRProver::new(s.circuit);
            let start = Instant::now();
            let bytes = rs_gkr::prove(&mut prover, &s.context, &s.inputs, &s.zeros, QUERIES)?;
            let ms = start.elapsed().as_secs_f64() * 1e3;
            fs::File::create_new(a(2)?)?.write_all(&bytes)?;
            json!({"op": "prove-rsg", "frame_tag": "LB-RSG-1", "prove_including_evaluate_commit_open_ms": ms,
                "circuit_build_ms": s.build_ms, "proof_bytes": bytes.len(), "proof_sha256": hex::encode(sha2_256(&bytes))})
        }
        "verify-rsg" => {
            let s = load_any(a(1)?)?;
            let bytes = fs::read(a(2)?)?;
            let mut v = GKRVerifier::new(s.circuit);
            let start = Instant::now();
            let r = rs_gkr::verify(&mut v, &s.context, &s.inputs, &s.zeros, &bytes, QUERIES);
            let ms = start.elapsed().as_secs_f64() * 1e3;
            let stats = r.as_ref().ok().map(|s| json!({"log_n": s.log_n, "log_domain": s.log_domain, "queries": s.queries,
                "gkr_arithmetic_bytes": s.gkr_arithmetic_bytes, "fri_bytes": s.fri_bytes, "opening_bytes": s.opening_bytes}));
            json!({"op": "verify-rsg", "verify_original_ms": ms, "circuit_build_ms": s.build_ms, "proof_bytes": bytes.len(),
                "verdict": verdict(&r.map(drop).map_err(Into::into)), "frame_parts": stats})
        }
        "negative" => {
            let (f, s) = load(a(1)?)?;
            let rows = negative(&f, s, &fs::read(a(2)?)?, &fs::read(a(3)?)?)?;
            json!({"op": "negative", "label": f.label, "rows": rows})
        }
        other => bail!("unknown mode {other}"),
    };
    let mut result = result;
    result["max_rss_kib"] = json!(max_rss_kib());
    println!("{result}");
    Ok(())
}
