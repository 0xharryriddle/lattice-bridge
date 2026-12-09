//! Public, fully opened, single-instance Nightstream experiment. Never an authorization verifier.
//! `public_nightstream <small|depth6|depth8> <prove|verify> FILE` (`prove` creates a new file).

#[cfg(not(feature = "nightstream"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("public_nightstream requires --features nightstream")
}

#[cfg(feature = "nightstream")]
fn main() -> anyhow::Result<()> {
    use anyhow::{bail, ensure};
    use baseline_harness::r1cs_converter::public_r1cs;
    use devirgo::{CircuitBuilder, Field, FieldElement, Gate, GateType};
    use serde_json::json;
    use std::{fs, io::Write, time::Instant};

    let args: Vec<_> = std::env::args().skip(1).collect();
    let [fixture, op, file] = &args[..] else {
        bail!("usage: public_nightstream <small|depth6|depth8> <prove|verify> FILE");
    };
    let (circuit, mut x) = match fixture.as_str() {
        "small" => {
            // 3*4 + NOT(0) - expected; [3,4,13,0] is valid and [3,4,12,0] is not.
            let mut b = CircuitBuilder::new();
            b.add_input_layer(4);
            b.add_layer(vec![Gate::mul(0,1), Gate::new(GateType::Not,3,0), Gate::new(GateType::Relay,2,0)]);
            b.add_layer(vec![Gate::add(0,1), Gate::new(GateType::Relay,2,0)]);
            b.add_layer(vec![Gate::new(GateType::Minus,0,1)]);
            (b.build(), vec![3,4,13,0].into_iter().map(FieldElement::new).collect())
        }
        "depth6" | "depth8" => {
            let depth = if fixture == "depth6" { 6 } else { 8 };
            evm_relation::fixture::generate_bridge_witness("basic", 42, depth).circuit_with_inputs()?
        }
        _ => bail!("unknown public fixture {fixture}"),
    };
    let r = public_r1cs(&circuit, &x)?;
    let (rows, columns, public_columns) = r.dimensions();
    let setup = r.fixture_setup()?;
    let (packet, prover_ms) = match op.as_str() {
        "prove" => {
            let start = Instant::now();
            let packet = r.prove(&setup)?;
            let elapsed = start.elapsed().as_secs_f64() * 1000.;
            (packet, Some(elapsed))
        }
        "verify" => (fs::read(file)?, None),
        _ => bail!("unknown operation {op}"),
    };
    let start = Instant::now();
    r.verify(&setup, &packet)?;
    let verifier_ms = start.elapsed().as_secs_f64() * 1000.;
    let negative = if fixture == "small" {
        let mut negative = Vec::new();
        for case in ["wrong_public_expected_value", "all_zero_public_substitution"] {
            if case == "wrong_public_expected_value" { x[2] = FieldElement::new(12); } else { x.fill(FieldElement::zero()); }
            let altered = public_r1cs(&circuit, &x)?;
            let output = circuit.evaluate(&x)?.pop().unwrap()[0];
            ensure!(output == FieldElement::one(), "expected native residual one");
            let rejected_row = altered.prove(&setup).err().ok_or_else(|| anyhow::anyhow!("invalid row admitted"))?;
            let rejected_packet = altered.verify(&setup, &packet).err().ok_or_else(|| anyhow::anyhow!("wrong statement accepted"))?;
            negative.push(json!({"case":case, "m61_output":output.real, "required_output":0,
                "prover_admission":format!("{rejected_row:#}"), "packet_replay":format!("{rejected_packet:#}")}));
        }
        Some(negative)
    } else { None };
    if op == "prove" { fs::File::create_new(file)?.write_all(&packet)?; }
    println!("{}", serde_json::to_string_pretty(&json!({"fixture":fixture,"operation":op,
        "profile":"public_opened_nightstream_pi_ccs_single_instance", "rows":rows,"columns":columns,
        "public_columns_including_one":public_columns,"setup_seed":42,
        "reduction_and_terminal_opening_accepted":true,"packet_bytes":packet.len(),
        "prover_ms":prover_ms,"verifier_ms":verifier_ms,"negative_functional_controls":negative}))?);
    Ok(())
}
