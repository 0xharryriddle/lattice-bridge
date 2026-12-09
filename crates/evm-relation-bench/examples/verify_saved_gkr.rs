//! Offline replay of the two public fixtures after checking the implementation packet's manifest.
//! This reconstructs the expected statement and its zero output, not a bridge execution or P128 proof.
use devirgo::{
    DEFAULT_GKR_TRANSCRIPT_DOMAIN, FieldElement, GKRProofBundle, GKRVerifier, Transcript,
};
use evm_relation::fixture::BridgeFixture;
use std::{error::Error, fs};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let (Some(fixture_file), Some(bundle_file), None) = (args.next(), args.next(), args.next())
    else {
        return Err("usage: verify_saved_gkr FIXTURE BUNDLE".into());
    };
    let fixture: BridgeFixture = serde_json::from_slice(&fs::read(fixture_file)?)?;
    if fixture.seed != 42 || !matches!(fixture.depth, 6 | 8) {
        return Err("not a captured fixture".into());
    }
    let (circuit, inputs) = fixture.basic_witness()?.circuit_with_inputs()?;
    let bundle = GKRProofBundle::decode(&fs::read(bundle_file)?)?;
    bundle.verify_statement_with_domain(&circuit, &inputs, DEFAULT_GKR_TRANSCRIPT_DOMAIN)?;
    let width = circuit
        .output_layer()
        .ok_or("no residual layer")?
        .num_gates();
    if width == 0 {
        return Err("empty residual layer".into());
    }
    let outputs = vec![FieldElement::new(0); width];
    let mut verifier = GKRVerifier::new(circuit);
    if !verifier.verify_with_output_values(
        &bundle.proof,
        &inputs,
        &outputs,
        &mut Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN),
    )? {
        return Err("public GKR rejection".into());
    }
    println!(
        "D{}: saved GKR proof accepted for {width} prescribed zero outputs",
        fixture.depth
    );
    Ok(())
}
