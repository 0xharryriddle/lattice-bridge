#![cfg(test)]
use evm_relation::fixture::random_block_rlp;
use evm_relation::{
    export::{ExportConfig, export_bridge_witness},
    fixture::seeded_rng,
    ir::*,
    rlp::decode_header,
};
use serde_json;

/// Helper: generate a minimal but valid RLP witness from a deterministic header.
fn make_rlp_witness() -> RlpWitness {
    let mut rng = seeded_rng(42);
    let block_rlp = random_block_rlp(&mut rng);
    let fields = decode_header(&block_rlp).unwrap();
    RlpWitness {
        encoded: block_rlp,
        fields,
    }
}

fn basic(depth: usize) -> BridgeWitness {
    evm_relation::fixture::generate_bridge_witness("basic", 42, depth)
}

fn make_mpt_witness() -> MptWitness {
    let BridgeWitness::Composite { mpt, .. } = basic(1) else { unreachable!() };
    mpt
}

fn make_keccak_witness() -> KeccakWitness { KeccakWitness::from_message(b"") }

fn make_finality_witness() -> FinalityWitness {
    let BridgeWitness::Composite { finality, .. } = basic(1) else { unreachable!() };
    finality
}

#[test]
fn test_rlp_witness_into_circuit_compiles() {
    let w = make_rlp_witness();
    let circuit = w.into_circuit().expect("RLP circuit should build");
    assert!(
        circuit.layers.len() > 0,
        "circuit must have at least one layer"
    );
}

#[test]
fn test_mpt_witness_into_circuit_compiles() {
    let w = make_mpt_witness();
    let circuit = w.into_circuit().expect("MPT circuit should build");
    assert!(circuit.layers.len() > 0);
}

#[test]
fn test_keccak_witness_into_circuit_compiles() {
    let w = make_keccak_witness();
    let circuit = w.into_circuit().expect("Keccak circuit should build");
    assert!(circuit.layers.len() > 0);
}

#[test]
fn test_finality_witness_into_circuit_compiles() {
    let w = make_finality_witness();
    let circuit = w.into_circuit().expect("Finality circuit should build");
    assert!(circuit.layers.len() > 0);
}

#[test]
fn collector_rejects_detached_execution_context() {
    let BridgeWitness::Composite { rlp, mpt, finality, .. } = basic(1) else { unreachable!() };
    let collect = |headers: &[Vec<u8>]| evm_relation::relation::EvmBridgeRelation::collect(
        &rlp.encoded, &mpt.key, mpt.proof.clone(), &mpt.value, headers, 0, false,
    );
    assert!(collect(&finality.headers).is_ok());
    let BridgeWitness::Finality(other) = evm_relation::fixture::generate_bridge_witness("finality_only", 43, 1) else { unreachable!() };
    assert!(collect(&other.headers).is_err());
}

#[test]
fn test_export_bridge_witness_returns_circuit() {
    let witness = BridgeWitness::Rlp(make_rlp_witness());
    let cfg = ExportConfig::default();
    let exported = export_bridge_witness(witness, cfg).expect("export should succeed");
    assert!(exported.circuit.layers.len() > 0);
    assert_eq!(exported.inputs.len(), exported.circuit.layers[0].gates.len());
    let outputs = exported.circuit.evaluate(&exported.inputs).unwrap().pop().unwrap();
    let required = exported.required_output();
    assert_eq!(&outputs[..required.len()], required.as_slice());
}

#[test]
fn test_export_composite_witness() {
    let witness = basic(1);
    let cfg = ExportConfig::default();
    let exported = export_bridge_witness(witness, cfg).expect("export composite should succeed");
    assert_eq!(exported.inputs.len(), exported.circuit.layers[0].gates.len());
    assert!(!exported.required_output().is_empty());
}

#[test]
fn test_export_serialization_roundtrip() {
    let bundle = export_bridge_witness(BridgeWitness::Rlp(make_rlp_witness()), ExportConfig::default()).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let decoded: evm_relation::export::ExportedCircuit = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(bundle.inputs, decoded.inputs);
    assert_eq!(bundle.required_output(), decoded.required_output());
}

#[test]
fn test_bridge_relation_to_gkr_stable() {
    use evm_relation::fixture::generate_bridge_witness;

    // Determinism is a property of an instance, not a depth-six benchmark.
    let witness = generate_bridge_witness("basic", 0, 1);

    // Export to circuit twice
    let layout = |w: BridgeWitness| {
        let (circuit, inputs) = w.circuit_with_inputs().unwrap();
        // Retain the compact statement hash, not two full live circuit indices.
        devirgo::proof_format::compute_statement_hash(&circuit, &inputs).unwrap()
    };
    assert_eq!(layout(witness.clone()), layout(witness));
}

#[test]
fn test_bridge_relation_to_lattice_depth6_succeeds() {
    use evm_relation::ir::BridgeRelationIr;
    use evm_relation::relation::build_bridge_relation;
    use folding::bridge_adapter::fold_relation;

    // Build IR and fold — depth 6 must succeed
    let fixture = evm_relation::fixture::BridgeFixture {
        seed: 0,
        variant: "basic".into(),
        depth: 6,
    };
    let config = evm_relation::relation::RelationConfig::default();
    let ir: BridgeRelationIr = build_bridge_relation(&fixture, &config).expect("IR builds");
    let folded = fold_relation(&ir).expect("depth-6 folding must succeed");
    assert!(folded.m_final > 0, "folding metrics must be populated");
}

#[test]
fn test_bridge_relation_to_lattice_depth8_fails_capacity() {
    use evm_relation::ir::BridgeRelationIr;
    use evm_relation::relation::build_bridge_relation;
    use folding::bridge_adapter::fold_relation;

    let fixture = evm_relation::fixture::BridgeFixture {
        seed: 0,
        variant: "basic".into(),
        depth: 8,
    };
    let config = evm_relation::relation::RelationConfig::default();
    let ir: BridgeRelationIr = build_bridge_relation(&fixture, &config).expect("IR builds");
    let folded = fold_relation(&ir);
    assert!(folded.is_err(), "depth-8 folding must fail capacity");
    let msg = folded.unwrap_err();
    assert!(
        msg.contains("folding capacity exceeded") || msg.contains("mpt_depth"),
        "error must mention capacity: {msg}"
    );
}
