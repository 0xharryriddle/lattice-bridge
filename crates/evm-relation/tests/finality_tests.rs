use devirgo::FieldElement;
use evm_relation::{finality::{is_finalized, validate_consensus_headers}, fixture::generate_bridge_witness, BridgeWitness};

#[test]
fn execution_context_checks_ancestry_but_never_authorizes_finality() {
    let BridgeWitness::Finality(mut w) = generate_bridge_witness("finality_only", 17, 1) else { unreachable!() };
    let refs: Vec<_> = w.headers.iter().map(Vec::as_slice).collect();
    assert_eq!(validate_consensus_headers(&refs).unwrap(), FieldElement::new(1));
    assert_eq!(is_finalized(&refs, FieldElement::new(0), FieldElement::new(1)), FieldElement::new(0));
    w.headers.swap(1, 2);
    assert!(validate_consensus_headers(&w.headers.iter().map(Vec::as_slice).collect::<Vec<_>>()).is_err());
    w.headers.swap(1, 2);
    w.claim_finalized = true;
    assert!(w.into_circuit().is_err());
}
