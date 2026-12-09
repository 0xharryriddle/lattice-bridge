//! Tests for `evm-relation` builder and IR construction.

use crate::{
    fixture::BridgeFixture,
    ir::BridgeRelationIr,
    relation::{RelationConfig, build_bridge_relation},
};
use serde_json;

#[test]
fn test_build_bridge_relation_basic() {
    // Arrange: a minimal "basic" fixture
    let fixture = BridgeFixture {
        seed: 42,
        variant: "basic".to_string(),
        depth: 6,
    };
    let config = RelationConfig::default();

    // Act: build the IR
    let ir =
        build_bridge_relation(&fixture, &config).expect("build_bridge_relation should succeed");

    // Assert: IR fields are populated
    assert_eq!(ir.fixture_id, "basic-42-d6");
    assert_eq!(ir.counters.public_inputs, ir.public_inputs.len() as u64);
    // Trace counts should be positive for a composite witness
    assert!(ir.rlp_trace.total_bytes > 0);
    assert!(ir.mpt_trace.depth > 0);
    assert!(ir.keccak_trace.permutation_count > 0);
    assert!(ir.finality_trace.header_count > 0);
    // Counters propagated
    assert_eq!(ir.counters.rlp_bytes, ir.rlp_trace.total_bytes as u64);
    assert_eq!(ir.counters.mpt_depth, ir.mpt_trace.depth as u64);
    assert_eq!(
        ir.counters.keccak_permutations,
        ir.keccak_trace.permutation_count as u64
    );
}

#[test]
fn test_build_bridge_relation_serialization_roundtrip() {
    let fixture = BridgeFixture {
        seed: 12345,
        variant: "basic".to_string(),
        depth: 1,
    };
    let config = RelationConfig::default();
    let ir = build_bridge_relation(&fixture, &config).expect("build failed");

    // Serialize to JSON
    let json = serde_json::to_string_pretty(&ir).expect("serialize failed");
    // Deserialize back
    let ir2: BridgeRelationIr = serde_json::from_str(&json).expect("deserialize failed");

    // Check equality of key fields
    assert_eq!(ir.fixture_id, ir2.fixture_id);
    assert_eq!(ir.counters, ir2.counters);
    assert_eq!(ir.rlp_trace, ir2.rlp_trace);
    assert_eq!(ir.mpt_trace, ir2.mpt_trace);
    assert_eq!(ir.keccak_trace, ir2.keccak_trace);
    assert_eq!(ir.finality_trace, ir2.finality_trace);
}

#[test]
fn test_build_bridge_relation_shape_error() {
    for (variant, depth) in [("basic", 0), ("basic", 66), ("token", 6)] {
        let fixture = BridgeFixture { seed: 0, variant: variant.into(), depth };
        assert!(matches!(build_bridge_relation(&fixture, &RelationConfig::default()), Err(crate::ir::BridgeRelationError::ShapeError(_))));
    }
}
