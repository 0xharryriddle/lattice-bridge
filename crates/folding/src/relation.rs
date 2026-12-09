use anyhow::Result;
use evm_relation::fixture::BridgeFixture;
use evm_relation::ir::BridgeRelationIr;
use evm_relation::relation::{build_bridge_relation, RelationConfig};

pub fn build_bridge_ir(
    scenario: &str,
    depth: usize,
    seed: u64,
    config: &RelationConfig,
) -> Result<BridgeRelationIr> {
    let fixture = BridgeFixture {
        seed,
        variant: scenario.into(),
        depth,
    };
    Ok(build_bridge_relation(&fixture, config)?)
}
