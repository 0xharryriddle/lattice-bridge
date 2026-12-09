use evm_relation::fixture::BridgeFixture;
use evm_relation::ir::BridgeRelationIr;
use evm_relation::relation::RelationConfig;
use evm_relation::relation::build_bridge_relation;

fn main() {
    let config = RelationConfig::default();
    for depth in [6usize, 8] {
        let fixture = BridgeFixture {
            seed: 0,
            variant: "basic".into(),
            depth,
        };
        let ir: BridgeRelationIr = build_bridge_relation(&fixture, &config).expect("IR build");
        let total = ir.counters.arithmetic_constraints_m61 + ir.counters.boolean_constraints;
        println!(
            "depth={} rlp={} mpt_depth={} keccak_perms={} bool={} arith={} total={}",
            depth,
            ir.counters.rlp_bytes,
            ir.counters.mpt_depth,
            ir.counters.keccak_permutations,
            ir.counters.boolean_constraints,
            ir.counters.arithmetic_constraints_m61,
            total
        );
    }
}
