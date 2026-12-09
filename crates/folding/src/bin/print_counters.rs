use evm_relation::fixture::BridgeFixture;
use evm_relation::ir::BridgeRelationIr;
use evm_relation::relation::build_bridge_relation;

fn main() {
    let config = Default::default();
    for depth in [6usize, 8] {
        let fixture = BridgeFixture {
            seed: 0,
            variant: "basic".into(),
            depth,
        };
        let ir: BridgeRelationIr = build_bridge_relation(&fixture, &config).expect("IR build");
        let total = ir.counters.arithmetic_constraints_m61 + ir.counters.boolean_constraints;
        println!(
            "depth={} total={} rlp={} mpt_depth={} keccak_perms={}",
            depth,
            total,
            ir.counters.rlp_bytes,
            ir.counters.mpt_depth,
            ir.counters.keccak_permutations
        );
    }
}
