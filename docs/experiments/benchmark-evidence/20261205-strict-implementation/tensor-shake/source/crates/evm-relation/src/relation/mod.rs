use crate::ir::{
    BridgeRelationIr, BridgeWitness, FinalityWitness, KeccakWitness, MptWitness, RelationCounters,
    RelationError, RlpWitness,
};
use devirgo::LayeredCircuit;
use serde::{Deserialize, Serialize};

/// Top-level bridge relation builder and circuit converter.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvmBridgeRelation {
    /// Composite witness containing all four sub-relations.
    pub witness: BridgeWitness,
}

impl EvmBridgeRelation {
    /// Collect a public state-trie inclusion. `key` is already the packed trie key;
    /// `message` is the exact value included under the supplied execution header.
    pub fn collect(
        block_rlp: &[u8],
        key: &[u8],
        storage_proof: crate::mpt::MptProof,
        message: &[u8],
        headers_finality: &[Vec<u8>],
        ttd: u64,
        claim_finalized: bool,
    ) -> Result<Self, RelationError> {
        let fields = crate::rlp::decode_header(block_rlp)?;
        storage_proof.verify_inclusion(&fields.state_root, key, message)?;
        let mpt_witness = MptWitness { proof: storage_proof, key: key.to_vec(), value: message.to_vec(), root: fields.state_root.to_vec() };
        let rlp_witness = RlpWitness { encoded: block_rlp.to_vec(), fields };
        let keccak_witness = KeccakWitness::from_message(message);
        // Header ancestry is a local check, not consensus finality.
        let finality_witness = FinalityWitness {
            headers: headers_finality.to_vec(),
            ttd,
            claim_finalized,
        };
        if finality_witness.checked_context()?.first().copied() != Some(block_rlp) {
            return Err(RelationError::ShapeError("execution context does not start at the inclusion header".into()));
        }

        Ok(EvmBridgeRelation {
            witness: BridgeWitness::Composite {
                rlp: rlp_witness,
                mpt: mpt_witness,
                keccak: keccak_witness,
                finality: finality_witness,
            },
        })
    }

    /// Build a `LayeredCircuit` from this relation.
    pub fn into_circuit(self) -> Result<LayeredCircuit, RelationError> {
        if !matches!(&self.witness, BridgeWitness::Composite { .. }) { return Err(RelationError::ShapeError("not a composite witness".into())); }
        self.witness.into_circuit()
    }
}

/// Configuration for bridge relation construction.
#[derive(Debug, Clone, Default)]
pub struct RelationConfig {
    pub enable_mpth: bool,
    pub max_nested_depth: usize,
}

/// Build the full intermediate representation from a fixture.
pub fn build_bridge_relation(
    fixture: &crate::fixture::BridgeFixture,
    _config: &RelationConfig,
) -> Result<BridgeRelationIr, RelationError> {
    let witness = fixture.basic_witness()?;

    let (rlp_witness, mpt_witness, keccak_witness, finality_witness) = match &witness {
        BridgeWitness::Composite {
            rlp,
            mpt,
            keccak,
            finality,
        } => (rlp, mpt, keccak, finality),
        _ => return Err(RelationError::ShapeError("witness not composite".into())),
    };

    // Compute traces
    let rlp_trace = rlp_witness.trace().map_err(RelationError::RlpError)?;
    let mpt_trace = mpt_witness.trace()?;
    let (inputs, keccak_trace, boolean_constraints, arithmetic_constraints_m61) =
        crate::ir::composite_metrics(rlp_witness, mpt_witness, keccak_witness, finality_witness)?;
    let finality_trace = finality_witness.trace()?;

    let counters = RelationCounters {
        rlp_bytes: rlp_trace.total_bytes as u64,
        mpt_depth: mpt_trace.depth as u64,
        keccak_permutations: keccak_trace.permutation_count as u64,
        boolean_constraints,
        arithmetic_constraints_m61,
        public_inputs: inputs.len() as u64,
        // All inputs in this evidence lane are public; there is no private assignment.
        witness_bytes: 0,
    };

    Ok(BridgeRelationIr {
        fixture_id: format!("{}-{}-d{}", fixture.variant, fixture.seed, fixture.depth),
        public_inputs: inputs,
        rlp_trace,
        mpt_trace,
        keccak_trace,
        finality_trace,
        counters,
    })
}
