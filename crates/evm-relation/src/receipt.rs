//! Transaction receipt inclusion proof.

use crate::BridgeRelationError;
use crate::ir::{component_circuit, Component, FinalityWitness, KeccakWitness, Trie};
use crate::keccak::bits::decompose_bytes;
use crate::mpt::MptProof;
use devirgo::LayeredCircuit;
use serde::{Deserialize, Serialize};

/// Receipt proof — Merkle proof of a receipt from receipts trie.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptProof {
    pub tx_index: usize,
    pub receipt_rlp: Vec<u8>,
    pub mpt_proof: MptProof,
    pub receipt_hash: [u8; 32],
}

/// Receipt witness combining proof with context.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptWitness {
    pub proof: ReceiptProof,
    pub block_rlp: Vec<u8>,
    pub header_fields: crate::rlp::HeaderFields,
    pub finality: FinalityWitness,
}

impl ReceiptWitness {
    pub fn new(
        proof: ReceiptProof,
        block_rlp: Vec<u8>,
        header_fields: crate::rlp::HeaderFields,
        finality: FinalityWitness,
    ) -> Self {
        Self {
            proof,
            block_rlp,
            header_fields,
            finality,
        }
    }
}

/// Receipt error.
#[derive(Debug, thiserror::Error)]
pub enum ReceiptRelationError {
    #[error("circuit error: {0}")]
    Circuit(String),
}

impl From<devirgo::DeVirgoError> for ReceiptRelationError {
    fn from(err: devirgo::DeVirgoError) -> Self {
        ReceiptRelationError::Circuit(err.to_string())
    }
}

impl From<crate::rlp::RlpError> for ReceiptRelationError {
    fn from(err: crate::rlp::RlpError) -> Self {
        ReceiptRelationError::Circuit(err.to_string())
    }
}

impl ReceiptWitness {
    /// Bind RLP(tx_index) -> exact receipt bytes to the declared header's receipts root.
    /// Receipt interpretation, log authorization and beacon finality are not established.
    pub fn circuit_with_inputs(&self) -> Result<(LayeredCircuit, Vec<devirgo::FieldElement>), ReceiptRelationError> {
        let mut key = Vec::new();
        crate::rlp::put_uint(&mut key, self.proof.tx_index as u64);
        let trie = Trie { proof: &self.proof.mpt_proof, key: &key, value: &self.proof.receipt_rlp, root: &self.header_fields.receipts_root };
        let hash = KeccakWitness { message_bits: decompose_bytes(&self.proof.receipt_rlp), hash_bits: decompose_bytes(&self.proof.receipt_hash) };
        Ok(component_circuit((&self.block_rlp, &self.header_fields), trie, &hash, &self.finality, Component::ReceiptValue)?)
    }

    pub fn into_circuit(self) -> Result<LayeredCircuit, ReceiptRelationError> {
        Ok(self.circuit_with_inputs()?.0)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ReceiptTrace {
    pub mpt_nodes: usize,
    pub header_fields: usize,
}

impl ReceiptWitness {
    pub fn trace(&self) -> ReceiptTrace {
        ReceiptTrace {
            mpt_nodes: self.proof.mpt_proof.account_proof.len(),
            header_fields: crate::rlp::list_items(&self.block_rlp).map_or(0, |items| items.len()),
        }
    }
}

impl From<BridgeRelationError> for ReceiptRelationError {
    fn from(err: BridgeRelationError) -> Self {
        ReceiptRelationError::Circuit(err.to_string())
    }
}
