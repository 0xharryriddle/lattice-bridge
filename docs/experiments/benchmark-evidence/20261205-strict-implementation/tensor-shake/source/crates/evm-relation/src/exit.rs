//! Exit proof relation — L2→L1 exit/claim verification.

use crate::BridgeRelationError;
use crate::ir::{component_circuit, Component, FinalityWitness, KeccakWitness, Trie};
use crate::keccak::bits::decompose_bytes;
use crate::mpt::MptProof;
use devirgo::LayeredCircuit;
use serde::{Deserialize, Serialize};

/// Exit type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitType {
    Lock,
    Burn,
    Mint,
}

/// Exit proof — data proving an L2 exit/claim event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitProof {
    pub exit_type: ExitType,
    pub l2_block_hash: [u8; 32],
    pub log_index: u64,
    pub recipient: Vec<u8>,
    /// Amount transferred (for value‑bearing exits)
    pub amount: Vec<u8>,
}

/// Exit witness — combines exit proof with L1 context.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExitWitness {
    pub proof: ExitProof,
    pub block_rlp: Vec<u8>,
    pub header_fields: crate::rlp::HeaderFields,
    pub mpt_proof: MptProof,
    /// Packed key for the component-level inclusion, not an exit authorization.
    pub trie_key: Vec<u8>,
    pub storage_value: Vec<u8>,
    pub state_root: [u8; 32],
    pub message_bytes: Vec<u8>,
    pub message_hash: [u8; 32],
    pub finality: FinalityWitness,
}

impl ExitWitness {
    pub fn new(
        proof: ExitProof,
        block_rlp: Vec<u8>,
        header_fields: crate::rlp::HeaderFields,
        mpt_proof: MptProof,
        trie_key: Vec<u8>,
        storage_value: Vec<u8>,
        state_root: [u8; 32],
        message_bytes: Vec<u8>,
        message_hash: [u8; 32],
        finality: FinalityWitness,
    ) -> Self {
        Self {
            proof,
            block_rlp,
            header_fields,
            mpt_proof,
            trie_key,
            storage_value,
            state_root,
            message_bytes,
            message_hash,
            finality,
        }
    }
}

/// Exit relation error.
#[derive(Debug, thiserror::Error)]
pub enum ExitRelationError {
    #[error("circuit error: {0}")]
    Circuit(String),
}

impl From<devirgo::DeVirgoError> for ExitRelationError {
    fn from(err: devirgo::DeVirgoError) -> Self {
        ExitRelationError::Circuit(err.to_string())
    }
}

impl From<crate::rlp::RlpError> for ExitRelationError {
    fn from(err: crate::rlp::RlpError) -> Self {
        ExitRelationError::Circuit(err.to_string())
    }
}

impl ExitWitness {
    /// Component-level inclusion and independent message digest, not an exit event or entitlement.
    pub fn component_circuit(&self) -> Result<(LayeredCircuit, Vec<devirgo::FieldElement>), ExitRelationError> {
        let hash = KeccakWitness { message_bits: decompose_bytes(&self.message_bytes), hash_bits: decompose_bytes(&self.message_hash) };
        let trie = Trie { proof: &self.mpt_proof, key: &self.trie_key, value: &self.storage_value, root: &self.state_root };
        Ok(component_circuit((&self.block_rlp, &self.header_fields), trie, &hash, &self.finality, Component::StateAndIndependentMessage)?)
    }

    pub fn into_circuit(self) -> Result<LayeredCircuit, ExitRelationError> {
        Ok(self.component_circuit()?.0)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ExitTrace {
    pub proof_nodes: usize,
}

impl ExitWitness {
    pub fn trace(&self) -> ExitTrace {
        ExitTrace {
            proof_nodes: self.mpt_proof.account_proof.len(),
        }
    }
}

impl From<BridgeRelationError> for ExitRelationError {
    fn from(err: BridgeRelationError) -> Self {
        ExitRelationError::Circuit(err.to_string())
    }
}
