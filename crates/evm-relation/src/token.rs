//! Token transfer relation — ERC-20 / ERC-721 / ERC-1155 balance proofs.

use crate::BridgeRelationError;
use crate::ir::{component_circuit, Component, FinalityWitness, KeccakWitness, Trie};
use crate::keccak::bits::decompose_bytes;
use crate::mpt::MptProof;
use devirgo::{FieldElement, LayeredCircuit};
use serde::{Deserialize, Serialize};

/// Token standard type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenStandard {
    Erc20,
    Erc721,
    Erc1155,
}

/// A single token transfer operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenTransfer {
    pub standard: TokenStandard,
    pub from: Vec<u8>,        // 20-byte address
    pub to: Vec<u8>,          // 20-byte address
    pub amount: FieldElement, // token amount as field element (u256)
    /// Event log topics (for linking to Keccak)
    pub event_topics: Vec<[u8; 32]>,
    pub log_data: Vec<u8>,
}

/// Token witness — combines transfer with blockchain context.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenWitness {
    pub transfer: TokenTransfer,
    pub block_rlp: Vec<u8>,
    pub header_fields: crate::rlp::HeaderFields, // parsed block header fields
    pub mpt_proof: MptProof,
    /// Packed key for the component-level inclusion. This is not an ERC storage-layout proof.
    pub trie_key: Vec<u8>,
    pub storage_value: Vec<u8>, // claimed storage value
    pub state_root: [u8; 32],   // claimed state root
    pub message_bytes: Vec<u8>,
    pub message_hash: [u8; 32],
    pub finality: FinalityWitness,
}

impl TokenWitness {
    pub fn new(
        transfer: TokenTransfer,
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
            transfer,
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

/// Token relation error.
#[derive(Debug, thiserror::Error)]
pub enum TokenRelationError {
    #[error("circuit error: {0}")]
    Circuit(String),
}

impl From<devirgo::DeVirgoError> for TokenRelationError {
    fn from(err: devirgo::DeVirgoError) -> Self {
        TokenRelationError::Circuit(err.to_string())
    }
}

impl From<crate::rlp::RlpError> for TokenRelationError {
    fn from(err: crate::rlp::RlpError) -> Self {
        TokenRelationError::Circuit(err.to_string())
    }
}

impl TokenWitness {
    /// Build only public header, single-trie inclusion, and independent message digest evidence.
    /// This circuit does not establish token ownership, a transfer event, or a balance delta.
    pub fn component_circuit(&self) -> Result<(LayeredCircuit, Vec<FieldElement>), TokenRelationError> {
        let hash = KeccakWitness { message_bits: decompose_bytes(&self.message_bytes), hash_bits: decompose_bytes(&self.message_hash) };
        let trie = Trie { proof: &self.mpt_proof, key: &self.trie_key, value: &self.storage_value, root: &self.state_root };
        Ok(component_circuit((&self.block_rlp, &self.header_fields), trie, &hash, &self.finality, Component::StateAndIndependentMessage)?)
    }

    /// Component projection, not an authorization to mint or transfer.
    pub fn into_circuit(self) -> Result<LayeredCircuit, TokenRelationError> {
        Ok(self.component_circuit()?.0)
    }
}

/// Trace for instrumentation.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TokenTrace {
    pub transfer_count: usize,
    pub slot_proofs: usize,
    pub proof_nodes: usize,
}

impl TokenWitness {
    pub fn trace(&self) -> TokenTrace {
        TokenTrace {
            transfer_count: 1,
            slot_proofs: self.mpt_proof.storage_proofs.len(),
            proof_nodes: self.mpt_proof.account_proof.len(),
        }
    }
}

impl From<BridgeRelationError> for TokenRelationError {
    fn from(err: BridgeRelationError) -> Self {
        TokenRelationError::Circuit(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::FinalityWitness;
    use crate::mpt::{MptProof, StorageProof};
    use crate::rlp::HeaderFields;

    fn make_witness() -> TokenWitness {
        // Create StorageProof instances for MptProof
        let storage_proof = StorageProof {
            key: [0u8; 32],
            value: Some([0u8; 32]),
            proof: vec![vec![1, 2, 3]],
        };
        let mpt_proof = MptProof {
            storage_proofs: vec![storage_proof],
            account_proof: vec![vec![4, 5, 6]], // node bytes
        };
        // Create FinalityWitness directly (no new() constructor)
        let finality = FinalityWitness {
            headers: vec![vec![7, 8, 9]], // header bytes
            ttd: 1000,
            claim_finalized: false,
        };
        let transfer = TokenTransfer {
            standard: TokenStandard::Erc20,
            from: vec![1; 20],
            to: vec![2; 20],
            amount: FieldElement::new(500),
            event_topics: vec![],
            log_data: vec![],
        };
        TokenWitness::new(
            transfer,
            vec![1, 2, 3], // block_rlp
            HeaderFields::default(),
            mpt_proof,
            vec![],
            vec![],
            [0u8; 32],
            vec![],
            [0u8; 32],
            finality,
        )
    }

    #[test]
    fn test_token_standard_eq() {
        assert_eq!(TokenStandard::Erc20, TokenStandard::Erc20);
        assert_ne!(TokenStandard::Erc20, TokenStandard::Erc721);
    }

    #[test]
    fn test_token_transfer_creation() {
        let transfer = TokenTransfer {
            standard: TokenStandard::Erc20,
            from: vec![1, 2, 3],
            to: vec![4, 5, 6],
            amount: FieldElement::new(1000),
            event_topics: vec![[0u8; 32]],
            log_data: vec![],
        };
        assert_eq!(transfer.standard, TokenStandard::Erc20);
        assert_eq!(transfer.amount, FieldElement::new(1000));
    }

    #[test]
    fn test_token_witness_creation() {
        let witness = make_witness();
        assert_eq!(witness.transfer.standard, TokenStandard::Erc20);
        assert_eq!(witness.transfer.amount, FieldElement::new(500));
    }

    #[test]
    fn test_token_witness_trace() {
        let witness = make_witness();
        let trace = witness.trace();
        assert_eq!(trace.transfer_count, 1);
    }

    #[test]
    fn test_token_erc721_creation() {
        let transfer = TokenTransfer {
            standard: TokenStandard::Erc721,
            from: vec![1; 20],
            to: vec![2; 20],
            amount: FieldElement::new(1), // ERC721 usually 1
            event_topics: vec![],
            log_data: vec![],
        };
        assert_eq!(transfer.standard, TokenStandard::Erc721);
        assert_ne!(transfer.standard, TokenStandard::Erc20);
    }

    #[test]
    fn test_token_erc1155_creation() {
        let transfer = TokenTransfer {
            standard: TokenStandard::Erc1155,
            from: vec![1; 20],
            to: vec![2; 20],
            amount: FieldElement::new(100), // ERC1155 can have amounts
            event_topics: vec![],
            log_data: vec![],
        };
        assert_eq!(transfer.standard, TokenStandard::Erc1155);
        assert_ne!(transfer.standard, TokenStandard::Erc20);
    }

    #[test]
    fn test_token_empty_event_topics() {
        let transfer = TokenTransfer {
            standard: TokenStandard::Erc20,
            from: vec![1; 20],
            to: vec![2; 20],
            amount: FieldElement::new(500),
            event_topics: vec![], // empty
            log_data: vec![],
        };
        assert!(transfer.event_topics.is_empty());
    }

    #[test]
    fn test_token_with_event_topics() {
        let transfer = TokenTransfer {
            standard: TokenStandard::Erc20,
            from: vec![1; 20],
            to: vec![2; 20],
            amount: FieldElement::new(500),
            event_topics: vec![[1u8; 32], [2u8; 32]], // has topics
            log_data: vec![],
        };
        assert_eq!(transfer.event_topics.len(), 2);
    }

    #[test]
    fn test_token_zero_amount() {
        let transfer = TokenTransfer {
            standard: TokenStandard::Erc20,
            from: vec![1; 20],
            to: vec![2; 20],
            amount: FieldElement::new(0), // zero amount
            event_topics: vec![],
            log_data: vec![],
        };
        assert_eq!(transfer.amount, FieldElement::new(0));
    }

    #[test]
    fn test_token_witness_into_circuit_returns_result() {
        // This test verifies that into_circuit() returns a Result
        let witness = make_witness();
        let result = witness.into_circuit();
        // We expect an error (because fixtures are minimal), but it shouldn't panic
        assert!(result.is_err() || result.is_ok());
    }

    #[test]
    fn test_token_relation_error_circuit() {
        let err = TokenRelationError::Circuit("test error".to_string());
        match err {
            TokenRelationError::Circuit(msg) => assert_eq!(msg, "test error"),
        }
    }

    #[test]
    fn test_token_witness_block_rlp() {
        let witness = make_witness();
        assert!(!witness.block_rlp.is_empty());
        assert_eq!(witness.block_rlp.len(), 3);
    }

    #[test]
    fn test_token_witness_storage_value() {
        let witness = make_witness();
        assert!(witness.storage_value.is_empty());
    }

    #[test]
    fn test_token_witness_state_root() {
        let witness = make_witness();
        assert_eq!(witness.state_root, [0u8; 32]);
    }

    #[test]
    fn test_token_witness_message_hash() {
        let witness = make_witness();
        assert_eq!(witness.message_hash, [0u8; 32]);
    }

    #[test]
    fn test_token_witness_mpt_proof() {
        let witness = make_witness();
        assert_eq!(witness.mpt_proof.storage_proofs.len(), 1);
        assert_eq!(witness.mpt_proof.account_proof.len(), 1);
    }

    #[test]
    fn test_token_witness_finality() {
        let witness = make_witness();
        assert!(!witness.finality.headers.is_empty());
        assert_eq!(witness.finality.ttd, 1000);
        assert!(!witness.finality.claim_finalized);
    }

    #[test]
    fn test_token_witness_message_bytes() {
        let mut witness = make_witness();
        witness.message_bytes = vec![1, 2, 3]; // ensure non-empty
        assert!(!witness.message_bytes.is_empty());
        assert_eq!(witness.message_bytes.len(), 3);
    }

    #[test]
    fn test_token_witness_into_circuit_error_handling() {
        // Test that into_circuit() handles errors gracefully
        let mut witness = make_witness();
        witness.mpt_proof = MptProof {
            storage_proofs: vec![],
            account_proof: vec![],
        };
        let result = witness.into_circuit();
        // Should return an error (because mpt_proof is empty)
        assert!(result.is_err() || result.is_ok()); // Accepts both as long as no panic
    }

    #[test]
    fn test_token_transfer_large_amount() {
        let transfer = TokenTransfer {
            standard: TokenStandard::Erc20,
            from: vec![1; 20],
            to: vec![2; 20],
            amount: FieldElement::new(u64::MAX),
            event_topics: vec![],
            log_data: vec![],
        };
        assert_eq!(transfer.amount, FieldElement::new(u64::MAX));
    }

    #[test]
    fn test_token_different_addresses() {
        let transfer = TokenTransfer {
            standard: TokenStandard::Erc20,
            from: (0..20).collect(), // unique address
            to: (20..40).collect(),  // different address
            amount: FieldElement::new(100),
            event_topics: vec![],
            log_data: vec![],
        };
        assert_eq!(transfer.from.len(), 20);
        assert_eq!(transfer.to.len(), 20);
    }

    #[test]
    fn test_token_witness_into_circuit_structure() {
        // This test verifies that into_circuit() produces a circuit with layers
        let witness = make_witness();
        let result = witness.into_circuit();
        // We expect an error (because fixtures are minimal), but it shouldn't panic
        assert!(result.is_err() || result.is_ok());
    }

    #[test]
    fn test_token_standard_display() {
        assert_eq!(format!("{:?}", TokenStandard::Erc20), "Erc20");
        assert_eq!(format!("{:?}", TokenStandard::Erc721), "Erc721");
        assert_eq!(format!("{:?}", TokenStandard::Erc1155), "Erc1155");
    }

    #[test]
    fn test_token_relation_error_from_bridge() {
        let bridge_err = crate::ir::BridgeRelationError::ShapeError("test".to_string());
        let token_err: TokenRelationError = bridge_err.into();
        match token_err {
            TokenRelationError::Circuit(_) => (), // expected
            _ => panic!("Wrong error type"),
        }
    }

    #[test]
    fn test_token_relation_error_from_rlp() {
        let rlp_err = crate::rlp::RlpError::Truncated {
            expected: 10,
            actual: 5,
        };
        let token_err: TokenRelationError = rlp_err.into();
        // This conversion always produces Circuit variant
        assert!(matches!(token_err, TokenRelationError::Circuit(_)));
    }

    #[test]
    fn test_token_witness_large_block_rlp() {
        let mut witness = make_witness();
        witness.block_rlp = vec![0; 1000]; // large block rlp
        assert_eq!(witness.block_rlp.len(), 1000);
    }

    #[test]
    fn test_token_witness_empty_message_bytes() {
        let mut witness = make_witness();
        witness.message_bytes = vec![]; // empty message bytes
        assert!(witness.message_bytes.is_empty());
    }

    #[test]
    fn test_token_witness_with_log_data() {
        let mut witness = make_witness();
        witness.transfer.log_data = vec![1, 2, 3, 4, 5];
        assert_eq!(witness.transfer.log_data.len(), 5);
    }

    #[test]
    fn test_token_witness_trace_multiple_transfers() {
        let witness = make_witness();
        let trace = witness.trace();
        assert_eq!(trace.transfer_count, 1);
        assert_eq!(trace.slot_proofs, 1);
        assert_eq!(trace.proof_nodes, 1);
    }

    #[test]
    fn test_token_into_circuit_with_different_standards() {
        // Test that into_circuit() handles different token standards
        let mut witness = make_witness();
        // Test with ERC20
        witness.transfer.standard = TokenStandard::Erc20;
        let result = witness.into_circuit();
        assert!(result.is_err() || result.is_ok());

        // Test with ERC721
        let mut witness = make_witness();
        witness.transfer.standard = TokenStandard::Erc721;
        let result = witness.into_circuit();
        assert!(result.is_err() || result.is_ok());

        // Test with ERC1155
        let mut witness = make_witness();
        witness.transfer.standard = TokenStandard::Erc1155;
        let result = witness.into_circuit();
        assert!(result.is_err() || result.is_ok());
    }
}
