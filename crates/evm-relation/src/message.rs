//! Bridge message dispatch — categorises and routes message verification.

use serde::{Deserialize, Serialize};

use crate::exit::{ExitProof, ExitWitness};
use crate::receipt::{ReceiptProof, ReceiptWitness};
use crate::token::{TokenTransfer, TokenWitness};
use devirgo::LayeredCircuit;

/// The high‑level message type that the bridge prover verifies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeMessage {
    /// Simple transaction receipt inclusion (M2 path).
    Receipt(ReceiptProof),
    /// Token transfer (ERC‑20 / 721 / 1155).
    TokenTransfer(TokenTransfer),
    /// Exit / claim from L2 to L1.
    Exit(ExitProof),
    /// Challenge / fraud proof (future).
    Challenge(Vec<u8>),
}

impl BridgeMessage {
    /// Returns true if this message carries a token transfer.
    pub fn is_token(&self) -> bool {
        matches!(self, BridgeMessage::TokenTransfer(_))
    }
    /// Returns true if this message is an exit proof.
    pub fn is_exit(&self) -> bool {
        matches!(self, BridgeMessage::Exit(_))
    }
    /// Returns true if this message is a receipt proof.
    pub fn is_receipt(&self) -> bool {
        matches!(self, BridgeMessage::Receipt(_))
    }
}

/// Dispatched witness combining the message with all sub‑witnesses required
/// by the chosen message type.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MessageWitness {
    /// The core message being proven.
    pub message: BridgeMessage,
    /// Raw RLP bytes of the containing block header.
    pub block_rlp: Vec<u8>,
    /// Parsed block header fields.
    pub header_fields: crate::rlp::HeaderFields,
    /// MPT proof of account storage changes.
    pub mpt_proof: crate::mpt::MptProof,
    /// Exact packed key for single-trie token/exit component projections.
    pub trie_key: Vec<u8>,
    /// Root of the state trie at the block (needed for token/exit MPT verification).
    pub state_root: [u8; 32],
    /// Storage value being proven (for token transfers; empty for receipt-only).
    pub storage_value: Vec<u8>,
    /// Raw bridge message bytes (e.g., receipt RLP, token transfer calldata).
    pub message_bytes: Vec<u8>,
    /// Keccak256 hash of `message_bytes`.
    pub message_hash: [u8; 32],
    /// Finality witness (headers, TTD, claim).
    pub finality: crate::ir::FinalityWitness,
}

/// Error type for message dispatch and validation.
#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    #[error("unsupported message type")]
    UnsupportedType,
    #[error("token transfer error: {0}")]
    Token(#[from] crate::token::TokenRelationError),
    #[error("exit proof error: {0}")]
    Exit(#[from] crate::exit::ExitRelationError),
    #[error("receipt proof error: {0}")]
    Receipt(#[from] crate::receipt::ReceiptRelationError),
}

/// Dispatch local component evidence; token and exit projections do not establish authorization.
pub fn dispatch_message_witness(w: MessageWitness) -> Result<Vec<LayeredCircuit>, MessageError> {
    let mut circuits = Vec::new();
    match w.message {
        BridgeMessage::Receipt(proof) => {
            let receipt_witness =
                ReceiptWitness::new(proof, w.block_rlp, w.header_fields, w.finality);
            circuits.push(receipt_witness.into_circuit()?);
        }
        BridgeMessage::TokenTransfer(transfer) => {
            let token_witness = TokenWitness::new(
                transfer,
                w.block_rlp,
                w.header_fields,
                w.mpt_proof,
                w.trie_key,
                w.storage_value,
                w.state_root,
                w.message_bytes,
                w.message_hash,
                w.finality,
            );
            circuits.push(token_witness.into_circuit()?);
        }
        BridgeMessage::Exit(exit_proof) => {
            let exit_witness = ExitWitness::new(
                exit_proof,
                w.block_rlp,
                w.header_fields,
                w.mpt_proof,
                w.trie_key,
                w.storage_value,
                w.state_root,
                w.message_bytes,
                w.message_hash,
                w.finality,
            );
            circuits.push(exit_witness.into_circuit()?);
        }
        BridgeMessage::Challenge(_) => {
            return Err(MessageError::UnsupportedType);
        }
    }
    Ok(circuits)
}
