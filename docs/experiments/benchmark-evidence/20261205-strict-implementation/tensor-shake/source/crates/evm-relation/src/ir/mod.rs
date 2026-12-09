//! Public research witnesses and their component-level statements.
//!
//! A composite binds one exact trie key/value to a declared execution header,
//! hashes the included value, and binds a fixed public execution context. It
//! requires an independently selected circuit, the full public input vector and
//! all-zero residuals. It is not a private witness or a finalized bridge event.

mod circuit;
pub(crate) use circuit::{component_circuit, composite_metrics, Component, Trie};

use crate::finality::FinalityTrace;
use crate::keccak::KeccakTrace;
use crate::mpt::{MptError, MptProof, MptTrace};
use crate::rlp::{HeaderFields, RlpError as RlpDecodeError, RlpTrace};

use devirgo::{FieldElement, LayeredCircuit};
use serde::{Deserialize, Serialize};
use sha3::Digest;

use crate::exit::ExitWitness;
use crate::token::TokenWitness;
use std::fmt;

/// Concrete witness for an RLP decode step.
/// Holds raw byte inputs and the decoded field structure for later embedding.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RlpWitness {
    /// Raw encoded bytes.
    pub encoded: Vec<u8>,
    /// Decoded header fields (partial — only those relevant to the bridge).
    pub fields: HeaderFields,
}

/// Concrete witness for an MPT (Merkle-Patricia Trie) proof check.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MptWitness {
    /// The MPT proof itself (key-value path + sibling nodes).
    pub proof: MptProof,
    /// Packed trie key, not its preimage. Each byte contributes its high nibble first.
    pub key: Vec<u8>,
    /// Exact terminal byte string claimed to be included.
    pub value: Vec<u8>,
    /// Claimed root digest of the single trie.
    pub root: Vec<u8>,
}

/// Concrete witness for a Keccak256 computation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeccakWitness {
    /// Raw, unpadded message bits, least-significant bit first within each byte.
    pub message_bits: Vec<devirgo::FieldElement>,
    /// Claimed digest bits; the circuit compares them to computed output bits.
    pub hash_bits: Vec<devirgo::FieldElement>,
}

/// Public execution-header context, not proof of consensus finality.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FinalityWitness {
    /// Oldest first; the first header is the inclusion anchor.
    pub headers: Vec<Vec<u8>>,
    /// Must be zero in this lane: no proof of terminal total difficulty is supplied.
    pub ttd: u64,
    /// Must be false: a positive claim requires external authenticated evidence.
    pub claim_finalized: bool,
}

/// Unified set of witnesses covering all EVM bridge sub-relations.
///
/// This is the container passed from the off-chain collector into the
/// circuit builder. Each variant can be independently converted into a
/// subcircuit; `Composite` means all four are present.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum BridgeWitness {
    /// Single RLP-decoded relation.
    Rlp(RlpWitness),
    /// Single MPT proof relation.
    Mpt(MptWitness),
    /// Single Keccak256 computation relation.
    Keccak(KeccakWitness),
    /// Fixed public execution context only.
    Finality(FinalityWitness),
    /// Linked public component evidence, not an executable bridge authorization.
    Composite {
        rlp: RlpWitness,
        mpt: MptWitness,
        keccak: KeccakWitness,
        finality: FinalityWitness,
    },
    /// Token transfer verification (ERC‑20 / ERC‑721 / ERC‑1155).
    Token(TokenWitness),
    /// Exit / claim verification from L2 to L1.
    Exit(ExitWitness),
}

impl BridgeWitness {
    /// Returns true if this witness contains a Keccak component.
    pub fn has_keccak(&self) -> bool {
        matches!(
            self,
            BridgeWitness::Keccak { .. } | BridgeWitness::Composite { .. }
        )
    }

    /// Returns true if this witness contains a finality component.
    pub fn has_finality(&self) -> bool {
        matches!(
            self,
            BridgeWitness::Finality { .. } | BridgeWitness::Composite { .. }
        )
    }

    /// Build a public, fixed-instance component circuit and its exact layer-zero assignment.
    /// All real output wires must equal zero; arbitrary evaluated outputs are not claims.
    pub fn circuit_with_inputs(&self) -> Result<(LayeredCircuit, Vec<FieldElement>), BridgeRelationError> {
        match self {
            Self::Rlp(w) => circuit::rlp_circuit(w),
            Self::Mpt(w) => circuit::mpt_circuit(w),
            Self::Keccak(w) => circuit::hash_circuit(w),
            Self::Finality(w) => circuit::context_circuit(w),
            Self::Composite { rlp, mpt, keccak, finality } => component_circuit((&rlp.encoded, &rlp.fields), mpt.into(), keccak, finality, Component::StateValue),
            Self::Token(w) => Ok(w.component_circuit()?),
            Self::Exit(w) => Ok(w.component_circuit()?),
        }
    }

    pub fn into_circuit(self) -> Result<LayeredCircuit, BridgeRelationError> {
        Ok(self.circuit_with_inputs()?.0)
    }
}

impl RlpWitness {
    pub fn into_circuit(self) -> Result<LayeredCircuit, BridgeRelationError> { Ok(circuit::rlp_circuit(&self)?.0) }
}

impl MptWitness {
    pub fn into_circuit(self) -> Result<LayeredCircuit, BridgeRelationError> { Ok(circuit::mpt_circuit(&self)?.0) }
}

impl KeccakWitness {
    pub fn from_message(bytes: &[u8]) -> Self {
        Self { message_bits: crate::keccak::bits::decompose_bytes(bytes),
            hash_bits: crate::keccak::bits::decompose_bytes(&sha3::Keccak256::digest(bytes)) }
    }

    pub fn into_circuit(self) -> Result<LayeredCircuit, BridgeRelationError> { Ok(circuit::hash_circuit(&self)?.0) }
}

impl FinalityWitness {
    /// Fixed public execution context only. A positive finality claim is unsupported.
    pub fn into_circuit(self) -> Result<LayeredCircuit, BridgeRelationError> { Ok(circuit::context_circuit(&self)?.0) }
}

// ─────────────────────────────────────────────────────────────────────────────
// Proof wrapper and error type
// ─────────────────────────────────────────────────────────────────────────────

/// Error conditions that can occur while constructing a bridge circuit.
#[derive(Debug, thiserror::Error)]
pub enum BridgeRelationError {
    /// The supplied witness had the wrong shape (e.g., incorrect number of headers).
    #[error("witness shape mismatch: {0}")]
    ShapeError(String),
    /// An RLP decoding error in the collected witness.
    #[error("RLP decode error: {0}")]
    RlpError(#[from] RlpDecodeError),
    /// An MPT proof verification error during export.
    #[error("MPT proof error: {0}")]
    MptError(#[from] MptError),
    /// Circuit construction failed (this should be deterministic if inputs are well-formed).
    #[error("circuit construction failed: {0}")]
    CircuitError(String),
}

impl From<devirgo::DeVirgoError> for BridgeRelationError {
    fn from(err: devirgo::DeVirgoError) -> Self {
        match err {
            devirgo::DeVirgoError::CircuitError(msg) => BridgeRelationError::CircuitError(msg),
            _ => BridgeRelationError::CircuitError(err.to_string()),
        }
    }
}

impl From<crate::token::TokenRelationError> for BridgeRelationError {
    fn from(e: crate::token::TokenRelationError) -> Self {
        BridgeRelationError::CircuitError(e.to_string())
    }
}

impl From<crate::exit::ExitRelationError> for BridgeRelationError {
    fn from(e: crate::exit::ExitRelationError) -> Self {
        BridgeRelationError::CircuitError(e.to_string())
    }
}
impl From<crate::receipt::ReceiptRelationError> for BridgeRelationError {
    fn from(e: crate::receipt::ReceiptRelationError) -> Self {
        BridgeRelationError::CircuitError(e.to_string())
    }
}

impl fmt::Display for BridgeWitness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BridgeWitness::Rlp(w) => write!(f, "RLP(encoded_len={})", w.encoded.len()),
            BridgeWitness::Mpt(w) => write!(f, "MPT(hash_preimages={})", w.proof.account_proof.len()),
            BridgeWitness::Keccak(w) => write!(f, "Keccak(msg_bits={})", w.message_bits.len()),
            BridgeWitness::Finality(w) => write!(f, "ExecutionContext(headers={})", w.headers.len()),
            BridgeWitness::Composite { .. } => write!(f, "Composite(public component evidence)"),
            BridgeWitness::Token(t) => write!(
                f,
                "Token(standard={:?}, amount={})",
                t.transfer.standard, t.transfer.amount
            ),
            BridgeWitness::Exit(e) => write!(
                f,
                "Exit(type={:?}, amount={})",
                e.proof.exit_type,
                e.proof.amount.len()
            ),
        }
    }
}

/// Public input assignment, native traces, and circuit counts for a synthetic research fixture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeRelationIr {
    pub fixture_id: String,
    /// Complete public layer-zero assignment; this evidence lane has no private advice wires.
    pub public_inputs: Vec<FieldElement>,
    pub rlp_trace: RlpTrace,
    pub mpt_trace: MptTrace,
    pub keccak_trace: KeccakTrace,
    pub finality_trace: FinalityTrace,
    pub counters: RelationCounters,
}

/// Aggregated cost-model counters for the entire relation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelationCounters {
    pub rlp_bytes: u64,
    pub mpt_depth: u64,
    pub keccak_permutations: u64,
    pub boolean_constraints: u64,
    pub arithmetic_constraints_m61: u64,
    pub public_inputs: u64,
    pub witness_bytes: u64,
}

/// Alias for relation-specific errors (using BridgeRelationError)
pub type RelationError = BridgeRelationError;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_witness_display() {
        let rlp = BridgeWitness::Rlp(RlpWitness {
            encoded: vec![0xc0],
            fields: HeaderFields::default(),
        });
        assert!(format!("{}", rlp).contains("RLP"));
    }
}
