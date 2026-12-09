//! Typed bridge proof-request boundary.
//!
//! This module freezes the current off-chain witness/request payload consumed by
//! the bridge prover service. It does not implement a full witness-complete
//! bridge relation, but it ensures the witness boundary is typed, validated,
//! and hashable in a stable way.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use thiserror::Error;

use crate::bridge_statement::{
    BridgeBinaryProof, BridgeProofHeader, BridgePublicInputs, BridgeStatementError,
};

#[cfg(test)]
use crate::bridge_statement::BridgeBinaryProofLayout;

const BRIDGE_WITNESS_HASH_DOMAIN: &[u8] = b"bridge_request_witness_v1";
const BRIDGE_STATEMENT_HASH_DOMAIN: &[u8] = b"bridge_request_statement_v1";
const BRIDGE_REQUEST_HASH_DOMAIN: &[u8] = b"bridge_request_v1";

/// Errors for the typed bridge request boundary.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BridgeRequestError {
    #[error(transparent)]
    Statement(#[from] BridgeStatementError),

    #[error("chain_id must not be empty")]
    EmptyChainId,

    #[error("header_rlp must not be empty")]
    EmptyHeaderRlp,

    #[error("bridge proof header does not match the typed request statement")]
    BridgeProofHeaderMismatch,

    #[error("bridge public inputs do not match the typed request statement")]
    BridgePublicInputsMismatch,
}

pub type Result<T> = std::result::Result<T, BridgeRequestError>;

/// Typed off-chain witness payload for the current bridge service boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeWitness {
    pub chain_id: String,
    pub number: u64,
    pub parent_hash: [u8; 32],
    pub header_rlp: Vec<u8>,
}

impl BridgeWitness {
    /// Validate the typed witness boundary.
    ///
    /// # Errors
    ///
    /// Returns an error when the request is structurally incomplete.
    pub fn validate(&self) -> Result<()> {
        if self.chain_id.trim().is_empty() {
            return Err(BridgeRequestError::EmptyChainId);
        }
        if self.header_rlp.is_empty() {
            return Err(BridgeRequestError::EmptyHeaderRlp);
        }
        Ok(())
    }

    /// Hash only the raw header bytes to avoid carrying large payloads into
    /// outer request hashes.
    #[must_use]
    pub fn header_rlp_hash(&self) -> [u8; 32] {
        Keccak256::digest(&self.header_rlp).into()
    }

    /// Compute the canonical witness hash.
    ///
    /// # Errors
    ///
    /// Returns an error when the witness is invalid.
    pub fn witness_hash(&self) -> Result<[u8; 32]> {
        self.validate()?;

        let mut hasher = Keccak256::new();
        hasher.update(BRIDGE_WITNESS_HASH_DOMAIN);
        hasher.update((self.chain_id.len() as u64).to_be_bytes());
        hasher.update(self.chain_id.as_bytes());
        hasher.update(self.number.to_be_bytes());
        hasher.update(self.parent_hash);
        hasher.update(self.header_rlp_hash());
        Ok(hasher.finalize().into())
    }
}

/// Typed statement payload paired with a bridge witness request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeProofRequestStatement {
    pub public_inputs: BridgePublicInputs,
    pub proof_header: BridgeProofHeader,
}

impl BridgeProofRequestStatement {
    /// Validate the typed request statement.
    ///
    /// # Errors
    ///
    /// Returns an error when the statement is invalid.
    pub fn validate(&self) -> Result<()> {
        self.proof_header.validate()?;
        Ok(())
    }

    /// Compute the canonical request-side statement hash.
    ///
    /// # Errors
    ///
    /// Returns an error when the statement is invalid.
    pub fn statement_hash(&self) -> Result<[u8; 32]> {
        self.validate()?;

        let mut hasher = Keccak256::new();
        hasher.update(BRIDGE_STATEMENT_HASH_DOMAIN);
        hasher.update(self.proof_header.encode());
        hasher.update(self.public_inputs.public_inputs_hash());
        Ok(hasher.finalize().into())
    }

    /// Verify that a typed bridge proof matches this request statement.
    ///
    /// # Errors
    ///
    /// Returns an error when the request statement is invalid or the proof
    /// header/public inputs do not match.
    pub fn verify_against_bridge_proof(&self, proof: &BridgeBinaryProof) -> Result<()> {
        self.validate()?;
        proof.header.validate()?;

        if self.proof_header != proof.header {
            return Err(BridgeRequestError::BridgeProofHeaderMismatch);
        }
        if self.public_inputs != proof.public_inputs {
            return Err(BridgeRequestError::BridgePublicInputsMismatch);
        }

        Ok(())
    }
}

/// Full typed bridge proof request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeProofRequest {
    pub witness: BridgeWitness,
    pub statement: BridgeProofRequestStatement,
}

impl BridgeProofRequest {
    /// Validate the typed bridge request.
    ///
    /// # Errors
    ///
    /// Returns an error when either the witness or statement is invalid.
    pub fn validate(&self) -> Result<()> {
        self.witness.validate()?;
        self.statement.validate()?;
        Ok(())
    }

    /// Compute the canonical request hash.
    ///
    /// # Errors
    ///
    /// Returns an error when the request is invalid.
    pub fn request_hash(&self) -> Result<[u8; 32]> {
        self.validate()?;

        let mut hasher = Keccak256::new();
        hasher.update(BRIDGE_REQUEST_HASH_DOMAIN);
        hasher.update(self.witness.witness_hash()?);
        hasher.update(self.statement.statement_hash()?);
        Ok(hasher.finalize().into())
    }

    /// Verify that a typed bridge proof matches this full request.
    ///
    /// # Errors
    ///
    /// Returns an error when the request is invalid or the proof does not
    /// match the typed request statement.
    pub fn verify_against_bridge_proof(&self, proof: &BridgeBinaryProof) -> Result<()> {
        self.validate()?;
        self.statement.verify_against_bridge_proof(proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge_statement::{BRIDGE_FRI_NUM_QUERIES, BRIDGE_PROTOCOL_VERSION};

    fn sample_request() -> BridgeProofRequest {
        BridgeProofRequest {
            witness: BridgeWitness {
                chain_id: "ethereum-mainnet".to_string(),
                number: 123,
                parent_hash: [0x11; 32],
                header_rlp: vec![0xab; 32],
            },
            statement: BridgeProofRequestStatement {
                public_inputs: BridgePublicInputs {
                    src_root: [0x22; 32],
                    dst_root: [0x33; 32],
                    msg_hash: [0x44; 32],
                    timestamp: 123456789,
                },
                proof_header: BridgeProofHeader {
                    version: BRIDGE_PROTOCOL_VERSION,
                    num_queries: BRIDGE_FRI_NUM_QUERIES,
                    num_layers: 12,
                    flags: 0,
                },
            },
        }
    }

    #[test]
    fn bridge_proof_request_hashes_are_stable() {
        let request = sample_request();

        let witness_hash = request.witness.witness_hash().expect("witness should hash");
        let statement_hash = request
            .statement
            .statement_hash()
            .expect("statement should hash");
        let request_hash = request.request_hash().expect("request should hash");

        assert_ne!(witness_hash, [0u8; 32]);
        assert_ne!(statement_hash, [0u8; 32]);
        assert_ne!(request_hash, [0u8; 32]);
        assert_ne!(witness_hash, statement_hash);
    }

    #[test]
    fn bridge_proof_request_rejects_empty_chain_id() {
        let mut request = sample_request();
        request.witness.chain_id.clear();

        let error = request.validate().expect_err("empty chain_id must fail");
        assert_eq!(error, BridgeRequestError::EmptyChainId);
    }

    #[test]
    fn bridge_proof_request_rejects_empty_header_rlp() {
        let mut request = sample_request();
        request.witness.header_rlp.clear();

        let error = request.validate().expect_err("empty header_rlp must fail");
        assert_eq!(error, BridgeRequestError::EmptyHeaderRlp);
    }

    #[test]
    fn bridge_proof_request_statement_matches_bridge_proof() {
        let request = sample_request();
        let header = request.statement.proof_header;
        let bridge_proof = BridgeBinaryProof {
            header,
            fri_root: [0x55; 32],
            query_data: vec![0xaa; BridgeBinaryProofLayout::query_data_size(header)],
            public_inputs: request.statement.public_inputs.clone(),
        };

        request
            .verify_against_bridge_proof(&bridge_proof)
            .expect("matching bridge proof must satisfy the typed request statement");
    }

    #[test]
    fn bridge_proof_request_statement_rejects_mismatched_public_inputs() {
        let request = sample_request();
        let header = request.statement.proof_header;
        let mut bridge_proof = BridgeBinaryProof {
            header,
            fri_root: [0x55; 32],
            query_data: vec![0xaa; BridgeBinaryProofLayout::query_data_size(header)],
            public_inputs: request.statement.public_inputs.clone(),
        };
        bridge_proof.public_inputs.timestamp ^= 1;

        let error = request
            .verify_against_bridge_proof(&bridge_proof)
            .expect_err("mismatched bridge public inputs must be rejected");
        assert_eq!(error, BridgeRequestError::BridgePublicInputsMismatch);
    }
}
