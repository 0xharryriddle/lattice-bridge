//! Local execution-header ancestry, not beacon-chain finality or a trusted checkpoint.

use devirgo::FieldElement;
use sha3::{Digest, Keccak256};

/// Number of synthetic execution headers in the research context, oldest first.
pub const FINALITY_HEADER_COUNT: usize = 32;

use crate::ir::FinalityWitness;
use serde::{Deserialize, Serialize};

/// Runtime trace metrics for finality gate computation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FinalityTrace {
    /// Number of headers encoded (should be FINALITY_HEADER_COUNT)
    pub header_count: usize,
    /// Total RLP bytes consumed across all headers
    pub total_bytes: usize,
    /// Native parent hashes, not Keccak permutations inside the inclusion circuit.
    pub keccak_invocations: usize,
    /// No total-difficulty or beacon-finality verification is implemented.
    pub ttd_check: usize,
    /// Native parent-hash and adjacent block-number checks.
    pub field_checks: usize,
}

impl FinalityWitness {
    pub(crate) fn checked_context(&self) -> Result<Vec<&[u8]>, crate::ir::BridgeRelationError> {
        use crate::ir::BridgeRelationError;
        if self.claim_finalized || self.ttd != 0 {
            return Err(BridgeRelationError::ShapeError("no authenticated finality or TTD proof available".into()));
        }
        let headers: Vec<_> = self.headers.iter().map(Vec::as_slice).collect();
        validate_consensus_headers(&headers).map_err(BridgeRelationError::ShapeError)?;
        Ok(headers)
    }

    /// Record only checks performed by the native execution-context validation.
    pub fn trace(&self) -> Result<FinalityTrace, crate::ir::BridgeRelationError> {
        self.checked_context()?;
        let header_count = self.headers.len();
        let total_bytes = self.headers.iter().map(|h| h.len()).sum();
        let keccak_invocations = header_count.saturating_sub(1);
        Ok(FinalityTrace {
            header_count,
            total_bytes,
            keccak_invocations,
            ttd_check: 0,
            field_checks: 2 * keccak_invocations,
        })
    }
}

/// Finality policy configuration — controls which header sequences are accepted.
#[derive(Debug, Clone)]
pub struct FinalityPolicy {
    /// Minimum slot number allowed for terminal block (safety margin)
    pub min_safe_slot: u64,
    /// Whether the chain must be post-merge finalized
    pub require_finalized: bool,
}

/// Validate only execution ancestry and numbering. This does not authenticate
/// any header against a consensus client, committee, network, or fork choice.
pub fn validate_consensus_headers(headers: &[&[u8]]) -> Result<FieldElement, String> {
    if headers.len() != FINALITY_HEADER_COUNT { return Err("unexpected execution header count".into()); }
    let mut previous: Option<(&[u8], u64)> = None;
    for &bytes in headers {
        let fields = crate::rlp::decode_header(bytes).map_err(|e| e.to_string())?;
        let number = u64::from_be_bytes(fields.number);
        if let Some((parent, parent_number)) = previous {
            if fields.parent_hash[..] != Keccak256::digest(parent)[..] || parent_number.checked_add(1) != Some(number) {
                return Err("execution headers are not consecutive parents".into());
            }
        }
        previous = Some((bytes, number));
    }
    Ok(FieldElement::new(1))
}

/// Execution headers and a difficulty threshold cannot establish beacon finality.
/// A positive finality claim is never authorized by this component.
pub fn is_finalized(_headers: &[&[u8]], _ttd: FieldElement, _claim: FieldElement) -> FieldElement {
    FieldElement::new(0)
}
