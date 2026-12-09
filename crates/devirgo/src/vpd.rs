//! Legacy Virgo-style codeword commitments. A Merkle path authenticates a leaf,
//! not an arbitrary multilinear evaluation or inner product. Those opening
//! operations fail closed until a complete reduction and proof format exist.

use crate::constants::{LOG_SLICE_NUMBER, RS_CODE_RATE};
use crate::error::{DeVirgoError, Result};
use crate::fft::FFTDomain;
use crate::field::{Field, FieldElement};
use crate::fri::FRICommitment;
use crate::hash::{HashDigest, Hasher, Sha3Hasher, Transcript};
use crate::merkle::{MerkleProof, MerkleTree};
use serde::{Deserialize, Serialize};

/// VPD commitment to a polynomial
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VPDCommitment {
    /// Merkle root of the committed evaluations
    pub merkle_root: HashDigest,
    /// Slice Merkle roots (for distributed verification)
    pub slice_roots: Vec<HashDigest>,
    /// FRI commitment for low-degree test
    pub fri_commitment: Option<FRICommitment>,
}

/// VPD evaluation proof
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VPDEvalProof {
    /// The claimed evaluation value
    pub value: FieldElement,
    /// Merkle proof for the evaluation point
    pub merkle_proof: MerkleProof,
    /// FRI query proofs
    pub fri_proofs: Vec<FriQueryProofData>,
}

/// FRI query proof data for VPD
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FriQueryProofData {
    /// Position queried
    pub position: usize,
    /// Values at the position and its sibling
    pub values: (FieldElement, FieldElement),
    /// Merkle authentication path
    pub auth_path: Vec<HashDigest>,
}

/// VPD Prover
///
/// Commits to polynomial evaluations on an FFT domain.
pub struct VPDProver {
    /// Polynomial coefficients
    coefficients: Vec<FieldElement>,
    /// RS codeword (evaluations with blowup)
    codeword: Vec<FieldElement>,
    /// Merkle tree over codeword
    merkle_tree: Option<MerkleTree>,
    /// Slice data for distributed commitment
    slices: Vec<Vec<FieldElement>>,
    /// Slice Merkle trees
    slice_trees: Vec<MerkleTree>,
    /// Log of codeword size
    log_codeword_size: usize,
    /// FFT domain
    domain: FFTDomain,
    /// Private mask for zero-knowledge
    private_mask: Vec<FieldElement>,
}

impl VPDProver {
    /// Create a new VPD prover for the given polynomial
    pub fn new(coefficients: Vec<FieldElement>) -> Result<Self> {
        let log_coef_len = (coefficients.len() as f64).log2().ceil() as usize;
        let log_codeword_size = log_coef_len + RS_CODE_RATE;
        let codeword_size = 1 << log_codeword_size;

        let domain = FFTDomain::new(log_codeword_size)?;

        Ok(Self {
            coefficients,
            codeword: Vec::new(),
            merkle_tree: None,
            slices: Vec::new(),
            slice_trees: Vec::new(),
            log_codeword_size,
            domain,
            private_mask: Vec::new(),
        })
    }

    /// Commit to the polynomial
    ///
    /// Returns the commitment (Merkle root)
    pub fn commit(&mut self) -> Result<VPDCommitment> {
        // Generate RS codeword via FFT
        self.codeword = self.domain.fft(&self.coefficients);

        // Slice the codeword for distributed verification
        self.create_slices()?;

        // Create Merkle trees for each slice
        for slice in &self.slices {
            let leaves: Vec<HashDigest> =
                slice.iter().map(Sha3Hasher::hash_field_element).collect();
            let tree = MerkleTree::new(&leaves)?;
            self.slice_trees.push(tree);
        }

        // Create main Merkle tree over all evaluations
        let leaves: Vec<HashDigest> = self
            .codeword
            .iter()
            .map(Sha3Hasher::hash_field_element)
            .collect();
        self.merkle_tree = Some(MerkleTree::new(&leaves)?);

        let merkle_root = self.merkle_tree.as_ref().unwrap().root();
        let slice_roots: Vec<HashDigest> = self.slice_trees.iter().map(|t| t.root()).collect();

        Ok(VPDCommitment {
            merkle_root,
            slice_roots,
            fri_commitment: None,
        })
    }

    /// Create slices for distributed verification
    fn create_slices(&mut self) -> Result<()> {
        let slice_count = 1 << LOG_SLICE_NUMBER;
        let slice_size = self.codeword.len() / slice_count;

        self.slices.clear();
        for i in 0..slice_count {
            let start = i * slice_size;
            let end = (i + 1) * slice_size;
            self.slices.push(self.codeword[start..end].to_vec());
        }

        Ok(())
    }

    /// No evaluation-opening format connects this commitment to a GKR claim.
    pub fn prove_evaluation(
        &self,
        _point: &[FieldElement],
        _transcript: &mut Transcript,
    ) -> Result<VPDEvalProof> {
        Err(DeVirgoError::UnsupportedOpening("GKR terminal evaluation"))
    }

    /// Commit to private input array with masking (for zero-knowledge)
    pub fn commit_private(
        &mut self,
        private_array: &[FieldElement],
        mask: Vec<FieldElement>,
    ) -> Result<VPDCommitment> {
        self.private_mask = mask;
        self.coefficients = private_array.to_vec();
        self.commit()
    }
}

/// Decoder-side boundary for the legacy VPD proof format. A security parameter
/// or query count does not make a committed opening verifiable.
pub struct VPDVerifier;

impl VPDVerifier {
    pub fn new(_security_bits: usize, _num_queries: usize) -> Self {
        Self
    }

    /// Refuse the legacy evaluation format: it does not bind the requested point.
    pub fn verify(
        &self,
        _commitment: &VPDCommitment,
        _proof: &VPDEvalProof,
        _point: &[FieldElement],
        _transcript: &mut Transcript,
    ) -> Result<bool> {
        Err(DeVirgoError::UnsupportedOpening("GKR terminal evaluation"))
    }

    /// This API supplies no opening proof for the claimed inner product.
    pub fn verify_inner_product(
        &self,
        _commitment: &VPDCommitment,
        _public_array: &[FieldElement],
        _claimed_sum: FieldElement,
        _transcript: &mut Transcript,
    ) -> Result<bool> {
        Err(DeVirgoError::UnsupportedOpening("committed inner product"))
    }
}

/// Legacy codeword commitment wrapper; not a GKR-to-FRI adapter.
pub struct PolyCommit {
    prover: VPDProver,
}

impl PolyCommit {
    /// Create a new polynomial commitment instance
    pub fn new(coefficients: Vec<FieldElement>) -> Result<Self> {
        Ok(Self {
            prover: VPDProver::new(coefficients)?,
        })
    }

    /// Commit to the polynomial
    pub fn commit(&mut self) -> Result<VPDCommitment> {
        self.prover.commit()
    }

    /// Prove an evaluation
    pub fn prove_eval(
        &self,
        point: &[FieldElement],
        transcript: &mut Transcript,
    ) -> Result<VPDEvalProof> {
        self.prover.prove_evaluation(point, transcript)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vpd_commit() {
        let coeffs = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        ];

        let mut prover = VPDProver::new(coeffs).unwrap();
        let commitment = prover.commit().unwrap();

        assert!(!commitment.merkle_root.is_zero());
    }

    #[test]
    fn revision_commitment_is_not_an_mle_opening() {
        let mut prover = VPDProver::new(vec![FieldElement::one(); 4]).unwrap();
        let commitment = prover.commit().unwrap();
        let domain_value = prover.codeword[0];
        let path = prover.merkle_tree.as_ref().unwrap().prove(0).unwrap();
        assert!(path.verify(Sha3Hasher::hash_field_element(&domain_value)));
        let leaf_opening = VPDEvalProof {
            value: domain_value,
            merkle_proof: path,
            fri_proofs: Vec::new(),
        };
        let point = [FieldElement::new(3)];
        let mut transcript = Transcript::new(b"opening-scope");
        let verifier = VPDVerifier::new(128, 147);
        assert!(matches!(
            prover.prove_evaluation(&point, &mut transcript),
            Err(DeVirgoError::UnsupportedOpening(_))
        ));
        assert!(matches!(
            verifier.verify(&commitment, &leaf_opening, &point, &mut transcript),
            Err(DeVirgoError::UnsupportedOpening(_))
        ));
        assert!(matches!(
            verifier.verify_inner_product(&commitment, &point, domain_value, &mut transcript),
            Err(DeVirgoError::UnsupportedOpening(_))
        ));
    }
}
