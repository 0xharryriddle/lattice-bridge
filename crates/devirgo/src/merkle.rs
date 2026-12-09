//! Merkle Tree Commitment Scheme
//!
//! This module implements a Merkle tree for committing to vectors of field elements.
//! The tree uses **Poseidon** for internal hashing (R1CS-friendly).
//!
//! ## Structure
//!
//! The tree is stored as a flat array where:
//! - Index 1 is the root
//! - Index 2i and 2i+1 are children of node i
//! - Leaves start at index n (where n is the number of leaves)
//!
//! ## In-Circuit Cost
//!
//! Using Poseidon, each Merkle path verification costs ~300 * depth R1CS constraints.
//! For a tree with 2^20 leaves, this is ~6,000 constraints per path.

use crate::error::{DeVirgoError, Result};
use crate::field::FieldElement;
use crate::hash::{DefaultHasher, HashDigest, Hasher};
use serde::{Deserialize, Serialize};

/// A Merkle tree for committing to vectors
#[derive(Clone, Debug)]
pub struct MerkleTree {
    /// Internal nodes and leaves stored as a flat array
    /// Index 0 is unused, index 1 is root
    pub nodes: Vec<HashDigest>,
    /// Number of leaves (padded to power of 2)
    pub num_leaves: usize,
    /// Log base 2 of number of leaves
    pub log_num_leaves: usize,
}

impl MerkleTree {
    /// Create a new Merkle tree from leaf data
    pub fn new(leaves: &[HashDigest]) -> Result<Self> {
        if leaves.is_empty() {
            return Err(DeVirgoError::MerkleError(
                "Cannot create empty Merkle tree".to_string(),
            ));
        }

        // Pad to power of 2
        let num_leaves = leaves.len().next_power_of_two();
        let log_num_leaves = num_leaves.trailing_zeros() as usize;

        // Tree has 2*num_leaves nodes (index 0 unused)
        let mut nodes = vec![HashDigest::zero(); 2 * num_leaves];

        // Copy leaves to the second half of the array
        for (i, leaf) in leaves.iter().enumerate() {
            nodes[num_leaves + i] = *leaf;
        }
        // Remaining leaves are already zero (padding)

        // Build tree bottom-up
        for i in (1..num_leaves).rev() {
            let left = &nodes[2 * i];
            let right = &nodes[2 * i + 1];
            nodes[i] = DefaultHasher::hash_two(left, right);
        }

        Ok(Self {
            nodes,
            num_leaves,
            log_num_leaves,
        })
    }

    /// Create a Merkle tree from field elements
    pub fn from_field_elements(elements: &[FieldElement]) -> Result<Self> {
        let leaves: Vec<HashDigest> = elements
            .iter()
            .map(DefaultHasher::hash_field_element)
            .collect();
        Self::new(&leaves)
    }

    /// Create a Merkle tree from pairs of field elements (for quad residue commitment)
    pub fn from_field_element_pairs(pairs: &[(FieldElement, FieldElement)]) -> Result<Self> {
        let leaves: Vec<HashDigest> = pairs
            .iter()
            .map(|(a, b)| DefaultHasher::hash_field_elements(&[*a, *b]))
            .collect();
        Self::new(&leaves)
    }

    /// Get the root hash of the tree
    #[inline]
    pub fn root(&self) -> HashDigest {
        self.nodes[1]
    }

    /// Get the leaf at a given index
    pub fn leaf(&self, index: usize) -> Option<HashDigest> {
        if index >= self.num_leaves {
            None
        } else {
            Some(self.nodes[self.num_leaves + index])
        }
    }

    /// Generate a proof (authentication path) for a leaf
    pub fn prove(&self, leaf_index: usize) -> Result<MerkleProof> {
        if leaf_index >= self.num_leaves {
            return Err(DeVirgoError::MerkleError(format!(
                "Leaf index {} out of bounds (max {})",
                leaf_index,
                self.num_leaves - 1
            )));
        }

        let mut path = Vec::with_capacity(self.log_num_leaves);
        let mut current_index = self.num_leaves + leaf_index;

        while current_index > 1 {
            let sibling_index = current_index ^ 1;
            path.push(self.nodes[sibling_index]);
            current_index /= 2;
        }

        Ok(MerkleProof {
            leaf_index,
            path,
            root: self.root(),
        })
    }

    /// Verify a Merkle proof
    pub fn verify_proof(proof: &MerkleProof, leaf: HashDigest) -> bool {
        let mut current_hash = leaf;
        let mut position = proof.leaf_index;

        for sibling in &proof.path {
            if position % 2 == 0 {
                // Current is left child
                current_hash = DefaultHasher::hash_two(&current_hash, sibling);
            } else {
                // Current is right child
                current_hash = DefaultHasher::hash_two(sibling, &current_hash);
            }
            position /= 2;
        }

        current_hash == proof.root
    }

    /// Batch prove for multiple leaf indices
    pub fn batch_prove(&self, leaf_indices: &[usize]) -> Result<BatchMerkleProof> {
        let mut proofs = Vec::with_capacity(leaf_indices.len());
        for &idx in leaf_indices {
            proofs.push(self.prove(idx)?);
        }

        Ok(BatchMerkleProof {
            proofs,
            root: self.root(),
        })
    }
}

/// A Merkle proof (authentication path)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MerkleProof {
    /// Index of the leaf being proved
    pub leaf_index: usize,
    /// Sibling hashes from leaf to root (not including root)
    pub path: Vec<HashDigest>,
    /// Root hash for verification
    pub root: HashDigest,
}

impl MerkleProof {
    /// Verify this proof against a leaf hash
    pub fn verify(&self, leaf: HashDigest) -> bool {
        MerkleTree::verify_proof(self, leaf)
    }

    /// Get the size of the proof in bytes
    pub fn size(&self) -> usize {
        8 + // leaf_index
        self.path.len() * 32 + // path
        32 // root
    }
}

/// Batch Merkle proof for multiple leaves
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchMerkleProof {
    pub proofs: Vec<MerkleProof>,
    pub root: HashDigest,
}

impl BatchMerkleProof {
    /// Verify all proofs in the batch
    pub fn verify(&self, leaves: &[HashDigest]) -> bool {
        if leaves.len() != self.proofs.len() {
            return false;
        }

        for (proof, leaf) in self.proofs.iter().zip(leaves.iter()) {
            if proof.root != self.root || !proof.verify(*leaf) {
                return false;
            }
        }

        true
    }
}

/// A Merkle tree that stores the original leaf data
#[derive(Clone, Debug)]
pub struct MerkleTreeWithData<T: Clone> {
    pub tree: MerkleTree,
    pub data: Vec<T>,
}

impl<T: Clone> MerkleTreeWithData<T> {
    /// Get data at leaf index
    pub fn get_data(&self, index: usize) -> Option<&T> {
        self.data.get(index)
    }

    /// Prove and return both proof and data
    pub fn prove_with_data(&self, index: usize) -> Result<(MerkleProof, T)> {
        let proof = self.tree.prove(index)?;
        let data = self
            .data
            .get(index)
            .ok_or_else(|| DeVirgoError::MerkleError("Data index out of bounds".to_string()))?
            .clone();
        Ok((proof, data))
    }
}

/// Create a Merkle tree from field element pairs (common pattern in FRI)
pub fn create_field_element_merkle(data: &[FieldElement]) -> Result<MerkleTree> {
    MerkleTree::from_field_elements(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_tree_basic() {
        let leaves: Vec<HashDigest> = (0..8).map(|i| DefaultHasher::hash(&[i as u8])).collect();

        let tree = MerkleTree::new(&leaves).unwrap();
        assert_eq!(tree.num_leaves, 8);
        assert_eq!(tree.log_num_leaves, 3);
    }

    #[test]
    fn test_merkle_proof_verify() {
        let leaves: Vec<HashDigest> = (0..16).map(|i| DefaultHasher::hash(&[i as u8])).collect();

        let tree = MerkleTree::new(&leaves).unwrap();

        // Prove and verify each leaf
        for i in 0..16 {
            let proof = tree.prove(i).unwrap();
            assert!(proof.verify(leaves[i]), "Proof failed for leaf {}", i);
        }
    }

    #[test]
    fn test_merkle_proof_tampering() {
        let leaves: Vec<HashDigest> = (0..8).map(|i| DefaultHasher::hash(&[i as u8])).collect();

        let tree = MerkleTree::new(&leaves).unwrap();
        let proof = tree.prove(3).unwrap();

        // Tamper with the leaf
        let wrong_leaf = DefaultHasher::hash(&[100u8]);
        assert!(!proof.verify(wrong_leaf));
    }

    #[test]
    fn test_merkle_tree_padding() {
        // 5 leaves should be padded to 8
        let leaves: Vec<HashDigest> = (0..5).map(|i| DefaultHasher::hash(&[i as u8])).collect();

        let tree = MerkleTree::new(&leaves).unwrap();
        assert_eq!(tree.num_leaves, 8);

        // Proofs should still work for original leaves
        for i in 0..5 {
            let proof = tree.prove(i).unwrap();
            assert!(proof.verify(leaves[i]));
        }
    }

    #[test]
    fn test_merkle_from_field_elements() {
        let elements: Vec<FieldElement> = (0..8).map(|i| FieldElement::new(i as u64)).collect();

        let tree = MerkleTree::from_field_elements(&elements).unwrap();

        // Verify structure
        assert_eq!(tree.num_leaves, 8);

        // Root should be non-zero
        assert!(!tree.root().is_zero());
    }
}
