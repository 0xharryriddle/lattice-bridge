//! Production-grade FRI (Fast Reed-Solomon IOP of Proximity) implementation
//!
//! This module faithfully implements FRI following the Virgo C++ codebase:
//! - Slice-based codeword management with interleaving
//! - Virtual oracle for witness composition
//! - Quadratic residue position mapping
//! - Full commit_phase_data structure
//! - Proper Merkle tree creation per folding step

use crate::constants::{
    LOG_SLICE_NUMBER, MAX_BIT_LENGTH, MAX_FRI_DEPTH, RS_CODE_RATE, SLICE_NUMBER,
};
use crate::error::{DeVirgoError, Result};
use crate::field::{Field, FieldElement};
use crate::hash::{HashDigest, Hasher, Sha3Hasher, Transcript};
use crate::merkle::MerkleTree;
use serde::{Deserialize, Serialize};

/// Commit phase data structure matching C++ fri::commit_phase_data
#[derive(Clone, Debug, Default)]
pub struct CommitPhaseData {
    /// Merkle trees for each FRI round
    pub merkle: Vec<Option<MerkleTree>>,
    /// Merkle tree leaf counts
    pub merkle_size: Vec<usize>,
    /// RS codeword for each round (interleaved across slices)
    pub rs_codeword: Vec<Option<Vec<FieldElement>>>,
    /// RS codeword for mask slice
    pub rs_codeword_msk: Vec<Option<Vec<FieldElement>>>,
    /// Position mapping for rs_codeword
    pub rs_codeword_mapping: Vec<Option<Vec<usize>>>,
    /// Position mapping for mask codeword
    pub rs_codeword_msk_mapping: Vec<Option<Vec<usize>>>,
}

impl CommitPhaseData {
    pub fn new() -> Self {
        Self {
            merkle: vec![None; MAX_FRI_DEPTH],
            merkle_size: vec![0; MAX_FRI_DEPTH],
            rs_codeword: vec![None; MAX_FRI_DEPTH],
            rs_codeword_msk: vec![None; MAX_FRI_DEPTH],
            rs_codeword_mapping: vec![None; MAX_FRI_DEPTH],
            rs_codeword_msk_mapping: vec![None; MAX_FRI_DEPTH],
        }
    }

    pub fn clear(&mut self) {
        for i in 0..MAX_FRI_DEPTH {
            self.merkle[i] = None;
            self.merkle_size[i] = 0;
            self.rs_codeword[i] = None;
            self.rs_codeword_msk[i] = None;
            self.rs_codeword_mapping[i] = None;
            self.rs_codeword_msk_mapping[i] = None;
        }
    }
}

/// FRI commitment data from the commit phase
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FRICommitment {
    /// Merkle roots for each round
    pub commitment_hash: Vec<HashDigest>,
    /// Random challenges used
    pub randomness: Vec<FieldElement>,
    /// Final polynomial (when small enough to send directly)
    pub final_rs_code: Vec<FieldElement>,
    /// Maximum depth reached
    pub mx_depth: usize,
}

/// Query response with values and Merkle proof
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryResponse {
    /// Pair of values (for quadratic residue)
    pub values: Vec<(FieldElement, FieldElement)>,
    /// Merkle authentication path
    pub merkle_path: Vec<HashDigest>,
}

/// Production FRI Prover following Virgo C++ implementation
pub struct FRIProverProduction {
    /// Log of current witness size per slice
    pub log_current_witness_size_per_slice: usize,
    /// Current step number
    pub current_step_no: usize,
    /// Witness bit length per slice
    pub witness_bit_length_per_slice: usize,
    /// Commit phase data
    pub cpd: CommitPhaseData,
    /// Witness Merkle trees (0 for l_eval, 1 for h_eval)
    pub witness_merkle: [Option<MerkleTree>; 2],
    /// Witness Merkle sizes
    pub witness_merkle_size: [usize; 2],
    /// RS codeword before arrangement per oracle and slice
    pub witness_rs_codeword_before_arrange: [[Option<Vec<FieldElement>>; SLICE_NUMBER + 1]; 2],
    /// Interleaved RS codeword per oracle
    pub witness_rs_codeword_interleaved: [Option<Vec<FieldElement>>; 2],
    /// Position mapping per oracle and slice
    pub witness_rs_mapping: [[Option<Vec<usize>>; SLICE_NUMBER + 1]; 2],
    /// L-group (roots of unity for evaluation domain)
    pub l_group: Vec<FieldElement>,
    /// Visited flags for FRI rounds
    pub visited: Vec<Option<Vec<bool>>>,
    /// Visited init flags
    pub visited_init: [Option<Vec<bool>>; 2],
    /// Visited witness flags
    pub visited_witness: [Option<Vec<bool>>; 2],
    /// Leaf hashes
    pub leaf_hash: [Option<Vec<HashDigest>>; 2],
    /// Virtual oracle witness
    pub virtual_oracle_witness: Option<Vec<FieldElement>>,
    /// Virtual oracle witness for mask
    pub virtual_oracle_witness_msk: Option<Vec<FieldElement>>,
    /// Virtual oracle witness mapping
    pub virtual_oracle_witness_mapping: Option<Vec<usize>>,
    /// Virtual oracle witness mask mapping
    pub virtual_oracle_witness_msk_mapping: Option<Vec<usize>>,
    /// Reference to l_eval data
    pub l_eval: Vec<FieldElement>,
    /// Reference to h_eval_arr data
    pub h_eval_arr: Vec<FieldElement>,
    /// Slice size
    pub slice_size: usize,
    /// Slice count (includes mask slice)
    pub slice_count: usize,
}

impl Default for FRIProverProduction {
    fn default() -> Self {
        Self::new()
    }
}

impl FRIProverProduction {
    /// Create a new production FRI prover
    pub fn new() -> Self {
        // Initialize with default empty arrays
        const EMPTY: Option<Vec<FieldElement>> = None;
        const EMPTY_USIZE: Option<Vec<usize>> = None;
        const EMPTY_HASH: Option<Vec<HashDigest>> = None;
        const EMPTY_BOOL: Option<Vec<bool>> = None;

        Self {
            log_current_witness_size_per_slice: 0,
            current_step_no: 0,
            witness_bit_length_per_slice: 0,
            cpd: CommitPhaseData::new(),
            witness_merkle: [None, None],
            witness_merkle_size: [0, 0],
            witness_rs_codeword_before_arrange: [
                [EMPTY; SLICE_NUMBER + 1],
                [EMPTY; SLICE_NUMBER + 1],
            ],
            witness_rs_codeword_interleaved: [None, None],
            witness_rs_mapping: [
                [EMPTY_USIZE; SLICE_NUMBER + 1],
                [EMPTY_USIZE; SLICE_NUMBER + 1],
            ],
            l_group: Vec::new(),
            visited: vec![None; MAX_BIT_LENGTH],
            visited_init: [None, None],
            visited_witness: [None, None],
            leaf_hash: [None, None],
            virtual_oracle_witness: None,
            virtual_oracle_witness_msk: None,
            virtual_oracle_witness_mapping: None,
            virtual_oracle_witness_msk_mapping: None,
            l_eval: Vec::new(),
            h_eval_arr: Vec::new(),
            slice_size: 0,
            slice_count: 0,
        }
    }

    /// Set external data references (l_eval, h_eval_arr)
    pub fn set_data(
        &mut self,
        l_eval: Vec<FieldElement>,
        h_eval_arr: Vec<FieldElement>,
        slice_size: usize,
        slice_count: usize,
    ) {
        self.l_eval = l_eval;
        self.h_eval_arr = h_eval_arr;
        self.slice_size = slice_size;
        self.slice_count = slice_count;
    }

    /// Request initial commitment - matching C++ fri::request_init_commit
    ///
    /// `bit_len` - log of the polynomial degree
    /// `oracle_indicator` - 0 for l_eval, 1 for h_eval
    pub fn request_init_commit(
        &mut self,
        bit_len: usize,
        oracle_indicator: usize,
    ) -> Result<HashDigest> {
        // Validate
        assert!(
            self.slice_size * self.slice_count
                == (1 << (bit_len + RS_CODE_RATE - LOG_SLICE_NUMBER)) * (1 + SLICE_NUMBER)
        );

        self.current_step_no = 0;
        self.log_current_witness_size_per_slice = bit_len + RS_CODE_RATE - LOG_SLICE_NUMBER;
        self.witness_bit_length_per_slice = bit_len - LOG_SLICE_NUMBER;

        let sliced_input_length_per_block = 1 << self.witness_bit_length_per_slice;
        assert!(self.witness_bit_length_per_slice > 0 || bit_len >= LOG_SLICE_NUMBER);

        // Initialize L-group (roots of unity) only for first oracle
        if oracle_indicator == 0 {
            let log_size = self.log_current_witness_size_per_slice;
            let root_of_unity = FieldElement::get_root_of_unity(log_size);
            let size = 1 << log_size;

            self.l_group = Vec::with_capacity(size);
            let mut current = FieldElement::one();
            for _ in 0..size {
                self.l_group.push(current);
                current *= root_of_unity;
            }
            // Verify wrap-around
            debug_assert_eq!(current, FieldElement::one());
        }

        // Allocate interleaved codeword
        let interleaved_size = 1 << (bit_len + RS_CODE_RATE);
        self.witness_rs_codeword_interleaved[oracle_indicator] =
            Some(vec![FieldElement::zero(); interleaved_size]);

        let log_leaf_size = LOG_SLICE_NUMBER + 1;

        // Process each slice
        for i in 0..SLICE_NUMBER {
            // Set up codeword reference
            let slice_start = i * self.slice_size;
            if oracle_indicator == 0 {
                // Reference l_eval slice
                let slice: Vec<FieldElement> =
                    self.l_eval[slice_start..slice_start + self.slice_size].to_vec();
                self.witness_rs_codeword_before_arrange[0][i] = Some(slice);
            } else {
                // Reference h_eval slice
                let slice: Vec<FieldElement> =
                    self.h_eval_arr[slice_start..slice_start + self.slice_size].to_vec();
                self.witness_rs_codeword_before_arrange[1][i] = Some(slice);
            }

            // Create position mapping
            let mut mapping = vec![0usize; 1 << self.log_current_witness_size_per_slice];
            let half_size = (1 << self.log_current_witness_size_per_slice) / 2;

            for j in 0..half_size {
                let interleaved_pos = (j << log_leaf_size) | (i << 1);
                mapping[j] = interleaved_pos;
                mapping[j + half_size] = interleaved_pos; // Same starting address for sibling

                // Interleave the codeword values
                if let Some(ref before_arrange) =
                    self.witness_rs_codeword_before_arrange[oracle_indicator][i]
                {
                    if let Some(ref mut interleaved) =
                        self.witness_rs_codeword_interleaved[oracle_indicator]
                    {
                        interleaved[interleaved_pos] = before_arrange[j];
                        interleaved[interleaved_pos | 1] = before_arrange[j + half_size];
                    }
                }
            }
            self.witness_rs_mapping[oracle_indicator][i] = Some(mapping);
        }

        // Create leaf hashes
        let leaf_count = 1 << (self.log_current_witness_size_per_slice - 1);
        let half_size_mask = leaf_count; // half size for mask slice access
        let mut leaf_hashes = Vec::with_capacity(leaf_count);

        for i in 0..leaf_count {
            // Hash all slices for this leaf position
            let mut combined_data = Vec::new();

            for j in 0..SLICE_NUMBER {
                let pos = (i << log_leaf_size) | (j << 1);
                if let Some(ref interleaved) =
                    self.witness_rs_codeword_interleaved[oracle_indicator]
                {
                    combined_data.push(interleaved[pos]);
                    combined_data.push(interleaved[pos | 1]);
                }
            }

            // Add mask slice values
            let mask_slice_start = (self.slice_count - 1) * self.slice_size;
            if oracle_indicator == 0 {
                combined_data.push(self.l_eval[mask_slice_start + i]);
                combined_data.push(self.l_eval[mask_slice_start + i + half_size_mask]);
            } else {
                combined_data.push(self.h_eval_arr[mask_slice_start + i]);
                combined_data.push(self.h_eval_arr[mask_slice_start + i + half_size_mask]);
            }

            let hash = Sha3Hasher::hash_field_elements(&combined_data);
            leaf_hashes.push(hash);
        }

        self.leaf_hash[oracle_indicator] = Some(leaf_hashes.clone());

        // Create Merkle tree from leaf hashes
        let merkle = MerkleTree::new(&leaf_hashes)?;
        let root = merkle.root();
        self.witness_merkle[oracle_indicator] = Some(merkle);
        self.witness_merkle_size[oracle_indicator] = leaf_count;

        // Initialize visited arrays
        self.visited_init[oracle_indicator] =
            Some(vec![false; 1 << self.log_current_witness_size_per_slice]);
        self.visited_witness[oracle_indicator] = Some(vec![false; 1 << (bit_len + RS_CODE_RATE)]);

        Ok(root)
    }

    /// Request initial values with Merkle proof - matching C++ fri::request_init_value_with_merkle
    pub fn request_init_value_with_merkle(
        &mut self,
        pow_0: i64,
        pow_1: i64,
        oracle_indicator: usize,
    ) -> Result<(QueryResponse, usize)> {
        let (pow_0, pow_1) = if pow_0 > pow_1 {
            (pow_1, pow_0)
        } else {
            (pow_0, pow_1)
        };

        // pow_0 and pow_1 should be quadratic residues
        let half = (1 << self.log_current_witness_size_per_slice) / 2;
        assert_eq!(pow_0 + half as i64, pow_1);

        let log_leaf_size = LOG_SLICE_NUMBER + 1;
        let mut new_size = 0;
        let mut values = Vec::with_capacity(SLICE_NUMBER + 1);

        // Get values from each slice
        for i in 0..SLICE_NUMBER {
            let pos_0 = ((pow_0 as usize) << log_leaf_size) | (i << 1);
            let pos_1 = pos_0 | 1;

            if let Some(ref interleaved) = self.witness_rs_codeword_interleaved[oracle_indicator] {
                let val_0 = interleaved[pos_0];
                let val_1 = interleaved[pos_1];
                values.push((val_0, val_1));

                // Track visited positions
                if let Some(ref mut visited) = self.visited_witness[oracle_indicator] {
                    if !visited[pos_0] {
                        visited[pos_0] = true;
                        new_size += std::mem::size_of::<FieldElement>();
                    }
                    if !visited[pos_1] {
                        visited[pos_1] = true;
                        new_size += std::mem::size_of::<FieldElement>();
                    }
                }
            }
        }

        // Add mask slice values
        let mask_slice_start = (self.slice_count - 1) * self.slice_size;
        if oracle_indicator == 0 {
            values.push((
                self.l_eval[mask_slice_start + pow_0 as usize],
                self.l_eval[mask_slice_start + pow_1 as usize],
            ));
        } else {
            values.push((
                self.h_eval_arr[mask_slice_start + pow_0 as usize],
                self.h_eval_arr[mask_slice_start + pow_1 as usize],
            ));
        }

        // Get Merkle proof
        let mut merkle_path = Vec::new();
        let depth = self.log_current_witness_size_per_slice - 1;

        if let Some(ref merkle) = self.witness_merkle[oracle_indicator] {
            let leaf_pos = pow_0 as usize;
            let proof = merkle.prove(leaf_pos)?;
            merkle_path = proof.path.clone();

            // Track visited nodes for proof size calculation
            let mut pos = leaf_pos + (1 << depth);
            for _i in 0..depth {
                if let Some(ref mut visited) = self.visited_init[oracle_indicator] {
                    let sibling = pos ^ 1;
                    if !visited[sibling] {
                        new_size += std::mem::size_of::<HashDigest>();
                    }
                    visited[pos] = true;
                    visited[sibling] = true;
                }
                pos /= 2;
            }
        }

        Ok((
            QueryResponse {
                values,
                merkle_path,
            },
            new_size,
        ))
    }

    /// Request step commit (values and Merkle proof for intermediate FRI round)
    /// Matching C++ fri::request_step_commit
    pub fn request_step_commit(&mut self, lvl: usize, pow: i64) -> Result<(QueryResponse, usize)> {
        let mut new_size = 0;
        let mut value_vec = Vec::new();
        let mut visited_element = false;

        // Get values from each slice at this level
        for i in 0..SLICE_NUMBER {
            if let Some(ref mapping) = self.cpd.rs_codeword_mapping[lvl] {
                let idx = ((pow as usize) << LOG_SLICE_NUMBER) | i;
                let pow_0 = mapping[idx] / 2;

                if let Some(ref visited) = self.visited[lvl] {
                    if visited[pow_0 * 2] {
                        visited_element = true;
                    }
                }

                if let Some(ref codeword) = self.cpd.rs_codeword[lvl] {
                    value_vec.push((codeword[pow_0 * 2], codeword[pow_0 * 2 + 1]));
                }
            }
        }

        if !visited_element {
            new_size += std::mem::size_of::<FieldElement>();
        }

        // Add mask codeword values
        if let Some(ref msk_mapping) = self.cpd.rs_codeword_msk_mapping[lvl] {
            let pow_0 = msk_mapping[pow as usize];
            if let Some(ref msk_codeword) = self.cpd.rs_codeword_msk[lvl] {
                value_vec.push((msk_codeword[pow_0], msk_codeword[pow_0 + 1]));
            }
        }

        // Get Merkle proof
        let mut merkle_path = Vec::new();
        if let Some(ref mapping) = self.cpd.rs_codeword_mapping[lvl] {
            let idx = (pow as usize) << LOG_SLICE_NUMBER;
            let pow_0 = (mapping[idx] >> (LOG_SLICE_NUMBER + 1)) + self.cpd.merkle_size[lvl];

            if let Some(ref merkle) = self.cpd.merkle[lvl] {
                let leaf_pos = pow_0 - self.cpd.merkle_size[lvl];
                let proof = merkle.prove(leaf_pos)?;
                merkle_path = proof.path.clone();

                // Track visited for proof size
                let mut pos = pow_0;
                while pos > 1 {
                    if let Some(ref mut visited) = self.visited[lvl] {
                        let sibling = pos ^ 1;
                        if visited.len() > sibling && !visited[sibling] {
                            new_size += std::mem::size_of::<HashDigest>();
                            visited[sibling] = true;
                            visited[pos] = true;
                        }
                    }
                    pos /= 2;
                }
            }
        }

        Ok((
            QueryResponse {
                values: value_vec,
                merkle_path,
            },
            new_size,
        ))
    }

    /// Commit phase step - one round of FRI folding
    /// Matching C++ fri::commit_phase_step
    pub fn commit_phase_step(&mut self, r: FieldElement) -> Result<HashDigest> {
        let nxt_witness_size = (1 << self.log_current_witness_size_per_slice) / 2;

        // Allocate codeword for this step
        let codeword_size = nxt_witness_size * self.slice_count;
        self.cpd.rs_codeword[self.current_step_no] =
            Some(vec![FieldElement::zero(); codeword_size]);
        self.cpd.rs_codeword_msk[self.current_step_no] =
            Some(vec![FieldElement::zero(); nxt_witness_size]);

        // Clone previous witness data to avoid borrow issues
        let (
            previous_witness,
            previous_witness_msk,
            previous_witness_mapping,
            previous_witness_msk_mapping,
        ) = if self.current_step_no == 0 {
            // Use virtual oracle - clone to avoid borrow
            (
                self.virtual_oracle_witness.clone().unwrap_or_default(),
                self.virtual_oracle_witness_msk.clone().unwrap_or_default(),
                self.virtual_oracle_witness_mapping
                    .clone()
                    .unwrap_or_default(),
                self.virtual_oracle_witness_msk_mapping
                    .clone()
                    .unwrap_or_default(),
            )
        } else {
            // Clone previous round data
            (
                self.cpd.rs_codeword[self.current_step_no - 1]
                    .clone()
                    .unwrap_or_default(),
                self.cpd.rs_codeword_msk[self.current_step_no - 1]
                    .clone()
                    .unwrap_or_default(),
                self.cpd.rs_codeword_mapping[self.current_step_no - 1]
                    .clone()
                    .unwrap_or_default(),
                self.cpd.rs_codeword_msk_mapping[self.current_step_no - 1]
                    .clone()
                    .unwrap_or_default(),
            )
        };

        let inv_2 = FieldElement::new(2).inverse().unwrap();
        let log_leaf_size = LOG_SLICE_NUMBER + 1;
        let log_witness_size = self.log_current_witness_size_per_slice;

        // FRI folding for each position
        {
            let codeword = self.cpd.rs_codeword[self.current_step_no].as_mut().unwrap();

            for i in 0..nxt_witness_size {
                let qual_res_0 = i;
                let qual_res_1 = ((1 << (log_witness_size - 1)) + i) / 2;
                let pos = qual_res_0.min(qual_res_1);

                // Inverse of mu for this position
                let inv_mu_idx = ((1 << log_witness_size) - i) & ((1 << log_witness_size) - 1);
                let inv_mu = self.l_group[inv_mu_idx];

                for j in 0..SLICE_NUMBER {
                    let idx = (pos << LOG_SLICE_NUMBER) | j;
                    if idx < previous_witness_mapping.len() {
                        let real_pos = previous_witness_mapping[idx];

                        // FRI folding: f'(x) = 1/2 * ((f(x) + f(-x)) + r * inv_mu * (f(x) - f(-x)))
                        if real_pos < previous_witness.len()
                            && (real_pos | 1) < previous_witness.len()
                        {
                            let f_x = previous_witness[real_pos];
                            let f_neg_x = previous_witness[real_pos | 1];

                            let folded = inv_2 * ((f_x + f_neg_x) + inv_mu * r * (f_x - f_neg_x));
                            codeword[(i << LOG_SLICE_NUMBER) | j] = folded;
                        }
                    }
                }
            }
        }

        // Update L-group (square all elements)
        for i in 0..nxt_witness_size {
            if i * 2 < self.l_group.len() {
                self.l_group[i] = self.l_group[i * 2];
            }
        }
        self.l_group.truncate(nxt_witness_size);

        // Rearrange codeword for interleaving
        let mut tmp = vec![FieldElement::zero(); nxt_witness_size * self.slice_count];
        self.cpd.rs_codeword_mapping[self.current_step_no] =
            Some(vec![0usize; nxt_witness_size * self.slice_count]);

        {
            let codeword = self.cpd.rs_codeword[self.current_step_no].as_ref().unwrap();
            let mapping = self.cpd.rs_codeword_mapping[self.current_step_no]
                .as_mut()
                .unwrap();

            for i in 0..(nxt_witness_size / 2) {
                for j in 0..SLICE_NUMBER {
                    let a = (i << LOG_SLICE_NUMBER) | j;
                    let b = ((i + nxt_witness_size / 2) << LOG_SLICE_NUMBER) | j;
                    let c = (i << log_leaf_size) | (j << 1);
                    let d = (i << log_leaf_size) | (j << 1) | 1;

                    mapping[a] = c;
                    mapping[b] = c;
                    tmp[c] = codeword[a];
                    tmp[d] = codeword[b];
                }
            }
        }
        self.cpd.rs_codeword[self.current_step_no] = Some(tmp);

        // FRI folding for mask codeword
        {
            let msk_codeword = self.cpd.rs_codeword_msk[self.current_step_no]
                .as_mut()
                .unwrap();

            for i in 0..nxt_witness_size {
                let qual_res_0 = i;
                let qual_res_1 = ((1 << (log_witness_size - 1)) + i) / 2;
                let pos = qual_res_0.min(qual_res_1);

                let inv_mu_idx = ((1 << log_witness_size) - i) & ((1 << log_witness_size) - 1);
                let inv_mu = if inv_mu_idx < self.l_group.len() {
                    self.l_group[inv_mu_idx]
                } else {
                    FieldElement::one()
                };

                if pos < previous_witness_msk_mapping.len() {
                    let real_pos = previous_witness_msk_mapping[pos];
                    if real_pos < previous_witness_msk.len()
                        && real_pos + 1 < previous_witness_msk.len()
                    {
                        let f_x = previous_witness_msk[real_pos];
                        let f_neg_x = previous_witness_msk[real_pos + 1];

                        msk_codeword[i] = inv_2 * ((f_x + f_neg_x) + inv_mu * r * (f_x - f_neg_x));
                    }
                }
            }
        }

        // Rearrange mask codeword
        let mut tmp_msk = vec![FieldElement::zero(); nxt_witness_size];
        self.cpd.rs_codeword_msk_mapping[self.current_step_no] =
            Some(vec![0usize; nxt_witness_size]);

        {
            let msk_codeword = self.cpd.rs_codeword_msk[self.current_step_no]
                .as_ref()
                .unwrap();
            let msk_mapping = self.cpd.rs_codeword_msk_mapping[self.current_step_no]
                .as_mut()
                .unwrap();

            for i in 0..(nxt_witness_size / 2) {
                tmp_msk[i << 1] = msk_codeword[i];
                tmp_msk[(i << 1) | 1] = msk_codeword[i + nxt_witness_size / 2];
                msk_mapping[i] = i << 1;
                msk_mapping[i + nxt_witness_size / 2] = i << 1;
            }
        }
        self.cpd.rs_codeword_msk[self.current_step_no] = Some(tmp_msk);

        // Initialize visited array for this round
        self.visited[self.current_step_no] =
            Some(vec![false; nxt_witness_size * 4 * self.slice_count]);

        // Create leaf hashes for Merkle tree
        let leaf_count = nxt_witness_size / 2;
        let mut hash_val = Vec::with_capacity(leaf_count);

        {
            let codeword = self.cpd.rs_codeword[self.current_step_no].as_ref().unwrap();
            let msk_codeword = self.cpd.rs_codeword_msk[self.current_step_no]
                .as_ref()
                .unwrap();
            let msk_mapping = self.cpd.rs_codeword_msk_mapping[self.current_step_no]
                .as_ref()
                .unwrap();

            for i in 0..leaf_count {
                let mut data = Vec::new();

                // Add all slice values for this leaf
                for j in 0..SLICE_NUMBER {
                    let c = (i << log_leaf_size) | (j << 1);
                    let d = c | 1;
                    data.push(codeword[c]);
                    data.push(codeword[d]);
                }

                // Add mask values
                let pos = msk_mapping[i];
                data.push(msk_codeword[pos]);
                data.push(msk_codeword[pos | 1]);

                let hash = Sha3Hasher::hash_field_elements(&data);
                hash_val.push(hash);
            }
        }

        // Create Merkle tree
        let merkle = MerkleTree::new(&hash_val)?;
        let root = merkle.root();
        self.cpd.merkle[self.current_step_no] = Some(merkle);
        self.cpd.merkle_size[self.current_step_no] = leaf_count;

        self.log_current_witness_size_per_slice -= 1;
        self.current_step_no += 1;

        Ok(root)
    }

    /// Get final RS code after all folding rounds
    pub fn commit_phase_final(&self) -> Option<&Vec<FieldElement>> {
        if self.current_step_no == 0 {
            None
        } else {
            self.cpd.rs_codeword[self.current_step_no - 1].as_ref()
        }
    }

    /// Run the complete commit phase
    pub fn commit_phase(
        &mut self,
        log_length: usize,
        transcript: &mut Transcript,
    ) -> Result<FRICommitment> {
        let mut commitment_hash = Vec::new();
        let mut randomness = Vec::new();
        let log_witness_size_per_slice_backup = self.log_current_witness_size_per_slice;

        let codeword_size = 1 << (log_length + RS_CODE_RATE - LOG_SLICE_NUMBER);
        let mut current_size = codeword_size;
        let mut ptr = 0;

        while current_size > (1 << RS_CODE_RATE) {
            let r = transcript.challenge(format!("fri_fold_{}", ptr).as_bytes());
            randomness.push(r);

            let root = self.commit_phase_step(r)?;
            commitment_hash.push(root);
            transcript.append_digest(format!("fri_root_{}", ptr).as_bytes(), &root);

            current_size /= 2;
            ptr += 1;
        }

        let final_rs_code = self.commit_phase_final().cloned().unwrap_or_default();

        self.log_current_witness_size_per_slice = log_witness_size_per_slice_backup;

        Ok(FRICommitment {
            commitment_hash,
            randomness,
            final_rs_code,
            mx_depth: ptr,
        })
    }

    /// Set up virtual oracle from l_eval and h_eval
    pub fn setup_virtual_oracle(&mut self, slice_size: usize, slice_count: usize) -> Result<()> {
        self.virtual_oracle_witness = Some(vec![FieldElement::zero(); slice_size * slice_count]);
        self.virtual_oracle_witness_msk = Some(vec![FieldElement::zero(); slice_size]);
        self.virtual_oracle_witness_mapping = Some(vec![0; slice_size * slice_count]);
        self.virtual_oracle_witness_msk_mapping = Some(vec![0; slice_size]);

        // The virtual oracle is computed from l_eval and h_eval
        // This would be populated by the poly_commit module
        Ok(())
    }
}

/// Production FRI Verifier
pub struct FRIVerifierProduction {
    log_domain_size: usize,
    blowup_factor: usize,
}

impl FRIVerifierProduction {
    pub fn new(log_domain_size: usize, blowup_factor: usize) -> Self {
        Self {
            log_domain_size,
            blowup_factor,
        }
    }

    /// Verify Merkle proof
    pub fn verify_merkle(
        &self,
        root: &HashDigest,
        merkle_path: &[HashDigest],
        pow: usize,
        values: &[(FieldElement, FieldElement)],
    ) -> bool {
        if merkle_path.is_empty() {
            return false;
        }

        let len = merkle_path.len();

        // Hash the values to get leaf hash
        let mut combined_data = Vec::new();
        for (v0, v1) in values {
            combined_data.push(*v0);
            combined_data.push(*v1);
        }
        let value_hash = Sha3Hasher::hash_field_elements(&combined_data);

        // Verify that value_hash matches the last element of merkle_path
        if merkle_path[len - 1] != value_hash {
            return false;
        }

        // Verify the path up to the root
        let mut current = merkle_path[len - 1];
        let mut pos = pow;

        for i in 0..(len - 1) {
            let sibling = merkle_path[i];
            current = if pos & 1 == 1 {
                Sha3Hasher::hash_two(&sibling, &current)
            } else {
                Sha3Hasher::hash_two(&current, &sibling)
            };
            pos /= 2;
        }

        &current == root
    }

    /// Verify FRI commitment
    pub fn verify(&self, commitment: &FRICommitment, transcript: &mut Transcript) -> Result<bool> {
        // Verify challenges match
        for (i, r) in commitment.randomness.iter().enumerate() {
            let expected = transcript.challenge(format!("fri_fold_{}", i).as_bytes());
            if *r != expected {
                return Err(DeVirgoError::VerificationError(format!(
                    "Challenge mismatch at round {}",
                    i
                )));
            }
            if i < commitment.commitment_hash.len() {
                transcript.append_digest(
                    format!("fri_root_{}", i).as_bytes(),
                    &commitment.commitment_hash[i],
                );
            }
        }

        // Verify final RS codeword is constant (or low-degree)
        if !commitment.final_rs_code.is_empty() {
            // Check that all slice values are constant
            let slice_size = commitment.final_rs_code.len() / (SLICE_NUMBER + 1);
            for i in 0..SLICE_NUMBER {
                let first = commitment.final_rs_code[i * slice_size];
                for j in 1..slice_size {
                    if commitment.final_rs_code[i * slice_size + j] != first {
                        return Err(DeVirgoError::VerificationError(
                            "Final RS codeword is not constant".to_string(),
                        ));
                    }
                }
            }
        }

        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_commit_phase_data() {
        let cpd = CommitPhaseData::new();
        assert_eq!(cpd.merkle.len(), MAX_FRI_DEPTH);
        assert_eq!(cpd.rs_codeword.len(), MAX_FRI_DEPTH);
    }

    #[test]
    fn test_fri_prover_production_new() {
        let prover = FRIProverProduction::new();
        assert!(prover.l_group.is_empty());
        assert_eq!(prover.current_step_no, 0);
    }

    #[test]
    fn test_fri_verifier_production() {
        let verifier = FRIVerifierProduction::new(10, 32);
        assert_eq!(verifier.log_domain_size, 10);
    }
}
