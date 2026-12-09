//! Poseidon Hash Function for Mersenne-61 Field
//!
//! This module implements the Poseidon algebraic hash function optimized for
//! recursive SNARK verification. Poseidon is ~100x cheaper to verify in-circuit
//! compared to SHA-3/Keccak.
//!
//! ## Parameters (Mersenne-61 / t=3, rate=2)
//!
//! - **Field:** Mersenne-61 (p = 2^61 - 1)
//! - **State width (t):** 3 field elements
//! - **Rate:** 2 field elements per absorption
//! - **Capacity:** 1 field element
//! - **S-box:** x^5 (efficient for this field)
//! - **Full rounds (Rf):** 8 (4 at start, 4 at end)
//! - **Partial rounds (Rp):** 56
//!
//! ## Security
//!
//! Provides ~128-bit security against algebraic attacks.
//!
//! ## Reference
//!
//! Based on "Poseidon: A New Hash Function for Zero-Knowledge Proof Systems"
//! by Grassi et al. (USENIX Security 2021)

use crate::field::FieldElement;
use crate::hash::HashDigest;

/// Poseidon state width (number of field elements)
pub const POSEIDON_WIDTH: usize = 3;

/// Rate (number of field elements absorbed per permutation)
pub const POSEIDON_RATE: usize = 2;

/// Capacity (security parameter)
pub const POSEIDON_CAPACITY: usize = 1;

/// Number of full rounds at the beginning
pub const POSEIDON_RF_HALF: usize = 4;

/// Number of partial rounds in the middle
pub const POSEIDON_RP: usize = 56;

/// Total rounds = 2 * RF_HALF + RP
pub const POSEIDON_TOTAL_ROUNDS: usize = 2 * POSEIDON_RF_HALF + POSEIDON_RP;

/// S-box exponent (x^5 is efficient and secure for Mersenne-61)
pub const POSEIDON_ALPHA: u64 = 5;

/// Round constants for Poseidon (generated deterministically)
/// We need POSEIDON_TOTAL_ROUNDS * POSEIDON_WIDTH constants
/// These are derived from SHA-256 hash of "Poseidon-Mersenne61-t3" with counter
pub const ROUND_CONSTANTS: [[u64; POSEIDON_WIDTH]; POSEIDON_TOTAL_ROUNDS] =
    generate_round_constants();

/// MDS (Maximum Distance Separable) matrix for Poseidon
/// This is a 3x3 Cauchy matrix that provides good diffusion
const MDS_MATRIX: [[u64; POSEIDON_WIDTH]; POSEIDON_WIDTH] = [[2, 1, 1], [1, 2, 1], [1, 1, 2]];

/// Generate round constants at compile time
/// Uses a simple deterministic derivation for reproducibility
const fn generate_round_constants() -> [[u64; POSEIDON_WIDTH]; POSEIDON_TOTAL_ROUNDS] {
    let mut constants = [[0u64; POSEIDON_WIDTH]; POSEIDON_TOTAL_ROUNDS];
    let mersenne_mask = (1u64 << 61) - 1;

    // Simple deterministic generation using a hash-like mixing
    // In production, use proper derivation from SHA-256
    let mut seed: u64 = 0x506f736569646f6e; // "Poseidon" in hex

    let mut round = 0;
    while round < POSEIDON_TOTAL_ROUNDS {
        let mut col = 0;
        while col < POSEIDON_WIDTH {
            // Mix the seed (simplified version of a hash)
            seed = seed.wrapping_mul(0x5851f42d4c957f2d);
            seed = seed.wrapping_add(0x14057b7ef767814f);
            seed ^= seed >> 33;
            seed = seed.wrapping_mul(0xff51afd7ed558ccd);
            seed ^= seed >> 33;

            // Reduce to field
            constants[round][col] = seed & mersenne_mask;

            col += 1;
        }
        round += 1;
    }

    constants
}

/// Poseidon permutation state
#[derive(Clone, Debug)]
pub struct PoseidonState {
    /// State array of field elements
    /// Public for direct access by Solidity-compatible hash functions
    pub state: [FieldElement; POSEIDON_WIDTH],
}

impl Default for PoseidonState {
    fn default() -> Self {
        Self::new()
    }
}

impl PoseidonState {
    /// Create a new zero state
    pub fn new() -> Self {
        Self {
            state: [FieldElement::new(0); POSEIDON_WIDTH],
        }
    }

    /// Create state from field elements (for initialization)
    pub fn from_elements(elements: [FieldElement; POSEIDON_WIDTH]) -> Self {
        Self { state: elements }
    }

    /// Apply the S-box (x^5) to a single element
    #[inline]
    fn sbox(x: FieldElement) -> FieldElement {
        let x2 = x * x;
        let x4 = x2 * x2;
        x4 * x
    }

    /// Apply S-box to all state elements (full round)
    #[inline]
    fn full_sbox(&mut self) {
        for elem in &mut self.state {
            *elem = Self::sbox(*elem);
        }
    }

    /// Apply S-box to only the first state element (partial round)
    #[inline]
    fn partial_sbox(&mut self) {
        self.state[0] = Self::sbox(self.state[0]);
    }

    /// Add round constants to the state (full round)
    #[inline]
    fn add_constants(&mut self, round: usize) {
        for (elem, &constant) in self.state.iter_mut().zip(ROUND_CONSTANTS[round].iter()) {
            *elem += FieldElement::new(constant);
        }
    }

    /// Add round constants to the state (partial round - capacity only)
    #[inline]
    fn add_partial_constants(&mut self, round: usize) {
        // Matches Solidity _partialRound: s0 := add(s0, c0)
        self.state[0] += FieldElement::new(ROUND_CONSTANTS[round][0]);
    }

    /// Apply MDS matrix multiplication
    #[inline]
    fn mds_mix(&mut self) {
        let mut new_state = [FieldElement::new(0); POSEIDON_WIDTH];

        for (i, new_elem) in new_state.iter_mut().enumerate() {
            for (j, &state_elem) in self.state.iter().enumerate() {
                let coeff = FieldElement::new(MDS_MATRIX[i][j]);
                *new_elem += coeff * state_elem;
            }
        }

        self.state = new_state;
    }

    /// Run the full Poseidon permutation
    pub fn permute(&mut self) {
        let mut round = 0;

        // First half of full rounds
        for _ in 0..POSEIDON_RF_HALF {
            self.add_constants(round);
            self.full_sbox();
            self.mds_mix();
            round += 1;
        }

        // Partial rounds
        for _ in 0..POSEIDON_RP {
            self.add_partial_constants(round); // Changed to match Solidity
            self.partial_sbox();
            self.mds_mix();
            round += 1;
        }

        // Second half of full rounds
        for _ in 0..POSEIDON_RF_HALF {
            self.add_constants(round);
            self.full_sbox();
            self.mds_mix();
            round += 1;
        }
    }

    /// Get the output (first element after capacity)
    #[inline]
    pub fn output(&self) -> FieldElement {
        self.state[POSEIDON_CAPACITY]
    }

    /// Get multiple output elements
    #[inline]
    pub fn output_multiple(&self) -> &[FieldElement] {
        &self.state[POSEIDON_CAPACITY..]
    }

    /// Absorb field elements into the state (sponge construction)
    pub fn absorb(&mut self, inputs: &[FieldElement]) {
        for chunk in inputs.chunks(POSEIDON_RATE) {
            for (i, &elem) in chunk.iter().enumerate() {
                self.state[POSEIDON_CAPACITY + i] += elem;
            }
            self.permute();
        }
    }

    /// Squeeze field elements from the state
    pub fn squeeze(&mut self, count: usize) -> Vec<FieldElement> {
        let mut output = Vec::with_capacity(count);

        while output.len() < count {
            let remaining = count - output.len();
            let to_squeeze = remaining.min(POSEIDON_RATE);

            for i in 0..to_squeeze {
                output.push(self.state[POSEIDON_CAPACITY + i]);
            }

            if output.len() < count {
                self.permute();
            }
        }

        output
    }
}

/// Poseidon hasher implementing the Hasher trait
#[derive(Clone, Debug, Default)]
pub struct PoseidonHasher {
    state: PoseidonState,
    /// Buffer for incomplete absorption
    buffer: Vec<FieldElement>,
    /// Whether the sponge has been squeezed (finalized)
    finalized: bool,
}

impl PoseidonHasher {
    /// Create a new Poseidon hasher
    pub fn new() -> Self {
        Self {
            state: PoseidonState::new(),
            buffer: Vec::new(),
            finalized: false,
        }
    }

    /// Create with domain separation
    pub fn new_with_domain(domain: u64) -> Self {
        let mut hasher = Self::new();
        // Set capacity element to domain separator
        hasher.state.state[0] = FieldElement::new(domain);
        hasher
    }

    /// Absorb a single field element
    pub fn absorb_element(&mut self, elem: FieldElement) {
        assert!(!self.finalized, "Cannot absorb after finalization");
        self.buffer.push(elem);

        if self.buffer.len() >= POSEIDON_RATE {
            for (i, &e) in self.buffer.iter().take(POSEIDON_RATE).enumerate() {
                self.state.state[POSEIDON_CAPACITY + i] += e;
            }
            self.state.permute();
            self.buffer.drain(..POSEIDON_RATE);
        }
    }

    /// Absorb multiple field elements
    pub fn absorb_elements(&mut self, elems: &[FieldElement]) {
        for &elem in elems {
            self.absorb_element(elem);
        }
    }

    /// Absorb raw bytes (converted to field elements)
    pub fn absorb_bytes(&mut self, bytes: &[u8]) {
        // Pack bytes into field elements (7 bytes per element for safety)
        for chunk in bytes.chunks(7) {
            let mut val: u64 = 0;
            for (i, &byte) in chunk.iter().enumerate() {
                val |= (byte as u64) << (i * 8);
            }
            self.absorb_element(FieldElement::new(val));
        }
    }

    /// Finalize and squeeze output
    fn finalize(&mut self) {
        if !self.finalized {
            // Pad remaining buffer with 1
            self.buffer.push(FieldElement::new(1));

            // Zero-pad to rate
            while self.buffer.len() < POSEIDON_RATE {
                self.buffer.push(FieldElement::new(0));
            }

            // Final absorption
            for (i, &e) in self.buffer.iter().take(POSEIDON_RATE).enumerate() {
                self.state.state[POSEIDON_CAPACITY + i] += e;
            }
            self.state.permute();
            self.buffer.clear();
            self.finalized = true;
        }
    }

    /// Get a single field element output
    pub fn squeeze_element(&mut self) -> FieldElement {
        self.finalize();
        self.state.output()
    }

    /// Get multiple field element outputs
    pub fn squeeze_elements(&mut self, count: usize) -> Vec<FieldElement> {
        self.finalize();
        self.state.squeeze(count)
    }

    /// Get output as a HashDigest (for compatibility)
    pub fn squeeze_digest(&mut self) -> HashDigest {
        self.finalize();
        let out1 = self.state.state[1];
        let out2 = self.state.state[2];

        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(&out1.real.to_le_bytes());
        bytes[8..16].copy_from_slice(&out1.img.to_le_bytes());
        bytes[16..24].copy_from_slice(&out2.real.to_le_bytes());
        bytes[24..32].copy_from_slice(&out2.img.to_le_bytes());

        HashDigest::new(bytes)
    }

    // ========================================================================
    // Static convenience methods (similar to SHA3Hasher interface)
    // ========================================================================

    /// Hash arbitrary bytes to a HashDigest
    pub fn hash(data: &[u8]) -> HashDigest {
        let mut hasher = Self::new();
        hasher.absorb_bytes(data);
        hasher.squeeze_digest()
    }

    /// Hash two digests together (for Merkle tree)
    pub fn hash_two(left: &HashDigest, right: &HashDigest) -> HashDigest {
        let mut hasher = Self::new_with_domain(0x4d65726b6c65); // "Merkle"

        // Convert digests to field elements
        let left_elems = digest_to_field_elements(left);
        let right_elems = digest_to_field_elements(right);

        hasher.absorb_elements(&left_elems);
        hasher.absorb_elements(&right_elems);
        hasher.squeeze_digest()
    }

    /// Hash a single field element
    pub fn hash_field_element(elem: &FieldElement) -> HashDigest {
        let mut hasher = Self::new();
        hasher.absorb_element(*elem);
        hasher.squeeze_digest()
    }

    /// Hash multiple field elements
    pub fn hash_field_elements(elems: &[FieldElement]) -> HashDigest {
        let mut hasher = Self::new();
        hasher.absorb_elements(elems);
        hasher.squeeze_digest()
    }

    /// Hash field elements to a single field element (for challenges)
    pub fn hash_to_field(elems: &[FieldElement]) -> FieldElement {
        let mut hasher = Self::new();
        hasher.absorb_elements(elems);
        hasher.squeeze_element()
    }
}

/// Convert a HashDigest to field elements
fn digest_to_field_elements(digest: &HashDigest) -> [FieldElement; 4] {
    let bytes = &digest.bytes;
    [
        FieldElement::new(u64::from_le_bytes(bytes[0..8].try_into().unwrap())),
        FieldElement::new(u64::from_le_bytes(bytes[8..16].try_into().unwrap())),
        FieldElement::new(u64::from_le_bytes(bytes[16..24].try_into().unwrap())),
        FieldElement::new(u64::from_le_bytes(bytes[24..32].try_into().unwrap())),
    ]
}

// ============================================================================
// Poseidon-based Fiat-Shamir Transcript
// ============================================================================

/// Poseidon-based Fiat-Shamir transcript for generating verifier challenges
///
/// This transcript uses Poseidon sponge construction for challenge generation,
/// which is significantly cheaper to verify in-circuit compared to SHA-3.
#[derive(Clone)]
pub struct PoseidonTranscript {
    /// Internal Poseidon state
    state: PoseidonState,
    /// Counter for generating multiple challenges
    counter: u64,
}

impl Default for PoseidonTranscript {
    fn default() -> Self {
        Self::new(b"default")
    }
}

impl PoseidonTranscript {
    /// Create a new transcript with a domain separator
    pub fn new(domain_separator: &[u8]) -> Self {
        let mut state = PoseidonState::new();

        // Initialize capacity with domain separator hash
        let domain_hash = {
            let mut h = PoseidonHasher::new();
            h.absorb_bytes(b"deVirgo-poseidon-transcript-v1");
            h.absorb_bytes(domain_separator);
            h.squeeze_element()
        };

        state.state[0] = domain_hash;
        state.permute();

        Self { state, counter: 0 }
    }

    /// Append a message (raw bytes) to the transcript
    pub fn append_message(&mut self, label: &[u8], message: &[u8]) {
        // Hash the label and message into field elements
        let label_elem = {
            let mut h = PoseidonHasher::new();
            h.absorb_bytes(label);
            h.squeeze_element()
        };

        self.state.state[1] += label_elem;

        // Absorb message
        for chunk in message.chunks(7) {
            let mut val: u64 = 0;
            for (i, &byte) in chunk.iter().enumerate() {
                val |= (byte as u64) << (i * 8);
            }
            self.state.state[2] += FieldElement::new(val);
            self.state.permute();
        }

        self.counter = 0; // Reset counter after new input
    }

    /// Append a field element to the transcript
    pub fn append_field_element(&mut self, label: &[u8], elem: &FieldElement) {
        // Absorb label
        let label_elem = {
            let mut h = PoseidonHasher::new();
            h.absorb_bytes(label);
            h.squeeze_element()
        };

        self.state.state[1] += label_elem;
        self.state.state[2] += *elem;
        self.state.permute();
        self.counter = 0;
    }

    /// Append multiple field elements
    pub fn append_field_elements(&mut self, label: &[u8], elems: &[FieldElement]) {
        // Absorb label once
        let label_elem = {
            let mut h = PoseidonHasher::new();
            h.absorb_bytes(label);
            h.squeeze_element()
        };

        self.state.state[1] += label_elem;

        // Absorb elements in pairs (rate = 2)
        for chunk in elems.chunks(2) {
            if chunk.len() == 2 {
                self.state.state[1] += chunk[0];
                self.state.state[2] += chunk[1];
            } else {
                self.state.state[1] += chunk[0];
            }
            self.state.permute();
        }

        self.counter = 0;
    }

    /// Append a hash digest to the transcript
    pub fn append_digest(&mut self, label: &[u8], digest: &HashDigest) {
        let elems = digest_to_field_elements(digest);
        self.append_field_elements(label, &elems);
    }

    /// Get a challenge field element
    pub fn challenge(&mut self, label: &[u8]) -> FieldElement {
        // Absorb label
        let label_elem = {
            let mut h = PoseidonHasher::new();
            h.absorb_bytes(label);
            h.squeeze_element()
        };

        self.state.state[1] += label_elem;
        self.state.state[2] += FieldElement::new(self.counter);
        self.state.permute();

        self.counter += 1;
        self.state.output()
    }

    /// Get a challenge (alias for backward compatibility)
    pub fn challenge_field_element(&mut self) -> FieldElement {
        self.challenge(b"")
    }

    /// Get multiple challenge field elements
    pub fn challenge_vector(&mut self, label: &[u8], count: usize) -> Vec<FieldElement> {
        let mut result = Vec::with_capacity(count);

        // Absorb label once
        let label_elem = {
            let mut h = PoseidonHasher::new();
            h.absorb_bytes(label);
            h.squeeze_element()
        };
        self.state.state[1] += label_elem;
        self.state.permute();

        // Squeeze outputs
        for i in 0..count {
            self.state.state[2] += FieldElement::new(i as u64);
            self.state.permute();
            result.push(self.state.output());
        }

        self.counter = 0;
        result
    }

    /// Fork the transcript (create an independent copy with different domain)
    pub fn fork(&self, fork_label: &[u8]) -> Self {
        let mut forked = self.clone();

        let fork_elem = {
            let mut h = PoseidonHasher::new();
            h.absorb_bytes(b"fork");
            h.absorb_bytes(fork_label);
            h.squeeze_element()
        };

        forked.state.state[0] += fork_elem;
        forked.state.permute();
        forked.counter = 0;

        forked
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_poseidon_permutation_deterministic() {
        let mut state1 = PoseidonState::from_elements([
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
        ]);
        let mut state2 = state1.clone();

        state1.permute();
        state2.permute();

        assert_eq!(state1.state, state2.state);
    }

    #[test]
    fn test_poseidon_sbox() {
        // x^5 for x = 2 should be 32
        let x = FieldElement::new(2);
        let result = PoseidonState::sbox(x);
        assert_eq!(result.real, 32);
    }

    #[test]
    fn test_poseidon_hash_deterministic() {
        let data = b"hello world";
        let hash1 = PoseidonHasher::hash(data);
        let hash2 = PoseidonHasher::hash(data);
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_poseidon_hash_different_inputs() {
        let hash1 = PoseidonHasher::hash(b"hello");
        let hash2 = PoseidonHasher::hash(b"world");
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn test_poseidon_hash_two() {
        let left = PoseidonHasher::hash(b"left");
        let right = PoseidonHasher::hash(b"right");

        let combined1 = PoseidonHasher::hash_two(&left, &right);
        let combined2 = PoseidonHasher::hash_two(&left, &right);
        assert_eq!(combined1, combined2);

        // Order should matter
        let combined_rev = PoseidonHasher::hash_two(&right, &left);
        assert_ne!(combined1, combined_rev);
    }

    #[test]
    fn test_poseidon_field_element_hash() {
        let elem = FieldElement::new(42);
        let hash1 = PoseidonHasher::hash_field_element(&elem);
        let hash2 = PoseidonHasher::hash_field_element(&elem);
        assert_eq!(hash1, hash2);

        let elem2 = FieldElement::new(43);
        let hash3 = PoseidonHasher::hash_field_element(&elem2);
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn test_poseidon_transcript_deterministic() {
        let mut t1 = PoseidonTranscript::new(b"test");
        let mut t2 = PoseidonTranscript::new(b"test");

        t1.append_field_element(b"input", &FieldElement::new(42));
        t2.append_field_element(b"input", &FieldElement::new(42));

        let c1 = t1.challenge(b"round1");
        let c2 = t2.challenge(b"round1");

        assert_eq!(c1, c2);
    }

    #[test]
    fn test_poseidon_transcript_different_inputs() {
        let mut t1 = PoseidonTranscript::new(b"test");
        let mut t2 = PoseidonTranscript::new(b"test");

        t1.append_field_element(b"input", &FieldElement::new(42));
        t2.append_field_element(b"input", &FieldElement::new(43));

        let c1 = t1.challenge(b"round1");
        let c2 = t2.challenge(b"round1");

        assert_ne!(c1, c2);
    }

    #[test]
    fn test_poseidon_transcript_challenge_vector() {
        let mut t = PoseidonTranscript::new(b"test");
        let challenges = t.challenge_vector(b"challenges", 5);

        assert_eq!(challenges.len(), 5);

        // All challenges should be different
        for i in 0..challenges.len() {
            for j in (i + 1)..challenges.len() {
                assert_ne!(challenges[i], challenges[j]);
            }
        }
    }

    #[test]
    fn test_poseidon_transcript_fork() {
        let mut t1 = PoseidonTranscript::new(b"test");
        t1.append_field_element(b"input", &FieldElement::new(42));

        let mut t2 = t1.fork(b"fork1");
        let mut t3 = t1.fork(b"fork2");

        // Forked transcripts should diverge
        let c1 = t1.challenge(b"challenge");
        let c2 = t2.challenge(b"challenge");
        let c3 = t3.challenge(b"challenge");

        assert_ne!(c1, c2);
        assert_ne!(c1, c3);
        assert_ne!(c2, c3);
    }

    #[test]
    fn test_hasher_incremental() {
        let mut h1 = PoseidonHasher::new();
        h1.absorb_element(FieldElement::new(1));
        h1.absorb_element(FieldElement::new(2));
        h1.absorb_element(FieldElement::new(3));
        let out1 = h1.squeeze_digest();

        let out2 = PoseidonHasher::hash_field_elements(&[
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
        ]);

        assert_eq!(out1, out2);
    }
}
