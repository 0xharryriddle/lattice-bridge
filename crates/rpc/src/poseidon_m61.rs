//! Poseidon hash function over Mersenne-61 field
//!
//! This implementation matches the on-chain LatticeBridgeVerifier's PoseidonM61.sol
//! for FRI Merkle proof verification.
//!
//! Parameters:
//! - Field: Mersenne-61 (p = 2^61 - 1)
//! - State width: 3 (rate=2, capacity=1)
//! - Full rounds: 8 (4 + 4)
//! - Partial rounds: 56
//! - S-box: x^5

use sha3::{Digest, Keccak256};

/// Mersenne-61 prime modulus
pub const P: u64 = 0x1FFFFFFFFFFFFFFF; // 2^61 - 1

/// Number of full rounds (half before, half after partial)
const RF_HALF: usize = 4;

/// Number of partial rounds
const RP: usize = 56;

/// Total rounds = RF_HALF * 2 + RP = 64
const TOTAL_ROUNDS: usize = 64;

/// Precomputed round constants for first 4 full rounds
const FULL_ROUND_CONSTANTS_1: [[u64; 3]; 4] = [
    [0x0243F6A8885A308D, 0x13198A2E03707344, 0x0A4093822299F31D],
    [0x082EFA98EC4E6C89, 0x0452821E638D0137, 0x1BE5466CF34E90C6],
    [0x00AC29B7C97C50DD, 0x1F84D5B5B5470917, 0x1216D5D98979FB1B],
    [0x11310BA698DFB5AC, 0x0FFD72DBD01ADFB7, 0x18E1AFED6A267E96],
];

/// Precomputed round constants for last 4 full rounds
const FULL_ROUND_CONSTANTS_2: [[u64; 3]; 4] = [
    [0x1A7C9045F12C7F99, 0x04A19947B3916CF7, 0x0801F2E2858EFC16],
    [0x036920D871574E69, 0x0458FEA3F4933D7E, 0x0D95748F728EB658],
    [0x118BCD5882154AEE, 0x1B54A41DC25A59B5, 0x1C30D5392AF26013],
    [0x05D1B023286085F0, 0x0A417918B8DB38EF, 0x0E79DCB0603A180E],
];

/// Reduce a value to the Mersenne-61 field
/// Uses double reduction to properly handle 122-bit products (matching Solidity implementation)
#[inline]
fn reduce(x: u128) -> u64 {
    // First reduction: split at bit 61
    let lo = (x & (P as u128)) as u64;
    let hi = (x >> 61) as u64;
    let sum = lo.wrapping_add(hi);

    // Second reduction: may still need another pass if sum >= 2^61
    let lo2 = sum & P;
    let hi2 = sum >> 61;
    let result = lo2 + hi2;

    // Final normalization
    if result >= P {
        result - P
    } else {
        result
    }
}

/// Compute x^5 mod P (S-box)
#[inline]
fn sbox(x: u64) -> u64 {
    let x2 = reduce((x as u128) * (x as u128));
    let x4 = reduce((x2 as u128) * (x2 as u128));
    reduce((x as u128) * (x4 as u128))
}

/// Add two field elements
#[inline]
fn add(a: u64, b: u64) -> u64 {
    let sum = a + b;
    if sum >= P {
        sum - P
    } else {
        sum
    }
}

/// MDS matrix multiplication: [[2,1,1], [1,2,1], [1,1,2]]
#[inline]
fn mds(s0: u64, s1: u64, s2: u64) -> (u64, u64, u64) {
    let t0 = add(add(add(s0, s0), s1), s2);
    let t1 = add(add(add(s0, s1), s1), s2);
    let t2 = add(add(add(s0, s1), s2), s2);
    (t0, t1, t2)
}

/// Apply a full round (S-box on all elements + MDS + constants)
fn full_round(s0: u64, s1: u64, s2: u64, c0: u64, c1: u64, c2: u64) -> (u64, u64, u64) {
    // Add round constants
    let s0 = add(s0, c0);
    let s1 = add(s1, c1);
    let s2 = add(s2, c2);

    // Apply S-box to all elements
    let s0 = sbox(s0);
    let s1 = sbox(s1);
    let s2 = sbox(s2);

    // MDS matrix
    mds(s0, s1, s2)
}

/// Apply a partial round (S-box on first element only + MDS + constant)
fn partial_round(s0: u64, s1: u64, s2: u64, c0: u64) -> (u64, u64, u64) {
    // Add round constant only to first element
    let s0 = add(s0, c0);

    // Apply S-box only to first element
    let s0 = sbox(s0);

    // MDS matrix
    mds(s0, s1, s2)
}

/// Get partial round constant (deterministically generated to match Solidity)
fn get_partial_round_constant(round: usize) -> u64 {
    let r = round - RF_HALF;

    // Replicate Solidity's keccak256 generation exactly:
    // mstore(0x00, r) stores r as 32-byte big-endian uint256
    // mstore(0x20, 0x506F736569646F6E4D363150617274) stores the hex as 32-byte right-padded uint256
    // keccak256(0x00, 0x40) hashes all 64 bytes
    // In Solidity, and(h, mask) operates on the full 256-bit value where low bits = last bytes
    let mut data = [0u8; 64];

    // r as 32-byte big-endian (right-aligned, so bytes 24-31 contain the value)
    data[24..32].copy_from_slice(&(r as u64).to_be_bytes());

    // "PoseidonM61Part" (15 bytes) stored as uint256 at offset 0x20 (right-aligned in 32-byte slot)
    // This places the 15-byte string in bytes 49..64 (indices 49-63 inclusive)
    data[49..64].copy_from_slice(b"PoseidonM61Part");

    let hash = Keccak256::digest(data);

    // In Solidity, and(h, 0x1FFFFFFFFFFFFFFF) takes the LOW 61 bits of the 256-bit hash
    // The hash bytes are big-endian, so low bits are in the LAST bytes (bytes 24-31)
    let h = u64::from_be_bytes(hash[24..32].try_into().unwrap());

    // Truncate to 61 bits and ensure < P
    let c0 = h & P;
    if c0 >= P {
        c0 - P
    } else {
        c0
    }
}

/// Hash two field elements into one (main Poseidon hash function)
/// Matches PoseidonM61.hash() in Solidity
pub fn hash(a: u64, b: u64) -> u64 {
    // Initialize state: [a, b, 0]
    let mut s0 = a & P;
    let mut s1 = b & P;
    let mut s2 = 0u64;

    // Ensure < P
    if s0 >= P {
        s0 -= P;
    }
    if s1 >= P {
        s1 -= P;
    }

    // Phase 1: First RF_HALF full rounds (0-3)
    for r in 0..RF_HALF {
        let [c0, c1, c2] = FULL_ROUND_CONSTANTS_1[r];
        (s0, s1, s2) = full_round(s0, s1, s2, c0, c1, c2);
    }

    // Phase 2: RP partial rounds (4-59)
    for r in RF_HALF..(RF_HALF + RP) {
        let c0 = get_partial_round_constant(r);
        (s0, s1, s2) = partial_round(s0, s1, s2, c0);
    }

    // Phase 3: Last RF_HALF full rounds (60-63)
    for r in 0..RF_HALF {
        let [c0, c1, c2] = FULL_ROUND_CONSTANTS_2[r];
        (s0, s1, s2) = full_round(s0, s1, s2, c0, c1, c2);
    }

    s0
}

/// Hash two bytes32 values (for Merkle tree compatibility)
/// Matches PoseidonM61.hashTwo() in Solidity
pub fn hash_two(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    // Convert bytes32 to u64 and reduce to field
    // Take the low 64 bits and reduce mod P
    let a_u256 = u256_from_bytes32(&a);
    let b_u256 = u256_from_bytes32(&b);

    let a_field = (a_u256 % (P as u128)) as u64;
    let b_field = (b_u256 % (P as u128)) as u64;

    let result = hash(a_field, b_field);

    // Return as bytes32
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&result.to_be_bytes());
    out
}

/// Convert bytes32 to u128 (takes low 128 bits)
fn u256_from_bytes32(bytes: &[u8; 32]) -> u128 {
    u128::from_be_bytes(bytes[16..32].try_into().unwrap())
}

/// Compute Merkle root from leaf and path using Poseidon hash
/// Matches _computeMerkleRoot() in LatticeBridgeVerifier.sol
pub fn compute_merkle_root(leaf: u64, index: u64, path: &[[u8; 32]], depth: usize) -> [u8; 32] {
    // Start with leaf value converted to bytes32
    let mut current = [0u8; 32];
    current[24..32].copy_from_slice(&leaf.to_be_bytes());

    for i in 0..depth.min(path.len()) {
        let sibling = path[i];

        // Use index bit to determine ordering
        // If bit is 0: current is left, sibling is right
        // If bit is 1: sibling is left, current is right
        if (index >> i) & 1 == 0 {
            current = hash_two(current, sibling);
        } else {
            current = hash_two(sibling, current);
        }
    }

    current
}

/// Build a complete Merkle tree from leaves and return root + all proofs
/// The tree stores leaf values as u64 (field elements)
pub struct MerkleTree {
    /// All nodes indexed by level (0 = leaves, depth = root)
    nodes: Vec<Vec<[u8; 32]>>,
    depth: usize,
}

impl MerkleTree {
    /// Build a Merkle tree from leaf values
    pub fn new(leaves: &[u64]) -> Self {
        let n = leaves.len().next_power_of_two();
        let depth = (n as f64).log2() as usize;

        let mut nodes = Vec::with_capacity(depth + 1);

        // Level 0: leaves (pad to power of 2)
        let mut level: Vec<[u8; 32]> = leaves
            .iter()
            .map(|&leaf| {
                let mut bytes = [0u8; 32];
                bytes[24..32].copy_from_slice(&leaf.to_be_bytes());
                bytes
            })
            .collect();

        // Pad with zeros
        while level.len() < n {
            level.push([0u8; 32]);
        }
        nodes.push(level);

        // Build tree upward
        for _ in 0..depth {
            let prev = nodes.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);

            for i in (0..prev.len()).step_by(2) {
                let left = prev[i];
                let right = prev.get(i + 1).copied().unwrap_or([0u8; 32]);
                next.push(hash_two(left, right));
            }

            nodes.push(next);
        }

        Self { nodes, depth }
    }

    /// Get the Merkle root
    pub fn root(&self) -> [u8; 32] {
        self.nodes
            .last()
            .and_then(|level| level.first().copied())
            .unwrap_or([0u8; 32])
    }

    /// Get Merkle proof (siblings) for a leaf at given index
    pub fn proof(&self, index: usize) -> Vec<[u8; 32]> {
        let mut siblings = Vec::with_capacity(self.depth);
        let mut idx = index;

        for level in 0..self.depth {
            // Sibling is at index ^ 1
            let sibling_idx = idx ^ 1;
            let sibling = self.nodes[level]
                .get(sibling_idx)
                .copied()
                .unwrap_or([0u8; 32]);
            siblings.push(sibling);

            // Move to parent index
            idx >>= 1;
        }

        siblings
    }

    /// Get tree depth
    pub fn depth(&self) -> usize {
        self.depth
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_tree_roundtrip() {
        // Create a small tree
        let leaves = vec![1u64, 2, 3, 4];
        let tree = MerkleTree::new(&leaves);

        // Verify each leaf's proof
        for (i, &leaf) in leaves.iter().enumerate() {
            let proof = tree.proof(i);
            let computed_root = compute_merkle_root(leaf, i as u64, &proof, tree.depth());
            assert_eq!(
                computed_root,
                tree.root(),
                "Proof verification failed for leaf {}",
                i
            );
        }
    }

    #[test]
    fn test_hash_basic() {
        // Test that hash produces consistent results
        let h1 = hash(1, 2);
        let h2 = hash(1, 2);
        assert_eq!(h1, h2);

        // Hash is non-trivial
        assert_ne!(hash(1, 2), hash(2, 1));
    }
}

#[test]
fn test_poseidon_hash_values() {
    // Test specific values that can be compared against Solidity
    let h1 = hash(0, 0);
    println!("hash(0, 0) = 0x{:016x} = {}", h1, h1);

    let h2 = hash(1, 0);
    println!("hash(1, 0) = 0x{:016x} = {}", h2, h2);

    let h3 = hash(1, 2);
    println!("hash(1, 2) = 0x{:016x} = {}", h3, h3);

    // Test hash_two for Merkle tree
    let a = [0u8; 32];
    let mut b = [0u8; 32];
    b[31] = 1; // bytes32(uint256(1))

    let h4 = hash_two(a, b);
    println!("hash_two(0, 1) = 0x{}", hex::encode(h4));

    // A simple leaf value
    let leaf = 42u64;
    let mut leaf_bytes = [0u8; 32];
    leaf_bytes[24..32].copy_from_slice(&leaf.to_be_bytes());
    println!("leaf bytes32(42) = 0x{}", hex::encode(leaf_bytes));

    let h5 = hash_two(leaf_bytes, [0u8; 32]);
    println!("hash_two(42, 0) = 0x{}", hex::encode(h5));
}

#[test]
fn test_partial_round_constant_values() {
    let r = 0usize; // round 4 - 4 = 0

    let mut data = [0u8; 64];

    // r as 32-byte big-endian (right-aligned, so bytes 24-31 contain the value)
    data[24..32].copy_from_slice(&(r as u64).to_be_bytes());

    // "PoseidonM61Part" (15 bytes) stored as uint256 at offset 0x20 (right-aligned in 32-byte slot)
    data[49..64].copy_from_slice(b"PoseidonM61Part");

    println!("Keccak input (hex): 0x{}", hex::encode(data));

    let hash_result = Keccak256::digest(data);
    println!("Keccak hash: 0x{}", hex::encode(hash_result));

    // Use last 8 bytes (bytes 24-31) to match Solidity's and(h, 0x1FFFFFFFFFFFFFFF)
    let h = u64::from_be_bytes(hash_result[24..32].try_into().unwrap());
    let c0 = h & P;
    let c0 = if c0 >= P { c0 - P } else { c0 };

    println!("Partial round constant (r=0) = 0x{:016x}", c0);

    // Solidity output: 0x3a449321ea78af8 = 0x03a449321ea78af8
    assert_eq!(
        c0, 0x03a449321ea78af8_u64,
        "Partial round constant mismatch"
    );
}
