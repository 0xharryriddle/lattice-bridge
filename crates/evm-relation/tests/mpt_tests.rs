//! Independently encoded Ethereum path vectors, including hash and inline children.

use evm_relation::mpt::{verify_mpt_trace, MptProof};
use sha3::{Digest, Keccak256};

fn hash(bytes: &[u8]) -> [u8; 32] { Keccak256::digest(bytes).into() }

// A 32-byte value does not turn an HP leaf into an extension. Its sibling is
// an embedded leaf, encoded as a nested list rather than a byte string.
fn trie() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut leaf = vec![0xe2, 0x35, 0xa0]; // odd terminal suffix 5
    leaf.extend([0x88; 32]);
    let mut branch = vec![0xf3]; // 12 empties + 33 + 3 + 2 empties + empty value
    branch.extend([0x80; 12]);
    branch.push(0xa0);
    branch.extend(hash(&leaf));
    branch.extend([0xc2, 0x20, 0x01, 0x80, 0x80, 0x80]);
    let mut ext = vec![0xe2, 0x11, 0xa0]; // odd extension prefix 1
    ext.extend(hash(&branch));
    (ext, branch, leaf)
}

#[test]
fn hash_and_inline_children_consume_exact_compact_paths() {
    let (ext, branch, leaf) = trie();
    let root = hex::encode(hash(&ext));
    let path = [hex::encode(&ext), hex::encode(&branch), hex::encode(&leaf)];
    let trace = verify_mpt_trace(&root, "1c5", &path).unwrap();
    assert_eq!((trace.extension_count, trace.branch_count, trace.leaf_count), (1, 1, 1));
    let inline = verify_mpt_trace(&root, "1d", &path[..2]).unwrap();
    assert_eq!((inline.depth, inline.keccak_inputs.len()), (3, 2));
    for wrong in ["1", "1c", "1c4", "1c50", "2c5"] { assert!(verify_mpt_trace(&root, wrong, &path).is_err()); }
    assert!(verify_mpt_trace(&root, "1d", &path).is_err());
    assert!(verify_mpt_trace(&root, "1c5", &path[..2]).is_err());
}

#[test]
fn inclusion_binds_root_child_preimage_and_expected_value() {
    let (_, branch, leaf) = trie();
    let root = hash(&branch);
    let mut proof = MptProof { account_proof: vec![branch, leaf], storage_proofs: vec![] };
    proof.verify_inclusion(&root, &[0xc5], &[0x88; 32]).unwrap();
    assert!(proof.verify_inclusion(&[0; 32], &[0xc5], &[0x88; 32]).is_err());
    assert!(proof.verify_inclusion(&root, &[0xc5], &[0x89; 32]).is_err());
    proof.account_proof[1][3] ^= 1;
    assert!(proof.verify_inclusion(&root, &[0xc5], &[0x88; 32]).is_err());
}

#[test]
fn malformed_hp_and_noncanonical_child_encodings_are_rejected() {
    for node in [&[0xc2, 0x21, 1][..], &[0xc2, 0x40, 1], &[0xc2, 0x80, 1], &[0xc3, 0x81, 0x20, 1]] {
        assert!(verify_mpt_trace(&hex::encode(hash(node)), "", &[hex::encode(node)]).is_err());
    }
}
