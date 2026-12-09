//! Export the seven hash jobs of amb::tests::fixed_instance_checks_original_vars_and_public_statement_id.
use evm_relation::amb::synthetic_amb_storage_witness;
use sha3::{Digest, Keccak256};
use std::fmt::Write;

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(2 * bytes.len());
    for b in bytes { write!(&mut s, "{b:02x}").unwrap(); }
    s
}

fn hash(input: &[u8]) -> [u8; 32] { Keccak256::digest(input).into() }

fn main() {
    let mut vars = [0u8; 256];
    for (i, b) in [(31, 32), (95, 1), (127, 2), (159, 9), (191, 15), (223, 192)] { vars[i] = b; }
    let word = hash(&vars);
    assert_eq!(hex(&word), "00979c1a7ccb690a5dc7bab3091818eee602f8201e7e6d87b6074df713ed32d5");
    let address = [0x11u8; 20];
    let nonce = [0u8; 32];
    let (w, checkpoint, root) = synthetic_amb_storage_witness(&address, &nonce, &word).unwrap();
    w.verify(&checkpoint, &root, &address, &nonce, &word).unwrap();
    let [account] = w.account_proof.as_slice() else { panic!("expected one account leaf") };
    let [storage] = w.storage_proof.as_slice() else { panic!("expected one storage leaf") };
    let slot_preimage = [0u8; 64]; // 32-byte zero nonce followed by slot zero.
    let slot = hash(&slot_preimage);
    let jobs: [(&str, &[u8]); 7] = [
        ("header-rlp", &w.header_rlp), ("source-amb", &address), ("nonce-slot-zero", &slot_preimage),
        ("slot", &slot), ("account-leaf", account), ("storage-leaf", storage), ("vars", &vars),
    ];
    assert_eq!(hash(account), root);
    assert_eq!(hash(&w.header_rlp), checkpoint);
    let blocks: usize = jobs.iter().map(|(_, msg)| msg.len() / 136 + 1).sum();
    assert_eq!(blocks, w.circuit_keccak_blocks(vars.len()).unwrap());
    for (name, msg) in jobs { println!("{name}\t{}\t{}", hex(msg), hex(&hash(msg))); }
}
