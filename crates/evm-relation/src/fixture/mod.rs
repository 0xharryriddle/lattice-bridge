//! Deterministic fixture generator for EVM bridge relation tests.
//!
//! Synthetic, publicly reconstructible fixtures. `basic` proves component-level
//! inclusion at a packed state-trie key; its linked execution headers are not
//! beacon consensus evidence. The manifest identifies the variant, seed and depth.
use crate::exit::{ExitProof, ExitType, ExitWitness};
use crate::token::{TokenStandard, TokenTransfer, TokenWitness};

use crate::finality::FINALITY_HEADER_COUNT;
use crate::ir::{BridgeWitness, FinalityWitness, KeccakWitness, MptWitness, RlpWitness};
use crate::mpt::{self, MptProof};
use crate::rlp::{self, HeaderFields};
use sha3::{Digest, Keccak256};
use std::path::PathBuf;

use devirgo::FieldElement;
use serde::{Deserialize, Serialize};

use rand::{RngCore, SeedableRng};

/// The fixture format pins ChaCha8 and a 64-bit seed.
pub type DeterministicRng = rand_chacha::ChaCha8Rng;

/// Create a new `DeterministicRng` from a `u64` seed.
pub fn seeded_rng(seed: u64) -> DeterministicRng {
    DeterministicRng::seed_from_u64(seed)
}

const TOKEN_KEY: &[u8] = b"token_balance_slot";
const EXIT_KEY: &[u8] = b"exit_nonce";

/// Reconstructible scenario and trie shape; no external chain access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeFixture {
    /// RNG seed — all randomness derives from this u64.
    pub seed: u64,
    /// Scenario tag, e.g. `basic` or `keccak`.
    pub variant: String,
    /// MPT Merkle path depth (number of account proof nodes).
    pub depth: usize,
}

impl BridgeFixture {
    /// Checked entry point for public single-trie evidence runners and manifests.
    pub fn basic_witness(&self) -> Result<BridgeWitness, crate::ir::BridgeRelationError> {
        if self.variant != "basic" { return Err(crate::ir::BridgeRelationError::ShapeError("expected the basic fixture variant".into())); }
        self.witness()
    }

    fn witness(&self) -> Result<BridgeWitness, crate::ir::BridgeRelationError> {
        let max_depth = match self.variant.as_str() {
            "basic" => Some(65),
            "token" => Some(TOKEN_KEY.len() * 2 + 1),
            "exit" => Some(EXIT_KEY.len() * 2 + 1),
            "keccak" | "finality_only" => None,
            _ => return Err(crate::ir::BridgeRelationError::ShapeError("unknown fixture variant".into())),
        };
        if max_depth.is_some_and(|max| !(1..=max).contains(&self.depth)) {
            return Err(crate::ir::BridgeRelationError::ShapeError("depth exceeds the fixture's packed key path or is zero".into()));
        }
        Ok(generate_bridge_witness(&self.variant, self.seed, self.depth))
    }
}

/// Generate a random L2→L1 message payload (variable length ≤ 256 B).
pub fn random_message(rng: &mut DeterministicRng, max_len: usize) -> Vec<u8> {
    let len = (rng.next_u64() as usize) % (max_len + 1);
    let mut msg = vec![0u8; len];
    rng.fill_bytes(&mut msg);
    msg
}

/// A synthetic execution header with a canonical RLP representation, not a chain checkpoint.
fn header(rng: &mut DeterministicRng) -> HeaderFields {
    let empty_trie = Keccak256::digest([0x80]).into();
    let mut h = HeaderFields {
        ommers_hash: Keccak256::digest([0xc0]).into(),
        state_root: empty_trie, transactions_root: empty_trie, receipts_root: empty_trie,
        number: (rng.next_u32() as u64).to_be_bytes(), gas_limit: 30_000_000u64.to_be_bytes(),
        timestamp: (rng.next_u32() as u64).to_be_bytes(), base_fee_per_gas: Some(1),
        ..HeaderFields::default()
    };
    rng.fill_bytes(&mut h.parent_hash);
    rng.fill_bytes(&mut h.beneficiary);
    h
}

pub fn random_block_rlp(rng: &mut DeterministicRng) -> Vec<u8> {
    rlp::encode_header(&header(rng)).expect("fixture header uses the London field layout")
}

fn header_context(mut h: HeaderFields) -> FinalityWitness {
    let mut headers = Vec::with_capacity(FINALITY_HEADER_COUNT);
    for _ in 0..FINALITY_HEADER_COUNT {
        let encoded = rlp::encode_header(&h).expect("fixture header uses the London field layout");
        h.parent_hash = Keccak256::digest(&encoded).into();
        h.number = (u64::from_be_bytes(h.number) + 1).to_be_bytes();
        h.timestamp = (u64::from_be_bytes(h.timestamp) + 12).to_be_bytes();
        headers.push(encoded);
    }
    FinalityWitness { headers, ttd: 0, claim_finalized: false }
}

fn leaf(path: &[u8], value: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    rlp::put_bytes(&mut payload, &mpt::compact(path, true));
    rlp::put_bytes(&mut payload, value);
    rlp::list(&payload)
}

fn put_child(payload: &mut Vec<u8>, node: &[u8]) {
    if node.len() < 32 { payload.extend_from_slice(node); } else { rlp::put_bytes(payload, &Keccak256::digest(node)); }
}

/// Construct an actual trie: each branch has a second, distinct leaf. Short children
/// are embedded as RLP lists and are not duplicated in the proof's hash preimages.
/// `depth` counts traversed nodes, including the leaf.
pub fn random_mpt_proof(rng: &mut DeterministicRng, key: &[u8], value: &[u8], depth: usize) -> (Vec<u8>, MptProof) {
    let path = mpt::nibbles(key);
    assert!((1..=path.len() + 1).contains(&depth) && !value.is_empty(), "invalid deterministic trie fixture parameters");
    let mut current = leaf(&path[depth - 1..], value);
    let mut nodes = Vec::with_capacity(depth);
    for level in (0..depth - 1).rev() {
        let slot = path[level];
        let other = (slot + 1 + (rng.next_u32() % 15) as u8) % 16;
        let sibling = leaf(&path[level + 1..], value);
        let mut payload = Vec::new();
        for i in 0..16 {
            if i == slot { put_child(&mut payload, &current); }
            else if i == other { put_child(&mut payload, &sibling); }
            else { payload.push(0x80); }
        }
        payload.push(0x80);
        if current.len() >= 32 { nodes.push(current); }
        current = rlp::list(&payload);
    }
    let root = Keccak256::digest(&current).to_vec();
    nodes.push(current);
    nodes.reverse();
    (root, MptProof { account_proof: nodes, storage_proofs: vec![] })
}

/// Generate a complete `BridgeWitness` for a chosen scenario.
///
/// # Panics
/// Unknown scenarios, zero trie depth and depths exceeding the scenario key are
/// programmer errors. Manifest and benchmark consumers should use `basic_witness`.
pub fn generate_bridge_witness(scenario: &str, seed: u64, depth: usize) -> BridgeWitness {
    let mut rng = seeded_rng(seed);
    match scenario {
        "basic" => {
            let mut address = [0; 20];
            rng.fill_bytes(&mut address);
            let key = Keccak256::digest(address).to_vec();
            // Ethereum account value: [nonce, balance, storageRoot, codeHash].
            let mut account = Vec::new();
            rlp::put_uint(&mut account, rng.next_u32().into());
            rlp::put_uint(&mut account, rng.next_u64());
            rlp::put_bytes(&mut account, &Keccak256::digest([0x80]));
            rlp::put_bytes(&mut account, &Keccak256::digest([]));
            let value = rlp::list(&account);
            let (root, proof) = random_mpt_proof(&mut rng, &key, &value, depth);
            let mut fields = header(&mut rng);
            fields.state_root.copy_from_slice(&root);
            let finality = header_context(fields.clone());
            BridgeWitness::Composite {
                rlp: RlpWitness { encoded: finality.headers[0].clone(), fields },
                keccak: KeccakWitness::from_message(&value),
                mpt: MptWitness { proof, key, value, root },
                finality,
            }
        }
        "keccak" => BridgeWitness::Keccak(KeccakWitness::from_message(b"keccak test vector")),
        "finality_only" => BridgeWitness::Finality(header_context(header(&mut rng))),
        "token" => {
            // Token transfer scenario: ERC‑20 style
            let mut header_fields = header(&mut rng);
            // Dummy transfer parameters
            let transfer = TokenTransfer {
                standard: TokenStandard::Erc20,
                from: vec![0x11; 20],
                to: vec![0x22; 20],
                amount: FieldElement::new(1_000_000u64),
                event_topics: vec![[0u8; 32]],
                log_data: b"Transfer".to_vec(),
            };
            // Construct an MPT proof for a dummy storage slot
            let key = TOKEN_KEY;
            let value = (1_000_000u64).to_be_bytes();
            let mut value32 = vec![0u8; 32];
            value32[24..].copy_from_slice(&value); // simple big-endian at end
            let (state_root, mpt_proof) = random_mpt_proof(&mut rng, key, &value32, depth);
            header_fields.state_root.copy_from_slice(&state_root);
            let finality = header_context(header_fields.clone());
            let block_rlp = finality.headers[0].clone();
            let message_bytes = b"token transfer calldata".to_vec();
            let message_hash = Keccak256::digest(&message_bytes).into();
            BridgeWitness::Token(TokenWitness {
                transfer,
                block_rlp,
                header_fields,
                mpt_proof,
                trie_key: key.to_vec(),
                storage_value: value32,
                state_root: {
                    let mut root = [0u8; 32];
                    root.copy_from_slice(&state_root);
                    root
                },
                message_bytes,
                message_hash,
                finality,
            })
        }
        "exit" => {
            // Exit/claim scenario from L2 to L1
            let mut header_fields = header(&mut rng);
            let proof = ExitProof {
                exit_type: ExitType::Lock,
                l2_block_hash: [0xaa; 32],
                log_index: 123,
                recipient: vec![0x33; 20],
                amount: b"1000".to_vec(),
            };
            // MPT proof for state root (account proof) — not a specific storage slot but a root proof
            let key = EXIT_KEY;
            let value = b"1000";
            let mut value32 = vec![0u8; 32];
            value32[28..].copy_from_slice(value);
            let (state_root, mpt_proof) = random_mpt_proof(&mut rng, key, &value32, depth);
            header_fields.state_root.copy_from_slice(&state_root);
            let finality = header_context(header_fields.clone());
            let block_rlp = finality.headers[0].clone();
            let message_bytes = b"exit claim message".to_vec();
            let message_hash = Keccak256::digest(&message_bytes).into();
            BridgeWitness::Exit(ExitWitness {
                proof,
                block_rlp,
                header_fields,
                mpt_proof,
                trie_key: key.to_vec(),
                storage_value: value32,
                state_root: {
                    let mut root = [0u8; 32];
                    root.copy_from_slice(&state_root);
                    root
                },
                message_bytes,
                message_hash,
                finality,
            })
        }
        _ => panic!("unknown scenario: {}", scenario),
    }
}

/// Persist a deterministic, depth-qualified manifest without overwriting existing evidence.
pub fn write_fixture(
    scenario: &str,
    seed: u64,
    depth: usize,
    out_dir: &std::path::Path,
) -> Result<PathBuf, std::io::Error> {
    use std::io::{BufWriter, Error, ErrorKind, Write};
    #[derive(Serialize)]
    struct Manifest { #[serde(flatten)] fixture: BridgeFixture, witness: BridgeWitness }
    let fixture = BridgeFixture { seed, variant: scenario.to_owned(), depth };
    let witness = fixture.witness().map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    let path = out_dir.join(format!("{scenario}-{seed}-d{depth}.json"));
    let mut writer = BufWriter::new(std::fs::File::create_new(&path)?);
    serde_json::to_writer_pretty(&mut writer, &Manifest { fixture, witness })?;
    writer.flush()?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keccak::bits;

    #[test]
    fn d6_d8_are_exact_inclusions_under_the_encoded_header() {
        for depth in [6, 8] {
            let BridgeWitness::Composite { rlp, mpt, keccak, finality } =
                generate_bridge_witness("basic", 42, depth) else { unreachable!() };
            assert_eq!(mpt.proof.account_proof.len(), depth);
            assert!(mpt.proof.account_proof.iter().all(|node| !node.is_empty()));
            let root = crate::rlp::decode_header(&rlp.encoded).unwrap().state_root;
            assert_eq!(mpt.root, root);
            mpt.proof.verify_inclusion(&root, &mpt.key, &mpt.value).unwrap();
            assert_eq!(bits::recompose_bytes(&keccak.message_bits), mpt.value);
            assert_eq!(finality.headers[0], rlp.encoded);
            assert!(!finality.claim_finalized);
            let mut key = mpt.key.clone();
            *key.last_mut().unwrap() ^= 1;
            assert!(mpt.proof.verify_inclusion(&root, &key, &mpt.value).is_err());
            let mut value = mpt.value.clone();
            value[0] ^= 1;
            assert!(mpt.proof.verify_inclusion(&root, &mpt.key, &value).is_err());
        }
    }

    #[test]
    fn test_generate_basic_fixture_deterministic() {
        let root = |depth| {
            let BridgeWitness::Composite { mpt, .. } = generate_bridge_witness("basic", 12345, depth) else { unreachable!() };
            mpt.root
        };
        assert_eq!(root(6), root(6));
        assert_ne!(root(6), root(8));
    }
}
