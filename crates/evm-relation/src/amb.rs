//! Fixed public source inclusion for the AMB `messages[nonce]` mapping at slot zero.
//! The caller selects the finalized execution hash, state root and contract address.
//! RLP shape and trie routing are checked in public preprocessing, not in a private-witness proof.

use crate::{BridgeRelationError, mpt, rlp};
use devirgo::{FieldElement, LayeredCircuit};
use serde::{Deserialize, Deserializer, Serialize, de};
use sha3::{Digest, Keccak256};
use std::{fmt, marker::PhantomData, ops::Range};

/// Raw bytes, not JSON or other transport overhead. Known execution headers fit in 1 KiB.
pub const MAX_AMB_HEADER_BYTES: usize = 1024;
/// RLP list of nonce (uint64), balance (uint256), storageRoot and codeHash.
pub const MAX_AMB_ACCOUNT_BYTES: usize = 110;
/// A 64-nibble key consumes at least one nibble per nonterminal node.
pub const MAX_AMB_TRIE_NODES: usize = 65;
/// A full branch has 16 encoded digests, an empty value and a 3-byte list prefix.
pub const MAX_AMB_NODE_BYTES: usize = 16 * 33 + 1 + 3;
pub const MAX_AMB_WITNESS_BYTES: usize =
    MAX_AMB_HEADER_BYTES + MAX_AMB_ACCOUNT_BYTES + 2 * MAX_AMB_TRIE_NODES * MAX_AMB_NODE_BYTES;
/// Research circuit admission; native inclusion supports the full bounded paths above.
pub const MAX_AMB_CIRCUIT_BLOCKS: usize = 16;

/// Nodes are the root followed by the selected hashed children in traversal order.
/// Embedded nodes occur only in their parent's RLP. Nothing here selects a checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmbStorageWitness {
    #[serde(deserialize_with = "bounded::<_, _, MAX_AMB_HEADER_BYTES>")]
    pub header_rlp: Vec<u8>,
    #[serde(deserialize_with = "bounded::<_, _, MAX_AMB_ACCOUNT_BYTES>")]
    pub account_rlp: Vec<u8>,
    #[serde(deserialize_with = "proof_nodes")]
    pub account_proof: Vec<Vec<u8>>,
    #[serde(deserialize_with = "proof_nodes")]
    pub storage_proof: Vec<Vec<u8>>,
}

// Bound both self-describing sequences and formats that advertise a length up front.
fn bounded<'de, D: Deserializer<'de>, T: Deserialize<'de>, const N: usize>(d: D) -> Result<Vec<T>, D::Error> {
    struct Limited<T, const N: usize>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> de::Visitor<'de> for Limited<T, N> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "at most {N} entries") }
        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let hint = seq.size_hint().unwrap_or(0);
            if hint > N { return Err(de::Error::invalid_length(hint, &self)); }
            let mut v = Vec::with_capacity(hint);
            while let Some(x) = seq.next_element()? {
                if v.len() == N { return Err(de::Error::invalid_length(N + 1, &self)); }
                v.push(x);
            }
            Ok(v)
        }
    }
    d.deserialize_seq(Limited::<T, N>(PhantomData))
}

fn proof_nodes<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct Node(#[serde(deserialize_with = "bounded::<_, _, MAX_AMB_NODE_BYTES>")] Vec<u8>);
    Ok(bounded::<_, Node, MAX_AMB_TRIE_NODES>(d)?.into_iter().map(|n| n.0).collect())
}

fn invalid(reason: &'static str) -> BridgeRelationError { BridgeRelationError::ShapeError(reason.into()) }

pub(crate) fn mapping_preimage(nonce: &[u8; 32]) -> [u8; 64] {
    let mut preimage = [0; 64];
    preimage[..32].copy_from_slice(nonce);
    preimage
}

fn uint_bytes(word: &[u8; 32]) -> &[u8] {
    &word[word.iter().position(|&b| b != 0).unwrap_or(word.len())..]
}

fn encoded_storage_word(word: &[u8; 32]) -> Result<Vec<u8>, BridgeRelationError> {
    let payload = uint_bytes(word);
    // Ethereum deletes zero-valued slots. Non-inclusion is not evidence of a sent message.
    if payload.is_empty() { return Err(invalid("zero storage word has no Ethereum inclusion leaf")); }
    let mut value = Vec::with_capacity(1 + payload.len());
    rlp::put_bytes(&mut value, payload);
    Ok(value)
}

fn account_root_range(bytes: &[u8]) -> Result<Range<usize>, BridgeRelationError> {
    let fields = rlp::list_items(bytes)?;
    let [nonce, balance, root, code] = fields.as_slice() else { return Err(invalid("expected four account fields")); };
    let uint = |f: &rlp::Item, max: usize| {
        let b = &bytes[f.payload.clone()];
        b.len() <= max && b.first() != Some(&0)
    };
    if fields.iter().any(|f| f.list) || root.payload.len() != 32 || code.payload.len() != 32
        || !uint(nonce, 8) || !uint(balance, 32)
    { return Err(invalid("noncanonical Ethereum account fields")); }
    Ok(root.payload.clone())
}

/// Authenticated byte offsets for the fixed circuit; never deserialized from the prover.
pub(crate) struct AmbPaths {
    pub header_root: Range<usize>,
    pub account_root: Range<usize>,
    pub account: mpt::PathLayout,
    pub storage: mpt::PathLayout,
    pub account_key: [u8; 32],
    pub slot: [u8; 32],
    pub storage_key: [u8; 32],
    pub integer_len: usize,
}

impl AmbStorageWitness {
    fn check_sizes(&self) -> Result<(), BridgeRelationError> {
        if self.header_rlp.len() > MAX_AMB_HEADER_BYTES || self.account_rlp.len() > MAX_AMB_ACCOUNT_BYTES {
            return Err(invalid("AMB header or account exceeds byte limit"));
        }
        for nodes in [&self.account_proof, &self.storage_proof] {
            if !(1..=MAX_AMB_TRIE_NODES).contains(&nodes.len())
                || nodes.iter().any(|n| n.is_empty() || n.len() > MAX_AMB_NODE_BYTES)
            { return Err(invalid("AMB trie node count or size outside limits")); }
        }
        Ok(())
    }

    /// Count actual padded Keccak-f permutations and reject oversized shapes before building any gates.
    pub fn circuit_keccak_blocks(&self, message_len: usize) -> Result<usize, BridgeRelationError> {
        self.keccak_blocks(message_len, MAX_AMB_CIRCUIT_BLOCKS)
    }

    fn keccak_blocks(&self, message_len: usize, max_blocks: usize) -> Result<usize, BridgeRelationError> {
        self.check_sizes()?;
        let blocks = |len: usize| len / (crate::keccak::KECCAK_RATE / 8) + 1;
        let tries: usize = self.account_proof.iter().chain(&self.storage_proof).map(|n| blocks(n.len())).sum();
        let count = blocks(self.header_rlp.len()) + blocks(message_len) + 3 + tries;
        if count > max_blocks { return Err(invalid("AMB circuit exceeds Keccak block budget")); }
        Ok(count)
    }

    fn authenticate(&self, header_hash: &[u8; 32], state_root: &[u8; 32], source_amb: &[u8; 20],
        nonce: &[u8; 32], message_hash: &[u8; 32]) -> Result<AmbPaths, BridgeRelationError>
    {
        self.check_sizes()?;
        if Keccak256::digest(&self.header_rlp)[..] != header_hash[..] { return Err(invalid("execution header hash mismatch")); }
        let header_root = rlp::execution_header_items(&self.header_rlp)?[3].payload.clone();
        if self.header_rlp[header_root.clone()] != state_root[..] { return Err(invalid("execution state root mismatch")); }
        let account_key = Keccak256::digest(source_amb).into();
        let account = mpt::checked_secure_path(&self.account_proof, state_root, &account_key)?;
        if self.account_proof[account.value.node][account.value.bytes.clone()] != self.account_rlp[..] {
            return Err(invalid("account proof does not contain the supplied account RLP"));
        }
        let account_root = account_root_range(&self.account_rlp)?;
        let storage_root = self.account_rlp[account_root.clone()].try_into().map_err(|_| invalid("invalid account storage root"))?;
        let slot: [u8; 32] = Keccak256::digest(mapping_preimage(nonce)).into();
        let storage_key = Keccak256::digest(slot).into();
        let storage = mpt::checked_secure_path(&self.storage_proof, storage_root, &storage_key)?;
        if self.storage_proof[storage.value.node][storage.value.bytes.clone()] != encoded_storage_word(message_hash)? {
            return Err(invalid("storage proof does not contain the canonical RLP of the message hash"));
        }
        Ok(AmbPaths { header_root, account_root, account, storage, account_key, slot, storage_key,
            integer_len: uint_bytes(message_hash).len() })
    }

    /// Authenticate the account and exact slot-zero mapping value against the caller's checkpoint.
    pub fn verify(&self, header_hash: &[u8; 32], state_root: &[u8; 32], source_amb: &[u8; 20],
        nonce: &[u8; 32], message_hash: &[u8; 32]) -> Result<(), BridgeRelationError>
    {
        self.authenticate(header_hash, state_root, source_amb, nonce, message_hash).map(drop)
    }

    /// Build the verifier's fixed public circuit and its complete, ordered layer-zero assignment.
    /// The caller checks the ABI/nonce and derives `statement_id` independently, compares this
    /// circuit and assignment against the proof, and requires every circuit output to be zero.
    pub fn circuit_with_inputs(&self, header_hash: &[u8; 32], state_root: &[u8; 32], source_amb: &[u8; 20],
        nonce: &[u8; 32], message_bytes: &[u8], statement_id: &[u8; 64])
        -> Result<(LayeredCircuit, Vec<FieldElement>), BridgeRelationError>
    {
        self.circuit_with_input_limit(header_hash, state_root, source_amb, nonce, message_bytes, statement_id, usize::MAX)
    }

    /// Authenticate the public source and refuse an inadmissible input width before materializing gate layers.
    pub fn circuit_with_input_limit(&self, header_hash: &[u8; 32], state_root: &[u8; 32], source_amb: &[u8; 20],
        nonce: &[u8; 32], message_bytes: &[u8], statement_id: &[u8; 64], max_input_wires: usize)
        -> Result<(LayeredCircuit, Vec<FieldElement>), BridgeRelationError>
    {
        self.circuit_keccak_blocks(message_bytes.len())?;
        let digest = Keccak256::digest(message_bytes).into();
        let paths = self.authenticate(header_hash, state_root, source_amb, nonce, &digest)?;
        paths.circuit(self, header_hash, state_root, source_amb, nonce, message_bytes, &digest, statement_id, max_input_wires)
    }

    /// Research measurements only: the same authenticated circuit under a caller-chosen Keccak block cap.
    /// The strict envelope keeps [`MAX_AMB_CIRCUIT_BLOCKS`] through [`Self::circuit_with_input_limit`].
    pub fn research_circuit_with_inputs(&self, header_hash: &[u8; 32], state_root: &[u8; 32], source_amb: &[u8; 20],
        nonce: &[u8; 32], message_bytes: &[u8], statement_id: &[u8; 64], max_blocks: usize)
        -> Result<(LayeredCircuit, Vec<FieldElement>), BridgeRelationError>
    {
        self.keccak_blocks(message_bytes.len(), max_blocks)?;
        let digest = Keccak256::digest(message_bytes).into();
        let paths = self.authenticate(header_hash, state_root, source_amb, nonce, &digest)?;
        paths.circuit(self, header_hash, state_root, source_amb, nonce, message_bytes, &digest, statement_id, usize::MAX)
    }
}

/// Construct a public one-account, one-slot fixture, returning `(witness, header_hash, state_root)`.
/// Only tests provision the returned roots as a checkpoint; this does not establish chain finality.
pub fn synthetic_amb_storage_witness(source_amb: &[u8; 20], nonce: &[u8; 32], message_hash: &[u8; 32])
    -> Result<(AmbStorageWitness, [u8; 32], [u8; 32]), BridgeRelationError>
{
    fn leaf(key: &[u8], value: &[u8]) -> Vec<u8> {
        let mut path = [0x20; 33]; // even-length terminal path followed by the 32-byte secure key
        path[1..].copy_from_slice(key);
        let mut payload = Vec::new();
        rlp::put_bytes(&mut payload, &path);
        rlp::put_bytes(&mut payload, value);
        rlp::list(&payload)
    }
    let key = Keccak256::digest(Keccak256::digest(mapping_preimage(nonce)));
    let storage = leaf(&key, &encoded_storage_word(message_hash)?);
    let mut fields = vec![1, 0x80]; // account nonce one, balance zero
    rlp::put_bytes(&mut fields, &Keccak256::digest(&storage));
    rlp::put_bytes(&mut fields, &Keccak256::digest([0x00])); // synthetic STOP bytecode
    let account_rlp = rlp::list(&fields);
    let account = leaf(&Keccak256::digest(source_amb), &account_rlp);
    let state_root = Keccak256::digest(&account).into();
    let (header_rlp, header_hash) = synthetic_header(state_root)?;
    Ok((AmbStorageWitness { header_rlp, account_rlp, account_proof: vec![account], storage_proof: vec![storage] },
        header_hash, state_root))
}

fn synthetic_header(state_root: [u8; 32]) -> Result<(Vec<u8>, [u8; 32]), BridgeRelationError> {
    let empty_trie = Keccak256::digest([0x80]).into();
    let header_rlp = rlp::encode_header(&rlp::HeaderFields {
        state_root, ommers_hash: Keccak256::digest([0xc0]).into(), transactions_root: empty_trie,
        receipts_root: empty_trie, gas_limit: 30_000_000u64.to_be_bytes(), ..Default::default()
    })?;
    let header_hash = Keccak256::digest(&header_rlp).into();
    Ok((header_rlp, header_hash))
}

/// Research fixture: the account and storage paths each traverse `depth` nodes, leaf included.
/// Branches carry the selected child and one hashed sibling leaf ([`crate::fixture::random_mpt_proof`]),
/// so every node fits one Keccak block; full 16-child Ethereum branches are larger.
pub fn synthetic_amb_storage_witness_at_depth(source_amb: &[u8; 20], nonce: &[u8; 32], message_hash: &[u8; 32],
    depth: usize, seed: u64) -> Result<(AmbStorageWitness, [u8; 32], [u8; 32]), BridgeRelationError>
{
    let mut rng = crate::fixture::seeded_rng(seed);
    let storage_key = Keccak256::digest(Keccak256::digest(mapping_preimage(nonce)));
    let (storage_root, storage) =
        crate::fixture::random_mpt_proof(&mut rng, &storage_key, &encoded_storage_word(message_hash)?, depth);
    let mut fields = vec![1, 0x80]; // account nonce one, balance zero
    rlp::put_bytes(&mut fields, &storage_root);
    rlp::put_bytes(&mut fields, &Keccak256::digest([0x00])); // synthetic STOP bytecode
    let account_rlp = rlp::list(&fields);
    let (root, account) = crate::fixture::random_mpt_proof(&mut rng, &Keccak256::digest(source_amb), &account_rlp, depth);
    let state_root = root.try_into().map_err(|_| invalid("trie root is not 32 bytes"))?;
    let (header_rlp, header_hash) = synthetic_header(state_root)?;
    Ok((AmbStorageWitness { header_rlp, account_rlp, account_proof: account.account_proof,
        storage_proof: storage.account_proof }, header_hash, state_root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use devirgo::FieldElement;

    const AMB: [u8; 20] = [0x11; 20];
    const NONCE: [u8; 32] = [0; 32];

    #[test]
    fn single_leaf_paths_authenticate_canonical_storage_integers() {
        let fixture = |word: &[u8; 32]| synthetic_amb_storage_witness(&AMB, &NONCE, word).unwrap();
        for (integer, encoded) in [
            (vec![0x7f], vec![0x7f]),
            (vec![0x80], vec![0x81, 0x80]),
            (vec![1, 0x23], vec![0x82, 1, 0x23]),
            (vec![0xee; 32], [&[0xa0][..], &[0xee; 32]].concat()),
        ] {
            let mut word = [0; 32];
            word[32 - integer.len()..].copy_from_slice(&integer);
            let (w, header, root) = fixture(&word);
            w.verify(&header, &root, &AMB, &NONCE, &word).unwrap();
            let leaf = &w.storage_proof[0];
            let fields = rlp::list_items(leaf).unwrap();
            assert_eq!(leaf[fields[1].payload.clone()], encoded);
            // Independently generated with `cast keccak` for nonce zero and 0x11..11.
            assert_eq!(hex::encode(&leaf[fields[0].payload.clone()]),
                "20f0df3dcda05b4fbd9c655cde3d5ceb211e019e72ec816e127a59e7195f2cd7f5");
            let account = &w.account_proof[0];
            assert_eq!(hex::encode(&account[rlp::list_items(account).unwrap()[0].payload.clone()]),
                "20e2c07404b8c1df4c46226425cac68c28d27a766bbddce62309f36724839b22c0");
            assert!(w.verify(&header, &root, &AMB, &NONCE, &[0x33; 32]).is_err());
            assert!(w.verify(&header, &root, &AMB, &[1; 32], &word).is_err());
            assert!(w.verify(&header, &root, &[0x22; 20], &NONCE, &word).is_err());
            assert!(w.verify(&[0; 32], &root, &AMB, &NONCE, &word).is_err());
            assert!(w.verify(&header, &[0; 32], &AMB, &NONCE, &word).is_err());
        }
    }

    #[test]
    fn authenticates_exact_account_and_consumes_both_paths() {
        let word = [0xee; 32];
        let (mut w, header, root) = synthetic_amb_storage_witness(&AMB, &NONCE, &word).unwrap();
        let refs = |w: &AmbStorageWitness| w.verify(&header, &root, &AMB, &NONCE, &word);
        let mut extra = w.storage_proof[0].clone();
        w.storage_proof.push(extra);
        assert!(refs(&w).is_err());
        extra = w.storage_proof.pop().unwrap();
        w.account_proof.push(extra);
        assert!(refs(&w).is_err());
        w.account_proof.pop();
        let original = w.account_rlp.clone();
        *w.account_rlp.last_mut().unwrap() ^= 1;
        assert!(refs(&w).is_err());
        w.account_rlp = original;
        *w.storage_proof[0].last_mut().unwrap() ^= 1;
        assert!(refs(&w).is_err());
    }

    #[test]
    fn authenticated_nodes_do_not_make_malformed_account_or_storage_rlp_valid() {
        let mut word = [0; 32];
        word[30..].copy_from_slice(&[1, 0x23]);
        let check = |storage: &[u8], account_prefix: &[u8], account_suffix: &[u8]| {
            let mut rng = crate::fixture::seeded_rng(7);
            let key = hex::decode("f0df3dcda05b4fbd9c655cde3d5ceb211e019e72ec816e127a59e7195f2cd7f5").unwrap();
            let (storage_root, storage_proof) = crate::fixture::random_mpt_proof(&mut rng, &key, storage, 2);
            let mut account = account_prefix.to_vec();
            rlp::put_bytes(&mut account, &storage_root);
            account.extend_from_slice(account_suffix);
            let account_rlp = rlp::list(&account);
            let (root, proof) = crate::fixture::random_mpt_proof(&mut rng, &Keccak256::digest(AMB), &account_rlp, 2);
            let state_root = root.try_into().unwrap();
            let header_rlp = rlp::encode_header(&rlp::HeaderFields { state_root, ..Default::default() }).unwrap();
            let header = Keccak256::digest(&header_rlp).into();
            AmbStorageWitness { account_rlp, header_rlp, storage_proof: storage_proof.account_proof,
                account_proof: proof.account_proof }.verify(&header, &state_root, &AMB, &NONCE, &word)
        };
        let storage = [0x82, 1, 0x23];
        let mut code_hash = [0xa0; 33];
        let fields = [0x01, 0x80];
        check(&storage, &fields, &code_hash).unwrap();
        assert!(check(&[0x83, 0, 1, 0x23], &fields, &code_hash).is_err()); // leading integer zero
        assert!(check(&[0xc3, 0x82, 1, 0x23], &fields, &code_hash).is_err()); // nested list, not an integer
        assert!(check(&storage, &[0, 0x80], &code_hash).is_err()); // nonminimal account nonce
        assert!(check(&storage, &[1, 0xc0], &code_hash).is_err()); // balance encoded as a list
        assert!(check(&storage, &fields, &[&code_hash[..], &[0x80]].concat()).is_err());
        code_hash[0] = 0x9f;
        assert!(check(&storage, &fields, &code_hash[..32]).is_err());
    }

    #[test]
    fn bounded_source_decode_rejects_oversized_fields_and_nodes() {
        let (w, _, _) = synthetic_amb_storage_witness(&AMB, &NONCE, &[0x11; 32]).unwrap();
        let encoded = serde_json::to_value(&w).unwrap();
        assert_eq!(serde_json::from_value::<AmbStorageWitness>(encoded.clone()).unwrap(), w);
        for (field, value) in [
            ("header_rlp", serde_json::json!(vec![0u8; MAX_AMB_HEADER_BYTES + 1])),
            ("account_rlp", serde_json::json!(vec![0u8; MAX_AMB_ACCOUNT_BYTES + 1])),
            ("account_proof", serde_json::json!(vec![vec![0u8]; MAX_AMB_TRIE_NODES + 1])),
            ("storage_proof", serde_json::json!([vec![0u8; MAX_AMB_NODE_BYTES + 1]])),
        ] {
            let mut invalid = encoded.clone();
            invalid[field] = value;
            assert!(serde_json::from_value::<AmbStorageWitness>(invalid).is_err(), "{field}");
        }
        assert!(w.circuit_keccak_blocks(usize::MAX).is_err());
    }

    #[test]
    fn fixed_instance_checks_original_vars_and_public_statement_id() {
        // abi.encode(Vars(0, address(1), address(2), 9, 15, bytes(""))). Its hash omits one leading zero in storage.
        let mut message = [0; 256];
        for (i, b) in [(31, 32), (95, 1), (127, 2), (159, 9), (191, 15), (223, 192)] { message[i] = b; }
        let word: [u8; 32] = hex::decode("00979c1a7ccb690a5dc7bab3091818eee602f8201e7e6d87b6074df713ed32d5").unwrap().try_into().unwrap();
        let id = [0xab; 64];
        let (w, header, root) = synthetic_amb_storage_witness(&AMB, &NONCE, &word).unwrap();
        let (c, mut input) = w.circuit_with_inputs(&header, &root, &AMB, &NONCE, &message, &id).unwrap();
        let accepts = |input: &[FieldElement]| {
            let output = c.layers.iter().skip(1).fold(input.to_vec(), |prev, layer| layer.evaluate(&prev));
            !output.is_empty() && output.iter().all(|&v| v == FieldElement::new(0))
        };
        assert!(accepts(&input));
        eprintln!("AMB public fixture: {} Keccak blocks, {} inputs, {} layers, {} gates, {} zero residuals, sum of predecessor bit-lengths {}",
            w.circuit_keccak_blocks(message.len()).unwrap(), input.len(), c.layers.len(),
            c.layers.iter().map(|l| l.gates.len()).sum::<usize>(), c.output_layer().unwrap().gates.len(),
            c.layers[..c.layers.len()-1].iter().map(|l| l.bit_length).sum::<usize>());
        // The first packed statement word is a verifier-pinned arithmetic literal.
        input[0] += FieldElement::new(1);
        assert!(!accepts(&input));
        message[95] ^= 1;
        assert!(w.circuit_with_inputs(&header, &root, &AMB, &NONCE, &message, &id).is_err());
    }
}
