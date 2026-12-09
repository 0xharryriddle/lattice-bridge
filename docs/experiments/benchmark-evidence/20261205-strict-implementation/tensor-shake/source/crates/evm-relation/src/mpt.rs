use crate::ir::MptWitness;
use crate::rlp::{self, Item};
use std::ops::Range;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

/// Errors from MPT path verification.
#[derive(Debug, thiserror::Error)]
pub enum MptError {
    #[error("root mismatch: expected {expected:?}, computed {computed:?}")]
    RootMismatch {
        expected: [u8; 32],
        computed: [u8; 32],
    },
    #[error("path invalid nibble at position {position}: 0x{nibble:02x}")]
    PathInvalidNibble { position: usize, nibble: u8 },
    #[error("malformed node: {0}")]
    MalformedNode(String),
    #[error("unvisited nodes remain: {0:?}")]
    UnvisitedNodes(Vec<[u8; 32]>),
}

/// Trace of MPT path verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MptTrace {
    pub depth: usize,
    pub node_count: usize,
    pub node_rlp_bytes: usize,
    pub key_nibbles: Vec<u8>,
    pub branch_count: usize,
    pub extension_count: usize,
    pub leaf_count: usize,
    pub keccak_inputs: Vec<Vec<u8>>,
}

/// MPT proof structure (EIP-1186 style)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MptProof {
    pub storage_proofs: Vec<StorageProof>,
    pub account_proof: Vec<Vec<u8>>,
}

/// Single storage account proof
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageProof {
    pub key: [u8; 32],
    pub value: Option<[u8; 32]>,
    pub proof: Vec<Vec<u8>>,
}

fn malformed(s: &str) -> MptError { MptError::MalformedNode(s.into()) }

pub(crate) fn nibbles(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().flat_map(|&b| [b >> 4, b & 15]).collect()
}

pub(crate) fn compact(path: &[u8], leaf: bool) -> Vec<u8> {
    let odd = path.len() % 2;
    let mut out = Vec::with_capacity(1 + path.len() / 2);
    out.push(((u8::from(leaf) * 2 + odd as u8) << 4) | if odd == 1 { path[0] } else { 0 });
    out.extend(path[odd..].chunks_exact(2).map(|n| (n[0] << 4) | n[1]));
    out
}

fn compact_path(bytes: &[u8]) -> Result<(bool, Vec<u8>), MptError> {
    let &first = bytes.first().ok_or_else(|| malformed("missing hex-prefix path"))?;
    let flag = first >> 4;
    if flag > 3 || (flag & 1 == 0 && first & 15 != 0) { return Err(malformed("invalid hex-prefix flags or padding")); }
    let mut path = nibbles(bytes);
    path.drain(..2 - usize::from(flag & 1));
    if flag < 2 && path.is_empty() { return Err(malformed("empty extension path")); }
    Ok((flag >= 2, path))
}

/// The parent contains either a nested RLP list (<32 encoded bytes), a 32-byte
/// digest, or an empty slot. A byte string containing an encoded list is not inline.
fn child_shape(data: &[u8], child: &Item) -> Result<(), MptError> {
    if child.list {
        if child.encoded.len() >= 32 { return Err(malformed("oversized inline child")); }
        node_items(&data[child.encoded.clone()])?;
    } else if !matches!(child.payload.len(), 0 | 32) {
        return Err(malformed("child must be empty, embedded, or hashed"));
    }
    Ok(())
}

fn node_items(data: &[u8]) -> Result<Vec<Item>, MptError> {
    let items = rlp::list_items(data).map_err(|e| MptError::MalformedNode(e.to_string()))?;
    match items.as_slice() {
        [path, second] if !path.list => {
            let (leaf, _) = compact_path(&data[path.payload.clone()])?;
            if leaf {
                if second.list || second.payload.is_empty() { return Err(malformed("invalid leaf value")); }
            } else {
                if second.payload.is_empty() { return Err(malformed("missing extension child")); }
                child_shape(data, second)?;
                if second.list && rlp::list_items(&data[second.encoded.clone()]).map_err(|e| MptError::MalformedNode(e.to_string()))?.len() != 17 {
                    return Err(malformed("extension must lead to a branch"));
                }
            }
        }
        slots if slots.len() == 17 => {
            if slots[16].list || slots.iter().filter(|s| !s.payload.is_empty()).count() < 2 {
                return Err(malformed("uncompressed or malformed branch"));
            }
            for slot in &slots[..16] { child_shape(data, slot)?; }
        }
        _ => return Err(malformed("expected a branch, extension, or leaf")),
    }
    Ok(items)
}

#[derive(Clone, Debug)]
pub(crate) struct Location { pub node: usize, pub bytes: Range<usize> }

pub(crate) struct PathLayout {
    /// Expected digest for each supplied node after the root, in visitation order.
    pub links: Vec<Location>,
    pub value: Location,
    /// Opaque sibling hashes, selected digests, and terminal payload; everything
    /// else in a public shape is a literal, including the compact path and selectors.
    pub dynamic: Vec<Vec<Range<usize>>>,
    branch: usize,
    extension: usize,
    branch_has_value: bool,
    leaf: usize,
}

pub(crate) fn path_layout(nodes: &[Vec<u8>], key: &[u8]) -> Result<PathLayout, MptError> {
    if nodes.is_empty() { return Err(malformed("empty proof")); }
    let mut node = 0;
    let mut span = 0..nodes[0].len();
    let mut pos = 0;
    let mut links = Vec::new();
    let mut dynamic = vec![Vec::new(); nodes.len()];
    let (mut branch, mut extension, mut leaf) = (0, 0, 0);
    let mut branch_has_value = false;
    let mut follows_extension = false;
    let value = loop {
        let data = &nodes[node][span.clone()];
        let items = node_items(data)?;
        if follows_extension && items.len() != 17 { return Err(malformed("extension must lead to a branch")); }
        let absolute = |r: &Range<usize>| span.start + r.start..span.start + r.end;
        let selected = if items.len() == 17 {
            branch += 1;
            branch_has_value |= !items[16].payload.is_empty();
            for slot in &items[..16] {
                if !slot.list && slot.payload.len() == 32 { dynamic[node].push(absolute(&slot.payload)); }
            }
            follows_extension = false;
            if pos == key.len() {
                if items[16].payload.is_empty() { return Err(malformed("key has no value at branch")); }
                break Location { node, bytes: absolute(&items[16].payload) };
            }
            let nibble = key[pos];
            let slot = &items[usize::from(nibble)];
            if slot.payload.is_empty() { return Err(MptError::PathInvalidNibble { position: pos, nibble }); }
            pos += 1;
            slot
        } else {
            let (terminal, suffix) = compact_path(&data[items[0].payload.clone()])?;
            if !key[pos..].starts_with(&suffix) { return Err(malformed("compact path does not match key")); }
            pos += suffix.len();
            if terminal {
                if pos != key.len() { return Err(malformed("leaf did not consume the entire key")); }
                leaf += 1;
                break Location { node, bytes: absolute(&items[1].payload) };
            }
            extension += 1;
            follows_extension = true;
            if !items[1].list { dynamic[node].push(absolute(&items[1].payload)); }
            &items[1]
        };
        if selected.list {
            span = absolute(&selected.encoded);
        } else {
            links.push(Location { node, bytes: absolute(&selected.payload) });
            node += 1;
            let next = nodes.get(node).ok_or_else(|| malformed("proof ended before the terminal value"))?;
            if next.len() < 32 { return Err(malformed("short child must be embedded, not hashed")); }
            span = 0..next.len();
        }
    };
    if node + 1 != nodes.len() { return Err(malformed("trailing proof nodes")); }
    // A one-byte terminal can switch between literal and prefixed RLP when its
    // high bit changes. Pin it to this encoding shape rather than permit ambiguity.
    if value.bytes.len() > 1 { dynamic[value.node].push(value.bytes.clone()); }
    Ok(PathLayout { links, value, dynamic, branch, extension, leaf, branch_has_value })
}

fn checked_path(nodes: &[Vec<u8>], root: &[u8; 32], key: &[u8]) -> Result<PathLayout, MptError> {
    let first = nodes.first().ok_or_else(|| malformed("empty proof"))?;
    let computed = Keccak256::digest(first).into();
    if *root != computed { return Err(MptError::RootMismatch { expected: *root, computed }); }
    let layout = path_layout(nodes, key)?;
    for (parent, child) in layout.links.iter().zip(&nodes[1..]) {
        if nodes[parent.node][parent.bytes.clone()] != Keccak256::digest(child)[..] {
            return Err(malformed("child preimage does not match selected reference"));
        }
    }
    Ok(layout)
}

/// All secure state/storage keys have exactly 64 nibbles. A visited branch may not carry a value.
pub(crate) fn checked_secure_path(nodes: &[Vec<u8>], root: &[u8; 32], key: &[u8; 32]) -> Result<PathLayout, MptError> {
    let path = checked_path(nodes, root, &nibbles(key))?;
    if path.branch_has_value { return Err(malformed("value at branch of fixed-length secure trie")); }
    Ok(path)
}

impl MptProof {
    /// Verify inclusion of these exact bytes under the packed trie key (not its preimage).
    /// A nested account-plus-storage witness is a different relation.
    pub fn verify_inclusion(&self, root: &[u8; 32], key: &[u8], value: &[u8]) -> Result<(), MptError> {
        if !self.storage_proofs.is_empty() { return Err(malformed("nested storage relation not supported")); }
        let loc = checked_path(&self.account_proof, root, &nibbles(key))?.value;
        if &self.account_proof[loc.node][loc.bytes] != value { return Err(malformed("terminal value mismatch")); }
        Ok(())
    }

    /// Check single-trie path existence; use `verify_inclusion` to bind an expected value.
    pub fn verify(&self, state_root: &[u8; 32], key: &[u8; 32]) -> Option<()> {
        if !self.storage_proofs.is_empty() { return None; }
        checked_path(&self.account_proof, state_root, &nibbles(key)).ok().map(|_| ())
    }
}

/// Verify an MPT inclusion proof.
///
/// Root is expected root hash, nibbles are key path, nodes are RLP-encodings of trie nodes in order.
pub fn verify_mpt_trace(
    root_hex: &str,
    key_nibbles_hex: &str,
    trie_nodes_hex: &[String],
) -> Result<MptTrace, MptError> {
    let decode = |s: &str| hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|e| MptError::MalformedNode(e.to_string()));
    let root: [u8; 32] = decode(root_hex)?.try_into().map_err(|_| malformed("root must be 32 bytes"))?;
    let key: Vec<u8> = key_nibbles_hex.strip_prefix("0x").unwrap_or(key_nibbles_hex).chars()
        .map(|c| c.to_digit(16).map(|n| n as u8).ok_or_else(|| malformed("invalid hex nibble")))
        .collect::<Result<_, _>>()?;
    let nodes: Vec<Vec<u8>> = trie_nodes_hex.iter().map(|s| decode(s)).collect::<Result<_, _>>()?;
    let layout = checked_path(&nodes, &root, &key)?;
    Ok(trace(nodes, key, &layout))
}

fn trace(nodes: Vec<Vec<u8>>, key: Vec<u8>, layout: &PathLayout) -> MptTrace {
    MptTrace {
        depth: layout.branch + layout.extension + layout.leaf,
        node_count: nodes.len(), node_rlp_bytes: nodes.iter().map(Vec::len).sum(),
        key_nibbles: key, branch_count: layout.branch, extension_count: layout.extension,
        leaf_count: layout.leaf, keccak_inputs: nodes,
    }
}

impl MptWitness {
    pub fn trace(&self) -> Result<MptTrace, MptError> {
        if !self.proof.storage_proofs.is_empty() { return Err(malformed("nested storage relation not supported")); }
        let root = self.root.as_slice().try_into().map_err(|_| malformed("root must be 32 bytes"))?;
        let key = nibbles(&self.key);
        let layout = checked_path(&self.proof.account_proof, root, &key)?;
        if self.proof.account_proof[layout.value.node][layout.value.bytes.clone()] != self.value[..] {
            return Err(malformed("terminal value mismatch"));
        }
        Ok(trace(self.proof.account_proof.clone(), key, &layout))
    }
}
