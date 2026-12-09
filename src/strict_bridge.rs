//! Research-only offline authorization. The supplied checkpoint is trusted; this is not consensus.

mod packet;
mod proof;
mod store;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, bail, ensure};
pub use packet::Envelope;
use pq_signing::committee::Committee;
use serde::{Deserialize, Serialize};
use sha3::{
    Digest, Keccak256, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use std::{
    fs::File,
    io::Read,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
pub use store::Ledger;

/// This public-input research profile is neither the analytical P128 profile nor a gateway ABI.
pub const PROFILE: &str = "LB-STRICT-TENSOR-GOLDILOCKS-2";
const RELATION: &[u8] = b"AMB-VARS-SLOT0-TWO-TRIE-GKR-1";
pub const MAX_MESSAGE_BYTES: usize = 2048;

/// Verifier-owned file, never supplied by the foreign envelope. Chain IDs are 32-byte big endian.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub profile: String,
    pub source_chain: [u8; 32],
    pub destination_chain: [u8; 32],
    pub source_amb: [u8; 20],
    pub destination_gateway: [u8; 20],
    pub epoch: u64,
    pub external_finality_rule: String,
    /// Public parameter seed, not signing material.
    pub setup_seed: [u8; 32],
    pub setup_width: usize,
    pub max_opening_coefficient: u64,
    pub committee_der_hex: [String; 5],
    pub header_hash: [u8; 32],
    pub state_root: [u8; 32],
}

fn hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    hash_parts(domain, parts.iter().copied())
}

fn hash_parts<'a>(domain: &'a [u8], parts: impl IntoIterator<Item = &'a [u8]>) -> [u8; 64] {
    let mut h = Shake256::default();
    for p in std::iter::once(domain).chain(parts) {
        Update::update(&mut h, &(p.len() as u64).to_be_bytes());
        Update::update(&mut h, p);
    }
    let mut out = [0; 64];
    XofReader::read(&mut h.finalize_xof(), &mut out);
    out
}

fn read_bounded(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    ensure!(len <= maximum as u64, "file exceeds size limit");
    let mut out = Vec::with_capacity(len as usize);
    f.take(maximum as u64 + 1).read_to_end(&mut out)?;
    ensure!(out.len() <= maximum, "file grew past size limit");
    Ok(out)
}

/// Parsed, immutable authority. Callers must provision it from trusted storage, not from the packet.
pub struct Policy {
    id: [u8; 64],
    namespace: [u8; 64],
    epoch: u64,
    dst: [u8; 32],
    source_amb: [u8; 20],
    setup: folding::strict::StrictSetup,
    setup_width: usize,
    header_hash: [u8; 32],
    state_root: [u8; 32],
    committee: Committee,
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        Self::new(&serde_json::from_slice(&read_bounded(path, 64 * 1024)?)?)
    }

    pub fn new(c: &PolicyConfig) -> Result<Self> {
        ensure!(c.profile == PROFILE, "unsupported strict proof profile");
        ensure!(
            !c.external_finality_rule.is_empty()
                && c.external_finality_rule.len() <= 128
                && c.external_finality_rule
                    .bytes()
                    .all(|b| b.is_ascii_graphic()),
            "invalid external finality rule identifier"
        );
        ensure!(
            c.source_chain != c.destination_chain,
            "source and destination must differ"
        );
        let mut keys: [Vec<u8>; 5] = Default::default();
        for (der, encoded) in keys.iter_mut().zip(&c.committee_der_hex) {
            ensure!(encoded.len() <= 4096, "public key exceeds limit");
            *der = hex::decode(encoded)?;
        }
        let committee = Committee::from_public_keys(keys)?;
        let setup = folding::strict::StrictSetup::new(
            c.setup_seed,
            c.setup_width,
            c.max_opening_coefficient,
        )?;
        let [a, b, d, e, f] = committee.public_keys();
        let roster = hash(b"LB/committee/FIPS204-65-3of5/v1", &[a, b, d, e, f]);
        let namespace = hash(
            b"LB/receipt/namespace/v1",
            &[
                &c.source_chain,
                &c.source_amb,
                &c.destination_chain,
                &c.destination_gateway,
            ],
        );
        let id = hash(
            b"LB/strict/policy/v1",
            &[
                &namespace,
                &c.epoch.to_be_bytes(),
                c.external_finality_rule.as_bytes(),
                PROFILE.as_bytes(),
                RELATION,
                &folding::strict::relation_id(),
                &setup.id(),
                &roster,
            ],
        );
        Ok(Self {
            id,
            namespace,
            epoch: c.epoch,
            dst: c.destination_chain,
            source_amb: c.source_amb,
            setup,
            setup_width: c.setup_width,
            header_hash: c.header_hash,
            state_root: c.state_root,
            committee,
        })
    }

    /// Compare-and-swap identity covers both the immutable policy and the external checkpoint.
    pub fn active_id(&self) -> [u8; 64] {
        hash(
            b"LB/strict/active/v1",
            &[&self.id, &self.header_hash, &self.state_root],
        )
    }

    fn statement(&self, message: &[u8], expiry: u64) -> Result<Statement> {
        let nonce = amb_nonce(message, &self.dst)?;
        let message_hash: [u8; 32] = Keccak256::digest(message).into();
        let id = hash(
            b"LB/strict/statement/v1",
            &[
                &self.id,
                &self.header_hash,
                &self.state_root,
                message,
                &expiry.to_be_bytes(),
            ],
        );
        let key = hash(
            b"LB/receipt/replay/v1",
            &[&self.namespace, &nonce, &message_hash],
        );
        Ok(Statement {
            id,
            key,
            nonce,
            message_hash,
            expiry,
        })
    }

    /// Signing preimage for external committee implementations. This API neither signs nor attests.
    pub fn approval_bytes(&self, envelope: &Envelope<'_>) -> Result<Vec<u8>> {
        let stmt = self.statement(envelope.message, envelope.expiry)?;
        Ok(signing_message(
            &stmt,
            &source_digest(&envelope.source),
            envelope.layer1,
            envelope.layer2,
        ))
    }

    /// Only entry point that records an authorization. No legacy decoder, issuer keys or fallback.
    pub fn accept(&self, packet: &[u8], ledger: &Ledger) -> Result<Receipt> {
        let envelope = Envelope::decode(packet)?;
        ensure!(now()? < envelope.expiry, "authorization has expired");
        let stmt = self.statement(envelope.message, envelope.expiry)?;
        let signed = signing_message(
            &stmt,
            &source_digest(&envelope.source),
            envelope.layer1,
            envelope.layer2,
        );
        self.committee.verify(&signed, &envelope.signatures)?;
        proof::verify(self, &stmt, &envelope)?;
        let mask = envelope
            .signatures
            .iter()
            .fold(0u8, |m, (i, _)| m | (1 << i));
        ledger.record(self, &CheckedReceipt::new(self, &stmt, &signed, mask), now)
    }

    pub fn accept_file(&self, path: &Path, ledger: &Ledger) -> Result<Receipt> {
        self.accept(&read_bounded(path, packet::MAX_PACKET)?, ledger)
    }
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("clock precedes Unix epoch")?
        .as_secs())
}

// Solidity abi.encode(Vars), a tuple with one bytes tail. Validate offsets, address padding and EOF
// before accessing any word. Never take a length or allocate a Vec from an ABI decoder hint.
fn amb_nonce(message: &[u8], dst: &[u8; 32]) -> Result<[u8; 32]> {
    ensure!(
        (256..=MAX_MESSAGE_BYTES).contains(&message.len()),
        "invalid AMB message length"
    );
    let small = |word: &[u8]| -> Result<usize> {
        if word[..28] != [0; 28] {
            bail!("oversized AMB length or offset");
        }
        Ok(u32::from_be_bytes(word[28..].try_into()?) as usize)
    };
    ensure!(
        small(&message[..32])? == 32 && small(&message[192..224])? == 192,
        "noncanonical AMB tuple offsets"
    );
    ensure!(
        message[64..76] == [0; 12] && message[96..108] == [0; 12],
        "noncanonical AMB address"
    );
    ensure!(&message[128..160] == dst, "wrong destination chain");
    let len = small(&message[224..256])?;
    let data = &message[256..];
    ensure!(
        len <= data.len()
            && data.len() == len.div_ceil(32) * 32
            && data[len..].iter().all(|&b| b == 0),
        "invalid AMB data or padding"
    );
    Ok(message[32..64].try_into()?)
}

struct Statement {
    id: [u8; 64],
    key: [u8; 64],
    nonce: [u8; 32],
    message_hash: [u8; 32],
    expiry: u64,
}

fn source_digest(source: &evm_relation::amb::AmbStorageWitness) -> [u8; 64] {
    // Length-framed nodes in traversal order; the counts distinguish the two tries.
    let accounts = (source.account_proof.len() as u64).to_be_bytes();
    let storage = (source.storage_proof.len() as u64).to_be_bytes();
    let fields = [
        source.header_rlp.as_slice(),
        source.account_rlp.as_slice(),
        &accounts,
    ]
    .into_iter()
    .chain(source.account_proof.iter().map(Vec::as_slice))
    .chain(std::iter::once(storage.as_slice()))
    .chain(source.storage_proof.iter().map(Vec::as_slice));
    hash_parts(b"LB/strict/original-source/v1", fields)
}

fn signing_message(s: &Statement, source: &[u8; 64], layer1: &[u8], layer2: &[u8]) -> Vec<u8> {
    let mut msg = b"LB/strict/ML-DSA-65/approval/v2\0".to_vec();
    msg.extend_from_slice(&hash(
        b"LB/strict/original-proofs/v2",
        &[&s.id, source, layer1, layer2],
    ));
    msg
}

struct CheckedReceipt {
    key: [u8; 64],
    statement: [u8; 64],
    pin: [u8; 64],
    approval: [u8; 64],
    message_hash: [u8; 32],
    expiry: u64,
    signer_mask: u8,
}

impl CheckedReceipt {
    fn new(policy: &Policy, s: &Statement, approval: &[u8], signer_mask: u8) -> Self {
        Self {
            key: s.key,
            statement: s.id,
            pin: policy.active_id(),
            approval: hash(b"LB/receipt/approval/v1", &[approval]),
            message_hash: s.message_hash,
            expiry: s.expiry,
            signer_mask,
        }
    }
    fn receipt(&self, accepted_at: u64) -> Receipt {
        Receipt {
            profile: PROFILE.into(),
            replay_key: hex::encode(self.key),
            statement: hex::encode(self.statement),
            active_pin: hex::encode(self.pin),
            message_hash: hex::encode(self.message_hash),
            approval: hex::encode(self.approval),
            signer_mask: self.signer_mask,
            expires_at: self.expiry,
            accepted_at,
        }
    }
}

/// An offline verification record, not delivery or an on-chain state transition.
#[derive(Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub profile: String,
    pub replay_key: String,
    pub statement: String,
    pub active_pin: String,
    pub message_hash: String,
    pub approval: String,
    pub signer_mask: u8,
    pub expires_at: u64,
    pub accepted_at: u64,
}
