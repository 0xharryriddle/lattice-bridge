use super::MAX_MESSAGE_BYTES;
use anyhow::{Result, ensure};
use evm_relation::amb::{
    AmbStorageWitness, MAX_AMB_ACCOUNT_BYTES, MAX_AMB_HEADER_BYTES, MAX_AMB_NODE_BYTES,
    MAX_AMB_TRIE_NODES,
};

const TAG: &[u8; 8] = b"LB-AMB-3";
const MAX_L1: usize = 16 << 20;
const MAX_L2: usize = 64 << 20;
pub(super) const MAX_PACKET: usize = MAX_L1 + MAX_L2 + (1 << 17);
const SIGNATURE_SIZE: usize = 3309;

/// Separate wire format. The original proof frames are borrowed, not deserialized and re-encoded.
pub struct Envelope<'a> {
    pub expiry: u64,
    pub message: &'a [u8],
    pub source: AmbStorageWitness,
    pub layer1: &'a [u8],
    pub layer2: &'a [u8],
    pub signatures: Vec<(u8, Vec<u8>)>,
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (a, b) = input
        .split_at_checked(n)
        .ok_or_else(|| anyhow::anyhow!("truncated strict envelope"))?;
    *input = b;
    Ok(a)
}
fn field<'a>(input: &mut &'a [u8], max: usize) -> Result<&'a [u8]> {
    let len = u32::from_be_bytes(take(input, 4)?.try_into()?) as usize;
    ensure!((1..=max).contains(&len), "strict field length out of range");
    take(input, len)
}
fn read_nodes(input: &mut &[u8]) -> Result<Vec<Vec<u8>>> {
    let n = usize::from(take(input, 1)?[0]);
    ensure!(
        (1..=MAX_AMB_TRIE_NODES).contains(&n),
        "invalid trie node count"
    );
    (0..n)
        .map(|_| Ok(field(input, MAX_AMB_NODE_BYTES)?.to_vec()))
        .collect()
}
fn put(out: &mut Vec<u8>, bytes: &[u8], max: usize) -> Result<()> {
    ensure!(
        (1..=max).contains(&bytes.len()),
        "strict field length out of range"
    );
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}
fn signature_slots(sigs: &[(u8, Vec<u8>)]) -> Result<()> {
    ensure!(
        (3..=5).contains(&sigs.len())
            && sigs
                .iter()
                .all(|(i, s)| *i < 5 && s.len() == SIGNATURE_SIZE)
            && sigs.windows(2).all(|x| x[0].0 < x[1].0),
        "noncanonical committee quorum"
    );
    Ok(())
}

impl<'a> Envelope<'a> {
    pub fn decode(mut input: &'a [u8]) -> Result<Self> {
        ensure!(
            input.len() <= MAX_PACKET && take(&mut input, TAG.len())? == TAG,
            "unsupported strict envelope"
        );
        let expiry = u64::from_be_bytes(take(&mut input, 8)?.try_into()?);
        let message = field(&mut input, MAX_MESSAGE_BYTES)?;
        let source = AmbStorageWitness {
            header_rlp: field(&mut input, MAX_AMB_HEADER_BYTES)?.to_vec(),
            account_rlp: field(&mut input, MAX_AMB_ACCOUNT_BYTES)?.to_vec(),
            account_proof: read_nodes(&mut input)?,
            storage_proof: read_nodes(&mut input)?,
        };
        let layer1 = field(&mut input, MAX_L1)?;
        let layer2 = field(&mut input, MAX_L2)?;
        let count = take(&mut input, 1)?[0];
        ensure!((3..=5).contains(&count), "bad quorum length");
        let signatures = (0..count)
            .map(|_| {
                Ok((
                    take(&mut input, 1)?[0],
                    take(&mut input, SIGNATURE_SIZE)?.to_vec(),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        signature_slots(&signatures)?;
        ensure!(input.is_empty(), "trailing strict envelope bytes");
        Ok(Self {
            expiry,
            message,
            source,
            layer1,
            layer2,
            signatures,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        signature_slots(&self.signatures)?;
        let mut out = TAG.to_vec();
        out.extend_from_slice(&self.expiry.to_be_bytes());
        put(&mut out, self.message, MAX_MESSAGE_BYTES)?;
        put(&mut out, &self.source.header_rlp, MAX_AMB_HEADER_BYTES)?;
        put(&mut out, &self.source.account_rlp, MAX_AMB_ACCOUNT_BYTES)?;
        for nodes in [&self.source.account_proof, &self.source.storage_proof] {
            ensure!(
                (1..=MAX_AMB_TRIE_NODES).contains(&nodes.len()),
                "invalid trie node count"
            );
            out.push(nodes.len() as u8);
            for node in nodes {
                put(&mut out, node, MAX_AMB_NODE_BYTES)?;
            }
        }
        put(&mut out, self.layer1, MAX_L1)?;
        put(&mut out, self.layer2, MAX_L2)?;
        out.push(self.signatures.len() as u8);
        for (i, s) in &self.signatures {
            out.push(*i);
            out.extend_from_slice(s);
        }
        Ok(out)
    }
}
