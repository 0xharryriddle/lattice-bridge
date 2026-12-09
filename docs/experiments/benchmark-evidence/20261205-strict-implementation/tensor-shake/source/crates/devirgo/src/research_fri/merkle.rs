use super::{take, transcript::lp, Digest, Error, Fp8};
use sha3::{digest::{ExtendableOutput, Update}, Shake256};

// The two field wires and both child hashes are fixed-width. Digests always
// use all 64 bytes: no reinterpretation as field elements or truncation.
fn hash(label: &[u8], round: usize, index_or_height: usize, left: &[u8; 64], right: &[u8; 64]) -> Digest {
    let mut h = Shake256::default();
    lp(label, &mut |p| h.update(p));
    h.update(&(round as u64).to_be_bytes());
    h.update(&(index_or_height as u64).to_be_bytes());
    h.update(left);
    h.update(right);
    let mut digest = [0; 64];
    h.finalize_xof_into(&mut digest);
    digest
}

pub(super) fn leaf(round: usize, pair_index: usize, lo: &[u8; 64], hi: &[u8; 64]) -> Digest {
    hash(b"PiUniv-FRI-v1/leaf", round, pair_index, lo, hi)
}

pub(super) fn node(round: usize, height: usize, left: &Digest, right: &Digest) -> Digest {
    hash(b"PiUniv-FRI-v1/node", round, height, left, right)
}

/// One leaf commits the ordered pair f(x), f(-x) at natural-order exponents
/// j, j+n/2. The root commits the whole layer, not a prover-selected subset.
pub(super) struct Layer {
    pub(super) values: Vec<Fp8>,
    nodes: Vec<Digest>,
}

impl Layer {
    pub(super) fn new(round: usize, values: Vec<Fp8>) -> Self {
        let half = values.len() / 2;
        let mut nodes = vec![[0; 64]; values.len()];
        for j in 0..half {
            nodes[half + j] = leaf(round, j, &values[j].to_bytes(), &values[half + j].to_bytes());
        }
        for j in (1..half).rev() {
            let height = (half.ilog2() - j.ilog2()) as usize;
            nodes[j] = node(round, height, &nodes[2 * j], &nodes[2 * j + 1]);
        }
        Self { values, nodes }
    }

    pub(super) fn root(&self) -> Digest {
        self.nodes[1]
    }

    pub(super) fn write_pair(&self, pair_index: usize, out: &mut Vec<u8>) {
        let half = self.values.len() / 2;
        out.extend_from_slice(&self.values[pair_index].to_bytes());
        out.extend_from_slice(&self.values[half + pair_index].to_bytes());
        let mut j = half + pair_index;
        while j > 1 {
            out.extend_from_slice(&self.nodes[j ^ 1]);
            j >>= 1;
        }
    }
}

pub(super) fn read_pair(bytes: &mut &[u8], round: usize, height: usize, index: usize, root: &Digest) -> Result<(Fp8, Fp8), Error> {
    if index >= 1 << height {
        return Err(Error::Position);
    }
    let lo = take(bytes)?;
    let hi = take(bytes)?;
    let pair = (Fp8::from_bytes(lo)?, Fp8::from_bytes(hi)?);
    let mut digest = leaf(round, index, lo, hi);
    let mut j = index;
    for h in 1..=height {
        let sibling = take(bytes)?;
        digest = if j & 1 == 0 {
            node(round, h, &digest, sibling)
        } else {
            node(round, h, sibling, &digest)
        };
        j >>= 1;
    }
    if &digest != root {
        return Err(Error::MerklePath);
    }
    Ok(pair)
}
