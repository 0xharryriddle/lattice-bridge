use super::{reject, Result, Shape, F, P, QUERY_COUNT};
use crate::fft::FFTDomain;
use crate::field::Field;
use sha3::{digest::{ExtendableOutput, Update, XofReader}, Shake256};

pub(super) const HEADER: &[u8; 8] = b"LB-TPC-1";
pub(super) const ROLES: [u8; 3] = *b"PUV";
const SUITE: &[u8] = b"LB-RESEARCH-TENSOR-FP2-RS4-v1";

pub(super) fn domain(role: u8, s: Shape) -> Shake256 {
    let mut h = Shake256::default();
    h.update(SUITE);
    h.update(&[role, s.log_n as u8]);
    h.update(&(s.wire_len as u32).to_be_bytes());
    h
}

pub(crate) fn field_bytes(f: F) -> [u8; 16] {
    let mut out = [0; 16];
    out[..8].copy_from_slice(&f.real.to_be_bytes());
    out[8..].copy_from_slice(&f.img.to_be_bytes());
    out
}

pub(super) fn write_fields(out: &mut Vec<u8>, fields: &[F]) {
    for &v in fields { out.extend_from_slice(&field_bytes(v)); }
}

fn take<'a, const N: usize>(src: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    let (v, tail) = src.split_first_chunk::<N>().ok_or_else(|| reject("tensor frame"))?;
    *src = tail;
    Ok(v)
}

pub(super) fn expect(src: &mut &[u8], prefix: &[u8]) -> Result<()> {
    *src = src.strip_prefix(prefix).ok_or_else(|| reject("tensor frame"))?;
    Ok(())
}

pub(crate) fn read_field(src: &mut &[u8]) -> Result<F> {
    let real = u64::from_be_bytes(*take(src)?);
    let img = u64::from_be_bytes(*take(src)?);
    if real >= P || img >= P { return Err(reject("tensor field encoding")); }
    Ok(F { real, img })
}

pub(super) fn proximity_weights(t: &mut Shake256, rows: usize) -> Vec<F> {
    t.update(b"proximity-row-weights");
    let mut xof = t.clone().finalize_xof();
    let mut limb = || loop {
        let mut bytes = [0; 8];
        xof.read(&mut bytes);
        // Uniform 61 bits, discarding the single representative outside Fp.
        let v = u64::from_be_bytes(bytes) & P;
        if v != P { break v; }
    };
    (0..rows).map(|_| {
        let w = F { real: limb(), img: limb() };
        t.update(&field_bytes(w));
        w
    }).collect()
}

pub(super) fn queries(mut t: Shake256, frames: &[u8], width: usize) -> impl Iterator<Item = usize> {
    t.update(b"opening-rows");
    t.update(frames);
    t.update(b"shared-column-queries");
    let mut xof = t.finalize_xof();
    (0..QUERY_COUNT).map(move |_| {
        let mut bytes = [0; 4];
        xof.read(&mut bytes);
        // width is a power of two. Each fresh u32 gives an unbiased draw with replacement.
        u32::from_be_bytes(bytes) as usize & (width - 1)
    })
}

fn digest(h: Shake256) -> [u8; 64] {
    let mut out = [0; 64];
    h.finalize_xof_into(&mut out);
    out
}

fn leaf(s: Shape, index: usize, column: &[u8]) -> [u8; 64] {
    let mut h = domain(b'L', s);
    h.update(&(index as u32).to_be_bytes());
    h.update(column);
    digest(h)
}

fn node(s: Shape, height: usize, left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
    let mut h = domain(b'N', s);
    h.update(&[height as u8]);
    h.update(left);
    h.update(right);
    digest(h)
}

pub(super) struct Columns {
    data: Vec<u8>,
    nodes: Vec<[u8; 64]>,
}

impl Columns {
    pub(super) fn new(s: Shape, wires: &[F]) -> Result<Self> {
        let width = s.width();
        let col_bytes = s.rows * 16;
        let domain = FFTDomain::new(s.height())?;
        let mut word = vec![F::zero(); width];
        let mut data = vec![0; width * col_bytes];
        // Entire padding rows already encode to zero. Every other row uses ascending
        // coefficient order and FFTDomain's natural (not bit-reversed) evaluations.
        for (r, row) in wires.chunks(s.cols).enumerate() {
            word[..row.len()].copy_from_slice(row);
            word[row.len()..].fill(F::zero());
            domain.fft_in_place(&mut word);
            for (col, &v) in data.chunks_exact_mut(col_bytes).zip(&word) {
                col[r*16..(r+1)*16].copy_from_slice(&field_bytes(v));
            }
        }
        let mut nodes = vec![[0; 64]; 2 * width];
        for (q, col) in data.chunks_exact(col_bytes).enumerate() {
            nodes[width + q] = leaf(s, q, col);
        }
        for i in (1..width).rev() {
            let height = s.height() - i.ilog2() as usize;
            nodes[i] = node(s, height, &nodes[2*i], &nodes[2*i + 1]);
        }
        Ok(Self { data, nodes })
    }

    pub(super) fn root(&self) -> [u8; 64] { self.nodes[1] }

    pub(super) fn write(&self, s: Shape, q: usize, out: &mut Vec<u8>) {
        out.push(b'C');
        out.extend_from_slice(&(q as u32).to_be_bytes());
        let size = s.rows * 16;
        out.extend_from_slice(&self.data[q*size..(q+1)*size]);
        let mut i = s.width() + q;
        while i > 1 {
            out.extend_from_slice(&self.nodes[i ^ 1]);
            i >>= 1;
        }
    }
}

pub(super) fn authenticated_column<'a>(
    s: Shape, q: usize, root: &[u8; 64], src: &mut &'a [u8],
) -> Result<&'a [u8]> {
    expect(src, b"C")?;
    expect(src, &(q as u32).to_be_bytes())?;
    let (column, tail) = src.split_at_checked(s.rows * 16).ok_or_else(|| reject("tensor column"))?;
    *src = tail;
    let mut value = leaf(s, q, column);
    let mut i = q;
    for height in 1..=s.height() {
        let sibling = take(src)?;
        value = if i & 1 == 0 { node(s, height, &value, sibling) } else { node(s, height, sibling, &value) };
        i >>= 1;
    }
    if &value != root { return Err(reject("tensor column authentication")); }
    Ok(column)
}
