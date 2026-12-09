//! Non-hiding research tensor PCS for two GKR multilinear evaluations over Fp2.
//!
//! The externally pinned `log_n` splits wire indices into high row bits and low
//! column bits (LSB first). Each row's wire values are the ascending coefficients
//! of a degree-`< C` polynomial evaluated at the `4*C` natural powers of the
//! canonical Fp2 root of unity. One SHAKE256 column tree precedes GKR challenges.
//! The caller binds its root, policy and statement before GKR and supplies the
//! actual replayed terminal points/claims; this module does not replay GKR.
//!
//! Opening v1: `LB-TPC-1`, then three `role || C*Fp2` rows (`P`, `U`, `V`),
//! then `R || row_index || C*Fp2` for each disclosed row in increasing order.
//! A row is disclosed if it contains a declared public wire or any suffix padding,
//! even if the rest of the row would otherwise be private. Finally each shared
//! draw has `C || column_index || R*Fp2 || siblings` in draw order, including
//! duplicates. Indices are u32 BE, Fp2 is two canonical u64 BE (real, imaginary),
//! and all siblings are full 64-byte digests in leaf-to-root order. No optional
//! fields, prover-chosen sizes, implicit path deduplication or trailing bytes.
//!
//! The nominal column-sampling bound alone is not a security level for the
//! composition; this is neither P128, DEEP-FRI, zero knowledge nor a QROM proof.

mod wire;
#[cfg(test)]
mod tests;

use crate::{
    constants::MERSENNE_61_PRIME as P,
    error::{DeVirgoError, Result},
    fft::FFTDomain,
    field::{Field, FieldElement as F},
};
use sha3::{digest::Update, Shake256};
pub(crate) use wire::{field_bytes, read_field};
use wire::{HEADER, ROLES};

/// Maximum admitted wire-table exponent; bounds verifier work and allocations.
pub const MAX_LOG_N: usize = 16;
/// Smallest Q with `2^100 * 13^Q <= 16^Q` (the inequality fails at 333).
/// These are shared draws, not three independent amplification events.
pub const QUERY_COUNT: usize = 334;

/// Largest possible v1 opening, attained at the maximum shape with every row public.
pub const MAX_OPENING_BYTES: usize = opening_size(MAX_LOG_N, 1 << (MAX_LOG_N / 2));

const fn opening_size(log_n: usize, disclosed: usize) -> usize {
    let low_bits = log_n.div_ceil(2);
    let coeff_bytes = 16 << low_bits;
    let column_bytes = 16 << (log_n / 2);
    HEADER.len() + 3 * (1 + coeff_bytes) + disclosed * (5 + coeff_bytes)
        + QUERY_COUNT * (5 + column_bytes + 64 * (low_bits + 2))
}

fn reject(reason: &'static str) -> DeVirgoError {
    DeVirgoError::VerificationError(reason.into())
}

fn canonical(x: F) -> bool { x.real < P && x.img < P }

#[derive(Clone, Copy)]
struct Shape {
    log_n: usize,
    wire_len: usize,
    rows: usize,
    cols: usize,
}

impl Shape {
    fn width(self) -> usize { 4 * self.cols }
    fn low_bits(self) -> usize { self.log_n - self.log_n / 2 }
    fn height(self) -> usize { self.low_bits() + 2 }
}

// Derive exactly the same disclosed rows for the outer length preflight and the
// verifier. The counter-only path neither hashes declarations nor allocates rows.
fn layout(log_n: usize, wire_len: usize, public: &[(usize, F)], mut row: impl FnMut(usize)) -> Result<Shape> {
    if log_n > MAX_LOG_N || wire_len == 0 || wire_len > 1 << log_n || public.len() > wire_len {
        return Err(reject("tensor shape"));
    }
    let shape = Shape { log_n, wire_len, rows: 1 << (log_n / 2), cols: 1 << log_n.div_ceil(2) };
    let mut previous = None;
    for &(i, v) in public {
        if i >= wire_len || previous.is_some_and(|p| p >= i) || !canonical(v) {
            return Err(reject("tensor public declaration"));
        }
        let r = i / shape.cols;
        if previous.map(|p| p / shape.cols) != Some(r) { row(r); }
        previous = Some(i);
    }
    // wire_len is verifier-owned. Disclose each row containing suffix padding,
    // excluding the partial boundary row only if it was already emitted above.
    for r in wire_len / shape.cols..shape.rows {
        if previous.map(|p| p / shape.cols) != Some(r) { row(r); }
    }
    Ok(shape)
}

pub(crate) fn expected_opening_bytes(log_n: usize, wire_len: usize, public: &[(usize, F)]) -> Result<usize> {
    let mut count = 0;
    layout(log_n, wire_len, public, |_| count += 1)?;
    Ok(opening_size(log_n, count))
}

struct Policy {
    shape: Shape,
    disclosed: Vec<usize>,
    prefix: Shake256,
}

impl Policy {
    fn new(log_n: usize, wire_len: usize, public: &[(usize, F)]) -> Result<Self> {
        let mut disclosed = Vec::new();
        let shape = layout(log_n, wire_len, public, |r| disclosed.push(r))?;
        let mut prefix = wire::domain(b'T', shape);
        prefix.update(&(public.len() as u32).to_be_bytes());
        for &(i, v) in public {
            prefix.update(&(i as u32).to_be_bytes());
            prefix.update(&field_bytes(v));
        }
        Ok(Self { shape, disclosed, prefix })
    }

    fn opening_bytes(&self) -> usize {
        opening_size(self.shape.log_n, self.disclosed.len())
    }

    fn challenges(
        &self, root: &[u8; 64], id: &[u8; 32], points: [&[F]; 2], claims: [F; 2],
    ) -> Result<(Shake256, [Vec<F>; 3])> {
        let mut t = self.prefix.clone();
        t.update(id);
        t.update(root);
        for (k, &pt) in points.iter().enumerate() {
            if pt.len() != self.shape.log_n || !canonical(claims[k]) || !pt.iter().all(|&x| canonical(x)) {
                return Err(reject("tensor terminal statement"));
            }
            t.update(&[ROLES[k + 1]]);
            for &x in pt { t.update(&field_bytes(x)); }
            t.update(&field_bytes(claims[k]));
        }
        let random = wire::proximity_weights(&mut t, self.shape.rows);
        let high = self.shape.low_bits();
        Ok((t, [random, eq_weights(&points[0][high..]), eq_weights(&points[1][high..])]))
    }
}

// eq(point, index), with point[0] selecting the least significant index bit.
fn eq_weights(point: &[F]) -> Vec<F> {
    let mut weights = Vec::with_capacity(1 << point.len());
    weights.push(F::one());
    for &x in point {
        for j in 0..weights.len() {
            let high = weights[j] * x;
            weights[j] -= high;
            weights.push(high);
        }
    }
    weights
}

fn dot(a: &[F], b: &[F]) -> F {
    debug_assert_eq!(a.len(), b.len());
    a.iter().zip(b).fold(F::zero(), |sum, (&x, &y)| sum + x*y)
}

fn check_terminal(row: &[F], low: &[F], claim: F) -> Result<()> {
    if dot(row, &eq_weights(low)) != claim { return Err(reject("tensor terminal evaluation")); }
    Ok(())
}

fn check_column(q: usize, column: &[F], weights: &[Vec<F>; 3], encoded: &[Vec<F>], disclosed: &[usize]) -> Result<()> {
    for (k, w) in weights.iter().enumerate() {
        if dot(w, column) != encoded[k][q] { return Err(reject("tensor column combination")); }
    }
    for (&r, word) in disclosed.iter().zip(&encoded[3..]) {
        if column[r] != word[q] { return Err(reject("tensor disclosed column")); }
    }
    Ok(())
}

/// Immutable prover-side commitment to the zero-padded input layer in wire order.
/// No verifier entry point takes this object or its hidden wires.
pub struct TensorCommitment {
    policy: Policy,
    wires: Vec<F>,
    columns: wire::Columns,
}

impl TensorCommitment {
    /// Commit actual (unpadded) wires. `public` must be sorted, unique, in bounds,
    /// and equal to the committed values. The caller declares circuit zero gates;
    /// padding after `wires.len()` is separately and automatically public zero.
    pub fn new(wires: &[F], log_n: usize, public: &[(usize, F)]) -> Result<Self> {
        let policy = Policy::new(log_n, wires.len(), public)?;
        if !wires.iter().all(|&v| canonical(v)) || public.iter().any(|&(i, v)| wires[i] != v) {
            return Err(reject("tensor input wires"));
        }
        let columns = wire::Columns::new(policy.shape, wires)?;
        Ok(Self { policy, wires: wires.to_vec(), columns })
    }

    /// Full SHAKE256-512 Merkle root to bind before the first GKR challenge.
    pub fn root(&self) -> [u8; 64] { self.columns.root() }

    /// Generate original v1 bytes for the ordered `(u, v)` points and values.
    /// Refuses noncanonical coordinates, wrong point sizes or false evaluations.
    pub fn open(&self, statement_id: &[u8; 32], points: [&[F]; 2], claims: [F; 2]) -> Result<Vec<u8>> {
        let s = self.policy.shape;
        let (t, weights) = self.policy.challenges(&self.root(), statement_id, points, claims)?;
        let mut out = Vec::with_capacity(self.policy.opening_bytes());
        out.extend_from_slice(HEADER);
        let mut combined = vec![F::zero(); s.cols];
        for (k, w) in weights.iter().enumerate() {
            combined.fill(F::zero());
            for (row, &weight) in self.wires.chunks(s.cols).zip(w) {
                for (slot, &v) in combined.iter_mut().zip(row) { *slot += weight * v; }
            }
            if k != 0 { check_terminal(&combined, &points[k-1][..s.low_bits()], claims[k-1])?; }
            out.push(ROLES[k]);
            wire::write_fields(&mut out, &combined);
        }
        for &r in &self.policy.disclosed {
            out.push(b'R');
            out.extend_from_slice(&(r as u32).to_be_bytes());
            let start = (r*s.cols).min(s.wire_len);
            let end = ((r+1)*s.cols).min(s.wire_len);
            wire::write_fields(&mut out, &self.wires[start..end]);
            out.resize(out.len() + 16*(s.cols - (end-start)), 0);
        }
        for q in wire::queries(t, &out, s.width()) { self.columns.write(s, q, &mut out); }
        Ok(out)
    }
}

/// Counts from an accepted opening. Disclosed rows include padding-only rows;
/// the three combination rows and all repeated column paths count in the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TensorOpeningStats {
    /// Number of entire input coefficient rows sent in addition to the combinations.
    pub public_rows: usize,
    /// Number of authenticated shared draws, including repeated indices.
    pub query_count: usize,
    /// Exact number of original bytes consumed, including Merkle siblings and tags.
    pub opening_bytes: usize,
}

/// Verify original opening bytes against external policy and GKR-replayed claims.
/// `wire_len` is the actual circuit input-layer length, not its padded capacity.
/// The caller supplies the expected root; the proof cannot install it or a shape.
pub fn verify_opening(
    root: &[u8; 64], log_n: usize, wire_len: usize, public: &[(usize, F)], statement_id: &[u8; 32],
    points: [&[F]; 2], claims: [F; 2], opening: &[u8],
) -> Result<TensorOpeningStats> {
    let policy = Policy::new(log_n, wire_len, public)?;
    if opening.len() != policy.opening_bytes() { return Err(reject("tensor opening length")); }
    let s = policy.shape;
    let (t, weights) = policy.challenges(root, statement_id, points, claims)?;
    let mut tail = opening;
    wire::expect(&mut tail, HEADER)?;
    let domain = FFTDomain::new(s.height())?;
    let mut encoded = Vec::with_capacity(3 + policy.disclosed.len());
    let mut declarations = public;
    for k in 0..3 + policy.disclosed.len() {
        let disclosed = k.checked_sub(3).map(|i| policy.disclosed[i]);
        if let Some(r) = disclosed {
            wire::expect(&mut tail, b"R")?;
            wire::expect(&mut tail, &(r as u32).to_be_bytes())?;
        } else {
            wire::expect(&mut tail, &[ROLES[k]])?;
        }
        let mut row = Vec::with_capacity(s.width());
        for _ in 0..s.cols { row.push(read_field(&mut tail)?); }
        if let Some(r) = disclosed {
            while let Some((&(i, value), rest)) = declarations.split_first() {
                if i / s.cols != r { break; }
                if row[i % s.cols] != value { return Err(reject("tensor public wire")); }
                declarations = rest;
            }
            let used = s.wire_len.saturating_sub(r*s.cols).min(s.cols);
            if row[used..].iter().any(|v| !v.is_zero()) { return Err(reject("tensor padding")); }
        } else if k != 0 {
            check_terminal(&row, &points[k-1][..s.low_bits()], claims[k-1])?;
        }
        row.resize(s.width(), F::zero());
        domain.fft_in_place(&mut row);
        encoded.push(row);
    }
    let frames = &opening[..opening.len() - tail.len()];
    let mut column = vec![F::zero(); s.rows];
    for q in wire::queries(t, frames, s.width()) {
        let mut raw = wire::authenticated_column(s, q, root, &mut tail)?;
        for v in &mut column { *v = read_field(&mut raw)?; }
        check_column(q, &column, &weights, &encoded, &policy.disclosed)?;
    }
    if !tail.is_empty() { return Err(reject("tensor trailing bytes")); }
    Ok(TensorOpeningStats { public_rows: policy.disclosed.len(), query_count: QUERY_COUNT, opening_bytes: opening.len() })
}
