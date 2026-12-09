//! Offline univariate binary FRI component, independent of the bridge verifier.
//!
//! In the existing Fp2 basis (`i^2=-1`), let `g=2147483648+1033321771269002680*i`.
//! The first generator is `omega=g^(2^(62-k))` ([`FieldElement::get_root_of_unity`]).
//! For layer `j`, absorb its root under `fri/root`, index `j`, then sample its
//! octic challenge under `fri/fold`, index `j`. The wire echo is checked, not
//! reabsorbed. Absorb the final constant under `fri/final`, index `r`, then draw
//! the complete position stream under `fri/query`, index zero.
//!
//! The caller pins three public identities, the input word's Merkle root, the domain
//! size `N=2^k` and query count `Q`. The degree bound is **strictly less than N/16**.
//! The domain is the order-N subgroup of Fp2 in natural exponent order. Starting
//! with generator `omega`, each round uses the squared domain and folds the pair
//! `(a,b)=(f(x),f(-x))` to `(a+b)/2 + beta*(a-b)/(2*x)`. There are `r=k-4`
//! roots/fold challenges, then a single constant on the remaining 16-point domain.
//! Each root precedes its challenge; the constant precedes *all* query draws.
//!
//! **Component wire v1.** With the [`Transcript`] grammar, the header is Init then
//! `frame("research/univariate-binary-fri/v1", 0, u(k)||u(Q))`. Next, for each
//! layer in order: 64-byte root and a 64-byte canonical echo of its rederived
//! challenge. Then the 64-byte final constant. For each of the Q ordered draws:
//! `u(position)` and, for each layer, the ordered 64-byte values `a,b`, followed
//! by exactly `k-layer-1` 64-byte siblings from leaf to root. No padding, counts,
//! orientation flags, deduplication or trailing bytes. The initial exponent index
//! selects a pair modulo N/2; its low bits determine path directions. The next
//! layer uses that pair index as its exponent. Leaf = SHAKE256(lp(leaf tag) ||
//! u(layer) || u(pair index) || a || b, 64); internal node = SHAKE256(lp(node tag)
//! || u(layer) || u(height above leaves) || left || right, 64). Tags are
//! `PiUniv-FRI-v1/leaf` and `PiUniv-FRI-v1/node`.
//!
//! This is plain, non-hiding FRI on a separately committed **univariate word**.
//! There is no GKR MLE reduction, DEEP quotient, proof of knowledge, concrete
//! QROM bound, gateway integration or value-bearing authority. A successful
//! sample is not a proof that every evaluation has the claimed degree. The
//! manuscript's packed-byte model is not this component's serialization.

mod field;
pub(crate) mod merkle;
mod transcript;

pub use field::Fp8;
pub use transcript::{Bindings, Transcript, PROFILE_ID};

use crate::field::{Field, FieldElement};
use merkle::Layer;

/// An entire 512-bit SHAKE output; distinct from the crate's legacy HashDigest.
pub type Digest = [u8; 64];

const SUITE: &[u8] = b"research/univariate-binary-fri/v1";
const HEADER_LEN: usize = 8 + transcript::FS.len() + 8 + PROFILE_ID.len() + 3 * 64
    + 8 + SUITE.len() + 8 + 8 + 16;
const LOG_BLOWUP: usize = 4;
const LOG_DOMAIN: std::ops::RangeInclusive<u8> = 5..=26;

/// Wire, public-policy and algebra errors for the isolated research component.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("unsupported domain or query count")]
    Parameters,
    #[error("unexpected word or proof length")]
    Shape,
    #[error("wire header disagrees with public profile, identities or parameters")]
    Header,
    #[error("empty role is reserved for transcript commands")]
    EmptyRole,
    #[error("noncanonical base-field coordinate")]
    Coordinate,
    #[error("input root disagrees with external commitment")]
    InputRoot,
    #[error("fold challenge disagrees with transcript")]
    Challenge,
    #[error("incorrect query position")]
    Position,
    #[error("invalid binary Merkle path")]
    MerklePath,
    #[error("authenticated values disagree across a fold")]
    Fold,
    #[error("fold disagrees with the final constant")]
    FinalDegree,
}

/// Verifier policy, supplied independently rather than parsed out of a proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parameters {
    log_domain: u8,
    queries: u16,
}

impl Parameters {
    /// Requires 5..=26 domain bits (at least one fold) and 1..=256 draws.
    /// The query ceiling bounds component work; it is not a security bound.
    pub fn new(log_domain: u8, queries: u16) -> Result<Self, Error> {
        if !LOG_DOMAIN.contains(&log_domain) || !(1..=256).contains(&queries) {
            return Err(Error::Parameters);
        }
        Ok(Self { log_domain, queries })
    }

    fn wire(self) -> [u8; 16] {
        let mut wire = [0; 16];
        wire[..8].copy_from_slice(&u64::from(self.log_domain).to_be_bytes());
        wire[8..].copy_from_slice(&u64::from(self.queries).to_be_bytes());
        wire
    }

    fn rounds(self) -> usize {
        usize::from(self.log_domain) - LOG_BLOWUP
    }

    fn omega(self) -> FieldElement {
        FieldElement::get_root_of_unity(usize::from(self.log_domain))
    }

    /// Order for an externally constructed evaluation word: 1, omega, ..., omega^(N-1).
    pub fn domain_points(self) -> impl ExactSizeIterator<Item = Fp8> {
        let omega = self.omega();
        let mut point = FieldElement::one();
        (0..(1usize << self.log_domain)).map(move |_| {
            let current = Fp8::embed(point);
            point *= omega;
            current
        })
    }

    fn query_bytes(self) -> usize {
        8 + (0..self.rounds()).map(|i| 64 * (2 + usize::from(self.log_domain) - i - 1)).sum::<usize>()
    }

    pub(crate) fn proof_bytes(self) -> usize {
        HEADER_LEN + 128 * self.rounds() + 64 + usize::from(self.queries) * self.query_bytes()
    }

    pub(crate) fn queries(self) -> usize {
        usize::from(self.queries)
    }
}

fn header(ids: &Bindings, params: Parameters, mut put: impl FnMut(&[u8])) {
    ids.init(&mut put);
    transcript::frame(SUITE, 0, &params.wire(), &mut put);
}

fn start(ids: &Bindings, params: Parameters) -> Transcript {
    let mut t = Transcript::new(ids);
    t.absorb(SUITE, 0, &params.wire()).expect("nonempty component role");
    t
}

fn fold_challenge(t: &mut Transcript, round: usize, root: &Digest) -> Result<Fp8, Error> {
    t.absorb(b"fri/root", round as u64, root)?;
    t.field_challenge(b"fri/fold", round as u64)
}

fn positions(t: &mut Transcript, params: Parameters, constant: Fp8) -> Result<Vec<u32>, Error> {
    t.absorb(b"fri/final", params.rounds() as u64, &constant.to_bytes())?;
    t.query_positions(b"fri/query", 0, params)
}

fn fold(a: Fp8, b: Fp8, beta: Fp8, inverse_x: FieldElement) -> Fp8 {
    // 2^60 is 1/2 modulo 2^61-1; x is always a nonzero subgroup point.
    (a + b + beta * (a - b).scale(inverse_x)).scale(FieldElement::new(1 << 60))
}

/// A committed input word. Its root can be pinned independently of the proof.
/// Construction allocates the full first Merkle tree and is for offline use.
pub struct CommittedWord(Layer);

impl CommittedWord {
    /// Commits the supplied evaluations (not coefficients) in natural exponent order.
    pub fn new(values: Vec<Fp8>) -> Result<Self, Error> {
        if !values.len().is_power_of_two() || !LOG_DOMAIN.contains(&(values.len().ilog2() as u8)) {
            return Err(Error::Shape);
        }
        Ok(Self(Layer::new(0, values)))
    }

    /// Returns the complete input commitment, shared across Q settings for this word.
    pub fn root(&self) -> Digest {
        self.0.root()
    }

    /// Writes the layer-0 pair at `pair_index` and its authentication path (see [`merkle::read_pair`]).
    pub(crate) fn write_opening(&self, pair_index: usize, out: &mut Vec<u8>) {
        self.0.write_pair(pair_index, out);
    }

    /// Produces canonical component bytes. Rejects a nonconstant terminal layer.
    /// An honest producer-side degree check does not replace verifier-side fold checks.
    pub fn prove(&self, ids: &Bindings, params: Parameters) -> Result<Vec<u8>, Error> {
        self.prove_with_positions(ids, params).map(|(proof, _)| proof)
    }

    /// As [`Self::prove`], also returning the drawn input positions in order.
    pub(crate) fn prove_with_positions(&self, ids: &Bindings, params: Parameters) -> Result<(Vec<u8>, Vec<u32>), Error> {
        if self.0.values.len() != 1usize << params.log_domain {
            return Err(Error::Shape);
        }
        let mut proof = Vec::with_capacity(params.proof_bytes());
        header(ids, params, |p| proof.extend_from_slice(p));
        let mut t = start(ids, params);
        let mut layers = Vec::with_capacity(params.rounds() - 1);
        let mut inverse_omega = params.omega().inv().expect("nonzero domain generator");
        let constant = loop {
            let i = layers.len();
            let layer = layers.last().unwrap_or(&self.0);
            let root = layer.root();
            let beta = fold_challenge(&mut t, i, &root)?;
            proof.extend_from_slice(&root);
            proof.extend_from_slice(&beta.to_bytes());

            let mut inverse_x = FieldElement::one();
            let (lo, hi) = layer.values.split_at(layer.values.len() / 2);
            let mut folded = lo.iter().zip(hi).map(|(&a, &b)| {
                let value = fold(a, b, beta, inverse_x);
                inverse_x *= inverse_omega;
                value
            });
            if i + 1 == params.rounds() {
                let c = folded.next().expect("final domain has sixteen points");
                if folded.any(|v| v != c) {
                    return Err(Error::FinalDegree);
                }
                break c;
            }
            let next = Layer::new(i + 1, folded.collect());
            layers.push(next);
            inverse_omega *= inverse_omega;
        };
        proof.extend_from_slice(&constant.to_bytes());
        let drawn = positions(&mut t, params, constant)?;
        for &pos in &drawn {
            proof.extend_from_slice(&u64::from(pos).to_be_bytes());
            let mut j = pos as usize;
            for layer in std::iter::once(&self.0).chain(&layers) {
                j %= layer.values.len() / 2;
                layer.write_pair(j, &mut proof);
            }
        }
        Ok((proof, drawn))
    }
}

fn take<'a, const N: usize>(bytes: &mut &'a [u8]) -> Result<&'a [u8; N], Error> {
    let (value, rest) = bytes.split_first_chunk::<N>().ok_or(Error::Shape)?;
    *bytes = rest;
    Ok(value)
}

struct Round<'a> {
    root: &'a Digest,
    beta: Fp8,
    inverse_omega: FieldElement,
    height: usize,
}

fn read_commitments<'a>(bytes: &mut &'a [u8], params: Parameters, input_root: &Digest, t: &mut Transcript) -> Result<(Vec<Round<'a>>, Fp8), Error> {
    let mut inverse_omega = params.omega().inv().expect("nonzero domain generator");
    let mut rounds = Vec::with_capacity(params.rounds());
    for i in 0..params.rounds() {
        let root = take(bytes)?;
        if i == 0 && root != input_root {
            return Err(Error::InputRoot);
        }
        let beta = fold_challenge(t, i, root)?;
        if take::<64>(bytes)? != &beta.to_bytes() {
            return Err(Error::Challenge);
        }
        rounds.push(Round { root, beta, inverse_omega, height: usize::from(params.log_domain) - i - 1 });
        inverse_omega *= inverse_omega;
    }
    Ok((rounds, Fp8::from_bytes(take(bytes)?)?))
}

fn verify_query(bytes: &mut &[u8], mut pos: usize, rounds: &[Round<'_>], constant: Fp8) -> Result<(Fp8, Fp8), Error> {
    let mut carry = None;
    let mut first = None;
    for (i, r) in rounds.iter().enumerate() {
        let half = 1usize << r.height;
        let j = pos % half;
        let (a, b) = merkle::read_pair(bytes, i, r.height, j, r.root)?;
        first.get_or_insert((a, b));
        let selected = if pos < half { a } else { b };
        if carry.is_some_and(|v| v != selected) {
            return Err(Error::Fold);
        }
        carry = Some(fold(a, b, r.beta, r.inverse_omega.pow(j as u64)));
        pos = j;
    }
    if carry != Some(constant) {
        return Err(Error::FinalDegree);
    }
    first.ok_or(Error::Shape)
}

/// Counts from a completed original-byte verification, not advertised proof metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedQueries {
    checked_queries: usize,
    authenticated_paths: usize,
}

impl VerifiedQueries {
    /// Counts checked draws with replacement, not distinct domain positions.
    pub fn checked_queries(self) -> usize {
        self.checked_queries
    }

    /// Counts full paths whose 512-bit roots matched (one per layer per draw).
    pub fn authenticated_paths(self) -> usize {
        self.authenticated_paths
    }
}

/// Verifies the exact component bytes against external identities, policy and input root.
/// Returns counters only after all expected openings, folds, terminal checks and EOF.
/// Never derive `input_root` from the proof under verification.
pub fn verify(ids: &Bindings, params: Parameters, input_root: &Digest, proof: &[u8]) -> Result<VerifiedQueries, Error> {
    let first = verify_with_first_layer(ids, params, input_root, proof)?;
    Ok(VerifiedQueries { checked_queries: first.len(), authenticated_paths: first.len() * params.rounds() })
}

/// As [`verify`], returning each draw's position and its authenticated layer-0 pair
/// `(f(omega^j), f(-omega^j))`, `j = position mod N/2`, for a caller-side consistency check.
pub(crate) fn verify_with_first_layer(ids: &Bindings, params: Parameters, input_root: &Digest, proof: &[u8])
    -> Result<Vec<(u32, Fp8, Fp8)>, Error>
{
    if proof.len() != params.proof_bytes() {
        return Err(Error::Shape);
    }
    let mut tail = Some(proof);
    header(ids, params, |part| tail = tail.and_then(|s| s.strip_prefix(part)));
    let mut bytes = tail.ok_or(Error::Header)?;
    let mut t = start(ids, params);
    let (rounds, constant) = read_commitments(&mut bytes, params, input_root, &mut t)?;
    let drawn = positions(&mut t, params, constant)?;
    let mut first = Vec::with_capacity(drawn.len());
    for expected in drawn {
        let from_wire = u64::from_be_bytes(*take(&mut bytes)?);
        if from_wire != u64::from(expected) {
            return Err(Error::Position);
        }
        let (a, b) = verify_query(&mut bytes, expected as usize, &rounds, constant)?;
        first.push((expected, a, b));
    }
    if !bytes.is_empty() {
        return Err(Error::Shape);
    }
    Ok(first)
}

#[cfg(test)]
mod tests;
