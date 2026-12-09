//! Non-hiding Goldilocks research decider. The original tensor frame is verified natively;
//! its root-bound arithmetic reduction is folded. This is neither a P128 profile nor an extractor.
//! The strict wire carries the v4 linearization and every NIFS message, each original CCCS,
//! the final LCCCS and its coefficient opening. It never carries a selectable CCS or matrix key.

use anyhow::{anyhow, ensure, Context, Result};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT as R, GoldilocksRingPoly};
use devirgo::{gkr::tensor_gkr::VerifiedTensorGkr, FieldElement, LayeredCircuit};
use latticefold::{
    arith::{Instance, Witness, CCCS, CCS, LCCCS},
    commitment::AjtaiCommitmentScheme,
    decomposition_parameters::DecompositionParams,
    nifs::{
        linearization::{utils::compute_u, LFLinearizationProver, LFLinearizationVerifier,
            LinearizationProof, LinearizationProver, LinearizationVerifier},
        LFProof, NIFSProver, NIFSVerifier,
    },
    transcript::poseidon::PoseidonTranscript,
    utils::sumcheck::utils::build_eq_x_r_vec,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Sha3_256};

use crate::aggregation::{DefaultDecompositionParams as DP, AGGREGATED_PROOF_FORMAT_VERSION};
use crate::pipeline::sample_ajtai_scheme;
use crate::r1cs_adapter::R1CSAdapter;

type Sponge = PoseidonTranscript<R, GoldilocksChallengeSet>;
const TAG: &[u8; 8] = b"LB-FLD-2";
const OPENING: &[u8; 8] = b"LB-OPN-1";
const KAPPA: usize = 4;
const TAU: usize = 3; // 24 coefficient coordinates / 8 CRT components
const RING_BYTES: usize = 24 * 8;
const GOLDILOCKS: u64 = 0xffff_ffff_0000_0001;
const MAX_INSTANCES: usize = 64;
const MAX_PUBLIC: usize = 4096;
// A future native epoch or different gadget parameters require a separately named suite.
const _: () = assert!(AGGREGATED_PROOF_FORMAT_VERSION == 4 && DP::L == 5 && DP::B == 32_768
    && DP::K == 15 && DP::B_SMALL == 2);
/// Maximum size of a complete strict frame, not just its public trace.
pub const MAX_STRICT_FOLD_BYTES: usize = 64 << 20;
/// Maximum number of columns of the explicit four-row matrix (48 MiB at the ceiling).
pub const MAX_STRICT_SETUP_WIDTH: usize = 1 << 16;

/// Immutable reduction and native parameter identity, independent of any instance or proof.
pub fn relation_id() -> [u8; 32] {
    Sha3_256::digest(concat!("LB/strict/tensor-gkr-shake256-m61-v2/exact-r1cs/ordered-public-digests/",
        "goldilocks24/poseidon/v4/L5-B32768-K15-b2/full-opening/v2")).into()
}

/// Verifier-installed public parameters. Construction does not allocate a commitment matrix.
#[derive(Clone, Debug)]
pub struct StrictSetup {
    matrix_seed: [u8; 32],
    width: usize,
    max_abs: u64,
}

impl StrictSetup {
    /// Install an exact matrix width and inclusive coefficient cap. Native limbs also require |c| < B.
    pub fn new(seed: [u8; 32], width: usize, max_abs: u64) -> Result<Self> {
        ensure!(width > 0 && width % DP::L == 0 && width <= MAX_STRICT_SETUP_WIDTH,
            "strict Goldilocks setup width {width} exceeds or does not fit the admitted decomposition shape");
        ensure!((1..=DP::B as u64).contains(&max_abs), "unsupported Goldilocks coefficient bound");
        // Pinned Matrix::rand samples each NTT component of each entry in row-major order.
        let matrix_seed = Sha3_256::new()
            .chain_update(b"LB/Ajtai/Goldilocks24/row-major/ChaCha20-rand0.8-ark0.4/v1")
            .chain_update(relation_id()).chain_update((KAPPA as u64).to_le_bytes())
            .chain_update((width as u64).to_le_bytes()).chain_update(seed).finalize().into();
        Ok(Self { matrix_seed, width, max_abs })
    }

    /// Bind the matrix derivation and local coefficient limit before choosing the L1 statement.
    pub fn id(&self) -> [u8; 32] {
        Sha3_256::new().chain_update(b"LB/strict/goldilocks/setup/v1")
            .chain_update(self.matrix_seed).chain_update(self.max_abs.to_le_bytes()).finalize().into()
    }

    /// Maximum input table even a single-layer reduction could fit. More layers only add cost.
    /// This negative admission gate never substitutes for checking the exact verified width.
    pub fn max_tensor_input_wires(&self) -> usize {
        (0..=devirgo::research_tensor::MAX_LOG_N).rev()
            .find(|&n| (1 + layer_witness_len(n, n)) * DP::L as u128 <= self.width as u128)
            .map_or(0, |n| 1 << n)
    }

    fn expand(&self) -> AjtaiCommitmentScheme<R> {
        sample_ajtai_scheme(KAPPA, self.width, &mut ChaCha20Rng::from_seed(self.matrix_seed))
    }
}

// In the exact adapter a ranged scalar has its value, 61 bits and 61 prefix products.
const RANGE: u128 = 1 + 2 * 61;
const MUL: u128 = 8 + 61 + 30 + 32 + 2;

fn layer_witness_len(phase1: usize, phase2: usize) -> u128 {
    const ROUND: u128 = 11 * RANGE + 3 * MUL + 5 + 3;
    let phase = |n: usize| {
        let n = n as u128;
        // Claimed sum and final value even at zero rounds; no next claim on the last round.
        2 * RANGE + ROUND * n + RANGE * n.saturating_sub(1)
    };
    3 * RANGE + MUL + phase(phase1) + phase(phase2)
}

/// Exact matrix width from the native original's shape, without allocating its R1CS or key.
/// This reports even an inadmissible width so an offline caller can account for its refusal.
pub fn expected_tensor_width(verified: &VerifiedTensorGkr) -> Result<usize> {
    let layers = &verified.proof().layer_proofs;
    ensure!(!layers.is_empty(), "empty exact reduction");
    // Terminal input plus two-combiner transitions; the application suffix is entirely public.
    let w = 1 + (layers.len() - 1) as u128 * (4 * RANGE + 2 * MUL + 1)
        + layers.iter().map(|p| layer_witness_len(p.phase1_proof.round_proofs.len(),
            p.phase2_proof.round_proofs.len())).sum::<u128>();
    Ok(usize::try_from(w * DP::L as u128)?)
}

// The bridge's SHAKE256 context grammar: u64 BE length followed by bytes for each field.
fn fold_context(context: &[u8; 64]) -> [u8; 32] {
    use sha3::{digest::{ExtendableOutput, Update}, Shake256};
    let mut h = Shake256::default();
    for field in [b"LB/strict/fold-context/v1".as_slice(), context.as_slice()] {
        h.update(&(field.len() as u64).to_be_bytes());
        h.update(field);
    }
    let mut digest = [0; 32];
    h.finalize_xof_into(&mut digest);
    digest
}

/// An externally verified original and its independently synthesized arithmetic application.
/// No constructor accepts an R1CS, CCS, commitment or digest from a foreign folding frame.
pub struct StrictInstance {
    ccs: CCS<R>,
    public: Vec<R>,
    witness: Vec<R>,
    r1cs_id: [u8; 32],
    statement: [u8; 32],
    original: [u8; 32],
    context: [u8; 32],
}

impl StrictInstance {
    /// Recommit the explicit inputs and derive the application label from the verified L1 context.
    pub fn from_verified_tensor(verified: &VerifiedTensorGkr, circuit: LayeredCircuit,
        inputs: Vec<FieldElement>) -> Result<Self> {
        let width = expected_tensor_width(verified)?;
        ensure!(width <= MAX_STRICT_SETUP_WIDTH,
            "exact tensor reduction needs {width} matrix columns; limit {MAX_STRICT_SETUP_WIDTH}");
        ensure!(verified.matches_circuit(&circuit), "circuit differs from verified tensor original");
        // Two evaluations do not uniquely identify an explicit input table. Recommit it.
        // Public row declarations affect the opening, not the column Merkle root.
        let log_n = circuit.input_layer().context("missing verified input layer")?.bit_length;
        let root = devirgo::research_tensor::TensorCommitment::new(&inputs, log_n, &[])?.root();
        ensure!(root == *verified.input_root(), "explicit inputs differ from tensor commitment");
        let context = fold_context(verified.context());
        let mut suffix = Vec::with_capacity(16);
        for digest in [&context, verified.proof_digest()] {
            for limb in digest.chunks_exact(4) {
                suffix.push(R::from(u32::from_le_bytes(limb.try_into()?)));
            }
        }
        let a = R1CSAdapter::<R>::new(Default::default())
            .convert_verified_tensor(verified, circuit, inputs, suffix.clone())?;
        ensure!(a.public_inputs.ends_with(&suffix) && a.public_inputs.len() == a.r1cs.l
            && a.r1cs.l <= MAX_PUBLIC && a.witness.len() == width / DP::L
            && a.r1cs.A.ncols == a.r1cs.l + 1 + a.witness.len()
            && a.r1cs.A.nrows <= width.next_power_of_two(), "unsupported exact relation shape");
        a.r1cs.check_relation(&a.z).context("independent exact R1CS is not satisfied")?;
        Ok(Self {
            ccs: CCS::from_r1cs_padded(a.r1cs, a.witness.len(), DP::L),
            public: a.public_inputs, witness: a.witness, r1cs_id: a.relation_fingerprint,
            statement: *verified.statement_id(), original: *verified.proof_digest(), context,
        })
    }

    /// Required number of matrix columns; use only for independently admitted originals.
    pub fn width(&self) -> usize { self.witness.len() * DP::L }
}

fn binding(setup: &StrictSetup, instances: &[StrictInstance]) -> Result<[u8; 32]> {
    ensure!((1..=MAX_INSTANCES).contains(&instances.len()), "unsupported strict fold count");
    let first = &instances[0];
    ensure!(setup.width == first.width(), "original does not fit the installed matrix");
    ensure!(instances.len() == 1 || first.ccs.m <= (1 << 15), "multi-fold exceeds native NIFS work cap");
    // 5 x the setup cap admits MAX_INSTANCES = 64 originals of the smallest (4,975-column) circuit.
    ensure!(instances.len() * setup.width <= 5 * MAX_STRICT_SETUP_WIDTH,
        "total original commitment work exceeds limit");
    // Shape and full matrices, not just a prover-provided fingerprint, select a homogeneous batch.
    let mut h = Sha3_256::new().chain_update(b"LB/strict/goldilocks/ordered-originals/v1")
        .chain_update(relation_id()).chain_update(setup.id()).chain_update((instances.len() as u64).to_le_bytes());
    for (i, original) in instances.iter().enumerate() {
        ensure!(i == 0 || (original.r1cs_id == first.r1cs_id && original.ccs == first.ccs),
            "strict fold requires identical independently synthesized relations");
        h.update(original.context);
        h.update(original.statement);
        h.update(original.original);
        h.update(original.r1cs_id);
    }
    Ok(h.finalize().into())
}

fn put<T: CanonicalSerialize>(out: &mut Vec<u8>, x: &T) -> Result<()> {
    x.serialize_compressed(out).map_err(|e| anyhow!("canonical Goldilocks encoding: {e}"))
}

fn put_rings(out: &mut Vec<u8>, groups: &[&[R]]) -> Result<()> {
    for group in groups { for x in *group { put(out, x)?; } }
    Ok(())
}

fn claims(acc: &LCCCS<R>) -> [&[R]; 6] {
    [&acc.r, &acc.v, acc.cm.as_ref(), &acc.u, &acc.x_w, std::slice::from_ref(&acc.h)]
}

fn put_proof<T: CanonicalSerialize>(out: &mut Vec<u8>, proof: &T) -> Result<()> {
    let n = proof.compressed_size();
    ensure!(n <= MAX_STRICT_FOLD_BYTES.saturating_sub(out.len() + 4), "fold trace exceeds byte limit");
    out.extend_from_slice(&u32::try_from(n)?.to_le_bytes());
    put(out, proof)
}

/// Each coefficient-form ring is exactly 24 canonical little-endian Goldilocks residues.
fn check_norm(coefficients: &[u8], max_abs: u64) -> Result<()> {
    let bound = max_abs.min(DP::B as u64 - 1);
    for limb in coefficients.chunks_exact(8) {
        let x = u64::from_le_bytes(limb.try_into()?);
        ensure!(x <= bound || (GOLDILOCKS - bound..GOLDILOCKS).contains(&x),
            "noncanonical or over-bound final opening coefficient");
    }
    Ok(())
}

/// Produce genuine v4 native linearization/NIFS messages using the installed matrix, then
/// disclose the final decomposed witness. The native Poseidon challenge grammar is unchanged.
pub fn produce(setup: &StrictSetup, instances: &[StrictInstance]) -> Result<Vec<u8>> {
    let id = binding(setup, instances)?;
    let ccs = &instances[0].ccs;
    let size = frame_size(setup, ccs, instances.len())?;
    let scheme = setup.expand();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(TAG);
    out.extend_from_slice(&AGGREGATED_PROOF_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&setup.id());
    out.extend_from_slice(&id);
    let commit = |i: &StrictInstance| -> Result<_> {
        let w = Witness::<R>::from_w_ccs::<DP>(i.witness.clone());
        let cm = w.commit::<DP>(&scheme)?;
        Ok((CCCS { cm, x_ccs: i.public.clone() }, w))
    };
    let (initial, mut w) = commit(&instances[0])?;
    put_rings(&mut out, &[initial.cm.as_ref(), &initial.x_ccs])?;
    let (mut acc, lin) = LFLinearizationProver::<R, Sponge>::prove(&initial, &w,
        &mut Sponge::default(), ccs)?;
    put_proof(&mut out, &lin)?;
    for instance in &instances[1..] {
        let (incoming, next_witness) = commit(instance)?;
        put_rings(&mut out, &[incoming.cm.as_ref(), &incoming.x_ccs])?;
        let (next, folded_witness, proof) = NIFSProver::<R, DP, Sponge>::prove(
            &acc, &w, &incoming, &next_witness, &mut Sponge::default(), ccs, &scheme)?;
        put_proof(&mut out, &proof)?;
        acc = next;
        w = folded_witness;
    }
    put_rings(&mut out, &claims(&acc))?;
    out.extend_from_slice(OPENING);
    let start = out.len();
    for poly in &w.f_coeff { put(&mut out, poly)?; }
    ensure!(out.len() == size, "upstream native trace shape differs from strict format");
    check_norm(&out[start..], setup.max_abs)?;
    Ok(out)
}

// Ark's nested array decoder is not an input boundary. Check every length against the
// external CCS and every field limb against the modulus before invoking that decoder.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(n).context("truncated strict fold")?;
        self.0 = rest;
        Ok(value)
    }

    fn expect(&mut self, value: &[u8]) -> Result<()> {
        ensure!(self.take(value.len())? == value, "strict fold binding or encoding mismatch");
        Ok(())
    }

    fn vector(&mut self, n: usize) -> Result<()> {
        self.expect(&(n as u64).to_le_bytes())?;
        for limb in self.take(n * RING_BYTES)?.chunks_exact(8) {
            ensure!(u64::from_le_bytes(limb.try_into()?) < GOLDILOCKS, "noncanonical native proof field limb");
        }
        Ok(())
    }

    fn table(&mut self, rows: usize, cols: usize) -> Result<()> {
        self.expect(&(rows as u64).to_le_bytes())?;
        for _ in 0..rows { self.vector(cols)?; }
        Ok(())
    }

    fn native_proof(&mut self, ccs: &CCS<R>, folded: bool) -> Result<&'a [u8]> {
        let n = u32::from_le_bytes(self.take(4)?.try_into()?) as usize;
        let bytes = self.take(n)?;
        let mut p = Reader(bytes);
        p.table(ccs.s, ccs.d + 2)?; // degree d+1: evaluations at 0..=d+1
        p.vector(TAU)?;
        p.vector(ccs.t)?;
        if folded {
            for _ in 0..2 { // left and right radix decompositions
                for cols in [ccs.t, TAU, ccs.l + 1, KAPPA] { p.table(DP::K, cols)?; }
            }
            p.table(ccs.s, 2 * DP::B_SMALL + 1)?;
            p.table(2 * DP::K, TAU)?;
            p.table(2 * DP::K, ccs.t)?;
        }
        ensure!(p.0.is_empty(), "trailing native proof data");
        Ok(bytes)
    }
}

fn frame_size(setup: &StrictSetup, ccs: &CCS<R>, count: usize) -> Result<usize> {
    // Parameters come only from capped, independently synthesized originals. u64 also on ILP32.
    let vector = |n: usize| 8 + n as u64 * RING_BYTES as u64;
    let table = |n: usize, m: usize| 8 + n as u64 * vector(m);
    let lin = table(ccs.s, ccs.d + 2) + vector(TAU) + vector(ccs.t);
    let dec: u64 = [ccs.t, TAU, ccs.l + 1, KAPPA].into_iter().map(|c| table(DP::K, c)).sum();
    let fold = lin + 2 * dec + table(ccs.s, 2 * DP::B_SMALL + 1)
        + table(2 * DP::K, TAU) + table(2 * DP::K, ccs.t);
    let public = (ccs.l + KAPPA) as u64 * RING_BYTES as u64;
    let end = (ccs.s + TAU + KAPPA + ccs.t + ccs.l + 1 + setup.width) as u64 * RING_BYTES as u64;
    let size = 8 + 4 + 64 + count as u64 * (4 + public) + lin + (count - 1) as u64 * fold + 8 + end;
    ensure!(size <= MAX_STRICT_FOLD_BYTES as u64, "strict fold exceeds byte limit");
    Ok(size as usize)
}

fn decode<T: CanonicalDeserialize>(mut bytes: &[u8]) -> Result<T> {
    let t = T::deserialize_compressed(&mut bytes).map_err(|e| anyhow!("invalid canonical field or proof: {e}"))?;
    ensure!(bytes.is_empty(), "unconsumed canonical encoding");
    Ok(t)
}

fn check_rings(bytes: &[u8], groups: &[&[R]]) -> Result<()> {
    let mut read = Reader(bytes);
    let mut buf = [0; RING_BYTES];
    for group in groups {
        for x in *group {
            x.serialize_compressed(&mut buf[..]).map_err(|e| anyhow!("canonical ring: {e}"))?;
            read.expect(&buf)?;
        }
    }
    ensure!(read.0.is_empty(), "unexpected public claim dimensions");
    Ok(())
}

/// Verify the ordered originals against the externally installed key, replay all v4 messages
/// and decide the final commitment, f-hat and matrix evaluations on one disclosed opening.
pub fn verify(setup: &StrictSetup, instances: &[StrictInstance], frame: &[u8]) -> Result<()> {
    ensure!(frame.len() <= MAX_STRICT_FOLD_BYTES, "oversized strict fold");
    let id = binding(setup, instances)?;
    let ccs = &instances[0].ccs;
    ensure!(frame.len() == frame_size(setup, ccs, instances.len())?, "invalid strict fold length");
    let mut r = Reader(frame);
    r.expect(TAG)?;
    r.expect(&AGGREGATED_PROOF_FORMAT_VERSION.to_le_bytes())?;
    r.expect(&setup.id())?;
    r.expect(&id)?;
    let mut records = Vec::with_capacity(instances.len());
    for idx in 0..instances.len() {
        let public = r.take((KAPPA + ccs.l) * RING_BYTES)?;
        records.push((public, r.native_proof(ccs, idx != 0)?));
    }
    let end = r.take((ccs.s + TAU + KAPPA + ccs.t + ccs.l + 1) * RING_BYTES)?;
    r.expect(OPENING)?;
    let coeffs = r.take(setup.width * RING_BYTES)?;
    ensure!(r.0.is_empty(), "trailing strict fold data");
    check_norm(coeffs, setup.max_abs)?;

    let scheme = setup.expand();
    let original_cccs = |i: &StrictInstance, encoded: &[u8]| -> Result<_> {
        let cm = scheme.decompose_and_commit_ntt::<DP>(i.witness.clone())?;
        check_rings(encoded, &[cm.as_ref(), &i.public])?;
        Ok(CCCS { cm, x_ccs: i.public.clone() })
    };
    let (public, proof) = records[0];
    let mut acc = LFLinearizationVerifier::<R, Sponge>::verify(
        &original_cccs(&instances[0], public)?, &decode::<LinearizationProof<R>>(proof)?,
        &mut Sponge::default(), ccs)?;
    for (&(public, proof), instance) in records[1..].iter().zip(&instances[1..]) {
        acc = NIFSVerifier::<R, DP, Sponge>::verify(&acc, &original_cccs(instance, public)?,
            &decode::<LFProof<R>>(proof)?, &mut Sponge::default(), ccs)?;
    }
    check_rings(end, &claims(&acc))?;
    let f = coeffs.chunks_exact(RING_BYTES).map(decode::<GoldilocksRingPoly>).collect::<Result<_>>()?;
    decide(&scheme, ccs, &acc, &Witness::<R>::from_f_coeff::<DP>(f))
}

fn decide(scheme: &AjtaiCommitmentScheme<R>, ccs: &CCS<R>, acc: &LCCCS<R>, opening: &Witness<R>) -> Result<()> {
    ensure!(opening.commit::<DP>(scheme)? == acc.cm, "invalid final Ajtai opening");
    ensure!(compute_u(&opening.f_hat, &acc.r)? == acc.v, "invalid final witness evaluation");
    let z = acc.get_z_vector(&opening.w_ccs); // x_w || h || radix-B recomposition
    // The pinned crate exports its multilinear equality weights, but not calculate_Mz_mles.
    // Evaluate all sparse M_j*z on the same basis without materializing three dense tables.
    let eq = build_eq_x_r_vec(&acc.r).map_err(|e| anyhow!("invalid final evaluation point: {e}"))?;
    ensure!(eq.len() == ccs.m && acc.u.len() == ccs.t, "invalid final CCS shape");
    for (matrix, &claim) in ccs.M.iter().zip(&acc.u) {
        let value: R = matrix.coeffs.iter().zip(&eq).filter(|(row, _)| !row.is_empty())
            .map(|(row, weight)| row.iter().map(|(c, j)| *c * z[*j]).sum::<R>() * weight).sum();
        ensure!(value == claim, "invalid final CCS evaluation");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use latticefold::arith::r1cs::{to_F_matrix, R1CS};

    // An independently specified nonzero relation: public square = opening * opening.
    // Different rows of the fold may have different public values and witnesses.
    fn square(n: usize) -> StrictInstance {
        let r1cs = R1CS {
            l: 1,
            A: to_F_matrix(vec![vec![0, 0, 1]]),
            B: to_F_matrix(vec![vec![0, 0, 1]]),
            C: to_F_matrix(vec![vec![1, 0, 0]]),
        };
        StrictInstance {
            ccs: CCS::from_r1cs_padded(r1cs, 1, DP::L),
            public: vec![R::from((n * n) as u64)], witness: vec![R::from(n as u64)],
            r1cs_id: [0x31; 32], statement: [n as u8; 32], original: [n as u8 + 1; 32], context: [2; 32],
        }
    }

    #[test]
    fn strict_setup_reproduces_the_independent_chacha20_matrix_column() {
        // OpenSSL ChaCha20 at counter/stream zero, 24 accepted u64 draws per NTT element.
        // Each accepted Montgomery limb x decodes as x*(2^64)^-1 mod Goldilocks.
        let scheme = StrictSetup::new([3; 32], 5, 7).unwrap().expand();
        let mut e = [R::from(0u64); 5];
        e[0] = R::from(1u64);
        let col = scheme.commit(&e).unwrap();
        let mut bytes = Vec::new();
        put_rings(&mut bytes, &[col.as_ref()]).unwrap();
        let digest: [u8; 32] = Sha3_256::digest(bytes).into();
        assert_eq!(digest, [
            0x0e, 0x5f, 0xb3, 0x9d, 0x53, 0xff, 0xd4, 0x52, 0xaf, 0x08, 0xe0, 0x95, 0xbd, 0xb9, 0xca, 0xba,
            0x16, 0xe7, 0x37, 0x56, 0x6c, 0x0e, 0xc5, 0xae, 0x76, 0xa5, 0x6b, 0x4f, 0x2d, 0x48, 0x78, 0xa5,
        ]);
    }

    #[test]
    fn strict_single_decides_selected_opening_not_just_a_replayed_trace() {
        let instance = [square(7)];
        let key = StrictSetup::new([3; 32], 5, 32_767).unwrap();
        let mut bytes = produce(&key, &instance).unwrap();
        verify(&key, &instance, &bytes).unwrap();
        bytes[..8].copy_from_slice(b"LB-FLD-1");
        assert!(verify(&key, &instance, &bytes).is_err());
        bytes[..8].copy_from_slice(TAG);
        assert!(verify(&StrictSetup::new([4; 32], 5, 32_767).unwrap(), &instance, &bytes).is_err());
        assert!(verify(&key, &[square(9)], &bytes).is_err());
        // Change one canonical, still in-bound coefficient while keeping the whole trace intact.
        let last = bytes.len() - 8;
        bytes[last..].copy_from_slice(&1u64.to_le_bytes());
        assert!(verify(&key, &instance, &bytes).is_err());
        assert!(produce(&StrictSetup::new([3; 32], 5, 6).unwrap(), &instance).is_err());
        bytes.truncate(last);
        assert!(verify(&key, &instance, &bytes).is_err());
    }

    #[test]
    fn strict_two_folds_require_every_ordered_original_and_its_concrete_relation() {
        let key = StrictSetup::new([5; 32], 5, 32_767).unwrap();
        let mut originals = [square(2), square(3), square(4)];
        let frame = produce(&key, &originals).unwrap();
        verify(&key, &originals, &frame).unwrap();
        originals.swap(1, 2);
        assert!(verify(&key, &originals, &frame).is_err());
        originals.swap(1, 2);
        originals[2].context[0] ^= 1;
        assert!(verify(&key, &originals, &frame).is_err());
        originals[2].context[0] ^= 1;
        originals[2].ccs.M[2].coeffs[0][0].0 = R::from(2u64);
        assert!(produce(&key, &originals).is_err());
    }

    #[test]
    fn strict_native_table_checks_field_limbs_in_nested_rows() {
        let mut encoded = Vec::new();
        put(&mut encoded, &vec![vec![R::from(0u64); 2]; 2]).unwrap();
        let last = encoded.len() - 8;
        for (value, canonical) in [(GOLDILOCKS - 1, true), (GOLDILOCKS, false), (u64::MAX, false)] {
            encoded[last..].copy_from_slice(&value.to_le_bytes());
            assert_eq!(Reader(&encoded).table(2, 2).is_ok(), canonical);
        }
    }

    #[test]
    fn strict_v4_nifs_replays_distinct_verified_tensor_originals_in_order() {
        use devirgo::{gkr::tensor_gkr, Gate, GKRProver, GKRVerifier, Layer};

        // One live input and one multiplication: 995 private rings, five limbs each.
        let key = StrictSetup::new([5; 32], 4_975, 32_767).unwrap();
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![Gate::input(0)]));
        circuit.add_layer(Layer::new(vec![Gate::mul(0, 0)]));
        let original = |x: u64, context: &[u8; 64]| {
            let inputs = [FieldElement::new(x)];
            let public = [(0, inputs[0])];
            let outputs = [inputs[0] * inputs[0]];
            let mut prover = GKRProver::new(circuit.clone());
            let frame = tensor_gkr::prove(&mut prover, context, &inputs, &public, &outputs).unwrap();
            let mut verifier = GKRVerifier::new(prover.into_circuit());
            let verified = tensor_gkr::verify_for_folding(&mut verifier, context, &public, &outputs,
                frame.as_bytes()).unwrap();
            StrictInstance::from_verified_tensor(&verified, verifier.into_circuit(), inputs.into()).unwrap()
        };
        let first_context = std::array::from_fn(|i| i as u8);
        let mut second_context = first_context;
        second_context[63] ^= 1;
        let mut originals = [original(2, &first_context), original(3, &second_context)];
        // Independent hashlib.shake_256 over length-prefixed domain and bytes 0..63.
        assert_eq!(originals[0].context, [
            0x1c, 0xa9, 0x5d, 0xd3, 0x6b, 0xca, 0x45, 0xff, 0x36, 0x7a, 0x4d, 0x73, 0xb1, 0xa7, 0x85, 0x14,
            0x16, 0xf5, 0x2c, 0x2c, 0xeb, 0xd8, 0xec, 0x2e, 0x23, 0xad, 0x9c, 0xb9, 0xd9, 0x39, 0x2e, 0x02,
        ]);
        assert_ne!(originals[0].context, originals[1].context);
        assert_ne!(originals[0].original, originals[1].original);
        let frame = produce(&key, &originals).unwrap();
        verify(&key, &originals, &frame).unwrap();
        originals.swap(0, 1);
        assert!(verify(&key, &originals, &frame).is_err());
        originals.swap(0, 1);
        // Same second input/output, honestly re-proved under a different application context.
        originals[1] = original(3, &first_context);
        assert!(verify(&key, &originals, &frame).is_err());
    }

    #[test]
    fn strict_opening_checks_both_evaluation_vectors_against_the_same_witness() {
        let instance = square(3);
        let scheme = StrictSetup::new([4; 32], 5, 31).unwrap().expand();
        let opening = Witness::from_w_ccs::<DP>(instance.witness);
        let initial = CCCS { cm: opening.commit::<DP>(&scheme).unwrap(), x_ccs: instance.public };
        let (mut acc, _) = LFLinearizationProver::<R, Sponge>::prove(&initial, &opening,
            &mut Sponge::default(), &instance.ccs).unwrap();
        let one = R::from(1u64);
        acc.v[0] += one;
        assert!(decide(&scheme, &instance.ccs, &acc, &opening).is_err());
        acc.v[0] -= one;
        acc.u[0] += one;
        assert!(decide(&scheme, &instance.ccs, &acc, &opening).is_err());
    }

    #[test]
    fn strict_setup_refuses_oversized_input_layout_before_circuit_synthesis() {
        assert_eq!(StrictSetup::new([7; 32], 5, 1).unwrap().max_tensor_input_wires(), 0);
        assert_eq!(StrictSetup::new([7; 32], 22_570, 1).unwrap().max_tensor_input_wires(), 1);
        assert_eq!(StrictSetup::new([7; 32], 22_575, 1).unwrap().max_tensor_input_wires(), 2);
        assert_eq!(StrictSetup::new([7; 32], 65_535, 1).unwrap().max_tensor_input_wires(), 8);
        assert!(StrictSetup::new([7; 32], 65_540, 1).is_err());
    }

    #[test]
    fn strict_tensor_rebuild_counts_the_original_before_allocating_its_ccs() {
        use devirgo::{gkr::tensor_gkr, Gate, GKRProver, GKRVerifier, Layer};
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![Gate::input(0), Gate::input(1)]));
        circuit.add_layer(Layer::new(vec![Gate::add(0, 1)]));
        let inputs = [FieldElement::new(2), FieldElement::new(3)];
        let public = [(0, inputs[0]), (1, inputs[1])];
        let outputs = [FieldElement::new(5)];
        let mut prover = GKRProver::new(circuit);
        let frame = tensor_gkr::prove(&mut prover, &[8; 64], &inputs, &public, &outputs).unwrap();
        let mut verifier = GKRVerifier::new(prover.into_circuit());
        let verified = tensor_gkr::verify_for_folding(&mut verifier, &[8; 64], &public, &outputs, frame.as_bytes()).unwrap();
        let width = expected_tensor_width(&verified).unwrap();
        let circuit = verifier.into_circuit();
        assert!(StrictInstance::from_verified_tensor(&verified, circuit.clone(),
            vec![inputs[1], inputs[0]]).is_err()); // same output; different input root
        let mut rewired = circuit.clone();
        rewired.layers[1].gates[0] = Gate::add(1, 0);
        assert!(StrictInstance::from_verified_tensor(&verified, rewired, inputs.to_vec()).is_err());
        let original = StrictInstance::from_verified_tensor(&verified, circuit.clone(), inputs.to_vec()).unwrap();
        assert_eq!(original.width(), width);
        let key = StrictSetup::new([7; 32], width, 32_767).unwrap();
        assert_eq!(key.max_tensor_input_wires(), inputs.len());
        let packet = produce(&key, std::slice::from_ref(&original)).unwrap();
        verify(&key, std::slice::from_ref(&original), &packet).unwrap();
        let wrong_key = StrictSetup::new([8; 32], width, 32_767).unwrap();
        assert!(verify(&wrong_key, std::slice::from_ref(&original), &packet).is_err());
        drop(original);

        // Reusing the tensor domain bytes does not upgrade an explicit-input v3 proof or
        // remove the legacy v4 relation's constant-equality check on its public suffix.
        let raw = crate::r1cs_adapter::GKRVerifierStatement::with_transcript_domain(circuit,
            inputs.to_vec(), verified.transcript_domain());
        let mut prover = GKRProver::new(raw.circuit.clone());
        prover.evaluate(&inputs).unwrap();
        let proof = prover.prove(&mut devirgo::hash::Transcript::new(raw.transcript_domain())).unwrap();
        let mut adapted = R1CSAdapter::<R>::with_defaults()
            .convert_gkr_proof_production_with_statement_and_public_input_suffix(&proof, &raw,
                &outputs, vec![R::from(9u64)]).unwrap();
        adapted.r1cs.check_relation(&adapted.z).unwrap();
        adapted.z[adapted.r1cs.l - 1] += R::from(1u64);
        assert!(adapted.r1cs.check_relation(&adapted.z).is_err());
    }
}
