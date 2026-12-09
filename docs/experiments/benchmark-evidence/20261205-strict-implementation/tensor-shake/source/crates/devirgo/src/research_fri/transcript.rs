use super::{Digest, Error, Fp8, Parameters};
use sha3::{digest::{ExtendableOutput, Update}, Shake256};

pub(super) const FS: &[u8] = b"PiUniv-FS-v2";
/// Exact ASCII profile field in the transcript grammar. Not an execution allowlist.
pub const PROFILE_ID: &[u8] = b"P128";

pub(super) fn lp(bytes: &[u8], put: &mut impl FnMut(&[u8])) {
    put(&(bytes.len() as u64).to_be_bytes());
    put(bytes);
}

pub(super) fn frame(role: &[u8], i: u64, message: &[u8], put: &mut impl FnMut(&[u8])) {
    lp(role, put);
    put(&i.to_be_bytes());
    lp(message, put);
}

/// Public identities established by the caller, never learned from proof bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bindings {
    /// Digest of the intended relation fingerprint.
    pub relation: Digest,
    /// Digest of the intended public statement.
    pub statement: Digest,
    /// Digest of the intended public input vector.
    pub public_inputs: Digest,
}

impl Bindings {
    /// Hashes already-canonical public bytes with separate identity domains.
    /// Each digest is SHAKE256(lp(label) || lp(content), 64). This operation
    /// does not canonicalise application data or establish where it came from.
    pub fn from_canonical(relation: &[u8], statement: &[u8], public_inputs: &[u8]) -> Self {
        fn digest(label: &[u8], content: &[u8]) -> Digest {
            let mut h = Shake256::default();
            lp(label, &mut |p| h.update(p));
            lp(content, &mut |p| h.update(p));
            let mut result = [0; 64];
            h.finalize_xof_into(&mut result);
            result
        }
        Self {
            relation: digest(b"PiUniv-P128/relation", relation),
            statement: digest(b"PiUniv-P128/statement", statement),
            public_inputs: digest(b"PiUniv-P128/public-inputs", public_inputs),
        }
    }

    pub(super) fn init(&self, put: &mut impl FnMut(&[u8])) {
        lp(FS, put);
        lp(PROFILE_ID, put);
        put(&self.relation);
        put(&self.statement);
        put(&self.public_inputs);
    }
}

/// Sequential public SHAKE256 prefix/fork/ratchet; not a proved QROM duplex.
///
/// `u(n)` is u64 big-endian, `lp(b) = u(len(b)) || b`. Start with prefix
/// `lp("PiUniv-FS-v2") || lp("P128") || relation || statement || public_inputs`.
/// Append each message as `lp(role) || u(i) || lp(message)`; roles cannot be empty.
/// A challenge command is `u(0) || op || lp(distribution) || lp(role) || u(i)
/// || u(width_in_bits) || u(count)`. The empty role encoding is reserved for
/// commands. Squeeze `ceil(width*count/8)` bytes from SHAKE256 on a **copy**
/// of the prefix with command `op='F'` appended. Ratchet the original prefix
/// by appending command `op='R'` and `lp(all squeezed bytes)`, including any
/// unused final bits. The next message or challenge sees that entire prefix.
/// The consuming protocol fixes the roles, indices and order; proof metadata
/// cannot select roles in the binary FRI verifier.
#[derive(Clone)]
pub struct Transcript {
    prefix: Shake256,
}

impl Transcript {
    /// Starts a fresh prefix with exactly the three external 64-byte identities.
    pub fn new(bindings: &Bindings) -> Self {
        let mut prefix = Shake256::default();
        bindings.init(&mut |p| prefix.update(p));
        Self { prefix }
    }

    /// Appends one prover message, including its non-empty role, index and length.
    pub fn absorb(&mut self, role: &[u8], i: u64, message: &[u8]) -> Result<(), Error> {
        if role.is_empty() {
            return Err(Error::EmptyRole);
        }
        frame(role, i, message, &mut |p| self.prefix.update(p));
        Ok(())
    }

    fn squeeze(&mut self, role: &[u8], i: u64, kind: &[u8], width: u64, count: u64, out: &mut [u8]) -> Result<(), Error> {
        if role.is_empty() {
            return Err(Error::EmptyRole);
        }
        let command = |state: &mut Shake256, op: u8| {
            state.update(&0u64.to_be_bytes());
            state.update(&[op]);
            lp(kind, &mut |p| state.update(p));
            lp(role, &mut |p| state.update(p));
            state.update(&i.to_be_bytes());
            state.update(&width.to_be_bytes());
            state.update(&count.to_be_bytes());
        };
        let mut fork = self.prefix.clone();
        command(&mut fork, b'F');
        fork.finalize_xof_into(out);
        command(&mut self.prefix, b'R');
        lp(out, &mut |p| self.prefix.update(p));
        Ok(())
    }

    /// Takes eight successive 48-byte big-endian chunks of one XOF stream and
    /// reduces each mod p. The coordinates are independent in the ideal stream
    /// model, not exactly uniform after reduction. None is projected away.
    pub fn field_challenge(&mut self, role: &[u8], i: u64) -> Result<Fp8, Error> {
        let mut bytes = [0; 384];
        self.squeeze(role, i, b"fp8/mod-p", 384, 8, &mut bytes)?;
        Ok(Fp8::from_xof(&bytes))
    }

    /// Reads consecutive log-domain-bit positions, MSB first, with replacement.
    /// Bits after the last position are discarded, not reused for another draw.
    pub fn query_positions(&mut self, role: &[u8], i: u64, params: Parameters) -> Result<Vec<u32>, Error> {
        let bits = usize::from(params.log_domain);
        let count = usize::from(params.queries);
        let mut stream = vec![0; (bits * count).div_ceil(8)];
        self.squeeze(role, i, b"index-bits", bits as u64, count as u64, &mut stream)?;
        let mut cursor = 0;
        Ok((0..count).map(|_| {
            let mut pos = 0;
            for _ in 0..bits {
                pos = (pos << 1) | u32::from((stream[cursor / 8] >> (7 - cursor % 8)) & 1);
                cursor += 1;
            }
            pos
        }).collect())
    }
}
