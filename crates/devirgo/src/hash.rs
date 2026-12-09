//! Cryptographic Hash Functions for deVirgo
//!
//! This module provides hash functions used for:
//! - Merkle tree commitments
//! - Fiat-Shamir transcript generation
//! - Random oracle instantiation
//!
//! ## Hash Functions
//!
//! - **Poseidon** (default): Algebraic hash optimized for R1CS circuits (~300 constraints/hash)
//! - SHA3-256: Legacy support (expensive in-circuit, ~25K constraints/hash)
//! - BLAKE3: Fast alternative for non-circuit use

#[path = "shake_transcript.rs"]
mod shake_transcript;
pub(crate) use shake_transcript::ShakeTranscript;

use crate::field::FieldElement;
use crate::poseidon::{PoseidonHasher, PoseidonTranscript};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::fmt;

/// Size of hash digest in bytes (256 bits = 32 bytes)
pub const DIGEST_SIZE: usize = 32;

/// A cryptographic hash digest
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashDigest {
    pub bytes: [u8; DIGEST_SIZE],
}

impl HashDigest {
    /// Create a new digest from bytes
    pub fn new(bytes: [u8; DIGEST_SIZE]) -> Self {
        Self { bytes }
    }

    /// Create a zero digest
    pub fn zero() -> Self {
        Self {
            bytes: [0u8; DIGEST_SIZE],
        }
    }

    /// Check if digest is zero
    pub fn is_zero(&self) -> bool {
        self.bytes.iter().all(|&b| b == 0)
    }

    /// Create a digest from bytes
    pub fn from_bytes(bytes: [u8; DIGEST_SIZE]) -> Self {
        Self { bytes }
    }

    /// Get the bytes of the digest
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Convert to a field element (for challenges)
    pub fn to_field_element(&self) -> FieldElement {
        // Take first 8 bytes as a u64, then reduce modulo p
        let val = u64::from_le_bytes(self.bytes[0..8].try_into().unwrap());
        FieldElement::new(val)
    }

    /// Convert to multiple field elements (when more randomness needed)
    pub fn to_field_elements(&self, count: usize) -> Vec<FieldElement> {
        let mut result = Vec::with_capacity(count);
        let mut hasher = Sha3_256::new();

        for i in 0..count {
            hasher.update(self.bytes);
            hasher.update((i as u64).to_le_bytes());
            let digest: [u8; 32] = hasher.finalize_reset().into();
            let val = u64::from_le_bytes(digest[0..8].try_into().unwrap());
            result.push(FieldElement::new(val));
        }

        result
    }

    /// XOR two digests
    pub fn xor(&self, other: &HashDigest) -> HashDigest {
        let mut result = [0u8; DIGEST_SIZE];
        for i in 0..DIGEST_SIZE {
            result[i] = self.bytes[i] ^ other.bytes[i];
        }
        HashDigest { bytes: result }
    }
}

impl fmt::Debug for HashDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x")?;
        for byte in self.bytes.iter().take(8) {
            write!(f, "{:02x}", byte)?;
        }
        write!(f, "...")
    }
}

impl fmt::Display for HashDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl AsRef<[u8]> for HashDigest {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// Hash function trait
pub trait Hasher {
    /// Hash arbitrary bytes
    fn hash(data: &[u8]) -> HashDigest;

    /// Hash two digests (for Merkle tree internal nodes)
    fn hash_two(left: &HashDigest, right: &HashDigest) -> HashDigest;

    /// Hash a field element
    fn hash_field_element(elem: &FieldElement) -> HashDigest;

    /// Hash multiple field elements
    fn hash_field_elements(elems: &[FieldElement]) -> HashDigest;
}

/// SHA3-256 hasher (default, matches original Virgo)
pub struct Sha3Hasher;

impl Hasher for Sha3Hasher {
    fn hash(data: &[u8]) -> HashDigest {
        let mut hasher = Sha3_256::new();
        hasher.update(data);
        let result: [u8; 32] = hasher.finalize().into();
        HashDigest { bytes: result }
    }

    fn hash_two(left: &HashDigest, right: &HashDigest) -> HashDigest {
        let mut hasher = Sha3_256::new();
        hasher.update(left.bytes);
        hasher.update(right.bytes);
        let result: [u8; 32] = hasher.finalize().into();
        HashDigest { bytes: result }
    }

    fn hash_field_element(elem: &FieldElement) -> HashDigest {
        let mut hasher = Sha3_256::new();
        hasher.update(elem.real.to_le_bytes());
        hasher.update(elem.img.to_le_bytes());
        let result: [u8; 32] = hasher.finalize().into();
        HashDigest { bytes: result }
    }

    fn hash_field_elements(elems: &[FieldElement]) -> HashDigest {
        let mut hasher = Sha3_256::new();
        for elem in elems {
            hasher.update(elem.real.to_le_bytes());
            hasher.update(elem.img.to_le_bytes());
        }
        let result: [u8; 32] = hasher.finalize().into();
        HashDigest { bytes: result }
    }
}

/// BLAKE3 hasher (faster alternative)
pub struct Blake3Hasher;

impl Hasher for Blake3Hasher {
    fn hash(data: &[u8]) -> HashDigest {
        let hash = blake3::hash(data);
        let bytes: [u8; 32] = *hash.as_bytes();
        HashDigest { bytes }
    }

    fn hash_two(left: &HashDigest, right: &HashDigest) -> HashDigest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&left.bytes);
        hasher.update(&right.bytes);
        let hash = hasher.finalize();
        HashDigest {
            bytes: *hash.as_bytes(),
        }
    }

    fn hash_field_element(elem: &FieldElement) -> HashDigest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&elem.real.to_le_bytes());
        hasher.update(&elem.img.to_le_bytes());
        let hash = hasher.finalize();
        HashDigest {
            bytes: *hash.as_bytes(),
        }
    }

    fn hash_field_elements(elems: &[FieldElement]) -> HashDigest {
        let mut hasher = blake3::Hasher::new();
        for elem in elems {
            hasher.update(&elem.real.to_le_bytes());
            hasher.update(&elem.img.to_le_bytes());
        }
        let hash = hasher.finalize();
        HashDigest {
            bytes: *hash.as_bytes(),
        }
    }
}

/// Fiat-Shamir transcript with an explicitly chosen protocol constructor. `new`
/// preserves the historical Poseidon grammar; `new_shake256` is the research
/// tensor GKR grammar. Neither is the octic P128 transcript.
#[derive(Clone)]
pub struct Transcript {
    inner: Engine,
}

#[derive(Clone)]
enum Engine {
    Legacy(PoseidonTranscript),
    Shake(ShakeTranscript),
}

impl Transcript {
    /// Create the byte-compatible archival Poseidon transcript.
    pub fn new(domain_separator: &[u8]) -> Self {
        Self {
            inner: Engine::Legacy(PoseidonTranscript::new(domain_separator)),
        }
    }

    /// Create a sequential FIPS 202 SHAKE256 transcript with uniform M61 base-field challenges.
    pub fn new_shake256(domain: &[u8]) -> Self {
        Self { inner: Engine::Shake(ShakeTranscript::new(domain)) }
    }

    /// SHAKE256 transcript whose challenges are uniform in Fp2 (both coordinates sampled).
    pub fn new_shake256_fp2(domain: &[u8]) -> Self {
        Self { inner: Engine::Shake(ShakeTranscript::new_fp2(domain)) }
    }

    pub(crate) fn is_shake256(&self) -> bool {
        matches!(self.inner, Engine::Shake(_))
    }

    /// Append a message to the transcript
    pub fn append_message(&mut self, label: &[u8], message: &[u8]) {
        match &mut self.inner {
            Engine::Legacy(t) => t.append_message(label, message),
            Engine::Shake(t) => t.record(b'M', label, message),
        }
    }

    /// Append a field element to the transcript
    pub fn append_field_element(&mut self, label: &[u8], elem: &FieldElement) {
        match &mut self.inner {
            Engine::Legacy(t) => t.append_field_element(label, elem),
            Engine::Shake(t) => t.record(b'F', label, &crate::research_tensor::field_bytes(*elem)),
        }
    }

    /// Append multiple field elements
    pub fn append_field_elements(&mut self, label: &[u8], elems: &[FieldElement]) {
        match &mut self.inner {
            Engine::Legacy(t) => t.append_field_elements(label, elems),
            Engine::Shake(t) => t.fields(label, elems),
        }
    }

    /// Append a hash digest
    pub fn append_digest(&mut self, label: &[u8], digest: &HashDigest) {
        match &mut self.inner {
            Engine::Legacy(t) => t.append_digest(label, digest),
            Engine::Shake(t) => t.record(b'H', label, digest.as_bytes()),
        }
    }

    /// Get a challenge field element
    pub fn challenge(&mut self, label: &[u8]) -> FieldElement {
        match &mut self.inner {
            Engine::Legacy(t) => t.challenge(label),
            Engine::Shake(t) => t.challenge(label),
        }
    }

    /// Get a challenge field element (alias for challenge with empty label)
    pub fn challenge_field_element(&mut self) -> FieldElement {
        self.challenge(b"")
    }

    /// Get multiple challenge field elements
    pub fn challenge_vector(&mut self, label: &[u8], count: usize) -> Vec<FieldElement> {
        match &mut self.inner {
            Engine::Legacy(t) => t.challenge_vector(label, count),
            Engine::Shake(t) => t.challenge_vector(label, count),
        }
    }

    /// Fork the transcript (create an independent copy)
    pub fn fork(&self, fork_label: &[u8]) -> Self {
        let inner = match &self.inner {
            Engine::Legacy(t) => Engine::Legacy(t.fork(fork_label)),
            Engine::Shake(t) => {
                let mut fork = t.clone();
                fork.record(b'K', fork_label, b"");
                Engine::Shake(fork)
            }
        };
        Self { inner }
    }

    /// Bind the protocol, statement and real (unpadded) public outputs before drawing points.
    pub fn gkr_output_points(
        &mut self,
        statement_hash: &[u8; 32],
        outputs: &[FieldElement],
        bits: usize,
    ) -> (Vec<FieldElement>, Vec<FieldElement>) {
        let protocol = match &self.inner {
            Engine::Shake(t) if t.is_fp2() => crate::gkr::rs_gkr::TAG,
            Engine::Shake(_) => crate::gkr::tensor_gkr::TAG,
            Engine::Legacy(_) => &crate::gkr::GkrTranscriptV3::TAG,
        };
        self.append_message(b"gkr_protocol", protocol);
        self.append_message(b"gkr_statement", statement_hash);
        self.append_field_elements(b"gkr_outputs", outputs);
        let r_0 = self.challenge_vector(b"gkr_init_r0", bits);
        let r_1 = self.challenge_vector(b"gkr_init_r1", bits);
        (r_0, r_1)
    }

    /// Bind the first opening before any phase-two polynomial or challenge.
    pub fn gkr_bind_u(&mut self, value: &FieldElement) {
        self.append_field_element(b"gkr_v_u", value);
    }

    /// Bind the second opening before combining the two claims.
    pub fn gkr_bind_v(&mut self, value: &FieldElement) {
        self.append_field_element(b"gkr_v_v", value);
    }

    /// Draw distinct sequential M61 scalars in v2; preserve the historical
    /// single Poseidon anchor and role expansion only in the archival grammar.
    pub fn gkr_combiners(&mut self) -> (FieldElement, FieldElement) {
        if let Engine::Shake(t) = &mut self.inner {
            return (t.challenge(b"gkr_alpha"), t.challenge(b"gkr_beta"));
        }
        let [alpha, beta] = self.fs_step_expand(b"gkr_alpha_beta", [b"alpha", b"beta"]);
        (alpha, beta)
    }

    fn fs_step_expand<const N: usize>(
        &mut self,
        step: &[u8],
        roles: [&[u8]; N],
    ) -> [FieldElement; N] {
        let anchor = self.challenge(step);
        let mut hash = sha3::Sha3_512::new();
        hash.update(crate::gkr::GkrTranscriptV3::TAG);
        hash.update(step);
        hash.update(anchor.real.to_be_bytes());
        hash.update(anchor.img.to_be_bytes());
        let binding: [u8; 64] = hash.finalize().into();
        roles.map(|role| {
            use sha3::digest::{ExtendableOutput, Update, XofReader};
            let mut xof = sha3::Shake256::default();
            xof.update(b"LBFS|");
            xof.update(role);
            xof.update(&binding);
            let mut stream = xof.finalize_xof();
            loop {
                let mut bytes = [0; 8];
                stream.read(&mut bytes);
                let word = u64::from_be_bytes(bytes) & crate::constants::MERSENNE_61_PRIME;
                if word != crate::constants::MERSENNE_61_PRIME {
                    break FieldElement::new(word);
                }
            }
        })
    }
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new(b"default")
    }
}

// ============================================================================
// Default Hasher (Poseidon)
// ============================================================================

/// Default hasher type for the system (Poseidon for recursion efficiency)
pub type DefaultHasher = PoseidonHasherWrapper;

/// Wrapper around PoseidonHasher to implement the Hasher trait
pub struct PoseidonHasherWrapper;

impl Hasher for PoseidonHasherWrapper {
    fn hash(data: &[u8]) -> HashDigest {
        PoseidonHasher::hash(data)
    }

    fn hash_two(left: &HashDigest, right: &HashDigest) -> HashDigest {
        PoseidonHasher::hash_two(left, right)
    }

    fn hash_field_element(elem: &FieldElement) -> HashDigest {
        PoseidonHasher::hash_field_element(elem)
    }

    fn hash_field_elements(elems: &[FieldElement]) -> HashDigest {
        PoseidonHasher::hash_field_elements(elems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha3_hash() {
        let data = b"hello world";
        let digest1 = Sha3Hasher::hash(data);
        let digest2 = Sha3Hasher::hash(data);
        assert_eq!(digest1, digest2);

        let different_data = b"hello world!";
        let digest3 = Sha3Hasher::hash(different_data);
        assert_ne!(digest1, digest3);
    }

    #[test]
    fn test_poseidon_hash() {
        let data = b"hello world";
        let digest1 = PoseidonHasherWrapper::hash(data);
        let digest2 = PoseidonHasherWrapper::hash(data);
        assert_eq!(digest1, digest2);

        let different_data = b"hello world!";
        let digest3 = PoseidonHasherWrapper::hash(different_data);
        assert_ne!(digest1, digest3);
    }

    #[test]
    fn test_hash_two() {
        let left = DefaultHasher::hash(b"left");
        let right = DefaultHasher::hash(b"right");
        let combined = DefaultHasher::hash_two(&left, &right);

        // Should be deterministic
        let combined2 = DefaultHasher::hash_two(&left, &right);
        assert_eq!(combined, combined2);

        // Order matters
        let combined_rev = DefaultHasher::hash_two(&right, &left);
        assert_ne!(combined, combined_rev);
    }

    #[test]
    fn test_transcript_poseidon() {
        let mut transcript = Transcript::new(b"test-protocol");

        transcript.append_field_element(b"input", &FieldElement::new(42));
        let challenge1 = transcript.challenge(b"round1");

        // Same inputs should give same challenge
        let mut transcript2 = Transcript::new(b"test-protocol");
        transcript2.append_field_element(b"input", &FieldElement::new(42));
        let challenge2 = transcript2.challenge(b"round1");

        assert_eq!(challenge1, challenge2);
    }

    #[test]
    fn test_transcript_different_inputs() {
        let mut t1 = Transcript::new(b"test");
        let mut t2 = Transcript::new(b"test");

        t1.append_field_element(b"input", &FieldElement::new(42));
        t2.append_field_element(b"input", &FieldElement::new(43));

        let c1 = t1.challenge(b"round1");
        let c2 = t2.challenge(b"round1");

        assert_ne!(c1, c2);
    }

    #[test]
    fn test_digest_to_field_element() {
        let digest = DefaultHasher::hash(b"test");
        let elem = digest.to_field_element();

        // Should be consistent
        let elem2 = digest.to_field_element();
        assert_eq!(elem, elem2);
    }
}


#[cfg(test)]
mod fs_step_tests {
    use super::*;

    #[test]
    fn shake256_sequential_gkr_hashlib_vector() {
        // Independent Python hashlib.shake_256 vectors for the grammar in shake_transcript.rs.
        let mut t = Transcript::new_shake256(b"LB/TENSOR-GKR/SHAKE256-M61-FP2/v2").fork(b"kat\0fork");
        t.append_digest(b"digest", &HashDigest::new([0x17; 32]));
        let (u, v) = t.gkr_output_points(&[0x42; 32], &[FieldElement::new_ext(3, 5), FieldElement::new_ext(7, 11)], 2);
        assert_eq!(u, [624230637891439926, 1910692441051363988].map(FieldElement::new));
        assert_eq!(v, [958009189328070223, 569612950016366730].map(FieldElement::new));
        assert_eq!(t.gkr_combiners(), (FieldElement::new(800660820594024095), FieldElement::new(1452203674777561525)));
        t.gkr_bind_u(&FieldElement::new_ext(2, 17));
        for (role, value) in [(b"p2_eval0", (3, 23)), (b"p2_eval1", (5, 29)), (b"p2_eval2", (7, 31))] {
            t.append_field_element(role, &FieldElement::new_ext(value.0, value.1));
        }
        assert_eq!(t.challenge(b"p2_r"), FieldElement::new(78851102664071325));
        t.gkr_bind_v(&FieldElement::new_ext(11, 37));
        assert_eq!(t.gkr_combiners(), (FieldElement::new(2162014713308732588), FieldElement::new(786372518322694159)));
    }

    #[test]
    fn shake256_lengths_roles_and_vector_arity_are_bound() {
        let start = Transcript::new_shake256(b"app");
        let sample = |mut t: Transcript| t.challenge(b"r");
        let message = |domain: &[u8], role: &[u8], body: &[u8]| {
            let mut t = Transcript::new_shake256(domain);
            t.append_message(role, body);
            sample(t)
        };
        let a = message(b"app", b"a", b"bc");
        assert_ne!(a, message(b"app", b"ab", b"c"));
        assert_ne!(a, message(b"app", b"a", b"bc\0"));
        assert_ne!(a, message(b"app\0", b"a", b"bc"));
        let field = FieldElement::new_ext(1, 2);
        let mut t = start.clone();
        t.append_field_element(b"v", &field);
        let mut v = start.clone();
        v.append_field_elements(b"v", &[field]);
        assert_ne!(sample(t), sample(v));
        assert_ne!(start.clone().challenge(b"v"), start.clone().challenge_vector(b"v", 1)[0]);
        assert_ne!(start.clone().challenge_vector(b"v", 1)[0], start.clone().challenge_vector(b"v", 2)[0]);
        let mut empty = start.clone();
        empty.challenge_vector(b"v", 0);
        assert_ne!(sample(start), sample(empty));
    }

    #[test]
    fn prototype_combiners_use_separate_roles() {
        let transcript = Transcript::new(b"application");
        let [alpha] = transcript.clone().fs_step_expand(b"gkr_alpha_beta", [b"alpha"]);
        let [beta] = transcript.clone().fs_step_expand(b"gkr_alpha_beta", [b"beta"]);
        assert_ne!(alpha, beta);
        assert_eq!(transcript.clone().gkr_combiners(), (alpha, beta));
    }

    #[test]
    fn prototype_output_points_bind_statement_and_claim() {
        let points = |statement: u8, claim: u64| {
            Transcript::new(b"app").gkr_output_points(&[statement; 32], &[FieldElement::new(claim)], 2)
        };
        let original = points(1, 7);
        assert_ne!(original, points(2, 7));
        assert_ne!(original, points(1, 8));
    }

    #[test]
    fn prototype_challenges_follow_opening_messages() {
        let start = || {
            let mut t = Transcript::new(b"application");
            let _ = t.gkr_output_points(&[0; 32], &[FieldElement::new(1)], 1);
            t
        };
        let after_u = |u| {
            let mut t = start();
            t.gkr_bind_u(&FieldElement::new(u));
            let r_v = t.challenge(b"p2_r");
            (t, r_v)
        };
        let combiners = |u, v| {
            let (mut t, _) = after_u(u);
            t.gkr_bind_v(&FieldElement::new(v));
            t.gkr_combiners()
        };
        assert_ne!(after_u(1).1, after_u(2).1);
        let (alpha, beta) = combiners(1, 2);
        for (u, v) in [(1, 3), (3, 2), (2, 1)] {
            let (other_alpha, other_beta) = combiners(u, v);
            assert_ne!(alpha, other_alpha);
            assert_ne!(beta, other_beta);
        }
    }
}
