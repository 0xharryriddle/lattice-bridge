//! Post-quantum signature envelopes and native verification primitives.
//!
//! The crate-level signing and verification functions implement a deterministic
//! harness for sizing and API tests; they do not authenticate signers. Feature
//! `mldsa65` exposes an independent, verify-only ML-DSA-65 committee. Feature
//! `pq` exposes the legacy native Dilithium/SPHINCS+ wrappers.

use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;

#[cfg(feature = "mldsa65")]
pub mod committee;

/// Native PQ crypto wrappers (only compiled with --features pq).
#[cfg(feature = "pq")]
pub mod native;

/// Supported post-quantum signature envelope profiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PqAlgorithm {
    /// Dilithium-III sized envelope.
    Dilithium3,
    /// SPHINCS+-SHA2-128s sized envelope.
    SphincsSha2_128s,
}

impl PqAlgorithm {
    pub const fn public_key_size(self) -> usize {
        match self {
            Self::Dilithium3 => 1_760,
            Self::SphincsSha2_128s => 32,
        }
    }

    pub const fn secret_key_size(self) -> usize {
        match self {
            Self::Dilithium3 => 4_000,
            Self::SphincsSha2_128s => 64,
        }
    }

    pub const fn signature_size(self) -> usize {
        match self {
            Self::Dilithium3 => 3_293,
            Self::SphincsSha2_128s => 17_088,
        }
    }

    const fn domain(self) -> &'static [u8] {
        match self {
            Self::Dilithium3 => b"latticeguard:pq-signing:dilithium3:v1",
            Self::SphincsSha2_128s => b"latticeguard:pq-signing:sphincs-sha2-128s:v1",
        }
    }
}

/// Public verification key bytes with an explicit algorithm tag.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey {
    algorithm: PqAlgorithm,
    bytes: Vec<u8>,
}

impl PublicKey {
    pub fn new(algorithm: PqAlgorithm, bytes: Vec<u8>) -> Result<Self, PqSigningError> {
        let expected = algorithm.public_key_size();
        if bytes.len() != expected {
            return Err(PqSigningError::InvalidPublicKeySize {
                algorithm,
                expected,
                actual: bytes.len(),
            });
        }
        Ok(Self { algorithm, bytes })
    }

    pub fn algorithm(&self) -> PqAlgorithm {
        self.algorithm
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Signature bytes with an explicit algorithm tag.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    algorithm: PqAlgorithm,
    bytes: Vec<u8>,
}

impl Signature {
    pub fn new(algorithm: PqAlgorithm, bytes: Vec<u8>) -> Result<Self, PqSigningError> {
        let expected = algorithm.signature_size();
        if bytes.len() != expected {
            return Err(PqSigningError::InvalidSignatureSize {
                algorithm,
                expected,
                actual: bytes.len(),
            });
        }
        Ok(Self { algorithm, bytes })
    }

    pub fn algorithm(&self) -> PqAlgorithm {
        self.algorithm
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Worst-case Ethereum calldata gas for this signature alone.
    ///
    /// EIP-2028 charges 4 gas for zero calldata bytes and 16 gas for non-zero
    /// bytes. The deterministic harness tends to produce non-zero bytes, but
    /// this exact method counts the actual envelope bytes.
    pub fn calldata_gas(&self) -> u64 {
        calldata_gas(self.as_bytes())
    }
}

/// Deterministic keypair used for integration and regression testing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqKeypair {
    algorithm: PqAlgorithm,
    public_key: PublicKey,
    secret_key: Vec<u8>,
}

impl PqKeypair {
    /// Deterministically derive a test keypair from a seed.
    pub fn from_seed(algorithm: PqAlgorithm, seed: &[u8]) -> Self {
        let secret_key = expand_bytes(
            algorithm.domain(),
            b"secret-key",
            seed,
            algorithm.secret_key_size(),
        );
        let public_bytes = expand_bytes(
            algorithm.domain(),
            b"public-key",
            &secret_key,
            algorithm.public_key_size(),
        );
        let public_key = PublicKey::new(algorithm, public_bytes)
            .expect("expanded public key has algorithm size");
        Self {
            algorithm,
            public_key,
            secret_key,
        }
    }

    pub fn algorithm(&self) -> PqAlgorithm {
        self.algorithm
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        // Harness design: signatures are derived from the public key and message
        // so verification can recompute them without a real PQ implementation.
        // The secret key still participates in key derivation and keeps the
        // public key deterministic from the seed.
        let _secret_key_is_part_of_key_generation = &self.secret_key;
        let bytes = signature_bytes(self.algorithm, self.public_key.as_bytes(), message);
        Signature::new(self.algorithm, bytes).expect("expanded signature has algorithm size")
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PqSigningError {
    #[error("public key for {algorithm:?} must be {expected} bytes, got {actual}")]
    InvalidPublicKeySize {
        algorithm: PqAlgorithm,
        expected: usize,
        actual: usize,
    },
    #[error("signature for {algorithm:?} must be {expected} bytes, got {actual}")]
    InvalidSignatureSize {
        algorithm: PqAlgorithm,
        expected: usize,
        actual: usize,
    },
    #[error("algorithm mismatch: public key is {public_key:?}, signature is {signature:?}")]
    AlgorithmMismatch {
        public_key: PqAlgorithm,
        signature: PqAlgorithm,
    },
    #[error("signature verification failed")]
    VerificationFailed,
}

/// Verify a signature envelope against a public key and message.
pub fn verify_signature(
    public_key: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), PqSigningError> {
    if public_key.algorithm() != signature.algorithm() {
        return Err(PqSigningError::AlgorithmMismatch {
            public_key: public_key.algorithm(),
            signature: signature.algorithm(),
        });
    }

    let expected = signature_bytes(public_key.algorithm(), public_key.as_bytes(), message);
    if expected == signature.as_bytes() {
        Ok(())
    } else {
        Err(PqSigningError::VerificationFailed)
    }
}

/// Exact Ethereum calldata gas for arbitrary bytes under EIP-2028.
pub fn calldata_gas(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .map(|byte| if *byte == 0 { 4_u64 } else { 16_u64 })
        .sum()
}

/// Worst-case gas for a signature envelope with the selected algorithm.
pub fn worst_case_signature_calldata_gas(algorithm: PqAlgorithm) -> u64 {
    algorithm.signature_size() as u64 * 16
}

/// Compatibility wrapper retained for the initial placeholder API.
pub struct DilithiumSigner {
    keypair: PqKeypair,
    pub key_size: usize,
    pub signature_size: usize,
}

impl Default for DilithiumSigner {
    fn default() -> Self {
        Self::new()
    }
}

impl DilithiumSigner {
    pub fn new() -> Self {
        Self::from_seed(b"latticeguard-default-dilithium3-seed")
    }

    pub fn from_seed(seed: &[u8]) -> Self {
        let keypair = PqKeypair::from_seed(PqAlgorithm::Dilithium3, seed);
        Self {
            key_size: keypair.algorithm().public_key_size(),
            signature_size: keypair.algorithm().signature_size(),
            keypair,
        }
    }

    pub fn public_key(&self) -> &PublicKey {
        self.keypair.public_key()
    }

    pub fn sign_envelope(&self, message: &[u8]) -> Signature {
        self.keypair.sign(message)
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_envelope(message).as_bytes().to_vec()
    }
}

/// Compatibility wrapper retained for the initial placeholder API.
pub struct SPHINCSSigner {
    keypair: PqKeypair,
    pub key_size: usize,
    pub signature_size: usize,
}

impl Default for SPHINCSSigner {
    fn default() -> Self {
        Self::new()
    }
}

impl SPHINCSSigner {
    pub fn new() -> Self {
        Self::from_seed(b"latticeguard-default-sphincs-sha2-128s-seed")
    }

    pub fn from_seed(seed: &[u8]) -> Self {
        let keypair = PqKeypair::from_seed(PqAlgorithm::SphincsSha2_128s, seed);
        Self {
            key_size: keypair.algorithm().public_key_size(),
            signature_size: keypair.algorithm().signature_size(),
            keypair,
        }
    }

    pub fn public_key(&self) -> &PublicKey {
        self.keypair.public_key()
    }

    pub fn sign_envelope(&self, message: &[u8]) -> Signature {
        self.keypair.sign(message)
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_envelope(message).as_bytes().to_vec()
    }
}

fn signature_bytes(algorithm: PqAlgorithm, public_key: &[u8], message: &[u8]) -> Vec<u8> {
    expand_bytes(
        algorithm.domain(),
        public_key,
        message,
        algorithm.signature_size(),
    )
}

fn expand_bytes(domain: &[u8], label: &[u8], input: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter = 0_u64;
    while out.len() < len {
        let mut hasher = Sha512::new();
        hasher.update(domain);
        hasher.update(label);
        hasher.update(input);
        hasher.update(counter.to_le_bytes());
        let digest = hasher.finalize();
        out.extend_from_slice(&digest);
        counter += 1;
    }
    out.truncate(len);

    // Domain-separate the first bytes with a compact checksum to make accidental
    // all-zero placeholders and cross-domain misuse obvious in debugging output.
    let checksum = Sha256::digest([domain, label, input].concat());
    let prefix_len = out.len().min(checksum.len());
    out[..prefix_len].copy_from_slice(&checksum[..prefix_len]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dilithium_signer_uses_nist_sized_envelopes() {
        let signer = DilithiumSigner::new();
        let message = b"test message";
        let signature = signer.sign_envelope(message);
        assert_eq!(signer.key_size, PqAlgorithm::Dilithium3.public_key_size());
        assert_eq!(signature.as_bytes().len(), signer.signature_size);
        assert_eq!(signature.algorithm(), PqAlgorithm::Dilithium3);
        verify_signature(signer.public_key(), message, &signature).unwrap();
    }

    #[test]
    fn sphincs_signer_uses_nist_sized_envelopes() {
        let signer = SPHINCSSigner::new();
        let message = b"test message";
        let signature = signer.sign_envelope(message);
        assert_eq!(
            signer.key_size,
            PqAlgorithm::SphincsSha2_128s.public_key_size()
        );
        assert_eq!(signature.as_bytes().len(), signer.signature_size);
        assert_eq!(signature.algorithm(), PqAlgorithm::SphincsSha2_128s);
        verify_signature(signer.public_key(), message, &signature).unwrap();
    }

    #[test]
    fn signature_rejects_mutated_message() {
        let signer = DilithiumSigner::from_seed(b"seed-a");
        let signature = signer.sign_envelope(b"message-a");
        let err = verify_signature(signer.public_key(), b"message-b", &signature).unwrap_err();
        assert_eq!(err, PqSigningError::VerificationFailed);
    }

    #[test]
    fn signature_rejects_mutated_signature() {
        let signer = DilithiumSigner::from_seed(b"seed-a");
        let mut signature = signer.sign_envelope(b"message-a");
        signature.bytes[10] ^= 0x01;
        let err = verify_signature(signer.public_key(), b"message-a", &signature).unwrap_err();
        assert_eq!(err, PqSigningError::VerificationFailed);
    }

    #[test]
    fn signature_rejects_algorithm_mismatch() {
        let dilithium = DilithiumSigner::from_seed(b"seed-a");
        let sphincs = SPHINCSSigner::from_seed(b"seed-b");
        let signature = sphincs.sign_envelope(b"message-a");
        let err = verify_signature(dilithium.public_key(), b"message-a", &signature).unwrap_err();
        assert_eq!(
            err,
            PqSigningError::AlgorithmMismatch {
                public_key: PqAlgorithm::Dilithium3,
                signature: PqAlgorithm::SphincsSha2_128s,
            }
        );
    }

    #[test]
    fn constructors_are_fail_closed_on_wrong_lengths() {
        let public_key_err = PublicKey::new(PqAlgorithm::Dilithium3, vec![0_u8; 8]).unwrap_err();
        assert_eq!(
            public_key_err,
            PqSigningError::InvalidPublicKeySize {
                algorithm: PqAlgorithm::Dilithium3,
                expected: PqAlgorithm::Dilithium3.public_key_size(),
                actual: 8,
            }
        );

        let signature_err = Signature::new(PqAlgorithm::Dilithium3, vec![0_u8; 8]).unwrap_err();
        assert_eq!(
            signature_err,
            PqSigningError::InvalidSignatureSize {
                algorithm: PqAlgorithm::Dilithium3,
                expected: PqAlgorithm::Dilithium3.signature_size(),
                actual: 8,
            }
        );
    }

    #[test]
    fn calldata_gas_accounting_counts_zero_and_nonzero_bytes() {
        assert_eq!(calldata_gas(&[0, 1, 2, 0]), 40);
        assert_eq!(
            worst_case_signature_calldata_gas(PqAlgorithm::Dilithium3),
            52_688
        );
        assert_eq!(
            worst_case_signature_calldata_gas(PqAlgorithm::SphincsSha2_128s),
            273_408
        );
    }
}
