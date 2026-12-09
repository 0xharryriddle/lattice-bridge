//! Native post-quantum signing implementations behind `--features pq`.
//!
//! This module provides real Dilithium and SPHINCS+ signing using the
//! `pqcrypto-dilithium` and `pqcrypto-sphincsplus` crates. It is gated behind
//! `cfg(feature = "pq")` and is not compiled into the default deterministic
//! harness build.

use crate::{PqAlgorithm, PqSigningError};
use pqcrypto_traits::sign::{PublicKey, SignedMessage};

/// Real Dilithium3 keypair wrapping pqcrypto-dilithium.
/// NIST FIPS 204: public key = 1952 bytes (includes domain separator),
/// secret key = 4000 bytes, signature = 3293 bytes.
#[cfg(feature = "pq")]
pub struct NativeDilithiumKeypair {
    public_key: pqcrypto_dilithium::dilithium3::PublicKey,
    secret_key: pqcrypto_dilithium::dilithium3::SecretKey,
}

#[cfg(feature = "pq")]
impl NativeDilithiumKeypair {
    /// Generate a fresh Dilithium3 keypair using the system's secure RNG.
    pub fn generate() -> Self {
        let (public_key, secret_key) = pqcrypto_dilithium::dilithium3::keypair();
        Self {
            public_key,
            secret_key,
        }
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.as_bytes().to_vec()
    }

    /// Sign a message and return a signed message (message + signature combined).
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        pqcrypto_dilithium::dilithium3::sign(message, &self.secret_key)
            .as_bytes()
            .to_vec()
    }

    pub fn verify(
        message: &[u8],
        signature: &[u8],
        public_key_bytes: &[u8],
    ) -> Result<(), PqSigningError> {
        let pk = <pqcrypto_dilithium::dilithium3::PublicKey as pqcrypto_traits::sign::PublicKey>::from_bytes(public_key_bytes)
            .map_err(|_| PqSigningError::VerificationFailed)?;
        let sig = <pqcrypto_dilithium::dilithium3::SignedMessage as pqcrypto_traits::sign::SignedMessage>::from_bytes(signature)
            .map_err(|_| PqSigningError::VerificationFailed)?;
        // open verifies the signed message and returns the original plaintext
        let opened: Vec<u8> = pqcrypto_dilithium::dilithium3::open(&sig, &pk)
            .map_err(|_| PqSigningError::VerificationFailed)?;
        // Verify the opened message matches what we expected
        if &opened != message {
            return Err(PqSigningError::VerificationFailed);
        }
        Ok(())
    }
}

/// Real SPHINCS+-SHA2-128s keypair wrapping pqcrypto-sphincsplus.
#[cfg(feature = "pq")]
pub struct NativeSphincsKeypair {
    public_key: pqcrypto_sphincsplus::sphincssha256128ssimple::PublicKey,
    secret_key: pqcrypto_sphincsplus::sphincssha256128ssimple::SecretKey,
}

#[cfg(feature = "pq")]
impl NativeSphincsKeypair {
    /// Generate a fresh SPHINCS+-SHA2-128s keypair.
    pub fn generate() -> Self {
        let (public_key, secret_key) = pqcrypto_sphincsplus::sphincssha256128ssimple::keypair();
        Self {
            public_key,
            secret_key,
        }
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.as_bytes().to_vec()
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        pqcrypto_sphincsplus::sphincssha256128ssimple::sign(message, &self.secret_key)
            .as_bytes()
            .to_vec()
    }

    pub fn verify(
        message: &[u8],
        signature: &[u8],
        public_key_bytes: &[u8],
    ) -> Result<(), PqSigningError> {
        // SPHINCS+-SHA2-128s: public key = 32 bytes, signature = 17088 bytes
        let pk =
            <pqcrypto_sphincsplus::sphincssha256128ssimple::PublicKey as pqcrypto_traits::sign::PublicKey>::from_bytes(public_key_bytes)
                .map_err(|_| PqSigningError::VerificationFailed)?;
        let sig = <pqcrypto_sphincsplus::sphincssha256128ssimple::SignedMessage as pqcrypto_traits::sign::SignedMessage>::from_bytes(signature)
            .map_err(|_| PqSigningError::VerificationFailed)?;
        // open verifies the signed message and returns the original plaintext
        let opened: Vec<u8> = pqcrypto_sphincsplus::sphincssha256128ssimple::open(&sig, &pk)
            .map_err(|_| PqSigningError::VerificationFailed)?;
        // Verify the opened message matches what we expected
        if &opened != message {
            return Err(PqSigningError::VerificationFailed);
        }
        Ok(())
    }
}

#[cfg(feature = "pq")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_dilithium_sign_and_verify_roundtrip() {
        let keypair = NativeDilithiumKeypair::generate();
        let msg = b"latticeguard native dilithium test message";
        let sig = keypair.sign(msg);
        let pk_bytes = keypair.public_key_bytes();
        assert_eq!(
            pk_bytes.len(),
            1952,
            "Dilithium3 public key must be 1952 bytes (pqcrypto format)"
        );
        assert!(sig.len() > 3200, "Dilithium3 signature must be substantial");
        NativeDilithiumKeypair::verify(msg, &sig, &pk_bytes)
            .expect("native Dilithium3 verification must pass");
    }

    #[test]
    fn native_dilithium_rejects_tampered_message() {
        let keypair = NativeDilithiumKeypair::generate();
        let sig = keypair.sign(b"original message");
        let pk_bytes = keypair.public_key_bytes();
        let error = NativeDilithiumKeypair::verify(b"tampered message", &sig, &pk_bytes)
            .expect_err("tampered message must fail verification");
        assert_eq!(error, PqSigningError::VerificationFailed);
    }

    #[test]
    fn native_sphincs_sign_and_verify_roundtrip() {
        let keypair = NativeSphincsKeypair::generate();
        let msg = b"latticeguard native sphincs test message";
        let sig = keypair.sign(msg);
        let pk_bytes = keypair.public_key_bytes();
        assert_eq!(
            pk_bytes.len(),
            32,
            "SPHINCS+-SHA2-128s public key must be 32 bytes"
        );
        NativeSphincsKeypair::verify(msg, &sig, &pk_bytes)
            .expect("native SPHINCS+ verification must pass");
    }

    #[test]
    fn native_sphincs_rejects_tampered_message() {
        let keypair = NativeSphincsKeypair::generate();
        let sig = keypair.sign(b"original sphincs message");
        let pk_bytes = keypair.public_key_bytes();
        let error = NativeSphincsKeypair::verify(b"tampered sphincs message", &sig, &pk_bytes)
            .expect_err("tampered message must fail verification");
        assert_eq!(error, PqSigningError::VerificationFailed);
    }
}
