//! Native three-of-five ML-DSA-65 verification, requiring an OpenSSL ML-DSA provider.
//!
//! The verifier must configure the trusted roster independently of the signed payload.

use openssl::error::ErrorStack;
use openssl::pkey::{PKey, Public};
use openssl::sign::Verifier;
use thiserror::Error;

// RFC 9881: id-ml-dsa-65 (2.16.840.1.101.3.4.3.18), absent parameters,
// followed by a byte-aligned BIT STRING containing the 1952-byte FIPS 204 key.
const SPKI_PREFIX: &[u8] = &[
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
const PUBLIC_KEY_DER_BYTES: usize = SPKI_PREFIX.len() + 1952;
const SIGNATURE_BYTES: usize = 3309; // FIPS 204, Table 2, ML-DSA-65

/// A validated roster of five distinct ML-DSA-65 public keys in verifier-defined order.
#[derive(Debug)]
pub struct Committee {
    keys: [Vec<u8>; 5],
    members: [PKey<Public>; 5],
}

/// A roster, quorum, signature, or native provider check failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CommitteeError {
    /// The key is not a canonical ML-DSA-65 SubjectPublicKeyInfo.
    #[error("invalid ML-DSA-65 public key at slot {0}")]
    PublicKey(usize),
    /// A previous slot already holds this public key.
    #[error("duplicate public key at slot {0}")]
    DuplicateKey(usize),
    /// Three through five signatures are required.
    #[error("expected three through five committee signatures")]
    SignatureCount,
    /// A member index is out of range, repeated, or out of order.
    #[error("invalid committee member index or ordering at slot {0}")]
    MemberIndex(u8),
    /// The member's detached signature is malformed or fails verification.
    #[error("invalid ML-DSA-65 signature for member {0}")]
    Signature(u8),
    /// OpenSSL could not perform the operation; no fallback is used.
    #[error("OpenSSL ML-DSA-65 operation failed: {0}")]
    Native(#[from] ErrorStack),
}

impl Committee {
    /// Loads an independently trusted roster; array positions are the member indices.
    ///
    /// # Errors
    /// Rejects noncanonical, wrong-algorithm or duplicate keys, and provider errors.
    pub fn from_public_keys(keys: [Vec<u8>; 5]) -> Result<Self, CommitteeError> {
        for (index, der) in keys.iter().enumerate() {
            if der.len() != PUBLIC_KEY_DER_BYTES || !der.starts_with(SPKI_PREFIX) {
                return Err(CommitteeError::PublicKey(index));
            }
            if keys[..index].contains(der) {
                return Err(CommitteeError::DuplicateKey(index));
            }
        }
        let [a, b, c, d, e] = &keys;
        let decode = PKey::public_key_from_der;
        let members = [decode(a)?, decode(b)?, decode(c)?, decode(d)?, decode(e)?];
        Ok(Self { keys, members })
    }

    /// Returns the canonical DER roster in its original member-index order.
    pub fn public_keys(&self) -> &[Vec<u8>; 5] {
        &self.keys
    }

    /// Verifies every submitted detached signature on the original message bytes.
    ///
    /// # Errors
    /// Rejects any list other than three to five strictly increasing member indices
    /// with valid ML-DSA-65 signatures, including on OpenSSL provider failure.
    pub fn verify(&self, message: &[u8], signatures: &[(u8, Vec<u8>)]) -> Result<(), CommitteeError> {
        if !(3..=self.members.len()).contains(&signatures.len()) {
            return Err(CommitteeError::SignatureCount);
        }
        let mut next = 0;
        for (index, signature) in signatures {
            let slot = usize::from(*index);
            if !(next..self.members.len()).contains(&slot) {
                return Err(CommitteeError::MemberIndex(*index));
            }
            next = slot + 1;
            if signature.len() != SIGNATURE_BYTES {
                return Err(CommitteeError::Signature(*index));
            }
        }
        for (index, signature) in signatures {
            // NULL digest and default EVP parameters select pure ML-DSA with empty context.
            let mut verifier = Verifier::new_without_digest(&self.members[usize::from(*index)])?;
            if !verifier.verify_oneshot(signature, message)? {
                return Err(CommitteeError::Signature(*index));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::Asn1Object;
    use openssl::pkey::{Id, Private};
    use openssl::pkey_ctx::PkeyCtx;
    use openssl::sign::Signer;

    const MESSAGE: &[u8] = b"lattice-bridge/test-only/committee/v1\0non-spendable fixture";

    fn fixture_members() -> [PKey<Private>; 5] {
        let algorithm = Asn1Object::from_str("ML-DSA-65").unwrap();
        let mut ctx = PkeyCtx::new_id(Id::from_raw(algorithm.nid().as_raw())).unwrap();
        ctx.keygen_init().unwrap();
        std::array::from_fn(|_| ctx.keygen().unwrap())
    }

    #[test]
    fn verifies_every_signature_against_its_configured_member_and_original_message() {
        let members = fixture_members();
        let keys = members.each_ref().map(|key| key.public_key_to_der().unwrap());
        let committee = Committee::from_public_keys(keys.clone()).unwrap();
        assert!(committee.public_keys() == &keys);
        let mut signatures: Vec<_> = (0u8..)
            .zip(&members)
            .map(|(index, key)| {
                let mut signer = Signer::new_without_digest(key).unwrap();
                (index, signer.sign_oneshot_to_vec(MESSAGE).unwrap())
            })
            .collect();

        committee.verify(MESSAGE, &signatures).unwrap();
        committee.verify(MESSAGE, &signatures[1..]).unwrap();
        assert!(committee.verify(MESSAGE, &signatures[..2]).is_err());
        assert!(committee.verify(b"substituted fixture", &signatures).is_err());

        signatures.push(signatures[4].clone());
        assert!(committee.verify(MESSAGE, &signatures[3..]).is_err()); // valid signatures, indices 3, 4, 4
        assert!(committee.verify(MESSAGE, &signatures).is_err());
        signatures.pop();
        signatures.swap(0, 1);
        assert!(committee.verify(MESSAGE, &signatures).is_err());
        signatures.swap(0, 1);
        signatures[4].0 = 5;
        assert!(committee.verify(MESSAGE, &signatures).is_err());
        signatures[4].0 = 4;
        signatures[4].1[0] ^= 1;
        assert!(committee.verify(MESSAGE, &signatures).is_err()); // four valid is not enough to ignore the fifth
        signatures[4].1[0] ^= 1;
        signatures[4].1.push(0);
        assert!(committee.verify(MESSAGE, &signatures).is_err());
        signatures[4].1.pop();

        signatures.retain(|(index, _)| index % 2 == 0);
        committee.verify(MESSAGE, &signatures).unwrap(); // noncontiguous quorum: 0, 2, 4
        signatures[1].0 = 1;
        assert!(committee.verify(MESSAGE, &signatures).is_err());
    }

    #[test]
    fn rejects_duplicate_wrong_algorithm_and_noncanonical_public_keys() {
        let keys = fixture_members().map(|key| key.public_key_to_der().unwrap());
        // A public X25519 base point, not another generated private key.
        let mut base_point = [0; 32];
        base_point[0] = 9;
        let x25519 = PKey::public_key_from_raw_bytes(&base_point, Id::X25519).unwrap();
        let mut trailing = keys[4].clone();
        trailing.push(0);
        let mut overlong = keys[4].clone();
        overlong[1] += 1;
        overlong.insert(2, 0); // same SPKI, nonminimal BER length
        let mut different_oid = keys[4].clone();
        different_oid[16] = 17; // id-ml-dsa-44 in an otherwise same-sized input
        for (case, invalid) in [
            ("duplicate", keys[0].clone()),
            ("wrong algorithm", x25519.public_key_to_der().unwrap()),
            ("trailing data", trailing),
            ("alternate encoding", overlong),
            ("different OID", different_oid),
        ] {
            let mut roster = keys.clone();
            roster[4] = invalid;
            assert!(Committee::from_public_keys(roster).is_err(), "accepted {case}");
        }
    }
}
