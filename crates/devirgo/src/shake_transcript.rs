//! LB-TGK-2 uses FIPS 202 SHAKE256 over a growing prefix, not the archival
//! Mersenne-61 Poseidon transcript or the separate octic P128 construction.
//!
//! Start with the literal `LB/GKR/SHAKE256/M61/v2`. Each record is
//! `op:u8 || u64be(label.len) || label || u64be(body.len) || body`.
//! D initializes the application domain (empty label); K forks a copy (empty
//! body). M is bytes, H is a digest, F is one Fp2 value and V is `u64be(n)`
//! followed by n Fp2 values. Fp2 is `u64be(real) || u64be(imaginary)`.
//! Q requests one M61 scalar (empty body). W declares a vector's u64be count;
//! each I requests its u64be index in order under the same label. After Q or I,
//! read successive u64be words from SHAKE256 on a copy of the current prefix.
//! Keep the low 61 bits; discard p and retry. Ratchet the *original* prefix
//! with R under the request label and the accepted scalar's u64be encoding.

use crate::{constants::MERSENNE_61_PRIME as P, field::FieldElement, research_tensor::field_bytes};
use sha3::{digest::{ExtendableOutput, Update, XofReader}, Shake256};

/// The flag selects two-coordinate Fp2 challenges (`LB-RSG-1`); `LB-TGK-2` keeps M61 challenges.
#[derive(Clone)]
pub(crate) struct ShakeTranscript(Shake256, bool);

impl ShakeTranscript {
    pub(crate) fn new(domain: &[u8]) -> Self {
        let mut t = Self(Shake256::default(), false);
        t.0.update(b"LB/GKR/SHAKE256/M61/v2");
        t.record(b'D', b"", domain);
        t
    }

    /// Separate start literal: each Q/I draw rejection-samples the real then the imaginary
    /// coordinate from one XOF stream and ratchets R with both (16 bytes, `field_bytes`).
    pub(crate) fn new_fp2(domain: &[u8]) -> Self {
        let mut t = Self(Shake256::default(), true);
        t.0.update(b"LB/GKR/SHAKE256/M61-FP2/v1");
        t.record(b'D', b"", domain);
        t
    }

    pub(crate) fn is_fp2(&self) -> bool {
        self.1
    }

    fn header(&mut self, op: u8, label: &[u8], body_bytes: u64) {
        self.0.update(&[op]);
        self.0.update(&(label.len() as u64).to_be_bytes());
        self.0.update(label);
        self.0.update(&body_bytes.to_be_bytes());
    }

    pub(crate) fn record(&mut self, op: u8, label: &[u8], body: &[u8]) {
        self.header(op, label, body.len() as u64);
        self.0.update(body);
    }

    /// Stream a canonically sized byte message (in particular, a circuit) without buffering it.
    pub(crate) fn message_writer(&mut self, label: &[u8], body_bytes: u64) -> &mut Shake256 {
        self.header(b'M', label, body_bytes);
        &mut self.0
    }

    pub(crate) fn fields(&mut self, label: &[u8], values: &[FieldElement]) {
        let count = values.len() as u64;
        self.header(b'V', label, 8 + 16 * count);
        self.0.update(&count.to_be_bytes());
        for &value in values {
            self.0.update(&field_bytes(value));
        }
    }

    pub(crate) fn digest<const N: usize>(self) -> [u8; N] {
        let mut out = [0; N];
        self.0.finalize_xof_into(&mut out);
        out
    }

    fn draw(&mut self, op: u8, label: &[u8], position: &[u8]) -> FieldElement {
        self.record(op, label, position);
        let mut stream = self.0.clone().finalize_xof();
        let mut next = || {
            let mut bytes = [0; 8];
            stream.read(&mut bytes);
            u64::from_be_bytes(bytes)
        };
        let real = sample_m61(&mut next);
        let img = if self.1 { sample_m61(&mut next) } else { 0 };
        let value = FieldElement { real, img };
        if self.1 {
            self.record(b'R', label, &field_bytes(value));
        } else {
            self.record(b'R', label, &real.to_be_bytes());
        }
        value
    }

    pub(super) fn challenge(&mut self, label: &[u8]) -> FieldElement {
        self.draw(b'Q', label, &[])
    }

    pub(super) fn challenge_vector(&mut self, label: &[u8], count: usize) -> Vec<FieldElement> {
        self.record(b'W', label, &(count as u64).to_be_bytes());
        (0..count as u64).map(|i| self.draw(b'I', label, &i.to_be_bytes())).collect()
    }
}

fn sample_m61(mut next: impl FnMut() -> u64) -> u64 {
    loop {
        let candidate = next() & P;
        if candidate < P {
            return candidate;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shake256_rejects_the_excluded_residue_and_keeps_zero() {
        let mut words = [u64::MAX, P, 0].into_iter();
        assert_eq!(sample_m61(|| words.next().unwrap()), 0);
        assert_eq!(words.next(), None);
        assert_eq!(sample_m61(|| u64::MAX - 1), P - 1);
    }
}
