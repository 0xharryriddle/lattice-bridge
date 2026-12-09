//! Canonical proof I/O helpers for deVirgo.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::{
    circuit::LayeredCircuit,
    error::{DeVirgoError, Result},
    field::FieldElement,
    gkr::GKRProof,
};

/// V3 binds both layer openings and derives one scalar per combiner role.
pub const GKR_PROOF_FORMAT_VERSION: u32 = 3;

/// Default application domain. Every application also absorbs the mandatory GKR protocol tag.
pub const DEFAULT_GKR_TRANSCRIPT_DOMAIN: &[u8] = b"gkr_proof";

fn ensure_version(version: u32) -> Result<()> {
    if version != GKR_PROOF_FORMAT_VERSION {
        return Err(DeVirgoError::SerializationError(format!(
            "unsupported GKR proof bundle version {version}, expected {GKR_PROOF_FORMAT_VERSION}"
        )));
    }
    Ok(())
}

fn deserialize_version<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<u32, D::Error> {
    let version = u32::deserialize(d)?;
    ensure_version(version).map_err(serde::de::Error::custom)?;
    Ok(version)
}

/// Versioned GKR proof envelope bound to a concrete statement.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GKRProofBundle {
    /// Format version for strict decoding.
    #[serde(deserialize_with = "deserialize_version")]
    pub version: u32,
    /// Hash of the verified statement `(circuit, inputs)`.
    pub statement_hash: [u8; 32],
    /// Fiat-Shamir transcript domain used for proving and verification.
    pub transcript_domain: Vec<u8>,
    /// The raw GKR proof.
    pub proof: GKRProof,
}

impl GKRProofBundle {
    /// Build a new proof bundle from a proof and its statement.
    pub fn new(proof: GKRProof, circuit: &LayeredCircuit, inputs: &[FieldElement]) -> Result<Self> {
        Self::new_with_domain(proof, circuit, inputs, DEFAULT_GKR_TRANSCRIPT_DOMAIN)
    }

    /// Build a new proof bundle from a proof, statement, and transcript domain.
    pub fn new_with_domain(
        proof: GKRProof,
        circuit: &LayeredCircuit,
        inputs: &[FieldElement],
        transcript_domain: &[u8],
    ) -> Result<Self> {
        Ok(Self {
            version: GKR_PROOF_FORMAT_VERSION,
            statement_hash: compute_statement_hash(circuit, inputs)?,
            transcript_domain: transcript_domain.to_vec(),
            proof,
        })
    }

    /// Serialize the proof bundle.
    pub fn encode(&self) -> Result<Vec<u8>> {
        ensure_version(self.version)?;
        bincode::serialize(self).map_err(DeVirgoError::from)
    }

    /// Deserialize the proof bundle and reject unsupported versions.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        bincode::deserialize(bytes).map_err(DeVirgoError::from)
    }

    /// Check that this bundle matches the supplied statement.
    pub fn verify_statement(
        &self,
        circuit: &LayeredCircuit,
        inputs: &[FieldElement],
    ) -> Result<()> {
        self.verify_statement_with_domain(circuit, inputs, DEFAULT_GKR_TRANSCRIPT_DOMAIN)
    }

    /// Check that this bundle matches the supplied statement and transcript domain.
    pub fn verify_statement_with_domain(
        &self,
        circuit: &LayeredCircuit,
        inputs: &[FieldElement],
        transcript_domain: &[u8],
    ) -> Result<()> {
        ensure_version(self.version)?;
        let expected = compute_statement_hash(circuit, inputs)?;
        if self.statement_hash != expected {
            return Err(DeVirgoError::InvalidInput(
                "GKR proof bundle statement hash does not match the supplied circuit and inputs"
                    .into(),
            ));
        }
        if self.transcript_domain != transcript_domain {
            return Err(DeVirgoError::InvalidInput(
                "GKR proof bundle transcript domain does not match the supplied verifier domain"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Get the transcript domain recorded in this proof bundle.
    pub fn transcript_domain(&self) -> &[u8] {
        &self.transcript_domain
    }
}

/// Compute the canonical statement hash bound into a proof bundle.
pub fn compute_statement_hash(
    circuit: &LayeredCircuit,
    inputs: &[FieldElement],
) -> Result<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    bincode::serialize_into(&mut hasher, &(circuit, inputs))?;
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GKRProver, Gate, GateType, Layer, Transcript};

    fn create_test_statement() -> (LayeredCircuit, Vec<FieldElement>, GKRProof) {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");

        (circuit, inputs, proof)
    }

    #[test]
    fn test_gkr_proof_bundle_roundtrip() {
        let (circuit, inputs, proof) = create_test_statement();
        let bundle =
            GKRProofBundle::new(proof.clone(), &circuit, &inputs).expect("bundle should build");
        let bytes = bundle.encode().expect("bundle should encode");
        let decoded = GKRProofBundle::decode(&bytes).expect("bundle should decode");

        assert_eq!(decoded.version, GKR_PROOF_FORMAT_VERSION);
        assert_eq!(decoded.statement_hash, bundle.statement_hash);
        assert_eq!(decoded.transcript_domain(), DEFAULT_GKR_TRANSCRIPT_DOMAIN);
        assert_eq!(decoded.proof.initial_claim, proof.initial_claim);
        decoded
            .verify_statement(&circuit, &inputs)
            .expect("statement hash should match");
    }

    #[test]
    fn test_gkr_proof_bundle_rejects_statement_mismatch() {
        let (circuit, inputs, proof) = create_test_statement();
        let bundle = GKRProofBundle::new(proof, &circuit, &inputs).expect("bundle should build");
        let wrong_inputs = vec![FieldElement::new(5), FieldElement::new(6)];

        let error = bundle
            .verify_statement(&circuit, &wrong_inputs)
            .expect_err("statement mismatch should be rejected");
        assert!(error.to_string().contains("statement hash"));
    }

    #[test]
    fn rejects_previous_prototype_epoch_before_reading_the_proof() {
        // A v2 header alone suffices to identify the unsupported grammar.
        let error = GKRProofBundle::decode(&2u32.to_le_bytes()).unwrap_err();
        assert!(error
            .to_string()
            .contains("unsupported GKR proof bundle version 2"));
        // Bare v2 proofs start with a canonical field element, not a protocol tag.
        let raw = bincode::deserialize::<GKRProof>(&0u64.to_le_bytes()).unwrap_err();
        assert!(raw.to_string().contains("unsupported prototype GKR transcript"));
        let (circuit, inputs, proof) = create_test_statement();
        let mut bundle = GKRProofBundle::new(proof, &circuit, &inputs).unwrap();
        bundle.version = 2;
        assert!(matches!(
            bundle.verify_statement(&circuit, &inputs),
            Err(DeVirgoError::SerializationError(_))
        ));
    }

    #[test]
    fn test_gkr_proof_bundle_rejects_transcript_domain_mismatch() {
        let (circuit, inputs, proof) = create_test_statement();
        let bundle = GKRProofBundle::new_with_domain(proof, &circuit, &inputs, b"domain_a")
            .expect("bundle should build");

        let error = bundle
            .verify_statement_with_domain(&circuit, &inputs, b"domain_b")
            .expect_err("transcript-domain mismatch should be rejected");
        assert!(error.to_string().contains("transcript domain"));
    }
}
