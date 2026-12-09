//! Typed bridge submission bundles for the current exact Layer 2 path.
//!
//! This module does **not** claim that the recursive Layer 2 verifier relation
//! already proves the bridge statement internally. Instead, it packages:
//!
//! - a typed bridge statement (`BridgeProofHeader` + `BridgePublicInputs`)
//! - a publicly verifiable exact Layer 2 aggregated proof bundle
//! - explicit hash bindings over both payloads
//!
//! That gives the bridge-facing interface a strict artifact boundary while the
//! deeper recursive bridge relation is still being completed.

use folding::aggregation::{
    AggregationRelationKind, AggregationVerificationMode, DefaultDecompositionParams,
};
use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
use folding::{AggregatedProofBundle, AggregationPipeline};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use thiserror::Error;

use crate::bridge_request::{BridgeProofRequest, BridgeRequestError};
use crate::bridge_statement::{
    BridgeBinaryProof, BridgeExactBindingMode, BridgeStatementError, ExactBridgeBindingInspection,
    bind_bridge_public_inputs_to_exact_layer2_bundle,
};

/// Current version of the serialized bridge submission bundle.
pub const BRIDGE_SUBMISSION_BUNDLE_VERSION: u32 = 1;

/// Typed bridge statement packaged with an exact Layer 2 proof bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeStatement {
    pub bridge_proof: BridgeBinaryProof,
}

impl BridgeStatement {
    /// Validate the typed bridge statement.
    pub fn validate(&self) -> Result<()> {
        self.bridge_proof.encode()?;
        Ok(())
    }

    /// Compute the canonical outer bridge-statement hash for bundle binding.
    pub fn statement_hash(&self) -> Result<[u8; 32]> {
        let mut hasher = Keccak256::new();
        hasher.update(self.bridge_proof.header.encode());
        hasher.update(self.bridge_proof.fri_root);
        hasher.update(self.bridge_proof.public_inputs.encode_binary_tail());
        Ok(hasher.finalize().into())
    }
}

/// Bridge-facing exact Layer 2 artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeSubmissionBundle {
    pub version: u32,
    pub bridge_statement: BridgeStatement,
    pub bridge_statement_hash: [u8; 32],
    pub bridge_binary_proof_hash: [u8; 32],
    pub aggregated_bundle_hash: [u8; 32],
    pub aggregated_bundle: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeSubmissionInspection {
    pub bridge_statement_hash: [u8; 32],
    pub bridge_binary_proof_hash: [u8; 32],
    pub aggregated_bundle_hash: [u8; 32],
    pub binding: ExactBridgeBindingInspection,
}

/// Version for PQ-signed bridge submission envelopes.
#[cfg(feature = "pq-signing")]
pub const PQ_SIGNED_BRIDGE_SUBMISSION_VERSION: u32 = 1;

/// Supported PQ signature algorithms at the bridge submission boundary.
#[cfg(feature = "pq-signing")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgePqSignatureAlgorithm {
    Dilithium3,
    SphincsSha2_128s,
}

#[cfg(feature = "pq-signing")]
impl BridgePqSignatureAlgorithm {
    fn to_pq_algorithm(self) -> pq_signing::PqAlgorithm {
        match self {
            Self::Dilithium3 => pq_signing::PqAlgorithm::Dilithium3,
            Self::SphincsSha2_128s => pq_signing::PqAlgorithm::SphincsSha2_128s,
        }
    }
}

#[cfg(feature = "pq-signing")]
impl From<pq_signing::PqAlgorithm> for BridgePqSignatureAlgorithm {
    fn from(value: pq_signing::PqAlgorithm) -> Self {
        match value {
            pq_signing::PqAlgorithm::Dilithium3 => Self::Dilithium3,
            pq_signing::PqAlgorithm::SphincsSha2_128s => Self::SphincsSha2_128s,
        }
    }
}

/// PQ-signed bridge submission envelope.
///
/// The signed payload is the canonical serialized `BridgeSubmissionBundle`.
/// Verification decodes and verifies the inner bundle before checking the
/// signature, so malformed or legacy unsigned submissions fail before queue
/// admission can proceed.
#[cfg(feature = "pq-signing")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSignedBridgeSubmissionBundle {
    pub version: u32,
    pub unsigned_submission_bundle: Vec<u8>,
    pub algorithm: BridgePqSignatureAlgorithm,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub signature_calldata_gas: u64,
}

#[derive(Error, Debug)]
pub enum BridgeBundleError {
    #[error(transparent)]
    BridgeStatement(#[from] BridgeStatementError),

    #[error(transparent)]
    BridgeRequest(#[from] BridgeRequestError),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("invalid bridge submission bundle: {0}")]
    Invalid(String),

    #[error("aggregated proof bundle error: {0}")]
    AggregatedBundle(String),

    #[cfg(feature = "pq-signing")]
    #[error("pq signature error: {0}")]
    PqSignature(String),
}

pub type Result<T> = std::result::Result<T, BridgeBundleError>;

#[cfg(feature = "pq-signing")]
impl PqSignedBridgeSubmissionBundle {
    /// Sign an already-validated bridge submission bundle with a PQ keypair.
    pub fn new(bundle: &BridgeSubmissionBundle, keypair: &pq_signing::PqKeypair) -> Result<Self> {
        bundle.verify()?;
        let unsigned_submission_bundle = bundle.encode()?;
        let signature = keypair.sign(&unsigned_submission_bundle);
        Ok(Self {
            version: PQ_SIGNED_BRIDGE_SUBMISSION_VERSION,
            unsigned_submission_bundle,
            algorithm: keypair.algorithm().into(),
            public_key: keypair.public_key().as_bytes().to_vec(),
            signature_calldata_gas: signature.calldata_gas(),
            signature: signature.as_bytes().to_vec(),
        })
    }

    /// Decode and verify the signed submission envelope.
    pub fn verify(&self) -> Result<BridgeSubmissionBundle> {
        if self.version != PQ_SIGNED_BRIDGE_SUBMISSION_VERSION {
            return Err(BridgeBundleError::PqSignature(format!(
                "unsupported PQ signed submission version {}, expected {}",
                self.version, PQ_SIGNED_BRIDGE_SUBMISSION_VERSION
            )));
        }

        let bundle = BridgeSubmissionBundle::decode(&self.unsigned_submission_bundle)?;
        bundle.verify()?;

        let algorithm = self.algorithm.to_pq_algorithm();
        let public_key = pq_signing::PublicKey::new(algorithm, self.public_key.clone())
            .map_err(|err| BridgeBundleError::PqSignature(err.to_string()))?;
        let signature = pq_signing::Signature::new(algorithm, self.signature.clone())
            .map_err(|err| BridgeBundleError::PqSignature(err.to_string()))?;
        pq_signing::verify_signature(&public_key, &self.unsigned_submission_bundle, &signature)
            .map_err(|err| BridgeBundleError::PqSignature(err.to_string()))?;

        let expected_gas = signature.calldata_gas();
        if self.signature_calldata_gas != expected_gas {
            return Err(BridgeBundleError::PqSignature(format!(
                "signature_calldata_gas mismatch: recorded {}, expected {}",
                self.signature_calldata_gas, expected_gas
            )));
        }

        Ok(bundle)
    }

    /// Serialize the signed submission envelope.
    pub fn encode(&self) -> Result<Vec<u8>> {
        bincode::serialize(self).map_err(|e| BridgeBundleError::Serialization(e.to_string()))
    }

    /// Deserialize and reject unsupported envelope versions.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bundle: Self = bincode::deserialize(bytes)
            .map_err(|e| BridgeBundleError::Serialization(e.to_string()))?;
        if bundle.version != PQ_SIGNED_BRIDGE_SUBMISSION_VERSION {
            return Err(BridgeBundleError::PqSignature(format!(
                "unsupported PQ signed submission version {}, expected {}",
                bundle.version, PQ_SIGNED_BRIDGE_SUBMISSION_VERSION
            )));
        }
        Ok(bundle)
    }
}

impl BridgeSubmissionBundle {
    /// Build a new bridge submission bundle from a typed bridge statement and a
    /// serialized exact Layer 2 aggregated proof bundle.
    ///
    /// This strict constructor requires the stronger relation-bound bridge
    /// binding path inside the exact Layer 2 artifact.
    pub fn new(bridge_statement: BridgeStatement, aggregated_bundle: Vec<u8>) -> Result<Self> {
        bridge_statement.validate()?;
        bridge_statement
            .bridge_proof
            .verify_relation_bound_exact_layer2_bridge_binding(&aggregated_bundle)?;
        let bridge_statement_hash = bridge_statement.statement_hash()?;
        let bridge_binary_proof_hash = bridge_statement.bridge_proof.binary_proof_hash()?;

        Ok(Self {
            version: BRIDGE_SUBMISSION_BUNDLE_VERSION,
            bridge_statement_hash,
            bridge_binary_proof_hash,
            aggregated_bundle_hash: Self::hash_aggregated_bundle(&aggregated_bundle),
            bridge_statement,
            aggregated_bundle,
        })
    }

    /// Build a bridge submission bundle while explicitly allowing the legacy
    /// compatibility paths: full-bridge-public-input-only relation binding,
    /// hash-only relation binding, or metadata-only binding.
    pub fn new_legacy_compatible(
        bridge_statement: BridgeStatement,
        aggregated_bundle: Vec<u8>,
    ) -> Result<Self> {
        bridge_statement.validate()?;
        let aggregated_bundle = match bridge_statement
            .bridge_proof
            .verify_exact_layer2_bridge_binding(&aggregated_bundle)
        {
            Ok(()) => aggregated_bundle,
            Err(BridgeStatementError::BridgePublicInputsHashBindingMismatch) => {
                bind_bridge_public_inputs_to_exact_layer2_bundle(
                    &aggregated_bundle,
                    &bridge_statement.bridge_proof.public_inputs,
                )?
            }
            Err(error) => return Err(error.into()),
        };
        bridge_statement
            .bridge_proof
            .verify_exact_layer2_bridge_binding(&aggregated_bundle)?;
        let bridge_statement_hash = bridge_statement.statement_hash()?;
        let bridge_binary_proof_hash = bridge_statement.bridge_proof.binary_proof_hash()?;

        Ok(Self {
            version: BRIDGE_SUBMISSION_BUNDLE_VERSION,
            bridge_statement_hash,
            bridge_binary_proof_hash,
            aggregated_bundle_hash: Self::hash_aggregated_bundle(&aggregated_bundle),
            bridge_statement,
            aggregated_bundle,
        })
    }

    /// Serialize the bundle.
    pub fn encode(&self) -> Result<Vec<u8>> {
        bincode::serialize(self).map_err(|e| BridgeBundleError::Serialization(e.to_string()))
    }

    /// Deserialize the bundle and reject unsupported versions.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bundle: Self = bincode::deserialize(bytes)
            .map_err(|e| BridgeBundleError::Serialization(e.to_string()))?;
        if bundle.version != BRIDGE_SUBMISSION_BUNDLE_VERSION {
            return Err(BridgeBundleError::Invalid(format!(
                "unsupported bridge submission bundle version {}, expected {}",
                bundle.version, BRIDGE_SUBMISSION_BUNDLE_VERSION
            )));
        }
        Ok(bundle)
    }

    /// Verify the outer bridge-statement hashes and the inner exact Layer 2
    /// aggregated proof bundle.
    ///
    /// This strict verifier requires the stronger relation-bound bridge
    /// binding path inside the exact Layer 2 artifact.
    pub fn verify(&self) -> Result<()> {
        self.verify_inner(true)
    }

    /// Verify the bridge submission bundle while explicitly allowing the
    /// legacy compatibility paths: full-bridge-public-input-only relation
    /// binding, hash-only relation binding, or metadata-only binding.
    pub fn verify_legacy_compatible(&self) -> Result<()> {
        self.verify_inner(false)
    }

    /// Verify the strict bridge submission bundle and also require that it
    /// matches the supplied typed bridge request statement.
    pub fn verify_with_request(&self, request: &BridgeProofRequest) -> Result<()> {
        self.verify_inner(true)?;
        request.verify_against_bridge_proof(&self.bridge_statement.bridge_proof)?;
        Ok(())
    }

    /// Verify the bridge submission bundle with legacy compatibility enabled
    /// and require that it matches the supplied typed bridge request statement.
    pub fn verify_legacy_compatible_with_request(
        &self,
        request: &BridgeProofRequest,
    ) -> Result<()> {
        self.verify_inner(false)?;
        request.verify_against_bridge_proof(&self.bridge_statement.bridge_proof)?;
        Ok(())
    }

    pub fn inspect(&self) -> Result<BridgeSubmissionInspection> {
        self.inspect_inner(true)
    }

    pub fn inspect_legacy_compatible(&self) -> Result<BridgeSubmissionInspection> {
        self.inspect_inner(false)
    }

    /// Inspect the strict bridge submission bundle after checking that it
    /// matches the supplied typed bridge request statement.
    pub fn inspect_with_request(
        &self,
        request: &BridgeProofRequest,
    ) -> Result<BridgeSubmissionInspection> {
        let inspection = self.inspect_inner(true)?;
        request.verify_against_bridge_proof(&self.bridge_statement.bridge_proof)?;
        Ok(inspection)
    }

    /// Inspect the bridge submission bundle with legacy compatibility enabled
    /// after checking it against the supplied typed bridge request statement.
    pub fn inspect_legacy_compatible_with_request(
        &self,
        request: &BridgeProofRequest,
    ) -> Result<BridgeSubmissionInspection> {
        let inspection = self.inspect_inner(false)?;
        request.verify_against_bridge_proof(&self.bridge_statement.bridge_proof)?;
        Ok(inspection)
    }

    fn verify_inner(&self, require_relation_bound_binding: bool) -> Result<()> {
        self.bridge_statement.validate()?;

        let expected_statement_hash = self.bridge_statement.statement_hash()?;
        if self.bridge_statement_hash != expected_statement_hash {
            return Err(BridgeBundleError::Invalid(
                "bridge_statement_hash does not match the supplied statement".into(),
            ));
        }

        let expected_binary_proof_hash = self.bridge_statement.bridge_proof.binary_proof_hash()?;
        if self.bridge_binary_proof_hash != expected_binary_proof_hash {
            return Err(BridgeBundleError::Invalid(
                "bridge_binary_proof_hash does not match the supplied bridge proof".into(),
            ));
        }

        let expected_bundle_hash = Self::hash_aggregated_bundle(&self.aggregated_bundle);
        if self.aggregated_bundle_hash != expected_bundle_hash {
            return Err(BridgeBundleError::Invalid(
                "aggregated_bundle_hash does not match the serialized Layer 2 bundle".into(),
            ));
        }

        let bundle = AggregatedProofBundle::decode(&self.aggregated_bundle)
            .map_err(|e| BridgeBundleError::AggregatedBundle(e.to_string()))?;
        let output = bundle
            .into_output::<GoldilocksRingNTT>()
            .map_err(|e| BridgeBundleError::AggregatedBundle(e.to_string()))?;

        if !output.aggregated_proof.metadata.is_publicly_verifiable() {
            return Err(BridgeBundleError::Invalid(format!(
                "inner aggregated proof is not publicly verifiable: relation={:?}, mode={:?}",
                output.aggregated_proof.metadata.relation_kind,
                output.aggregated_proof.metadata.verification_mode
            )));
        }

        if output.aggregated_proof.metadata.relation_kind
            != AggregationRelationKind::RealVerifierRelation
        {
            return Err(BridgeBundleError::Invalid(
                "inner aggregated proof must encode a real verifier relation".into(),
            ));
        }

        if !matches!(
            output.aggregated_proof.metadata.verification_mode,
            AggregationVerificationMode::SingleLinearized | AggregationVerificationMode::FoldTrace
        ) {
            return Err(BridgeBundleError::Invalid(format!(
                "inner aggregated proof uses unsupported public verification mode {:?}",
                output.aggregated_proof.metadata.verification_mode
            )));
        }

        let pipeline = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults();
        let valid = pipeline
            .verify(&output)
            .map_err(|e| BridgeBundleError::AggregatedBundle(e.to_string()))?;
        if !valid {
            return Err(BridgeBundleError::Invalid(
                "inner aggregated proof verification failed".into(),
            ));
        }

        if require_relation_bound_binding {
            self.bridge_statement
                .bridge_proof
                .verify_relation_bound_exact_layer2_bridge_binding(&self.aggregated_bundle)?;
        } else {
            self.bridge_statement
                .bridge_proof
                .verify_exact_layer2_bridge_binding(&self.aggregated_bundle)?;
        }

        Ok(())
    }

    fn inspect_inner(
        &self,
        require_relation_bound_binding: bool,
    ) -> Result<BridgeSubmissionInspection> {
        self.bridge_statement.validate()?;

        let expected_statement_hash = self.bridge_statement.statement_hash()?;
        if self.bridge_statement_hash != expected_statement_hash {
            return Err(BridgeBundleError::Invalid(
                "bridge_statement_hash does not match the supplied statement".into(),
            ));
        }

        let expected_binary_proof_hash = self.bridge_statement.bridge_proof.binary_proof_hash()?;
        if self.bridge_binary_proof_hash != expected_binary_proof_hash {
            return Err(BridgeBundleError::Invalid(
                "bridge_binary_proof_hash does not match the supplied bridge proof".into(),
            ));
        }

        let expected_bundle_hash = Self::hash_aggregated_bundle(&self.aggregated_bundle);
        if self.aggregated_bundle_hash != expected_bundle_hash {
            return Err(BridgeBundleError::Invalid(
                "aggregated_bundle_hash does not match the serialized Layer 2 bundle".into(),
            ));
        }

        let bundle = AggregatedProofBundle::decode(&self.aggregated_bundle)
            .map_err(|e| BridgeBundleError::AggregatedBundle(e.to_string()))?;
        let output = bundle
            .into_output::<GoldilocksRingNTT>()
            .map_err(|e| BridgeBundleError::AggregatedBundle(e.to_string()))?;

        if !output.aggregated_proof.metadata.is_publicly_verifiable() {
            return Err(BridgeBundleError::Invalid(format!(
                "inner aggregated proof is not publicly verifiable: relation={:?}, mode={:?}",
                output.aggregated_proof.metadata.relation_kind,
                output.aggregated_proof.metadata.verification_mode
            )));
        }

        if output.aggregated_proof.metadata.relation_kind
            != AggregationRelationKind::RealVerifierRelation
        {
            return Err(BridgeBundleError::Invalid(
                "inner aggregated proof must encode a real verifier relation".into(),
            ));
        }

        let binding = self
            .bridge_statement
            .bridge_proof
            .inspect_exact_layer2_bridge_binding(&self.aggregated_bundle)?;

        if require_relation_bound_binding
            && binding.mode != BridgeExactBindingMode::RelationBoundTypedBinaryProof
        {
            return Err(BridgeBundleError::BridgeStatement(
                BridgeStatementError::RelationBoundExactBridgeBindingRequired,
            ));
        }

        Ok(BridgeSubmissionInspection {
            bridge_statement_hash: self.bridge_statement_hash,
            bridge_binary_proof_hash: self.bridge_binary_proof_hash,
            aggregated_bundle_hash: self.aggregated_bundle_hash,
            binding,
        })
    }

    /// Hash the serialized Layer 2 bundle as an outer-artifact binding.
    #[must_use]
    pub fn hash_aggregated_bundle(bytes: &[u8]) -> [u8; 32] {
        Keccak256::digest(bytes).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge_request::{BridgeProofRequest, BridgeProofRequestStatement, BridgeWitness};
    use crate::bridge_statement::{
        BridgeBinaryProof, BridgeBinaryProofLayout, BridgeProofHeader, BridgePublicInputs,
        aggregate_exact_single_bridge_bound_bundle,
        aggregate_exact_single_bridge_public_inputs_bound_bundle_legacy,
        aggregate_exact_single_bridge_statement_bound_bundle_legacy,
        bind_bridge_public_inputs_to_exact_layer2_bundle, goldilocks_public_input_to_u64,
    };
    use devirgo::{
        DEFAULT_GKR_TRANSCRIPT_DOMAIN, FieldElement, GKRProver, Gate, GateType, Layer,
        LayeredCircuit, Transcript,
    };
    use folding::GKRVerifierStatement;
    use folding::ark_ff::{PrimeField, Zero};
    use stark_rings::PolyRing;

    fn sample_bridge_statement(binding: u64) -> BridgeStatement {
        let mut fri_root = [0u8; 32];
        fri_root[24..32].copy_from_slice(&binding.to_be_bytes());
        let header = BridgeProofHeader::canonical(1);

        BridgeStatement {
            bridge_proof: BridgeBinaryProof {
                header,
                fri_root,
                query_data: vec![0xAA; BridgeBinaryProofLayout::query_data_size(header)],
                public_inputs: BridgePublicInputs {
                    src_root: [0x11; 32],
                    dst_root: [0x22; 32],
                    msg_hash: [0x33; 32],
                    timestamp: 0x0102_0304_0506_0708,
                },
            },
        }
    }

    fn sample_bridge_request_for(statement: &BridgeStatement) -> BridgeProofRequest {
        BridgeProofRequest {
            witness: BridgeWitness {
                chain_id: "ethereum-mainnet".to_string(),
                number: 123,
                parent_hash: [0x44; 32],
                header_rlp: vec![0xab; 32],
            },
            statement: BridgeProofRequestStatement {
                public_inputs: statement.bridge_proof.public_inputs.clone(),
                proof_header: statement.bridge_proof.header,
            },
        }
    }

    fn canonical_bridge_proof_for_binding(
        binding: u64,
        public_inputs: BridgePublicInputs,
    ) -> BridgeBinaryProof {
        let mut fri_root = [0u8; 32];
        fri_root[24..32].copy_from_slice(&binding.to_be_bytes());
        let header = BridgeProofHeader::canonical(1);
        BridgeBinaryProof {
            header,
            fri_root,
            query_data: vec![0xAA; BridgeBinaryProofLayout::query_data_size(header)],
            public_inputs,
        }
    }

    fn build_exact_single_aggregated_bundle() -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover
            .evaluate(&inputs)
            .expect("evaluation for exact bridge fixture should succeed");

        let mut transcript = Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving for exact bridge fixture should succeed");

        let statement = GKRVerifierStatement::new(circuit, inputs);
        let public_output = statement
            .expected_public_output()
            .expect("exact bridge fixture should have public output");

        let preview_output = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults()
        .aggregate_statement_exact_single(proof.clone(), statement.clone(), public_output.clone())
        .expect("preview exact bridge fixture aggregation should succeed");
        let bridge_proof = canonical_bridge_proof_for_binding(
            goldilocks_public_input_to_u64(
                preview_output
                    .public_inputs
                    .first()
                    .cloned()
                    .expect("preview exact bridge fixture should expose first public input"),
            ),
            sample_bridge_statement(0).bridge_proof.public_inputs,
        );

        aggregate_exact_single_bridge_bound_bundle(proof, statement, public_output, &bridge_proof)
            .expect("exact bridge fixture bundle should serialize")
    }

    fn build_metadata_bound_exact_single_aggregated_bundle() -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover
            .evaluate(&inputs)
            .expect("evaluation for metadata-bound exact bridge fixture should succeed");

        let mut transcript = Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving for metadata-bound exact bridge fixture should succeed");

        let statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            DEFAULT_GKR_TRANSCRIPT_DOMAIN,
        );
        let public_output = statement
            .expected_public_output()
            .expect("metadata-bound exact bridge fixture should have public output");

        let mut pipeline = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults();
        let output = pipeline
            .aggregate_statement_exact_single(proof, statement, public_output)
            .expect("metadata-bound exact single-proof aggregation should succeed");
        let bundle = AggregatedProofBundle::from_output(&output)
            .expect("metadata-bound exact bridge fixture bundle should build")
            .encode()
            .expect("metadata-bound exact bridge fixture bundle should encode");
        bind_bridge_public_inputs_to_exact_layer2_bundle(
            &bundle,
            &sample_bridge_statement(0).bridge_proof.public_inputs,
        )
        .expect("metadata-bound exact bridge fixture bundle should bind")
    }

    fn build_hash_relation_bound_exact_single_aggregated_bundle() -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover
            .evaluate(&inputs)
            .expect("evaluation for hash relation-bound exact bridge fixture should succeed");

        let mut transcript = Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving for hash relation-bound exact bridge fixture should succeed");

        let statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            DEFAULT_GKR_TRANSCRIPT_DOMAIN,
        );
        let public_output = statement
            .expected_public_output()
            .expect("hash relation-bound exact bridge fixture should have public output");

        let bridge_public_inputs = sample_bridge_statement(0).bridge_proof.public_inputs;
        let mut pipeline = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults();
        let mut output = pipeline
            .aggregate_statement_exact_single_with_public_input_suffix(
                proof,
                statement,
                public_output,
                crate::bridge_statement::bridge_public_inputs_hash_suffix(&bridge_public_inputs),
            )
            .expect("hash relation-bound exact single-proof aggregation should succeed");

        let mut hasher = Keccak256::new();
        hasher.update(b"bridge_exact_relation_binding_v1");
        hasher.update(bridge_public_inputs.public_inputs_hash());
        output.aggregated_proof.metadata = output
            .aggregated_proof
            .metadata
            .with_external_binding(
                &output.public_inputs,
                output.aggregated_proof.verification_trace.as_ref(),
                hasher.finalize().into(),
            )
            .expect("hash relation-bound exact bridge fixture binding should succeed");

        assert!(
            pipeline
                .verify(&output)
                .expect("hash relation-bound exact bridge fixture should verify")
        );

        AggregatedProofBundle::from_output(&output)
            .expect("hash relation-bound exact bridge fixture bundle should build")
            .encode()
            .expect("hash relation-bound exact bridge fixture bundle should encode")
    }

    fn build_public_inputs_relation_bound_exact_single_aggregated_bundle() -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect(
            "evaluation for public-input-only relation-bound exact bridge fixture should succeed",
        );

        let mut transcript = Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN);
        let proof = prover.prove(&mut transcript).expect(
            "proving for public-input-only relation-bound exact bridge fixture should succeed",
        );

        let statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            DEFAULT_GKR_TRANSCRIPT_DOMAIN,
        );
        let public_output = statement.expected_public_output().expect(
            "public-input-only relation-bound exact bridge fixture should have public output",
        );

        aggregate_exact_single_bridge_public_inputs_bound_bundle_legacy(
            proof,
            statement,
            public_output,
            &sample_bridge_statement(0).bridge_proof.public_inputs,
        )
        .expect("public-input-only relation-bound exact bridge fixture bundle should encode")
    }

    fn build_statement_relation_bound_exact_single_aggregated_bundle_legacy() -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover
            .evaluate(&inputs)
            .expect("evaluation for statement-bound relation exact bridge fixture should succeed");

        let mut transcript = Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving for statement-bound relation exact bridge fixture should succeed");

        let statement = GKRVerifierStatement::with_transcript_domain(
            circuit,
            inputs,
            DEFAULT_GKR_TRANSCRIPT_DOMAIN,
        );
        let public_output = statement
            .expected_public_output()
            .expect("statement-bound relation exact bridge fixture should have public output");

        let preview_output = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults()
        .aggregate_statement_exact_single(proof.clone(), statement.clone(), public_output.clone())
        .expect("preview statement-bound exact bridge fixture aggregation should succeed");
        let bridge_proof = canonical_bridge_proof_for_binding(
            goldilocks_public_input_to_u64(preview_output.public_inputs.first().cloned().expect(
                "preview statement-bound exact bridge fixture should expose first public input",
            )),
            sample_bridge_statement(0).bridge_proof.public_inputs,
        );

        aggregate_exact_single_bridge_statement_bound_bundle_legacy(
            proof,
            statement,
            public_output,
            &bridge_proof,
        )
        .expect("statement-bound relation exact bridge fixture bundle should encode")
    }

    fn extract_fri_binding(bundle_bytes: &[u8]) -> u64 {
        let bundle = AggregatedProofBundle::decode(bundle_bytes).expect("bundle should decode");
        let output = bundle
            .into_output::<GoldilocksRingNTT>()
            .expect("bundle should validate");
        let public_input = output
            .public_inputs
            .first()
            .cloned()
            .expect("bridge exact bundle should expose first public input");
        let coeff = public_input.coeffs()[0];
        debug_assert!(coeff.c1.is_zero());
        debug_assert!(coeff.c2.is_zero());
        coeff.c0.into_bigint().0[0]
    }

    fn rewrite_bundle_verification_mode(
        bundle_bytes: &[u8],
        mode: AggregationVerificationMode,
    ) -> Vec<u8> {
        let bundle = AggregatedProofBundle::decode(bundle_bytes).expect("bundle should decode");
        let mut output = bundle
            .into_output::<GoldilocksRingNTT>()
            .expect("bundle should validate");
        output.aggregated_proof.metadata =
            folding::aggregation::AggregatedProofMetadata::new_bound_with_external_binding(
                output.aggregated_proof.metadata.relation_kind,
                mode,
                &output.public_inputs,
                output.aggregated_proof.verification_trace.as_ref(),
                output.aggregated_proof.num_proofs_aggregated,
                output.aggregated_proof.metadata.external_binding_hash,
            )
            .expect("mutated metadata should remain internally consistent");
        AggregatedProofBundle::from_output(&output)
            .expect("mutated bundle should build")
            .encode()
            .expect("mutated bundle should encode")
    }

    #[test]
    fn test_bridge_submission_bundle_roundtrip_verifies() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");
        let bytes = bundle
            .encode()
            .expect("bridge submission bundle should encode");
        let decoded =
            BridgeSubmissionBundle::decode(&bytes).expect("bridge submission bundle should decode");

        decoded
            .verify()
            .expect("bridge submission bundle should verify");
    }

    #[test]
    #[cfg(feature = "pq-signing")]
    fn test_pq_signed_bridge_submission_roundtrip_verifies() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");
        let keypair = pq_signing::PqKeypair::from_seed(
            pq_signing::PqAlgorithm::Dilithium3,
            b"signed-bridge-submission-roundtrip",
        );

        let signed = PqSignedBridgeSubmissionBundle::new(&bundle, &keypair)
            .expect("signed bridge submission should build");
        let encoded = signed
            .encode()
            .expect("signed bridge submission should encode");
        let decoded = PqSignedBridgeSubmissionBundle::decode(&encoded)
            .expect("signed bridge submission should decode");
        let verified = decoded
            .verify()
            .expect("signed bridge submission should verify");

        assert_eq!(verified, bundle);
        assert_eq!(decoded.algorithm, BridgePqSignatureAlgorithm::Dilithium3);
        assert!(decoded.signature_calldata_gas > 0);
    }

    #[test]
    #[cfg(feature = "pq-signing")]
    fn test_pq_signed_bridge_submission_rejects_mutated_payload() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");
        let keypair = pq_signing::PqKeypair::from_seed(
            pq_signing::PqAlgorithm::Dilithium3,
            b"signed-bridge-submission-mutation",
        );
        let mut signed = PqSignedBridgeSubmissionBundle::new(&bundle, &keypair)
            .expect("signed bridge submission should build");
        let last = signed
            .unsigned_submission_bundle
            .last_mut()
            .expect("signed payload should not be empty");
        *last ^= 0x01;

        let err = signed
            .verify()
            .expect_err("payload mutation must fail before admission");
        let message = err.to_string();
        assert!(
            message.contains("signature verification failed")
                || message.contains("serialization error")
                || message.contains("invalid bridge submission bundle")
                || message.contains("does not match"),
            "unexpected mutation error: {message}"
        );
    }

    #[test]
    #[cfg(feature = "pq-signing")]
    fn test_pq_signed_bridge_submission_rejects_mutated_signature() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");
        let keypair = pq_signing::PqKeypair::from_seed(
            pq_signing::PqAlgorithm::Dilithium3,
            b"signed-bridge-submission-signature-mutation",
        );
        let mut signed = PqSignedBridgeSubmissionBundle::new(&bundle, &keypair)
            .expect("signed bridge submission should build");
        signed.signature[10] ^= 0x01;

        let err = signed
            .verify()
            .expect_err("signature mutation must fail before admission");
        assert!(err.to_string().contains("signature verification failed"));
    }

    #[test]
    #[cfg(feature = "pq-signing")]
    fn test_pq_signed_bridge_submission_rejects_missing_signature() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");
        let keypair = pq_signing::PqKeypair::from_seed(
            pq_signing::PqAlgorithm::Dilithium3,
            b"signed-bridge-submission-missing-signature",
        );
        let mut signed = PqSignedBridgeSubmissionBundle::new(&bundle, &keypair)
            .expect("signed bridge submission should build");
        signed.signature.clear();

        let err = signed
            .verify()
            .expect_err("missing PQ signature must be rejected");
        assert!(err.to_string().contains("signature for Dilithium3 must be"));
    }

    #[test]
    fn test_bridge_submission_bundle_inspect_reports_strict_binding_mode() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");

        let inspection = bundle
            .inspect()
            .expect("strict bridge submission bundle should inspect");
        assert_eq!(
            inspection.binding.mode,
            BridgeExactBindingMode::RelationBoundTypedBinaryProof
        );
        assert!(inspection.binding.mode.is_strict());
        assert!(inspection.binding.mode.is_relation_bound());
    }

    #[test]
    fn test_bridge_submission_bundle_new_rejects_fold_trace_mode_for_strict_binding() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let fold_trace_bundle = rewrite_bundle_verification_mode(
            &aggregated_bundle,
            AggregationVerificationMode::FoldTrace,
        );
        let err = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&fold_trace_bundle)),
            fold_trace_bundle,
        )
        .expect_err("strict bridge submission bundle must reject fold-trace verification mode");
        assert!(
            err.to_string()
                .contains("SingleLinearized verification mode")
        );
    }

    #[test]
    fn test_bridge_submission_bundle_verify_with_request_accepts_matching_request() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let statement = sample_bridge_statement(extract_fri_binding(&aggregated_bundle));
        let request = sample_bridge_request_for(&statement);
        let bundle = BridgeSubmissionBundle::new(statement, aggregated_bundle)
            .expect("bridge submission bundle should build");

        bundle
            .verify_with_request(&request)
            .expect("matching typed request must verify with the strict submission bundle");
    }

    #[test]
    fn test_bridge_submission_bundle_verify_with_request_rejects_mismatched_statement() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let statement = sample_bridge_statement(extract_fri_binding(&aggregated_bundle));
        let mut request = sample_bridge_request_for(&statement);
        request.statement.public_inputs.timestamp ^= 1;
        let bundle = BridgeSubmissionBundle::new(statement, aggregated_bundle)
            .expect("bridge submission bundle should build");

        let error = bundle
            .verify_with_request(&request)
            .expect_err("mismatched typed request statement must be rejected");
        assert!(error.to_string().contains("bridge public inputs"));
    }

    #[test]
    fn test_bridge_submission_bundle_rejects_tampered_statement_hash() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let mut bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");
        bundle.bridge_statement_hash[0] ^= 0x01;

        let error = bundle
            .verify()
            .expect_err("tampered bridge_statement_hash should be rejected");
        assert!(error.to_string().contains("bridge_statement_hash"));
    }

    #[test]
    fn test_bridge_submission_bundle_rejects_tampered_bridge_binary_proof_hash() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let mut bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");
        bundle.bridge_binary_proof_hash[0] ^= 0x01;

        let error = bundle
            .verify()
            .expect_err("tampered bridge_binary_proof_hash should be rejected");
        assert!(error.to_string().contains("bridge_binary_proof_hash"));
    }

    #[test]
    fn test_bridge_submission_bundle_rejects_tampered_aggregated_bundle_hash() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let mut bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");
        bundle.aggregated_bundle_hash[0] ^= 0x01;

        let error = bundle
            .verify()
            .expect_err("tampered aggregated_bundle_hash should be rejected");
        assert!(error.to_string().contains("aggregated_bundle_hash"));
    }

    #[test]
    fn test_bridge_submission_bundle_rejects_tampered_inner_bundle_bytes() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let mut bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");
        bundle.aggregated_bundle[0] ^= 0x01;

        let error = bundle
            .verify()
            .expect_err("tampered inner aggregated bundle should be rejected");
        assert!(
            error.to_string().contains("aggregated_bundle_hash")
                || error.to_string().contains("aggregated proof bundle")
        );
    }

    #[test]
    fn test_bridge_submission_bundle_rejects_mismatched_fri_binding() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let mut bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");
        bundle.bridge_statement.bridge_proof.fri_root[31] ^= 0x01;
        bundle.bridge_statement_hash = bundle
            .bridge_statement
            .statement_hash()
            .expect("bridge statement hash should recompute");
        bundle.bridge_binary_proof_hash = bundle
            .bridge_statement
            .bridge_proof
            .binary_proof_hash()
            .expect("bridge proof hash should recompute");

        let error = bundle
            .verify()
            .expect_err("mismatched FRI binding should be rejected");
        assert!(error.to_string().contains("FRI root binding mismatch"));
    }

    #[test]
    fn test_bridge_submission_bundle_rejects_mismatched_bridge_public_inputs_binding() {
        let aggregated_bundle = build_exact_single_aggregated_bundle();
        let mut bundle = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("bridge submission bundle should build");
        bundle.bridge_statement.bridge_proof.public_inputs.timestamp ^= 0x01;
        bundle.bridge_statement_hash = bundle
            .bridge_statement
            .statement_hash()
            .expect("bridge statement hash should recompute");
        bundle.bridge_binary_proof_hash = bundle
            .bridge_statement
            .bridge_proof
            .binary_proof_hash()
            .expect("bridge proof hash should recompute");

        let error = bundle
            .verify()
            .expect_err("mismatched bridge public inputs should be rejected");
        assert!(
            error
                .to_string()
                .contains("bridge public-input hash binding mismatch")
        );
    }

    #[test]
    fn test_bridge_submission_bundle_new_rejects_metadata_only_exact_bundle() {
        let aggregated_bundle = build_metadata_bound_exact_single_aggregated_bundle();
        let error = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect_err(
            "strict bridge submission bundle constructor should reject metadata-only exact bundles",
        );
        assert!(error.to_string().contains("relation-bound"));
    }

    #[test]
    fn test_bridge_submission_bundle_legacy_verify_accepts_metadata_only_exact_bundle() {
        let aggregated_bundle = build_metadata_bound_exact_single_aggregated_bundle();
        let bundle = BridgeSubmissionBundle::new_legacy_compatible(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("legacy-compatible bridge submission bundle should build");

        bundle
            .verify_legacy_compatible()
            .expect("legacy-compatible bridge submission bundle should verify");

        let error = bundle.verify().expect_err(
            "strict bridge submission verification should reject metadata-only exact bundles",
        );
        assert!(error.to_string().contains("relation-bound"));
    }

    #[test]
    fn test_bridge_submission_bundle_legacy_verify_rejects_fold_trace_mode() {
        let aggregated_bundle = build_metadata_bound_exact_single_aggregated_bundle();
        let fold_trace_bundle = rewrite_bundle_verification_mode(
            &aggregated_bundle,
            AggregationVerificationMode::FoldTrace,
        );
        let error = BridgeSubmissionBundle::new_legacy_compatible(
            sample_bridge_statement(extract_fri_binding(&fold_trace_bundle)),
            fold_trace_bundle,
        )
        .expect_err("legacy-compatible bridge submission must reject fold-trace mode");
        assert!(
            error
                .to_string()
                .contains("SingleLinearized verification mode")
        );
    }

    #[test]
    fn test_bridge_submission_bundle_legacy_new_rejects_fold_trace_hash_relation_bundle() {
        let aggregated_bundle = build_hash_relation_bound_exact_single_aggregated_bundle();
        let fold_trace_bundle = rewrite_bundle_verification_mode(
            &aggregated_bundle,
            AggregationVerificationMode::FoldTrace,
        );
        let error = BridgeSubmissionBundle::new_legacy_compatible(
            sample_bridge_statement(extract_fri_binding(&fold_trace_bundle)),
            fold_trace_bundle,
        )
        .expect_err("legacy-compatible hash-relation submission must reject fold-trace mode");
        assert!(
            error
                .to_string()
                .contains("SingleLinearized verification mode")
        );
    }

    #[test]
    fn test_bridge_submission_bundle_legacy_new_rejects_fold_trace_public_inputs_bundle() {
        let aggregated_bundle = build_public_inputs_relation_bound_exact_single_aggregated_bundle();
        let fold_trace_bundle = rewrite_bundle_verification_mode(
            &aggregated_bundle,
            AggregationVerificationMode::FoldTrace,
        );
        let error = BridgeSubmissionBundle::new_legacy_compatible(
            sample_bridge_statement(extract_fri_binding(&fold_trace_bundle)),
            fold_trace_bundle,
        )
        .expect_err("legacy-compatible public-inputs submission must reject fold-trace mode");
        assert!(
            error
                .to_string()
                .contains("SingleLinearized verification mode")
        );
    }

    #[test]
    fn test_bridge_submission_bundle_legacy_new_rejects_fold_trace_statement_bundle() {
        let aggregated_bundle =
            build_statement_relation_bound_exact_single_aggregated_bundle_legacy();
        let fold_trace_bundle = rewrite_bundle_verification_mode(
            &aggregated_bundle,
            AggregationVerificationMode::FoldTrace,
        );
        let error = BridgeSubmissionBundle::new_legacy_compatible(
            sample_bridge_statement(extract_fri_binding(&fold_trace_bundle)),
            fold_trace_bundle,
        )
        .expect_err("legacy-compatible statement-relation submission must reject fold-trace mode");
        assert!(
            error
                .to_string()
                .contains("SingleLinearized verification mode")
        );
    }

    #[test]
    fn test_bridge_submission_bundle_new_rejects_hash_only_relation_bound_exact_bundle() {
        let aggregated_bundle = build_hash_relation_bound_exact_single_aggregated_bundle();
        let error = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect_err(
            "strict bridge submission bundle constructor should reject hash-only relation-bound exact bundles",
        );
        assert!(error.to_string().contains("relation-bound"));
    }

    #[test]
    fn test_bridge_submission_bundle_legacy_verify_accepts_hash_only_relation_bound_exact_bundle() {
        let aggregated_bundle = build_hash_relation_bound_exact_single_aggregated_bundle();
        let bundle = BridgeSubmissionBundle::new_legacy_compatible(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("legacy-compatible bridge submission bundle should build");

        bundle
            .verify_legacy_compatible()
            .expect("legacy-compatible bridge submission bundle should verify");

        let error = bundle.verify().expect_err(
            "strict bridge submission verification should reject hash-only relation-bound exact bundles",
        );
        assert!(error.to_string().contains("relation-bound"));
    }

    #[test]
    fn test_bridge_submission_bundle_new_rejects_public_inputs_only_relation_bound_exact_bundle() {
        let aggregated_bundle = build_public_inputs_relation_bound_exact_single_aggregated_bundle();
        let error = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect_err(
            "strict bridge submission bundle constructor should reject public-input-only relation-bound exact bundles",
        );
        assert!(error.to_string().contains("relation-bound"));
    }

    #[test]
    fn test_bridge_submission_bundle_legacy_verify_accepts_public_inputs_only_relation_bound_exact_bundle()
     {
        let aggregated_bundle = build_public_inputs_relation_bound_exact_single_aggregated_bundle();
        let bundle = BridgeSubmissionBundle::new_legacy_compatible(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("legacy-compatible bridge submission bundle should build");

        bundle
            .verify_legacy_compatible()
            .expect("legacy-compatible bridge submission bundle should verify");

        let error = bundle.verify().expect_err(
            "strict bridge submission verification should reject public-input-only relation-bound exact bundles",
        );
        assert!(error.to_string().contains("relation-bound"));
    }

    #[test]
    fn test_bridge_submission_bundle_new_rejects_statement_relation_bound_exact_bundle_legacy() {
        let aggregated_bundle =
            build_statement_relation_bound_exact_single_aggregated_bundle_legacy();
        let error = BridgeSubmissionBundle::new(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect_err(
            "strict bridge submission bundle constructor should reject statement-bound legacy exact bundles",
        );
        assert!(error.to_string().contains("relation-bound"));
    }

    #[test]
    fn test_bridge_submission_bundle_legacy_verify_accepts_statement_relation_bound_exact_bundle_legacy()
     {
        let aggregated_bundle =
            build_statement_relation_bound_exact_single_aggregated_bundle_legacy();
        let bundle = BridgeSubmissionBundle::new_legacy_compatible(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("legacy-compatible bridge submission bundle should build");

        bundle
            .verify_legacy_compatible()
            .expect("legacy-compatible bridge submission bundle should verify");

        let error = bundle.verify().expect_err(
            "strict bridge submission verification should reject statement-bound legacy exact bundles",
        );
        assert!(error.to_string().contains("relation-bound"));
    }

    #[test]
    fn test_bridge_submission_bundle_legacy_inspect_reports_statement_legacy_mode() {
        let aggregated_bundle =
            build_statement_relation_bound_exact_single_aggregated_bundle_legacy();
        let bundle = BridgeSubmissionBundle::new_legacy_compatible(
            sample_bridge_statement(extract_fri_binding(&aggregated_bundle)),
            aggregated_bundle,
        )
        .expect("legacy-compatible bridge submission bundle should build");

        let inspection = bundle
            .inspect_legacy_compatible()
            .expect("legacy-compatible bridge submission bundle should inspect");
        assert_eq!(
            inspection.binding.mode,
            BridgeExactBindingMode::RelationBoundTypedStatementLegacy
        );
        assert!(!inspection.binding.mode.is_strict());
        assert!(inspection.binding.mode.is_relation_bound());

        let error = bundle
            .inspect()
            .expect_err("strict inspection should reject legacy statement-bound exact bundles");
        assert!(error.to_string().contains("relation-bound"));
    }
}
