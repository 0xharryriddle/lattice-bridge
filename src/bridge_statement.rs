//! Typed bridge statement helpers aligned with `LatticeBridgeVerifier.sol`.
//!
//! This module freezes the current on-chain bridge boundary used by the
//! Solidity verifier:
//!
//! - Binary proof header: `version(4) + numQueries(2) + numLayers(1) + flags(1)`
//! - Binary FRI root: `bytes32`
//! - Binary public-input tail:
//!   `srcRoot(32) + dstRoot(32) + msgHash(32) + timestamp(8)`
//! - Structured public-input hash:
//!   `keccak256(abi.encode(srcRoot, dstRoot, msgHash, timestamp))`
//!
//! The helpers here intentionally focus on the bridge statement boundary and
//! proof-wire compatibility, not on proof generation itself.

use folding::{
    AggregatedProofBundle, AggregationPipeline, GKRVerifierStatement,
    aggregation::{
        AggregationRelationKind, AggregationVerificationMode, DefaultDecompositionParams,
    },
    cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT},
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use thiserror::Error;

#[cfg(test)]
use folding::ark_ff::{PrimeField, Zero};
#[cfg(test)]
use stark_rings::PolyRing;

/// Binary protocol version expected by `LatticeBridgeVerifier.sol`.
pub const BRIDGE_PROTOCOL_VERSION: u32 = 1;

/// Number of FRI queries required by the on-chain verifier.
pub const BRIDGE_FRI_NUM_QUERIES: u16 = 24;

/// Maximum Merkle depth accepted by the on-chain verifier.
pub const BRIDGE_MAX_MERKLE_DEPTH: u8 = 24;

/// Fixed binary header size in bytes.
pub const BRIDGE_BINARY_HEADER_SIZE: usize = 8;

/// Fixed bridge public-input tail size in bytes.
pub const BRIDGE_PUBLIC_INPUTS_SIZE: usize = 104;

/// Fixed FRI Merkle root size in bytes.
pub const BRIDGE_FRI_ROOT_SIZE: usize = 32;

/// Offset of the FRI Merkle root within the packed binary proof.
pub const BRIDGE_FRI_ROOT_OFFSET: usize = BRIDGE_BINARY_HEADER_SIZE;

/// Offset of the FRI query block within the packed binary proof.
pub const BRIDGE_QUERY_DATA_OFFSET: usize = BRIDGE_BINARY_HEADER_SIZE + BRIDGE_FRI_ROOT_SIZE;

/// Smallest binary proof accepted by the Solidity parser.
///
/// This matches the contract's `MIN_PROOF_SIZE = 56` and does not require a
/// dedicated explicit public-input tail yet.
pub const BRIDGE_SOLIDITY_MIN_PROOF_SIZE: usize = 56;

/// Smallest canonical Rust-side binary proof:
/// header + root + explicit public-input tail.
pub const BRIDGE_MIN_CANONICAL_BINARY_PROOF_SIZE: usize =
    BRIDGE_BINARY_HEADER_SIZE + BRIDGE_FRI_ROOT_SIZE + BRIDGE_PUBLIC_INPUTS_SIZE;

/// Goldilocks field modulus used by the on-chain NIFS verifier.
pub const GOLDILOCKS_MODULUS: u64 = 0xFFFF_FFFF_0000_0001;

/// Errors for bridge-statement encoding and parsing.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BridgeStatementError {
    #[error("invalid bridge proof header size: expected {expected}, got {actual}")]
    InvalidHeaderSize { expected: usize, actual: usize },

    #[error("invalid bridge public-input size: expected at least {expected}, got {actual}")]
    InvalidPublicInputsSize { expected: usize, actual: usize },

    #[error("invalid binary proof size: expected at least {expected}, got {actual}")]
    InvalidBinaryProofSize { expected: usize, actual: usize },

    #[error("invalid bridge query-data size: expected {expected}, got {actual}")]
    InvalidQueryDataSize { expected: usize, actual: usize },

    #[error("unsupported protocol version {actual}, expected {expected}")]
    InvalidProtocolVersion { expected: u32, actual: u32 },

    #[error("invalid number of FRI queries {actual}, expected {expected}")]
    InvalidNumQueries { expected: u16, actual: u16 },

    #[error("invalid Merkle depth {actual}, expected 1..={expected}")]
    InvalidMerkleDepth { expected: u8, actual: u8 },

    #[error("invalid aggregated proof bundle: {0}")]
    InvalidAggregatedProofBundle(String),

    #[error("unsupported aggregated proof bundle: {0}")]
    UnsupportedAggregatedProofBundle(String),

    #[error("aggregated proof bundle is missing the first public input")]
    MissingAggregatedPublicInput,

    #[error("FRI root binding mismatch: expected Goldilocks scalar {expected}")]
    FriRootBindingMismatch { expected: u64 },

    #[error("bridge public-input hash binding mismatch")]
    BridgePublicInputsHashBindingMismatch,

    #[error(
        "exact Layer 2 bridge binding must be relation-bound; metadata-only binding is legacy-only"
    )]
    RelationBoundExactBridgeBindingRequired,

    #[error("strict relation-bound bridge binding requires SingleLinearized verification mode")]
    StrictRelationBoundBridgeBindingRequiresSingleLinearizedMode,

    #[error("legacy exact bridge binding requires SingleLinearized verification mode")]
    LegacyExactBridgeBindingRequiresSingleLinearizedMode,
}

pub type Result<T> = std::result::Result<T, BridgeStatementError>;

const BRIDGE_RELATION_HASH_BINDING_DOMAIN: &[u8] = b"bridge_exact_relation_binding_v1";
const BRIDGE_RELATION_TYPED_PUBLIC_INPUTS_BINDING_DOMAIN: &[u8] =
    b"bridge_exact_relation_binding_v2_full_public_inputs";
const BRIDGE_RELATION_TYPED_STATEMENT_BINDING_DOMAIN: &[u8] =
    b"bridge_exact_relation_binding_v3_full_statement";
const BRIDGE_RELATION_TYPED_BINARY_PROOF_BINDING_DOMAIN: &[u8] =
    b"bridge_exact_relation_binding_v4_binary_proof_hash";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeExactBindingMode {
    RelationBoundTypedBinaryProof,
    RelationBoundTypedStatementLegacy,
    RelationBoundTypedPublicInputsLegacy,
    RelationBoundHashOnlyLegacy,
    MetadataOnlyLegacy,
}

impl BridgeExactBindingMode {
    #[must_use]
    pub fn is_relation_bound(self) -> bool {
        !matches!(self, Self::MetadataOnlyLegacy)
    }

    #[must_use]
    pub fn is_strict(self) -> bool {
        matches!(self, Self::RelationBoundTypedBinaryProof)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactBridgeBindingInspection {
    pub mode: BridgeExactBindingMode,
    pub fri_root_binding_goldilocks: u64,
    pub aggregated_public_input_len: usize,
    pub external_binding_hash: [u8; 32],
}

fn decode_exact_publicly_verifiable_bundle(
    aggregated_bundle_bytes: &[u8],
) -> Result<folding::pipeline::PipelineOutput<GoldilocksRingNTT>> {
    let bundle = AggregatedProofBundle::decode(aggregated_bundle_bytes)
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?;
    let output = bundle
        .into_output::<GoldilocksRingNTT>()
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?;

    if !output.aggregated_proof.metadata.is_publicly_verifiable() {
        return Err(BridgeStatementError::UnsupportedAggregatedProofBundle(
            "aggregated proof bundle is not publicly verifiable".to_string(),
        ));
    }

    if output.aggregated_proof.metadata.relation_kind
        != AggregationRelationKind::RealVerifierRelation
    {
        return Err(BridgeStatementError::UnsupportedAggregatedProofBundle(
            "aggregated proof bundle does not encode a real verifier relation".to_string(),
        ));
    }

    Ok(output)
}

fn bridge_hash_relation_binding_hash(public_inputs: &BridgePublicInputs) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(BRIDGE_RELATION_HASH_BINDING_DOMAIN);
    hasher.update(public_inputs.public_inputs_hash());
    hasher.finalize().into()
}

fn bridge_typed_public_inputs_relation_binding_hash(
    public_inputs: &BridgePublicInputs,
) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(BRIDGE_RELATION_TYPED_PUBLIC_INPUTS_BINDING_DOMAIN);
    hasher.update(public_inputs.public_inputs_hash());
    hasher.finalize().into()
}

fn bridge_typed_statement_relation_binding_hash(
    header: &BridgeProofHeader,
    fri_root: &[u8; 32],
    public_inputs: &BridgePublicInputs,
) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(BRIDGE_RELATION_TYPED_STATEMENT_BINDING_DOMAIN);
    hasher.update(header.encode());
    hasher.update(fri_root);
    hasher.update(public_inputs.encode_binary_tail());
    hasher.finalize().into()
}

fn bridge_typed_binary_proof_relation_binding_hash(binary_proof_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(BRIDGE_RELATION_TYPED_BINARY_PROOF_BINDING_DOMAIN);
    hasher.update(binary_proof_hash);
    hasher.finalize().into()
}

/// Parsed bridge proof layout for the packed binary verifier path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeBinaryProofLayout {
    pub header: BridgeProofHeader,
    pub fri_root: [u8; 32],
    pub binary_proof_hash: [u8; 32],
    pub query_data_size: usize,
    pub query_data_end: usize,
    pub has_explicit_public_inputs_tail: bool,
    pub public_inputs: BridgePublicInputs,
}

impl BridgeBinaryProofLayout {
    /// Compute the exact FRI query-block size implied by the header.
    #[must_use]
    pub fn query_data_size(header: BridgeProofHeader) -> usize {
        usize::from(header.num_queries) * (16 + usize::from(header.num_layers) * 32)
    }

    /// Return the end offset of the FRI query block.
    #[must_use]
    pub fn query_data_end(header: BridgeProofHeader) -> usize {
        BRIDGE_QUERY_DATA_OFFSET + Self::query_data_size(header)
    }

    /// Return the canonical Rust-side proof size for a header.
    #[must_use]
    pub fn canonical_size(header: BridgeProofHeader) -> usize {
        Self::query_data_end(header) + BRIDGE_PUBLIC_INPUTS_SIZE
    }

    /// Parse and validate the current packed binary proof boundary:
    /// header + FRI root + body + public-input tail.
    pub fn parse(proof: &[u8]) -> Result<Self> {
        if proof.len() < BRIDGE_SOLIDITY_MIN_PROOF_SIZE {
            return Err(BridgeStatementError::InvalidBinaryProofSize {
                expected: BRIDGE_SOLIDITY_MIN_PROOF_SIZE,
                actual: proof.len(),
            });
        }

        let header = BridgeProofHeader::decode(&proof[..BRIDGE_BINARY_HEADER_SIZE])?;
        header.validate()?;
        let query_data_size = Self::query_data_size(header);
        let query_data_end = Self::query_data_end(header);
        if proof.len() < query_data_end {
            return Err(BridgeStatementError::InvalidBinaryProofSize {
                expected: query_data_end,
                actual: proof.len(),
            });
        }

        let mut fri_root = [0u8; BRIDGE_FRI_ROOT_SIZE];
        fri_root.copy_from_slice(
            &proof[BRIDGE_FRI_ROOT_OFFSET..BRIDGE_FRI_ROOT_OFFSET + BRIDGE_FRI_ROOT_SIZE],
        );

        let public_inputs = BridgePublicInputs::decode_binary_tail(proof)?;
        let has_explicit_public_inputs_tail =
            proof.len() >= query_data_end + BRIDGE_PUBLIC_INPUTS_SIZE;

        Ok(Self {
            header,
            fri_root,
            binary_proof_hash: BridgePublicInputs::binary_proof_hash(proof),
            query_data_size,
            query_data_end,
            has_explicit_public_inputs_tail,
            public_inputs,
        })
    }

    /// Compute the structured bridge proof hash bound by `verifyBridgeProof`.
    #[must_use]
    pub fn structured_proof_hash(&self) -> [u8; 32] {
        self.public_inputs.structured_proof_hash(&self.fri_root)
    }

    /// Compute the Goldilocks binding of the parsed FRI root.
    #[must_use]
    pub fn fri_root_binding_goldilocks(&self) -> u64 {
        BridgePublicInputs::fri_root_binding_goldilocks(&self.fri_root)
    }

    /// Verify that a publicly verifiable exact Layer 2 aggregated bundle binds
    /// its first public input to this proof's FRI root exactly as the current
    /// Solidity verifier does.
    ///
    /// This is the concrete bridge-to-recursive boundary enforced today:
    /// `uint256(fri.root) % Goldilocks == accumulator.publicInputs[0]`.
    pub fn verify_exact_layer2_fri_binding(&self, aggregated_bundle_bytes: &[u8]) -> Result<()> {
        let output = decode_exact_publicly_verifiable_bundle(aggregated_bundle_bytes)?;

        let actual_binding = output
            .public_inputs
            .first()
            .cloned()
            .ok_or(BridgeStatementError::MissingAggregatedPublicInput)?;
        let expected_binding = self.fri_root_binding_goldilocks();
        let expected_ring_binding = GoldilocksRingNTT::from(expected_binding as u128);

        if actual_binding != expected_ring_binding {
            return Err(BridgeStatementError::FriRootBindingMismatch {
                expected: expected_binding,
            });
        }

        Ok(())
    }

    /// Verify the current bridge-to-Layer-2 binding:
    /// the exact FRI-root binding plus the typed bridge public-input hash
    /// embedded in the exact Layer 2 metadata.
    pub fn verify_exact_layer2_bridge_binding(&self, aggregated_bundle_bytes: &[u8]) -> Result<()> {
        let output = decode_exact_publicly_verifiable_bundle(aggregated_bundle_bytes)?;
        self.verify_output_bridge_binding(&output)
    }

    /// Verify that the exact Layer 2 artifact uses the stronger
    /// relation-bound bridge binding path, not only the legacy metadata-level
    /// binding.
    pub fn verify_relation_bound_exact_layer2_bridge_binding(
        &self,
        aggregated_bundle_bytes: &[u8],
    ) -> Result<()> {
        let output = decode_exact_publicly_verifiable_bundle(aggregated_bundle_bytes)?;
        self.verify_output_relation_bound_bridge_binding(&output)
    }

    pub fn inspect_exact_layer2_bridge_binding(
        &self,
        aggregated_bundle_bytes: &[u8],
    ) -> Result<ExactBridgeBindingInspection> {
        let output = decode_exact_publicly_verifiable_bundle(aggregated_bundle_bytes)?;
        self.inspect_output_bridge_binding(&output)
    }

    fn verify_output_bridge_binding(
        &self,
        output: &folding::pipeline::PipelineOutput<GoldilocksRingNTT>,
    ) -> Result<()> {
        self.inspect_output_bridge_binding(output).map(|_| ())
    }

    fn verify_output_relation_bound_bridge_binding(
        &self,
        output: &folding::pipeline::PipelineOutput<GoldilocksRingNTT>,
    ) -> Result<()> {
        match self.inspect_output_bridge_binding(output)?.mode {
            BridgeExactBindingMode::RelationBoundTypedBinaryProof => Ok(()),
            BridgeExactBindingMode::RelationBoundTypedStatementLegacy
            | BridgeExactBindingMode::RelationBoundTypedPublicInputsLegacy
            | BridgeExactBindingMode::RelationBoundHashOnlyLegacy
            | BridgeExactBindingMode::MetadataOnlyLegacy => {
                Err(BridgeStatementError::RelationBoundExactBridgeBindingRequired)
            }
        }
    }

    fn inspect_output_bridge_binding(
        &self,
        output: &folding::pipeline::PipelineOutput<GoldilocksRingNTT>,
    ) -> Result<ExactBridgeBindingInspection> {
        let actual_binding = output
            .public_inputs
            .first()
            .cloned()
            .ok_or(BridgeStatementError::MissingAggregatedPublicInput)?;
        let expected_binding = self.fri_root_binding_goldilocks();
        let expected_ring_binding = GoldilocksRingNTT::from(expected_binding as u128);

        if actual_binding != expected_ring_binding {
            return Err(BridgeStatementError::FriRootBindingMismatch {
                expected: expected_binding,
            });
        }

        let metadata_binding = output.aggregated_proof.metadata.external_binding_hash;
        let expected_metadata_binding = self.public_inputs.public_inputs_hash();
        let expected_hash_relation_binding = bridge_hash_relation_binding_hash(&self.public_inputs);
        let expected_typed_public_inputs_relation_binding =
            bridge_typed_public_inputs_relation_binding_hash(&self.public_inputs);
        let expected_typed_statement_relation_binding =
            bridge_typed_statement_relation_binding_hash(
                &self.header,
                &self.fri_root,
                &self.public_inputs,
            );
        let expected_typed_binary_proof_relation_binding =
            bridge_typed_binary_proof_relation_binding_hash(&self.binary_proof_hash);
        let verification_mode = output.aggregated_proof.metadata.verification_mode;
        let inspection = |mode| ExactBridgeBindingInspection {
            mode,
            fri_root_binding_goldilocks: expected_binding,
            aggregated_public_input_len: output.public_inputs.len(),
            external_binding_hash: metadata_binding,
        };

        if metadata_binding == expected_typed_binary_proof_relation_binding {
            if verification_mode != AggregationVerificationMode::SingleLinearized {
                return Err(
                    BridgeStatementError::StrictRelationBoundBridgeBindingRequiresSingleLinearizedMode,
                );
            }
            let expected_suffix = bridge_binary_proof_layout_artifact_relation_suffix(self);
            if output.public_inputs.len() < expected_suffix.len() + 2 {
                return Err(BridgeStatementError::BridgePublicInputsHashBindingMismatch);
            }

            let actual_suffix =
                &output.public_inputs[output.public_inputs.len() - expected_suffix.len()..];
            if actual_suffix != expected_suffix.as_slice() {
                return Err(BridgeStatementError::BridgePublicInputsHashBindingMismatch);
            }
            Ok(inspection(
                BridgeExactBindingMode::RelationBoundTypedBinaryProof,
            ))
        } else if metadata_binding == expected_typed_statement_relation_binding {
            if verification_mode != AggregationVerificationMode::SingleLinearized {
                return Err(
                    BridgeStatementError::LegacyExactBridgeBindingRequiresSingleLinearizedMode,
                );
            }
            let expected_suffix = bridge_binary_proof_layout_relation_suffix(self);
            if output.public_inputs.len() < expected_suffix.len() + 2 {
                return Err(BridgeStatementError::BridgePublicInputsHashBindingMismatch);
            }

            let actual_suffix =
                &output.public_inputs[output.public_inputs.len() - expected_suffix.len()..];
            if actual_suffix != expected_suffix.as_slice() {
                return Err(BridgeStatementError::BridgePublicInputsHashBindingMismatch);
            }
            Ok(inspection(
                BridgeExactBindingMode::RelationBoundTypedStatementLegacy,
            ))
        } else if metadata_binding == expected_typed_public_inputs_relation_binding {
            if verification_mode != AggregationVerificationMode::SingleLinearized {
                return Err(
                    BridgeStatementError::LegacyExactBridgeBindingRequiresSingleLinearizedMode,
                );
            }
            let expected_suffix = bridge_public_inputs_relation_suffix(&self.public_inputs);
            if output.public_inputs.len() < expected_suffix.len() + 2 {
                return Err(BridgeStatementError::BridgePublicInputsHashBindingMismatch);
            }

            let actual_suffix =
                &output.public_inputs[output.public_inputs.len() - expected_suffix.len()..];
            if actual_suffix != expected_suffix.as_slice() {
                return Err(BridgeStatementError::BridgePublicInputsHashBindingMismatch);
            }
            Ok(inspection(
                BridgeExactBindingMode::RelationBoundTypedPublicInputsLegacy,
            ))
        } else if metadata_binding == expected_hash_relation_binding {
            if verification_mode != AggregationVerificationMode::SingleLinearized {
                return Err(
                    BridgeStatementError::LegacyExactBridgeBindingRequiresSingleLinearizedMode,
                );
            }
            let expected_suffix = bridge_public_inputs_hash_suffix(&self.public_inputs);
            if output.public_inputs.len() < expected_suffix.len() + 2 {
                return Err(BridgeStatementError::BridgePublicInputsHashBindingMismatch);
            }

            let actual_suffix =
                &output.public_inputs[output.public_inputs.len() - expected_suffix.len()..];
            if actual_suffix != expected_suffix.as_slice() {
                return Err(BridgeStatementError::BridgePublicInputsHashBindingMismatch);
            }
            Ok(inspection(
                BridgeExactBindingMode::RelationBoundHashOnlyLegacy,
            ))
        } else if metadata_binding != expected_metadata_binding {
            return Err(BridgeStatementError::BridgePublicInputsHashBindingMismatch);
        } else {
            if verification_mode != AggregationVerificationMode::SingleLinearized {
                return Err(
                    BridgeStatementError::LegacyExactBridgeBindingRequiresSingleLinearizedMode,
                );
            }
            Ok(inspection(BridgeExactBindingMode::MetadataOnlyLegacy))
        }
    }
}

/// Canonical off-chain bridge proof bytes with an explicit public-input tail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeBinaryProof {
    pub header: BridgeProofHeader,
    pub fri_root: [u8; BRIDGE_FRI_ROOT_SIZE],
    pub query_data: Vec<u8>,
    pub public_inputs: BridgePublicInputs,
}

impl BridgeBinaryProof {
    /// Encode the proof in the canonical Rust-side layout.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.header.validate()?;
        let expected_query_data_size = BridgeBinaryProofLayout::query_data_size(self.header);
        if self.query_data.len() != expected_query_data_size {
            return Err(BridgeStatementError::InvalidQueryDataSize {
                expected: expected_query_data_size,
                actual: self.query_data.len(),
            });
        }

        let mut proof = Vec::with_capacity(BridgeBinaryProofLayout::canonical_size(self.header));
        proof.extend_from_slice(&self.header.encode());
        proof.extend_from_slice(&self.fri_root);
        proof.extend_from_slice(&self.query_data);
        proof.extend_from_slice(&self.public_inputs.encode_binary_tail());
        Ok(proof)
    }

    /// Decode a canonical Rust-side proof with an explicit tail after the query
    /// block.
    pub fn decode_canonical(proof: &[u8]) -> Result<Self> {
        let layout = BridgeBinaryProofLayout::parse(proof)?;
        let expected_proof_size = BridgeBinaryProofLayout::canonical_size(layout.header);
        if proof.len() != expected_proof_size || !layout.has_explicit_public_inputs_tail {
            return Err(BridgeStatementError::InvalidBinaryProofSize {
                expected: expected_proof_size,
                actual: proof.len(),
            });
        }

        Ok(Self {
            header: layout.header,
            fri_root: layout.fri_root,
            query_data: proof[BRIDGE_QUERY_DATA_OFFSET..layout.query_data_end].to_vec(),
            public_inputs: layout.public_inputs,
        })
    }

    /// Parse any Solidity-compatible proof and report whether the public-input
    /// tail is explicit or overlaps the query block.
    pub fn inspect_solidity_compatible(proof: &[u8]) -> Result<(Self, bool)> {
        let layout = BridgeBinaryProofLayout::parse(proof)?;
        Ok((
            Self {
                header: layout.header,
                fri_root: layout.fri_root,
                query_data: proof[BRIDGE_QUERY_DATA_OFFSET..layout.query_data_end].to_vec(),
                public_inputs: layout.public_inputs,
            },
            layout.has_explicit_public_inputs_tail,
        ))
    }

    /// Compute the legacy binary proof hash used by `computeProofHash(bytes)`.
    pub fn binary_proof_hash(&self) -> Result<[u8; 32]> {
        Ok(BridgePublicInputs::binary_proof_hash(&self.encode()?))
    }

    /// Compute the structured proof hash used by `verifyBridgeProof`.
    #[must_use]
    pub fn structured_proof_hash(&self) -> [u8; 32] {
        self.public_inputs.structured_proof_hash(&self.fri_root)
    }

    /// Verify that a publicly verifiable exact Layer 2 aggregated bundle binds
    /// its first public input to this proof's FRI root exactly as the current
    /// Solidity verifier does.
    pub fn verify_exact_layer2_fri_binding(&self, aggregated_bundle_bytes: &[u8]) -> Result<()> {
        let encoded = self.encode()?;
        let layout = BridgeBinaryProofLayout::parse(&encoded)?;
        layout.verify_exact_layer2_fri_binding(aggregated_bundle_bytes)
    }

    /// Verify the full exact bridge binding into the current Layer 2 artifact.
    pub fn verify_exact_layer2_bridge_binding(&self, aggregated_bundle_bytes: &[u8]) -> Result<()> {
        let encoded = self.encode()?;
        let layout = BridgeBinaryProofLayout::parse(&encoded)?;
        layout.verify_exact_layer2_bridge_binding(aggregated_bundle_bytes)
    }

    /// Verify that the exact Layer 2 binding uses the stronger relation-bound
    /// bridge path rather than the legacy metadata-only transition path.
    pub fn verify_relation_bound_exact_layer2_bridge_binding(
        &self,
        aggregated_bundle_bytes: &[u8],
    ) -> Result<()> {
        let encoded = self.encode()?;
        let layout = BridgeBinaryProofLayout::parse(&encoded)?;
        layout.verify_relation_bound_exact_layer2_bridge_binding(aggregated_bundle_bytes)
    }

    pub fn inspect_exact_layer2_bridge_binding(
        &self,
        aggregated_bundle_bytes: &[u8],
    ) -> Result<ExactBridgeBindingInspection> {
        let encoded = self.encode()?;
        let layout = BridgeBinaryProofLayout::parse(&encoded)?;
        layout.inspect_exact_layer2_bridge_binding(aggregated_bundle_bytes)
    }
}

/// Bridge public inputs bound into the binary and structured verifier paths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgePublicInputs {
    pub src_root: [u8; 32],
    pub dst_root: [u8; 32],
    pub msg_hash: [u8; 32],
    pub timestamp: u64,
}

impl BridgePublicInputs {
    /// Encode the public inputs into the exact 104-byte binary tail expected by
    /// `LatticeBridgeVerifier._parsePublicInputs`.
    #[must_use]
    pub fn encode_binary_tail(&self) -> [u8; BRIDGE_PUBLIC_INPUTS_SIZE] {
        let mut bytes = [0u8; BRIDGE_PUBLIC_INPUTS_SIZE];
        bytes[..32].copy_from_slice(&self.src_root);
        bytes[32..64].copy_from_slice(&self.dst_root);
        bytes[64..96].copy_from_slice(&self.msg_hash);
        bytes[96..104].copy_from_slice(&self.timestamp.to_be_bytes());
        bytes
    }

    /// Decode the public inputs from the trailing 104 bytes of a binary proof.
    pub fn decode_binary_tail(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < BRIDGE_PUBLIC_INPUTS_SIZE {
            return Err(BridgeStatementError::InvalidPublicInputsSize {
                expected: BRIDGE_PUBLIC_INPUTS_SIZE,
                actual: bytes.len(),
            });
        }

        let offset = bytes.len() - BRIDGE_PUBLIC_INPUTS_SIZE;
        let tail = &bytes[offset..];

        let mut src_root = [0u8; 32];
        src_root.copy_from_slice(&tail[..32]);

        let mut dst_root = [0u8; 32];
        dst_root.copy_from_slice(&tail[32..64]);

        let mut msg_hash = [0u8; 32];
        msg_hash.copy_from_slice(&tail[64..96]);

        let mut timestamp_bytes = [0u8; 8];
        timestamp_bytes.copy_from_slice(&tail[96..104]);

        Ok(Self {
            src_root,
            dst_root,
            msg_hash,
            timestamp: u64::from_be_bytes(timestamp_bytes),
        })
    }

    /// ABI-encode the public inputs exactly as Solidity `abi.encode(...)` does
    /// for `(bytes32, bytes32, bytes32, uint64)`.
    #[must_use]
    pub fn encode_solidity_abi(&self) -> [u8; 128] {
        let mut bytes = [0u8; 128];
        bytes[..32].copy_from_slice(&self.src_root);
        bytes[32..64].copy_from_slice(&self.dst_root);
        bytes[64..96].copy_from_slice(&self.msg_hash);
        bytes[120..128].copy_from_slice(&self.timestamp.to_be_bytes());
        bytes
    }

    /// Compute `keccak256(abi.encode(srcRoot, dstRoot, msgHash, timestamp))`.
    #[must_use]
    pub fn public_inputs_hash(&self) -> [u8; 32] {
        Keccak256::digest(self.encode_solidity_abi()).into()
    }

    /// Append this statement to a binary proof as the trailing public-input
    /// block parsed by `LatticeBridgeVerifier._parsePublicInputs`.
    #[must_use]
    pub fn append_to_proof(&self, proof_prefix: &[u8]) -> Vec<u8> {
        let mut proof = Vec::with_capacity(proof_prefix.len() + BRIDGE_PUBLIC_INPUTS_SIZE);
        proof.extend_from_slice(proof_prefix);
        proof.extend_from_slice(&self.encode_binary_tail());
        proof
    }

    /// Compute the structured `verifyBridgeProof` hash:
    /// `keccak256(abi.encode(friRoot, srcRoot, dstRoot, msgHash, timestamp))`.
    #[must_use]
    pub fn structured_proof_hash(&self, fri_root: &[u8; 32]) -> [u8; 32] {
        let mut bytes = [0u8; 160];
        bytes[..32].copy_from_slice(fri_root);
        bytes[32..64].copy_from_slice(&self.src_root);
        bytes[64..96].copy_from_slice(&self.dst_root);
        bytes[96..128].copy_from_slice(&self.msg_hash);
        bytes[152..160].copy_from_slice(&self.timestamp.to_be_bytes());
        Keccak256::digest(bytes).into()
    }

    /// Compute the legacy binary `computeProofHash(bytes)` binding.
    #[must_use]
    pub fn binary_proof_hash(proof: &[u8]) -> [u8; 32] {
        Keccak256::digest(proof).into()
    }

    /// Compute the Goldilocks-field binding used by Solidity for the FRI root:
    /// `uint256(fri.root) % 0xFFFFFFFF00000001`.
    #[must_use]
    pub fn fri_root_binding_goldilocks(fri_root: &[u8; 32]) -> u64 {
        let mut acc = 0u64;
        for byte in fri_root {
            let shifted = ((acc as u128) << 8) + u128::from(*byte);
            acc = (shifted % u128::from(GOLDILOCKS_MODULUS)) as u64;
        }
        acc
    }
}

pub fn bridge_public_inputs_hash_suffix(
    public_inputs: &BridgePublicInputs,
) -> Vec<GoldilocksRingNTT> {
    public_inputs
        .public_inputs_hash()
        .chunks_exact(4)
        .map(|chunk| {
            let mut limb = [0u8; 4];
            limb.copy_from_slice(chunk);
            GoldilocksRingNTT::from(u32::from_be_bytes(limb) as u64)
        })
        .collect()
}

pub fn bridge_public_inputs_relation_suffix(
    public_inputs: &BridgePublicInputs,
) -> Vec<GoldilocksRingNTT> {
    let mut suffix = Vec::with_capacity(26);
    suffix.extend(bytes32_to_goldilocks_limbs(&public_inputs.src_root));
    suffix.extend(bytes32_to_goldilocks_limbs(&public_inputs.dst_root));
    suffix.extend(bytes32_to_goldilocks_limbs(&public_inputs.msg_hash));
    suffix.extend(u64_to_goldilocks_limbs(public_inputs.timestamp));
    suffix
}

pub fn bridge_binary_proof_relation_suffix(proof: &BridgeBinaryProof) -> Vec<GoldilocksRingNTT> {
    let mut suffix = Vec::with_capacity(38);
    suffix.extend(bridge_header_relation_suffix(proof.header));
    suffix.extend(bytes32_to_goldilocks_limbs(&proof.fri_root));
    suffix.extend(bridge_public_inputs_relation_suffix(&proof.public_inputs));
    suffix
}

pub fn bridge_binary_proof_artifact_relation_suffix(
    proof: &BridgeBinaryProof,
) -> Result<Vec<GoldilocksRingNTT>> {
    let mut suffix = bridge_binary_proof_relation_suffix(proof);
    suffix.extend(bytes32_to_goldilocks_limbs(&proof.binary_proof_hash()?));
    Ok(suffix)
}

fn bridge_binary_proof_layout_relation_suffix(
    layout: &BridgeBinaryProofLayout,
) -> Vec<GoldilocksRingNTT> {
    let mut suffix = Vec::with_capacity(38);
    suffix.extend(bridge_header_relation_suffix(layout.header));
    suffix.extend(bytes32_to_goldilocks_limbs(&layout.fri_root));
    suffix.extend(bridge_public_inputs_relation_suffix(&layout.public_inputs));
    suffix
}

fn bridge_binary_proof_layout_artifact_relation_suffix(
    layout: &BridgeBinaryProofLayout,
) -> Vec<GoldilocksRingNTT> {
    let mut suffix = bridge_binary_proof_layout_relation_suffix(layout);
    suffix.extend(bytes32_to_goldilocks_limbs(&layout.binary_proof_hash));
    suffix
}

fn bridge_header_relation_suffix(header: BridgeProofHeader) -> Vec<GoldilocksRingNTT> {
    vec![
        GoldilocksRingNTT::from(u64::from(header.version)),
        GoldilocksRingNTT::from(u64::from(header.num_queries)),
        GoldilocksRingNTT::from(u64::from(header.num_layers)),
        GoldilocksRingNTT::from(u64::from(header.flags)),
    ]
}

fn bytes32_to_goldilocks_limbs(bytes: &[u8; 32]) -> Vec<GoldilocksRingNTT> {
    bytes
        .chunks_exact(4)
        .map(|chunk| {
            let mut limb = [0u8; 4];
            limb.copy_from_slice(chunk);
            GoldilocksRingNTT::from(u32::from_be_bytes(limb) as u64)
        })
        .collect()
}

fn u64_to_goldilocks_limbs(value: u64) -> Vec<GoldilocksRingNTT> {
    let bytes = value.to_be_bytes();
    vec![
        GoldilocksRingNTT::from(u32::from_be_bytes(bytes[..4].try_into().expect("4 bytes")) as u64),
        GoldilocksRingNTT::from(u32::from_be_bytes(bytes[4..].try_into().expect("4 bytes")) as u64),
    ]
}

pub fn aggregate_exact_single_bridge_bound_bundle(
    proof: devirgo::GKRProof,
    statement: GKRVerifierStatement,
    public_output: Vec<devirgo::FieldElement>,
    bridge_proof: &BridgeBinaryProof,
) -> Result<Vec<u8>> {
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
            bridge_binary_proof_artifact_relation_suffix(bridge_proof).map_err(|err| {
                BridgeStatementError::InvalidAggregatedProofBundle(err.to_string())
            })?,
        )
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?;

    output.aggregated_proof.metadata = output
        .aggregated_proof
        .metadata
        .with_external_binding(
            &output.public_inputs,
            output.aggregated_proof.verification_trace.as_ref(),
            bridge_typed_binary_proof_relation_binding_hash(&bridge_proof.binary_proof_hash()?),
        )
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?;

    if !pipeline
        .verify(&output)
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?
    {
        return Err(BridgeStatementError::InvalidAggregatedProofBundle(
            "bridge-bound exact Layer 2 output failed public verification".to_string(),
        ));
    }

    AggregatedProofBundle::from_output(&output)
        .and_then(|bundle| bundle.encode())
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))
}

/// Legacy transition helper that binds the full typed bridge statement
/// `(header, fri_root, public_inputs)` inside the exact relation, but not the
/// bridge binary proof hash.
pub fn aggregate_exact_single_bridge_statement_bound_bundle_legacy(
    proof: devirgo::GKRProof,
    statement: GKRVerifierStatement,
    public_output: Vec<devirgo::FieldElement>,
    bridge_proof: &BridgeBinaryProof,
) -> Result<Vec<u8>> {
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
            bridge_binary_proof_relation_suffix(bridge_proof),
        )
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?;

    output.aggregated_proof.metadata = output
        .aggregated_proof
        .metadata
        .with_external_binding(
            &output.public_inputs,
            output.aggregated_proof.verification_trace.as_ref(),
            bridge_typed_statement_relation_binding_hash(
                &bridge_proof.header,
                &bridge_proof.fri_root,
                &bridge_proof.public_inputs,
            ),
        )
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?;

    if !pipeline
        .verify(&output)
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?
    {
        return Err(BridgeStatementError::InvalidAggregatedProofBundle(
            "bridge statement-bound exact Layer 2 output failed public verification".to_string(),
        ));
    }

    AggregatedProofBundle::from_output(&output)
        .and_then(|bundle| bundle.encode())
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))
}

/// Legacy transition helper that binds only the typed bridge public inputs
/// inside the exact relation, but not the full typed bridge statement.
pub fn aggregate_exact_single_bridge_public_inputs_bound_bundle_legacy(
    proof: devirgo::GKRProof,
    statement: GKRVerifierStatement,
    public_output: Vec<devirgo::FieldElement>,
    bridge_public_inputs: &BridgePublicInputs,
) -> Result<Vec<u8>> {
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
            bridge_public_inputs_relation_suffix(bridge_public_inputs),
        )
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?;

    output.aggregated_proof.metadata = output
        .aggregated_proof
        .metadata
        .with_external_binding(
            &output.public_inputs,
            output.aggregated_proof.verification_trace.as_ref(),
            bridge_typed_public_inputs_relation_binding_hash(bridge_public_inputs),
        )
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?;

    if !pipeline
        .verify(&output)
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?
    {
        return Err(BridgeStatementError::InvalidAggregatedProofBundle(
            "bridge public-input-bound exact Layer 2 output failed public verification".to_string(),
        ));
    }

    AggregatedProofBundle::from_output(&output)
        .and_then(|bundle| bundle.encode())
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))
}

/// Legacy transition helper that upgrades an exact Layer 2 bundle with a
/// metadata-level bridge public-input hash binding.
///
/// New bridge submission artifacts should prefer the relation-bound exact
/// aggregation path instead.
pub fn bind_bridge_public_inputs_to_exact_layer2_bundle(
    aggregated_bundle_bytes: &[u8],
    public_inputs: &BridgePublicInputs,
) -> Result<Vec<u8>> {
    let bundle = AggregatedProofBundle::decode(aggregated_bundle_bytes)
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?;
    let mut output = bundle
        .into_output::<GoldilocksRingNTT>()
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?;

    if !output.aggregated_proof.metadata.is_publicly_verifiable() {
        return Err(BridgeStatementError::UnsupportedAggregatedProofBundle(
            "aggregated proof bundle is not publicly verifiable".to_string(),
        ));
    }

    if output.aggregated_proof.metadata.relation_kind
        != AggregationRelationKind::RealVerifierRelation
    {
        return Err(BridgeStatementError::UnsupportedAggregatedProofBundle(
            "aggregated proof bundle does not encode a real verifier relation".to_string(),
        ));
    }

    let expected_binding = public_inputs.public_inputs_hash();
    let expected_hash_relation_binding = bridge_hash_relation_binding_hash(public_inputs);
    let expected_typed_public_inputs_relation_binding =
        bridge_typed_public_inputs_relation_binding_hash(public_inputs);
    let current_binding = output.aggregated_proof.metadata.external_binding_hash;
    if current_binding == expected_typed_public_inputs_relation_binding
        || current_binding == expected_hash_relation_binding
    {
        return AggregatedProofBundle::from_output(&output)
            .and_then(|bundle| bundle.encode())
            .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()));
    }
    if current_binding != [0u8; 32] && current_binding != expected_binding {
        return Err(BridgeStatementError::InvalidAggregatedProofBundle(
            "aggregated proof bundle is already bound to a different external statement hash"
                .to_string(),
        ));
    }

    output.aggregated_proof.metadata = output
        .aggregated_proof
        .metadata
        .with_external_binding(
            &output.public_inputs,
            output.aggregated_proof.verification_trace.as_ref(),
            expected_binding,
        )
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))?;

    AggregatedProofBundle::from_output(&output)
        .and_then(|bundle| bundle.encode())
        .map_err(|err| BridgeStatementError::InvalidAggregatedProofBundle(err.to_string()))
}

#[cfg(test)]
pub(crate) fn goldilocks_public_input_to_u64(value: GoldilocksRingNTT) -> u64 {
    let coeff = value.coeffs()[0];
    debug_assert!(coeff.c1.is_zero());
    debug_assert!(coeff.c2.is_zero());
    coeff.c0.into_bigint().0[0]
}

/// Fixed binary header parsed by `LatticeBridgeVerifier._parseHeader`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeProofHeader {
    pub version: u32,
    pub num_queries: u16,
    pub num_layers: u8,
    pub flags: u8,
}

impl BridgeProofHeader {
    #[must_use]
    pub fn canonical(num_layers: u8) -> Self {
        Self {
            version: BRIDGE_PROTOCOL_VERSION,
            num_queries: BRIDGE_FRI_NUM_QUERIES,
            num_layers,
            flags: 0,
        }
    }

    #[must_use]
    pub fn encode(&self) -> [u8; BRIDGE_BINARY_HEADER_SIZE] {
        let mut bytes = [0u8; BRIDGE_BINARY_HEADER_SIZE];
        bytes[..4].copy_from_slice(&self.version.to_be_bytes());
        bytes[4..6].copy_from_slice(&self.num_queries.to_be_bytes());
        bytes[6] = self.num_layers;
        bytes[7] = self.flags;
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < BRIDGE_BINARY_HEADER_SIZE {
            return Err(BridgeStatementError::InvalidHeaderSize {
                expected: BRIDGE_BINARY_HEADER_SIZE,
                actual: bytes.len(),
            });
        }

        let mut version = [0u8; 4];
        version.copy_from_slice(&bytes[..4]);

        let mut num_queries = [0u8; 2];
        num_queries.copy_from_slice(&bytes[4..6]);

        Ok(Self {
            version: u32::from_be_bytes(version),
            num_queries: u16::from_be_bytes(num_queries),
            num_layers: bytes[6],
            flags: bytes[7],
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != BRIDGE_PROTOCOL_VERSION {
            return Err(BridgeStatementError::InvalidProtocolVersion {
                expected: BRIDGE_PROTOCOL_VERSION,
                actual: self.version,
            });
        }
        if self.num_queries != BRIDGE_FRI_NUM_QUERIES {
            return Err(BridgeStatementError::InvalidNumQueries {
                expected: BRIDGE_FRI_NUM_QUERIES,
                actual: self.num_queries,
            });
        }
        if self.num_layers == 0 || self.num_layers > BRIDGE_MAX_MERKLE_DEPTH {
            return Err(BridgeStatementError::InvalidMerkleDepth {
                expected: BRIDGE_MAX_MERKLE_DEPTH,
                actual: self.num_layers,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use devirgo::{FieldElement, GKRProver, Gate, GateType, Layer, LayeredCircuit, Transcript};
    use folding::{
        AggregatedProofBundle, AggregationPipeline, GKRVerifierStatement,
        aggregation::DefaultDecompositionParams,
        cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT},
    };

    fn test_inputs() -> BridgePublicInputs {
        BridgePublicInputs {
            src_root: [0x11; 32],
            dst_root: [0x22; 32],
            msg_hash: [0x33; 32],
            timestamp: 0x0102_0304_0506_0708,
        }
    }

    fn create_exact_layer2_bundle(transcript_domain: &[u8]) -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(transcript_domain);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");

        let statement =
            GKRVerifierStatement::with_transcript_domain(circuit, inputs, transcript_domain);
        let public_output = statement
            .expected_public_output()
            .expect("statement output should evaluate");

        let mut pipeline = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults();
        let output = pipeline
            .aggregate_statement_exact_single(proof, statement, public_output)
            .expect("exact single-proof aggregation should succeed");
        assert!(
            pipeline
                .verify(&output)
                .expect("exact aggregated output should verify")
        );

        AggregatedProofBundle::from_output(&output)
            .expect("bundle should build")
            .encode()
            .expect("bundle should encode")
    }

    fn create_exact_layer2_bundle_bound_to_inputs(
        transcript_domain: &[u8],
        inputs: &BridgePublicInputs,
    ) -> Vec<u8> {
        let bundle = create_exact_layer2_bundle(transcript_domain);
        bind_bridge_public_inputs_to_exact_layer2_bundle(&bundle, inputs)
            .expect("exact bundle should bind to bridge public inputs")
    }

    fn create_exact_relation_bound_layer2_bundle(
        transcript_domain: &[u8],
        bridge_inputs: &BridgePublicInputs,
    ) -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(transcript_domain);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");

        let statement =
            GKRVerifierStatement::with_transcript_domain(circuit, inputs, transcript_domain);
        let public_output = statement
            .expected_public_output()
            .expect("statement output should evaluate");
        let preview_output = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults()
        .aggregate_statement_exact_single(proof.clone(), statement.clone(), public_output.clone())
        .expect("preview exact relation-bound aggregation should succeed");
        let bridge_proof = BridgeBinaryProof {
            header: BridgeProofHeader::canonical(1),
            fri_root: {
                let mut fri_root = [0u8; BRIDGE_FRI_ROOT_SIZE];
                fri_root[24..32].copy_from_slice(
                    &goldilocks_public_input_to_u64(
                        preview_output.public_inputs.first().cloned().expect(
                            "preview exact relation-bound output should expose first public input",
                        ),
                    )
                    .to_be_bytes(),
                );
                fri_root
            },
            query_data: vec![
                0xAA;
                BridgeBinaryProofLayout::query_data_size(BridgeProofHeader::canonical(
                    1
                ))
            ],
            public_inputs: bridge_inputs.clone(),
        };

        aggregate_exact_single_bridge_bound_bundle(proof, statement, public_output, &bridge_proof)
            .expect("exact relation-bound bundle should build")
    }

    fn create_exact_statement_relation_bound_layer2_bundle_legacy(
        transcript_domain: &[u8],
        bridge_inputs: &BridgePublicInputs,
    ) -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(transcript_domain);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");

        let statement =
            GKRVerifierStatement::with_transcript_domain(circuit, inputs, transcript_domain);
        let public_output = statement
            .expected_public_output()
            .expect("statement output should evaluate");
        let preview_output = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults()
        .aggregate_statement_exact_single(proof.clone(), statement.clone(), public_output.clone())
        .expect("preview exact statement-bound aggregation should succeed");
        let bridge_proof = BridgeBinaryProof {
            header: BridgeProofHeader::canonical(1),
            fri_root: {
                let mut fri_root = [0u8; BRIDGE_FRI_ROOT_SIZE];
                fri_root[24..32].copy_from_slice(
                    &goldilocks_public_input_to_u64(
                        preview_output.public_inputs.first().cloned().expect(
                            "preview exact statement-bound output should expose first public input",
                        ),
                    )
                    .to_be_bytes(),
                );
                fri_root
            },
            query_data: vec![
                0xAA;
                BridgeBinaryProofLayout::query_data_size(BridgeProofHeader::canonical(
                    1
                ))
            ],
            public_inputs: bridge_inputs.clone(),
        };

        aggregate_exact_single_bridge_statement_bound_bundle_legacy(
            proof,
            statement,
            public_output,
            &bridge_proof,
        )
        .expect("legacy statement-bound bundle should build")
    }

    fn create_exact_public_inputs_relation_bound_layer2_bundle(
        transcript_domain: &[u8],
        bridge_inputs: &BridgePublicInputs,
    ) -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(transcript_domain);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");

        let statement =
            GKRVerifierStatement::with_transcript_domain(circuit, inputs, transcript_domain);
        let public_output = statement
            .expected_public_output()
            .expect("statement output should evaluate");

        aggregate_exact_single_bridge_public_inputs_bound_bundle_legacy(
            proof,
            statement,
            public_output,
            bridge_inputs,
        )
        .expect("legacy public-inputs relation-bound bundle should build")
    }

    fn create_exact_hash_relation_bound_layer2_bundle(
        transcript_domain: &[u8],
        bridge_inputs: &BridgePublicInputs,
    ) -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(transcript_domain);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");

        let statement =
            GKRVerifierStatement::with_transcript_domain(circuit, inputs, transcript_domain);
        let public_output = statement
            .expected_public_output()
            .expect("statement output should evaluate");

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
                bridge_public_inputs_hash_suffix(bridge_inputs),
            )
            .expect("legacy hash relation-bound exact single-proof aggregation should succeed");

        output.aggregated_proof.metadata = output
            .aggregated_proof
            .metadata
            .with_external_binding(
                &output.public_inputs,
                output.aggregated_proof.verification_trace.as_ref(),
                bridge_hash_relation_binding_hash(bridge_inputs),
            )
            .expect("legacy hash relation-bound binding should succeed");

        assert!(
            pipeline
                .verify(&output)
                .expect("legacy hash relation-bound exact output should verify")
        );

        AggregatedProofBundle::from_output(&output)
            .expect("legacy hash relation-bound bundle should build")
            .encode()
            .expect("legacy hash relation-bound bundle should encode")
    }

    fn rewrite_bundle_verification_mode(
        bundle_bytes: &[u8],
        mode: AggregationVerificationMode,
    ) -> Vec<u8> {
        let bundle = AggregatedProofBundle::decode(bundle_bytes).expect("bundle should decode");
        let mut output = bundle
            .into_output::<GoldilocksRingNTT>()
            .expect("bundle should convert to output");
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
            .expect("mutated bundle should rebuild")
            .encode()
            .expect("mutated bundle should encode")
    }

    fn create_bounded_layer2_bundle(transcript_domain: &[u8]) -> Vec<u8> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let inputs = vec![FieldElement::new(3), FieldElement::new(4)];
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&inputs).expect("evaluation should succeed");
        let mut transcript = Transcript::new(transcript_domain);
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");

        let statement =
            GKRVerifierStatement::with_transcript_domain(circuit, inputs, transcript_domain);
        let public_output = statement
            .expected_public_output()
            .expect("statement output should evaluate");

        let mut pipeline = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults();
        let output = pipeline
            .aggregate_statement_bound_single(proof, statement, public_output)
            .expect("bounded single-proof aggregation should succeed");

        AggregatedProofBundle::from_output(&output)
            .expect("bundle should build")
            .encode()
            .expect("bundle should encode")
    }

    fn exact_layer2_binding_value(bundle_bytes: &[u8]) -> u64 {
        let bundle = AggregatedProofBundle::decode(bundle_bytes).expect("bundle should decode");
        let output = bundle
            .into_output::<GoldilocksRingNTT>()
            .expect("bundle should validate");
        goldilocks_public_input_to_u64(
            output
                .public_inputs
                .first()
                .cloned()
                .expect("exact bundle should expose the first public input"),
        )
    }

    fn canonical_bridge_proof_for_inputs_and_binding(
        binding: u64,
        public_inputs: &BridgePublicInputs,
    ) -> BridgeBinaryProof {
        let mut fri_root = [0u8; BRIDGE_FRI_ROOT_SIZE];
        fri_root[24..32].copy_from_slice(&binding.to_be_bytes());

        let header = BridgeProofHeader::canonical(1);
        BridgeBinaryProof {
            header,
            fri_root,
            query_data: vec![0xAA; BridgeBinaryProofLayout::query_data_size(header)],
            public_inputs: public_inputs.clone(),
        }
    }

    fn canonical_bridge_proof_for_binding(binding: u64) -> BridgeBinaryProof {
        canonical_bridge_proof_for_inputs_and_binding(binding, &test_inputs())
    }

    #[test]
    fn test_bridge_public_inputs_binary_tail_roundtrip() {
        let inputs = test_inputs();
        let encoded = inputs.encode_binary_tail();
        let decoded =
            BridgePublicInputs::decode_binary_tail(&encoded).expect("tail should decode cleanly");
        assert_eq!(decoded, inputs);
    }

    #[test]
    fn test_bridge_public_inputs_parse_from_full_binary_proof_tail() {
        let inputs = test_inputs();
        let mut proof = vec![0xAA; 64];
        proof.extend_from_slice(&inputs.encode_binary_tail());

        let decoded = BridgePublicInputs::decode_binary_tail(&proof)
            .expect("public inputs should decode from proof tail");
        assert_eq!(decoded, inputs);
    }

    #[test]
    fn test_bridge_binary_proof_layout_roundtrip() {
        let header = BridgeProofHeader::canonical(20);
        let fri_root = [0x44; BRIDGE_FRI_ROOT_SIZE];
        let inputs = test_inputs();

        let mut proof = Vec::with_capacity(BRIDGE_MIN_CANONICAL_BINARY_PROOF_SIZE + 16);
        proof.extend_from_slice(&header.encode());
        proof.extend_from_slice(&fri_root);
        proof.extend_from_slice(&vec![
            0xAA;
            BridgeBinaryProofLayout::query_data_size(header)
        ]);
        proof.extend_from_slice(&inputs.encode_binary_tail());

        let layout =
            BridgeBinaryProofLayout::parse(&proof).expect("binary proof layout should parse");
        assert_eq!(layout.header, header);
        assert_eq!(layout.fri_root, fri_root);
        assert_eq!(
            layout.query_data_size,
            BridgeBinaryProofLayout::query_data_size(header)
        );
        assert_eq!(
            layout.query_data_end,
            BridgeBinaryProofLayout::query_data_end(header)
        );
        assert!(layout.has_explicit_public_inputs_tail);
        assert_eq!(layout.public_inputs, inputs);
        assert_eq!(
            layout.structured_proof_hash(),
            inputs.structured_proof_hash(&fri_root)
        );
        assert_eq!(
            layout.fri_root_binding_goldilocks(),
            BridgePublicInputs::fri_root_binding_goldilocks(&fri_root)
        );
    }

    #[test]
    fn test_bridge_binary_proof_layout_rejects_short_proofs() {
        let err = BridgeBinaryProofLayout::parse(&vec![0u8; BRIDGE_SOLIDITY_MIN_PROOF_SIZE - 1])
            .expect_err("short proofs must be rejected");
        assert!(matches!(
            err,
            BridgeStatementError::InvalidBinaryProofSize { .. }
        ));
    }

    #[test]
    fn test_bridge_binary_proof_layout_rejects_invalid_header() {
        let header = BridgeProofHeader {
            version: BRIDGE_PROTOCOL_VERSION + 1,
            ..BridgeProofHeader::canonical(20)
        };
        let inputs = test_inputs();

        let mut proof = Vec::with_capacity(BRIDGE_MIN_CANONICAL_BINARY_PROOF_SIZE);
        proof.extend_from_slice(&header.encode());
        proof.extend_from_slice(&[0x44; BRIDGE_FRI_ROOT_SIZE]);
        proof.extend_from_slice(&vec![
            0xAA;
            BridgeBinaryProofLayout::query_data_size(header)
        ]);
        proof.extend_from_slice(&inputs.encode_binary_tail());

        let err =
            BridgeBinaryProofLayout::parse(&proof).expect_err("invalid headers must be rejected");
        assert!(matches!(
            err,
            BridgeStatementError::InvalidProtocolVersion { .. }
        ));
    }

    #[test]
    fn test_bridge_binary_proof_layout_detects_overlapping_public_input_tail() {
        let header = BridgeProofHeader::canonical(1);
        let query_data = vec![0x77; BridgeBinaryProofLayout::query_data_size(header)];

        let mut proof = Vec::with_capacity(BRIDGE_QUERY_DATA_OFFSET + query_data.len());
        proof.extend_from_slice(&header.encode());
        proof.extend_from_slice(&[0x88; BRIDGE_FRI_ROOT_SIZE]);
        proof.extend_from_slice(&query_data);

        let layout =
            BridgeBinaryProofLayout::parse(&proof).expect("solidity-compatible proof should parse");
        assert!(!layout.has_explicit_public_inputs_tail);
        assert_eq!(layout.public_inputs.src_root, [0x77; 32]);
    }

    #[test]
    fn test_bridge_binary_proof_canonical_roundtrip() {
        let header = BridgeProofHeader::canonical(2);
        let proof = BridgeBinaryProof {
            header,
            fri_root: [0x44; BRIDGE_FRI_ROOT_SIZE],
            query_data: vec![0xAB; BridgeBinaryProofLayout::query_data_size(header)],
            public_inputs: test_inputs(),
        };

        let encoded = proof.encode().expect("canonical proof should encode");
        let decoded =
            BridgeBinaryProof::decode_canonical(&encoded).expect("canonical proof should decode");
        assert_eq!(decoded, proof);
    }

    #[test]
    fn test_bridge_binary_proof_rejects_wrong_query_data_size() {
        let header = BridgeProofHeader::canonical(2);
        let proof = BridgeBinaryProof {
            header,
            fri_root: [0x44; BRIDGE_FRI_ROOT_SIZE],
            query_data: vec![0xAB; 7],
            public_inputs: test_inputs(),
        };

        let err = proof.encode().expect_err("wrong query data size must fail");
        assert!(matches!(
            err,
            BridgeStatementError::InvalidQueryDataSize { .. }
        ));
    }

    #[test]
    fn test_bridge_binary_proof_hash_helpers_match_manual_keccak() {
        let header = BridgeProofHeader::canonical(1);
        let proof = BridgeBinaryProof {
            header,
            fri_root: [0x99; BRIDGE_FRI_ROOT_SIZE],
            query_data: vec![0xAA; BridgeBinaryProofLayout::query_data_size(header)],
            public_inputs: test_inputs(),
        };

        let encoded = proof.encode().expect("canonical proof should encode");
        assert_eq!(
            proof.binary_proof_hash().expect("hash should compute"),
            BridgePublicInputs::binary_proof_hash(&encoded)
        );
        assert_eq!(
            proof.structured_proof_hash(),
            proof.public_inputs.structured_proof_hash(&proof.fri_root)
        );
    }

    #[test]
    fn test_bridge_binary_proof_accepts_matching_exact_layer2_fri_binding() {
        let bundle_bytes = create_exact_layer2_bundle(b"bridge_exact_binding_ok");
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let proof = canonical_bridge_proof_for_binding(binding);

        proof
            .verify_exact_layer2_fri_binding(&bundle_bytes)
            .expect("matching exact bundle should satisfy the bridge FRI binding");
    }

    #[test]
    fn test_bridge_binary_proof_rejects_tampered_exact_layer2_fri_binding() {
        let bundle_bytes = create_exact_layer2_bundle(b"bridge_exact_binding_bad");
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let mut proof = canonical_bridge_proof_for_binding(binding);
        proof.fri_root[31] ^= 0x01;

        let err = proof
            .verify_exact_layer2_fri_binding(&bundle_bytes)
            .expect_err("tampered FRI root must break the Layer 2 binding");
        assert!(matches!(
            err,
            BridgeStatementError::FriRootBindingMismatch { .. }
        ));
    }

    #[test]
    fn test_bridge_binary_proof_rejects_non_public_bounded_bundle() {
        let bundle_bytes = create_bounded_layer2_bundle(b"bridge_bounded_binding_bad");
        let proof = canonical_bridge_proof_for_binding(7);

        let err = proof
            .verify_exact_layer2_fri_binding(&bundle_bytes)
            .expect_err("bounded bundle must not be accepted as an exact bridge binding");
        assert!(matches!(
            err,
            BridgeStatementError::UnsupportedAggregatedProofBundle(_)
        ));
    }

    #[test]
    fn test_bridge_binary_proof_accepts_matching_exact_layer2_bridge_binding() {
        let bridge_inputs = test_inputs();
        let bundle_bytes =
            create_exact_relation_bound_layer2_bundle(b"bridge_state_binding_ok", &bridge_inputs);
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let mut proof = canonical_bridge_proof_for_binding(binding);
        proof.public_inputs = bridge_inputs;

        proof
            .verify_exact_layer2_bridge_binding(&bundle_bytes)
            .expect("bridge inputs hash plus FRI root should bind into exact Layer 2");
    }

    #[test]
    fn test_bridge_binary_proof_accepts_relation_bound_exact_layer2_bridge_binding() {
        let bridge_inputs = test_inputs();
        let bundle_bytes = create_exact_relation_bound_layer2_bundle(
            b"bridge_state_binding_strict_ok",
            &bridge_inputs,
        );
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let mut proof = canonical_bridge_proof_for_binding(binding);
        proof.public_inputs = bridge_inputs;

        proof
            .verify_relation_bound_exact_layer2_bridge_binding(&bundle_bytes)
            .expect("relation-bound exact bundle should satisfy the strict bridge binding check");
    }

    #[test]
    fn test_bridge_binary_proof_accepts_metadata_bound_exact_layer2_bridge_binding() {
        let bridge_inputs = test_inputs();
        let bundle_bytes = create_exact_layer2_bundle_bound_to_inputs(
            b"bridge_state_binding_metadata_only",
            &bridge_inputs,
        );
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let proof = canonical_bridge_proof_for_binding(binding);

        proof
            .verify_exact_layer2_bridge_binding(&bundle_bytes)
            .expect("metadata-bound exact bundle should remain accepted during the transition");
    }

    #[test]
    fn test_bridge_binary_proof_accepts_hash_relation_bound_exact_layer2_bridge_binding() {
        let bridge_inputs = test_inputs();
        let bundle_bytes = create_exact_hash_relation_bound_layer2_bundle(
            b"bridge_state_binding_hash_relation_legacy",
            &bridge_inputs,
        );
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let proof = canonical_bridge_proof_for_binding(binding);

        proof
            .verify_exact_layer2_bridge_binding(&bundle_bytes)
            .expect("hash-only relation-bound exact bundle should remain accepted during the transition");
    }

    #[test]
    fn test_bridge_binary_proof_accepts_statement_relation_bound_exact_layer2_bridge_binding() {
        let bridge_inputs = test_inputs();
        let bundle_bytes = create_exact_statement_relation_bound_layer2_bundle_legacy(
            b"bridge_state_binding_statement_relation_legacy",
            &bridge_inputs,
        );
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let mut proof = canonical_bridge_proof_for_binding(binding);
        proof.public_inputs = bridge_inputs;

        proof
            .verify_exact_layer2_bridge_binding(&bundle_bytes)
            .expect("statement-bound exact bundle should remain accepted during the transition");
    }

    #[test]
    fn test_bridge_binary_proof_accepts_public_inputs_relation_bound_exact_layer2_bridge_binding() {
        let bridge_inputs = test_inputs();
        let bundle_bytes = create_exact_public_inputs_relation_bound_layer2_bundle(
            b"bridge_state_binding_public_inputs_relation_legacy",
            &bridge_inputs,
        );
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let mut proof = canonical_bridge_proof_for_binding(binding);
        proof.public_inputs = bridge_inputs;

        proof
            .verify_exact_layer2_bridge_binding(&bundle_bytes)
            .expect("public-input-only relation-bound exact bundle should remain accepted during the transition");
    }

    #[test]
    fn test_bridge_binary_proof_rejects_metadata_bound_exact_layer2_binding_when_relation_bound_required()
     {
        let bridge_inputs = test_inputs();
        let bundle_bytes = create_exact_layer2_bundle_bound_to_inputs(
            b"bridge_state_binding_metadata_strict_bad",
            &bridge_inputs,
        );
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let proof = canonical_bridge_proof_for_binding(binding);

        let err = proof
            .verify_relation_bound_exact_layer2_bridge_binding(&bundle_bytes)
            .expect_err("metadata-bound exact bundle must not satisfy the strict relation-bound bridge check");
        assert!(matches!(
            err,
            BridgeStatementError::RelationBoundExactBridgeBindingRequired
        ));
    }

    #[test]
    fn test_bridge_binary_proof_rejects_hash_relation_bound_exact_layer2_binding_when_typed_relation_bound_required()
     {
        let bridge_inputs = test_inputs();
        let bundle_bytes = create_exact_hash_relation_bound_layer2_bundle(
            b"bridge_state_binding_hash_relation_strict_bad",
            &bridge_inputs,
        );
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let proof = canonical_bridge_proof_for_binding(binding);

        let err = proof
            .verify_relation_bound_exact_layer2_bridge_binding(&bundle_bytes)
            .expect_err("hash-only relation-bound exact bundle must not satisfy the typed strict bridge check");
        assert!(matches!(
            err,
            BridgeStatementError::RelationBoundExactBridgeBindingRequired
        ));
    }

    #[test]
    fn test_bridge_binary_proof_rejects_fold_trace_mode_for_strict_relation_bound_binding() {
        let bridge_inputs = test_inputs();
        let strict_bundle = create_exact_relation_bound_layer2_bundle(
            b"bridge_state_binding_strict_fold_trace_bad",
            &bridge_inputs,
        );
        let fold_trace_bundle = rewrite_bundle_verification_mode(
            &strict_bundle,
            AggregationVerificationMode::FoldTrace,
        );

        let binding = exact_layer2_binding_value(&fold_trace_bundle);
        let mut proof = canonical_bridge_proof_for_binding(binding);
        proof.public_inputs = bridge_inputs;

        let err = proof
            .verify_relation_bound_exact_layer2_bridge_binding(&fold_trace_bundle)
            .expect_err(
                "strict relation-bound bridge binding must reject fold-trace verification mode",
            );
        assert!(matches!(
            err,
            BridgeStatementError::StrictRelationBoundBridgeBindingRequiresSingleLinearizedMode
        ));
    }

    #[test]
    fn test_bridge_binary_proof_rejects_fold_trace_mode_for_metadata_legacy_binding() {
        let bridge_inputs = test_inputs();
        let metadata_bundle = create_exact_layer2_bundle_bound_to_inputs(
            b"bridge_state_binding_metadata_fold_trace_legacy_bad",
            &bridge_inputs,
        );
        let fold_trace_bundle = rewrite_bundle_verification_mode(
            &metadata_bundle,
            AggregationVerificationMode::FoldTrace,
        );
        let binding = exact_layer2_binding_value(&fold_trace_bundle);
        let proof = canonical_bridge_proof_for_binding(binding);

        let err = proof
            .verify_exact_layer2_bridge_binding(&fold_trace_bundle)
            .expect_err("legacy metadata bridge binding must reject fold-trace verification mode");
        assert!(matches!(
            err,
            BridgeStatementError::LegacyExactBridgeBindingRequiresSingleLinearizedMode
        ));
    }

    #[test]
    fn test_bridge_binary_proof_rejects_fold_trace_mode_for_hash_relation_legacy_binding() {
        let bridge_inputs = test_inputs();
        let hash_bundle = create_exact_hash_relation_bound_layer2_bundle(
            b"bridge_state_binding_hash_fold_trace_legacy_bad",
            &bridge_inputs,
        );
        let fold_trace_bundle =
            rewrite_bundle_verification_mode(&hash_bundle, AggregationVerificationMode::FoldTrace);
        let binding = exact_layer2_binding_value(&fold_trace_bundle);
        let proof = canonical_bridge_proof_for_binding(binding);

        let err = proof
            .verify_exact_layer2_bridge_binding(&fold_trace_bundle)
            .expect_err(
                "legacy hash-relation bridge binding must reject fold-trace verification mode",
            );
        assert!(matches!(
            err,
            BridgeStatementError::LegacyExactBridgeBindingRequiresSingleLinearizedMode
        ));
    }

    #[test]
    fn test_bridge_binary_proof_rejects_fold_trace_mode_for_public_inputs_relation_legacy_binding()
    {
        let bridge_inputs = test_inputs();
        let public_inputs_bundle = create_exact_public_inputs_relation_bound_layer2_bundle(
            b"bridge_state_binding_public_inputs_fold_trace_legacy_bad",
            &bridge_inputs,
        );
        let fold_trace_bundle = rewrite_bundle_verification_mode(
            &public_inputs_bundle,
            AggregationVerificationMode::FoldTrace,
        );
        let binding = exact_layer2_binding_value(&fold_trace_bundle);
        let mut proof = canonical_bridge_proof_for_binding(binding);
        proof.public_inputs = bridge_inputs;

        let err = proof
            .verify_exact_layer2_bridge_binding(&fold_trace_bundle)
            .expect_err("legacy public-inputs relation bridge binding must reject fold-trace mode");
        assert!(matches!(
            err,
            BridgeStatementError::LegacyExactBridgeBindingRequiresSingleLinearizedMode
        ));
    }

    #[test]
    fn test_bridge_binary_proof_rejects_fold_trace_mode_for_statement_relation_legacy_binding() {
        let bridge_inputs = test_inputs();
        let statement_bundle = create_exact_statement_relation_bound_layer2_bundle_legacy(
            b"bridge_state_binding_statement_fold_trace_legacy_bad",
            &bridge_inputs,
        );
        let fold_trace_bundle = rewrite_bundle_verification_mode(
            &statement_bundle,
            AggregationVerificationMode::FoldTrace,
        );
        let binding = exact_layer2_binding_value(&fold_trace_bundle);
        let mut proof = canonical_bridge_proof_for_binding(binding);
        proof.public_inputs = bridge_inputs;

        let err = proof
            .verify_exact_layer2_bridge_binding(&fold_trace_bundle)
            .expect_err("legacy statement-relation bridge binding must reject fold-trace mode");
        assert!(matches!(
            err,
            BridgeStatementError::LegacyExactBridgeBindingRequiresSingleLinearizedMode
        ));
    }

    #[test]
    fn test_bridge_binary_proof_rejects_statement_relation_bound_exact_layer2_binding_when_binary_proof_relation_bound_required()
     {
        let bridge_inputs = test_inputs();
        let bundle_bytes = create_exact_statement_relation_bound_layer2_bundle_legacy(
            b"bridge_state_binding_statement_relation_strict_bad",
            &bridge_inputs,
        );
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let mut proof = canonical_bridge_proof_for_binding(binding);
        proof.public_inputs = bridge_inputs;

        let err = proof
            .verify_relation_bound_exact_layer2_bridge_binding(&bundle_bytes)
            .expect_err("statement-bound exact bundle must not satisfy the strict binary-proof bridge check");
        assert!(matches!(
            err,
            BridgeStatementError::RelationBoundExactBridgeBindingRequired
        ));
    }

    #[test]
    fn test_bridge_binary_proof_rejects_public_inputs_relation_bound_exact_layer2_binding_when_statement_relation_bound_required()
     {
        let bridge_inputs = test_inputs();
        let bundle_bytes = create_exact_public_inputs_relation_bound_layer2_bundle(
            b"bridge_state_binding_public_inputs_relation_strict_bad",
            &bridge_inputs,
        );
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let mut proof = canonical_bridge_proof_for_binding(binding);
        proof.public_inputs = bridge_inputs;

        let err = proof
            .verify_relation_bound_exact_layer2_bridge_binding(&bundle_bytes)
            .expect_err("public-input-only relation-bound exact bundle must not satisfy the strict full-statement bridge check");
        assert!(matches!(
            err,
            BridgeStatementError::RelationBoundExactBridgeBindingRequired
        ));
    }

    #[test]
    fn test_bridge_binary_proof_rejects_tampered_bridge_public_inputs_hash_binding() {
        let bundle_bytes =
            create_exact_relation_bound_layer2_bundle(b"bridge_state_binding_bad", &test_inputs());
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let mut proof = canonical_bridge_proof_for_binding(binding);
        proof.public_inputs.timestamp ^= 0x01;

        let err = proof
            .verify_exact_layer2_bridge_binding(&bundle_bytes)
            .expect_err("tampered bridge public inputs must break the exact Layer 2 binding");
        assert!(matches!(
            err,
            BridgeStatementError::BridgePublicInputsHashBindingMismatch
        ));
    }

    #[test]
    fn test_bridge_binary_proof_rejects_tampered_header_under_statement_relation_bound_binding() {
        let bridge_inputs = test_inputs();
        let bundle_bytes = create_exact_relation_bound_layer2_bundle(
            b"bridge_state_binding_header_bad",
            &bridge_inputs,
        );
        let binding = exact_layer2_binding_value(&bundle_bytes);
        let mut proof = canonical_bridge_proof_for_inputs_and_binding(binding, &bridge_inputs);
        proof.header.flags ^= 0x01;

        let err = proof
            .verify_exact_layer2_bridge_binding(&bundle_bytes)
            .expect_err(
                "tampered bridge proof header must break the statement-bound exact Layer 2 binding",
            );
        assert!(matches!(
            err,
            BridgeStatementError::BridgePublicInputsHashBindingMismatch
        ));
    }

    #[test]
    fn test_bridge_public_inputs_solidity_abi_timestamp_is_right_aligned() {
        let inputs = test_inputs();
        let encoded = inputs.encode_solidity_abi();
        assert_eq!(&encoded[..32], &[0x11; 32]);
        assert_eq!(&encoded[32..64], &[0x22; 32]);
        assert_eq!(&encoded[64..96], &[0x33; 32]);
        assert_eq!(&encoded[96..120], &[0u8; 24]);
        assert_eq!(&encoded[120..128], &inputs.timestamp.to_be_bytes());
    }

    #[test]
    fn test_bridge_public_inputs_hash_matches_manual_keccak() {
        let inputs = test_inputs();
        let expected: [u8; 32] = Keccak256::digest(inputs.encode_solidity_abi()).into();
        assert_eq!(inputs.public_inputs_hash(), expected);
    }

    #[test]
    fn test_structured_and_binary_proof_hash_helpers() {
        let inputs = test_inputs();
        let fri_root = [0x44; 32];
        let structured = inputs.structured_proof_hash(&fri_root);
        let proof = inputs.append_to_proof(&BridgeProofHeader::canonical(20).encode());
        let binary = BridgePublicInputs::binary_proof_hash(&proof);

        assert_ne!(structured, [0u8; 32]);
        assert_ne!(binary, [0u8; 32]);
        assert_ne!(structured, binary);
    }

    #[test]
    fn test_bridge_header_roundtrip_and_validation() {
        let header = BridgeProofHeader::canonical(20);
        let encoded = header.encode();
        let decoded = BridgeProofHeader::decode(&encoded).expect("header should decode");
        decoded
            .validate()
            .expect("canonical header should validate");
        assert_eq!(decoded, header);
    }

    #[test]
    fn test_bridge_header_rejects_invalid_depth() {
        let err = BridgeProofHeader::canonical(0)
            .validate()
            .expect_err("zero depth must be rejected");
        assert!(err.to_string().contains("Merkle depth"));
    }

    #[test]
    fn test_fri_root_binding_goldilocks_matches_small_values() {
        let mut fri_root = [0u8; 32];
        fri_root[31] = 7;
        assert_eq!(
            BridgePublicInputs::fri_root_binding_goldilocks(&fri_root),
            7
        );

        let mut fri_root = [0u8; 32];
        fri_root[24..32].copy_from_slice(&(GOLDILOCKS_MODULUS + 5).to_be_bytes());
        assert_eq!(
            BridgePublicInputs::fri_root_binding_goldilocks(&fri_root),
            5
        );
    }
}
