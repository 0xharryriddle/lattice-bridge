//! Canonical proof I/O helpers for Layer 2 aggregated proofs.

use std::io::Cursor;

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use cyclotomic_rings::rings::SuitableRing;
use latticefold::{
    arith::{CCCS, CCS, LCCCS},
    commitment::Commitment,
    nifs::{linearization::LinearizationProof, LFProof},
};
use serde::{Deserialize, Serialize};
use stark_rings_linalg::SparseMatrix;
use thiserror::Error;

use crate::{
    aggregation::{
        AggregatedProof, AggregatedProofMetadata, AggregationFoldStep,
        AggregationVerificationTrace, AGGREGATED_PROOF_FORMAT_VERSION,
    },
    pipeline::{PipelineOutput, PipelineStats},
};

#[derive(Error, Debug)]
pub enum ProofFormatError {
    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("deserialization error: {0}")]
    Deserialization(String),

    #[error("invalid aggregated proof bundle: {0}")]
    InvalidBundle(String),
}

pub type Result<T> = std::result::Result<T, ProofFormatError>;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SerializedCCCS {
    cm: Vec<u8>,
    x_ccs: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SerializedLCCCS {
    r: Vec<Vec<u8>>,
    v: Vec<Vec<u8>>,
    cm: Vec<u8>,
    u: Vec<Vec<u8>>,
    x_w: Vec<Vec<u8>>,
    h: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SerializedCCS {
    m: usize,
    n: usize,
    l: usize,
    t: usize,
    q: usize,
    d: usize,
    s: usize,
    s_prime: usize,
    matrices: Vec<Vec<u8>>,
    multisets: Vec<Vec<usize>>,
    coefficients: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SerializedAggregationFoldStep {
    incoming_cccs: SerializedCCCS,
    proof: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SerializedAggregationVerificationTrace {
    ccs: SerializedCCS,
    initial_cccs: SerializedCCCS,
    initial_linearization_proof: Vec<u8>,
    fold_steps: Vec<SerializedAggregationFoldStep>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SerializedAggregatedProof {
    accumulated: Option<SerializedLCCCS>,
    lf_proof: Option<Vec<u8>>,
    metadata: AggregatedProofMetadata,
    num_proofs_aggregated: usize,
    verification_trace: Option<SerializedAggregationVerificationTrace>,
    is_placeholder: bool,
}

/// Versioned verifier-side Layer 2 proof bundle.
///
/// This bundle is intentionally limited to the material needed by the verifier.
/// The private folded witness is omitted from serialization.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AggregatedProofBundle {
    pub version: u32,
    pub public_inputs: Vec<Vec<u8>>,
    proof: SerializedAggregatedProof,
}

/// Versioned verifier-side set of Layer 2 aggregated proof bundles.
///
/// This is used when exact batch aggregation produces multiple partitions that
/// cannot be folded into one universal relation yet.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AggregatedProofBundleSet {
    pub version: u32,
    pub bundles: Vec<AggregatedProofBundle>,
}

impl AggregatedProofBundle {
    pub fn from_output<R>(output: &PipelineOutput<R>) -> Result<Self>
    where
        R: SuitableRing + Clone + CanonicalSerialize,
    {
        Ok(Self {
            version: AGGREGATED_PROOF_FORMAT_VERSION,
            public_inputs: serialize_ring_vec(&output.public_inputs)?,
            proof: SerializedAggregatedProof::from_proof(&output.aggregated_proof)?,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        bincode::serialize(self).map_err(|e| ProofFormatError::Serialization(e.to_string()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bundle: Self = bincode::deserialize(bytes)
            .map_err(|e| ProofFormatError::Deserialization(e.to_string()))?;
        if bundle.version != AGGREGATED_PROOF_FORMAT_VERSION {
            return Err(ProofFormatError::InvalidBundle(format!(
                "unsupported aggregated proof bundle version {}, expected {}",
                bundle.version, AGGREGATED_PROOF_FORMAT_VERSION
            )));
        }
        if bundle.proof.metadata.proof_version != bundle.version {
            return Err(ProofFormatError::InvalidBundle(format!(
                "bundle version {} does not match proof metadata version {}",
                bundle.version, bundle.proof.metadata.proof_version
            )));
        }
        Ok(bundle)
    }

    pub fn verify_statement<R>(&self) -> Result<()>
    where
        R: SuitableRing + Clone + CanonicalSerialize + CanonicalDeserialize,
    {
        let public_inputs = deserialize_ring_vec::<R>(&self.public_inputs, "public_inputs")?;
        let proof = self.proof.to_aggregated_proof::<R>()?;
        validate_metadata_binding(&proof, &public_inputs)
    }

    pub fn into_output<R>(self) -> Result<PipelineOutput<R>>
    where
        R: SuitableRing + Clone + CanonicalSerialize + CanonicalDeserialize,
    {
        self.verify_statement::<R>()?;
        let public_inputs = deserialize_ring_vec::<R>(&self.public_inputs, "public_inputs")?;
        let aggregated_proof = self.proof.to_aggregated_proof::<R>()?;

        Ok(PipelineOutput {
            aggregated_proof,
            stats: PipelineStats::default(),
            public_inputs,
        })
    }
}

impl AggregatedProofBundleSet {
    pub fn from_outputs<R>(outputs: &[PipelineOutput<R>]) -> Result<Self>
    where
        R: SuitableRing + Clone + CanonicalSerialize,
    {
        let bundles = outputs
            .iter()
            .map(AggregatedProofBundle::from_output)
            .collect::<Result<Vec<_>>>()?;
        Self::from_bundles(bundles)
    }

    pub fn from_bundles(bundles: Vec<AggregatedProofBundle>) -> Result<Self> {
        if bundles.is_empty() {
            return Err(ProofFormatError::InvalidBundle(
                "aggregated proof bundle set must not be empty".into(),
            ));
        }

        if let Some((idx, bundle)) = bundles.iter().enumerate().find(|(_, bundle)| {
            bundle.version != AGGREGATED_PROOF_FORMAT_VERSION
                || bundle.proof.metadata.proof_version != AGGREGATED_PROOF_FORMAT_VERSION
        }) {
            return Err(ProofFormatError::InvalidBundle(format!(
                "bundle index {idx} has unsupported version metadata: bundle_version={}, proof_version={}, expected={}",
                bundle.version,
                bundle.proof.metadata.proof_version,
                AGGREGATED_PROOF_FORMAT_VERSION
            )));
        }

        Ok(Self {
            version: AGGREGATED_PROOF_FORMAT_VERSION,
            bundles,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        bincode::serialize(self).map_err(|e| ProofFormatError::Serialization(e.to_string()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let set: Self = bincode::deserialize(bytes)
            .map_err(|e| ProofFormatError::Deserialization(e.to_string()))?;

        if set.version != AGGREGATED_PROOF_FORMAT_VERSION {
            return Err(ProofFormatError::InvalidBundle(format!(
                "unsupported aggregated proof bundle set version {}, expected {}",
                set.version, AGGREGATED_PROOF_FORMAT_VERSION
            )));
        }

        if set.bundles.is_empty() {
            return Err(ProofFormatError::InvalidBundle(
                "aggregated proof bundle set must not be empty".into(),
            ));
        }

        if let Some((idx, bundle)) = set.bundles.iter().enumerate().find(|(_, bundle)| {
            bundle.version != set.version || bundle.proof.metadata.proof_version != set.version
        }) {
            return Err(ProofFormatError::InvalidBundle(format!(
                "bundle index {idx} version mismatch: bundle_version={}, proof_version={}, set_version={}",
                bundle.version,
                bundle.proof.metadata.proof_version,
                set.version
            )));
        }

        Ok(set)
    }

    pub fn verify_statement<R>(&self) -> Result<()>
    where
        R: SuitableRing + Clone + CanonicalSerialize + CanonicalDeserialize,
    {
        for bundle in &self.bundles {
            bundle.verify_statement::<R>()?;
        }
        Ok(())
    }

    pub fn into_outputs<R>(self) -> Result<Vec<PipelineOutput<R>>>
    where
        R: SuitableRing + Clone + CanonicalSerialize + CanonicalDeserialize,
    {
        self.bundles
            .into_iter()
            .map(|bundle| bundle.into_output::<R>())
            .collect()
    }
}

impl SerializedAggregatedProof {
    fn from_proof<R>(proof: &AggregatedProof<R>) -> Result<Self>
    where
        R: SuitableRing + Clone + CanonicalSerialize,
    {
        Ok(Self {
            accumulated: proof
                .accumulated
                .as_ref()
                .map(SerializedLCCCS::from_lcccs)
                .transpose()?,
            lf_proof: proof
                .lf_proof
                .as_ref()
                .map(serialize_canonical)
                .transpose()?,
            metadata: proof.metadata.clone(),
            num_proofs_aggregated: proof.num_proofs_aggregated,
            verification_trace: proof
                .verification_trace
                .as_ref()
                .map(SerializedAggregationVerificationTrace::from_trace)
                .transpose()?,
            is_placeholder: proof.is_placeholder,
        })
    }

    fn to_aggregated_proof<R>(&self) -> Result<AggregatedProof<R>>
    where
        R: SuitableRing + Clone + CanonicalSerialize + CanonicalDeserialize,
    {
        Ok(AggregatedProof {
            accumulated: self
                .accumulated
                .as_ref()
                .map(SerializedLCCCS::to_lcccs::<R>)
                .transpose()?,
            witness: None,
            lf_proof: self
                .lf_proof
                .as_ref()
                .map(|bytes| deserialize_canonical::<LFProof<R>>(bytes, "lf_proof"))
                .transpose()?,
            metadata: self.metadata.clone(),
            num_proofs_aggregated: self.num_proofs_aggregated,
            verification_trace: self
                .verification_trace
                .as_ref()
                .map(SerializedAggregationVerificationTrace::to_trace::<R>)
                .transpose()?,
            is_placeholder: self.is_placeholder,
        })
    }
}

impl SerializedCCCS {
    fn from_cccs<R>(cccs: &CCCS<R>) -> Result<Self>
    where
        R: SuitableRing + Clone + CanonicalSerialize,
    {
        Ok(Self {
            cm: serialize_canonical(&cccs.cm)?,
            x_ccs: serialize_ring_vec(&cccs.x_ccs)?,
        })
    }

    fn to_cccs<R>(&self) -> Result<CCCS<R>>
    where
        R: SuitableRing + Clone + CanonicalSerialize + CanonicalDeserialize,
    {
        Ok(CCCS {
            cm: deserialize_canonical::<Commitment<R>>(&self.cm, "cccs.cm")?,
            x_ccs: deserialize_ring_vec::<R>(&self.x_ccs, "cccs.x_ccs")?,
        })
    }
}

impl SerializedLCCCS {
    fn from_lcccs<R>(lcccs: &LCCCS<R>) -> Result<Self>
    where
        R: SuitableRing + Clone + CanonicalSerialize,
    {
        Ok(Self {
            r: serialize_ring_vec(&lcccs.r)?,
            v: serialize_ring_vec(&lcccs.v)?,
            cm: serialize_canonical(&lcccs.cm)?,
            u: serialize_ring_vec(&lcccs.u)?,
            x_w: serialize_ring_vec(&lcccs.x_w)?,
            h: serialize_canonical(&lcccs.h)?,
        })
    }

    fn to_lcccs<R>(&self) -> Result<LCCCS<R>>
    where
        R: SuitableRing + Clone + CanonicalSerialize + CanonicalDeserialize,
    {
        Ok(LCCCS {
            r: deserialize_ring_vec::<R>(&self.r, "lcccs.r")?,
            v: deserialize_ring_vec::<R>(&self.v, "lcccs.v")?,
            cm: deserialize_canonical::<Commitment<R>>(&self.cm, "lcccs.cm")?,
            u: deserialize_ring_vec::<R>(&self.u, "lcccs.u")?,
            x_w: deserialize_ring_vec::<R>(&self.x_w, "lcccs.x_w")?,
            h: deserialize_canonical::<R>(&self.h, "lcccs.h")?,
        })
    }
}

impl SerializedCCS {
    fn from_ccs<R>(ccs: &CCS<R>) -> Result<Self>
    where
        R: SuitableRing + Clone + CanonicalSerialize,
    {
        Ok(Self {
            m: ccs.m,
            n: ccs.n,
            l: ccs.l,
            t: ccs.t,
            q: ccs.q,
            d: ccs.d,
            s: ccs.s,
            s_prime: ccs.s_prime,
            matrices: ccs
                .M
                .iter()
                .map(serialize_canonical)
                .collect::<Result<_>>()?,
            multisets: ccs.S.clone(),
            coefficients: serialize_ring_vec(&ccs.c)?,
        })
    }

    fn to_ccs<R>(&self) -> Result<CCS<R>>
    where
        R: SuitableRing + Clone + CanonicalSerialize + CanonicalDeserialize,
    {
        Ok(CCS {
            m: self.m,
            n: self.n,
            l: self.l,
            t: self.t,
            q: self.q,
            d: self.d,
            s: self.s,
            s_prime: self.s_prime,
            M: self
                .matrices
                .iter()
                .map(|bytes| deserialize_canonical::<SparseMatrix<R>>(bytes, "ccs.matrix"))
                .collect::<Result<_>>()?,
            S: self.multisets.clone(),
            c: deserialize_ring_vec::<R>(&self.coefficients, "ccs.coefficients")?,
        })
    }
}

impl SerializedAggregationFoldStep {
    fn from_step<R>(step: &AggregationFoldStep<R>) -> Result<Self>
    where
        R: SuitableRing + Clone + CanonicalSerialize,
    {
        Ok(Self {
            incoming_cccs: SerializedCCCS::from_cccs(&step.incoming_cccs)?,
            proof: serialize_canonical(&step.proof)?,
        })
    }

    fn to_step<R>(&self) -> Result<AggregationFoldStep<R>>
    where
        R: SuitableRing + Clone + CanonicalSerialize + CanonicalDeserialize,
    {
        Ok(AggregationFoldStep {
            incoming_cccs: self.incoming_cccs.to_cccs::<R>()?,
            proof: deserialize_canonical::<LFProof<R>>(&self.proof, "fold_step.proof")?,
        })
    }
}

impl SerializedAggregationVerificationTrace {
    fn from_trace<R>(trace: &AggregationVerificationTrace<R>) -> Result<Self>
    where
        R: SuitableRing + Clone + CanonicalSerialize,
    {
        Ok(Self {
            ccs: SerializedCCS::from_ccs(&trace.ccs)?,
            initial_cccs: SerializedCCCS::from_cccs(&trace.initial_cccs)?,
            initial_linearization_proof: serialize_canonical(&trace.initial_linearization_proof)?,
            fold_steps: trace
                .fold_steps
                .iter()
                .map(SerializedAggregationFoldStep::from_step)
                .collect::<Result<_>>()?,
        })
    }

    fn to_trace<R>(&self) -> Result<AggregationVerificationTrace<R>>
    where
        R: SuitableRing + Clone + CanonicalSerialize + CanonicalDeserialize,
    {
        Ok(AggregationVerificationTrace {
            ccs: self.ccs.to_ccs::<R>()?,
            initial_cccs: self.initial_cccs.to_cccs::<R>()?,
            initial_linearization_proof: deserialize_canonical::<LinearizationProof<R>>(
                &self.initial_linearization_proof,
                "verification_trace.initial_linearization_proof",
            )?,
            fold_steps: self
                .fold_steps
                .iter()
                .map(SerializedAggregationFoldStep::to_step::<R>)
                .collect::<Result<_>>()?,
        })
    }
}

fn serialize_canonical<T: CanonicalSerialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    value
        .serialize_with_mode(&mut bytes, Compress::Yes)
        .map_err(|e| ProofFormatError::Serialization(e.to_string()))?;
    Ok(bytes)
}

fn deserialize_canonical<T: CanonicalDeserialize>(bytes: &[u8], label: &str) -> Result<T> {
    let mut cursor = Cursor::new(bytes);
    T::deserialize_with_mode(&mut cursor, Compress::Yes, Validate::Yes)
        .map_err(|e| ProofFormatError::Deserialization(format!("failed to decode {label}: {e}")))
}

fn serialize_ring_vec<R>(values: &[R]) -> Result<Vec<Vec<u8>>>
where
    R: CanonicalSerialize,
{
    values.iter().map(serialize_canonical).collect()
}

fn deserialize_ring_vec<R>(values: &[Vec<u8>], label: &str) -> Result<Vec<R>>
where
    R: CanonicalDeserialize,
{
    values
        .iter()
        .enumerate()
        .map(|(idx, bytes)| deserialize_canonical::<R>(bytes, &format!("{label}[{idx}]")))
        .collect()
}

fn validate_metadata_binding<R>(proof: &AggregatedProof<R>, public_inputs: &[R]) -> Result<()>
where
    R: SuitableRing + CanonicalSerialize,
{
    proof
        .metadata
        .validate_against(
            proof.num_proofs_aggregated,
            public_inputs,
            proof.verification_trace.as_ref(),
        )
        .map_err(|e| ProofFormatError::InvalidBundle(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::One;
    use cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use devirgo::{FieldElement, GKRProver, Gate, GateType, Layer, LayeredCircuit, Transcript};

    use crate::{
        aggregation::{
            AggregationRelationKind, AggregationVerificationMode, DefaultDecompositionParams,
        },
        pipeline::{AggregationPipeline, PipelineInput},
    };

    fn create_test_output() -> (
        AggregationPipeline<GoldilocksRingNTT, DefaultDecompositionParams, GoldilocksChallengeSet>,
        PipelineOutput<GoldilocksRingNTT>,
    ) {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ]));
        circuit.add_layer(Layer::new(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]));
        circuit.add_layer(Layer::new(vec![Gate::new(GateType::Add, 0, 1)]));

        let witness = vec![
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
        ];

        let mut prover = GKRProver::new(circuit.clone());
        prover
            .evaluate(&witness)
            .expect("evaluation should succeed");

        let mut transcript = Transcript::new(b"aggregated_proof_bundle_test");
        let proof = prover
            .prove(&mut transcript)
            .expect("proving should succeed");
        let proofs = vec![proof.clone(), proof];

        let mut pipeline = AggregationPipeline::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::with_defaults();

        let output = pipeline
            .aggregate(PipelineInput::Batch {
                proofs,
                public_outputs: vec![vec![FieldElement::new(18)], vec![FieldElement::new(18)]],
            })
            .expect("aggregation should succeed");

        (pipeline, output)
    }

    #[test]
    fn test_aggregated_proof_bundle_roundtrip() {
        let (pipeline, output) = create_test_output();

        let bundle = AggregatedProofBundle::from_output(&output).expect("bundle should build");
        let bytes = bundle.encode().expect("bundle should encode");
        let decoded = AggregatedProofBundle::decode(&bytes).expect("bundle should decode");
        decoded
            .verify_statement::<GoldilocksRingNTT>()
            .expect("statement should verify");

        let roundtrip_output = decoded
            .into_output::<GoldilocksRingNTT>()
            .expect("bundle should reconstruct verifier material");
        assert_eq!(
            roundtrip_output.aggregated_proof.metadata.relation_kind,
            AggregationRelationKind::DummyWitnessShaped
        );
        assert_eq!(
            roundtrip_output.aggregated_proof.metadata.verification_mode,
            AggregationVerificationMode::FoldTrace
        );
        assert_ne!(
            roundtrip_output
                .aggregated_proof
                .metadata
                .relation_fingerprint,
            [0u8; 32]
        );
        assert!(pipeline
            .verify_cryptographic(&roundtrip_output)
            .expect("internal verification should succeed after bundle roundtrip"));
        assert!(!pipeline
            .verify(&roundtrip_output)
            .expect("public verification should still fail closed"));
    }

    #[test]
    fn test_aggregated_proof_bundle_rejects_wrong_version() {
        let (_, output) = create_test_output();
        let mut bundle = AggregatedProofBundle::from_output(&output).expect("bundle should build");
        bundle.version += 1;

        let bytes = bundle.encode().expect("bundle should encode");
        let error =
            AggregatedProofBundle::decode(&bytes).expect_err("wrong version should be rejected");
        assert!(error
            .to_string()
            .contains("unsupported aggregated proof bundle version"));
    }

    #[test]
    fn test_aggregated_proof_bundle_rejects_tampered_statement_hash() {
        let (_, output) = create_test_output();
        let mut bundle = AggregatedProofBundle::from_output(&output).expect("bundle should build");
        bundle.proof.metadata.statement_hash[0] ^= 0x01;

        let error = bundle
            .verify_statement::<GoldilocksRingNTT>()
            .expect_err("tampered statement hash should be rejected");
        assert!(error.to_string().contains("statement_hash"));
    }

    #[test]
    fn test_aggregated_proof_bundle_rejects_tampered_public_inputs_hash() {
        let (_, output) = create_test_output();
        let mut bundle = AggregatedProofBundle::from_output(&output).expect("bundle should build");
        bundle.proof.metadata.public_inputs_hash[0] ^= 0x01;

        let error = bundle
            .verify_statement::<GoldilocksRingNTT>()
            .expect_err("tampered public_inputs_hash should be rejected");
        assert!(error.to_string().contains("public_inputs_hash"));
    }

    #[test]
    fn test_aggregated_proof_bundle_rejects_tampered_relation_fingerprint() {
        let (_, output) = create_test_output();
        let mut bundle = AggregatedProofBundle::from_output(&output).expect("bundle should build");
        bundle.proof.metadata.relation_fingerprint[0] ^= 0x01;

        let error = bundle
            .verify_statement::<GoldilocksRingNTT>()
            .expect_err("tampered relation_fingerprint should be rejected");
        assert!(error.to_string().contains("relation_fingerprint"));
    }

    #[test]
    fn test_aggregated_proof_bundle_rejects_tampered_external_binding_hash() {
        let (_, output) = create_test_output();
        let mut bundle = AggregatedProofBundle::from_output(&output).expect("bundle should build");
        bundle.proof.metadata.external_binding_hash[0] ^= 0x01;

        let error = bundle
            .verify_statement::<GoldilocksRingNTT>()
            .expect_err("tampered external_binding_hash should be rejected");
        assert!(error.to_string().contains("statement_hash"));
    }

    #[test]
    fn test_aggregated_proof_bundle_rejects_mismatched_relation_kind() {
        let (_, output) = create_test_output();
        let mut bundle = AggregatedProofBundle::from_output(&output).expect("bundle should build");
        bundle.proof.metadata.relation_kind = AggregationRelationKind::RealVerifierRelation;

        let error = bundle
            .verify_statement::<GoldilocksRingNTT>()
            .expect_err("mismatched relation kind should be rejected");
        assert!(error.to_string().contains("statement_hash"));
    }

    #[test]
    fn test_aggregated_proof_bundle_rejects_mismatched_verification_mode() {
        let (_, output) = create_test_output();
        let mut bundle = AggregatedProofBundle::from_output(&output).expect("bundle should build");
        bundle.proof.metadata.verification_mode = AggregationVerificationMode::SingleStructural;

        let error = bundle
            .verify_statement::<GoldilocksRingNTT>()
            .expect_err("mismatched verification mode should be rejected");
        assert!(error.to_string().contains("statement_hash"));
    }

    #[test]
    fn test_aggregated_proof_bundle_rejects_tampered_public_inputs() {
        let (_, output) = create_test_output();
        let mut bundle = AggregatedProofBundle::from_output(&output).expect("bundle should build");
        bundle.public_inputs[0] = serialize_canonical(&GoldilocksRingNTT::one())
            .expect("canonical serialization should succeed");

        let error = bundle
            .verify_statement::<GoldilocksRingNTT>()
            .expect_err("tampered public inputs should be rejected");
        assert!(error.to_string().contains("public_inputs_hash"));
    }

    #[test]
    fn test_aggregated_proof_bundle_set_roundtrip() {
        let (pipeline, output) = create_test_output();
        let outputs = vec![output.clone(), output];

        let set = AggregatedProofBundleSet::from_outputs(&outputs).expect("set should build");
        let bytes = set.encode().expect("set should encode");
        let decoded = AggregatedProofBundleSet::decode(&bytes).expect("set should decode");
        decoded
            .verify_statement::<GoldilocksRingNTT>()
            .expect("all bundle statements should verify");

        let roundtrip_outputs = decoded
            .into_outputs::<GoldilocksRingNTT>()
            .expect("set should reconstruct verifier material");
        assert_eq!(roundtrip_outputs.len(), 2);
        for output in &roundtrip_outputs {
            assert!(pipeline
                .verify_cryptographic(output)
                .expect("internal verification should succeed after set roundtrip"));
        }
    }

    #[test]
    fn test_aggregated_proof_bundle_set_rejects_empty() {
        let error = AggregatedProofBundleSet::from_bundles(Vec::new())
            .expect_err("empty bundle sets must be rejected");
        assert!(error.to_string().contains("must not be empty"));
    }

    #[test]
    fn test_aggregated_proof_bundle_set_rejects_version_mismatch() {
        let (_, output) = create_test_output();
        let mut set =
            AggregatedProofBundleSet::from_outputs(&[output]).expect("set should build for output");
        set.bundles[0].version += 1;

        let bytes = set.encode().expect("set should encode");
        let error =
            AggregatedProofBundleSet::decode(&bytes).expect_err("version mismatch should fail");
        assert!(error.to_string().contains("version mismatch"));
    }

    #[test]
    fn test_aggregated_proof_bundle_tamper_property_fails_closed() {
        let (_, output) = create_test_output();
        let bundle = AggregatedProofBundle::from_output(&output).expect("bundle should build");

        for idx in 0..bundle.proof.metadata.statement_hash.len() {
            let mut tampered = bundle.clone();
            tampered.proof.metadata.statement_hash[idx] ^= 0x01;
            assert!(
                tampered.verify_statement::<GoldilocksRingNTT>().is_err(),
                "statement_hash tamper at index {idx} must fail closed"
            );
        }

        for idx in 0..bundle.proof.metadata.public_inputs_hash.len() {
            let mut tampered = bundle.clone();
            tampered.proof.metadata.public_inputs_hash[idx] ^= 0x01;
            assert!(
                tampered.verify_statement::<GoldilocksRingNTT>().is_err(),
                "public_inputs_hash tamper at index {idx} must fail closed"
            );
        }

        for idx in 0..bundle.proof.metadata.relation_fingerprint.len() {
            let mut tampered = bundle.clone();
            tampered.proof.metadata.relation_fingerprint[idx] ^= 0x01;
            assert!(
                tampered.verify_statement::<GoldilocksRingNTT>().is_err(),
                "relation_fingerprint tamper at index {idx} must fail closed"
            );
        }

        for idx in 0..bundle.proof.metadata.external_binding_hash.len() {
            let mut tampered = bundle.clone();
            tampered.proof.metadata.external_binding_hash[idx] ^= 0x01;
            assert!(
                tampered.verify_statement::<GoldilocksRingNTT>().is_err(),
                "external_binding_hash tamper at index {idx} must fail closed"
            );
        }

        let first_input_len = bundle.public_inputs.first().map(Vec::len).unwrap_or(0);
        for idx in 0..first_input_len.min(16) {
            let mut tampered = bundle.clone();
            tampered.public_inputs[0][idx] ^= 0x01;
            assert!(
                tampered.verify_statement::<GoldilocksRingNTT>().is_err(),
                "public_inputs tamper at index {idx} must fail closed"
            );
        }
    }

    #[test]
    fn test_aggregated_proof_bundle_set_tamper_property_fails_closed() {
        let (_, output) = create_test_output();
        let set = AggregatedProofBundleSet::from_outputs(&[output.clone(), output])
            .expect("bundle set should build");

        for bundle_idx in 0..set.bundles.len() {
            for hash_idx in 0..set.bundles[bundle_idx].proof.metadata.statement_hash.len() {
                let mut tampered = set.clone();
                tampered.bundles[bundle_idx].proof.metadata.statement_hash[hash_idx] ^= 0x01;
                assert!(
                    tampered.verify_statement::<GoldilocksRingNTT>().is_err(),
                    "bundle set statement_hash tamper at bundle index {bundle_idx}, byte {hash_idx} must fail closed"
                );
            }

            for hash_idx in 0..set.bundles[bundle_idx]
                .proof
                .metadata
                .public_inputs_hash
                .len()
            {
                let mut tampered = set.clone();
                tampered.bundles[bundle_idx]
                    .proof
                    .metadata
                    .public_inputs_hash[hash_idx] ^= 0x01;
                assert!(
                    tampered.verify_statement::<GoldilocksRingNTT>().is_err(),
                    "bundle set public_inputs_hash tamper at bundle index {bundle_idx}, byte {hash_idx} must fail closed"
                );
            }
        }
    }
}
