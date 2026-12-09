use super::{Envelope, Policy, Statement};
use anyhow::{Context, Result, ensure};
use devirgo::{FieldElement, GKRProver, GKRVerifier, LayeredCircuit, gkr::tensor_gkr};
use evm_relation::amb::AmbStorageWitness;
use folding::strict::{self, StrictInstance};

struct PublicCircuit {
    circuit: LayeredCircuit,
    inputs: Vec<FieldElement>,
    public: Vec<(usize, FieldElement)>,
    outputs: Vec<FieldElement>,
}

impl PublicCircuit {
    fn new(
        policy: &Policy,
        s: &Statement,
        message: &[u8],
        source: &AmbStorageWitness,
    ) -> Result<Self> {
        let (circuit, inputs) = source.circuit_with_input_limit(
            &policy.header_hash,
            &policy.state_root,
            &policy.source_amb,
            &s.nonce,
            message,
            &s.id,
            policy.setup.max_tensor_input_wires(),
        )?;
        ensure!(
            circuit
                .input_layer()
                .is_some_and(|l| l.num_gates() == inputs.len()),
            "unexpected AMB input layout"
        );
        let count = circuit
            .output_layer()
            .context("missing AMB residuals")?
            .num_gates();
        ensure!(count > 0, "empty AMB residuals");
        // These inputs are PUBLIC in the fixed-instance bridge research relation, including padding constraints.
        let public = inputs.iter().copied().enumerate().collect();
        Ok(Self {
            circuit,
            inputs,
            public,
            outputs: vec![FieldElement::new(0); count],
        })
    }

    fn original(self, s: &Statement, bytes: &[u8], policy: &Policy) -> Result<StrictInstance> {
        let mut verifier = GKRVerifier::new(self.circuit);
        let verified = tensor_gkr::verify_for_folding(
            &mut verifier,
            &s.id,
            &self.public,
            &self.outputs,
            bytes,
        )?;
        ensure!(
            strict::expected_tensor_width(&verified)? == policy.setup_width,
            "verified relation width differs from independently installed setup"
        );
        StrictInstance::from_verified_tensor(&verified, verifier.into_circuit(), self.inputs)
    }
}

pub(super) fn verify(policy: &Policy, s: &Statement, e: &Envelope<'_>) -> Result<()> {
    let source = PublicCircuit::new(policy, s, e.message, &e.source)?;
    let original = source.original(s, e.layer1, policy)?;
    strict::verify(&policy.setup, std::slice::from_ref(&original), e.layer2)
}

impl Policy {
    /// Produce both original research frames. Does not sign, install a checkpoint, or authorize.
    pub fn prove(
        &self,
        message: &[u8],
        expiry: u64,
        witness: &AmbStorageWitness,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let stmt = self.statement(message, expiry)?;
        let PublicCircuit {
            circuit,
            inputs,
            public,
            outputs,
        } = PublicCircuit::new(self, &stmt, message, witness)?;
        let mut prover = GKRProver::new(circuit);
        let layer1 =
            tensor_gkr::prove(&mut prover, &stmt.id, &inputs, &public, &outputs)?.into_bytes();
        let source = PublicCircuit {
            circuit: prover.into_circuit(),
            inputs,
            public,
            outputs,
        };
        let instance = source.original(&stmt, &layer1, self)?;
        let layer2 = strict::produce(&self.setup, std::slice::from_ref(&instance))?;
        Ok((layer1, layer2))
    }
}
