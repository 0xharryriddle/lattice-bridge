//! Real distributed proof generation wrapper (M10 WS-6).
//!
//! Connects the distributed-fri management layer to the actual
//! devirgo distributed prover. Replaces simulation-only path with
//! real cryptographic distributed proof generation.

use anyhow::{anyhow, Result};
use devirgo::{
    distributed::{MasterConfig, MasterNode},
    FieldElement, LayeredCircuit,
};
use std::time::SystemTime;

use crate::DistributedFriProver;

impl DistributedFriProver {
    /// Generate a real distributed GKR proof using the devirgo distributed
    /// prover. Returns (proof, evaluation_layers) for verification.
    pub fn prove_distributed_real(
        &self,
        circuit: &LayeredCircuit,
        witness: &[FieldElement],
    ) -> Result<(
        devirgo::distributed::DistributedGKRProof,
        Vec<Vec<FieldElement>>,
    )> {
        self.select_healthy_node()
            .ok_or_else(|| anyhow!("no healthy nodes available for real distributed proving"))?;

        let start_time = SystemTime::now();
        let evaluated = circuit.evaluate(witness)?;

        let num_workers = self.config.num_nodes.max(1);
        let num_queries = match self.config.security_level {
            crate::SecurityLevel::Low => 20,
            crate::SecurityLevel::Medium => 50,
            crate::SecurityLevel::High => 100,
        };

        let master_config = MasterConfig {
            num_workers,
            parallelism: num_workers,
            fri_blowup: self.config.fri_rate,
            num_queries,
            security_bits: match self.config.security_level {
                crate::SecurityLevel::Low => 80,
                crate::SecurityLevel::Medium => 128,
                crate::SecurityLevel::High => 256,
            },
        };

        let mut master = MasterNode::new(master_config);
        master.init_workers(num_workers);
        let proof = master
            .prove_distributed(circuit, witness)
            .map_err(|e| anyhow!("real distributed proving failed: {e}"))?;

        let elapsed_ms = start_time
            .elapsed()
            .map(|d| d.as_millis() as f64)
            .unwrap_or(0.0);
        self.record_success(elapsed_ms);

        Ok((proof, evaluated))
    }

    /// Generate a real distributed proof and verify it immediately.
    pub fn prove_and_verify_distributed(
        &self,
        circuit: &LayeredCircuit,
        witness: &[FieldElement],
    ) -> Result<(devirgo::distributed::DistributedGKRProof, bool)> {
        let (proof, _evaluated) = self.prove_distributed_real(circuit, witness)?;
        let claimed_output = proof.public_output.clone();

        let mut verifier =
            devirgo::distributed::DistributedVerifier::new(circuit.clone(), Default::default());
        let verified = verifier.verify(&proof, witness, &claimed_output).is_ok();
        Ok((proof, verified))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use devirgo::{CircuitBuilder, Gate, GateType};

    fn create_test_circuit() -> (LayeredCircuit, Vec<FieldElement>) {
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(4);
        builder.add_layer(vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ]);
        builder.add_layer(vec![Gate::new(GateType::Add, 0, 1)]);
        let circuit = builder.build();
        let witness: Vec<FieldElement> = vec![
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(2),
        ];
        (circuit, witness)
    }

    #[test]
    fn real_distributed_proof_roundtrip() -> Result<()> {
        let mut prover = DistributedFriProver::new();
        prover.add_node("w1", "memory://w1");
        prover.add_node("w2", "memory://w2");
        prover.add_node("w3", "memory://w3");
        prover.add_node("w4", "memory://w4");

        let (circuit, witness) = create_test_circuit();
        let (_proof, verified) = prover.prove_and_verify_distributed(&circuit, &witness)?;

        assert!(verified, "real distributed proof must verify");
        assert_eq!(prover.metrics().proofs_completed, 1);
        assert_eq!(prover.metrics().proofs_failed, 0);
        Ok(())
    }

    #[test]
    fn real_distributed_proof_rejects_when_no_healthy_nodes() {
        let prover = DistributedFriProver::new();
        let (circuit, witness) = create_test_circuit();
        let error = prover
            .prove_distributed_real(&circuit, &witness)
            .expect_err("must reject with no healthy nodes");
        assert!(
            error.to_string().contains("no healthy nodes"),
            "unexpected error: {error}"
        );
    }
}
