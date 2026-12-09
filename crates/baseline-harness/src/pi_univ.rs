//! Native GKR-only measurements for the local bridge fixture circuit.

use crate::common;
use crate::metrics::{
    BaselineAssumption, BaselineConfig, BaselineMetrics, BaselineRunner, BaselineStatus,
};
use crate::BridgeFixture;
use anyhow::{ensure, Context, Result};
use devirgo::{
    Field, FieldElement, GKRProofBundle, GKRProver, GKRVerifier, LayeredCircuit, Transcript,
    DEFAULT_GKR_TRANSCRIPT_DOMAIN,
};
use serde::Serialize;
use std::{fmt, io, time::Instant};

pub const GKR_SCENARIO: &str = "bridge_fixture_gkr_only";

/// A failure record, not a sample of successful verifier latency. `None` means not attempted.
#[derive(Debug, Serialize)]
pub struct GkrCheckFailure {
    pub statement_hash_check_ok: bool,
    pub statement_hash_check_ms: f64,
    pub gkr_public_verify_ok: Option<bool>,
    pub reason: String,
}

impl fmt::Display for GkrCheckFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stage = if self.statement_hash_check_ok { "public GKR verifier" } else { "statement binding" };
        write!(f, "{stage} rejected: {}", self.reason)
    }
}

impl std::error::Error for GkrCheckFailure {}

/// The proof is retained only after both checks succeed.
pub struct MeasuredGkr {
    pub bundle: GKRProofBundle,
    pub gkr_prove_ms: f64,
    pub statement_hash_check_ms: f64,
    pub gkr_public_verify_ms: f64,
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn verify_bundle(
    circuit: LayeredCircuit,
    inputs: &[FieldElement],
    bundle: &GKRProofBundle,
) -> Result<(f64, f64), GkrCheckFailure> {
    let start = Instant::now();
    let binding = bundle.verify_statement(&circuit, inputs);
    let statement_hash_check_ms = elapsed_ms(start);
    binding.map_err(|e| GkrCheckFailure {
        statement_hash_check_ok: false,
        statement_hash_check_ms,
        gkr_public_verify_ok: None,
        reason: e.to_string(),
    })?;

    // The verifier's public claim is fixed by the relation, not supplied by the prover.
    // The MLE pads internally; the public verifier takes exactly one value per real gate.
    let zeros = vec![FieldElement::zero(); circuit.output_layer().map_or(0, |l| l.gates.len())];
    let mut verifier = GKRVerifier::new(circuit);
    let start = Instant::now();
    let verified = verifier.verify_with_output_values(
        &bundle.proof, inputs, &zeros, &mut Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN),
    );
    let verify_ms = elapsed_ms(start);
    let reason = match verified {
        Ok(true) => return Ok((statement_hash_check_ms, verify_ms)),
        Ok(false) => "returned false".to_owned(),
        Err(e) => e.to_string(),
    };
    Err(GkrCheckFailure { statement_hash_check_ok: true, statement_hash_check_ms,
        gkr_public_verify_ok: Some(false), reason })
}

/// Evaluate outside the timer, prove, bind the statement and run the independent public verifier.
/// Errors (including rejection) never produce a successful measurement.
pub fn measure_bridge_gkr(circuit: LayeredCircuit, inputs: &[FieldElement]) -> Result<MeasuredGkr> {
    ensure!(circuit.input_layer().is_some_and(|l| l.gates.len() == inputs.len()),
        "public inputs must cover the entire circuit input layer");
    ensure!(circuit.output_layer().is_some_and(|l| !l.gates.is_empty()), "empty residual layer");
    let mut prover = GKRProver::new(circuit);
    ensure!(prover.evaluate(inputs)?.iter().all(|v| *v == FieldElement::zero()),
        "bridge fixture has nonzero constraint residuals");
    let start = Instant::now();
    let proof = prover.prove(&mut Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN)).context("GKR prove")?;
    let gkr_prove_ms = elapsed_ms(start);
    // Takes the circuit back and frees the per-layer wire values before verification; no copy.
    let circuit = prover.into_circuit();
    let bundle = GKRProofBundle::new(proof, &circuit, inputs)?;
    let (statement_hash_check_ms, gkr_public_verify_ms) = verify_bundle(circuit, inputs, &bundle)?;
    Ok(MeasuredGkr { bundle, gkr_prove_ms, statement_hash_check_ms, gkr_public_verify_ms })
}

/// Counts the presentation bytes without retaining a second, much larger proof in memory.
struct ByteCount(u64);
impl io::Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 += bytes.len() as u64;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

/// Pi_univ native system runner.
#[derive(Debug, Clone, Copy)]
pub struct PiUnivRunner;

impl PiUnivRunner {
    pub fn new() -> Self {
        Self
    }

    fn measured_row(&self, fixture: &BridgeFixture, constraint_count: u64, run: MeasuredGkr) -> Result<BaselineMetrics> {
        let mut json_bytes = ByteCount(0);
        serde_json::to_writer_pretty(&mut json_bytes, &run.bundle)?;

        let mut metrics = BaselineMetrics::new(
            format!("depth{}", fixture.depth),
            self.name(),
            self.assumption(),
            self.status(),
            true,
            false,
            format!(
                "GKR prove and public proof verification only; depth={}, variant={}, seed={}.",
                fixture.depth, fixture.variant, fixture.seed
            ),
        );
        metrics.scenario = Some(GKR_SCENARIO.into());
        metrics.prover_ms = Some(run.gkr_prove_ms);
        metrics.verifier_ms = Some(run.gkr_public_verify_ms);
        metrics.gkr_public_verify_ok = Some(true);
        metrics.statement_hash_check_ms = Some(run.statement_hash_check_ms);
        metrics.statement_hash_check_ok = Some(true);
        metrics.proof_bytes = Some(bincode::serialized_size(&run.bundle)?);
        metrics.proof_encoding = Some("gkr_bundle_bincode".into());
        metrics.proof_json_pretty_bytes = Some(json_bytes.0);
        metrics.constraint_count = Some(constraint_count);

        Ok(metrics)
    }
}

impl BaselineRunner for PiUnivRunner {
    fn name(&self) -> &'static str {
        "pi_univ"
    }

    fn assumption(&self) -> BaselineAssumption {
        BaselineAssumption::FieldGkr
    }

    fn status(&self) -> BaselineStatus {
        BaselineStatus::NativeMeasured
    }

    fn run(&self, fixture: &BridgeFixture, _config: &BaselineConfig) -> Result<BaselineMetrics> {
        let witness = fixture.basic_witness()?;
        let (circuit, inputs) = witness.circuit_with_inputs()?;
        let constraint_count = common::count_gates(&circuit);
        let run = measure_bridge_gkr(circuit, &inputs)?;
        self.measured_row(fixture, constraint_count, run)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use devirgo::{CircuitBuilder, Gate};

    fn addition() -> LayeredCircuit {
        let mut builder = CircuitBuilder::new();
        builder.add_input_layer(2).add_layer(vec![Gate::add(0, 1)]);
        builder.build()
    }

    #[test]
    fn hash_match_does_not_accept_invalid_gkr_proof() {
        let inputs = [FieldElement::zero(); 2];
        let mut run = measure_bridge_gkr(addition(), &inputs).unwrap();
        run.bundle.proof.input_eval += FieldElement::one();
        let rejection = verify_bundle(addition(), &inputs, &run.bundle).unwrap_err();
        assert!(rejection.statement_hash_check_ok);
        assert_eq!(rejection.gkr_public_verify_ok, Some(false));
        let rejection = verify_bundle(addition(), &[FieldElement::one(); 2], &run.bundle).unwrap_err();
        assert!(!rejection.statement_hash_check_ok);
        assert_eq!(rejection.gkr_public_verify_ok, None);
    }

    #[test]
    fn verified_row_counts_both_encodings_but_not_abi_calldata() {
        let run = measure_bridge_gkr(addition(), &[FieldElement::zero(); 2]).unwrap();
        let binary = run.bundle.encode().unwrap();
        let presentation = serde_json::to_vec_pretty(&run.bundle).unwrap();
        let fixture = BridgeFixture { variant: "basic".into(), seed: 42, depth: 6 };
        let row = PiUnivRunner.measured_row(&fixture, 3, run).unwrap();
        assert_eq!(row.status, BaselineStatus::NativeMeasured);
        assert_eq!(row.proof_bytes, Some(binary.len() as u64));
        assert_eq!(row.proof_json_pretty_bytes, Some(presentation.len() as u64));
        assert_eq!(row.calldata_bytes, None);
        assert_eq!(row.gkr_public_verify_ok, Some(true));
        assert_eq!(row.statement_hash_check_ok, Some(true));
    }

    #[test]
    fn circuit_returned_by_prover_is_the_statement_and_replays_the_proof() {
        let inputs = [FieldElement::zero(); 2];
        let run = measure_bridge_gkr(addition(), &inputs).unwrap();
        assert_eq!(run.bundle.statement_hash, devirgo::compute_statement_hash(&addition(), &inputs).unwrap());
        let replayed = GKRVerifier::new(addition()).verify_with_witness_replay(
            &run.bundle.proof, &inputs, FieldElement::zero(), &mut Transcript::new(DEFAULT_GKR_TRANSCRIPT_DOMAIN));
        assert!(replayed.unwrap());
        assert_eq!(GKRProofBundle::decode(&run.bundle.encode().unwrap()).unwrap().encode().unwrap(),
            run.bundle.encode().unwrap());
    }

    #[test]
    fn does_not_prove_missing_inputs_or_nonzero_bridge_residuals() {
        assert!(measure_bridge_gkr(addition(), &[FieldElement::zero()]).is_err());
        assert!(measure_bridge_gkr(addition(), &[FieldElement::one(); 2]).is_err());
    }
}
