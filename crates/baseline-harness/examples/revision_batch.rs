//! One opt-in P1.3 prototype sample per process; no network or chain actions.
//! Usage: `revision_batch --depth 6 --batch-size 4 --seed 42`.
//! Stdout contains one JSON record only after every public verification succeeds.

use anyhow::{bail, ensure, Context, Result};
use baseline_harness::{common, BridgeFixture};
use devirgo::{Field, FieldElement, GKRProof, GKRProver, GKRVerifier, Transcript};
use folding::{
    cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT},
    AggregatedProofBundleSet, AggregationPipeline, DefaultDecompositionParams, GKRVerifierStatement,
};
use serde::Serialize;
use std::time::Instant;

type Pipeline = AggregationPipeline<GoldilocksRingNTT, DefaultDecompositionParams, GoldilocksChallengeSet>;

const USAGE: &str = "usage: revision_batch --depth {6|8} --batch-size {1|4|16|64} --seed <u64>";

struct Case {
    depth: usize,
    size: usize,
    first_seed: u64,
    last_seed: u64,
}

impl Case {
    fn parse<S: AsRef<str>>(args: impl IntoIterator<Item = S>) -> Result<Self> {
        let mut args = args.into_iter();
        let (mut depth, mut size, mut seed) = (None, None, None);
        while let Some(key) = args.next() {
            let key = key.as_ref();
            let slot = match key {
                "--depth" => &mut depth,
                "--batch-size" => &mut size,
                "--seed" => &mut seed,
                _ => bail!("unknown argument {key}; {USAGE}"),
            };
            ensure!(slot.is_none(), "duplicate {key}; {USAGE}");
            let value = args.next().context(USAGE)?;
            *slot = Some(value.as_ref().parse::<u64>().with_context(|| format!("invalid {key}; {USAGE}"))?);
        }
        let depth = depth.context(USAGE)?;
        let size = size.context(USAGE)?;
        let first_seed = seed.context(USAGE)?;
        ensure!(matches!(depth, 6 | 8), "unsupported depth {depth}; {USAGE}");
        ensure!(matches!(size, 1 | 4 | 16 | 64), "unsupported batch size {size}; {USAGE}");
        let last_seed = first_seed.checked_add(size - 1).context("batch seed range overflows u64")?;
        Ok(Self { depth: depth as usize, size: size as usize, first_seed, last_seed })
    }
}

#[derive(Default, Serialize)]
struct StageNs {
    prepare_fixture: u128,
    evaluate_gkr: u128,
    prove_gkr: u128,
    verify_gkr_public: u128,
    exact_partitioned_aggregation: u128,
    materialize_bundle_set: u128,
    encode_bundle_set: u128,
    decode_bundle_set: u128,
    reconstruct_partition_outputs: u128,
    verify_partitions_public: u128,
}

fn timed<T>(ns: &mut u128, work: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = work();
    *ns += start.elapsed().as_nanos();
    result
}

// GKR verifies one claim per actual output gate; the exact folding adapter
// compares against the circuit evaluation, which also contains the MLE zero padding.
fn fixture_residuals(expected: &mut Vec<FieldElement>, actual_gates: usize) -> Result<()> {
    ensure!(actual_gates > 0, "fixture has no public residual gates");
    let padded = actual_gates.checked_next_power_of_two().context("invalid output width")?;
    ensure!(expected.len() == actual_gates || expected.len() == padded, "fixture output width mismatch");
    ensure!(expected.iter().all(|v| *v == FieldElement::zero()), "fixture has a nonzero residual or padding");
    expected.resize(padded, FieldElement::zero());
    Ok(())
}

fn prove_fixture(
    fixture: &BridgeFixture,
    ns: &mut StageNs,
) -> Result<(GKRProof, GKRVerifierStatement, Vec<FieldElement>)> {
    let (circuit, inputs, statement, mut expected) =
        timed(&mut ns.prepare_fixture, || common::prepare_bridge(fixture))?;
    ensure!(circuit.input_layer().is_some_and(|layer| layer.gates.len() == inputs.len()),
        "fixture inputs do not cover the real input layer");
    let real_outputs = circuit.output_layer().context("missing output layer")?.gates.len();
    fixture_residuals(&mut expected, real_outputs)?;

    let mut prover = GKRProver::new(circuit);
    ensure!(timed(&mut ns.evaluate_gkr, || prover.evaluate(&inputs))? == expected,
        "GKR evaluation disagrees with the fixture residuals");
    let proof = timed(&mut ns.prove_gkr, || prover.prove(&mut Transcript::new(statement.transcript_domain())))?;
    drop(prover);
    let mut verifier = GKRVerifier::new(statement.circuit.clone());
    let valid = timed(&mut ns.verify_gkr_public, || {
        verifier.verify_with_output_values(
            &proof, &inputs, &expected[..real_outputs], &mut Transcript::new(statement.transcript_domain()),
        )
    })?;
    ensure!(valid, "public GKR verification returned false");
    Ok((proof, statement, expected))
}

fn peak_process_rss_kib() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status").ok()?.lines().find_map(|line| {
        line.strip_prefix("VmHWM:")?.trim().strip_suffix(" kB")?.trim_end().parse().ok()
    })
}

fn main() -> Result<()> {
    let case = Case::parse(std::env::args().skip(1))?;
    let start = Instant::now();
    let mut ns = StageNs::default();
    let mut proofs = Vec::with_capacity(case.size);
    let mut statements = Vec::with_capacity(case.size);
    let mut outputs = Vec::with_capacity(case.size);
    let mut fixture = BridgeFixture { variant: "basic".into(), depth: case.depth, seed: case.first_seed };
    for seed in case.first_seed..=case.last_seed {
        fixture.seed = seed;
        let (proof, statement, expected) = prove_fixture(&fixture, &mut ns)
            .with_context(|| format!("basic fixture depth {}, seed {seed}", case.depth))?;
        proofs.push(proof);
        statements.push(statement);
        outputs.push(expected);
    }
    let l1_verified = proofs.len();
    let partitions = timed(&mut ns.exact_partitioned_aggregation, || {
        Pipeline::with_defaults().aggregate_statement_exact_batch_partitioned(proofs, statements, outputs)
    }).context("exact partitioned aggregation failed; no smaller or weaker relation is substituted")?;
    let expected_partitions: Vec<_> = partitions.iter().map(|partition| {
        let proof = &partition.aggregated_proof;
        (proof.metadata.statement_hash, proof.num_proofs_aggregated)
    }).collect();
    let set = timed(&mut ns.materialize_bundle_set, || AggregatedProofBundleSet::from_outputs(&partitions))?;
    drop(partitions);
    let wire = timed(&mut ns.encode_bundle_set, || set.encode())?;
    drop(set);
    let wire_bytes = wire.len();
    let decoded = timed(&mut ns.decode_bundle_set, || AggregatedProofBundleSet::decode(&wire))?;
    drop(wire);

    ensure!(decoded.bundles.len() == expected_partitions.len(), "partition count changed on the wire");
    let verifier = Pipeline::with_defaults();
    let mut partition_sizes = Vec::with_capacity(decoded.bundles.len());
    let mut verified_fixtures = 0usize;
    for (index, (bundle, binding)) in decoded.bundles.into_iter().zip(expected_partitions).enumerate() {
        let output = timed(&mut ns.reconstruct_partition_outputs, || bundle.into_output::<GoldilocksRingNTT>())
            .with_context(|| format!("decode verifier material for partition {index}"))?;
        let proof = &output.aggregated_proof;
        let n = proof.num_proofs_aggregated;
        ensure!((proof.metadata.statement_hash, n) == binding, "partition {index} binding changed on the wire");
        ensure!(n != 0 && n <= case.size - verified_fixtures, "invalid fixture count in partition {index}");
        ensure!(timed(&mut ns.verify_partitions_public, || verifier.verify(&output))
            .with_context(|| format!("public verification for partition {index}"))?,
            "public verification returned false for partition {index}");
        verified_fixtures += n;
        partition_sizes.push(n);
    }
    ensure!(verified_fixtures == case.size && verified_fixtures == l1_verified, "verified batch coverage mismatch");
    let wall_ns = start.elapsed().as_nanos();
    println!("{}", serde_json::json!({
        "scenario": "basic_fixture_gkr_exact_partitioned_goldilocks",
        "profile": "checkout_prototype_not_P128",
        "scope": "local fixtures; GKR and Fold bundles, not FRI, chain finality, fees, signing, or authorization",
        "depth": case.depth, "requested_batch_size": case.size,
        "first_fixture_seed": case.first_seed, "last_fixture_seed_inclusive": case.last_seed,
        "gkr_publicly_verified": l1_verified, "fixtures_in_verified_partitions": verified_fixtures,
        "effective_partitions": partition_sizes.len(), "verified_partition_sizes": partition_sizes,
        "wire_format": "AggregatedProofBundleSet::encode (bincode); L2 bundle set only",
        "wire_bytes": wire_bytes,
        "wire_bytes_per_fixture": { "numerator_bytes": wire_bytes, "denominator_fixtures": verified_fixtures },
        "stage_ns": ns, "wall_ns": wall_ns,
        "peak_process_rss_kib": peak_process_rss_kib(),
        "rss_source": "Linux /proc/self/status VmHWM; process-lifetime peak; null if unavailable"
    }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_bounds_batch_and_seed_before_work() {
        let parse = |depth: &str, size: &str, seed: &str| {
            Case::parse(["--depth", depth, "--batch-size", size, "--seed", seed])
        };
        for depth in ["6", "8"] {
            for size in ["1", "4", "16", "64"] {
                let case = parse(depth, size, "42").unwrap();
                assert_eq!(case.last_seed - case.first_seed + 1, size.parse::<u64>().unwrap());
            }
        }
        let last = u64::MAX.to_string();
        assert_eq!(parse("8", "1", &last).unwrap().last_seed, u64::MAX);
        assert!(parse("8", "4", &last).is_err());
        assert!(parse("7", "1", "0").is_err());
        assert!(parse("6", "2", "0").is_err());
        assert!(Case::parse(["--batch-size", "1", "--seed", "0"]).is_err());
    }

    #[test]
    fn output_filter_requires_zero_residuals_and_only_mle_padding() {
        let zero = FieldElement::zero();
        let mut three = vec![zero; 3];
        fixture_residuals(&mut three, 3).unwrap();
        assert_eq!(three, [zero; 4]);
        for bad_index in [1, 3] {
            let mut bad = three.clone();
            bad[bad_index] = FieldElement::new(1);
            assert!(fixture_residuals(&mut bad, 3).is_err());
        }
        assert!(fixture_residuals(&mut vec![zero; 2], 3).is_err());
        assert!(fixture_residuals(&mut vec![], 0).is_err());
    }
}
