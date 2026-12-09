//! Run explicitly scoped baseline scenarios. Evidence files are never overwritten.
//!
//! Group B (two bare Nightstream reduction workloads at two historical dimensions; not bridge latency):
//! ```text
//! cargo +nightly-2026-05-01 run --locked --release -p baseline-harness --features nightstream \
//!   --bin baseline_compare -- --group-b --repetitions 10 \
//!   --fixtures fixtures/evm-bridge/depth6.json,fixtures/evm-bridge/depth8.json \
//!   --config configs/baselines.toml --out output/group-b-NEW
//! ```
//! For GKR-only repetitions use `--only pi_univ --repetitions 10` instead of `--group-b`.
use anyhow::{bail, ensure, Context, Result};
use baseline_harness::{
    hypernova::HyperNovaRunner,
    keccacheck::KeccacheckRunner,
    latticefold_plus::LatticeFoldPlusRunner,
    metrics::{nightstream_revision, BaselineConfig, BaselineMetrics, BaselineRunner, BaselineStatus},
    neo_superneo::NeoSuperNeoRunner,
    pi_univ::{GkrCheckFailure, PiUnivRunner, GKR_SCENARIO},
    superneo_native::{self, SuperNeoNativeRunner},
    nightstream_dense::{self, NightstreamDenseRunner},
    symphony::SymphonyRunner,
    BridgeFixture,
};
use std::{fs, path::{Path, PathBuf}, process::Command};

fn validate_group_b(fixtures: &[BridgeFixture], repetitions: usize) -> Result<()> {
    ensure!(repetitions >= 10, "Group B requires at least 10 repetitions per scenario and depth");
    ensure!(fixtures.len() == 2 && fixtures.iter().all(|f| f.variant == "basic")
        && [6, 8].iter().all(|d| fixtures.iter().any(|f| f.depth == *d)),
        "Group B requires exactly one basic D6 fixture and one basic D8 fixture");
    Ok(())
}

fn failure_row(fixture: &BridgeFixture, runner: &dyn BaselineRunner, error: &anyhow::Error) -> BaselineMetrics {
    let mut row = BaselineMetrics::new(format!("depth{}", fixture.depth), runner.name(),
        runner.assumption(), BaselineStatus::ExecutionFailed, false, false, format!("{error:#}"));
    row.scenario = match runner.name() {
        "pi_univ" => Some(GKR_SCENARIO.into()),
        "nightstream_sparse_stress" => Some(superneo_native::SCENARIO.into()),
        "nightstream_dense_stress" => Some(nightstream_dense::SCENARIO.into()),
        _ => None,
    };
    if let Some(check) = error.downcast_ref::<GkrCheckFailure>() {
        row.statement_hash_check_ok = Some(check.statement_hash_check_ok);
        row.statement_hash_check_ms = Some(check.statement_hash_check_ms);
        row.gkr_public_verify_ok = check.gkr_public_verify_ok;
    }
    row
}

fn git(args: &[&str]) -> Result<String> {
    let output = Command::new("git").current_dir(env!("CARGO_MANIFEST_DIR")).args(args).output()?;
    ensure!(output.status.success(), "git {args:?} failed recording run provenance");
    Ok(String::from_utf8(output.stdout)?.trim_end().to_owned())
}

fn group_b_summary(rows: &[BaselineMetrics], repetitions: usize, out: impl std::io::Write) -> Result<()> {
    use std::collections::BTreeMap;
    use serde::Serialize;

    fn stats(values: &mut [f64]) -> (f64, f64) {
        values.sort_unstable_by(f64::total_cmp);
        let n = values.len();
        let median = (values[(n - 1) / 2] + values[n / 2]) / 2.0;
        let mean = values.iter().sum::<f64>() / n as f64;
        let variance = values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1) as f64;
        (median, variance.sqrt())
    }
    #[derive(Serialize)]
    struct Summary<'a> {
        fixture_id: &'a str,
        scenario: &'a str,
        nightstream_revision: &'a str,
        samples: usize,
        prove_median_ms: f64,
        prove_sample_sd_ms: f64,
        verify_median_ms: f64,
        verify_sample_sd_ms: f64,
    }
    let revision = nightstream_revision()?;
    let mut groups = BTreeMap::<_, (Vec<f64>, Vec<f64>)>::new();
    for row in rows {
        ensure!(row.status == BaselineStatus::NativeMeasured && row.nightstream_revision.as_deref() == Some(revision),
            "incomplete or different-revision Group B evidence");
        let key = (row.fixture_id.as_str(), row.scenario.as_deref().context("missing Group B scenario")?);
        let (p, v) = groups.entry(key).or_default();
        p.push(row.prover_ms.context("missing prover sample")?);
        v.push(row.verifier_ms.context("missing verifier sample")?);
    }
    ensure!(groups.len() == 4 && groups.values().all(|(p, _)| p.len() == repetitions),
        "Group B summary requires all four complete scenario/depth combinations");
    let mut file = csv::Writer::from_writer(out);
    for ((fixture_id, scenario), (mut p, mut v)) in groups {
        let (prove_median_ms, prove_sample_sd_ms) = stats(&mut p);
        let (verify_median_ms, verify_sample_sd_ms) = stats(&mut v);
        file.serialize(Summary { fixture_id, scenario, nightstream_revision: revision, samples: repetitions,
            prove_median_ms, prove_sample_sd_ms, verify_median_ms, verify_sample_sd_ms })?;
    }
    file.flush()?;
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut fixtures_list = None;
    let mut config_path = None;
    let mut out_dir = None;
    let mut cost_only = false;
    let mut only_baselines = None;
    let mut group_b = false;
    let mut repetitions = None;
    while let Some(flag) = args.next() {
        let mut value = || args.next().with_context(|| format!("missing value for {flag}"));
        match flag.as_str() {
            "--help" | "-h" => {
                println!("baseline_compare --fixtures FILE[,FILE] --config FILE --out NEW_DIRECTORY\n\
                    [--cost-only | --only RUNNER[,RUNNER] | --group-b] [--repetitions N]\n\
                    Group B exclusively runs two Nightstream stress scenarios for basic D6 and D8, with at least 10 samples per scenario/depth. Build with --locked --release --features nightstream.");
                return Ok(());
            }
            "--fixtures" => fixtures_list = Some(value()?),
            "--config" => config_path = Some(value()?),
            "--out" => out_dir = Some(PathBuf::from(value()?)),
            "--only" => only_baselines = Some(value()?),
            "--repetitions" => repetitions = Some(value()?.parse::<usize>()?),
            "--cost-only" | "--skip-native" => cost_only = true,
            "--group-b" => group_b = true,
            _ => bail!("unknown flag: {flag}"),
        }
    }
    let fixtures_list = fixtures_list.context("--fixtures required")?;
    let config_path = config_path.context("--config required")?;
    let out_dir = out_dir.context("--out required")?;
    ensure!(!group_b || (!cost_only && only_baselines.is_none()), "--group-b is an exclusive runner selection");
    let repetitions = repetitions.unwrap_or(if group_b { 10 } else { 1 });
    ensure!(repetitions > 0, "--repetitions must be positive");

    // Verify config exists (even if unused)
    if !PathBuf::from(&config_path).exists() {
        return Err(anyhow::anyhow!("config file not found: {}", config_path));
    }

    // Parse fixtures
    let fixture_paths: Vec<String> = fixtures_list
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    let mut fixtures = Vec::new();
    for path in &fixture_paths {
        let bytes = fs::read(path)?;
        let fixture: BridgeFixture = serde_json::from_slice(&bytes)?;
        fixtures.push(fixture);
    }

    ensure!(!fixtures.is_empty(), "no fixtures selected");
    let mut runners: Vec<Box<dyn BaselineRunner>> = Vec::new();
    if group_b {
        validate_group_b(&fixtures, repetitions)?;
        ensure!(cfg!(feature = "nightstream"), "--group-b requires --features nightstream; no run started");
        nightstream_revision()?;
        runners.push(Box::new(SuperNeoNativeRunner::new()));
        runners.push(Box::new(NightstreamDenseRunner::new()));
    } else {
        if !cost_only {
            runners.push(Box::new(PiUnivRunner::new()));
            runners.push(Box::new(LatticeFoldPlusRunner::new()));
            // Nightstream is a separate, expensive workload; even enabling the feature does not select it.
            if only_baselines.is_some() {
                runners.push(Box::new(SuperNeoNativeRunner::new()));
                runners.push(Box::new(NightstreamDenseRunner::new()));
            }
        }
        runners.push(Box::new(HyperNovaRunner::new()));
        runners.push(Box::new(NeoSuperNeoRunner::new()));
        runners.push(Box::new(SymphonyRunner::new()));
        runners.push(Box::new(KeccacheckRunner::new()));
        if let Some(only) = only_baselines.as_deref() {
            let wanted: Vec<_> = only.split(',').map(str::trim).collect();
            for name in &wanted {
                ensure!(runners.iter().any(|r| r.name() == *name), "unknown or excluded runner: {name}");
            }
            runners.retain(|r| wanted.contains(&r.name()));
        }
    }

    fs::create_dir_all(&out_dir)?;
    for name in ["baseline_comparison.csv", "baseline_comparison.json", "baseline_notes.md", "unavailable_baselines.md", "group_b_summary.csv"] {
        ensure!(!out_dir.join(name).exists(), "existing evidence in {}; use a fresh --out", out_dir.display());
    }
    let head = git(&["rev-parse", "HEAD"])?;
    let status = git(&["status", "--short", "--untracked-files=normal"])?;
    let metadata = serde_json::json!({
        "workspace_head_at_run": head, "workspace_status_at_run": status,
        "group_b": group_b, "nightstream_feature": cfg!(feature = "nightstream"),
        "debug_assertions": cfg!(debug_assertions), "arch": std::env::consts::ARCH,
        "os": std::env::consts::OS, "fixture_paths": fixture_paths, "fixtures": fixtures,
        "repetitions_per_fixture_and_runner": repetitions,
        "runners": runners.iter().map(|r| r.name()).collect::<Vec<_>>(),
        "nightstream_revision": if group_b { Some(nightstream_revision()?) } else { None },
    });
    serde_json::to_writer_pretty(fs::File::create_new(out_dir.join("run.meta.json"))?, &metadata)?;
    let csv_path = out_dir.join("baseline_comparison.csv");
    let mut csv = csv::Writer::from_writer(fs::File::create_new(&csv_path)?);
    let config = BaselineConfig::default();

    let mut all_metrics = Vec::new();
    let mut failed = false;
    'samples: for repetition in 1..=repetitions {
        for fixture in &fixtures {
            for runner in &runners {
                let mut row = match runner.run(fixture, &config) {
                    Ok(row) => row,
                    Err(error) => failure_row(fixture, &**runner, &error),
                };
                row.repetition = Some(repetition);
                if group_b && row.nightstream_revision.is_none() {
                    row.nightstream_revision = Some(nightstream_revision()?.into());
                }
                failed = matches!(row.status, BaselineStatus::ExecutionFailed | BaselineStatus::NotAvailable);
                eprintln!("{} / {} / repetition {}: {:?}{}", row.fixture_id, row.baseline, repetition,
                    row.status, if failed { format!(": {}", row.notes) } else { String::new() });
                csv.serialize(&row)?;
                csv.flush()?;
                all_metrics.push(row);
                if failed { break 'samples; }
            }
        }
    }

    // Write JSON
    let json_path = out_dir.join("baseline_comparison.json");
    serde_json::to_writer_pretty(fs::File::create_new(&json_path)?, &all_metrics)?;

    // Write notes
    let notes_path = out_dir.join("baseline_notes.md");
    write_notes(&all_metrics, &notes_path)?;

    // Write unavailable_baselines.md (empty unless we skipped any)
    let unavail_path = out_dir.join("unavailable_baselines.md");
    write_unavailable(&all_metrics, &unavail_path, cost_only)?;

    ensure!(!failed, "run stopped; diagnostic row persisted in {} and {} (no fallback)", csv_path.display(), json_path.display());
    if group_b {
        group_b_summary(&all_metrics, repetitions, fs::File::create_new(out_dir.join("group_b_summary.csv"))?)?;
    }
    println!("Baseline comparison written to {}", out_dir.display());

    Ok(())
}


fn write_notes(metrics: &[BaselineMetrics], path: &Path) -> Result<()> {
    let mut md = String::new();
    md.push_str("# Baseline Comparison Notes\n\n");
    md.push_str(
        "This document summarizes the baseline comparison rows produced by `baseline_compare`.\n\n",
    );

    // Group by baseline
    let mut by_baseline: std::collections::BTreeMap<&str, Vec<&BaselineMetrics>> =
        std::collections::BTreeMap::new();
    for m in metrics {
        by_baseline.entry(&m.baseline).or_default().push(m);
    }

    for (baseline, rows) in by_baseline {
        md.push_str(&format!("## {}\n\n", baseline));
        for row in rows {
            md.push_str(&format!("- **Fixture:** {} (sample {})  \n", row.fixture_id, row.repetition.unwrap_or(1)));
            if let Some(scenario) = &row.scenario {
                md.push_str(&format!("  - Scenario: {scenario}  \n"));
            }
            md.push_str(&format!("  - Assumption: {:?}  \n", row.assumption));
            md.push_str(&format!("  - Status: {:?}  \n", row.status));
            md.push_str(&format!(
                "  - Implemented natively: {}  \n",
                row.implemented_native
            ));
            if let Some(ms) = row.prover_ms {
                md.push_str(&format!("  - Prover time: {:.1} ms  \n", ms));
            }
            if let Some(ms) = row.verifier_ms {
                md.push_str(&format!("  - Verifier time ({:?}): {:.3} ms  \n", row.status, ms));
            }
            if let Some(bytes) = row.proof_bytes {
                md.push_str(&format!("  - Proof bytes ({:?}, {}): {}  \n", row.status, row.proof_encoding.as_deref().unwrap_or("projection"), bytes));
            }
            if let (Some(ok), Some(ms)) = (row.statement_hash_check_ok, row.statement_hash_check_ms) {
                md.push_str(&format!("  - Statement binding: {ok} ({ms:.3} ms); public GKR result: {:?}  \n", row.gkr_public_verify_ok));
            }
            if let Some(bytes) = row.proof_json_pretty_bytes {
                md.push_str(&format!("  - Pretty JSON presentation: {bytes} bytes; ABI calldata not measured  \n"));
            }
            if let Some(cnt) = row.constraint_count {
                md.push_str(&format!("  - Constraint count: {}  \n", cnt));
            }
            if !row.notes.is_empty() {
                md.push_str(&format!("  - Notes: {}  \n", row.notes));
            }
            md.push_str("\n");
        }
    }

    md.push_str("## Unavailable Baselines\n\n");
    let unavailable: Vec<_> = metrics
        .iter()
        .filter(|m| matches!(m.status, BaselineStatus::ExecutionFailed | BaselineStatus::NotAvailable))
        .collect();
    if unavailable.is_empty() {
        md.push_str("All executed baselines are represented. No executed baseline failed.\n");
    } else {
        for row in unavailable {
            md.push_str(&format!(
                "- {} / {}: {}\n",
                row.fixture_id, row.baseline, row.notes
            ));
        }
    }

    fs::write(path, md)?;
    Ok(())
}

fn write_unavailable(metrics: &[BaselineMetrics], path: &Path, cost_only: bool) -> Result<()> {
    let mut md = String::new();
    md.push_str("# Unavailable Baselines\n\n");
    if cost_only {
        md.push_str("Run mode: `--cost-only`; no native runners selected.\n\n");
    }
    let unavailable: Vec<_> = metrics
        .iter()
        .filter(|m| matches!(m.status, BaselineStatus::ExecutionFailed | BaselineStatus::NotAvailable))
        .collect();
    if unavailable.is_empty() {
        md.push_str("No executed baseline failed. Cost-model rows remain explicitly marked `PaperCostModel` in the CSV and are not native measurements.\n");
    } else {
        for row in unavailable {
            md.push_str(&format!(
                "- **{} / {}**: {}\n",
                row.fixture_id, row.baseline, row.notes
            ));
        }
    }
    fs::write(path, md)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_b_rejects_duplicate_depth_and_insufficient_repetitions() {
        let fixture = |depth| BridgeFixture { variant: "basic".into(), seed: 42, depth };
        assert!(validate_group_b(&[fixture(6), fixture(6)], 10).is_err());
        assert!(validate_group_b(&[fixture(6), fixture(8)], 9).is_err());
        assert!(validate_group_b(&[fixture(8), fixture(6)], 10).is_ok());
    }

    #[test]
    fn rejected_verification_has_no_success_measurements() {
        let error = GkrCheckFailure { statement_hash_check_ok: true, statement_hash_check_ms: 1.25,
            gkr_public_verify_ok: Some(false), reason: "proof rejected".into() };
        let fixture = BridgeFixture { variant: "basic".into(), seed: 42, depth: 6 };
        let row = failure_row(&fixture, &PiUnivRunner::new(), &error.into());
        assert_eq!(row.status, BaselineStatus::ExecutionFailed);
        assert_eq!(row.statement_hash_check_ms, Some(1.25));
        assert_eq!(row.gkr_public_verify_ok, Some(false));
        assert!(row.prover_ms.is_none() && row.verifier_ms.is_none() && row.proof_bytes.is_none());
    }
}

#[cfg(test)]
#[test]
fn group_b_summarizes_each_depth_and_workload_separately() {
    let mut rows = Vec::new();
    let revision = nightstream_revision().unwrap();
    for depth in [6, 8] {
        for (scenario, base) in [(superneo_native::SCENARIO, 100.0), (nightstream_dense::SCENARIO, 1.0)] {
            for i in 0..10 {
                let mut row = BaselineMetrics::new(format!("depth{depth}"), scenario,
                    baseline_harness::BaselineAssumption::PostQuantumLattice, BaselineStatus::NativeMeasured, true, false, "");
                row.scenario = Some(scenario.into());
                row.nightstream_revision = Some(revision.into());
                row.prover_ms = Some(base + depth as f64 + if i == 0 { 10.0 } else { 0.0 });
                row.verifier_ms = Some(2.0);
                rows.push(row);
            }
        }
    }
    let mut bytes = Vec::new();
    group_b_summary(&rows, 10, &mut bytes).unwrap();
    let records: Vec<std::collections::HashMap<String, String>> = csv::Reader::from_reader(bytes.as_slice())
        .deserialize().collect::<Result<_, _>>().unwrap();
    assert_eq!(records.len(), 4);
    let capped = records.iter().find(|r| r["fixture_id"] == "depth8" && r["scenario"] == nightstream_dense::SCENARIO).unwrap();
    assert_eq!(capped["samples"], "10");
    assert_eq!(capped["prove_median_ms"].parse::<f64>().unwrap(), 9.0);
    assert!((capped["prove_sample_sd_ms"].parse::<f64>().unwrap() - 10.0f64.sqrt()).abs() < 1e-12);
}
