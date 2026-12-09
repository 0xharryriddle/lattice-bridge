# Independent reproduction runbook

This runbook is for an evaluator **outside the LatticeBridge team**. It reruns the benchmark measurements on your own machine and records what you observe. You do not need to trust our numbers: every capture listed below has raw samples, a `SHA256SUMS` file and the exact command that produced it.

Nobody outside the team has run this runbook yet. Until someone does, the paper must not claim independent reproduction.

## 0. What you need

| Item | Requirement |
|---|---|
| OS | Linux x86-64 with `taskset`, `systemd-run --user` (cgroup v2), GNU `time` at `/usr/bin/time` |
| CPU / RAM | 12 logical CPUs as 6 SMT cores where CPU *i* and *i*+6 are siblings (check `lscpu -e=CPU,CORE`). The drivers pin single-thread runs to CPU 11 and the load server/generator to disjoint cores 2–5 / 0–1; edit `SERVER_CPUS`, `GEN_CPUS` and `--cpu` for another layout. 16 GB RAM (AMB depth-8 proving peaks at 2.6 GB, the server at 1.1 GB, Nightstream at 4.6 GB). |
| Disk | 30 GB free for `target/` and captures |
| Toolchain | `rustup` installed. The repository pins `nightly-2025-03-06` in `rust-toolchain.toml`; the Nightstream baseline uses `nightly-2026-05-01` |
| Python | 3.10 or newer, standard library only |
| Network | needed once, for `cargo fetch` (git dependencies `latticefold`, `stark-rings`, Nightstream `90f179e`) |

Do not run other heavy work during a measurement. Report the CPU model, the kernel and whether frequency scaling or turbo was fixed.

## 1. Get the exact source

```sh
git clone https://github.com/0xharryriddle/lattice-bridge && cd lattice-bridge
git rev-parse HEAD            # record this hash in your report
cargo fetch --locked
```

The drivers refuse to measure when `crates/`, `src/`, `Cargo.toml`, `Cargo.lock` or the driver script has uncommitted changes.

## 2. Check the published artefacts without proving

Do this in every capture directory listed in section 3:

```sh
(cd docs/experiments/benchmark-evidence/<capture> && sha256sum -c SHA256SUMS)
```

To re-verify the saved proofs of the full AMB circuit (`20261207-amb-full-gkr/fixed/proofs/r01.*`):

```sh
cargo build --release --offline --locked -p evm-relation-bench --example amb_gkr
B=target/release/examples/amb_gkr
D=docs/experiments/benchmark-evidence/20261207-amb-full-gkr/fixed
$B verify-tgk $D/fixture.json $D/proofs/r01.tgk
$B verify-gkr $D/fixture.json $D/proofs/r01.gkr
```

Each verify command prints one JSON line. Expect `"accepted": true`.

## 3. Rerun the measurements

Choose a fresh output directory for each run, for example `repro/<name>`. Never overwrite the published captures. Each driver performs one warm-up and then ten timed fresh processes, and it writes `machine.json`, raw samples, `summary.json` and `SHA256SUMS`.

| # | Experiment | Command | Published capture | Approx. time |
|---|---|---|---|---|
| 1 | Full public AMB circuit, LB-TGK-2 and public GKR, four negative tests | `python3 -B scripts/run_amb_gkr_evidence.py repro/amb fixed` | `20261207-amb-full-gkr` | 15 min |
| 2 | AMB with MPT depth 6 and 8 | `python3 -B scripts/run_amb_gkr_evidence.py repro/amb-depth d6 d8 --mem-max 7G` | `20261208-amb-mpt-depth` | 90 min |
| 3 | Layer 1 near P128 (`LB-RSG-1`: RS rate 1/16, DEEP, 147 FRI queries, SHAKE256, Fp2 GKR challenges) | `python3 -B scripts/run_amb_gkr_evidence.py repro/rsg fixtures/evm-bridge/depth6.json fixtures/evm-bridge/depth8.json fixed d6 d8 --ops prove-rsg,verify-rsg --mem-max 7G` | `20261208-rs-gkr-layer1` | 60 min |
| 5 | Admission: six workloads, CSV per request joined by request ID | `python3 -B scripts/run_verify_load_evidence.py admission repro/admission` | `20261208-admission-tgk` | 20 min |
| 6 | Load sweep: 1/4/16 connections × 2–256 req/s | `python3 -B scripts/run_verify_load_evidence.py sweep repro/sweep` | `20261208-load-sweep-tgk` | 60 min |
| 8 | Strict Layer-2 fold, batch 64 | `python3 -B scripts/run_fold_batch_evidence.py repro/fold-b64 --batch 64` | `20261208-strict-fold-b64` | 15 min |
| 4 | Verifier CPU profile (needs `kernel.perf_event_paranoid<=1`) | see `scripts/run_verifier_profile.py` docstring | `20261208-verifier-profile` | 20 min |

The load drivers (5, 6) pin the server to cores 2–5 and the generator to cores 0–1, with no shared physical core. Both are local-only: the server binds `127.0.0.1` and the generator refuses non-loopback URLs.

**Nightstream (7)** needs the `nightly-2026-05-01` toolchain and about 4.6 GiB for the Ajtai setup. Upstream Nightstream now serves SHA-256 git objects, so cargo cannot fetch the pinned SHA-1 commit `90f179e` from GitHub. Ask us for the git bundle used in `20261208-nightstream-90f179e` (SHA-256 in its `inputs.sha256`), clone it bare to `/tmp/nightstream.git`, and run `git config --global url.file:///tmp/nightstream.git.insteadOf https://github.com/LFDT-Nightstream/Nightstream.git` before building:

```sh
rustup toolchain install nightly-2026-05-01 --profile minimal
cargo +nightly-2026-05-01 build --locked --release -p baseline-harness --features nightstream --bin baseline_compare
target/release/baseline_compare --group-b --repetitions 10 \
  --fixtures fixtures/evm-bridge/depth6.json,fixtures/evm-bridge/depth8.json \
  --config configs/baselines.toml --out repro/nightstream
```

**Fuzzing (9)** uses the standalone `fuzz/` workspace with its own lock file:

```sh
cargo install cargo-fuzz --version 0.13.1 --locked
cargo fuzz build -O --fuzz-dir fuzz
for t in decode_aggregated_bundle parse_bridge_binary_proof decode_bridge_submission_bundle decode_pq_signed_bridge_submission; do
  mkdir -p repro/fuzz/$t
  fuzz/target/x86_64-unknown-linux-gnu/release/$t repro/fuzz/$t -max_total_time=3600 -print_final_stats=1 &
done; wait
```

## 4. What counts as reproduced

| Quantity | Reproduced if |
|---|---|
| Accept / reject verdicts, negative tests, `executed = 0` for bad admission workloads | identical |
| Gate counts, layers, Keccak-f counts, proof and frame bytes | identical (they are deterministic) |
| Proof SHA-256 for the same fixture | identical for deterministic provers (`LB-TGK-2`, public GKR, `LB-RSG-1`) |
| Median times | same order of magnitude; report the ratio to ours, and also report your CPU |
| Fuzzing | no crash; report executions and coverage |

## 5. Report

Please send back:

1. the `git rev-parse HEAD` output;
2. `lscpu`, `free -m`, `uname -a` and `rustc -vV`;
3. every `repro/*` directory, including `SHA256SUMS`;
4. any command that failed, with its full log;
5. your name and affiliation, and a statement that you are not part of the LatticeBridge team.

We will archive your report unchanged under `docs/experiments/independent-reproduction/<date>-<name>/`.
