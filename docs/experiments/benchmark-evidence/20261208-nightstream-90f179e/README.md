# Nightstream `90f179e`: the two Group-B workloads, ten fresh processes and ten in-process repetitions (Kaggle)

These are the two Nightstream workloads of the manuscript's Group B, rerun at the Nightstream revision that `Cargo.lock` pins: `90f179e5609a0207c1c3c2be6f4b5a3557d4cf46`.

- `nightstream_sparse_stress`: empty sparse CCS, 391,627 / 391,629 historical rows.
- `nightstream_dense_stress`: dense zero R1CS, 4,000 rows.

Both are **bare reductions with no opening**, run on synthetic or empty relations. Neither is SuperNeo or Symphony on the bridge relation, nor a bridge proof. The archived comparator row (924 / 208 ms) has no recorded Nightstream revision; it was removed from `README.md` in `3c1c067`.

**Where and how.** The run used a **Kaggle CPU session** (kernel `nguyenthaicong/lb-nightstream`, private) on an Intel Xeon @ 2.20 GHz with 4 vCPUs, 32,098 MiB RAM and no swap. `RAYON_NUM_THREADS=1`. The timings come from that machine; they are not comparable with the i5-11400H captures.

- **Source.** Code commit `7e5418035704e2bf6185b12165a0cb94b2e39b90`. Only its build inputs were shipped (`Cargo.*`, `rust-toolchain.toml`, `build.rs`, `.cargo`, `crates`, `src`, `examples`, `fuzz`, `fixtures`, `configs`). Every one of the 208 files was checked against its Git blob ID in [source-manifest.tsv](source-manifest.tsv) before building; any mismatch would have aborted the session.
- **Nightstream source.** Upstream GitHub now serves the Nightstream repository with SHA-256 objects, and cargo could no longer fetch the SHA-1 commit `90f179e`: libgit2 reported "unknown remote object format 'sha256'", and the git CLI "mismatched algorithms". The session therefore cloned a git bundle of exactly that commit, taken from the local cargo git database, and redirected the URL with `url.insteadOf`. The bundle's SHA-256 is in [inputs.sha256](inputs.sha256) and in `runs.json`. Its content was not re-checked against upstream.
- **Toolchain.** `nightly-2026-05-01`, rustc 1.97.0-nightly (f53b654a8, 2026-04-30). The release build took 181 s.
- **Protocol.**
  1. One warm-up and ten timed **fresh processes**. Each process ran `baseline_compare --only nightstream_sparse_stress,nightstream_dense_stress --repetitions 1` on the D6 and D8 basic fixtures.
  2. Then one standard `--group-b --repetitions 10` process, which does ten in-process repetitions.
  3. Every row is `NativeMeasured`, and every process exited 0.

## Results

**Ten fresh processes** (from [fresh-samples.csv](fresh-samples.csv) and [summary.json](summary.json)):

| Workload | Fixture | Rows | Prove median (ms) | sd | Verify median (ms) | sd | Proof bytes (bincode) |
|---|---|---:|---:|---:|---:|---:|---:|
| sparse stress | D6 | 391,627 | 2,361.1 | 69.5 | 429.3 | 16.4 | 6,191 |
| sparse stress | D8 | 391,629 | 2,419.6 | 92.1 | 407.2 | 25.3 | 6,191 |
| dense stress | D6 | 4,000 | 17.5 | 23.1 | 4.0 | 0.4 | 4,511 |
| dense stress | D8 | 4,000 | 16.9 | 2.1 | 3.9 | 22.3 | 4,511 |

**One process, ten in-process repetitions** (`group-b/group_b_summary.csv`):

| Workload | Fixture | Prove median (ms) | sd | Verify median (ms) | sd |
|---|---|---:|---:|---:|---:|
| sparse stress | D6 | 2,284.6 | 43.6 | 403.7 | 11.6 |
| sparse stress | D8 | 2,273.6 | 75.1 | 398.4 | 20.9 |
| dense stress | D6 | 12.3 | 9.0 | 3.8 | 0.2 |
| dense stress | D8 | 12.5 | 1.7 | 3.9 | 0.3 |

**Peak RSS** was 4.58 GiB per process (`max_rss_kib` 4,797,0xx in `runs.json`), dominated by the Ajtai setup. Each fresh process took about 250–275 s of wall time, mostly setup.

**Single-sample outliers.** The large standard deviations of the dense workload come from one slow sample each: one D6 prove and one D8 verify. All samples are in `fresh-samples.csv`.

## Files

- `runs.json`: per-process exit codes, wall time, CPU time and RSS; toolchain; verified file count; snapshot tree; bundle hash.
- `session.log`: build and run log.
- `kaggle-kernel.log`: the Kaggle kernel log.
- `fresh/<run>/`: the full `baseline_compare` output of each fresh process.
- `group-b/`: the output of the ten-repetition process.
- `kernel-metadata.json`: the kernel definition. The session script that ran is [nightstream_session.py](nightstream_session.py), identical to `scripts/kaggle/nightstream_session.py` at `613c8f0`. It differs from the code commit `7e54180` only by the git-CLI fetch flag and the bundle redirect; neither touches the measured code.
- `SHA256SUMS`

`workspace_head_at_run` in `run.meta.json` is the commit of the local snapshot repository made from the verified subset on Kaggle. It is not a repository commit.
