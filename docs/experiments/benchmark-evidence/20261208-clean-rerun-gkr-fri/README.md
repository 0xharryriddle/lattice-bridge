# Clean-commit rerun of the two captures measured with `runner-source.patch`

Two revision captures used in the manuscript were measured from a **working tree**: commit `95b53d7` plus an uncommitted overlay, archived as `runner-source.patch`.

- [`20261204T173502Z-fgcs-closure/gkr/fips202`](../20261204T173502Z-fgcs-closure/README.md): public GKR on the revised seed-42 D6/D8 fixtures. Manuscript Table `tab:gkr-revision`, `main.tex` lines 706–708.
- [`20261204T165635Z-fri-q-sweep`](../20261204T165635Z-fri-q-sweep/README.md): the standalone binary FRI verifier at Q = 24, 96, 128, 147 and 160.

This capture reruns both on **clean commit `b3419f8fe5fba90c34862143f09f6f5f59f98ac4`** with no overlay. The driver refuses to run on a dirty tree. The overlay's code had since been committed, so the binaries come from committed source.

**Setup.** Same machine as the originals (i5-11400H), pinned to logical CPU 11, `RAYON_NUM_THREADS=1`, inside `systemd-run --user --scope -p MemoryMax=6G -p MemorySwapMax=0`. Release build with fat LTO and `target-cpu=native`, rustc 1.87.0-nightly (2025-03-05).

**Protocol.**

- **GKR:** one warm-up pair, then ten fresh `bridge_relation_full --depths D --seed 42` processes per depth. D6 and D8 alternate, and the order is reversed on alternate blocks, as in the original.
- **FRI:** one `research_fri_q_sweep 10` process, with its own warm-up and its rotated Q order.

## Public GKR (n = 10 per depth, all accepted by statement binding and the public verifier)

| Depth | Quantity | Patched tree, 2026-12-04 (manuscript) | **Clean commit, this capture** | sd | Change |
|---|---|---:|---:|---:|---:|
| 6 | GKR generation (ms) | 963.17 | **875.19** | 11.89 | −9.1% |
| 6 | Public GKR verification (ms) | 867.82 | **802.14** | 13.43 | −7.6% |
| 6 | Statement-binding check (ms) | 565.27 | **521.85** | 8.11 | −7.7% |
| 6 | Proof bundle, bincode (B) | 392,317 | 392,317 | 0 | 0 |
| 8 | GKR generation (ms) | 1,452.16 | **1,226.56** | 23.08 | −15.5% |
| 8 | Public GKR verification (ms) | 1,066.38 | **967.37** | 17.72 | −9.3% |
| 8 | Statement-binding check (ms) | 712.23 | **645.76** | 12.37 | −9.3% |
| 8 | Proof bundle, bincode (B) | 406,285 | 406,285 | 0 | 0 |

**Proofs.** The proofs are **byte-identical** to the patched-tree proofs. All 11 runs per depth produced the same proof, SHA3-256 `f159cb3a6a248a9a2f7b9da39a5f861f0b0bd57fb9f5c4f1523554c68fdf0545` at D6 and `dcf1f2497f22c748cd0a484569df2f212bcbd2b2bd204bce3a06d957eff9a850` at D8 (`gkr/*/depth*-basic/proof.bundle.bin.sha3-256`). These equal the `binary_proof_sha3_256` column of the original `samples.csv`.

**Timing.** The clean build is 7.6–15.5% faster on every timer. The overlay did not change the computation, so the difference is runtime variation between days and builds. [INFERENCE] Frequency and thermal state were not controlled on either day.

**Other quantities.** Build time and peak RSS (333 / 434 MiB) are in [summary.json](summary.json).

## Standalone FRI verifier (10 samples per Q)

| Q | Patched tree: verify median (µs) | **Clean commit (µs)** | Change | Encoded bytes (both) | Same proof |
|---:|---:|---:|---:|---:|---|
| 24 | 2,022.2 | **1,843.6** | −8.8% | 62,633 | yes |
| 96 | 8,003.3 | **7,201.5** | −10.0% | 247,529 | yes |
| 128 | 10,650.5 | **9,635.7** | −9.5% | 329,705 | yes |
| 147 | 12,407.6 | **11,008.5** | −11.3% | 378,497 | yes |
| 160 | 13,229.4 | **11,992.7** | −9.3% | 411,881 | yes |

The proof frames have the same SHA3-256 for every Q. The full summary is in [fri/summary.txt](fri/summary.txt), produced by `scripts/summarize_research_fri_sweep.py`. The raw CSV is `fri/stdout.csv`.

## Consequence for the manuscript

The patched-tree numbers are reproduced on a clean commit with **identical proofs** and **7.6–15.5% lower** times. No verdict, size or ordering changes:

- D8 is still slower than D6.
- Verification is still faster than generation.
- FRI time still grows about linearly in Q.

Replacing the manuscript values (lines 706–708 and the FRI sentence at line 859) with the clean-commit values is an editorial decision and has **not** been made here. `scripts/check_revision_numbers.py` still checks the archived patched-tree captures.

## Files

- **GKR:**
  - `gkr/samples.csv`: all runs, warm-up included.
  - `gkr/<run>-d<D>/`: the `bridge_relation_full` outputs. Proof binaries and GKR exports are kept for `r01` only; the other runs keep their `.sha3-256`.
  - `gkr/<run>-d<D>.stderr`: GNU `time -v` output.
- **FRI:** `fri/stdout.csv`, `fri/stderr.log` and `fri/summary.txt`.
- `machine.json`, `summary.json`, `SHA256SUMS`.

## Command

```sh
L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
flock -x $L/cpu.lock python3 -B scripts/run_clean_revision_rerun.py docs/experiments/benchmark-evidence/20261208-clean-rerun-gkr-fri
```
