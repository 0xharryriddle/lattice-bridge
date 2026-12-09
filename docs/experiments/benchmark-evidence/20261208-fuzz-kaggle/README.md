# Fuzzing the four decoder targets: 25.5 CPU-hours each, no crash (Kaggle)

The four `cargo-fuzz` targets of the standalone `fuzz/` workspace each received **3 × 30,600 s = 91,800 CPU-seconds, about 25.5 CPU-hours**. This is **three parallel Kaggle sessions of 8.5 h each** with different seeds. It is not one continuous 24-hour process.

| Target |
|---|
| `decode_aggregated_bundle` |
| `parse_bridge_binary_proof` |
| `decode_bridge_submission_bundle` |
| `decode_pq_signed_bridge_submission` |

**Where and how.**

- **Machine:** Kaggle CPU sessions (private kernels `nguyenthaicong/lb-fuzzrun-{1,2,3}`). Each session had an Intel Xeon @ 2.20 GHz with 4 vCPUs, and ran the four targets in parallel, one process each.
- **Build:** `cargo fuzz build -O` (cargo-fuzz 0.13.1, toolchain `nightly-2025-03-06` from `rust-toolchain.toml`), i.e. release with debug assertions. [INFERENCE] AddressSanitizer should also be on, as the cargo-fuzz default (`--sanitizer address`), but the build log does not show the flag.
- **Source:** code commit `7e5418035704e2bf6185b12165a0cb94b2e39b90`. Only build inputs were shipped. All 208 files were checked against their Git blob IDs ([source-manifest.tsv](source-manifest.tsv)) before building. The session script is [fuzz_session.py](fuzz_session.py), identical to `scripts/kaggle/fuzz_session.py` at `7e54180`.
- **Seeds:** libFuzzer seed `1000·s + i` for session *s* and target index *i*, entropic schedule, `-timeout=30`, `-rss_limit_mb=4096`. No seed corpus was supplied.

## Results

| Target | Executions (3 sessions) | exec/s per session | Final cov / ft per session | Union corpus | Crashes, timeouts, OOMs |
|---|---:|---|---|---:|---:|
| `decode_aggregated_bundle` | 166,748,573 | 1,715 / 1,819 / 1,914 | 716/2,697 · 732/2,528 · 734/2,649 | 2,541 | **0** |
| `parse_bridge_binary_proof` | 19,128,598,890 | 183,206 / 232,542 / 209,348 | 40/41 in all three | 15 | **0** |
| `decode_bridge_submission_bundle` | 663,195,311 | 6,728 / 7,591 / 7,352 | 254/453 · 254/453 · 247/446 | 260 | **0** |
| `decode_pq_signed_bridge_submission` | 632,510,801 | 6,132 / 7,356 / 7,180 | 352/588 · 359/595 · 359/595 | 316 | **0** |

All 12 fuzzer processes ran to `-max_total_time` and exited 0. No crash artifacts were written (`crashes: []` in every `stats.json`). Peak RSS was 85–90 MiB, except `parse_bridge_binary_proof` at about 495 MiB.

## Limitations

- **Small inputs only.** No `-max_len` was set, so **libFuzzer generated inputs of at most 4,096 bytes**. Real proofs and bundles are 0.4–17 MB. The fuzzers therefore exercised header, length, tag and early-rejection paths, not decoding of full-size valid structures.
- **Coverage plateau.** `parse_bridge_binary_proof` plateaued at 40 edges in all sessions, so this target saturated early. The added CPU time mostly repeats the same paths.
- **No minimised merge.** The three corpora were **unioned, not minimised**. libFuzzer names files by content hash, so the union is deduplicated. A `-merge=1` minimisation was not run.
- **Not a security review.** No other sanitizer ran, and no structure-aware mutator was used. No external crypto review took place.

## Files

- `session-{1,2,3}/`:
  - `<target>.log`: full libFuzzer output, including `stat::` lines;
  - `stats.json`: parsed results and exact commands;
  - `environment.json`, `session.log` (build log), `session.json` (seed and budget), `kernel-metadata.json`, `kaggle-kernel.log`.
- `corpus-union.tar.gz`: per-target union of the three corpora (deterministic tar). Reuse it as a seed corpus: `fuzz/target/.../<target> corpus/<target>`.
- `SHA256SUMS`.
