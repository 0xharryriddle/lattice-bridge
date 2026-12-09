# Where the Layer-1 verifiers spend their time: sampled CPU profiles with folded stacks

This capture profiles six verifier cases with `perf` (version 7.0.14, `perf_event_paranoid=1` set by the user for this run). Each case ran **one warm-up and ten timed fresh processes** of `perf record -F 4999 --call-graph fp`.

**Build.** A dedicated frame-pointer build of `amb_gkr`, release profile with fat LTO, plus `-C target-cpu=native -C force-frame-pointers=yes` and line tables only. Its SHA-256 is in [machine.json](machine.json).

**Machine.** Pinned to logical CPU 11 with `RAYON_NUM_THREADS=1`, on an i5-11400H. Commit `c0697540acbd981893024322894838532346d4c9` (supplemented with `tgk-amb-d6` and `tgk-amb-d8` at `82f97e11c783890e139cd0f6b1cb0157c0c83b97` using the same prebuilt `amb_gkr` binary); its verifier code equals the commits of the measured captures.

**What counts as "verify".** Samples are counted only when their stack passes through the timed verify call:

| Verifier | Timed call |
|---|---|
| `LB-TGK-2` | `tensor_gkr::verify` |
| `LB-RSG-1` | `rs_gkr::verify` |
| Public GKR | `amb_gkr::verify_gkr`, i.e. statement binding plus `GKRVerifier` |

Circuit construction, fixture parsing and process start-up are outside that call and are reported separately in [components.json](components.json).

**Attribution.** Each sample goes to the first component regex that matches a frame below the verify root, searching outermost frame first ([scripts/run_verifier_profile.py](../../../../scripts/run_verifier_profile.py)). Under fat LTO, `compute_predicates` and `fill_basis` are inlined into `GKRVerifier::verify_transcript_reduction`, so they cannot be separated. Their self time is reported as one "GKR layer loop" component. The tables list every component of at least 0.5% (the full lists are in `components.json`). **Unattributed samples are at most 0.03% in every case**, so the attributed components cover more than 99.9% of the verify call.

## Results (10 runs per case, all accepted)

| Component (% of samples inside the verify call) | `LB-TGK-2`, AMB depth 1 | `LB-TGK-2`, AMB depth 6 | `LB-TGK-2`, AMB depth 8 | Public GKR, AMB depth 1 | `LB-RSG-1`, basic D6 | `LB-RSG-1`, AMB depth 1 |
|---|---:|---:|---:|---:|---:|---:|
| Absorb the circuit into the SHAKE256 transcript (`absorb_circuit`) | **72.6** | **74.9** | **75.2** | — | **49.8** | **52.4** |
| Statement hash of circuit and inputs (`compute_statement_hash`, SHA3-256 over bincode) | — | — | — | **77.8** | — | — |
| GKR layer loop: wiring predicates and per-layer checks (inlined) | 20.9 | 20.4 | 20.4 | 9.9 | 37.1 | 40.7 |
| GKR sumcheck rounds | 2.8 | 1.7 | 1.5 | 10.9 | 1.7 | 2.0 |
| Validate circuit wiring | 2.2 | 1.8 | 1.9 | 0.9 | 1.4 | 1.4 |
| FRI (`research_fri`) | — | — | — | — | 9.3 | 3.0 |
| Tensor opening check | 0.7 | 0.5 | 0.4 | — | — | — |
| Merkle / SHAKE256 (other) | 0.5 | 0.5 | 0.5 | 0.2 | 0.7 | 0.5 |
| All other components | 0.3 | 0.2 | 0.2 | 0.3 | 0.1 | 0.1 |
| **Unattributed** | 0.01 | 0.01 | 0.01 | 0.01 | 0.03 | 0.00 |
| Verify median under `perf` (ms) | 2,375 | 4,061 | 4,596 | 5,093 | 928 | 3,260 |
| Verify median without `perf` (ms; capture) | 2,429 (`20261207`) | 3,687 (`20261208-amb-mpt-depth`) | 4,235 (`20261208-amb-mpt-depth`) | 5,587 (`20261207`) | 848 (`20261208-rs-gkr`) | 2,792 (`20261208-rs-gkr`) |

**Findings.**

- **Hashing the public circuit dominates.** It takes 50–78% of every verifier, and it is Keccak-f[1600] work (`keccak::p1600`) over a circuit encoding that is fixed for the relation. `LB-TGK-2` and `LB-RSG-1` stream the whole circuit into the transcript on every verification.
- **Public GKR hashes the circuit twice.** It hashes circuit and inputs once for statement binding and **again** inside `GKRVerifier::verify_transcript_reduction` (`gkr.rs:1180`). The two call sites take 101,534 and 99,774 samples, about 39% of the verify call each. The earlier timer split (binding 2,175 ms, "verifier" 3,419 ms) therefore understates hashing: the second hash is about 60% of the "verifier" part (≈ 0.386 × 5,587 ms ≈ 2.16 s of 3.42 s).
- **The arithmetic work is small.** All GKR arithmetic (sumcheck rounds plus the predicate loop) is 21–43% of verification. FRI with 147 queries is 3–9%.
- [INFERENCE] **A verifier could pre-compute the digest.** A deployed verifier could pre-compute the circuit digest once per relation, the same way it pins the verifier key, and bind only that digest. On these numbers, that would cut `LB-TGK-2` verification by roughly 3–4× and public GKR by roughly 4–5×. This was **not implemented or measured**, and it changes the transcript grammar.
- **Profiling overhead.** Times under `perf` are within about −10% to +17% of the unprofiled captures. Measurement differences between the runs are possible: the binary has frame pointers, and the captures were recorded on other days.

## Files

- `<case>.folded`: folded stacks of all ten timed runs (`frame;frame;… count`, root first), and `<case>.svg`, the inferno 0.12.8 flame graph of that file.
- `<case>/rNN.folded`: per-run folded stacks.
- `<case>/rNN.json`: the verifier's JSON output (verdict and timer) and the tail of `perf` stderr.
- The raw `perf.data` files were deleted after folding; the folded stacks are the archived record.
- `components.json`: the attribution and per-run verify times.
- `machine.json`, `SHA256SUMS`.

## Command

```sh
# once: sudo sysctl kernel.perf_event_paranoid=1   (afterwards restore the previous value, here 4)
L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
flock $L/build.lock env CARGO_TARGET_DIR=$HOME/.cache/lb-perf-target \
  RUSTFLAGS="-C target-cpu=native -C force-frame-pointers=yes" CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
  cargo build --release --offline --locked -p evm-relation-bench --example amb_gkr
flock -x $L/cpu.lock python3 -B scripts/run_verifier_profile.py docs/experiments/benchmark-evidence/20261208-verifier-profile --runs 10
python3 -B scripts/run_verifier_profile.py docs/experiments/benchmark-evidence/20261208-verifier-profile --runs 10 --analyze   # re-attribute offline
```
