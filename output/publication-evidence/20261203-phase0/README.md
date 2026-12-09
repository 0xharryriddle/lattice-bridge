# Phase 0 — provenance of the measured numbers (FGCS-D-26-02703 revision)

Date: 2026-12-03. Machine: i5-11400H, 12 threads, 16 GB, Linux x86_64.
Toolchain: nightly-2025-03-06 (repo pin). Release profile (opt 3, fat LTO, 1 CGU).
Scope: `docs/paper/todo.txt` items P0.1, P0.2, P0.3, P1.7.

## What is actually measured

The pi_univ runner (`crates/baseline-harness/src/pi_univ.rs`) and
`bridge_relation_full` time exactly two things:

| Paper label | Code that runs | What it is |
|---|---|---|
| "Prover" | `GKRProver::prove` | GKR layer sumchecks; ends at input-MLE evaluation (`gkr.rs:161`). No polynomial commitment, no FRI, no lattice folding. |
| "Verifier" | `GKRProofBundle::verify_statement` | bincode-serialise `(circuit, inputs)`, SHA3-256, compare to stored hash, compare domain string (`proof_format.rs:80-100`). **No GKR verification.** |
| "Proof size" 2,594,1xx B (= 2.47 MiB) | `serde_json::to_string_pretty(bundle).len()` | Pretty-printed JSON. bincode encoding of the same bundle: 377,397 B. |

`LDT_REPEAT_NUM` (Q) is used only by `devirgo/src/poly_commit.rs`, which neither
runner calls. The Q=33→52 re-bench (`../20260822-fri52-rebench/`) therefore
measured no FRI work.

The public verifier `GKRVerifier::verify_with_output_values` **rejects the
bridge circuit** at every commit tested:
`Verification failed: invalid gate type Dummy in non-input layer 1`.

## Results (30 timed iterations per cell = 3 interleaved processes × 10, after 1 warm-up each)

| Commit | Depth | Prover median [sd] ms | min–max | "Verifier" (hash check) median [sd] ms | Peak RSS |
|---|---|---|---|---|---|
| 9628255 (source of paper D6 130/38) | 6 | 200.1 [14.6] | 188–238 | 48.7 [4.2] | 387 MiB |
| 9628255 | 8 | panics: `index out of bounds: len 8192, index 8194` | | | |
| fc09bc3 (source of paper D8 1811/1269) | 6 | 199.5 [26.1] | 166–252 | 49.0 [5.4] | 387 MiB |
| fc09bc3 | 8 | 201.5 [15.9] | 172–248 | 50.7 [3.5] | 387 MiB |
| HEAD 95b53d7 | 6 | 215.3 [25.6] | 182–302 | 51.6 [3.8] | 387 MiB |
| HEAD 95b53d7 | 8 | 192.0 [15.2] | 179–234 | 47.2 [4.5] | 387 MiB |

fc09bc3 rebuilt with `debug-assertions=true` (`runs_debug_assertions/`):
D6 164–186 ms, D8 161–209 ms. Debug assertions do not explain 1811 ms.

### P0.2 — origin of the manuscript numbers
- D6 130 ms / 38 ms: single sample, commit 9628255 (2026-05-17 09:59),
  written into `output/baseline-comparison/baseline_comparison.csv`.
- D8 1811 ms / 1269 ms: single sample, commit fc09bc3 (19 min later), same CSV.
- No 10-run log exists for either. The "median of 10 runs" label in Table 6
  is not supported. Neither value reproduces at its own commit (above).

### P0.3 — depth-8 slowdown
D6 and D8 circuits differ in gate count only in layer 0 (+64 input wires) and
layer 1 (+128 gates); layers 2–218 have identical gate counts. The 13.9× / 33.4× growth is not a
property of the code; it is a one-off measurement artifact whose cause is not
recoverable from the archived data. The "wire-remap explains 49.7 %" narrative
has no trace behind it.

### P0.1 — gate count and Keccak (both depths, all commits)

| Sub-circuit | Input wires D6 / D8 | Gates D6 / D8 | Layers |
|---|---|---|---|
| RLP | 1 / 1 | 4 / 4 | 3 |
| MPT | 224 / 288 | 705 / 897 | 4 |
| Keccak | 2,176 | 391,552 | 219 |
| Finality | 41 | 124 | 3 |
| Merged | 2,442 / 2,506 | **392,385 / 392,577** | 219 |

Non-input gate types (D6): Relay 232,996 (59.4 %), Xor 116,320, Naab 38,666,
Dummy 1,600, Add 266, Not 92, Sum 3. No Mul gates.

- In-circuit Keccak-f: **one 24-round gadget** (1 permutation). The Keccak
  sub-circuit has 219 = 3 + 24 × 9 layers (input, relay, absorb, then 9 layers
  per round; `keccak/circuit.rs:171` is a single `for round in 0..24`). The
  input layer allocates 2,176 bits = 2 × 1,088-bit blocks (the fixture pads a
  message of at most 64 bytes and `keccak256_circuit` pads again), but the absorb layer
  (`circuit.rs:155`) XORs only the first 1,088 bits; the second block is never
  absorbed. The hashed message is random and unrelated to any MPT node;
  `KeccakWitness.hash_bits` is not used. **Keccak permutations over MPT nodes: 0**
  (the MPT sub-circuit has 4 layers). Re-checked with the corrected probe:
  `runs_structure/head_d{6,8}.json`.
  *(Correction 2026-12-03: an earlier version of this README said
  "2 permutations"; that was 2,176/1,088 = input blocks allocated.)*
- MPT: `random_mpt_proof` emits `depth` **empty** nodes (`fixture/mod.rs:141`).
  Node hashes are computed natively outside the circuit and enter as inputs;
  the circuit XORs the last hash with the root (`ir/mod.rs:289-325`). Depth only
  changes the input count.
- RLP and finality sub-circuits carry 1 and 41 input wires.
- `collect_public_inputs` supplies 1,162 values for a 2,442/2,506-wire input
  layer; missing wires are zero-filled (`circuit.rs:348-352`) and the
  concatenation order differs from the circuit's segment order.
- Conclusion: the paper's "48 Keccak permutations, 155,136 multiplications
  each, full witness-complete relation" is not what the circuit contains.

### P1.7 — P-proto as declared vs. as exercised

| Paper P-proto (Table 3) | Code actually exercised by the benchmark |
|---|---|
| Challenge field F_p2 | F_p2 (`FieldElement` real+imag) — matches |
| Poseidon sponge width 3 | Poseidon width 3 at fc09bc3; HEAD derives α,β via Poseidon → SHA3-512 → parallel SHAKE256 expansion (`hash.rs` `fs_step_expand`, commits 6ceeee1, dc2e2fe) — the pattern R1.2 withdraws |
| 256-bit digests | statement hash SHA3-256 — matches |
| FRI rate 1/16, arity 4, Q=24 | `fri_poseidon` module only; **not run** by the benchmark |
| Lattice modulus 2^61−1, schoolbook | **not run** (Layer 2 is a JSON export stub) |

## Reproduce

To reconstruct the published summary **without running a prover**, from the repository root:

    python3 output/publication-evidence/20261203-phase0/summarize.py --output /tmp/phase0-summary.json

Choose a new output filename. This reads the immutable timed traces and the separate
structural recheck. For a failed `gkr_verifier_result`, `gkr_verify_ms` is time to
rejection, never latency of successful verification.

For an optional timing reproduction, use fresh detached worktrees named `95b53d7`,
`fc09bc3`, and `9628255` beneath one parent, each at its named revision. In each,
copy this directory's frozen `phase0_probe.rs` to `crates/baseline-harness/examples/`.
In the two older worktrees also copy `Cargo.lock` and `crates/baseline-harness/Cargo.toml`
from `95b53d7` in those pinned worktrees only: this makes the unused `p3-field`
dependency optional on the historical nightly. From the repository root run
`bash output/publication-evidence/20261203-phase0/run.sh NEW_OUTPUT_DIR WORKTREE_PARENT`.
This builds only the historical probe; the revised bridge runner is not its substitute.
The three processes at `9628255`/D8 are expected to exit 101. New timing values need
not equal the archived values.

Files: `runs/*.jsonl` (raw per-iteration), `runs/*.stderr` (`/usr/bin/time -v`),
`summary.json` (aggregates, structure, failures), `runs_debug_assertions/`.
