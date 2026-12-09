# Prove and verify of the public AMB circuit with storage and account proofs of MPT depth 6 and 8

This capture is the same experiment as [`20261207-amb-full-gkr`](../20261207-amb-full-gkr/README.md), with the depth-1 tries replaced by tries of depth 6 and 8. It runs `LB-TGK-2` (committed-input tensor GKR, SHAKE256, M61 challenges) and public GKR (explicit inputs, statement-hash binding, then `GKRVerifier::verify_with_output_values`). Each operation has one warm-up and ten timed fresh processes. It also runs the four negative tests.

**Not shown:** P128, hiding, folding, settlement, on-chain cost, an independent machine. Every input wire is public and the fixtures are synthetic.

**Environment.** Code commit `0a346dbdb2cf1335c57544961ad6bc410d3db261`. That commit only adds evidence on top of code commit `e19347d`, so the code is identical. Machine: Intel Core i5-11400H @ 2.70 GHz, 12 logical CPUs, 15,688 MiB RAM, Linux 7.0.0-44. Build: rustc 1.87.0-nightly (2025-03-05), release. Each process ran pinned to logical CPU 11 with `RAYON_NUM_THREADS=1`, inside `systemd-run --user --scope -p MemoryMax=7G -p MemorySwapMax=0`. RSS is GNU `time -v` maximum resident set size. See [machine.json](machine.json).

## Fixtures and circuits

`synthetic_amb_storage_witness_at_depth` builds an account trie and a storage trie with the requested depth. Each depth is made of branch nodes, and each branch has **two non-empty children** (83-byte RLP); the leaf sits at the bottom. A real Ethereum branch has up to 16 children (up to 532 bytes), so a real proof of the same depth has longer branch preimages and more Keccak-f calls. This circuit measures depth, not mainnet node sizes.

| Quantity | Depth 1 (`20261207`) | Depth 6 | Depth 8 |
|---|---:|---:|---:|
| Layers | 678 | 678 | 678 |
| Gates (all layers) | 16,960,553 | 30,799,913 | 36,335,657 |
| Gates per layer, min / median / max | 14,340 / 22,268 / 43,197 | 25,220 / 38,268 / 88,637 | 29,572 / 44,668 / 106,813 |
| Input wires (all public) | 14,340 | 25,220 | 29,572 |
| Zero residuals | 16,444 | 29,884 | 35,260 |
| Keccak-f permutations | 11 | 21 | 25 |
| Account / storage node preimages (bytes) | 108 / 69 | 5×83 + 105 / 5×83 + 66 | 7×83 + 104 / 7×83 + 65 |

Gate types at depth 6: Relay 27,565,560; Xor 2,400,704; Naab 789,488; Minus 15,211; Not 3,675; Add 55; Input 25,220. At depth 8: Relay 32,487,751; Xor 2,856,128; Naab 939,760; Minus 18,283; Not 4,108; Add 55; Input 29,572. The layer count stays at 678 because the Keccak-f layers run in parallel and only the width grows. Per-layer counts are in `d6/layers.csv` and `d8/layers.csv`.

## Results (n = 10 accepted runs per row; no rejection, no failure)

| Depth | Operation | Median (ms) | Std dev (ms) | Proof bytes | Peak RSS (MiB) |
|---|---|---:|---:|---:|---:|
| 6 | `LB-TGK-2` prove | 10,071.4 | 1,122.4 | 2,903,369 | 2,244 |
| 6 | public GKR prove | 10,950.9 | 2,032.5 | 1,663,805 | 2,237 |
| 6 | `LB-TGK-2` verify | 3,686.7 | 33.3 | 2,903,369 | 1,423 |
| 6 | public GKR verify | 8,046.4 | 206.0 | 1,663,805 | 1,420 |
| 8 | `LB-TGK-2` prove | 9,506.3 | 151.7 | 2,909,513 | 2,541 |
| 8 | public GKR prove | 10,206.2 | 53.4 | 1,670,717 | 2,539 |
| 8 | `LB-TGK-2` verify | 4,234.9 | 8.6 | 2,909,513 | 1,677 |
| 8 | public GKR verify | 8,959.0 | 24.9 | 1,670,717 | 1,674 |

- **Prove times.** Prove times exclude circuit construction: median 466 ms at depth 6 and 526 ms at depth 8.
- **Public GKR verify split.**

  | Depth | Statement-hash binding | Arithmetic verifier |
  |---|---:|---:|
  | 6 | 3,294 ms (41%) | 4,718 ms |
  | 8 | 3,720 ms (42%) | 5,236 ms |

- **Depth-6 prove outliers.** Two depth-6 prove series contain slow runs:
  - `LB-TGK-2`: r01 13.4 s, then a decreasing trend to 9.8 s;
  - public GKR: r03 17.4 s.

  These runs coincided with unrelated uploads on other cores of the same machine. [INFERENCE] That contention likely explains why the depth-6 medians exceed depth 8, and why their standard deviations are large. Every run is kept in [samples.csv](samples.csv); no run was dropped.
- **Proofs.** Only `r01` proofs are archived. All proof hashes are in `*/proofs/all-proofs.sha256`.

## Negative tests (all four rejected at both depths)

| Case | Mutation of the verifier's input assignment | Non-zero residuals, d6 / d8 | Honest prover | `LB-TGK-2` | GKR binding | Public GKR verifier |
|---|---|---:|---|---|---|---|
| Statement word | packed statement word 0 + 1 | 1 / 1 | refuses | reject | reject | reject |
| Storage word | one bit of the storage word | 2 / 2 | refuses | reject | reject | reject |
| Keccak preimage byte | one bit of header RLP byte 100 | 133 / 123 | refuses | reject | reject | reject |
| Storage-leaf RLP byte | one bit of the leaf list-prefix byte | 132 / 124 | refuses | reject | reject | reject |

The same edits made to the **source bytes**, at both depths:

- **Storage word:** host preprocessing rejects it with "storage proof does not contain the canonical RLP of the message hash".
- **Header byte:** host preprocessing rejects it with "execution header hash mismatch".
- **Leaf byte:** the MPT parser rejects it (malformed length prefix).
- **Statement ID:** it is caller-chosen, so preprocessing accepts it; `LB-TGK-2` then rejects the original frame.

See `d6/negative.json` and `d8/negative.json`.

Checks inside the circuit and on the host are split as in the depth-1 capture. RLP offsets, nibble routing and compact paths are authenticated on the host before the circuit is built. The circuit pins every static node byte and binds each child digest to the child's Keccak-f output.

## Failed runs (kept, not used for the table)

Two earlier attempts of this experiment were interrupted. Their logs are kept in the scratch area but were not archived, because their proofs would add about 50 MB:

- At commit `8ff89dc`, the run was interrupted at depth-8 `LB-TGK-2` verify r02. Depth 6 was complete: 69 sample lines.
- At commit `e19347d`, the measurement process stopped without an exit line after depth-6 `LB-TGK-2` prove r04: 19 sample lines. [INFERENCE] It was killed together with the agent session that had launched it. The rerun was started as a separate systemd user unit.

Neither run failed a verification. This capture is a clean rerun from scratch.

## Command

```sh
L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
flock -x $L/cpu.lock python3 -B scripts/run_amb_gkr_evidence.py \
  docs/experiments/benchmark-evidence/20261208-amb-mpt-depth d6 d8 --mem-max 7G
sha256sum -c SHA256SUMS   # inside this directory
```
