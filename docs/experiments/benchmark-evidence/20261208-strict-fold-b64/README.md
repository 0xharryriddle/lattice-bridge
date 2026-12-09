# Strict Layer-2 fold of 64 originals (`LB-FLD-2`, chain:1)

This capture folds **B = 64** accepted `LB-TGK-2` originals of the smallest public circuit (`chain:1`, 4,975 matrix columns) into one strict Layer-2 frame, then verifies that frame. B = 64 is `MAX_INSTANCES`, the most originals a frame may carry.

**Code change that admits it.** Before commit `613c8f0`, `strict::produce`/`verify` capped the total original commitment work at `B·width ≤ 4·65,536`. That cap admitted at most 52 originals of the smallest circuit, so 64 could never be reached. The first attempt was rejected fail-closed by `strict::produce`, before any Layer-2 folding work but after the process had already built, verified and adapted the 64 Layer-1 originals, with `total original commitment work exceeds limit` (all 11 processes; logs in [rejected-4x-cap/](rejected-4x-cap/)).

With the user's approval, the cap was raised to `5·65,536 = 327,680`, which admits `64·4,975 = 318,400`. Nothing else changed: the per-setup width cap, `MAX_INSTANCES = 64`, the 64 MiB frame limit and the NIFS work cap are untouched. The focused `folding` strict tests pass after the change (8 passed).

**Protocol.** `strict_fold_scaling --circuit chain:1 --batch 64 --reps 1` was run in **one warm-up and ten timed fresh processes**. Each process:

1. proves and verifies 64 distinct `LB-TGK-2` originals (Layer 1);
2. adapts each to its exact R1CS;
3. runs one untimed `strict::produce`/`verify` warm-up;
4. times one `produce` and one `verify`, checking that `produce` is deterministic;
5. checks that the frame is refused for a reordered original list and for a truncated one.

**Environment.** Commit `4ecf9da07844bed7eaf8429831bb5fd0c02aa939`; its strict code equals `613c8f0`. Intel Core i5-11400H @ 2.70 GHz, 12 logical CPUs, 15,688 MiB RAM. Pinned to logical CPU 11, `RAYON_NUM_THREADS=1`, `systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0`, release build. See [machine.json](machine.json).

## Result (n = 10 accepted, 0 failed)

| B | Columns | Frame bytes | Bytes per transfer | Produce median (ms) | sd | Verify median (ms) | sd | Peak RSS (MiB) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 64 | 4,975 | 17,046,132 | 266,346 | 35,756.7 | 2,887.1 | 7,632.1 | 543.2 | 269.8 |

**Frame bytes.** The frame size is exactly what the earlier linear byte model predicts: `980,376 + 63·255,012 = 17,046,132` ([`20261205T124510Z-strict-fold-scaling`](../20261205T124510Z-strict-fold-scaling/README.md)).

**Layer-1 and adapter cost.** Building the 64 originals costs about 0.15 s of Layer-1 verification and 0.35–0.41 s of adaptation per process. Layer-1 proving totals about 4 ms. These are not part of the timed `produce`/`verify`.

**Two speed levels.** The runs fall into two groups:

| Runs | Produce (s) | Verify (s) |
|---|---|---|
| r01–r04 | 38.5–41.4 | 7.9–8.8 |
| r05–r10 | 34.1–36.4 | 7.3–7.7 |

No run failed. [INFERENCE] The slower group overlapped interactive work on other cores, including SMT-sibling cores; frequency or thermal state may also differ. The medians include all ten runs.

**Comparison with the earlier batch sweep.** That sweep took ten in-process repetitions per point; this capture uses ten fresh processes.

| B | Produce (ms) | Verify (ms) | Bytes per transfer |
|---:|---:|---:|---:|
| 32 | 17,060.6 | 3,692.4 | 277,680 |
| 64 | 35,756.7 | 7,632.1 | 266,346 |

Doubling B roughly doubles produce and verify time (×2.10 and ×2.07), and lowers bytes per transfer by 4.1%. This is a small public circuit in the strict research profile. It is not the AMB relation and not P128; the strict profile cannot fold the AMB circuit (see the manuscript, R1.7i).

## Files

- `samples.jsonl`: one line per process, with every raw field of the example: Layer-1 prove and verify times per original, adapter times, frame bytes, RSS.
- `summary.json`, `machine.json`, `SHA256SUMS`.

## Command

```sh
L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
flock -x $L/cpu.lock python3 -B scripts/run_fold_batch_evidence.py \
  docs/experiments/benchmark-evidence/20261208-strict-fold-b64 --circuit chain:1 --batch 64 --runs 10
```
