# Load sweep: 1 / 4 / 16 connections × 2–256 req/s offered, `LB-TGK-2` D6 verification

This sweep exercises the research route `POST /api/v1/proof/verify-tgk` of `bridge_prover`, which verifies one original `LB-TGK-2` frame for the public seed-42 D6 fixture. The route and its tiers are described in [`20261208-admission-tgk`](../20261208-admission-tgk/README.md).

**Load generator.** The generator runs **open loop at a fixed offered rate** with at most *c* connections in flight. A request is scheduled at `k/rate`. It waits for a free connection, and that wait counts towards its latency. If it obtains a connection only after the 10-s window has closed, it is recorded as `window_closed` and never sent.

**Request body.** Each request sends a valid frame from a pool of 240 frames with distinct nonces, cycling through the pool. The replay tier is **disabled** for this sweep (`BRIDGE_TGK_REPLAY_LOCK=0`), so re-sent frames are verified again rather than refused.

**Throughput.** Only requests that were verified *and* completed inside the window count, divided by the window length.

**Environment.**

- **Commit:** `4ecf9da07844bed7eaf8429831bb5fd0c02aa939`, release build. `summary.json` was written when HEAD was `5ac61b8`, which differs from `4ecf9da` only in evidence files.
- **Hardware:** Intel Core i5-11400H, 6 cores / 12 logical CPUs, 15,688 MiB RAM.
- **Server:** pinned to cores 2–5 (CPUs 2–5, 8–11), 4 verifier slots, 32 queue slots, 50 ms queue timeout, `RAYON_NUM_THREADS=1`, `MemoryMax=3G`, no swap, bound to `127.0.0.1`.
- **Generator:** pinned to cores 0–1.
- **Repetitions:** **every cell has one warm-up and ten timed trials, each against a fresh server**.

## Results (medians over 10 timed trials)

| Conn. | Offered req/s | Scheduled | Sent | Not sent | Executed | Verified in window | **Verified req/s** | 503 (queue timeout) | Latency verified p50 / p99 (ms) | Verify wall p50 (ms) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 2 | 20 | 15 | 5 | 15 | 14 | 1.4 | 0 | 2,011 / 3,127 | 670 |
| 1 | 4 | 40 | 16 | 24 | 16 | 15 | 1.5 | 0 | 3,731 / 6,698 | 645 |
| 1 | 8 | 80 | 17 | 63 | 17 | 16 | 1.6 | 0 | 4,377 / 8,195 | 587 |
| 1 | 16 | 160 | 17.5 | 142.5 | 17.5 | 16.5 | 1.6 | 0 | 5,022 / 9,221 | 583 |
| 1 | 32 | 320 | 17 | 303 | 17 | 16 | 1.6 | 0 | 5,292 / 9,689 | 585 |
| 1 | 64 | 640 | 18 | 622 | 18 | 17 | 1.7 | 0 | 5,413 / 10,117 | 573 |
| 1 | 128 | 1,280 | 18 | 1,262 | 18 | 17 | 1.7 | 0 | 5,429 / 10,331 | 579 |
| 1 | 256 | 2,560 | 18 | 2,542 | 18 | 17 | 1.7 | 0 | 5,632 / 10,221 | 578 |
| 4 | 2 | 20 | 20 | 0 | 20 | 19 | 1.9 | 0 | 573 / 611 | 570 |
| 4 | 4 | 40 | 40 | 0 | 40 | 38 | 3.8 | 0 | 645 / 716 | 645 |
| 4 | 8 | 80 | 56 | 24 | 56 | 52 | 5.2 | 0 | 2,223 / 3,742 | 727 |
| 4 | 16 | 160 | 56 | 104 | 56 | 52 | 5.2 | 0 | 3,942 / 6,826 | 717 |
| 4 | 32 | 320 | 56 | 264 | 56 | 52 | 5.2 | 0 | 4,862 / 8,476 | 720 |
| 4 | 64 | 640 | 56 | 584 | 56 | 52 | 5.2 | 0 | 5,299 / 9,284 | 719 |
| 4 | 128 | 1,280 | 56 | 1,224 | 56 | 52 | 5.2 | 0 | 5,532 / 9,702 | 720 |
| 4 | 256 | 2,560 | 56 | 2,504 | 56 | 52 | 5.2 | 0 | 5,657 / 9,935 | 722 |
| 16 | 2 | 20 | 20 | 0 | 20 | 19 | 1.9 | 0 | 573 / 577 | 569 |
| 16 | 4 | 40 | 40 | 0 | 40 | 38 | 3.8 | 0 | 643 / 687 | 611 |
| 16 | 8 | 80 | 80 | 0 | 54.5 | 51 | 5.1 | 25.5 | 702 / 743 | 699 |
| 16 | 16 | 160 | 160 | 0 | 57 | 53 | 5.3 | 103 | 733 / 767 | 713 |
| 16 | 32 | 320 | 320 | 0 | 57 | 52 | 5.2 | 263 | 756 / 773 | 717 |
| 16 | 64 | 640 | 640 | 0 | 56 | 52 | 5.2 | 584 | 767 / 780 | 722 |
| 16 | 128 | 1,280 | 1,280 | 0 | 56 | 52 | 5.2 | 1,224 | 778 / 792 | 728 |
| 16 | 256 | 2,560 | 2,299.5 | 260.5 | 56 | 52 | 5.2 | 2,243.5 | 1,305 / 1,760 | 742 |

**Column definitions.**

- **Latency** runs from the scheduled send time to the response, so it includes waiting for a client connection.
- **Verify wall** is the server's wall-clock time inside the verifier, pooled over trials. Its CPU time is equal to within 1 ms. In every cell, every executed request was accepted.
- **Stability.** Across trials, the standard deviation of verified req/s is at most 0.33.
- **Failures.** No client transport error, no 422 rejection, and no server record without a client row.

**Reading.**

- **One connection.** At most one request is in flight, so throughput is bounded by the verify time: about 1/0.58 s ≈ 1.7 req/s. The excess offered load waits at the client (latency grows to seconds) or is never sent.
- **Four connections.** These fill the four verifier slots and saturate at **5.2 verified req/s**. Per-request verification rises from 0.57 s to about 0.72 s when all four slots are busy. [INFERENCE] Each slot has its own physical core, so the rise likely comes from shared caches, memory bandwidth and SMT-sibling Tokio work.
- **Sixteen connections.** The excess requests reach the server and are refused at the queue tier with 503 `queue_timeout` after 50 ms. Admitted requests keep a latency of about 0.7–0.8 s, and throughput stays at 5.2 req/s. At 256 req/s, all 16 connections are busy with fast 503 exchanges, and 260.5 requests per trial cannot even be sent.

**Scope.** One host, one route and one D6 fixture, on loopback. This is not bridge throughput, gateway capacity or on-chain execution.

## Files

- `requests.csv.gz`: one joined row per scheduled request.
- `<case>/<trial>/{client,server}.jsonl.gz`: raw per-request logs.
- `<case>/<trial>/server.stdout`: GNU `time -v` output.
- [summary.json](summary.json): per-trial metrics and medians, standard deviations and ranges.
- `machine.json`, `SHA256SUMS`.

## Command

```sh
L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
flock -x $L/cpu.lock python3 -B scripts/run_verify_load_evidence.py sweep \
  docs/experiments/benchmark-evidence/20261208-load-sweep-tgk            # --duration 10 --trials 10
```

An earlier attempt pinned the generator to CPUs that share physical cores with the server. It was stopped after three cells and is not archived.
