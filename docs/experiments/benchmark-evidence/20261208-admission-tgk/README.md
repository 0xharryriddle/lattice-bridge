# Admission under six workloads: per-request CSV joined by request ID (`LB-TGK-2` D6 verify route)

This capture replaces the 2026-08-22 admission campaign. That campaign's server-side per-request records no longer exist (`admission-metrics/` is empty), and its client logs carry only local IDs, so they cannot be joined. The rerun uses the research route `POST /api/v1/proof/verify-tgk` of `bridge_prover` (`src/bin/bridge_prover/tgk_route.rs`). The route verifies one original `LB-TGK-2` frame for the public seed-42 D6 fixture. Every request carries an `x-request-id`. The client (`src/bin/verify_load.rs`) and the server each write one JSON line per request, and the driver joins them on that ID into [requests.csv.gz](requests.csv.gz): 1,051,698 rows, one per scheduled request, warm-ups included.

**Tiers, in order.**

1. `http`: 413 for a body over the 8 MiB limit, 415 for a wrong content type.
2. `frame`: 400 for a missing nonce header, a bad tag, an inexact length or non-canonical arithmetic words.
3. `replay`: 409 when the nonce is in flight or already accepted. The nonce is claimed atomically before queueing and released if the request is not accepted.
4. `queue`: 503 for `queue_full` (32 queue slots) or `queue_timeout` (50 ms).
5. `verifier`: 200 accepted, 422 rejected. There are 4 verifier slots.

Only the verifier tier runs GKR work. There is **no gateway or settlement tier** in this HTTP path. `executed = true` only when the verifier tier ran.

**Environment.**

- **Code:** commit `4ecf9da07844bed7eaf8429831bb5fd0c02aa939`, release build.
- **Machine:** Intel Core i5-11400H @ 2.70 GHz, 6 cores / 12 logical CPUs (CPU *i* and *i*+6 are SMT siblings), 15,688 MiB RAM.
- **Server:** pinned to physical cores 2–5 (CPUs 2–5, 8–11), `RAYON_NUM_THREADS=1`, inside `systemd-run --user --scope -p MemoryMax=3G -p MemorySwapMax=0`, bound to `127.0.0.1`.
- **Generator:** pinned to cores 0–1 (CPUs 0, 1, 6, 7). No physical core is shared with the server.
- **Load:** closed loop at the listed concurrency for 10 s per trial, drawing from a pool of 240 valid D6 frames with distinct nonces.
- **Trials:** **one warm-up and ten timed trials per workload, each against a fresh server process.**

See [machine.json](machine.json).

**Column definitions.**

- **Scheduled** counts every client row. **Sent** counts rows with a send time. Requests that obtained a connection only after the window closed are recorded as `window_closed` and never sent.
- **CPU before rejection** is the server thread CPU time (`CLOCK_THREAD_CPUTIME_ID`) summed over every poll of the request's handler future. It includes reading the body and every tier check, but excludes kernel networking. Percentiles are pooled over the ten timed trials.

## Results (medians over 10 timed trials; ranges in [summary.json](summary.json))

| Workload | Conc. | Sent / trial | Accepted | **Executed** | http | frame | replay | queue | CPU before rejection p50 / p99 (µs) | Server peak RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `valid-d6` | 16 | 2,289.5 | 52 | 52 | 0 | 0 | 0 | 2,237.5 | 331 / 1,676 | 1,114 |
| `malformed` | 16 | 38,352.5 | 0 | **0** | 0 | 38,352.5 | 0 | 0 | 337 / 1,384 | 1,114 |
| `high-entropy-random` | 16 | 864 | 0 | **0** | 0 | 864 | 0 | 0 | 131 / 870 | 1,114 |
| `replay-payload` | 16 | 27,012.5 | 1 | 1 | 0 | 0 | 27,011.5 | 0 | 667 / 2,097 | 1,114 |
| `saturated-partition` | 64 | 21,637 | 36 | 36 | 0 | 0 | 384.5 | 21,218 | 476 / 1,873 | 1,114 |
| `oversized-proof` | 16 | 5,983 | 0 | **0** | 5,888 | 0 | 0 | 0 | 132 / 1,628 | 1,114 |

**Bad workloads never executed.** `executed = 0` holds for `malformed`, `high-entropy-random` and `oversized-proof` in all 11 trials, warm-ups included (`bad_workload_executed_zero: true`). Over 380,243 + 8,750 + 57,017 timed requests, the verifier tier was never reached. No server record lacked a client row in any trial.

**Executed requests.** Median verifier CPU per executed request:

| Workload | Median verifier CPU (ms) |
|---|---:|
| `valid-d6` | 778 |
| `replay-payload` (one frame per trial) | 960 |
| `saturated-partition` | 1,045 |

**Notes.**

- **Replay.** Each `replay-payload` trial accepts the first copy of one frame exactly once, and every later copy gets 409 before queueing. The replay tier is the most expensive rejection (p50 667 µs): a replayed frame is a valid 1.49 MB body, which is read and frame-checked first.
  - During the harness smoke test, before the atomic nonce claim was added, one nonce was accepted twice under concurrency.
- **Saturated partition.** Its 384.5 409s per trial are frames re-sent from the pool while their first copy was still claimed in flight.
- **Oversized body (9 MiB).** The client recorded a transport error on a median of 528 attempts per trial. 438.5 of them **joined** a server record, all `http`/413: the server logged the rejection, and the client saw a broken pipe while still writing. 87.5 did **not** join. For those the server status is **unknown**; no 413 was observed for them.
- **Peak RSS.** About 1.1 GiB for every workload, dominated by the preloaded D6 circuit and the four verifier instances.

## History

The first capture of this experiment (commit `d23bf7e`) pinned the server to CPUs 8–11 and the generator to CPUs 0–3. CPUs 2 and 3 are the SMT siblings of server CPUs 8 and 9, so generator and verifier shared two physical cores. That capture's "sent" counts also included unsent `window_closed` rows.

Its tables were not reused. This capture was rerun from scratch with disjoint cores; the first remains in git history at `d23bf7e`. The bad-workload verdicts agreed: `executed = 0` there too.

## Files

- `requests.csv.gz`: the joined per-request rows. Columns: scheduled and sent offsets, client status and error, latency from schedule, completion offset, in-window flag, joined flag, server status, tier, reason, executed, request CPU, verify CPU and wall time, server wall time.
- `<workload>/<trial>/{client,server}.jsonl.gz`: raw per-request logs.
- `<workload>/<trial>/server.stdout`: GNU `time -v` for that server.
- [summary.json](summary.json): per-trial counts and aggregates.
- `SHA256SUMS`: covers every file, including this README.

Compression is deterministic `gzip -9`, with no name and mtime 0.

## Command

```sh
L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
flock -x $L/cpu.lock python3 -B scripts/run_verify_load_evidence.py admission \
  docs/experiments/benchmark-evidence/20261208-admission-tgk           # --duration 10 --trials 10
# offline: rebuild requests.csv.gz / summary.json from the trial logs
python3 -B scripts/run_verify_load_evidence.py admission docs/experiments/benchmark-evidence/20261208-admission-tgk --reanalyze
```
