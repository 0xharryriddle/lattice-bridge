# Strict Layer-2 scaling and loopback rate sweep (2026-12-05)

Two lightweight experiments on this host (one Rayon thread, no swap cgroup, `cpu.lock` held exclusively). Both use the **strict research profile** (`LB-TGK-2` SHAKE256 GKR over M61, `LB-FLD-2` Goldilocks v4 fold with a full final opening). Neither is P128, an AMB relation, a gateway or a bridge throughput; nothing here extrapolates to P128 or to the AMB fixture.

## A. Strict fold over width and batch (`*.jsonl`, `summary.json`)

`target/release/examples/strict_fold_scaling` (source `strict_fold_scaling.rs`; binary and sources in `build.sha256`) runs one grid point per process: it proves and verifies B accepted `LB-TGK-2` originals of one small public circuit, adapts each to its exact R1CS, then runs one untimed warm-up and 10 timed `strict::produce` and `strict::verify` calls on the same frame (produce is checked deterministic). For B>1 the same frame is also refused for a reordered and a truncated original list. Peak RSS is the process VmHWM.

- Width sweep, B=1: `chain:1..7` (4,975–57,565 columns) and `wide:1..3` (22,575–60,235 columns).
- Batch sweep: `chain:1` at B=1,2,4,8,16,32; `chain:2` at B=1,2,4,8,16.

All 21 points accepted. Selected medians (ms) and bytes:

| Point | Columns | L2 frame B | B per transfer | Produce | Verify | Peak RSS MiB |
|---|---:|---:|---:|---:|---:|---:|
| chain:1 B=1 | 4,975 | 980,376 | 980,376 | 28.1 | 20.8 | 21.2 |
| chain:7 B=1 | 57,565 | 11,092,080 | 11,092,080 | 241.8 | 155.1 | 183.4 |
| wide:3 B=1 | 60,235 | 11,596,656 | 11,596,656 | 228.1 | 154.3 | 183.6 |
| chain:1 B=2 | 4,975 | 1,235,388 | 617,694 | 462.9 | 151.6 | 118.0 |
| chain:1 B=8 | 4,975 | 2,765,460 | 345,682 | 3,391.8 | 805.9 | 169.0 |
| chain:1 B=32 | 4,975 | 8,885,748 | 277,680 | 17,060.6 | 3,692.4 | 213.5 |

Bytes are exact: `verify` rejects any length other than `strict::frame_size`. The final opening (192 B per column) is 97.4–99.7 % of a B=1 frame; each added original adds a constant 255,012 B (`chain:1`) or 286,516 B (`chain:2`) and shares one opening. B=1 has only linearization; every B≥2 adds a NIFS step, hence the jump from B=1 to B=2.

Held-out model checks (`summary.json` → `models`): fit on one subset, predict the rest.

| Model | Fit on | Predicted | Max. relative error |
|---|---|---|---:|
| produce ~ a·next_pow2(width)+b·width | chain | wide (3 points) | 11.2 % |
| verify ~ same | chain | wide | 7.6 % |
| peak RSS ~ c+b·width (≈3.24 KiB/column) | chain | wide | 6.6 % |
| produce ~ c+b·B | B=2..8 | chain:1 B=16,32; chain:2 B=16 | 11.4 %; 4.8 % |
| verify ~ c+b·B | B=2..8 | same | 7.4 %; 0.3 % |

The linear batch model under-predicts at B=16/32 (observed time grows slightly faster than linear). These fits describe this profile in this range only.

## D. Loopback offered-load sweep (`loopback/`)

`cargo test -p rpc --features admission-metrics --lib http_server::honest_admission::honest_verify_loopback -- --ignored` with `HONEST_ADMISSION_DIR=<abs>/loopback`, client `loopback-client.py` (= `crates/rpc/tests/honest_admission/client.py` at this run). One test-owned HTTP/1.1 loopback connection, one request in flight, debug build, one fixed small arithmetic proof re-verified via `/verify`; six 2-second windows; a slot whose start time has passed is skipped and counted, never retried. Every sent request was admitted, verified `valid` and joined to the worker's events by response digest.

| Offered req/s | Planned | Sent | Skipped | Observed send req/s | Valid | Send→response p50 ms |
|---:|---:|---:|---:|---:|---:|---:|
| 2 | 4 | 4 | 0 | 2.00 | 4 | 44.1 |
| 4 | 8 | 8 | 0 | 4.00 | 8 | 45.7 |
| 8 | 16 | 16 | 0 | 8.00 | 16 | 45.6 |
| 16 | 32 | 32 | 0 | 16.00 | 32 | 44.7 |
| 32 | 64 | 32 | 32 | 16.00 | 32 | 44.5 |
| 64 | 128 | 43 | 85 | 21.33 | 43 | 44.6 |

One connection saturates near 1/45 ms ≈ 22 req/s; beyond that, offered slots are skipped while per-request latency stays ≈45 ms. This is a single-connection service-time measurement for a tiny proof, not a capacity, bridge throughput or execution figure.

## Reproduce

    python3 -IB analyze.py | cmp - summary.json     # in this directory
    sha256sum -c SHA256SUMS
