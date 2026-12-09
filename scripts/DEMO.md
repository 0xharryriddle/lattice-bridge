# LatticeBridge Prover — Terminal Demo Guide

This document is a **live terminal walkthrough** that anyone can run to verify the
post-quantum EVM bridge prover is working.  Every command has been tested.

Time estimates: **Tier 1 ≈ 5 min**, **Tier 2 ≈ 20 min**, **Tier 3 ≈ 2 hr**

---

## 0. Prerequisites

```bash
cd ~/dev/github.com/lattice-bridge/lattice-prover

# Check environment
rustc --version          # expects 1.87-nightly
cargo --version
cat /proc/cpuinfo | grep 'model name' | head -1
free -h | grep Mem
```

**⚠ Known build issue:** The `baseline-harness` crate depends on `p3-field 0.5.1`
which requires unstable nightly feature `stdarch_x86_avx512`.  If your nightly
compiler does not include this feature, compile the core packages only
(excluding `baseline-harness` and `evm-relation-bench`):

```bash
CORE_PKGS="-p folding -p devirgo -p evm-relation -p pq-signing -p rpc"
CORE_PKGS="$CORE_PKGS -p distributed-fri -p universal-relation -p lattice-prover"
CORE_PKGS="$CORE_PKGS -p publication-artifacts"
cargo build $CORE_PKGS
```

The pre-built binaries in `target/debug/` work fine — this only affects
fresh builds from clean state.

---

## TIER 1 — Quick Smoke Test (5 min)

### 1.1 Build everything

```bash
# Core prover packages (excludes baseline-harness — see prerequisites)
CORE_PKGS="-p folding -p devirgo -p evm-relation -p pq-signing -p rpc"
CORE_PKGS="$CORE_PKGS -p distributed-fri -p universal-relation -p lattice-prover"
CORE_PKGS="$CORE_PKGS -p publication-artifacts"
cargo build $CORE_PKGS --quiet
```

This compiles all crates (folding, devirgo, evm-relation, pq-signing, rpc,
baseline-harness, distributed-fri, universal-relation) and all binaries
(bridge_prover, http_prover_node, baseline_compare, bridge_fixture_gen,
bridge_relation_full, param_sweep, admission_workload_gen, publication_report).

If you want to watch progress, omit `--quiet`.

### 1.2 Run the core unit tests

```bash
# Fastest: just the PQ signing crate (7 tests, <1s)
cargo test -p pq-signing --quiet

# EVM bridge relation — RLP parsing, MPT, Keccak, finality
cargo test -p evm-relation --quiet

# Lattice folding — proof format, transcript, NIFS
cargo test -p folding --quiet

# Distributed FRI — roundtrip prove+verify
cargo test -p distributed-fri --quiet
```

**Expected output** (each): `test result: ok. N passed`

### 1.3 Run the full workspace suit (≈3 min)

```bash
cargo test --workspace --quiet
```

**Expected**: `test result: ok. 280+ passed`  
The exact count depends on the current build.  Every crate passes.

### 1.4 Verify the binaries exist and show their size

```bash
ls -lh target/debug/bridge_prover target/debug/http_prover_node \
      target/debug/baseline_compare target/release/bridge_fixture_gen
```

**Expected output** — four binaries between 500 KB and 150 MB.

---

## TIER 2 — Live Service Demo (20 min)

### 2.1 Start the RPC HTTP proof worker

Open **terminal 1**:

```bash
cd ~/dev/github.com/lattice-bridge/lattice-prover

target/debug/http_prover_node \
  --config configs/default.toml \
  --host 127.0.0.1 \
  --port 8080
```

You should see:
```
INFO  http_prover_node: 🚀 Starting HTTP Prover Worker Node
INFO  http_prover_node: ✅ Listening on http://127.0.0.1:8080
```

### 2.2 Start the Bridge Prover (terminal 2)

```bash
cd ~/dev/github.com/lattice-bridge/lattice-prover

BRIDGE_PROVER_PORT=8081 \
target/debug/bridge_prover
```

You should see:
```
INFO  bridge_prover: 🚀 Starting Bridge Prover Master Node
INFO  bridge_prover: ✅ Listening on http://0.0.0.0:8081
```

### 2.3 Health check (terminal 3 — or curl from anywhere)

```bash
# RPC service
curl -s http://127.0.0.1:8080/health
# → {"status":"ok"}

curl -s http://127.0.0.1:8080/metrics
# → JSON with in_flight_requests, queued_requests, etc.

# Bridge service
curl -s http://127.0.0.1:8081/health
# → {"status":"ok"}

curl -s http://127.0.0.1:8081/metrics
# → JSON with admission counters, queue depth, etc.
```

### 2.4 Submit a proof request (RPC)

```bash
curl -s -X POST http://127.0.0.1:8080/prove \
  -H 'Content-Type: application/json' \
  -d '{"request_id":"demo-1","batch_size":16}'
```

The RPC worker queues the request and returns an admission result or proof.
Re-run `/metrics` to see the request tracked.

### 2.5 Verify a submission (Bridge)

```bash
curl -s -X POST http://127.0.0.1:8081/api/v1/proof/verify-submission \
  -H 'Content-Type: application/json' \
  -d '{"bundle_hex":"0x00"}'
```

The bridge fails this with `FAST_REJECT` (malformed hex) — that's the
**fail-closed admission gate** working correctly.

### 2.6 Inspect a submission

```bash
curl -s -X POST http://127.0.0.1:8081/api/v1/proof/inspect-submission \
  -H 'Content-Type: application/json' \
  -d '{"bundle_hex":"0x00","allow_legacy":false}'
```

### 2.7 Re-check metrics after load

```bash
curl -s http://127.0.0.1:8080/metrics | python3 -m json.tool
curl -s http://127.0.0.1:8081/metrics | python3 -m json.tool
```

### 2.8 Stop both services

```bash
# In each terminal: Ctrl+C
# Or find and kill:
pkill -f http_prover_node 2>/dev/null || true
pkill -f bridge_prover 2>/dev/null || true
```

---

## TIER 3 — Full Evidence Pipeline (≈2 hr)

These scripts replicate the paper's published evidence.  Each saves output to
`output/` with timestamps and README files.

### 3.1 Release gates

```bash
# Quick mode — targeted tests (≈5 min)
bash scripts/run_release_gates.sh --quick

# Full mode — all workspace tests (≈15 min)
bash scripts/run_release_gates.sh
```

Output: `output/release-gates/<timestamp>/` with per-gate logs.

### 3.2 Live Ops validation

```bash
# Starts RPC + Bridge, sends load probes, collects metrics
bash scripts/run_ops_live_validation.sh
```

Output: `output/ops-validation/<timestamp>/` with health/metrics snapshots.

### 3.3 Benchmark evidence

```bash
# Bridge relation benchmark (depth 6 & depth 8 GKR)
bash scripts/run_bridge_relation_benchmarks.sh
```

Output: `output/publication-evidence/<timestamp>/bridge-relation/` with
`metrics.json`, `proof.bundle.json`, `verify.log`, `memory_profile.json`.

### 3.4 SOTA baseline comparison

```bash
# Cost-model comparison vs HyperNova, SuperNeo, Symphony, Keccacheck
bash scripts/run_sota_baselines.sh
```

### 3.5 Parameter sweep

```bash
# Lattice capacity model across ring degrees 512–6144
bash scripts/run_param_sweep.sh
```

### 3.6 Fuzz smoke test

```bash
# Quick fuzz (30 s per target) on decode functions
MAX_TIME=30 bash scripts/run_fuzz_smoke.sh
```

### 3.7 Full publication evidence (one-command umbrella)

```bash
# Runs ALL of the above + fixture generation + manifest
bash scripts/run_publication_evidence.sh
```

Output: `output/publication-evidence/<timestamp>/` with complete evidence
bundle, artifact manifest, and SHA-256 checksums.

---

## TIER 4 — Regenerate Publication Figures

### 4.1 Regenerate all figures from CSV data

```bash
/usr/bin/python3 scripts/generate_publication_figures.py
```

Output: `docs/figures/fig_*.{png,tiff,svg}`

### 4.2 Verify figure boundary QA

```bash
/usr/bin/python3 scripts/qa_publication_figures.py
```

All four PNGs must report `"pass": true` with margins ≥5%.

### 4.3 Compile the paper

```bash
tectonic docs/paper.tex --print
```

Creates `docs/paper.pdf`.  0 errors expected.

---

## Quick Reference: Key Scripts

| Script | What it does | Run time |
|---|---|---|
| `cargo test --workspace` | All 280+ unit tests | 3 min |
| `scripts/run_release_gates.sh --quick` | Targeted release gates | 5 min |
| `scripts/run_ops_live_validation.sh` | Service start + load probe | 5 min |
| `scripts/run_bridge_relation_benchmarks.sh` | Depth 6/8 GKR benchmark | 15 min |
| `scripts/run_sota_baselines.sh` | Cost-model comparison | 5 min |
| `scripts/run_param_sweep.sh` | Lattice capacity sweep | 10 min |
| `scripts/run_fuzz_smoke.sh` | Fuzz target smoke test | 1 min |
| `scripts/run_publication_evidence.sh` | Full evidence pipeline | 2 hr |
| `scripts/generate_publication_figures.py` | Plot regeneration | 30 s |
| `scripts/qa_publication_figures.py` | Figure boundary QA | 10 s |

---

## Architecture Summary

```
User request
     │
     ▼
┌─────────────────────┐    ┌──────────────────────┐
│  http_prover_node    │    │  bridge_prover        │
│  (RPC port 8080)    │    │  (HTTP port 8081)     │
│                     │    │                       │
│  POST /prove        │    │  /verify-submission   │
│  POST /verify       │    │  /verify-submission-  │
│  POST /aggregate-…  │    │    for-request        │
│  POST /verify-agg   │    │  /inspect-submission  │
│  GET  /health       │    │  GET /health          │
│  GET  /metrics      │    │  GET /metrics         │
└────────┬────────────┘    └──────────┬────────────┘
         │                            │
         ▼                            ▼
┌───────────────────────────────────────────────┐
│                 Lattice Engine                  │
│  ┌────────────────┐  ┌──────────────────────┐  │
│  │ Layer 1 GKR     │  │ Layer 2 LatticeFold  │  │
│  │ (Mersenne-61)   │  │ (R_q = Z_q[X]/(X^d+1│  │
│  │ Sumcheck prover │  │  Norm constraints)   │  │
│  │ FRI verifier    │  │  NIFS folding        │  │
│  └────────────────┘  └──────────────────────┘  │
│  ┌────────────────┐  ┌──────────────────────┐  │
│  │ PQ Signing      │  │ Admission Queue      │  │
│  │ Dilithium3      │  │ Bounded capacity     │  │
│  │ SPHINCS+ 128s   │  │ Deterministic reject │  │
│  └────────────────┘  └──────────────────────┘  │
└───────────────────────────────────────────────┘
```

The two services can run independently.  `http_prover_node` exposes a
JSON-RPC-style proof pipeline; `bridge_prover` wraps it in bridge-aware
typed artifact verification with admission control.

---

## Quickest Possible Demo (copy-paste this block)

```bash
cd ~/dev/github.com/lattice-bridge/lattice-prover && \
echo "=== 1. BUILD ===" && \
cargo build --workspace --quiet && echo "OK" && \
echo "=== 2. TESTS ===" && \
cargo test --workspace --quiet && echo "ALL TESTS PASSED" && \
echo "=== 3. START RPC SERVICE ===" && \
target/debug/http_prover_node --config configs/default.toml --host 127.0.0.1 --port 18080 &
sleep 3 && \
echo "=== 4. HEALTH CHECK ===" && \
curl -sf http://127.0.0.1:18080/health && echo "" && \
echo "=== 5. METRICS ===" && \
curl -sf http://127.0.0.1:18080/metrics | head -c 200 && echo "" && \
echo "=== 6. SUBMIT PROOF ===" && \
curl -sf -X POST http://127.0.0.1:18080/prove \
  -H 'Content-Type: application/json' \
  -d '{"request_id":"demo","batch_size":8}' | head -c 200 && echo "" && \
echo "=== DONE ===" && \
kill %1 2>/dev/null || true
```

## Video Recording Scripts (numbered in order)

```bash
# 1. Build + tests + binary verification (5 min)
bash scripts/01-smoke.sh

# 2. GKR proving + LatticeFold + live services (2 min)
bash scripts/02-prove.sh

# 3. Full Layer 1→2→3 proof pipeline (3 min)
bash scripts/03-rollup.sh

# 4. Cross-chain token bridge over 2 Anvil chains (3 min)
bash scripts/04-bridge.sh
```