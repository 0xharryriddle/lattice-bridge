# LatticeBridge: An Auditable Post-Quantum Lattice-Folding Architecture for Blockchain Bridges

Research artifact accompanying the manuscript **"LatticeBridge: An Auditable Post-Quantum Lattice-Folding Architecture for Blockchain Bridges"** (*Future Generation Computer Systems*).

**Authors:** Tuan-Dung Tran, Nguyen Thai Cong

> **Scope Notice:** This repository is a **research prototype and reproducibility artifact**. It separates the analytic `P128` target profile, the near-P128 Layer-1 prototype (`LB-RSG-1`), and the strict two-layer research profile (`LB-TGK-2` + `LB-FLD-2`). It is **not** a production deployment or a value-bearing bridge, and no end-to-end 128-bit post-quantum security claim or independent third-party reproduction is asserted.

---

## 1. Architecture Overview

LatticeBridge investigates a two-layer proving architecture for state-root light-client bridges between EVM-compatible chains:

1. **Layer 1 (Field Arithmetic & Hash Verification):** A Goldwasser–Kalai–Rothblum (GKR) sumcheck prover over the Mersenne-61 prime field (𝔽<sub>p</sub>, p = 2<sup>61</sup> − 1, with 𝔽<sub>p²</sub> arithmetic carrier). Two research Layer-1 frames are implemented:
   - `LB-TGK-2`: committed-input tensor GKR with sequential SHAKE256 transcript and base-field challenges.
   - `LB-RSG-1`: Reed–Solomon input commitment (rate 1/16 before GKR challenges), 𝔽<sub>p²</sub> GKR challenges, quotient commitments, one out-of-domain DEEP point in 𝔽<sub>p⁸</sub>, and batched binary FRI (Q = 147 queries).
2. **Layer 2 (Lattice Folding Adapter, `LB-FLD-2`):** Lifts accepted Layer-1 verifier instances into a negacyclic polynomial ring R<sub>q</sub> = ℤ<sub>q</sub>[X]/(X<sup>d</sup> + 1) with balanced digit decomposition and Ajtai-commitment (Module-SIS) norm accounting.
3. **Typed Bridge Boundary & Deterministic Admission:** Typed off-chain requests, statements, binary proof layouts, atomic replay-nonce claiming, bounded queues, and 3-of-5 ML-DSA-65 committee envelopes (`pq-signing`).

```mermaid
flowchart LR
    src["Source-Chain Receipt"] --> adm["Deterministic Admission<br/>(HTTP / Frame / Replay / Queue)"]
    adm --> wit["Witness Preparation<br/>(Host RLP + MPT + Keccak-f)"]
    wit --> l1["Layer 1: GKR over Mersenne-61<br/>(LB-TGK-2 / LB-RSG-1)"]
    l1 --> l2["Layer 2: Lattice Fold (LB-FLD-2)<br/>Ajtai / Module-SIS"]
    l2 --> tb["Typed Submission Bundle<br/>(Statement + 3-of-5 ML-DSA-65)"]
    tb --> gw["Destination Gateway Policy"]
    adm -.->|"400 / 409 / 413 / 503"| rej["Fail-Closed Rejection"]
```

---

## 2. P128 Analytic Parameter Profile

The analytic `P128` parameter set is verified by exact rational and integer arithmetic in [`security_budget.py`](security_budget.py), [`sensitivity_ledger.py`](sensitivity_ledger.py), and [`scripts/revision_ledger.py`](scripts/revision_ledger.py):

- **Partially splitting modulus:** q = q<sub>1</sub> · q<sub>2</sub> ≈ 2<sup>128</sup> at ring degree d = 4096 (κ = 1):
  - q<sub>1</sub> = 2<sup>64</sup> − 95 = `18,446,744,073,709,551,521`
  - q<sub>2</sub> = 2<sup>64</sup> − 2463 = `18,446,744,073,709,549,153`
  - Both primes satisfy q<sub>i</sub> ≡ 33 (mod 64) with multiplicative order 256 modulo 8192, so X<sup>4096</sup> + 1 splits into **16 irreducible factors** of degree 256 modulo each prime (partial splitting).
- **Weight-33 ternary folding challenge set:** Each folding challenge c ∈ C ⊂ R<sub>q</sub> has **exact Hamming weight 33** with non-zero coefficients in {−1, +1}:
  - Challenge-set size |C| = C(4096, 33) · 2<sup>33</sup> ≈ 2<sup>306.11</sup>, giving folding challenge error 65 / |C| ≈ 2<sup>−300.08</sup> for B ≤ 64 (K · ε<sub>fold</sub> ≤ 2<sup>−136.1</sup> over K = 2<sup>20</sup> steps).
  - Non-zero challenge differences satisfy ‖c − c′‖<sub>∞</sub> ≤ 2 &lt; q<sub>i</sub><sup>1/16</sup> / 4 = 4.000 (Lyubashevsky–Seiler invertibility in R<sub>q</sub>) and ‖c − c′‖<sub>1</sub> ≤ 66.
  - Implemented via unbiased partial Fisher–Yates selection and SHAKE256 sign bits in [`crates/folding/src/crt_ntt.rs`](crates/folding/src/crt_ntt.rs) (`sample_folding_challenge`).
- **Exact-product ring kernel (`mul_crt_ntt`):** Uses auxiliary 64-bit NTT primes (≡ 1 mod 8192) with Garner reconstruction and sign recovery: 1 prime for `ternary × ternary` (`0.513 ms`), 3 primes for A · u (`full × balanced base-2¹⁶ digits`, `1.621 ms`), and 5 primes for `full × full` (`2.247 ms`) at d = 4096 ([`20261216-ring-kernel-partial-split`](docs/experiments/benchmark-evidence/20261216-ring-kernel-partial-split/README.md)).
- **FRI, QROM & Module-SIS budget:** Base field p = 2<sup>61</sup> − 1, extension 𝔽<sub>p⁸</sub>, rate ρ = 1/16, |D<sub>0</sub>| ≤ 2<sup>26</sup>, Q = 147 queries (ε<sub>FRI</sub> ≈ 2<sup>−293.91</sup>, κ<sub>rbr</sub> ≈ 2<sup>−294.00</sup>, 129.9998 bits over K = 2<sup>20</sup> proofs), 512-bit SHAKE256 digests; l<sub>2</sub> core-SVP block size b = 3878 at (d = 4096, κ = 1).

Run the standalone verifiers (Python 3 standard library only):

```bash
python3 security_budget.py      # prints: ALL ASSERTIONS PASSED
python3 sensitivity_ledger.py   # reproduces sensitivity, batch, and calldata gas ledgers
python3 scripts/revision_ledger.py
```

---

## 3. Repository Layout

| Path | Role |
|---|---|
| [`security_budget.py`](security_budget.py), [`sensitivity_ledger.py`](sensitivity_ledger.py) | Standalone exact-rational verifiers for the P128 security budget, partially splitting primes, weight-33 challenge set, sensitivity, and calldata gas ledgers |
| [`crates/`](crates/) | Core Rust workspace crates (`devirgo`, `folding`, `evm-relation`, `evm-relation-bench`, `rpc`, `pq-signing`, `baseline-harness`, `universal-relation`, `distributed-fri`, `publication-artifacts`) |
| [`src/`](src/) | Top-level binaries (`http_prover_node`, `bridge_prover`, `verify_load`, `admission_workload_gen`, `bench_unified`) and typed bridge statement/bundle modules |
| [`examples/`](examples/) | Standalone benchmark and folding drivers (`amb_gkr`, `strict_fold_scaling`, `research_fri_q_sweep`) |
| [`contracts/`](contracts/), [`test/`](test/), [`tests/`](tests/) | Solidity gateway contracts, Foundry tests, and Rust integration/soundness tests |
| [`fixtures/`](fixtures/), [`configs/`](configs/) | Public EVM bridge fixtures (`depth6.json`, `depth8.json`) and baseline configurations |
| [`fuzz/`](fuzz/) | Standalone `cargo-fuzz` workspace for four binary/bundle decoder targets |
| [`scripts/`](scripts/) | Reproducibility drivers, Kaggle session scripts, `perf` profiling, and verification checks |
| [`docs/experiments/`](docs/experiments/README.md) | Complete benchmark evidence index, reproduction runbook, commit provenance map, and timestamped captures |
| [`output/`](output/) | Archived Phase-0, August-2026 admission client logs, and baseline-comparison CSVs referenced by the index |

---

## 4. Experimental Artifacts

Every capture under [`docs/experiments/benchmark-evidence/`](docs/experiments/README.md) includes raw samples, machine metadata (`machine.json`), exact invocation commands, and a `SHA256SUMS` manifest (verified with `shasum -a 256 -c SHA256SUMS`).

| Experiment | Capture Directory | Environment | Protocol | Key Observed Results |
|---|---|---|---|---|
| Partially splitting ring kernel (d = 4096) | [`20261216-ring-kernel-partial-split`](docs/experiments/benchmark-evidence/20261216-ring-kernel-partial-split/README.md) | i5-11400H, 1 thread | 1 warm-up + 31 paired samples (`full`, `au`, `ternary`) | Exact-product NTT (`q1 = 2^64 - 95`, `q2 = 2^64 - 2463`): `full` (5 primes) **2.247 ms** (80.89×), `au` (3 primes) **1.621 ms** (105.58×), `ternary` (1 prime) **0.513 ms** (132.08×). 0 mismatches vs. schoolbook. |
| Full public AMB circuit (MPT D1) | [`20261207-amb-full-gkr`](docs/experiments/benchmark-evidence/20261207-amb-full-gkr/README.md) | i5-11400H, 1 thread | 1 warm-up + 10 fresh procs; 4 negative tests | 678 layers, 16.96M gates, 11 Keccak-f. `LB-TGK-2` prove/verify: 5,723.3 / 2,428.5 ms (2,527,049 B); Public GKR: 6,477.5 / 5,586.6 ms (1,566,301 B). 4/4 tamper cases rejected. |
| AMB with MPT D6 / D8 (local) | [`20261208-amb-mpt-depth`](docs/experiments/benchmark-evidence/20261208-amb-mpt-depth/README.md) | i5-11400H, 1 thread | 1 warm-up + 10 fresh procs; 4 negative tests | D6: 30.80M gates, 21 Keccak-f; D8: 36.34M gates, 25 Keccak-f. Verify `LB-TGK-2`: 3,686.7 / 4,234.9 ms; Public GKR: 8,046.4 / 8,959.0 ms. *(D6 prove had background-upload contention; see clean Kaggle rerun below.)* |
| AMB with MPT D6 / D8 (clean Kaggle rerun) | [`20261209-amb-mpt-depth-kaggle`](docs/experiments/benchmark-evidence/20261209-amb-mpt-depth-kaggle/README.md) | Kaggle Xeon @ 2.20 GHz, 1 thread | 1 warm-up + 10 fresh procs; 4 negative tests | Eliminates D6 contention: `LB-TGK-2` prove/verify D6 **17,117.5 ± 31.4 / 4,401.6 ± 33.7 ms**, D8 **18,152.2 ± 38.3 / 5,177.2 ± 22.0 ms**; Public GKR D6 **18,519.2 ± 78.5 / 9,332.4 ± 9.4 ms**, D8 **19,666.7 ± 41.5 / 10,800.3 ± 14.7 ms**. 4/4 tamper cases rejected. |
| Near-P128 Layer 1 (`LB-RSG-1`) | [`20261208-rs-gkr-layer1`](docs/experiments/benchmark-evidence/20261208-rs-gkr-layer1/README.md) | i5-11400H, 1 thread | 1 warm-up + 10 fresh procs | RS rate 1/16 before GKR, 𝔽<sub>p²</sub> GKR challenges, DEEP, batched FRI Q = 147. Verify medians: 848.2 ms (basic D6), 1,020.4 ms (basic D8), 2,791.7 ms (AMB D1), 5,014.5 ms (AMB D6), 5,896.8 ms (AMB D8). |
| Verifier CPU profile (`perf`) | [`20261208-verifier-profile`](docs/experiments/benchmark-evidence/20261208-verifier-profile/README.md) | i5-11400H, `perf` 4,999 Hz | 1 warm-up + 10 fresh procs, 6 cases | &gt;99.9% samples attributed (0.01% unattributed). Fixed-circuit hashing dominates: 72.6% (`LB-TGK-2` AMB D1), 74.89% (`LB-TGK-2` AMB D6), 75.18% (`LB-TGK-2` AMB D8), 77.8% (Public GKR AMB D1, hashed twice), 49.8% / 52.4% (`LB-RSG-1` D6 / AMB D1). FRI (Q = 147) is 3.0–9.3%. |
| Admission under 6 workloads | [`20261208-admission-tgk`](docs/experiments/benchmark-evidence/20261208-admission-tgk/README.md) | i5-11400H (disjoint cores) | 10 fresh servers/workload; request-ID join | 1,051,698 CSV rows joined on `x-request-id`. `executed = 0` across all trials for `malformed`, `high-entropy-random`, and `oversized-proof`. CPU before rejection: p50 131–667 µs, p99 870–2,097 µs. |
| Release load sweep | [`20261208-load-sweep-tgk`](docs/experiments/benchmark-evidence/20261208-load-sweep-tgk/README.md) | i5-11400H (disjoint cores) | 1/4/16 conn × 2–256 req/s, 10 trials/cell | 1 conn: ~1.7 req/s; 4 and 16 conn saturate at **5.2–5.3 verified req/s**; excess on 16 conn rejected with HTTP 503 (`queue_timeout`, 50 ms). |
| Strict Layer-2 fold (B = 64) | [`20261208-strict-fold-b64`](docs/experiments/benchmark-evidence/20261208-strict-fold-b64/README.md) | i5-11400H, 1 thread | 1 warm-up + 10 fresh procs (`chain:1`) | Total work cap raised from 4× to 5 × 65,536. Produce: 35,756.7 ms; verify: 7,632.1 ms; frame: 17,046,132 B (266,346 B/transfer); RSS: 269.8 MiB. |
| Nightstream `90f179e` (Group B) | [`20261208-nightstream-90f179e`](docs/experiments/benchmark-evidence/20261208-nightstream-90f179e/README.md) | Kaggle Xeon @ 2.20 GHz | 10 fresh procs + 10 in-process reps | Sparse (391,627 / 391,629 rows): prove 2,361.1 / 2,419.6 ms, verify 429.3 / 407.2 ms (6,191 B). Dense (4,000 rows): prove 17.5 / 16.9 ms, verify 4.0 / 3.9 ms (4,511 B). RSS ~4.58 GiB. |
| Decoder fuzzing | [`20261208-fuzz-kaggle`](docs/experiments/benchmark-evidence/20261208-fuzz-kaggle/README.md) | Kaggle Xeon @ 2.20 GHz | 4 targets × 3 parallel 8.5 h sessions | 25.5 CPU-hours per target; **0 crashes, timeouts, or OOMs** (libFuzzer default length ≤ 4,096 B). |
| Clean-commit GKR/FRI rerun | [`20261208-clean-rerun-gkr-fri`](docs/experiments/benchmark-evidence/20261208-clean-rerun-gkr-fri/README.md) | i5-11400H, 1 thread | Clean tree, 10 runs | Byte-identical proofs (same SHA3-256) with 7.6–15.5% lower runtimes than the earlier patched-tree capture. |
| Strict integration suite | [Integration checks](docs/experiments/benchmark-evidence/20261208-revision2-integration/README.md) | i5-11400H | 11 strict lanes | All lanes pass (`amb-solidity`, `committee`, `gkr`, `folding`, `fold-callers`, `amb-source`, `root-authority`, `root-sampler`, CLI smoke, fuzz graph, `rsg-fri`). |

For the complete index of all 22 captures, see [`docs/experiments/README.md`](docs/experiments/README.md). For the source-commit provenance table of archived captures, see [`docs/experiments/COMMIT-MAP.md`](docs/experiments/COMMIT-MAP.md).

---

## 5. Artifact Verification and Quick Start

### Prerequisites
- Linux x86-64 with `rustup` (toolchain `nightly-2025-03-06` is pinned in [`rust-toolchain.toml`](rust-toolchain.toml)).
- Python 3.10+ (standard library only) for security-budget, sensitivity, and reproduction scripts.
- Optional: `perf`, `taskset`, `systemd-run`, `/usr/bin/time`, and Foundry (`forge`) for full local re-benchmarking.

### Verify Security Budget, Checksums, and Saved Proofs (No Proving Required)

```bash
# 1. Verify P128 security budget and sensitivity ledger
python3 security_budget.py
python3 sensitivity_ledger.py
python3 scripts/revision_ledger.py

# 2. Verify SHA256SUMS across all archived evidence directories
for d in docs/experiments/benchmark-evidence/*/; do
  (cd "$d" && shasum -a 256 -c SHA256SUMS --quiet) && echo "OK: $d"
done

# 3. Verify P128 partially splitting ring kernel and weight-33 challenge sampler
cargo test -p folding crt_ntt
cargo run --release -p folding --example ring_kernel -- --degree 4096 --samples 31 --mode au

# 4. Build the AMB example binary and re-verify archived full-AMB proofs
cargo build --release --locked -p evm-relation-bench --example amb_gkr
B=target/release/examples/amb_gkr
D=docs/experiments/benchmark-evidence/20261207-amb-full-gkr/fixed
$B verify-tgk "$D/fixture.json" "$D/proofs/r01.tgk"
$B verify-gkr "$D/fixture.json" "$D/proofs/r01.gkr"
```

### Build and Run Workspace Tests

```bash
cargo test --workspace --locked
cargo test --locked --test soundness_tests
```

### Independent Reproduction

Step-by-step instructions to re-run every experiment from scratch are documented in [`docs/experiments/REPRODUCE.md`](docs/experiments/REPRODUCE.md).

---

## 6. Profiles and Disclosed Technical Boundaries

To keep theoretical analysis and empirical measurements strictly separated, results in this artifact obey the following scope boundaries:

1. **Host RLP parsing & synthetic 2-child MPT (`20261207-amb-full-gkr`, `20261208-amb-mpt-depth`, `20261209-amb-mpt-depth-kaggle`):** RLP offsets, nibble routing, compact paths, and header hash checks are authenticated on the host before circuit construction; the circuit pins static node bytes and verifies Keccak-f invocations and digest equalities. Depth-6 and depth-8 synthetic tries use 2-child branch nodes (83 B RLP), whereas Ethereum mainnet branches have up to 16 children (up to 532 B).
2. **`LB-RSG-1` vs. `P128` (`20261208-rs-gkr-layer1`):** `LB-RSG-1` draws GKR challenges in 𝔽<sub>p²</sub> (leaving the union-bound GKR sumcheck term ~19–21 bits short of 128 bits compared to 𝔽<sub>p⁸</sub>), uses three hash-chained SHAKE256 stages rather than one sequential sponge, draws FRI queries with replacement, and treats input wires as public (no hiding/witness commitment).
3. **Admission & load sweep (`20261208-admission-tgk`, `20261208-load-sweep-tgk`):** Both exercise the loopback HTTP verification route (`POST /api/v1/proof/verify-tgk`) without an on-chain gateway or settlement tier. In `oversized-proof` (9 MiB &gt; 8 MiB limit), a median of 87.5 client requests/trial encountered broken-pipe transport errors before server logging completed. The load sweep sets `BRIDGE_TGK_REPLAY_LOCK=0` to isolate pure verification throughput over the 240-frame pool.
4. **Cross-hardware baselines (`20261208-nightstream-90f179e`):** Nightstream `90f179e` Group-B workloads ran on a Kaggle Intel Xeon @ 2.20 GHz (4 vCPUs, 32 GiB RAM), whereas local captures ran on an Intel Core i5-11400H @ 2.70 GHz. Both Group-B workloads are bare reductions with no opening on synthetic/empty relations and are not directly comparable as full-bridge speedups.
5. **Decoder fuzzing (`20261208-fuzz-kaggle`):** Executed with libFuzzer's default length limit (≤ 4,096 B), exercising framing, headers, and early-rejection paths rather than full-size 0.4–17 MB proof payloads; `parse_bridge_binary_proof` plateaued at 40 edges.
6. **External reproduction:** No third party outside the author team has yet executed [`REPRODUCE.md`](docs/experiments/REPRODUCE.md).

---

## 7. Citation

Machine-readable citation metadata is provided in [`CITATION.cff`](CITATION.cff) and [`.zenodo.json`](.zenodo.json).

```bibtex
@software{latticebridge_2026,
  author    = {Tran, Tuan-Dung and Nguyen, Thai Cong},
  title     = {LatticeBridge: An Auditable Post-Quantum Lattice-Folding Architecture for Blockchain Bridges},
  year      = {2026},
  version   = {1.0.0},
  url       = {https://github.com/0xharryriddle/lattice-bridge}
}
```
