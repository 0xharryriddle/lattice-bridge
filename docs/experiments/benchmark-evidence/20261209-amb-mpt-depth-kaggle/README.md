# Prove and verify of the public AMB circuit with storage and account proofs of MPT depth 6 and 8 (Kaggle CPU clean rerun)

This capture is a clean Kaggle CPU rerun of [`20261208-amb-mpt-depth`](../20261208-amb-mpt-depth/README.md) at commit `82f97e11c783890e139cd0f6b1cb0157c0c83b97`. It runs `LB-TGK-2` (committed-input tensor GKR, SHAKE256, M61 challenges) and public GKR (explicit inputs, statement-hash binding, then `GKRVerifier::verify_with_output_values`). Each operation has one warm-up and ten timed fresh processes, plus the four negative (tamper) tests per depth.

**Why CPU-only (GPU not applicable):** `amb_gkr` is pure CPU Rust with no CUDA or GPU kernel, so it runs on a Kaggle CPU worker (4 vCPU, 32 GiB RAM) with `RAYON_NUM_THREADS=1`.

**Elimination of the `20261208-amb-mpt-depth` depth-6 anomaly:** In [`20261208-amb-mpt-depth`](../20261208-amb-mpt-depth/README.md), unrelated background uploads on the local machine coincided with depth-6 prove runs, inflating depth-6 prove medians above depth 8 and producing large standard deviations (1,122.4 ms for `LB-TGK-2` prove and 2,032.5 ms for public GKR prove). On this clean, isolated Kaggle Xeon run, those outliers vanish: depth-6 prove standard deviations drop to 31.4 ms and 78.5 ms, and depth-8 medians exceed depth-6 medians monotonically across all four operations.

**Not shown:** P128, hiding, folding, settlement, on-chain cost. Every input wire is public and the fixtures are synthetic.

**Environment.** Code commit `82f97e11c783890e139cd0f6b1cb0157c0c83b97` (185 Rust build-input files verified against `manifest.tsv` Git blob SHA-1; Nightstream `90f179e` served from a verified git bundle). Kaggle kernel `nguyenthaicong/lb-amb-mpt-depth` (dataset `nguyenthaicong/lb-amb-depth-src`), machine: `Intel(R) Xeon(R) CPU @ 2.20GHz`, 4 logical CPUs, 32,098 MiB RAM, Linux `6.18.55+`. Build: `rustc 1.87.0-nightly (30f168ef8 2025-03-05)` (`nightly-2025-03-06`), `--release --locked`. Each process ran sequentially with `RAYON_NUM_THREADS=1`; peak RSS is Linux `os.wait4` `ru_maxrss`. See [machine.json](machine.json).

## Fixtures and circuits

| Quantity | Depth 6 | Depth 8 |
|---|---:|---:|
| Layers | 678 | 678 |
| Gates (all layers) | 30,799,913 | 36,335,657 |
| Input wires (all public) | 25,220 | 29,572 |
| Zero residuals (honest) | 29,884 | 35,260 |
| Keccak-f permutations | 21 | 25 |
| Account / storage node preimages (bytes) | 5x83 + 105 / 5x83 + 66 | 7x83 + 104 / 7x83 + 65 |

Per-layer gate counts are in `d6/layers.csv` and `d8/layers.csv`.

## Results (n = 10 accepted runs per row; 0 failures)

| Depth | Operation | Median (ms) | Std dev (ms) | Proof bytes | Peak RSS (MiB) |
|---|---|---:|---:|---:|---:|
| 6 | `LB-TGK-2` prove | 17,117.5 | 31.4 | 2,903,369 | 2,243.1 |
| 6 | public GKR prove | 18,519.2 | 78.5 | 1,663,805 | 2,236.8 |
| 6 | `LB-TGK-2` verify | 4,401.6 | 33.7 | 2,903,369 | 1,422.4 |
| 6 | public GKR verify | 9,332.4 | 9.4 | 1,663,805 | 1,419.1 |
| 8 | `LB-TGK-2` prove | 18,152.2 | 38.3 | 2,909,513 | 2,544.9 |
| 8 | public GKR prove | 19,666.7 | 41.5 | 1,670,717 | 2,538.2 |
| 8 | `LB-TGK-2` verify | 5,177.2 | 22.0 | 2,909,513 | 1,676.1 |
| 8 | public GKR verify | 10,800.3 | 14.7 | 1,670,717 | 1,673.1 |

- **Circuit construction:** Prove times exclude circuit construction (`circuit_build_ms` median across 40 non-warmup runs: 1,171.8 ms at depth 6 and 1,354.5 ms at depth 8).
- **Proofs:** Only `r01` proofs (`r01.tgk`, `r01.gkr`) are archived; SHA-256 hashes of all 22 generated proofs per depth (`warmup` + `r01..r10` for both `tgk` and `gkr`) are recorded in `d6/proofs/all-proofs.sha256` and `d8/proofs/all-proofs.sha256`.

## Negative tests (all 4 in-circuit tamper cases rejected at both depths)

| Case | Non-zero residuals, d6 / d8 | All verifiers reject |
|---|---:|---|
| `statement_word` | 1 / 1 | `true` |
| `storage_word` | 2 / 2 | `true` |
| `keccak_preimage_byte` | 133 / 123 | `true` |
| `storage_leaf_rlp_byte` | 132 / 124 | `true` |

See `d6/negative.json` and `d8/negative.json`.

## Verification

```sh
sha256sum -c SHA256SUMS   # inside this directory
```
