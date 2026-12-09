# Layer 1 as close to P128 as this code base allows: `LB-RSG-1`

`LB-RSG-1` (`crates/devirgo/src/rs_gkr.rs`) is a research Layer-1 frame. It replaces the tensor opening of `LB-TGK-2` with a Reed–Solomon commitment, a DEEP quotient and FRI, using P128's FRI parameters:

1. **RS commitment before any challenge.** The padded input wires are the coefficients of `f`. Its rate-1/16 Reed–Solomon word on an order-`16n` subgroup of Fp2 is committed with a SHAKE256-512 Merkle tree. The root enters the statement digest, and therefore the GKR transcript, before the first GKR challenge.
2. **GKR with Fp2 challenges.** GKR runs on a SHAKE256 transcript whose challenges are uniform in Fp2: both coordinates are rejection-sampled, which the unit test asserts. `LB-TGK-2` keeps base-field M61 challenges and is unchanged.
3. **Quotient commitments.** Each terminal claim `f~(r) = c` becomes a univariate identity with quotients `A` and `S`. The four quotient words are committed after GKR.
4. **DEEP point.** One out-of-domain DEEP point `z` in Fp8 is drawn. The verifier checks both identities at `z` and recomputes `f(z)` from the public wires.
5. **Batched FRI.** One batched DEEP combination is proved to have low degree by binary FRI: Fp8 folding challenges, rate 1/16, **147 queries**. At every query, all five words are opened and the combination is recomputed.

It is **not** P128 and carries no security claim. All wires are public.

**Environment.** Commit `3c1c067b9a7eece3217f80e0c7a38cf7bb2788a5`. Its code equals `1e83a79`, which introduced the Fp2 challenges. Machine: Intel Core i5-11400H @ 2.70 GHz, 12 logical CPUs, 15,688 MiB RAM. Each process ran pinned to logical CPU 11 with `RAYON_NUM_THREADS=1`, inside `systemd-run --user --scope -p MemoryMax=7G -p MemorySwapMax=0`. One warm-up, then ten timed fresh processes per row. See [machine.json](machine.json).

## Results (n = 10 accepted runs per row; no failure)

| Fixture | Circuit | Prove median (ms) | sd | Verify median (ms) | sd | Frame bytes | Peak RSS prove / verify (MiB) |
|---|---|---:|---:|---:|---:|---:|---:|
| `depth6` | basic seed-42 EVM fixture, D6 | 6,212.1 | 45.7 | 848.2 | 2.8 | 2,889,625 | 465 / 229 |
| `depth8` | basic seed-42 EVM fixture, D8 | 6,720.7 | 14.3 | 1,020.4 | 10.0 | 2,902,041 | 521 / 281 |
| `fixed` | full public AMB, MPT depth 1 (16.96 M gates) | 10,706.1 | 21.4 | 2,791.7 | 6.0 | 3,924,153 | 1,272 / 788 |
| `d6` | public AMB, MPT depth 6 (30.80 M gates) | 21,258.6 | 89.1 | 5,014.5 | 16.7 | 4,246,137 | 2,330 / 1,422 |
| `d8` | public AMB, MPT depth 8 (36.34 M gates) | 22,357.7 | 48.1 | 5,896.8 | 10.1 | 4,252,281 | 2,630 / 1,676 |

**What the timers cover.** Prove includes circuit evaluation, the RS commitment, GKR, the quotient commitments, DEEP and FRI. Neither timer includes circuit construction, which is reported separately as `circuit_build_ms` in [samples.jsonl](samples.jsonl).

**Frame composition** (from the verifier's `frame_parts`):

| Fixture | log2 n (wires) | log2 domain | GKR arithmetic B | FRI B | 5-word openings B | Queries |
|---|---:|---:|---:|---:|---:|---:|
| `depth6` | 14 | 18 | 345,424 | 1,649,729 | 893,760 | 147 |
| `depth8` | 14 | 18 | 357,840 | 1,649,729 | 893,760 | 147 |
| `fixed` | 14 | 18 | 1,379,952 | 1,649,729 | 893,760 | 147 |
| `d6` | 15 | 19 | 1,466,608 | 1,838,017 | 940,800 | 147 |
| `d8` | 15 | 19 | 1,472,752 | 1,838,017 | 940,800 | 147 |

The FRI and opening bytes depend only on the input width. The GKR bytes grow with the circuit.

**Comparison with `LB-TGK-2` on the same circuits.**

| Circuit | Capture | `LB-TGK-2` prove (ms) | `LB-RSG-1` prove (ms) | `LB-TGK-2` verify (ms) | `LB-RSG-1` verify (ms) |
|---|---|---:|---:|---:|---:|
| AMB depth 1 | `20261207-amb-full-gkr` | 5,723 | 10,706 | 2,429 | 2,792 |
| AMB depth 6 | `20261208-amb-mpt-depth` | 10,071 | 21,259 | 3,687 | 5,014 |
| AMB depth 8 | `20261208-amb-mpt-depth` | 9,506 | 22,358 | 4,235 | 5,897 |

## Parameters that still differ from P128

| Parameter | P128 (manuscript Table `tab:parameter-profile`) | `LB-RSG-1` (this capture) |
|---|---|---|
| GKR challenge field | Fp8 | **Fp2**. See the bit-loss estimate below. |
| Fiat–Shamir | one sequential SHAKE256 sponge, 512-bit outputs | **Three SHAKE256 stages (GKR, PCS, FRI)**, hash-chained rather than one sponge. Digests are 512-bit. |
| FRI rate / arity / Q | 1/16 / 2 / 147 | same: 1/16 / 2 / 147 |
| FRI domain | subgroup of Fp2*, \|D0\| ≤ 2^26 | subgroup of Fp2*, \|D0\| = 2^18 (`depth*`, `fixed`) or 2^19 (`d6`, `d8`) |
| FRI query positions | not specified beyond Q | drawn **with replacement**; no grinding / proof of work |
| FRI final layer | not specified | one constant on a 16-point domain |
| Polynomial commitment | opening of the GKR input claim | RS word of the public inputs + one DEEP point + batched FRI. The wires are public, so the verifier recomputes `f(z)` itself; nothing is hiding and no witness is committed. |
| Composed soundness | conditional budget (manuscript) | **none claimed** for this composition |
| Layer 2, ring, lattice modulus, digits, norms | d=4096, q1·q2 ≈ 2^128, … | **not run**: this is Layer 1 only |
| Statement | EVM bridge relation | public AMB source circuit or basic EVM fixtures; synthetic, two-child MPT branches |

### Bit loss from Fp2 GKR challenges

The bound used here is a union bound over the GKR sumchecks, not a composed knowledge bound:

$$\varepsilon_{\text{GKR}} \lesssim \frac{4\sum_i b_i + (L-1) + b_{\text{out}}}{|\mathbb F|}$$

Each non-input layer contributes two degree-2 sumchecks over `b_i` predecessor variables, one claim combination, and the output point.

| Circuit | Σ b_i | L − 1 | Fp2 (p² ≈ 2^122) | Fp8 (p^8 ≈ 2^488) | M61 base field (`LB-TGK-2`) |
|---|---:|---:|---:|---:|---:|
| AMB depth 1 | 10,273 | 677 | 2^-106.6 | 2^-472.6 | 2^-45.6 |
| AMB depth 6 | 10,950 | 677 | 2^-106.6 | 2^-472.6 | 2^-45.6 |
| AMB depth 8 | 10,998 | 677 | 2^-106.6 | 2^-472.6 | 2^-45.6 |
| basic D6 / D8 | 2,571 / 2,668 | 170 | 2^-108.6 / 2^-108.6 | — | — |

How the inputs were obtained:

- AMB values come from `layers.csv`.
- For the basic fixtures, L − 1 and Σ b_i are counted from the archived public-GKR bundles `output/benchmark-evidence/20261204T173502Z-fgcs-closure/gkr/fips202/r01-d{6,8}/depth*-basic/proof.bundle.json` (`layer_proofs` and phase-1 rounds). They reproduce this capture's GKR arithmetic bytes exactly: `16 + Σ(96 + 128·b_i)` = 345,424 / 357,840. The bound assumes `b_out ≤ 16`.

So Fp2 challenges leave this term about **19–21 bits short of 128**. Fp8 challenges would remove the gap. The M61 column shows that `LB-TGK-2`'s base-field challenges are far weaker on this term. `LB-TGK-2` was not changed in this revision.

## Command

```sh
L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
flock -x $L/cpu.lock python3 -B scripts/run_amb_gkr_evidence.py docs/experiments/benchmark-evidence/20261208-rs-gkr-layer1 \
  fixtures/evm-bridge/depth6.json fixtures/evm-bridge/depth8.json fixed d6 d8 --ops prove-rsg,verify-rsg --mem-max 7G
```

Unit tests, all passing at `1e83a79`: `cargo test --release -p devirgo --lib -- rs_gkr research_fri tensor_gkr shake` (19 tests, including one flipped bit in every frame region and the Fp2-coordinate assertion); full `devirgo` lib, 155 tests.
