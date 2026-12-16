# Exact-product ring kernel for the partially splitting P128 primes ($d = 4096$)

Paired, single-threaded timing of [`crates/folding/examples/ring_kernel.rs`](../../../../crates/folding/examples/ring_kernel.rs) comparing [`mul_schoolbook`](../../../../crates/folding/src/crt_ntt.rs) and [`mul_crt_ntt`](../../../../crates/folding/src/crt_ntt.rs) in $R_q = (\mathbb{Z}/(q_1 q_2))[X]/(X^{4096}+1)$ with the partially splitting P128 primes:

- $q_1 = 2^{64} - 95 = 18{,}446{,}744{,}073{,}709{,}551{,}521 \equiv 33 \pmod{64}$
- $q_2 = 2^{64} - 2463 = 18{,}446{,}744{,}073{,}709{,}549{,}153 \equiv 33 \pmod{64}$

Both primes have multiplicative order 256 modulo 8192, so $X^{4096}+1$ splits into 16 irreducible factors of degree 256 modulo each prime. Because direct negacyclic NTTs modulo $q_1, q_2$ do not exist, `mul_crt_ntt` computes exact integer products of centred representatives via 1, 3, or 5 auxiliary 64-bit NTT primes ($\equiv 1 \pmod{8192}$), followed by Garner reconstruction with sign recovery and reduction modulo $q_1 q_2$.

**Environment.** Intel Core i5-11400H @ 2.70 GHz (12 logical CPUs, 15,688 MiB RAM), pinned to logical CPU 11 with `RAYON_NUM_THREADS=1`, release build (`rustc 1.87.0-nightly`, `2025-03-05`). Each mode ran 1 untimed warm-up followed by 31 paired samples alternating kernel execution order (`schoolbook` first on even samples, `crt_ntt` first on odd samples). Every sample verified bit-for-bit equality between `mul_schoolbook` and `mul_crt_ntt`. See [machine.json](machine.json) and [summary.json](summary.json).

## Results ($d = 4096$, $n = 31$ paired samples per mode, 0 mismatches)

| Mode | Operands | Auxiliary NTT primes | `mul_crt_ntt` median (ms) | SD (ms) | `mul_schoolbook` median (ms) | SD (ms) | Median speedup |
|---|---|---:|---:|---:|---:|---:|---:|
| `full` | uniform $\times$ uniform in $[0, q)$ | 5 | **2.247** | 0.227 | 186.124 | 6.138 | 80.89× |
| `au` ($A \cdot u$) | uniform $\times$ balanced base-$2^{16}$ digits | 3 | **1.621** | 0.231 | 164.423 | 14.711 | 105.58× |
| `ternary` | weight-33 challenges $\times$ weight-33 challenges (SHAKE256) | 1 | **0.513** | 0.102 | 68.823 | 5.323 | 132.08× |

**Scope.** This measures standalone canonical polynomial multiplication in $R_q$ (including input validation, allocation, twist tables, NTTs, and Garner reconstruction). It does not time a folding prover, range proof, or bridge proof. The earlier capture [`20261204T173502Z-fgcs-closure/ring/`](../20261204T173502Z-fgcs-closure/README.md) measured the superseded two-prime fully splitting modulus ($1.88\text{ ms}$ / $109.48\times$).

## Commands

```sh
cargo test -p folding crt_ntt
cargo build --release -p folding --example ring_kernel
for mode in full au ternary; do
  taskset -c 11 env RAYON_NUM_THREADS=1 target/release/examples/ring_kernel \
    --mode "$mode" --degree 4096 --samples 31 --warmup 1 > "samples_${mode}.csv"
done
shasum -a 256 -c SHA256SUMS
```
