# Prove and verify of the complete public AMB source circuit

The public AMB source circuit had previously only been *evaluated*. This capture **proves and verifies** it, with ten timed fresh processes per operation after one warm-up, in two ways:

- `LB-TGK-2`: committed-input tensor GKR, SHAKE256 transcript, non-hiding Fp2 tensor opening;
- public GKR: an explicit-input `GKRProofBundle`, checked by statement-hash binding and then `GKRVerifier::verify_with_output_values`.

It also records four tamper cases. Every input wire is public, and the fixture is synthetic. This is not P128, a fold, a signature or a settlement.

**Environment.** All runs used code commit `8ff89dca00c64a2820ee214f1ba1a15a7ba72b93` on an 11th Gen Intel Core i5-11400H @ 2.70 GHz (12 logical CPUs, 15,688 MiB RAM). Each process was pinned to logical CPU 11 with `RAYON_NUM_THREADS=1`. Each ran inside `systemd-run --user --scope -p MemoryMax=6G -p MemorySwapMax=0`, with rustc 1.87.0-nightly (2025-03-05) in a release build. RSS is GNU `time -v` maximum resident set size. See [machine.json](machine.json).

## Circuit

| Quantity | Value |
|---|---:|
| Layers | 678 |
| Gates (all layers) | 16,960,553 |
| Input wires (all public) | 14,340 |
| Zero residuals (outputs) | 16,444 |
| Keccak-f permutations | 11 |
| Gate types | Relay 15,260,134 · Xor 1,262,144 · Naab 413,808 · Input 14,340 · Minus 7,531 · Not 2,541 · Add 55 |

Gates per layer are in [fixed/layers.csv](fixed/layers.csv): 678 rows, minimum 14,340, median 22,268, maximum 43,197. The 11 Keccak-f permutations cover these preimages:

| Preimage | Bytes | Keccak-f |
|---|---:|---:|
| Execution header RLP | 500 | 4 |
| Source contract address | 20 | 1 |
| Mapping preimage (nonce, slot zero) | 64 | 1 |
| Hashed slot | 32 | 1 |
| Account trie leaf | 108 | 1 |
| Storage trie leaf | 69 | 1 |
| ABI-encoded `Vars` | 256 | 2 |

The fixture is `synthetic_amb_storage_witness`. Both tries have one leaf (MPT depth 1). See [fixed/fixture.json](fixed/fixture.json) and [fixed/info.json](fixed/info.json).

## Results (n = 10 accepted runs each, no rejection)

| Operation | Median (ms) | Std dev (ms) | Proof bytes | Peak RSS (MiB) | Verdict |
|---|---:|---:|---:|---:|---|
| `LB-TGK-2` prove (evaluate, commit, GKR, opening) | 5,723.3 | 599.6 | 2,527,049 | 1,197 | — |
| Public GKR prove (evaluate, GKR) | 6,477.5 | 214.4 | 1,566,301 | 1,194 | — |
| `LB-TGK-2` verify | 2,428.5 | 115.4 | 2,527,049 | 787 | 10/10 accept |
| Public GKR verify (decode, statement hash, verifier) | 5,586.6 | 171.5 | 1,566,301 | 785 | 10/10 accept |

- **Circuit construction** takes about 0.35 s per process (median 346 ms). It is reported separately (`circuit_build_ms`) and excluded from the times above.
- **Public GKR verification splits in two.** The statement-hash check (SHA3-256 over the bincode circuit and inputs) has median 2,175 ms, 39% of the total. The arithmetic verifier, which reads the explicit inputs, has median 3,419 ms.
- **Raw data.** All rows, including warm-ups, are in [samples.csv](samples.csv). Raw tool outputs are in [samples.jsonl](samples.jsonl).
- **Proofs.** Only the `r01` proofs are kept. SHA-256 for every generated proof is in [fixed/proofs/all-proofs.sha256](fixed/proofs/all-proofs.sha256).

## Negative tests (all four rejected)

[fixed/negative.json](fixed/negative.json) applies each mutation to the verifier's input assignment. The proof bytes and the circuit stay the same.

| Case | Mutation | Non-zero residuals | Honest prover | `LB-TGK-2` verify | GKR statement binding | Public GKR verifier |
|---|---|---:|---|---|---|---|
| Statement word | packed statement word 0 + 1 | 1 | refuses | reject | reject | reject |
| Storage word | one bit of the storage word | 2 | refuses | reject | reject | reject |
| Keccak preimage byte | one bit of header RLP byte 100 | 132 | refuses | reject | reject | reject |
| Storage-leaf RLP byte | one bit of the leaf list-prefix byte | 112 | refuses | reject | reject | reject |

The same edits were also made to the **source bytes** before any circuit was built. Host preprocessing rejects three of them:

- the storage word: `storage proof does not contain the canonical RLP of the message hash`;
- the header byte: `execution header hash mismatch`;
- the leaf byte: MPT root mismatch.

The changed statement ID passes preprocessing, because it is caller-selected. The `LB-TGK-2` verifier then rejects the original frame.

## What the circuit checks and what the host checks

**Inside the circuit**

- Keccak-f over every preimage listed above.
- Every static byte of each trie node, the header projection and the account RLP is pinned bit by bit to its public value.
- Child-digest bytes are only constrained to be bits. They are then bound by equality to the child's Keccak output.
- `stateRoot` in the header equals the account-trie root. `storageRoot` in the account RLP equals the storage-trie root.
- The storage value's RLP prefix is pinned. Its integer bytes equal the low bytes of `keccak(Vars)`, and the omitted leading bytes are zero.
- The statement ID is packed into 7-byte words and checked against verifier literals.

**On the host, before the circuit exists** (`crates/evm-relation/src/amb.rs::authenticate`, `crates/evm-relation/src/mpt.rs`)

- RLP parsing: item offsets, lengths, and which node and byte range hold the value.
- Canonical account fields and a minimal storage integer.
- Nibble routing and compact (hex-prefix) path checks.
- `keccak(header) = header_hash` and `header.stateRoot = state_root`.
- Size and Keccak-block limits.

The circuit is built *for* these authenticated offsets. It does **not** parse RLP or route nibbles itself. A different trie shape requires a different circuit.

## Command

From the repository root at commit `8ff89dc`:

```sh
L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
flock -x $L/cpu.lock python3 -B scripts/run_amb_gkr_evidence.py \
  docs/experiments/benchmark-evidence/20261207-amb-full-gkr fixed
```

The script builds `cargo build --release --offline --locked -p evm-relation-bench --example amb_gkr`. It refuses to run with uncommitted code changes. It writes `SHA256SUMS`, which this README postdates; the hashes were recomputed after adding it.

**Not shown here:** P128 parameters, Fp8 GKR challenges, an MPT deeper than one node (see `20261208-amb-mpt-depth`), hiding, folding, any on-chain cost or an independent machine.
