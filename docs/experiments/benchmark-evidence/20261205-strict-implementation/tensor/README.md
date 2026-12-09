# Committed-input GKR on two public state-inclusion fixtures

The new `LB-TGK-1` verifier accepted all 20 freshly generated proofs (10 processes per depth). Two additional verifier-only processes accepted the retained first originals without generating a proof. There are **two distinct synthetic `basic` fixtures**, both seed 42, and one distinct proof digest per fixture. These are measurements of the research GKR and tensor opening together, not of a complete bridge transfer.

| Depth | Real inputs, all public | Residuals, all zero | Whole frame (bytes) | Prove median [min, max] ms | Verify median [min, max] ms |
|---|---:|---:|---:|---:|---:|
| D6 | 11,705 | 14,222 | 1,492,521 | 1,424.17 [1,365.26, 1,672.54] | 756.12 [735.28, 918.95] |
| D8 | 13,881 | 16,910 | 1,504,937 | 1,888.62 [1,816.00, 2,211.80] | 912.87 [880.58, 1,008.98] |

The verifier was given every real input wire in index order and an externally specified zero for every real output. `tensor_gkr::prove` evaluated the circuit and compared its actual outputs with those zeros before proving. `tensor_gkr::verify` bound the external context, public wires, zero outputs, verifier-owned circuit and full input commitment, replayed the GKR arithmetic, and verified an opening at **both** resulting terminal points. This is non-hiding. No historical GKR envelope, statement-only hash timer, FRI proof, full AMB circuit, lattice fold, signer, chain checkpoint or settlement was used. These two instances do not establish general circuit correctness, a security level (including P128), production latency, or independent-machine replication.

## Bytes and timing boundaries

Each frame consists of its eight-byte tag, 64-byte pre-challenge root, 345,424 (D6) or 357,840 (D8) bytes of GKR arithmetic, and **1,147,025 bytes of tensor opening**. Both padded input tables have 16,384 elements (128 rows by 128 coefficients), with 512 encoded columns. Every one of the 128 original rows is disclosed, including suffix padding. Opening accounting: 8-byte tag + 6,147 bytes for three combination rows + 262,784 bytes for the disclosed original rows + 878,086 bytes for the authenticated column frames. The **334 draws are shared, with replacement**, not 334 distinct columns or three independent query sets. D6 had 231 distinct columns, D8 had 247. `check.py` parsed each retained frame and independently rehashed all 334 length-nine paths to its root; this supplemental byte check is not a separate implementation of GKR.

- **Prove:** wall time for `tensor_gkr::prove`, including input commitment, circuit/statement binding, circuit evaluation and residual check, GKR proof, both terminal openings, and complete frame construction.
- **Verify:** wall time for `tensor_gkr::verify` on original frame bytes, including parse, statement/circuit hashing, GKR transcript reduction, authenticated tensor opening and original frame digest. Prover/verifier constructors, file I/O, fixture preparation, and independent replay do not enter these two medians. Measured verification used original in-memory bytes; replay read the saved bytes from disk in a fresh process, before starting its verification timer.
- **Preparation:** median witness generation (D6/D8) 0.121/0.119 ms; circuit and input construction 70.16/82.74 ms. Fixture descriptor read/parse, assembling the public wire list, and allocating external output zeros are outside these timers. Exact values, ranges and sample SDs are in `run.json`. The two standalone original-file replays took 747.45/912.55 ms of verification; they are **not** extra samples in the medians.
- **Order:** one new process for each cell, even blocks D8/D6 and odd blocks D6/D8; no warm-up was excluded. The two independent replays followed the first pair. `samples.csv` contains exactly 20 measured and two replay rows; `attempts.jsonl` also records one refused prelaunch. `raw/` holds original JSON stdout, stderr, whole-process GNU time/RSS and guard records. Only the first proof per depth was kept; subsequent digests were computed from each newly written file before it was removed. Matched digests are deterministic results, not substituted samples.

## Build, host and resource guard

The measured executable (`research_tensor_gkr`) SHA-256 is `4f8897ba18f87afa3b20ca3f79d9611b2926eaf5d8dbf6335236a4dc7e2cb9a4`. It was built from the captured working tree, not clean base `95b53d7a9c051181e0ec727734405d391781c74c`. `build/sources.sha256` covers 72 inputs, including the two crate source trees, example, manifests, lockfile, Rust/Cargo configuration and fixture descriptors; their actual bytes are in `build/sources.tar.gz`. The example SHA-256 is `7d9ca7c64157a195b6a4a8616387a2dc627af8418899f937e8af337888a2e2b6`.

The binary predates a later AMB-only input-budget change. Its archived `crates/evm-relation/src/amb.rs` SHA-256 is `7054538be0c80287661c8936ef5c731daee8c66d1397e51eb8669cd85cd57fe7`; `crates/evm-relation/src/ir/circuit.rs` is `ec4ac8a0908b57a903d2ea62c1cbfba6fa2ecd2cad0ade34f49a9d7bdb26e88d`. The measured `basic` path did not exercise that AMB overload. The archived sources and captured binary, not a later checkout, identify these measurements. If a current source check differs, inspect/unpack `build/sources.tar.gz` in a separate disposable checkout; never overwrite a shared tree or describe a later build as the measured binary.

Pinned rustc `1.87.0-nightly (30f168ef8 2025-03-05)`, LLVM 20.1.0, `x86_64-unknown-linux-gnu`; full identifiers and compiler digest are in `build/toolchain.txt`. Under `build.lock` and shared `cpu.lock`, `cargo build -p evm-relation --release --lib --offline --locked -j1` freshly rebuilt both `devirgo` and `evm_relation` (`cargo_fresh: false` in `build/selected.json`). The example was then linked directly with the pinned rustc using the exact Cargo-selected release libraries and matched dependency fingerprints, without building the root, folding, or the rest of the bench crate. Flags: `-C opt-level=3 -C lto=fat -C codegen-units=1 -C target-cpu=native -C strip=debuginfo`. Exact args, resolved rlib digests, Cargo artifact stream and build stderr are in `build/`. The targeted library build with cached dependencies took 10.29 s, and linking the example 6.89 s; these are **not** clean-build timings or proof timings.

Intel Core i5-11400H, Linux `7.0.0-44-generic`, logical CPU 11, `RAYON_NUM_THREADS=1`. Timings used the exclusive `cpu.lock`, released after each invocation. Rootless cgroup v2 memory ceilings (including guard and cache; not peak RSS): build 512 MiB, D6 464 MiB, D8 560 MiB; no swap. Guard required at least 1.1 GiB RAM plus the cgroup limit and 32 MiB at launch, and at least 2 GiB plus 256 MiB free disk. It sampled every 0.2 s and stopped before either floor with an additional safety margin. Admitted operations' minimum sampled available RAM/disk were 1,369,862,144/6,718,808,064 bytes; sampling is not a continuous host-wide guarantee. Maximum measured **process** RSS was 342,524/445,944 KiB for D6/D8. No scope OOM kills.

The first D8 block-8 attempt had 1,785,982,976 bytes available, below its 1,801,872,999-byte admission threshold: guard exit 75, no target process launched and no proof/timing claimed. No CPU lock was held during the interruption. After headroom recovered, the captured binary, CPU/kernel identity fields and completed slots were checked (`resume.json`); only the six not-yet-completed measured cells were run, with unchanged limits. About 18 minutes separate the denial and resumed block, so system load and cache conditions need not have been stationary. Both original time segments and the refusal remain in the record.

## Check and replay locally

SHA-256 entries are relative to the capture directory. `SHA256SUMS` seals only source, data and build records; it deliberately excludes the native executable. These read-only checks compare every successful CSV field with the raw Rust JSON plus independently recorded process/digest fields, verify schedule and attempts, parse both originals and check the archived source manifest. In a source/data-only packet the binary SHA-256 is cross-checked against the recorded run identities, **not** independently measured or executed. When the binary is present its actual bytes must match, even without `--require-binary`.

```bash
D=output/benchmark-evidence/20261205-strict-implementation/tensor  # or the extracted tensor/ directory
(cd "$D" && sha256sum --check --quiet SHA256SUMS)
python3 -IB "$D/check.py" "$D" | cmp - "$D/run.json"
```

The host-only `SHA256SUMS.host` seals the portable manifest and the native binary. In the original capture, `(cd "$D" && sha256sum --check --quiet SHA256SUMS.host)` and `python3 -IB "$D/check.py" "$D" --require-binary` also require that executable. Neither command re-executes the proof verifier.

The following runs the actual compiled verifier on the original proof files, without re-proving, using the same ownership, affinity, reserve and deadlines. It writes only into a fresh temporary directory. The archived binary uses the build host's native CPU features (`host.json`); rebuild rather than executing it on an incompatible CPU.

```bash
set -euo pipefail
D=output/benchmark-evidence/20261205-strict-implementation/tensor
L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
T=$(mktemp -d)
for d in 6 8; do
    if [ "$d" = 6 ]; then cap=464M; else cap=560M; fi
    flock -w 60 -x "$L/cpu.lock" \
        systemd-run --user --quiet --scope -p "MemoryMax=$cap" -p MemorySwapMax=0 -p TasksMax=32 -- \
        env RAYON_NUM_THREADS=1 /usr/bin/taskset -c 11 /usr/bin/python3 -IB "$D/guard.py" "$T/d$d.guard.json" 35 \
        "$D/research_tensor_gkr" --verify "$D/proofs/depth$d.json" "$D/proofs/depth$d.tgk" > "$T/d$d.json"
    jq -e '.accepted == true and (.prove_including_evaluate_commit_open_ms == null)' "$T/d$d.json"
done
```

To rebuild from a checkout containing the exact archived source and the already-cached dependencies, check the source manifest first, then use a **new** capture directory. `build.sh` reconstructs the targeted Cargo/rustc pipeline, `measure.py` the balanced process schedule. A refusal remains in its ledger; `--resume` may be used only if headroom returns and skips every accepted slot. Neither script needs network access. `build/measure.initial.py` is the original scheduling script used before the recorded refusal; `measure.py` adds the continuation step only.

```bash
sha256sum --check --quiet "$D/build/sources.sha256"
NEW=$(mktemp -d -p "$PWD/output/benchmark-evidence" tensor-rebuild.XXXXXX)
bash "$D/build.sh" "$NEW"
python3 -IB "$D/measure.py" "$NEW"
```
