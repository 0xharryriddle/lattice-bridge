# SHAKE256 GKR with a pre-challenge tensor commitment

This capture concerns two synthetic, public seed-42 `basic` state-inclusion fixtures. The versioned example uses `LB-TGK-2` for default proving and `--verify`, with the SHAKE256 GKR challenge transcript. Only the explicit `--verify-legacy` path uses the old Poseidon `LB-TGK-1` reader. The external fixture context is SHA3-512 of `LB/public-fixture/tensor-gkr/v2/depth{6|8}/seed42` (literal decimal depth); explicit legacy replay uses `v1` in that same position. The wire opening is the non-hiding `LB-TPC-1` at the two replayed terminal points. This is not P128, FRI, a full AMB relation, a lattice fold, signer authentication, settlement, or a network measurement.

## Results

All **20 freshly generated V2 proofs** were accepted (ten per depth); two separate verifier-only processes read and accepted the retained originals. All 22 scheduled V2 calls were admitted, with no failures or reused samples.

| Depth | Public wires | Verified zero residuals | Whole frame (bytes) | Prove median [min, max] ms | Verify median [min, max] ms |
|---|---:|---:|---:|---:|---:|
| D6 | 11,705 | 14,222 | 1,492,521 | 1,241.76 [1,210.08, 1,342.71] | 595.16 [591.39, 634.21] |
| D8 | 13,881 | 16,910 | 1,504,937 | 1,704.80 [1,673.51, 1,842.03] | 729.56 [724.56, 796.67] |

Both fixtures disclosed all 128 original rows of a 128-by-128 padded coefficient table. Each 1,147,025-byte opening contains an 8-byte tag, 6,147 bytes for three combination rows, 262,784 bytes for original rows, and 878,086 bytes for **334 shared draws with replacement** from 512 columns (nine siblings per draw). The retained D6 frame contained 238 distinct drawn columns; D8 contained 240. The full frames add 72 bytes for tag and root, and 345,424/357,840 bytes of GKR arithmetic. Identical size to a V1 frame does not mean identical proof: the retained V2 SHA-256 values are `e3ebcce0d9c3e0795d58dea8051292b5945da031e38744779bacc98f3bf5ad05` (D6) and `7ade4c16d6e0f289c533e41e1bd415ea7a8758d6ad831609d08080b1ecfe722d` (D8). Ten newly written V2 frames per depth produced the same digest for that fixture.

Independent original-file verification took 634.83 ms (D6) and 775.89 ms (D8), not counted in the medians. In six separate compatibility invocations, the two published V1 originals were accepted by `--verify-legacy` and rejected by `--verify`; the two V2 originals were rejected by `--verify-legacy`. All four negative cases returned exit 1 at the native version check, not a guard failure. The V1 invocations are one-off compatibility checks; none enters the V2 timing table. No fallback or equivalence of V1 and V2 transcripts is implied.

Witness generation medians were 0.113/0.116 ms; circuit/input construction medians were 63.05/78.03 ms (D6/D8). Process peak RSS across measured calls reached 342,484/446,028 KiB. The targeted release library build took 10.06 s; the example link took 6.46 s. The measured executable SHA-256 is `7e0b6a10ccc23838120365ea4a7ed0508bd06a5445ae03a19b8881b701dc14a1`. Across the build, measurement/replay schedule and six dispatch calls, minimum sampled available RAM was 8,955,883,520 bytes and disk was 7,886,270,464 bytes; no cgroup OOM kills occurred. Historical V1 and current V2 runs were not a paired performance comparison.

## What the clocks cover

- **Prove:** `tensor_gkr::prove` commits the actual input wires, binds the circuit and external statement, evaluates the circuit and checks every real output against the requested zero, proves the GKR arithmetic and writes the two-point tensor opening into the frame.
- **Verify:** `tensor_gkr::verify` parses the original bytes, reconstructs the bound statement from the external circuit, all real input declarations and expected zero outputs, replays GKR, and verifies the authenticated opening. It does **not** call `verify_for_folding` or compute the folding-specific original-frame digest. The capture's SHA-256 of the complete emitted frame is computed separately after file I/O. Constructors, file I/O and fixture setup are outside the two proof timers. Fresh-process file replay does not call the prover and is not a new sample in the generation/verification medians.
- **Preparation:** separate `fixture_witness_ms` and `circuit_build_ms` cover deterministic witness generation and circuit/input construction respectively. Input descriptor parsing, public list assembly and allocating the expected zero vector are not included. All millisecond timers are monotonic wall time. Whole-process time and maximum RSS (KiB) are recorded separately by GNU time. Local compiler/linker timing is never reported as proof time.
- **Schedule:** one fresh process per cell; ten blocks, with D6/D8 on odd blocks and D8/D6 on even blocks. Independent `--verify` processes follow the first pair. First proof originals are retained under `proofs/`; every other successful run's digest comes from its newly written file, not a prior sample. See `attempts.jsonl` for actual launches, refusals or exits, `samples.csv` for successes, `raw/` for original process records, and `compat/` for explicitly separate version-dispatch checks. Repeating one deterministic fixture is not testing ten different statements.

## Resource and source provenance

All native runs use logical CPU 11, `RAYON_NUM_THREADS=1` and exclusive `cpu.lock` per process. The targeted, offline, single-job library build and pinned rustc link take `build.lock` and a shared `cpu.lock`. The cgroup caps are 512 MiB for compilation, 464 MiB for D6, and 560 MiB for D8, with no swap. `guard.py` checks the 1.1 GiB memory and 2 GiB disk floors with positive launch and ongoing safety margins, samples every 0.2 s, and bounds wall time. Sampled host minima are not continuous host-wide guarantees; cgroup peaks include more than the target process RSS.

`build/public.json` records the actual compiler identifier and SHA-256, linked library digests, release flags (fat LTO, one codegen unit, native target), source manifest, CPU, kernel and executable digest. `source/` contains the exact measured local source bytes, including the fixture builder, tensor protocol and example, not merely a base Git revision. `build/sources.sha256` checks those paths relative to `source/`. Private build paths, Cargo cache inventories, source tarballs, and native executables are outside the portable manifest. A source/data check does not recreate an omitted executable or rerun a native verifier.

## Check the portable records

In the extracted `tensor-shake/` directory, no binary, Cargo cache, source tarball or sibling capture is needed to reproduce `run.json`:

```bash
set -euo pipefail
sha256sum --check --quiet SHA256SUMS
python3 -IB check.py . | cmp - run.json
```

The checker joins each CSV row to its actual native JSON plus its independently recorded time/digest fields. It recomputes timing statistics, parses the original V2 frame sizes and counters, and rehashes each shared column path. It checks the old-frame digests against the two frozen V1 identifiers and the recorded explicit accept/reject results; these assertions do not execute the V1 verifier. It also verifies the native digest if `host/research_tensor_gkr` is present; `--require-binary` makes absence an error. Neither a SHA-256 manifest nor processing the same public fixture on this workstation establishes independent-machine replication.

## Replay the actual V2 binary

From the original repo root with the captured host-native executable, use a fresh output directory and the shared guard. The same command line works with an explicitly placed digest-matched binary on compatible hardware. Inspect `build/public.json` and do not run `-C target-cpu=native` code on incompatible CPUs.

```bash
set -euo pipefail
D=output/benchmark-evidence/20261205-strict-implementation/tensor-shake
L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
T=$(mktemp -d)
python3 -IB "$D/check.py" "$D" --require-binary | cmp - "$D/run.json"
for d in 6 8; do
    if [ "$d" = 6 ]; then cap=464M; else cap=560M; fi
    flock -w 60 -x "$L/cpu.lock" systemd-run --user --quiet --scope \
        -p "MemoryMax=$cap" -p MemorySwapMax=0 -p TasksMax=32 -- env RAYON_NUM_THREADS=1 \
        /usr/bin/taskset -c 11 /usr/bin/python3 -IB "$D/guard.py" "$T/d$d.guard.json" 35 \
        "$D/host/research_tensor_gkr" --verify "$D/proofs/depth$d.json" "$D/proofs/depth$d.tgk" > "$T/d$d.json"
    jq -e '.accepted and .frame_tag == "LB-TGK-2" and (.prove_including_evaluate_commit_open_ms == null)' "$T/d$d.json"
done
```

For original-host remeasurement, `bash "$D/build.sh" NEW_DIRECTORY` rebuilds only the targeted `evm-relation` library graph and links the example using the exact Cargo-selected artifacts. From the source-matched checkout with locally cached dependencies, run `python3 -IB "$D/measure.py" NEW_DIRECTORY`, then `python3 -IB "$D/compat.py" NEW_DIRECTORY "${D%-shake}"`. Use a **new** destination; do not overwrite either sealed capture. A fresh run's digest and resources are its own evidence.
