# Strict implementation: public component evidence

These are offline results on public fixtures. The tensor, Keccacheck and Nightstream verifiers check **different statements**. None of their component results is an accepted end-to-end AMB receipt, an authenticated chain checkpoint, a comparative speedup or a P128 security result.

| Capture | What was observed | What the result covers |
|---|---|---|
| [Sage estimator](estimator/run.json) | Six scenarios, 18 actual estimator calls. Fifteen finite costs; three `+Infinity` at width 8,192. [Verbatim costs](estimator/estimates.json) and [per-call model, timing and extrapolation flags](estimator/calls.csv). | Generic flattened Euclidean SIS under assumed widths and norm budgets. Time to evaluate a model is not time to run an attack. Default MATZOV and the two ADPS16 models are distinct; infinity is not a security lower bound. |
| [Keccacheck OG](keccacheck/summary.json) | Six timed prove/verify pairs per message, plus one warm-up per case. A fresh process accepted [all three saved frames](keccacheck/replay.tsv): the 82-byte seed-42 account (200,160 proof bytes), and two XKCP 136-/137-byte messages (217,888 each). | One or two genuine Keccak-f permutations per proof. The harness, not the OG proof alone, checks padding, public sponge linkage and final digest. No WHIR, bridge proof or matched speedup. |
| [Historical tensor GKR: `LB-TGK-1`](tensor/README.md) | Ten accepted measurements per depth on **two** synthetic seed-42 `basic` fixtures; two separate original-file verifier replays. Full [D6](tensor/proofs/depth6.tgk) / [D8](tensor/proofs/depth8.tgk) frames are 1,492,521 / 1,504,937 bytes. One guard refusal before launch is recorded separately, with no proof or timer. | The measured verifier bound the `LB-TPC-1` column root before deriving GKR challenges and opened both terminal points. All real input wires and original rows are public. Its [timings](tensor/run.json) are **archival replay evidence only**, not measurements of the SHAKE256 transcript, lattice folding or a transfer. |
| [Current SHAKE256 tensor GKR: `LB-TGK-2`](tensor-shake/run.json) | Ten accepted measurements per depth and two additional accepted file-only replays, with no refused measurement. D6 generation/verification medians: 1,241.76/595.16 ms; D8: 1,704.80/729.56 ms. Whole [D6](tensor-shake/proofs/depth6.tgk) / [D8](tensor-shake/proofs/depth8.tgk) frames: 1,492,521 / 1,504,937 bytes. | Local generation includes evaluation, commitment, GKR and opening. Default verification checks original v2 bytes, not the folding-specific digest or receipt. Same two public fixtures, distinct transcript and original frames; equal sizes do not imply interchangeable bytes. Explicit cross-version checks are separate from the timing samples. |
| [Nightstream](baselines/README.md) | One small `3*4 + (1-0) - 13 = 0` fixture, [16,039-byte opened packet](baselines/small.bin), one generation and two accepted verifications, including a separate saved-file replay. | Pinned, single-instance public reduction **and** final opening. The actual D6/D8 public assignments exceeded the represented range, so neither proof was attempted; their latencies and proof sizes are null. No fresh Group B sample or native Symphony measurement. See [admission inputs and bounds](baselines/admission.json). |
| [Strict integration checks](integration/results.json) | 58 selected tests passed across eight lanes. The separate operator CLI installed and rotated synthetic policy, rejected the historical wire and created zero receipts. | The AMB source fixture evaluated 11 Keccak-f blocks; its exact fold was not run. The calculated dense key alone is 152,477,180,160 bytes, not measured RSS. A tiny two-layer proof, real test-only ML-DSA quorum, synthetic-checkpoint source inclusion and a durable store test remain separate evidence. |

**Do not interchange the tensor versions.** The historical `LB-TGK-1` GKR transcript used a Poseidon fifth-power S-box over the Mersenne-61 base field. Since `gcd(5, p-1) = 5`, that power map is not a permutation. Successful historical verifier replays still identify those specific frames; they do not validate that transcript as a secure permutation or authorize a downgrade. `LB-TGK-2` uses a separately tagged SHAKE256 GKR transcript and requires its own source, proof bytes and measurements.

The strict `LB-AMB-3` envelope accepts only the verifier-installed `LB-STRICT-TENSOR-GOLDILOCKS-2` policy, `LB-TGK-2` original and `LB-FLD-2` fold; inspecting a historical proof does not confer authority. No full-size AMB receipt, on-chain operation, signature key material, independent-machine reproduction or successful B=4/16/64 bridge timing is supplied here. A resource floor is not measured RSS. Neither tensor profile is the analytical octic/CRT P128 profile. Earlier [GKR](../20261204T173502Z-fgcs-closure/README.md), [standalone FRI](../20261204T165635Z-fri-q-sweep/README.md) and [public full-disclosure checks](../20261205-postrevision-public-probes/README.md) retain their own scopes and digests.

## Verify the packet without proving

From the extracted implementation packet, use Python 3.11+ and GNU `sha256sum`. These commands inspect saved bytes; they do not execute a backend, acquire dependencies or regenerate proofs. The estimator comparison writes only to a new temporary directory.

```sh
set -eu
A="$PWD/docs/experiments/benchmark-evidence/20261205-strict-implementation"
F="$A/../20261204T173502Z-fgcs-closure/estimator"
(cd "$A" && sha256sum --check --strict --quiet SHA256SUMS)
sha256sum --check --strict --quiet "$A/integration/sources.sha256"  # relative to the packet root
for c in estimator keccacheck tensor tensor-shake baselines baselines-public-replay integration; do
    (cd "$A/$c" && sha256sum --check --strict --quiet SHA256SUMS)
done
python3 -IB "$A/tensor/check.py" "$A/tensor" | cmp - "$A/tensor/run.json"
python3 -IB "$A/tensor-shake/check.py" "$A/tensor-shake" | cmp - "$A/tensor-shake/run.json"
python3 -IB "$A/integration/reconcile.py" | cmp - "$A/integration/results.json"
python3 -IB "$A/keccacheck/check_states.py" | cmp - "$A/keccacheck/state-checks.json"
python3 -IB "$A/keccacheck/summarize.py" | cmp - "$A/keccacheck/summary.json"
T=$(mktemp -d)
for f in estimates.json stderr.log summarize.py; do cp "$A/estimator/$f" "$T/"; done
python3 -IB "$T/summarize.py" "$F"
cmp "$T/calls.csv" "$A/estimator/calls.csv"
```

The [public Nightstream admission replay](baselines-public-replay/result.json) also checks the two original assignments, GKR frames, associated JSON and declared resource arithmetic. Restore their historical **relative paths** in a fresh directory, using the two earlier public archives already in this packet. No host `run.meta.json` is needed or shipped: the identities of those two files in the original report are explicitly **not rechecked**; they include host and workspace-status metadata, not arithmetic inputs.

```sh
old=20261204T173502Z-fgcs-closure
G="$A/../20261205-fgcs-revision-checks"
dest="$T/public/output/benchmark-evidence/$old/gkr/fips202"
mkdir -p "$T/public/fixtures" "$dest"
cp -R fixtures/evm-bridge "$T/public/fixtures/"
cp -R "$A/../$old/gkr/fips202/." "$dest/"
cp -R "$G/captures/$old/gkr/fips202/." "$dest/"
(cd "$T/public" && python3 -IB "$A/baselines-public-replay/replay.py") | cmp - "$A/baselines-public-replay/result.json"
```

The top-level `SHA256SUMS` covers every public archive file except itself. Its SHA-256 is fixed in `scripts/package_revision.py` **before** member paths are opened. The outer `SHA256SUMS.implementation` covers those bytes, current source overlay and `SOURCE.json`; checksums establish content identity, not signatures. The [local overlay instructions](../../../README.md#local-fgcs-source-packets) name the exact Git parent and one required source removal. Do not repack the raw output tree or an entire checkout.

## Captured versions and replay prerequisites

- **Estimator:** [runtime inventory](estimator/provision/measurements.json), [source and call settings](estimator/run.json), [original-host procedure](estimator/REPLAY.txt). The two JSON files in [estimator-inputs](estimator-inputs/) are the previously captured public OCI index and amd64 manifest, checked against this execution's recorded digests. Sage 10.10, the nine image layers and the pinned `git archive` of `malb/lattice-estimator@67e4e7d7f658b572128c22698a0fb6226e1e8358` are not vendored. The required upstream ZIP SHA-256 is `cad30adae2fab7ed6015cb3ed4e31e4b09feb9d0a3dd345bfd816f9643521cd9`. For runtime replay, stage these external prerequisites and the two hash-matched repository runner scripts as specified in the original-host procedure. The arithmetic replay above needs none of them.
- **Keccacheck:** [source identity](keccacheck/source.json), [build and timing boundaries](keccacheck/commands.txt), [saved-proof replay procedure](keccacheck/replay.sh). The authenticated upstream `ec20ea40fe6be6260e3cdbb96dc5f9cae6bdca00` tarball and cache of matching public crate archives must be provided separately. `keccacheck/Cargo.lock` is the sidecar's lock, not an upstream-supplied lock or a workspace upgrade. No compiler tree, index cache, binary or registry credential is shipped.
- **Tensor:** the measured [source snapshot](tensor/build/sources.tar.gz) contains the exact 72 regular files in [sources.sha256](tensor/build/sources.sha256), including the pre-edit AMB source, manifests and authenticated fixture descriptors. Apply it **last**, only in a separate disposable copy of the reconstructed repository for this experiment. Its source archive is not a later worktree or an executable. The measurements and captured binary identity are unchanged. [SHA256SUMS.capture](tensor/SHA256SUMS.capture) is the owner-sealed source/data inventory; the portable [SHA256SUMS](tensor/SHA256SUMS) omits `build/artifacts.jsonl`, `build/cargo.stderr` and `build/link.command` (local paths) and replaces only the home-directory prefix in `build/toolchain.txt` with literal `$HOME`. Both inventories identify the corresponding bytes. Build flags, dependency identities and the build recipe remain; the native executable and host-only checksum ledger are not shipped. Without that executable, `check.py` rehashes the retained frames, authenticated paths and sources, but does not run the native verifier.
- **SHAKE256 tensor:** the [v2 runbook](tensor-shake/README.md) identifies the captured public source tree, compiler and selected library digests. Rebuild from its `source/` overlay, **not** the historical v1 tarball. Its `--verify` path is strict v2; `--verify-legacy` is separate v1 inspection. Neither data-only checker executes a native verifier.
- **Nightstream:** the sidecar [run record](baselines/run.json) identifies the exact 67 staged source files, six pinned Nightstream dependency crates, ten public `.crate` archives and separate sidecar/workspace locks. Remaining public crate sources and the sidecar's `nightly-2026-05-01` toolchain are external prerequisites. Do not silently substitute the root's `nightly-2025-03-06`. Use the preserved [recipe](baselines/README.md#isolation-provenance-and-replay) in fresh scratch; no D6/D8 run is authorized by it.

A native rebuild/replay is separate from checking this ZIP. Use original profile-specific resources and reviewed public dependencies in an isolated, disposable directory; no acquisition or execution is implied by extraction. ZIP members are regular data files, not executable installations. If using the Keccacheck or Nightstream native recipes, make **only** the unpacked `sandbox.sh` helper for that recipe executable in the disposable copy before it is invoked directly. Historical host-local compiler paths and hardware timings are not portable guarantees.

For a historical tensor rebuild, move the later `crates/devirgo/src` and `crates/evm-relation/src` directories **out of the disposable clone** before unpacking `tensor/build/sources.tar.gz` there. The historical driver enumerates whole source directories; copying files over a newer tree can leave v2-only modules and produce a different source list. Run `sha256sum --check --strict` on `tensor/build/sources.sha256` from that clone's root. The replay procedures reference host-local build/CPU lock files and writable scratch: arrange equivalent dedicated resource controls before any authorized native run; the public packet deliberately contains no live lock or cache.
