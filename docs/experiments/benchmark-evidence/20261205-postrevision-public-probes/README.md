# Post-revision public checks (H)

**Decision:** keep the measured public-input GKR prototype separate from the analytical P128 profile. H adds one full-disclosure calculation per terminal, one proof about an abstract replay ledger, and a source-derived explanation of the batch resource limit. It does not update the manuscript or its five PDFs.

| Question | Observation | Boundary |
|---|---|---|
| R1.1/R1.5: what agrees on a single word? | For each seed-42 fixture, the 16,384 padded coefficients give a 262,144-point Reed-Solomon word. Both archived terminal claims match its subgroup means and every coefficient of the separate quotient identities. At each root, the plain FRI byte verifier accepted 147 draws and 2,058 authenticated paths in a 1,649,729-byte frame. [Derivation](word/README.md) and [actual results](word/native/result.json). | The root is fixed for this offline calculation, **not** for the archived GKR challenges. The calculation reads the full assignment. The FRI frame tests low degree; it includes no authenticated GKR claim or quotient opening. No DEEP, knowledge reduction or composed timing. |
| R1.1/P2.4: can changing committee alone restore a spent key? | [Lean proof and action mapping](model/README.md): for every finite trace in the abstract projection, execution records one previously unspent key, and that same key cannot execute later, including after rotation. Six theorems on the pinned Lean checker have no axiom dependencies. | The check/record is atomic by construction; the key and ledger must persist, and approval and proof validity are trusted predicates on the same request. Manual projection, not a refinement proof for a contract, proof system, finality rule or crash recovery. |
| R1.7/P1.3: would a small increase to the original cap suffice? | [Derivation](batch/README.md) and [recomputed counts](batch/resource_floor.json): B=1 raw witness storage alone is at least 1,908,061,056 B (D6) / 1,978,199,040 B (D8), above the original 1,644,593,152 B process limit. At the later commitment stage a subset of simultaneously live objects would require at least 64.47 / 66.68 GiB respectively on this implementation and layout. | Conditional payload floors, not measured peak RSS, not the observed failure location, and not a sufficient job size. No new batch ran. B=4/16/64 have no verified row. |
| R1.7/P2.7: did optimized Keccacheck run? | [Public source pin](https://github.com/reilabs/keccacheck/tree/ec20ea40fe6be6260e3cdbb96dc5f9cae6bdca00), tree and 78 blobs identified. At the decision point [host headroom](keccacheck/preflight.txt) was 691,800 KiB, below the 1,153,434 KiB reserve before adding any workload. [Record](keccacheck/summary.json). | Not admitted: zero builds and zero proof attempts. Neither a verifier rejection nor a new time, proof size, or matched backend comparison. No upstream lockfile was supplied. |

## Replay without changing the product

The public archive is `docs/experiments/benchmark-evidence/20261205-postrevision-public-probes`. The original measurement's temporaries, binaries and upstream tarball are not archive inputs. No private PDFs, correspondence or highlights belong in this public evidence packet. In a **disposable checkout of the source overlay**, with the locked dependencies available offline, use:

```sh
H=docs/experiments/benchmark-evidence/20261205-postrevision-public-probes
G=docs/experiments/benchmark-evidence/20261205-fgcs-revision-checks
(cd "$H" && sha256sum -c SHA256SUMS) || exit 1
(cd "$G/captures" && sha256sum -c ../SHA256SUMS.captures) || exit 1
# Restore G's previously accepted PUBLIC inputs; use an empty destination.
mkdir -p output/benchmark-evidence && cp -an "$G/captures/." output/benchmark-evidence/
python3 -IB "$H/batch/resource_floor.py" | cmp - "$H/batch/resource_floor.json"
# This adds an example only to that disposable checkout, not the product.
test ! -e crates/evm-relation-bench/examples/public_word_check.rs || exit 1
cp "$H/word/check.rs" crates/evm-relation-bench/examples/public_word_check.rs
RAYON_NUM_THREADS=1 cargo run --release --locked --offline -p evm-relation-bench --example public_word_check | cmp - "$H/word/native/result.json"
```

The original-host direct link/run is recorded in `word/run.sh`, with pinned libraries and caps. The Lean check requires the already installed `leanprover/lean4:v4.37.0-rc1`; [verification.log](model/verification.log) records the command, source hashes, resource gate and actual six checker verdicts. There is deliberately no Keccacheck benchmark replay for a run that was never started. No chain, signing, deployment, publication or independent reproduction is claimed.
