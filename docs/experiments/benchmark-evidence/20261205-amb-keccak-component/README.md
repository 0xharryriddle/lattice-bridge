# Native Keccacheck on the exact hash workload of one public AMB source fixture

The pinned [Keccacheck OG implementation](https://github.com/reilabs/keccacheck/tree/ec20ea40fe6be6260e3cdbb96dc5f9cae6bdca00) accepted **49 timed prove/verify pairs**: seven repetitions per job, after one warm-up per job. A separate verifier process accepted all seven saved originals. The input is the **same seven preimages** used by the previously evaluated public AMB source circuit, in circuit order, including its four-block execution header. This closes the native *component measurement* in P2.7. It does not replace a hash gadget inside the bridge verifier or establish a bridge-level speedup.

| Public preimage | Raw bytes | Real permutations | OG proof bytes | Median prove (ms) | Median verify (ms) |
|---|---:|---:|---:|---:|---:|
| Execution header RLP | 500 | 4 | 235,616 | 272.580 | 73.052 |
| Source contract address | 20 | 1 | 200,160 | 124.573 | 62.160 |
| Mapping preimage: nonce and slot zero | 64 | 1 | 200,160 | 123.905 | 60.989 |
| Hashed mapping slot | 32 | 1 | 200,160 | 126.782 | 61.010 |
| Account trie leaf | 108 | 1 | 200,160 | 141.781 | 63.133 |
| Storage trie leaf | 69 | 1 | 200,160 | 135.159 | 67.758 |
| ABI-encoded `Vars` | 256 | 2 | 217,888 | 192.313 | 73.767 |

These are repeated measurements on **one fixture**, with each job in each timing position once. Timers bracket upstream `prove` and `verify` only. Seven transcripts total 1,454,304 bytes, excluding the public states, message and digests. There is no single OG proof for the full AMB relation. The original circuit also checks bindings between the header, paths, canonical storage integer, message and statement. The harness, not the OG permutation proof, checks the sponge padding, linkage of all eleven states and final digest. Keccacheck, GKR and a completed bridge transfer are not interchangeable timing or byte units.

[Original inputs and independent RLP/digest reconstruction](fixture/README.md) · [raw rows](native/samples.csv) · [proofs and per-job timing ranges](native/summary.json) · [seven saved-file verifier verdicts](native/replay.tsv) · [pinned native build and replay recipe](native/commands.txt). No dependency was downloaded. A pre-measurement build guard stopped during a disappearing compiler temporary; the unchanged guarded build resumed. No proof or timing is attributed to the interruption. Older archives are unchanged.

**Strict envelope accounting, not a transfer measurement.** For this fixture the message, header, account RLP and two leaf nodes occupy 256, 500, 70, 108 and 69 bytes. Add 39 fixed bytes, two 4-byte node lengths and `3,310*k` bytes for the indexed signatures. At quorum sizes 3, 4 and 5, the exact non-proof portions are respectively **10,980, 14,290 and 17,600 bytes**. A full packet would also require both *original strict proof frames*; the seven OG transcripts are not those frames. Policy/checkpoint distribution and the separately provisioned five-key roster are outside the packet. [Arithmetic on the original public bytes](fixture/check.json).

**Replay the data-only checks** from the repository or extracted implementation overlay, with Python 3.11+, GNU patch, GNU sha256sum and Foundry `cast` on `PATH`:

```sh
set -eu
P=docs/experiments/benchmark-evidence
D=$P/20261205-amb-keccak-component
(cd "$D" && sha256sum --check --strict --quiet SHA256SUMS)
python3 -IB "$D/fixture/check.py" | cmp - "$D/fixture/check.json"
python3 -IB "$D/native/check.py" "$P"
```

The data-only checker recomputes all eleven permutation states and canonical encodings; it does not execute the native verifier. For that, see the separate `replay` mode in `native/commands.txt`. No signing, deployment, consensus verification, on-chain execution or P128 security result.
