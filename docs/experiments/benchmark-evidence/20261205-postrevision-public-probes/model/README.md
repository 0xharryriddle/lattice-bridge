# Replay and verification at an abstract execution step

[ReplayProjection.lean](ReplayProjection.lean) proves the result for **every finite prefix** of one abstract gateway's transitions, for arbitrary request IDs, replay keys and descriptors. Lean 4.37.0-rc1 exited 0; all six audited theorems, including `reachable_invariant`, report no axioms ([log and source hashes](verification.log)). The correspondence to [LatticeBridgeBoundary.tla](../../../../appendix_artifacts/LatticeBridgeBoundary.tla) is manual, not a verified translation. The [earlier finite TLC runs](../../20261204T173502Z-fgcs-closure/formal/tlc/summary.json) are separate evidence.

**Claim.** `ledger_delta` and `execute_delta` give the exact change: execution adds only its previously unspent key and the receipt `(request ID, active epoch, current tick)`; every other action leaves both sets alone. `reachable_invariant` starts from empty sets and proves that spent keys are exactly the keys of receipts, and that equal keys imply equal receipts (hence equal request IDs). Every receipt retains verification and submission evidence, `ProofOK`, and a grant evaluated at its *recorded* epoch and tick, not today's policy or time. `no_later_execution` excludes any second execution with the same key after an arbitrary finite suffix, even by the same request or after rotation. `admitting_prefix` constructs a Verify/Submit/Execute path for a request that passes the initial checks; execution is not forbidden by construction.

## Correspondence to the TLA actions

`Rules` is fixed for the whole prefix. An ID selects the same immutable request every time. `selected i = Policies[i].key` comes from verifier policy, not the request. `allowed` is membership of the profile **and** fingerprint. `proofOK` stands for the conjunction of strict, proof, statement, inputs and checkpoint checks. To match the source, interpret `approved u d` as `request[u].authOK` and `d = request[u].key`: binding authorization to the request, message, descriptor and expiry is a trusted input contract. Neither artifact derives it from signatures.

| TLA action | Lean projection |
|---|---|
| `Init` (23–27) | `initial`: epoch 1, tick 0, empty verified/submitted/spent sets and no receipts. `recorded` represents the graph of `executedAt` restricted to `Executed`, not an extra external receipt. |
| `Intake`, `BeginProving`, failed `Verify` (46–64) | `other` with unchanged stamp. `Move`/`Ordinary` only change hidden lifecycle, queue or sealed state here; none can target `Executed`. |
| Successful `Verify` (60–64) | `verify` requires `ProofOK` and adds only the ID to `verified`. The induction carries that result to execution without assuming a second proof check. |
| Successful `Submit` (65–68) | `submit` requires verification and the current fence; only `submitted` grows. In TLA, state `Verified` can arise only from successful `Verify`. Submission does not spend a key. |
| `Execute` (69–74) | `execute` requires verified and submitted membership and a **fresh** fence evaluation: descriptor match, allowed profile/fingerprint, bound approval, unexpired tick, key not spent. The receipt and key are inserted in the same step. No uniqueness premise is supplied. |
| `RefuseAtFence` (75–77) | From `Verified` (failed submission) or `Submitted` (failed execution), `other` with unchanged stamp. A false `Execute` guard is disabled, not an execution followed by a refund. |
| Rotation, tick, terminal self-loop, and `[][Next]_Vars` stutter (79–87) | `other` changes only the stamp. Take `change` to be always true to cover all source cases, including unchanged stamps. The proof works for **any** such relation. `RecordState` is an output predicate, not a transition. |

**Limits.** Use the TLA replay key `(source, destination, message, nonce)`, with no epoch or committee; the theorem does not require an injective key. Two reauthorizations are linked only when their keys are equal. A key function could read a request's epoch; omitting the current stamp from its type alone does not rule that out. The ledger is assumed atomic and persistent: splitting the check/insert or resetting it on rotation, restart or reorg is outside `Step`. Queue bounds, exact lifecycle/terminal guards and clock/epoch bounds are erased, so the Lean system admits extra traces. There is no claim about liveness, crash recovery, checkpoint finality, signature/threshold validity, deployed key encoding, or a real bridge.

## Local check

From the repository root, use the installed `leanprover/lean4:v4.37.0-rc1` only (no `--install`, Lake, packages or network). [verification.log](verification.log) gives the exact command and caps. Take the existing [shared locks](../original-host/scratch/LOCKS.md), check `MemAvailable` against the address-space cap plus a 1.1 GiB host reserve, then check `ReplayProjection.lean` with one Lean thread. This is a proof check, not a timing result.
