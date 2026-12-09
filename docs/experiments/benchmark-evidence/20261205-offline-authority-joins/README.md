# Offline authority joins (2026-12-05)

Three bounded checks on the strict research bridge. None is a gateway, consensus, P128 or security result.

| Dir | What was run | Result |
|---|---|---|
| `ledger-process/` | `cargo test --lib --features strict-bridge strict_bridge::tests::ledger_publication_and_rotation_across_os_processes`, then the same test binary (sha256 in `test-binary.sha256`) 30 more times | 30/30 pass. Each run: 9 child OS processes (distinct PIDs, separate `Ledger::open`). Same-key race: exactly one publisher every run (race-a 17, race-b 13); loser gets `transfer already has a receipt`. A third process reads the receipt. Distinct keys both publish. Rotation by CAS in a fresh process; old epoch refused; same transfer refused under the new epoch; rollback refused. |
| `policy-vectors/` | Rust `strict_bridge::tests::authority_vectors_export` (ignored test, `LB_AUTH_VECTOR_DIR`) writes `out.json`; `check.py` recomputes with Python hashlib + local `cast keccak` | 12/12 fields byte-equal: roster, namespace, relation_id, setup_id, policy_id, active_id, nonce, message_hash, statement_id, replay_key, source_digest, signing preimage (96 B). Width control: width−5 changes setup_id and policy_id on both sides. |
| `two-terminals/` | `python3 -IB two-terminals/check.py` on the archived public D6/D8 GKR terminals (pinned via capture G) | Both batched claims have degree-bounded quotients; evaluation identity holds at a labelled out-of-domain point; a wrong `v_v` is rejected at the derived β; β=0 control hides it. Conditional arithmetic at P128 size, per fixed candidate, assuming ideal uniform β and z: upper bounds 1/p^8 (≈2^-488, slightly above it) for β and (2n−1)/(p^8−\|D\|) (≈2^-465) for z. These are approximate upper bounds, not exact failure probabilities; the P128 profile's biased 384-bit coordinate reduction adds a further term. |

Inputs: five fresh ML-DSA-65 **public** SPKI DER files (private keys were generated in scratch and are not part of this capture), the public AMB fixture `20261205-amb-keccak-component/fixture/fixtures.tsv` (vars message, header RLP, account/storage leaves), and the accepted LB-TGK-2 D6 original `20261205-strict-implementation/tensor-shake/proofs/depth6.tgk` hashed as opaque layer-1 bytes. Layer-2 is a labelled non-proof byte string; no fold is verified.

Not shown: crash/power-loss fault injection; NFS or other shared filesystems; on-chain gateway atomicity, finality or consensus; any commitment/PCS/DEEP binding of the three polynomials in `two-terminals`, any list or knowledge bound, or a P128 verifier.

Reproduce from the repository root:

    cargo test -j1 --lib --features strict-bridge strict_bridge::tests -- --test-threads=1
    LB_AUTH_VECTOR_DIR=$PWD/<capture>/policy-vectors cargo test -j1 --lib --features strict-bridge strict_bridge::tests::authority_vectors_export -- --ignored --exact
    python3 -B <capture>/policy-vectors/check.py | cmp - <capture>/policy-vectors/result.json
    python3 -IB <capture>/two-terminals/check.py | cmp - <capture>/two-terminals/result.json
    sha256sum -c SHA256SUMS   # inside the capture
