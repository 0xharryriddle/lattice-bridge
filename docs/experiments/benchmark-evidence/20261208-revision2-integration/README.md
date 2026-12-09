# Integration checks rerun at `37cb68c` (supersedes the tested-source pins for changed files)

The strict integration checks of [`20261205-strict-implementation/integration`](../20261205-strict-implementation/integration/README.md) pin the SHA-256 of every source file they tested (`sources.sha256`). Since `849e1b2`, the revision-2 experiments changed seven of those files:

| File | Change |
|---|---|
| `Cargo.toml` | `verify_load` binary |
| `crates/devirgo/src/{gkr,hash,shake_transcript,tensor_gkr}.rs` | `LB-RSG-1` and its Fp2 transcript mode; `LB-TGK-2` bytes unchanged |
| `crates/evm-relation/src/amb.rs` | depth fixtures |
| `crates/folding/src/strict.rs` | total-work cap 4× → 5× |

They also added `crates/devirgo/src/rs_gkr.rs` and changed `crates/devirgo/src/research_fri/{field,merkle,mod}.rs`. Those files were not in the original list.

This capture reran the **same script, unchanged** (`../20261205-strict-implementation/integration/run_checks.sh`), on clean commit `37cb68c80043be859635e3be2a1f6e6c92eddb6e`. It then added one lane for the new `LB-RSG-1` and research-FRI unit tests. [sources.sha256](sources.sha256) pins the files tested here:

- the 40 files of the original list;
- `crates/devirgo/src/rs_gkr.rs`;
- `crates/devirgo/src/research_fri/*.rs`.

`scripts/package_revision.py` reads this manifest after the earlier ones, so it supersedes them file by file.

## Result: every lane passed

| Lane | Command (see `run_checks.sh`) | Result |
|---|---|---|
| amb-solidity | `forge test` `TrustlessAMBRoundTrip.t.sol` (solc 0.8.22) | 2 passed |
| committee | `pq-signing --features mldsa65 committee::tests` | 2 passed |
| gkr | `devirgo` research_tensor, tensor_gkr, gkr, shake256, fs_step, proof_format tests | 29 passed |
| folding | `folding` strict tests and three named tests | 11 passed |
| fold-callers | `folding --test nifs_integration_test`, two exact tests | 2 passed |
| amb-source | `evm-relation` amb, header and D6/D8 inclusion tests | 8 passed |
| root-authority | `lattice-prover --features strict-bridge strict_bridge::tests` | 5 passed, 2 ignored |
| root-sampler | `soundness_tests adapter_tests::test_adapter_satisfiability` | 1 passed |
| CLI smoke | `strict_bridge` debug binary, `smoke_cli.py` | passed ([cli.json](cli.json)) |
| fuzz graph | `cargo metadata --manifest-path fuzz/Cargo.toml --locked` | passed |
| rsg-fri (added) | `cargo test --release -p devirgo --lib -- rs_gkr research_fri` | 9 passed |

Test-name lines are in [checks.txt](checks.txt), and the full logs are in `raw/`. The script's `scratch/` directory, which held build temporaries, was deleted.

## Command

```sh
bash docs/experiments/benchmark-evidence/20261205-strict-implementation/integration/run_checks.sh \
  docs/experiments/benchmark-evidence/20261208-revision2-integration
cargo test --release --locked --offline -p devirgo --lib -- rs_gkr research_fri --test-threads=1
```
