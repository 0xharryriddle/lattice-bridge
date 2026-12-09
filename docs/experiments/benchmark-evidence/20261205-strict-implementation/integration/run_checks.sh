#!/usr/bin/env bash
# Run from the source-overlay repository root. Argument: a new directory for this run.
set -euo pipefail
: "${1:?usage: bash run_checks.sh NEW_OUTPUT_DIRECTORY}"
root=$PWD
out=$(realpath -m "$1")
script=$(cd "$(dirname "$0")" && pwd)
mkdir -- "$out"
mkdir -- "$out/raw" "$out/scratch"
lock=${LOCK_DIR:-$root/output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch}
mkdir -p -- "$lock"
exec 7>>"$lock/build.lock"; flock 7
exec 8>>"$lock/cpu.lock"; flock -s 8
export TMPDIR="$out/scratch" CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RUSTC_WRAPPER='' RAYON_NUM_THREADS=1
solc=${SOLC:-$HOME/.local/share/svm/0.8.22/solc-0.8.22}
# These are compile/check admission floors, not RAM or timing observations for a prover.
admit() {
  local mem disk
  mem=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)
  disk=$(df -PB1 . | awk 'END{print $4}')
  (( mem > 2464154 && disk > 3221225472 )) || { echo 'Host reserve insufficient; stopping before next check' >&2; return 75; }
}
lane() {
  local name=$1
  shift
  admit
  "$@" >"$out/raw/$name.log" 2>&1 || { tail -60 "$out/raw/$name.log" >&2; return 1; }
  {
    printf '@@ %s\n' "$name"
    grep -E '^running [0-9]+ tests?$|^test .* \.\.\. (ok|AMB public fixture)|^ok$|^test result: |^Suite result: |^\[PASS\]' "$out/raw/$name.log"
  } | tee -a "$out/checks.txt"
}
lane amb-solidity env FOUNDRY_TEST=test/amb FOUNDRY_FFI=false forge test --offline -j 1 --use "$solc" -C contracts/amb --match-path test/amb/TrustlessAMBRoundTrip.t.sol --out "$TMPDIR/amb-out" --cache-path "$TMPDIR/amb-cache"
lane committee cargo test --locked --offline -p pq-signing --features mldsa65 --lib committee::tests -- --test-threads=1
lane gkr cargo test --release --locked --offline -p devirgo --lib -- research_tensor::tests tensor_gkr::tests gkr::tests shake256 fs_step_tests proof_format::tests --test-threads=1
lane folding cargo test --release --locked --offline -p folding --lib -- strict::tests native_ajtai_setup_samples_each_cell_in_row_major_order test_ivc_finalize_emits_bound_dummy_metadata test_statement_bound_sumcheck_linearization_roundtrip_succeeds_on_simple_statement --test-threads=1
lane fold-callers cargo test --release --locked --offline -p folding --test nifs_integration_test -- --exact test_statement_exact_single_proof_aggregation_is_publicly_verifiable test_statement_bound_multilayer_linearization_roundtrip --test-threads=1
lane amb-source cargo test --release --locked --offline -p evm-relation --lib -- amb::tests header_tests d6_d8_are_exact_inclusions_under_the_encoded_header d6_d8_complete_assignments_have_zero_residuals --nocapture --test-threads=1
lane root-authority cargo test --locked --offline -p lattice-prover --features strict-bridge --lib strict_bridge::tests -- --test-threads=1
lane root-sampler cargo test --locked --offline -p lattice-prover --test soundness_tests -- --exact adapter_tests::test_adapter_satisfiability --test-threads=1
admit
cargo build --locked --offline -p lattice-prover --features strict-bridge --bin strict_bridge >"$out/raw/cli-build.log" 2>&1
python3 -IB "$script/smoke_cli.py" "$root/target/debug/strict_bridge" >"$out/cli.json"
cargo metadata --manifest-path fuzz/Cargo.toml --locked --offline --filter-platform x86_64-unknown-linux-gnu --format-version 1 >/dev/null
printf 'CLI smoke and standalone locked graph passed.\n'
