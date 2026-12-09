#!/usr/bin/env bash
# Phase-0 timing protocol (FGCS-D-26-02703 revision).
# 3 rounds x {commits} x {depth 6, 8}; each process = 1 warm-up + 10 timed iterations.
# Interleaved so that load/thermal drift spreads across cells. Release builds only.
set -euo pipefail
# Inputs are disposable, pinned worktrees; the archived runs are read-only.
: "${1:?usage: run.sh NEW_OUTPUT_DIR WORKTREE_PARENT}"
: "${2:?usage: run.sh NEW_OUTPUT_DIR WORKTREE_PARENT}"
ARCHIVE=$(cd -- "$(dirname -- "$0")" && pwd)
OUT=$(realpath -m -- "$1")
WORKTREES=$(realpath -- "$2")
mkdir -- "$OUT"  # refuse to mix old traces with a new run
mkdir -- "$OUT/runs"
declare -A BIN
for c in head-95b53d7 fc09bc3 9628255; do
  rev=${c#head-}
  tree="$WORKTREES/$rev"
  [[ $(git -C "$tree" rev-parse --short=7 HEAD) == "$rev" ]] || { echo "wrong checkout: $tree" >&2; exit 1; }
  git -C "$tree" diff --quiet HEAD -- crates/devirgo/src crates/evm-relation/src crates/baseline-harness/src
  cmp -- "$WORKTREES/95b53d7/Cargo.lock" "$tree/Cargo.lock"
  cmp -- "$ARCHIVE/phase0_probe.rs" "$tree/crates/baseline-harness/examples/phase0_probe.rs"
  (cd -- "$tree" && CARGO_TARGET_DIR="$OUT/target/$rev" cargo build --locked --release -p baseline-harness --example phase0_probe)
  BIN[$c]="$OUT/target/$rev/release/examples/phase0_probe"
done
for round in 1 2 3; do
  for c in head-95b53d7 fc09bc3 9628255; do
    for d in 6 8; do
      f="$OUT/runs/${c}_d${d}_r${round}"
      if /usr/bin/time -v "${BIN[$c]}" "$d" 10 > "$f.jsonl" 2> "$f.stderr"; then
        [[ $c != 9628255 || $d != 8 ]] || { echo "unexpected pre-fix D8 success" >&2; exit 1; }
      else
        rc=$?
        [[ $c == 9628255 && $d == 8 && $rc == 101 ]] || { echo "failed: $c d$d r$round ($rc)" >&2; exit "$rc"; }
      fi
    done
  done
done
python3 "$ARCHIVE/summarize.py" --runs "$OUT/runs" --output "$OUT/summary.json"
