#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="$ROOT_DIR/output/launch-readiness"
STAMP="$(date +%Y%m%d_%H%M%S)"
OUT_DIR="$OUT_ROOT/$STAMP"
mkdir -p "$OUT_DIR"

QUICK="${QUICK:-1}"
WITH_OPS="${WITH_OPS:-1}"
WITH_SOAK="${WITH_SOAK:-0}"
FUZZ_TIME="${FUZZ_TIME:-30}"
GATE_TIMEOUT_SECONDS="${GATE_TIMEOUT_SECONDS:-0}"

run_step() {
  local name="$1"
  shift
  local log_file="$OUT_DIR/${name}.log"
  echo "== $name =="
  echo "command: $*" | tee "$log_file"
  if "$@" >>"$log_file" 2>&1; then
    echo "status=ok" >>"$OUT_DIR/${name}.meta"
    return 0
  fi
  echo "status=failed" >>"$OUT_DIR/${name}.meta"
  echo "step '$name' failed. See: $log_file"
  return 1
}

echo "Launch readiness output: $OUT_DIR"
cat >"$OUT_DIR/run.meta" <<EOF
timestamp=$STAMP
quick=$QUICK
with_ops=$WITH_OPS
with_soak=$WITH_SOAK
fuzz_time=$FUZZ_TIME
gate_timeout_seconds=$GATE_TIMEOUT_SECONDS
EOF

if [[ "$QUICK" == "1" ]]; then
  run_step release_gates_quick env WITH_OPS=0 GATE_TIMEOUT_SECONDS="$GATE_TIMEOUT_SECONDS" "$ROOT_DIR/scripts/run_release_gates.sh" --quick
else
  run_step release_gates_full env WITH_OPS=0 GATE_TIMEOUT_SECONDS="$GATE_TIMEOUT_SECONDS" "$ROOT_DIR/scripts/run_release_gates.sh"
fi

run_step launch_waiver_alignment "$ROOT_DIR/scripts/check_launch_waiver_alignment.sh"

if [[ "$WITH_OPS" == "1" ]]; then
  run_step ops_live_validation "$ROOT_DIR/scripts/run_ops_live_validation.sh"
fi

if [[ "$WITH_SOAK" == "1" ]]; then
  run_step ops_soak_validation "$ROOT_DIR/scripts/run_ops_soak_validation.sh"
fi

run_step benchmark_evidence "$ROOT_DIR/scripts/run_benchmark_evidence.sh"
run_step fuzz_smoke env MAX_TIME="$FUZZ_TIME" "$ROOT_DIR/scripts/run_fuzz_smoke.sh"

LATEST_RELEASE="$(ls -1dt "$ROOT_DIR"/output/release-gates/* 2>/dev/null | head -n 1 || true)"
LATEST_OPS="$(ls -1dt "$ROOT_DIR"/output/ops-validation/* 2>/dev/null | head -n 1 || true)"
LATEST_SOAK="$(ls -1dt "$ROOT_DIR"/output/ops-soak/* 2>/dev/null | head -n 1 || true)"
LATEST_BENCH="$(ls -1dt "$ROOT_DIR"/output/benchmark-evidence/* 2>/dev/null | head -n 1 || true)"
LATEST_FUZZ="$(ls -1dt "$ROOT_DIR"/output/fuzz-runs/* 2>/dev/null | head -n 1 || true)"

cat >"$OUT_DIR/README.md" <<EOF
# Launch Readiness Report

- Timestamp: $STAMP
- Quick release gates: $QUICK
- Ops validation: $WITH_OPS
- Soak validation: $WITH_SOAK
- Fuzz time (seconds/target): $FUZZ_TIME

Latest linked evidence:

- release_gates: ${LATEST_RELEASE:-none}
- ops_validation: ${LATEST_OPS:-none}
- ops_soak: ${LATEST_SOAK:-none}
- benchmark_evidence: ${LATEST_BENCH:-none}
- fuzz_runs: ${LATEST_FUZZ:-none}

Run metadata and command logs are in this directory.
EOF

echo "Launch readiness completed: $OUT_DIR"
