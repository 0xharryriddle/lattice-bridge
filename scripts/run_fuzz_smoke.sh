#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FUZZ_DIR="$ROOT_DIR/fuzz"
MAX_TIME="${MAX_TIME:-15}"
RUNS="${RUNS:-0}"

TIMESTAMP="$(date +"%Y%m%d_%H%M%S")"
RUN_DIR="$ROOT_DIR/output/fuzz-runs/$TIMESTAMP"
mkdir -p "$RUN_DIR"

LOG_FILE="$RUN_DIR/fuzz.log"
{
  echo "timestamp=$TIMESTAMP"
  echo "max_time=$MAX_TIME"
  echo "runs=$RUNS"
} >"$RUN_DIR/meta.env"

TARGETS=(
  "decode_aggregated_bundle"
  "parse_bridge_binary_proof"
  "decode_bridge_submission_bundle"
  "decode_pq_signed_bridge_submission"
)

if ! command -v cargo-fuzz >/dev/null 2>&1; then
  echo "cargo-fuzz is not installed; skipping fuzz smoke run."
  echo "Install with: cargo install cargo-fuzz"
  exit 0
fi

for target in "${TARGETS[@]}"; do
  RUNS_LABEL="$RUNS"
  if [[ "$RUNS" == "0" ]]; then
    RUNS_LABEL="unbounded"
  fi
  echo "Running fuzz smoke target: $target (max_total_time=${MAX_TIME}s runs=$RUNS_LABEL)" | tee -a "$LOG_FILE"
  ARGS=(-max_total_time="$MAX_TIME")
  if [[ "$RUNS" != "0" ]]; then
    ARGS+=(-runs="$RUNS")
  fi

  cargo fuzz run --fuzz-dir "$FUZZ_DIR" "$target" -- "${ARGS[@]}" 2>&1 | tee -a "$LOG_FILE"
done

echo "Fuzz smoke run complete. Artifact: $RUN_DIR" | tee -a "$LOG_FILE"
