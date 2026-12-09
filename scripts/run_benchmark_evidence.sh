#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="$ROOT_DIR/output/benchmark-evidence"
STAMP="$(date +%Y%m%d_%H%M%S)"
OUT_DIR="$OUT_ROOT/$STAMP"
mkdir -p "$OUT_DIR"

# Use the current bridge relation benchmark pipeline
bash "$ROOT_DIR/scripts/run_bridge_relation_benchmarks.sh" 2>&1 | tee "$OUT_DIR/benchmark.log"

# Copy evidence to standardized output dir
if [[ -d "$ROOT_DIR/output/benchmark-evidence" ]]; then
  LATEST_BENCH=$(ls -td "$ROOT_DIR"/output/benchmark-evidence/*/ 2>/dev/null | head -1)
  if [[ -n "$LATEST_BENCH" ]]; then
    cp -r "$LATEST_BENCH"/* "$OUT_DIR/" 2>/dev/null || true
  fi
fi

cat >"$OUT_DIR/README.md" <<EOF
# Benchmark Evidence

- Timestamp: $STAMP
- Generated via: run_bridge_relation_benchmarks.sh
- See: $OUT_DIR/bridge-relation/SUMMARY.md for aggregated results
EOF

echo "Benchmark evidence generated: $OUT_DIR"
