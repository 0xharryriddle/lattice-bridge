#!/usr/bin/env bash
set -euo pipefail

TS=$(date +%Y%m%d_%H%M%S)
OUT="output/publication-evidence/${TS}/baselines"
mkdir -p "${OUT}"

BASELINE_FLAGS=()
if [[ "${RUN_NATIVE_BASELINES:-0}" != "1" ]]; then
  BASELINE_FLAGS+=(--cost-only)
fi

# Single combined run using both fixtures
cargo run --release -p baseline-harness --bin baseline_compare -- \
  --fixtures fixtures/evm-bridge/depth6.json,fixtures/evm-bridge/depth8.json \
  --config configs/baselines.toml \
  "${BASELINE_FLAGS[@]}" \
  --out "${OUT}"

# Copy summary CSV to root of timestamp for easy access
cp "${OUT}/baseline_comparison.csv" "output/publication-evidence/${TS}/"
echo "SOTA baseline run complete: ${OUT}"
