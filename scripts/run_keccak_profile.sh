#!/usr/bin/env bash
# Compare two explicit Keccak constraint projections. No proving backend runs here.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TIMESTAMP="$(date +"%Y%m%d_%H%M%S")"
RUN_DIR="$ROOT_DIR/output/keccak-profile/$TIMESTAMP"
mkdir -p "$(dirname "$RUN_DIR")"
mkdir "$RUN_DIR"
cd "$ROOT_DIR"

LOG_FILE="$RUN_DIR/keccak_profile.log"
exec > >(tee -a "$LOG_FILE") 2>&1

echo "=== Keccak Profile Run ($TIMESTAMP) ==="
echo "Output: $RUN_DIR"
echo ""

# Configuration
DEPTHS="${DEPTHS:-6,8}"
ITERATIONS="${ITERATIONS:-1}"

echo "Depths: $DEPTHS"
echo "Iterations: $ITERATIONS"
echo ""

echo "=== Environment ==="
echo "Host: $(uname -a)"
echo "CPU: $(grep 'model name' /proc/cpuinfo | head -1 | cut -d: -f2 | xargs || echo 'unknown')"
echo "RAM: $(grep MemTotal /proc/meminfo | awk '{print $2, $3}' 2>/dev/null || echo 'unknown')"
echo "Rustc: $(rustc --version 2>/dev/null || echo 'unknown')"
echo ""

echo "Model inputs: padded block counts of fixture message and encoded trie nodes."
echo "Neither projection is a measured constraint count or verifier timing."
echo ""

SUMMARY_FILE="$RUN_DIR/summary.csv"
echo "depth,iteration,fixture_keccak_blocks,raw_constraint_projection,keccacheck_constraint_projection,reduction_ratio" > "$SUMMARY_FILE"

run_profile() {
    local profile=$1
    local label=$2

    echo "=== Profile: $label ($profile) ==="

    for depth in ${DEPTHS//,/ }; do
        for iter in $(seq 1 "$ITERATIONS"); do
            echo "  Depth=$depth, Iteration=$iter..."

            local out_dir="$RUN_DIR/$profile/depth${depth}/iter${iter}"
            mkdir -p "$out_dir"

            # Run the benchmark binary
            cargo run --locked --release --package evm-relation-bench \
                --bin bridge_relation_full \
                -- \
                --depths "$depth" \
                --out "$out_dir" \
                --keccak-profile "$profile" \
                2>&1 | tail -5

            echo ""
        done
    done
    echo ""
}

# Profile 1: Raw bitsliced baseline
run_profile "raw-bitsliced" "RawBitsliced"

# Profile 2: Keccacheck cost model
run_profile "keccacheck-cost-model" "KeccacheckCostModel"

# Parse results and produce comparison
echo "=== Comparison ==="
echo ""

compare_file="$RUN_DIR/comparison.txt"
{
    echo "Keccak Profile Comparison ($TIMESTAMP)"
    echo "========================================"
    echo ""
    echo "| Depth | Profile | Permutations | Raw Estimate | Keccacheck Estimate | Reduction |"
    echo "|-------|---------|-------------|-------------|-------------------|-----------|"
} > "$compare_file"

for depth in ${DEPTHS//,/ }; do
    for iter in $(seq 1 "$ITERATIONS"); do
        python3 - "$RUN_DIR" "$depth" "$iter" "$SUMMARY_FILE" "$compare_file" <<'PY'
import csv, json, sys
from pathlib import Path
root, depth, iteration, summary, comparison = sys.argv[1:]
rows = []
for profile in ('raw-bitsliced', 'keccacheck-cost-model'):
    path = Path(root) / profile / f'depth{depth}' / f'iter{iteration}' / f'depth{depth}-basic' / 'keccak_projection.json'
    record = json.loads(path.read_text())
    if (record['evidence_kind'] != 'cost_model' or record['profile'] != profile.replace('-', '_')
            or record['fixture']['depth'] != int(depth)):
        raise ValueError(f'incompatible projection: {path}')
    rows.append(record)
raw, model = rows
if raw['fixture'] != model['fixture'] or raw['keccak_permutations'] != model['keccak_permutations']:
    raise ValueError('cannot compare different fixtures')
perms = raw['keccak_permutations']
a, b = raw['keccak_constraint_estimate'], model['keccak_constraint_estimate']
ratio = a / b
with open(summary, 'a', newline='') as f:
    csv.writer(f).writerow([depth, iteration, perms, a, b, ratio])
with open(comparison, 'a') as f:
    f.write(f'| {depth} | projected (sample {iteration}) | {perms} | {a} | {b} | {ratio:.2f}x |\n')
PY
    done
done

cat "$compare_file"
echo ""
echo "Results written to $RUN_DIR"
echo "Comparison file: $compare_file"
