#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="${ROOT_DIR}/output/publication-evidence"
STAMP="$(date +%Y%m%d-%H%M%S)-gkr-only"
RUN_DIR="${OUT_ROOT}/${STAMP}"
mkdir -p "${OUT_ROOT}"
mkdir "${RUN_DIR}"
cd "${ROOT_DIR}"

ITERATIONS=${ITERATIONS:-10}
[[ "${ITERATIONS}" =~ ^[1-9][0-9]*$ ]] || { echo 'ITERATIONS must be positive' >&2; exit 2; }
TARGET_DIR=${CARGO_TARGET_DIR:-${ROOT_DIR}/target}
BINARY="${TARGET_DIR}/release/bridge_relation_full"
# Keep Cargo, compilation and other depths outside each process RSS observation.
cargo build --locked --release -p evm-relation-bench --bin bridge_relation_full --target-dir "${TARGET_DIR}"

echo "=== Bridge Relation Benchmark Run ===" | tee "${RUN_DIR}/run.log"
echo "timestamp: ${STAMP}" | tee -a "${RUN_DIR}/run.log"
echo "iterations: ${ITERATIONS}" | tee -a "${RUN_DIR}/run.log"
echo "binary: ${BINARY}" | tee -a "${RUN_DIR}/run.log"

for ((i=1; i<=ITERATIONS; i++)); do
    for depth in 6 8; do
        run="${RUN_DIR}/bridge-relation/iter_${i}/d${depth}"
        mkdir -p "${run}"
        echo "Iteration ${i}/${ITERATIONS}, depth ${depth}" | tee -a "${RUN_DIR}/run.log"
        /usr/bin/time -f '%M' -o "${run}/rss_kib.txt" \
            "${BINARY}" --depths "${depth}" --out "${run}" 2>&1 | tee -a "${RUN_DIR}/run.log"
        read -r peak < "${run}/rss_kib.txt"
        [[ "${peak}" =~ ^[1-9][0-9]*$ ]] || { echo 'peak process RSS unavailable' >&2; exit 1; }
        printf '{"scope":"single_depth_runner_process","peak_rss_kib":%s}\n' "${peak}" > "${run}/depth${depth}-basic/memory_profile.json"
    done
done

# Aggregate CSV rows across all iterations (per-depth)
echo "" | tee -a "${RUN_DIR}/run.log"
echo "=== Aggregating results ===" | tee -a "${RUN_DIR}/run.log"

COMBINED="${RUN_DIR}/summary_combined.csv"
python3 - "${RUN_DIR}" "${ITERATIONS}" <<'PY'
import csv, json, sys
from pathlib import Path
root, repetitions = Path(sys.argv[1]), int(sys.argv[2])
with (root / 'summary_combined.csv').open('x', newline='') as out:
    writer = None
    for i in range(1, repetitions + 1):
        for depth in (6, 8):
            path = root / 'bridge-relation' / f'iter_{i}' / f'd{depth}' / f'depth{depth}-basic'
            metrics = json.loads((path / 'metrics.json').read_text())
            if (metrics['scenario'] != 'bridge_fixture_gkr_only' or metrics['depth'] != depth
                    or metrics['statement_hash_check_ok'] is not True or metrics['gkr_public_verify_ok'] is not True):
                raise ValueError(f'not an accepted public GKR sample: {path}')
            rss = json.loads((path / 'memory_profile.json').read_text())
            row = dict(iteration=i, **metrics, peak_runner_rss_kib=rss['peak_rss_kib'])
            if writer is None:
                writer = csv.DictWriter(out, fieldnames=row.keys())
                writer.writeheader()
            writer.writerow(row)
PY

echo "Combined CSV: ${COMBINED}" | tee -a "${RUN_DIR}/run.log"
wc -l "${COMBINED}" | tee -a "${RUN_DIR}/run.log"

# Statistics
echo "" | tee -a "${RUN_DIR}/run.log"
echo "=== Statistics ===" | tee -a "${RUN_DIR}/run.log"

python3 - "${COMBINED}" <<'PY' >> "${RUN_DIR}/statistics.txt" 2>&1
import csv, sys, statistics
from collections import defaultdict
depths = defaultdict(list)
with open(sys.argv[1]) as f:
    reader = csv.DictReader(f)
    for row in reader:
        d = int(row['depth'])
        depths[d].append(row)
for d, rows in depths.items():
    print(f"\nDepth {d} ({len(rows)} iterations):")
    for field in ['build_time_ms', 'gkr_prove_ms', 'gkr_public_verify_ms', 'statement_hash_check_ms',
                  'proof_bundle_bincode_bytes', 'proof_bundle_json_pretty_bytes', 'peak_runner_rss_kib', 'layers', 'gates']:
        vals = [float(r[field]) for r in rows if r[field]]
        if vals:
            median = statistics.median(vals)
            sd = f'{statistics.stdev(vals):.3f}' if len(vals) > 1 else 'unmeasured'
            minv = min(vals)
            maxv = max(vals)
            p95 = sorted(vals)[(95 * len(vals) + 99) // 100 - 1]
            print(f"  {field}: n={len(vals)}, median={median:.3f}, sample_sd={sd}, min={minv:.3f}, max={maxv:.3f}, p95={p95:.3f}")
PY
cat "${RUN_DIR}/statistics.txt" | tee -a "${RUN_DIR}/run.log"

# Generate bridge-relation/SUMMARY.md with tables
SUMMARY="${RUN_DIR}/bridge-relation/SUMMARY.md"
{
  echo "# GKR-only Fixture Benchmark Summary"
  echo ""
  echo "**Run:** ${STAMP}"
  echo "**Iterations:** ${ITERATIONS}"
  echo ""
  echo "## Per-Depth Statistics"
  echo ""
  cat "${RUN_DIR}/statistics.txt"
  echo ""
  echo "## Artifacts"
  echo ""
  echo "| Path | Description |"
  echo "|------|-------------|"
  for i in $(seq 1 ${ITERATIONS}); do
    echo "| bridge-relation/iter_${i}/ | Iteration ${i} run directory |"
  done
  echo "| summary_combined.csv | Aggregated CSV (all iterations) |"
  echo "| statistics.txt | Median, sample SD, range and p95 by depth; RSS covers the entire single-depth runner process |"
  echo "| run.log | Full script log |"
} > "${SUMMARY}"
echo "SUMMARY.md written to ${SUMMARY}" | tee -a "${RUN_DIR}/run.log"

echo "" | tee -a "${RUN_DIR}/run.log"
echo "✅ Benchmark run complete: ${RUN_DIR}" | tee -a "${RUN_DIR}/run.log"
