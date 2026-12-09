#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="$ROOT_DIR/output/publication-evidence"
STAMP="$(date +%Y%m%d_%H%M%S)"
if (( $# > 1 )); then echo "Usage: $0 [fresh-output-dir]" >&2; exit 2; fi
OUT_DIR="${1:-$OUT_ROOT/${STAMP}-param-sweep}"
mkdir -p -- "$(dirname -- "$OUT_DIR")"
mkdir -- "$OUT_DIR"  # Never append to an earlier capture.
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
cd "$ROOT_DIR"

# Capture environment metadata
rustc --version >"$OUT_DIR/rustc.version.txt"
cargo --version >"$OUT_DIR/cargo.version.txt"
uname -a >"$OUT_DIR/uname.txt"
if command -v nproc >/dev/null 2>&1; then
  nproc >"$OUT_DIR/cpu.count.txt"
fi
if [[ -f /proc/meminfo ]]; then
  grep -E 'MemTotal|MemAvailable' /proc/meminfo >"$OUT_DIR/memory.info.txt"
fi
if [[ -f /proc/cpuinfo ]]; then
  grep -m1 'model name' /proc/cpuinfo >"$OUT_DIR/cpu.model.txt" || true
fi

echo "timestamp=$STAMP" >"$OUT_DIR/run.meta"
echo "mode=publication" >>"$OUT_DIR/run.meta"

# Run sweep for both depths (6 and 8)
for depth in 6 8; do
  echo "==> Running param_sweep depth=$depth"
  cargo run -p folding --release --bin param_sweep -- \
    --scenario basic --depth "$depth" --seed 0 \
    --ring-degrees 512,1024,2048,4096,6144 --modulus-bits 61,77,91 \
    --decomp-bases 4294967296 --out-dir "$OUT_DIR/depth${depth}"
done

# Generate capacity_sweep.csv for publication summary
python3 scripts/generate_capacity_report.py "$OUT_DIR"

cat >"$OUT_DIR/README.md" <<EOF
# Parameter Sweep Evidence (M6)

- Timestamp: $STAMP
- Model parameters, counted rows and capacity violations: CAPACITY_SWEEP.md
- Machine-readable model results: capacity_sweep.csv
- Inputs: depth*/sweep_results.jsonl
EOF

echo "Param sweep evidence generated: $OUT_DIR"
