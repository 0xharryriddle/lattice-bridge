#!/bin/bash
# Fair Comparison Benchmark Suite
# Runs all systems with normalized circuit complexity for publication figures

set -e

echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║  Fair Comparison Benchmark Suite                                 ║"
echo "║  Normalized circuit complexity across all systems                ║"
echo "╚══════════════════════════════════════════════════════════════════╝"
echo ""

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/.."

# Configuration
BATCH_SIZES="16,32,64,128,256"
ITERATIONS=5
WARMUP=2
OUTPUT_BASE="output/fair_comparison_$(date +%Y%m%d_%H%M%S)"

echo "Configuration:"
echo "  Batch sizes: $BATCH_SIZES"
echo "  Iterations:  $ITERATIONS"
echo "  Warmup:      $WARMUP"
echo "  Output dir:  $OUTPUT_BASE"
echo ""

# ============================================================================
# Benchmark 1: Fair Comparison (1K gates/sig)
# ============================================================================
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Benchmark 1: Fair Comparison (1K gates/sig)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "This benchmark uses circuit complexity comparable to external systems:"
echo "  • Groth16: 300 constraints per signature"
echo "  • Plonky2: 500 gates per signature"
echo "  • LatticeBridge: 1000 gates per signature"
echo ""

cargo run --release --bin bench_unified -- \
  --config configs/fair_comparison.toml \
  --batch-sizes "$BATCH_SIZES" \
  --iterations "$ITERATIONS" \
  --warmup "$WARMUP" \
  --with-citations \
  --no-timestamp \
  --output-dir "$OUTPUT_BASE/fair_comparison"

echo ""
echo "✅ Fair comparison benchmark complete"
echo ""

# ============================================================================
# Benchmark 2: Optimized Standard Mode (Default)
# ============================================================================
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Benchmark 2: Optimized Standard Mode (No TOML config)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "This uses the default hardcoded parameters (1K gates/sig)."
echo ""

cargo run --release --bin bench_unified -- \
  --batch-sizes "$BATCH_SIZES" \
  --iterations "$ITERATIONS" \
  --warmup "$WARMUP" \
  --with-citations \
  --no-timestamp \
  --output-dir "$OUTPUT_BASE/standard"

echo ""
echo "✅ Standard mode benchmark complete"
echo ""

# ============================================================================
# Generate Publication Figures
# ============================================================================
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Generating Publication Figures"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# Check if plot script exists
if [ -f "scripts/plot_realistic.py" ]; then
  echo "Generating plots for fair comparison..."
  python3 scripts/plot_realistic.py --input "$OUTPUT_BASE/fair_comparison/realistic_benchmark.csv" --output "$OUTPUT_BASE/figures"
  
  echo "Generating plots for standard mode..."
  python3 scripts/plot_realistic.py --input "$OUTPUT_BASE/standard/realistic_benchmark.csv" --output "$OUTPUT_BASE/figures_standard"
  
  echo ""
  echo "✅ Figures generated"
else
  echo "⚠️  Warning: scripts/plot_realistic.py not found"
  echo "   You can manually plot the CSV files in $OUTPUT_BASE"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Summary"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "Results saved to: $OUTPUT_BASE"
echo ""
echo "CSV files:"
echo "  • $OUTPUT_BASE/fair_comparison/realistic_benchmark.csv"
echo "  • $OUTPUT_BASE/standard/realistic_benchmark.csv"
echo ""
echo "Figures (if generated):"
echo "  • $OUTPUT_BASE/figures/*.pdf"
echo "  • $OUTPUT_BASE/figures_standard/*.pdf"
echo ""
echo "Next steps:"
echo "  1. Review CSV data for outliers"
echo "  2. Check figures for publication quality"
echo "  3. Compare LatticeBridge vs external systems"
echo "  4. Use in paper: Table 1 (performance comparison)"
echo ""
echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║  ✅ Fair Comparison Benchmark Complete                           ║"
echo "╚══════════════════════════════════════════════════════════════════╝"
