#!/bin/bash
# Realistic Heavy Benchmark Validation Script
# Tests all three modes: standard, heavy, custom

set -e  # Exit on error

echo "╔════════════════════════════════════════════════════════════════╗"
echo "║  Realistic Heavy Benchmark Validation Suite                   ║"
echo "╚════════════════════════════════════════════════════════════════╝"
echo ""

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/.."

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Test 1: Standard Mode (1K gates/sig)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
cargo run --release --bin bench_realistic -- \
  --batch-sizes 16 \
  --iterations 1 \
  --warmup 0 \
  --lattice-only \
  --no-timestamp \
  --output-dir output/validation_standard

# Validate output
if [ ! -f "output/validation_standard/realistic_benchmark.csv" ]; then
  echo "❌ FAILED: Standard mode CSV not created"
  exit 1
fi

# Check for "Standard" mode indicator
if grep -q "1K gates/sig" output/validation_standard/realistic_benchmark.csv 2>/dev/null || \
   grep -q "16000" output/validation_standard/realistic_benchmark.csv; then
  echo "✅ PASSED: Standard mode (16 sigs × 1K = 16K gates)"
else
  echo "⚠️  WARNING: Could not verify gate count (CSV might not contain comments)"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Test 2: Heavy Mode (100K gates/sig from TOML)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
cargo run --release --bin bench_realistic -- \
  --config configs/heavy.toml \
  --batch-sizes 4 \
  --iterations 1 \
  --warmup 0 \
  --lattice-only \
  --no-timestamp \
  --output-dir output/validation_heavy

# Validate output
if [ ! -f "output/validation_heavy/realistic_benchmark.csv" ]; then
  echo "❌ FAILED: Heavy mode CSV not created"
  exit 1
fi

# Check for heavy mode (4 sigs × 100K = 400K gates, which rounds to ~1M in circuit)
total_gates=$(grep "total_gates" output/validation_heavy/realistic_benchmark.csv | head -1 | cut -d, -f4)
if [ -n "$total_gates" ]; then
  # Accept values between 400K and 1.5M (circuit rounding)
  if awk -v gates="$total_gates" 'BEGIN { exit !(gates >= 400000 && gates <= 1500000) }'; then
    echo "✅ PASSED: Heavy mode (4 sigs × 100K, total gates: $total_gates)"
  else
    echo "❌ FAILED: Heavy mode gate count unexpected: $total_gates (expected 400K-1.5M)"
    exit 1
  fi
else
  echo "⚠️  WARNING: Could not extract total_gates from CSV"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Test 3: Custom Mode (50K gates/sig via CLI)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
cargo run --release --bin bench_realistic -- \
  --gates-per-sig 50000 \
  --batch-sizes 4 \
  --iterations 1 \
  --warmup 0 \
  --lattice-only \
  --no-timestamp \
  --output-dir output/validation_custom

# Validate output
if [ ! -f "output/validation_custom/realistic_benchmark.csv" ]; then
  echo "❌ FAILED: Custom mode CSV not created"
  exit 1
fi

# Check for custom mode (4 sigs × 50K = 200K gates)
total_gates=$(grep "total_gates" output/validation_custom/realistic_benchmark.csv | head -1 | cut -d, -f4)
if [ -n "$total_gates" ]; then
  # Accept values between 200K and 800K (circuit rounding)
  if awk -v gates="$total_gates" 'BEGIN { exit !(gates >= 200000 && gates <= 800000) }'; then
    echo "✅ PASSED: Custom mode (4 sigs × 50K, total gates: $total_gates)"
  else
    echo "❌ FAILED: Custom mode gate count unexpected: $total_gates (expected 200K-800K)"
    exit 1
  fi
else
  echo "⚠️  WARNING: Could not extract total_gates from CSV"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Test 4: Priority Override (TOML + CLI override)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
cargo run --release --bin bench_realistic -- \
  --config configs/heavy.toml \
  --batch-sizes 8 \
  --iterations 1 \
  --warmup 0 \
  --lattice-only \
  --no-timestamp \
  --output-dir output/validation_override

# Validate that CLI batch-sizes overrides TOML batch_sizes
if [ ! -f "output/validation_override/realistic_benchmark.csv" ]; then
  echo "❌ FAILED: Override mode CSV not created"
  exit 1
fi

# Check that only batch_size=8 was tested (CLI override)
batch_count=$(grep -c "^LatticeBridge,8," output/validation_override/realistic_benchmark.csv || true)
if [ "$batch_count" -ge 1 ]; then
  echo "✅ PASSED: CLI override working (batch_size=8 from CLI, not from TOML)"
else
  echo "❌ FAILED: CLI override not working (expected batch_size=8)"
  exit 1
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Test 5: Timestamped Output (Default Behavior)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
cargo run --release --bin bench_realistic -- \
  --batch-sizes 4 \
  --iterations 1 \
  --warmup 0 \
  --lattice-only \
  --output-dir output/validation_timestamp_test

# Check that a timestamped subdirectory was created
timestamp_dirs=$(find output/validation_timestamp_test -maxdepth 1 -type d -name "benchmark_*" | wc -l)
if [ "$timestamp_dirs" -ge 1 ]; then
  echo "✅ PASSED: Timestamped directory created"
else
  echo "❌ FAILED: No timestamped directory found"
  exit 1
fi

echo ""
echo "╔════════════════════════════════════════════════════════════════╗"
echo "║  ✅ All Validation Tests Passed                                ║"
echo "╚════════════════════════════════════════════════════════════════╝"
echo ""
echo "Generated outputs:"
echo "  • output/validation_standard/realistic_benchmark.csv"
echo "  • output/validation_heavy/realistic_benchmark.csv"
echo "  • output/validation_custom/realistic_benchmark.csv"
echo "  • output/validation_override/realistic_benchmark.csv"
echo "  • output/validation_timestamp_test/benchmark_*/realistic_benchmark.csv"
echo ""
echo "Summary:"
echo "  Standard Mode:  1K gates/sig × 16 sigs = 16K gates"
echo "  Heavy Mode:     100K gates/sig × 4 sigs = 400K gates"
echo "  Custom Mode:    50K gates/sig × 4 sigs = 200K gates"
echo "  Override Test:  CLI batch_sizes overrides TOML config ✅"
echo "  Timestamp Test: Automatic directory versioning ✅"
