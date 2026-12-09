#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Timestamped output directory
TS=$(date +%Y%m%d_%H%M%S)
OUT="output/publication-evidence/${TS}/admission-dos"
mkdir -p "${OUT}"

# Start the instrumented RPC server in the background
export ADMISSION_METRICS_DIR="${OUT}/admission-metrics"
mkdir -p "$ADMISSION_METRICS_DIR"
cargo run --release --bin http_prover_node --features admission-metrics -- --config configs/ci.toml > "${OUT}/server.log" 2>&1 &
SERVER_PID=$!

# Wait for /health to become ready
echo "⏳ Waiting for server to become healthy..."
until curl -sf http://127.0.0.1:8080/health > /dev/null 2>&1; do
  sleep 1
done
echo "✅ Server is healthy."

# Workload list
WORKLOADS=(
  valid-but-expensive-depth8
  rlp-bomb-malformed
  high-entropy-random
  replay-payload
  saturated-partition
  oversized-proof
)

# Run each workload sequentially
for w in "${WORKLOADS[@]}"; do
  echo "▶️  Workload: ${w}"
  cargo run --release --bin admission_workload_gen -- \
    --target http://127.0.0.1:8080/prove \
    --workload "${w}" \
    --concurrency 16 \
    --duration-secs 30 \
    --out "${OUT}/${w}.jsonl"
  echo "✅ Completed ${w}"
done

# Stop server
echo "🛑 Stopping server..."
kill ${SERVER_PID} || true
# Copy server metrics into admission-dos for archiving
if compgen -G "${ADMISSION_METRICS_DIR}/*.jsonl" > /dev/null; then
  cp "${ADMISSION_METRICS_DIR}"/*.jsonl "${OUT}/server-metrics.jsonl" || true
fi

wait ${SERVER_PID} || true

echo "🎉 All admission DoS experiments complete."
echo "📁 Artifacts: ${OUT}"
echo "💡 Next: run M7.3 analysis to generate ADMISSION_DOS.md"
