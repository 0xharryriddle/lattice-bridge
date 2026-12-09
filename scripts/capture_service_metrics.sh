#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="$ROOT_DIR/output/service-metrics"
STAMP="$(date +%Y%m%d_%H%M%S)"
OUT_DIR="$OUT_ROOT/$STAMP"

RPC_BASE="${RPC_BASE:-http://127.0.0.1:8080}"
BRIDGE_BASE="${BRIDGE_BASE:-http://127.0.0.1:8080}"

mkdir -p "$OUT_DIR"

echo "Capturing service metrics into: $OUT_DIR"
echo "rpc_base=$RPC_BASE" | tee "$OUT_DIR/targets.env"
echo "bridge_base=$BRIDGE_BASE" | tee -a "$OUT_DIR/targets.env"

curl -fsS "$RPC_BASE/health" >"$OUT_DIR/rpc.health.idle.json"
curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/rpc.metrics.idle.json"
curl -fsS "$BRIDGE_BASE/health" >"$OUT_DIR/bridge.health.idle.json"
curl -fsS "$BRIDGE_BASE/metrics" >"$OUT_DIR/bridge.metrics.idle.json"

cat >"$OUT_DIR/README.md" <<EOF
# Service Metrics Snapshot

- Timestamp: $STAMP
- RPC base: $RPC_BASE
- Bridge base: $BRIDGE_BASE
- Captured files:
  - rpc.health.idle.json
  - rpc.metrics.idle.json
  - bridge.health.idle.json
  - bridge.metrics.idle.json
EOF

echo "Snapshot complete: $OUT_DIR"
