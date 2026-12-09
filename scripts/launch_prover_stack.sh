#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="$ROOT_DIR/output/launch-stack"
STAMP="$(date +%Y%m%d_%H%M%S)"
OUT_DIR="$OUT_ROOT/$STAMP"
mkdir -p "$OUT_DIR"

RPC_HOST="${RPC_HOST:-127.0.0.1}"
RPC_PORT="${RPC_PORT:-8080}"
BRIDGE_HOST="${BRIDGE_HOST:-127.0.0.1}"
BRIDGE_PORT="${BRIDGE_PORT:-8081}"
CONFIG_PATH="${CONFIG_PATH:-configs/default.toml}"
OPS_ENV_FILE="${OPS_ENV_FILE:-$ROOT_DIR/configs/ops_defaults.env.example}"
RPC_BIN_PATH="$ROOT_DIR/target/debug/http_prover_node"
BRIDGE_BIN_PATH="$ROOT_DIR/target/debug/bridge_prover"

if [[ "$CONFIG_PATH" != /* ]]; then
  CONFIG_PATH="$ROOT_DIR/$CONFIG_PATH"
fi

RPC_BASE="http://${RPC_HOST}:${RPC_PORT}"
BRIDGE_BASE="http://${BRIDGE_HOST}:${BRIDGE_PORT}"

if [[ -f "$OPS_ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$OPS_ENV_FILE"
fi

RPC_PID=""
BRIDGE_PID=""

wait_http() {
  local url="$1"
  local attempts="${2:-120}"
  local sleep_s="${3:-0.5}"
  for _ in $(seq 1 "$attempts"); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep "$sleep_s"
  done
  echo "Timed out waiting for $url"
  return 1
}

cleanup_on_error() {
  if [[ -n "${RPC_PID:-}" ]]; then
    kill "$RPC_PID" >/dev/null 2>&1 || true
  fi
  if [[ -n "${BRIDGE_PID:-}" ]]; then
    kill "$BRIDGE_PID" >/dev/null 2>&1 || true
  fi
}
trap cleanup_on_error ERR

echo "Launching prover stack..."
echo "output_dir=$OUT_DIR"
echo "rpc_base=$RPC_BASE"
echo "bridge_base=$BRIDGE_BASE"
echo "config_path=$CONFIG_PATH"
echo "ops_env_file=$OPS_ENV_FILE"

cat >"$OUT_DIR/stack.meta" <<EOF
timestamp=$STAMP
rpc_base=$RPC_BASE
bridge_base=$BRIDGE_BASE
config_path=$CONFIG_PATH
ops_env_file=$OPS_ENV_FILE
RPC_HTTP_MAX_CONCURRENT_REQUESTS=${RPC_HTTP_MAX_CONCURRENT_REQUESTS:-unset}
RPC_HTTP_MAX_QUEUED_REQUESTS=${RPC_HTTP_MAX_QUEUED_REQUESTS:-unset}
RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS=${RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS:-unset}
BRIDGE_MAX_CONCURRENT_PROOF_WORK=${BRIDGE_MAX_CONCURRENT_PROOF_WORK:-unset}
BRIDGE_MAX_QUEUED_PROOF_REQUESTS=${BRIDGE_MAX_QUEUED_PROOF_REQUESTS:-unset}
BRIDGE_QUEUE_WAIT_TIMEOUT_MS=${BRIDGE_QUEUE_WAIT_TIMEOUT_MS:-unset}
EOF

echo "Building launch binaries..."
cargo build --quiet --bin http_prover_node --bin bridge_prover

RPC_HTTP_MAX_CONCURRENT_REQUESTS="${RPC_HTTP_MAX_CONCURRENT_REQUESTS:-2}" \
RPC_HTTP_MAX_QUEUED_REQUESTS="${RPC_HTTP_MAX_QUEUED_REQUESTS:-16}" \
RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS="${RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS:-10}" \
nohup "$RPC_BIN_PATH" \
  --config "$CONFIG_PATH" \
  --host "$RPC_HOST" \
  --port "$RPC_PORT" \
  >"$OUT_DIR/rpc.server.log" 2>&1 </dev/null &
RPC_PID=$!

BRIDGE_MAX_CONCURRENT_PROOF_WORK="${BRIDGE_MAX_CONCURRENT_PROOF_WORK:-4}" \
BRIDGE_MAX_QUEUED_PROOF_REQUESTS="${BRIDGE_MAX_QUEUED_PROOF_REQUESTS:-32}" \
BRIDGE_QUEUE_WAIT_TIMEOUT_MS="${BRIDGE_QUEUE_WAIT_TIMEOUT_MS:-50}" \
BRIDGE_PROVER_PORT="$BRIDGE_PORT" \
nohup "$BRIDGE_BIN_PATH" \
  >"$OUT_DIR/bridge.server.log" 2>&1 </dev/null &
BRIDGE_PID=$!

wait_http "$RPC_BASE/health"
wait_http "$BRIDGE_BASE/health"

curl -fsS "$RPC_BASE/health" >"$OUT_DIR/rpc.health.json"
curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/rpc.metrics.json"
curl -fsS "$BRIDGE_BASE/health" >"$OUT_DIR/bridge.health.json"
curl -fsS "$BRIDGE_BASE/metrics" >"$OUT_DIR/bridge.metrics.json"

cat >"$OUT_DIR/pids.env" <<EOF
RPC_PID=$RPC_PID
BRIDGE_PID=$BRIDGE_PID
EOF

cat >"$OUT_DIR/README.md" <<EOF
# Prover Stack Launch

- RPC worker: $RPC_BASE
- Bridge service: $BRIDGE_BASE
- Config: $CONFIG_PATH
- Ops env source: $OPS_ENV_FILE

Stop commands:

\`\`\`bash
kill $RPC_PID
kill $BRIDGE_PID
\`\`\`

Or use:

\`\`\`bash
scripts/stop_prover_stack.sh --dir "$OUT_DIR"
\`\`\`
EOF

trap - ERR
echo "Prover stack started successfully."
echo "RPC health:    $RPC_BASE/health"
echo "Bridge health: $BRIDGE_BASE/health"
echo "Artifacts:     $OUT_DIR"
