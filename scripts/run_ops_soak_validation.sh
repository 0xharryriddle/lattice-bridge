#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="$ROOT_DIR/output/ops-soak"
STAMP="$(date +%Y%m%d_%H%M%S)"
OUT_DIR="$OUT_ROOT/$STAMP"
mkdir -p "$OUT_DIR"

RPC_PORT="${RPC_PORT:-28080}"
BRIDGE_PORT="${BRIDGE_PORT:-28081}"
RPC_BASE="${RPC_BASE:-http://127.0.0.1:${RPC_PORT}}"
BRIDGE_BASE="${BRIDGE_BASE:-http://127.0.0.1:${BRIDGE_PORT}}"
OPS_ENV_FILE="${OPS_ENV_FILE:-$ROOT_DIR/configs/ops_defaults.env.example}"
USE_EXISTING_SERVICES="${USE_EXISTING_SERVICES:-0}"

SOAK_ROUNDS="${SOAK_ROUNDS:-0}"
SOAK_MINUTES="${SOAK_MINUTES:-2880}"  # 48 hours default for WS-8
ROUND_SECONDS="${ROUND_SECONDS:-30}"
PROBE_CONCURRENCY="${PROBE_CONCURRENCY:-32}"
PROBE_REQUESTS="${PROBE_REQUESTS:-300}"
REQUEST_TIMEOUT_SECONDS="${REQUEST_TIMEOUT_SECONDS:-5}"
MEMORY_CHECK_INTERVAL="${MEMORY_CHECK_INTERVAL:-3600}"  # Check memory every hour

if [[ "$SOAK_ROUNDS" == "0" ]]; then
  SOAK_ROUNDS=$(( (SOAK_MINUTES * 60) / ROUND_SECONDS ))
fi

if (( SOAK_ROUNDS < 1 )); then
  SOAK_ROUNDS=1
fi

if [[ -f "$OPS_ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$OPS_ENV_FILE"
fi

RPC_PID=""
BRIDGE_PID=""

cleanup() {
  if [[ -n "${RPC_PID:-}" ]]; then
    kill -0 "$RPC_PID" >/dev/null 2>&1 || true
    wait "$RPC_PID" >/dev/null 2>&1 || true
  fi
  if [[ -n "${BRIDGE_PID:-}" ]]; then
    kill -0 "$BRIDGE_PID" >/dev/null 2>&1 || true
    wait "$BRIDGE_PID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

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

probe_json() {
  local url="$1"
  local payload_file="$2"
  local output_prefix="$3"
  python3 "$ROOT_DIR/scripts/load_probe.py" \
    --url "$url" \
    --method POST \
    --json-file "$payload_file" \
    --requests "$PROBE_REQUESTS" \
    --concurrency "$PROBE_CONCURRENCY" \
    --timeout-seconds "$REQUEST_TIMEOUT_SECONDS" \
    --output "$OUT_DIR/${output_prefix}.json" \
    >"$OUT_DIR/${output_prefix}.stdout.json"
}

cat >"$OUT_DIR/run.meta" <<EOF
timestamp=$STAMP
rpc_base=$RPC_BASE
bridge_base=$BRIDGE_BASE
use_existing_services=$USE_EXISTING_SERVICES
soak_rounds=$SOAK_ROUNDS
round_seconds=$ROUND_SECONDS
probe_requests=$PROBE_REQUESTS
probe_concurrency=$PROBE_CONCURRENCY
request_timeout_seconds=$REQUEST_TIMEOUT_SECONDS
ops_env_file=$OPS_ENV_FILE
RPC_HTTP_MAX_CONCURRENT_REQUESTS=${RPC_HTTP_MAX_CONCURRENT_REQUESTS:-unset}
RPC_HTTP_MAX_QUEUED_REQUESTS=${RPC_HTTP_MAX_QUEUED_REQUESTS:-unset}
RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS=${RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS:-unset}
BRIDGE_MAX_CONCURRENT_PROOF_WORK=${BRIDGE_MAX_CONCURRENT_PROOF_WORK:-unset}
BRIDGE_MAX_QUEUED_PROOF_REQUESTS=${BRIDGE_MAX_QUEUED_PROOF_REQUESTS:-unset}
BRIDGE_QUEUE_WAIT_TIMEOUT_MS=${BRIDGE_QUEUE_WAIT_TIMEOUT_MS:-unset}
EOF

cat >"$OUT_DIR/rpc.verify.payload.json" <<'EOF'
{"request_id":"soak-rpc-verify","proof_hex":"0x00","batch_size":2}
EOF

cat >"$OUT_DIR/rpc.aggregate_single.payload.json" <<'EOF'
{"request_id":"soak-rpc-agg-single","proof_hex":"0x00","batch_size":2,"verify":false}
EOF

cat >"$OUT_DIR/bridge.verify_submission.payload.json" <<'EOF'
{"bundle_hex":"0x00"}
EOF

if [[ "$USE_EXISTING_SERVICES" == "1" ]]; then
  echo "Using pre-existing services at RPC=$RPC_BASE and BRIDGE=$BRIDGE_BASE"
  wait_http "$RPC_BASE/health"
  wait_http "$BRIDGE_BASE/health"
else
  echo "Starting RPC HTTP worker on $RPC_BASE"
  RPC_HTTP_MAX_CONCURRENT_REQUESTS="${RPC_HTTP_MAX_CONCURRENT_REQUESTS:-2}" \
  RPC_HTTP_MAX_QUEUED_REQUESTS="${RPC_HTTP_MAX_QUEUED_REQUESTS:-16}" \
  RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS="${RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS:-10}" \
  cargo run --quiet --bin http_prover_node -- \
    --config configs/default.toml \
    --host 127.0.0.1 \
    --port "$RPC_PORT" \
    >"$OUT_DIR/rpc.server.log" 2>&1 &
  RPC_PID=$!
  wait_http "$RPC_BASE/health"

  echo "Starting bridge service on $BRIDGE_BASE"
  BRIDGE_MAX_CONCURRENT_PROOF_WORK="${BRIDGE_MAX_CONCURRENT_PROOF_WORK:-4}" \
  BRIDGE_MAX_QUEUED_PROOF_REQUESTS="${BRIDGE_MAX_QUEUED_PROOF_REQUESTS:-32}" \
  BRIDGE_QUEUE_WAIT_TIMEOUT_MS="${BRIDGE_QUEUE_WAIT_TIMEOUT_MS:-50}" \
  BRIDGE_PROVER_PORT="$BRIDGE_PORT" \
  cargo run --quiet --bin bridge_prover \
    >"$OUT_DIR/bridge.server.log" 2>&1 &
  BRIDGE_PID=$!
  wait_http "$BRIDGE_BASE/health"
fi

for round in $(seq 1 "$SOAK_ROUNDS"); do
  ROUND_TAG="$(printf 'round_%03d' "$round")"
  echo "Running soak round $round/$SOAK_ROUNDS"

  curl -fsS "$RPC_BASE/health" >"$OUT_DIR/${ROUND_TAG}.rpc.health.pre.json"
  curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/${ROUND_TAG}.rpc.metrics.pre.json"
  curl -fsS "$BRIDGE_BASE/health" >"$OUT_DIR/${ROUND_TAG}.bridge.health.pre.json"
  curl -fsS "$BRIDGE_BASE/metrics" >"$OUT_DIR/${ROUND_TAG}.bridge.metrics.pre.json"

  probe_json "$RPC_BASE/verify" "$OUT_DIR/rpc.verify.payload.json" "${ROUND_TAG}.rpc.verify"
  probe_json "$RPC_BASE/aggregate-exact-single" "$OUT_DIR/rpc.aggregate_single.payload.json" "${ROUND_TAG}.rpc.aggregate_exact_single"
  probe_json "$BRIDGE_BASE/api/v1/proof/verify-submission" "$OUT_DIR/bridge.verify_submission.payload.json" "${ROUND_TAG}.bridge.verify_submission"

  # Memory audit — record RSS (resident set size) for both services
  if [[ -n "${RPC_PID:-}" ]] && kill -0 "$RPC_PID" 2>/dev/null; then
    ps -o rss= -p "$RPC_PID" >> "$OUT_DIR/${ROUND_TAG}.rpc.memory.rss.kb"
  fi
  if [[ -n "${BRIDGE_PID:-}" ]] && kill -0 "$BRIDGE_PID" 2>/dev/null; then
    ps -o rss= -p "$BRIDGE_PID" >> "$OUT_DIR/${ROUND_TAG}.bridge.memory.rss.kb"
  fi

  if (( round < SOAK_ROUNDS )); then
    sleep "$ROUND_SECONDS"
  fi
done

for round in $(seq 1 "$SOAK_ROUNDS"); do
  ROUND_TAG="$(printf 'round_%03d' "$round")"
  
  curl -fsS "$RPC_BASE/health" >"$OUT_DIR/${ROUND_TAG}.rpc.health.post.json"
  curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/${ROUND_TAG}.rpc.metrics.post.json"
  curl -fsS "$BRIDGE_BASE/health" >"$OUT_DIR/${ROUND_TAG}.bridge.health.post.json"
  curl -fsS "$BRIDGE_BASE/metrics" >"$OUT_DIR/${ROUND_TAG}.bridge.metrics.post.json"
done

cat >"$OUT_DIR/README.md" <<EOF
# Ops Soak Validation

- Timestamp: $STAMP
- RPC base: $RPC_BASE
- Bridge base: $BRIDGE_BASE
- Soak rounds: $SOAK_ROUNDS
- Round spacing (seconds): $ROUND_SECONDS
- Probe requests per endpoint/round: $PROBE_REQUESTS
- Probe concurrency: $PROBE_CONCURRENCY
- Use existing services: $USE_EXISTING_SERVICES

Per round artifacts:

- \`round_XXX.rpc.verify*.json\`
- \`round_XXX.rpc.aggregate_exact_single*.json\`
- \`round_XXX.bridge.verify_submission*.json\`
- pre/post health and metrics snapshots for both services
- \`round_XXX.rpc.memory.rss.kb\` and \`round_XXX.bridge.memory.rss.kb\` (memory audit)

This script advances long-run local admission/health validation beyond
single-burst checks in \`scripts/run_ops_live_validation.sh\`. Set
\`USE_EXISTING_SERVICES=1\` and provide \`RPC_BASE\` / \`BRIDGE_BASE\` to run
the same soak probes against deployed target infrastructure.
EOF

echo "Ops soak validation complete: $OUT_DIR"
