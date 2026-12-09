#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="$ROOT_DIR/output/ops-validation"
STAMP="$(date +%Y%m%d_%H%M%S)"
OUT_DIR="$OUT_ROOT/$STAMP"
mkdir -p "$OUT_DIR"

RPC_PORT="${RPC_PORT:-18080}"
BRIDGE_PORT="${BRIDGE_PORT:-18081}"
RPC_BASE="http://127.0.0.1:${RPC_PORT}"
BRIDGE_BASE="http://127.0.0.1:${BRIDGE_PORT}"

RPC_PID=""
BRIDGE_PID=""

cleanup() {
  if [[ -n "${RPC_PID:-}" ]]; then
    kill "$RPC_PID" >/dev/null 2>&1 || true
    wait "$RPC_PID" >/dev/null 2>&1 || true
  fi
  if [[ -n "${BRIDGE_PID:-}" ]]; then
    kill "$BRIDGE_PID" >/dev/null 2>&1 || true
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

echo "Output directory: $OUT_DIR"

cat >"$OUT_DIR/rpc.prove.payload.json" <<'EOF'
{"request_id":"ops-rpc-prove","batch_size":128}
EOF
cat >"$OUT_DIR/rpc.verify.payload.json" <<'EOF'
{"request_id":"ops-rpc-verify","proof_hex":"0x00","batch_size":2}
EOF
cat >"$OUT_DIR/rpc.aggregate_single.payload.json" <<'EOF'
{"request_id":"ops-rpc-agg-single","proof_hex":"0x00","batch_size":2,"verify":false}
EOF
cat >"$OUT_DIR/rpc.aggregate_batch.payload.json" <<'EOF'
{"request_id":"ops-rpc-agg-batch","proof_hexes":["0x00"],"batch_sizes":[2],"verify":false}
EOF
cat >"$OUT_DIR/rpc.verify_aggregated.payload.json" <<'EOF'
{"request_id":"ops-rpc-verify-agg","proof_hex":"0x00"}
EOF

cat >"$OUT_DIR/bridge.verify_submission.payload.json" <<'EOF'
{"bundle_hex":"0x00"}
EOF
cat >"$OUT_DIR/bridge.verify_submission_for_request.payload.json" <<'EOF'
{
  "bundle_hex":"0x00",
  "witness":{
    "chain_id":"1",
    "number":1,
    "parent_hash":"0x1111111111111111111111111111111111111111111111111111111111111111",
    "header_rlp":"0x01"
  },
  "statement":{
    "public_inputs":{
      "src_root":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],
      "dst_root":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],
      "msg_hash":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],
      "timestamp":1
    },
    "proof_header":{
      "version":1,
      "num_queries":24,
      "num_layers":20,
      "flags":0
    }
  },
  "allow_legacy":false
}
EOF
cat >"$OUT_DIR/bridge.inspect_submission.payload.json" <<'EOF'
{"bundle_hex":"0x00","allow_legacy":false}
EOF

probe_json() {
  local url="$1"
  local payload_file="$2"
  local requests="$3"
  local concurrency="$4"
  local timeout_seconds="$5"
  local output_prefix="$6"

  python3 "$ROOT_DIR/scripts/load_probe.py" \
    --url "$url" \
    --method POST \
    --json-file "$payload_file" \
    --requests "$requests" \
    --concurrency "$concurrency" \
    --timeout-seconds "$timeout_seconds" \
    --output "$OUT_DIR/${output_prefix}.json" \
    >"$OUT_DIR/${output_prefix}.stdout.json"
}

echo "Starting RPC HTTP worker on ${RPC_BASE}"
RPC_HTTP_MAX_CONCURRENT_REQUESTS=1 \
RPC_HTTP_MAX_QUEUED_REQUESTS=1 \
RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS=1 \
cargo run --quiet --bin http_prover_node -- \
  --config configs/default.toml \
  --host 127.0.0.1 \
  --port "$RPC_PORT" \
  >"$OUT_DIR/rpc.server.log" 2>&1 &
RPC_PID=$!
wait_http "$RPC_BASE/health"

curl -fsS "$RPC_BASE/health" >"$OUT_DIR/rpc.health.idle.json"
curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/rpc.metrics.idle.json"

probe_json "$RPC_BASE/prove" "$OUT_DIR/rpc.prove.payload.json" 120 32 15 "rpc.prove.load"
curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/rpc.metrics.after_prove.json"
probe_json "$RPC_BASE/verify" "$OUT_DIR/rpc.verify.payload.json" 400 128 5 "rpc.verify.load"
curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/rpc.metrics.after_verify.json"
probe_json "$RPC_BASE/aggregate-exact-single" "$OUT_DIR/rpc.aggregate_single.payload.json" 400 128 5 "rpc.aggregate_exact_single.load"
curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/rpc.metrics.after_aggregate_single.json"
probe_json "$RPC_BASE/aggregate-exact-batch" "$OUT_DIR/rpc.aggregate_batch.payload.json" 400 128 5 "rpc.aggregate_exact_batch.load"
curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/rpc.metrics.after_aggregate_batch.json"
probe_json "$RPC_BASE/aggregate-exact-batch-partitioned" "$OUT_DIR/rpc.aggregate_batch.payload.json" 400 128 5 "rpc.aggregate_exact_batch_partitioned.load"
curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/rpc.metrics.after_aggregate_partitioned.json"
probe_json "$RPC_BASE/verify-aggregated" "$OUT_DIR/rpc.verify_aggregated.payload.json" 400 128 5 "rpc.verify_aggregated.load"
curl -fsS "$RPC_BASE/health" >"$OUT_DIR/rpc.health.load.json"
curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/rpc.metrics.load.json"

kill "$RPC_PID" >/dev/null 2>&1 || true
wait "$RPC_PID" >/dev/null 2>&1 || true
RPC_PID=""

echo "Starting bridge prover on ${BRIDGE_BASE}"
BRIDGE_MAX_CONCURRENT_PROOF_WORK=1 \
BRIDGE_MAX_QUEUED_PROOF_REQUESTS=1 \
BRIDGE_QUEUE_WAIT_TIMEOUT_MS=1 \
BRIDGE_PROVER_PORT="$BRIDGE_PORT" \
cargo run --quiet --bin bridge_prover \
  >"$OUT_DIR/bridge.server.log" 2>&1 &
BRIDGE_PID=$!
wait_http "$BRIDGE_BASE/health"

curl -fsS "$BRIDGE_BASE/health" >"$OUT_DIR/bridge.health.idle.json"
curl -fsS "$BRIDGE_BASE/metrics" >"$OUT_DIR/bridge.metrics.idle.json"

probe_json "$BRIDGE_BASE/api/v1/proof/verify-submission" "$OUT_DIR/bridge.verify_submission.payload.json" 400 128 5 "bridge.verify_submission.load"
curl -fsS "$BRIDGE_BASE/metrics" >"$OUT_DIR/bridge.metrics.after_verify_submission.json"
probe_json "$BRIDGE_BASE/api/v1/proof/verify-submission-request" "$OUT_DIR/bridge.verify_submission_for_request.payload.json" 400 128 5 "bridge.verify_submission_for_request.load"
curl -fsS "$BRIDGE_BASE/metrics" >"$OUT_DIR/bridge.metrics.after_verify_submission_for_request.json"
probe_json "$BRIDGE_BASE/api/v1/proof/inspect-submission" "$OUT_DIR/bridge.inspect_submission.payload.json" 400 128 5 "bridge.inspect_submission.load"
curl -fsS "$BRIDGE_BASE/health" >"$OUT_DIR/bridge.health.load.json"
curl -fsS "$BRIDGE_BASE/metrics" >"$OUT_DIR/bridge.metrics.load.json"

kill "$BRIDGE_PID" >/dev/null 2>&1 || true
wait "$BRIDGE_PID" >/dev/null 2>&1 || true
BRIDGE_PID=""

cat >"$OUT_DIR/README.md" <<EOF
# Live Ops Validation

- Timestamp: $STAMP
- RPC base: $RPC_BASE
- Bridge base: $BRIDGE_BASE
- RPC load probe target: POST /prove
- RPC load probe targets:
  - POST /prove
  - POST /verify
  - POST /aggregate-exact-single
  - POST /aggregate-exact-batch
  - POST /aggregate-exact-batch-partitioned
  - POST /verify-aggregated
- Bridge load probe targets:
  - POST /api/v1/proof/verify-submission
  - POST /api/v1/proof/verify-submission-request
  - POST /api/v1/proof/inspect-submission
- Load summaries:
  - rpc.*.load.json
  - bridge.*.load.json
- Metrics snapshots:
  - rpc.health.idle.json / rpc.metrics.idle.json
  - rpc.health.load.json / rpc.metrics.load.json
  - rpc.metrics.after_*.json
  - bridge.health.idle.json / bridge.metrics.idle.json
  - bridge.health.load.json / bridge.metrics.load.json
  - bridge.metrics.after_*.json
EOF

echo "Live ops validation complete: $OUT_DIR"
