#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="$ROOT_DIR/output/admission-tuning"
STAMP="$(date +%Y%m%d_%H%M%S)"
OUT_DIR="$OUT_ROOT/$STAMP"
mkdir -p "$OUT_DIR"

RPC_PORT="${RPC_PORT:-18180}"
BRIDGE_PORT="${BRIDGE_PORT:-18181}"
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
  for _ in $(seq 1 120); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  echo "Timed out waiting for $url"
  return 1
}

cat >"$OUT_DIR/rpc.verify.payload.json" <<'EOF'
{"request_id":"tune-rpc-verify","proof_hex":"0x00","batch_size":2}
EOF
cat >"$OUT_DIR/bridge.verify_submission.payload.json" <<'EOF'
{"bundle_hex":"0x00"}
EOF

SUMMARY_CSV="$OUT_DIR/summary.csv"
echo "service,max_concurrent,max_queued,queue_wait_timeout_ms,throughput_rps,status_200,status_400,status_503,p95_seconds" >"$SUMMARY_CSV"

run_rpc_case() {
  local c="$1"
  local q="$2"
  local t="$3"
  local tag="rpc_c${c}_q${q}_t${t}"

  RPC_HTTP_MAX_CONCURRENT_REQUESTS="$c" \
  RPC_HTTP_MAX_QUEUED_REQUESTS="$q" \
  RPC_HTTP_QUEUE_WAIT_TIMEOUT_MS="$t" \
  cargo run --quiet --bin http_prover_node -- \
    --config configs/default.toml \
    --host 127.0.0.1 \
    --port "$RPC_PORT" \
    >"$OUT_DIR/${tag}.server.log" 2>&1 &
  RPC_PID=$!
  wait_http "$RPC_BASE/health"

  python3 "$ROOT_DIR/scripts/load_probe.py" \
    --url "$RPC_BASE/verify" \
    --method POST \
    --json-file "$OUT_DIR/rpc.verify.payload.json" \
    --requests 600 \
    --concurrency 128 \
    --timeout-seconds 5 \
    --output "$OUT_DIR/${tag}.load.json" \
    >"$OUT_DIR/${tag}.load.stdout.json"
  curl -fsS "$RPC_BASE/metrics" >"$OUT_DIR/${tag}.metrics.json"

  python3 - <<PY >>"$SUMMARY_CSV"
import json
from pathlib import Path
p=Path("$OUT_DIR/${tag}.load.json")
d=json.loads(p.read_text())
s=d.get("status_counts",{})
print(",".join([
  "rpc",
  str($c), str($q), str($t),
  str(d.get("throughput_rps",0.0)),
  str(s.get("200",0)),
  str(s.get("400",0)),
  str(s.get("503",0)),
  str(d.get("latency_seconds",{}).get("p95",0.0)),
]))
PY

  kill "$RPC_PID" >/dev/null 2>&1 || true
  wait "$RPC_PID" >/dev/null 2>&1 || true
  RPC_PID=""
}

run_bridge_case() {
  local c="$1"
  local q="$2"
  local t="$3"
  local tag="bridge_c${c}_q${q}_t${t}"

  BRIDGE_MAX_CONCURRENT_PROOF_WORK="$c" \
  BRIDGE_MAX_QUEUED_PROOF_REQUESTS="$q" \
  BRIDGE_QUEUE_WAIT_TIMEOUT_MS="$t" \
  BRIDGE_PROVER_PORT="$BRIDGE_PORT" \
  cargo run --quiet --bin bridge_prover \
    >"$OUT_DIR/${tag}.server.log" 2>&1 &
  BRIDGE_PID=$!
  wait_http "$BRIDGE_BASE/health"

  python3 "$ROOT_DIR/scripts/load_probe.py" \
    --url "$BRIDGE_BASE/api/v1/proof/verify-submission" \
    --method POST \
    --json-file "$OUT_DIR/bridge.verify_submission.payload.json" \
    --requests 600 \
    --concurrency 128 \
    --timeout-seconds 5 \
    --output "$OUT_DIR/${tag}.load.json" \
    >"$OUT_DIR/${tag}.load.stdout.json"
  curl -fsS "$BRIDGE_BASE/metrics" >"$OUT_DIR/${tag}.metrics.json"

  python3 - <<PY >>"$SUMMARY_CSV"
import json
from pathlib import Path
p=Path("$OUT_DIR/${tag}.load.json")
d=json.loads(p.read_text())
s=d.get("status_counts",{})
print(",".join([
  "bridge",
  str($c), str($q), str($t),
  str(d.get("throughput_rps",0.0)),
  str(s.get("200",0)),
  str(s.get("400",0)),
  str(s.get("503",0)),
  str(d.get("latency_seconds",{}).get("p95",0.0)),
]))
PY

  kill "$BRIDGE_PID" >/dev/null 2>&1 || true
  wait "$BRIDGE_PID" >/dev/null 2>&1 || true
  BRIDGE_PID=""
}

echo "Running RPC admission sweep..."
run_rpc_case 2 16 10
run_rpc_case 4 32 25
run_rpc_case 8 64 50

echo "Running bridge admission sweep..."
run_bridge_case 1 8 10
run_bridge_case 2 16 25
run_bridge_case 4 32 50

python3 - <<PY
import csv, json
from pathlib import Path
rows=[]
with open("$SUMMARY_CSV", newline="") as f:
    for r in csv.DictReader(f):
        total = int(r["status_200"]) + int(r["status_400"]) + int(r["status_503"])
        r503 = (int(r["status_503"]) / total) if total else 1.0
        rows.append({**r, "rejection_ratio": r503})

def choose(service):
    c=[r for r in rows if r["service"]==service]
    # Prefer <=2% rejection, then maximize throughput. Fallback: min rejection then throughput.
    good=[r for r in c if r["rejection_ratio"] <= 0.02]
    target=good if good else c
    target=sorted(target, key=lambda r:(-float(r["throughput_rps"]), r["rejection_ratio"]))
    return target[0]

rec={"rpc": choose("rpc"), "bridge": choose("bridge")}
Path("$OUT_DIR/recommended_defaults.json").write_text(json.dumps(rec, indent=2))
print(json.dumps(rec, indent=2))
PY

cat >"$OUT_DIR/README.md" <<EOF
# Admission Tuning Sweep

- Timestamp: $STAMP
- RPC target: $RPC_BASE/verify
- Bridge target: $BRIDGE_BASE/api/v1/proof/verify-submission
- Summary: summary.csv
- Recommendation: recommended_defaults.json
EOF

echo "Admission tuning complete: $OUT_DIR"
