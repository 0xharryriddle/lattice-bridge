#!/usr/bin/env bash
# LatticeBridge — Prover Demo  |  Shows GKR proof data, LatticeFold stats,
#   PQ signing report, and live service endpoints with full output
set -euo pipefail; cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source scripts/tui.sh

cleanup() { kill "${RPC_PID:-}" 2>/dev/null || true; kill "${BRIDGE_PID:-}" 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT

# Ensure binaries
for b in target/debug/examples/bridge_demo target/debug/examples/aggregate_proofs; do
  [ -f "$b" ] && continue
  cargo build --example "$(basename $b)" --quiet 2>/dev/null
done
for b in target/debug/pq_signing_report target/debug/http_prover_node target/debug/bridge_prover; do
  [ -f "$b" ] && continue
  cargo build -p lattice-prover --bin "$(basename $b)" --quiet 2>/dev/null || \
  cargo build -p pq-signing --bin "$(basename $b)" --quiet 2>/dev/null || true
done

tui_hero "LatticeBridge" "Post-Quantum zkBridge  .  Prover Demo"
echo ""
sleep 2

#─────────────────────────────────────────────────────────────────────────────
tui_subheader "1/6  GKR Sumcheck Proving (Layer 1)"
echo "  Generating GKR sumcheck proofs for cross-chain message batches..."
echo "  Field: Mersenne-61  |  Prover: deVirgo  |  FRI commitment"
echo ""
timeout 30 target/debug/examples/bridge_demo 2>&1 | grep -v '^warning' || true
echo ""
tui_hr
sleep 2
echo ""

#─────────────────────────────────────────────────────────────────────────────
tui_subheader "2/6  LatticeFold NIFS Aggregation (Layer 2)"
echo "  Folding Layer 1 GKR proofs via LatticeFold NIFS..."
echo "  Ring: R_q = Z_q[X]/(X^d+1)  |  q = 2^128-159  |  Module-SIS"
echo ""
timeout 45 target/debug/examples/aggregate_proofs 2>&1 | grep -v '^warning' || true
echo ""
tui_hr
sleep 2
echo ""

#─────────────────────────────────────────────────────────────────────────────
tui_subheader "3/6  Post-Quantum Signing (Layer 3)"
echo "  Dilithium3 (FIPS 204) + SPHINCS+-SHA2-128s (FIPS 205)"
echo ""
timeout 10 target/debug/pq_signing_report 2>&1
echo ""
tui_hr
sleep 2
echo ""

#─────────────────────────────────────────────────────────────────────────────
tui_subheader "4/6  RPC Worker (port 8080)"
echo "  Starting HTTP prover node with admission queue..."
echo ""
target/debug/http_prover_node --config configs/default.toml \
  --host 127.0.0.1 --port 8080 &
RPC_PID=$!
for _ in $(seq 1 25); do curl -sf http://127.0.0.1:8080/health >/dev/null 2>&1 && break; sleep 0.2; done
echo ""
echo "  GET /health"
curl -s http://127.0.0.1:8080/health 2>/dev/null | python3 -m json.tool 2>/dev/null || curl -s http://127.0.0.1:8080/health
echo ""
echo "  GET /metrics"
curl -s http://127.0.0.1:8080/metrics 2>/dev/null | python3 -m json.tool 2>/dev/null || curl -s http://127.0.0.1:8080/metrics
echo ""
sleep 2

#─────────────────────────────────────────────────────────────────────────────
tui_subheader "5/6  Bridge Service (port 8081)"
echo "  Starting bridge prover with fail-closed admission..."
echo ""
BRIDGE_PROVER_PORT=8081 target/debug/bridge_prover &
BRIDGE_PID=$!
for _ in $(seq 1 25); do curl -sf http://127.0.0.1:8081/health >/dev/null 2>&1 && break; sleep 0.2; done
echo ""
echo "  GET /health"
curl -s http://127.0.0.1:8081/health 2>/dev/null
echo ""
echo "  GET /metrics"
curl -s http://127.0.0.1:8081/metrics 2>/dev/null
echo ""
echo "  POST /verify-submission (fail-closed)"
curl -s -X POST http://127.0.0.1:8081/api/v1/proof/verify-submission \
  -H 'Content-Type: application/json' -d '{"bundle_hex":"0x00"}' 2>/dev/null
echo ""
sleep 2

#─────────────────────────────────────────────────────────────────────────────
tui_subheader "6/6  Cryptography Profile"
tui_crypto_profile
sleep 2

cleanup
tui_hr
tui_ok "All 6 steps complete"
echo ""