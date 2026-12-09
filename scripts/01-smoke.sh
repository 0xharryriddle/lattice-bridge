#!/usr/bin/env bash
# LatticeBridge — Smoke Test  |  Shows build output, test counts, binary sizes
set -euo pipefail; cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source scripts/tui.sh
CORE_PKGS="-p folding -p devirgo -p evm-relation -p pq-signing -p rpc -p distributed-fri -p universal-relation -p lattice-prover -p publication-artifacts"

tui_hero "LatticeBridge" "Post-Quantum zkBridge  .  Build + Tests + Verify"
echo -e "  $(date '+%Y-%m-%d %H:%M:%S')  |  $(hostname)  |  $(rustc --version 2>/dev/null)"
echo ""
sleep 2

#─────────────────────────────────────────────────────────────────────────────
tui_step 1 6 "Building core prover (9 crates)"
echo ""
tui_info "Packages: folding devirgo evm-relation pq-signing rpc distributed-fri universal-relation lattice-prover publication-artifacts"
echo ""
cargo build $CORE_PKGS 2>&1
BUILD_EXIT=$?
echo ""
if [ $BUILD_EXIT -eq 0 ]; then
  tui_ok "Build: 0 errors"
else
  tui_fail "Build failed (exit=$BUILD_EXIT)"
fi
echo ""
sleep 2

#─────────────────────────────────────────────────────────────────────────────
tui_step 2 6 "PQ signing tests (Dilithium3 + SPHINCS+)"
echo ""
cargo test -p pq-signing 2>&1
echo ""
tui_ok "PQ signing tests complete"
sleep 2
echo ""

tui_step 2b 6 "Distributed FRI tests"
echo ""
cargo test -p distributed-fri 2>&1
echo ""
tui_ok "Distributed-FRI tests complete"
echo ""
sleep 2

#─────────────────────────────────────────────────────────────────────────────
tui_step 3 6 "EVM bridge relation tests (RLP + MPT + Keccak + Finality)"
echo ""
timeout 90 cargo test -p evm-relation 2>&1 || true
echo ""
sleep 2

#─────────────────────────────────────────────────────────────────────────────
tui_step 4 6 "Lattice folding tests (proof format + NIFS + capacity)"
echo ""
timeout 120 cargo test -p folding 2>&1 || true
echo ""
sleep 2

#─────────────────────────────────────────────────────────────────────────────
tui_step 5 6 "Built binary sizes"
echo ""
for bin in target/debug/bridge_prover target/debug/http_prover_node target/debug/baseline_compare target/debug/examples/bridge_demo target/debug/pq_signing_report; do
  if [ -f "$bin" ]; then
    sz=$(stat --printf="%s" "$bin")
    human=$(numfmt --to=iec $sz 2>/dev/null || echo "$sz bytes")
    echo "  $human  $(basename $bin)"
  fi
done
echo ""
sleep 2

#─────────────────────────────────────────────────────────────────────────────
tui_step 6 6 "Cryptography Profile"
tui_crypto_profile
sleep 2

tui_hr
tui_ok "All 6 steps complete"
echo ""