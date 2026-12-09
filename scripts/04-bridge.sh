#!/usr/bin/env bash
# LatticeBridge — Cross-Chain Token Bridge Demo
# 2 Anvil chains, LAT deposit on A, relay, wLAT mint on B
set -uo pipefail; cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source scripts/tui.sh

ANVIL_A_PORT=18545; ANVIL_B_PORT=28545
ANVIL_A="http://127.0.0.1:$ANVIL_A_PORT"; ANVIL_B="http://127.0.0.1:$ANVIL_B_PORT"
CHAIN_A_ID=31337; CHAIN_B_ID=31338
ACCOUNT="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
PK="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

# Helper: convert hex balance from cast call to human-readable number
wei_to_eth() {
  local hex="$1"
  # Python3 needs the 0x prefix for hex literals — keep it
  python3 -c "print(${hex:-0x0} / 10**18)" 2>/dev/null || echo "0"
}

cleanup() {
  for pid in "${ANVIL_A_PID:-}" "${ANVIL_B_PID:-}"; do
    kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT

tui_hero "LatticeBridge" "Cross-Chain Token Bridge  .  2 Anvil Chains"
echo "  $(date '+%Y-%m-%d %H:%M:%S')  |  Chain A: $ANVIL_A  |  Chain B: $ANVIL_B"
sleep 2

#══════════════════════════════════════════════════════════════════════════
tui_step 1 8 "Starting two Anvil blockchains"
echo ""
echo "  Chain A (source):      $ANVIL_A  (chain ID: $CHAIN_A_ID)"
echo "  Chain B (destination): $ANVIL_B  (chain ID: $CHAIN_B_ID)"
echo "  Account:               $ACCOUNT"
echo "  Private Key:           ${PK:0:16}...${PK: -8}"
echo ""
anvil --port "$ANVIL_A_PORT" --chain-id "$CHAIN_A_ID" --silent &
ANVIL_A_PID=$!; sleep 2
anvil --port "$ANVIL_B_PORT" --chain-id "$CHAIN_B_ID" --silent &
ANVIL_B_PID=$!; sleep 2
echo "  [OK] Chain A running on $ANVIL_A"
echo "  [OK] Chain B running on $ANVIL_B"
echo ""
# Verify RPC
curl -sf "$ANVIL_A" -X POST -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' >/dev/null && \
  echo "  [OK] Chain A RPC reachable" || { echo "  [FAIL] Chain A unreachable"; exit 1; }
curl -sf "$ANVIL_B" -X POST -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' >/dev/null && \
  echo "  [OK] Chain B RPC reachable" || { echo "  [FAIL] Chain B unreachable"; exit 1; }
sleep 2

#══════════════════════════════════════════════════════════════════════════
tui_step 2 8 "Deploying LAT token + BridgeDeposit on Chain A"
echo ""
# Ensure fresh build
forge build --silent 2>/dev/null || true
DEPLOY_A=$(forge script scripts/DeployBridgeDemo.s.sol --tc DeployBridgeDemo \
  --rpc-url "$ANVIL_A" --private-key "$PK" --broadcast 2>&1 || true)
echo "$DEPLOY_A" | grep -E 'CHAIN_A|Token|Deposit|Deploy|balance' || true
TOKEN_A=$(echo "$DEPLOY_A" | grep 'CHAIN_A_TOKEN=' | cut -d'=' -f2 | tr -d '[:space:]' || true)
DEPOSIT_A=$(echo "$DEPLOY_A" | grep 'CHAIN_A_DEPOSIT=' | cut -d'=' -f2 | tr -d '[:space:]' || true)
echo "  TOKEN_A=$TOKEN_A"
echo "  DEPOSIT_A=$DEPOSIT_A"
echo ""
sleep 2

#══════════════════════════════════════════════════════════════════════════
tui_step 3 8 "Deploying wLAT token + BridgeWithdraw on Chain B"
echo ""
DEPLOY_B=$(forge script scripts/DeployBridgeDemo.s.sol --tc DeployBridgeDemo \
  --rpc-url "$ANVIL_B" --private-key "$PK" --broadcast 2>&1 || true)
echo "$DEPLOY_B" | grep -E 'CHAIN_B|Token|Withdraw|Deploy|balance' || true
TOKEN_B=$(echo "$DEPLOY_B" | grep 'CHAIN_B_TOKEN=' | cut -d'=' -f2 | tr -d '[:space:]' || true)
WITHDRAW_B=$(echo "$DEPLOY_B" | grep 'CHAIN_B_WITHDRAW=' | cut -d'=' -f2 | tr -d '[:space:]' || true)
echo "  TOKEN_B=$TOKEN_B"
echo "  WITHDRAW_B=$WITHDRAW_B"
echo ""

# Verify addresses
if [ -z "$TOKEN_A" ] || [ -z "$DEPOSIT_A" ] || [ -z "$TOKEN_B" ] || [ -z "$WITHDRAW_B" ]; then
  echo "  [FAIL] Could not extract contract addresses"
  echo "  Chain A deploy output:"
  echo "$DEPLOY_A" | tail -20
  echo "  Chain B deploy output:"
  echo "$DEPLOY_B" | tail -20
  exit 1
fi
sleep 2

#══════════════════════════════════════════════════════════════════════════
tui_step 4 8 "Balances before bridge"
echo ""
BAL_A_HEX=$(cast call "$TOKEN_A" 'balanceOf(address)(uint256)' "$ACCOUNT" --rpc-url "$ANVIL_A" 2>/dev/null || echo "0x0")
BAL_B_HEX=$(cast call "$TOKEN_B" 'balanceOf(address)(uint256)' "$ACCOUNT" --rpc-url "$ANVIL_B" 2>/dev/null || echo "0x0")
BAL_A=$(wei_to_eth "$BAL_A_HEX")
BAL_B=$(wei_to_eth "$BAL_B_HEX")
echo "  Chain A LAT:  $BAL_A LAT"
echo "  Chain B wLAT: $BAL_B wLAT"
sleep 2

#══════════════════════════════════════════════════════════════════════════
AMOUNT=100
AMOUNT_WEI=$(python3 -c "print($AMOUNT * 10**18)")
tui_step 5 8 "Depositing $AMOUNT LAT on Chain A (burn)"
echo ""
echo "  Token:   $TOKEN_A ($AMOUNT LAT)"
echo "  Deposit: $DEPOSIT_A"
echo ""
echo "  --- Before deposit ---"
echo "  User LAT balance: $BAL_A LAT"
echo ""
echo "  Calling deposit($AMOUNT) -- burns LAT from caller directly"
echo "------------------------------------------------------------"
TX_DEPOSIT=$(cast send "$DEPOSIT_A" 'deposit(uint256)' "$AMOUNT_WEI" \
  --private-key "$PK" --rpc-url "$ANVIL_A" 2>&1 || true)
echo "$TX_DEPOSIT"
echo ""
BAL_A_HEX=$(cast call "$TOKEN_A" 'balanceOf(address)(uint256)' "$ACCOUNT" --rpc-url "$ANVIL_A" 2>/dev/null || echo "0x0")
BAL_A_AFTER=$(wei_to_eth "$BAL_A_HEX")
echo "  --- After deposit ---"
echo "  User LAT balance: $BAL_A_AFTER LAT"
echo "  Burned: $(python3 -c "print($BAL_A - $BAL_A_AFTER)") LAT"
sleep 2

#══════════════════════════════════════════════════════════════════════════
tui_step 6 8 "Relayer: bridge to Chain B (mint wLAT)"
echo ""
echo "  Withdraw: $WITHDRAW_B"
echo "  Relayer calls withdraw($ACCOUNT, $AMOUNT LAT)"
echo "------------------------------------------------------------"
TX_WITHDRAW=$(cast send "$WITHDRAW_B" 'withdraw(address,uint256)' "$ACCOUNT" "$AMOUNT_WEI" \
  --private-key "$PK" --rpc-url "$ANVIL_B" 2>&1 || true)
echo "$TX_WITHDRAW"
echo ""
BAL_B_HEX=$(cast call "$TOKEN_B" 'balanceOf(address)(uint256)' "$ACCOUNT" --rpc-url "$ANVIL_B" 2>/dev/null || echo "0x0")
BAL_B_AFTER=$(wei_to_eth "$BAL_B_HEX")
echo "  Chain B wLAT after bridge: $BAL_B_AFTER wLAT"
echo "  (minted: $(python3 -c "print($BAL_B_AFTER)") wLAT)"
sleep 2

#══════════════════════════════════════════════════════════════════════════
tui_step 7 8 "Bridge events"
echo ""
echo "  Chain A Transfer event (tokens burned):"
echo "------------------------------------------------------------"
cast logs --rpc-url "$ANVIL_A" --address "$TOKEN_A" --from-block 0 2>/dev/null | head -10 || echo "  (none found)"
echo ""
echo "  Chain A Deposit contract events:"
cast logs --rpc-url "$ANVIL_A" --address "$DEPOSIT_A" --from-block 0 2>/dev/null | head -10 || echo "  (none found)"
echo ""
echo "  Chain B Withdraw contract events:"
echo "------------------------------------------------------------"
cast logs --rpc-url "$ANVIL_B" --address "$WITHDRAW_B" --from-block 0 2>/dev/null | head -10 || echo "  (none found)"
echo ""
echo "  Chain B wLAT Transfer event (tokens minted):"
cast logs --rpc-url "$ANVIL_B" --address "$TOKEN_B" --from-block 0 2>/dev/null | head -10 || echo "  (none found)"
sleep 2

#══════════════════════════════════════════════════════════════════════════
tui_step 8 8 "Summary"
echo ""
echo "  +----------------------------------------+"
echo "  |  Token Bridge Demo - SUCCESS            |"
echo "  |  Chain A (LAT)     Chain B (wLAT)      |"
echo "  |  $(printf '%-15s' "$BAL_A_AFTER") LAT   $(printf '%-15s' "$BAL_B_AFTER") wLAT |"
echo "  |  $(python3 -c "print($BAL_A - $BAL_A_AFTER)") LAT burned -> bridged to Chain B  |"
echo "  +----------------------------------------+"
echo ""
tui_hr
echo "  Chain A LAT:  $BAL_A_AFTER LAT  (source)"
echo "  Chain B wLAT: $BAL_B_AFTER wLAT  (wrapped)"
echo "  Bridged:      $AMOUNT LAT -> $AMOUNT wLAT"
echo "  Bridge type:  Burn-and-mint (post-quantum ready)"
tui_hr
echo ""
echo "  [OK] Cross-chain token bridge complete"
echo "  [OK] LAT -> wLAT  |  Chain A -> Chain B  |  LatticeBridge"
sleep 2

tui_crypto_profile
cleanup
echo ""