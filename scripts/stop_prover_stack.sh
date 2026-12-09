#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STACK_DIR=""

usage() {
  echo "Usage: $0 --dir <output/launch-stack/<timestamp>>"
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
  --dir)
    STACK_DIR="$2"
    shift 2
    ;;
  *)
    usage
    ;;
  esac
done

if [[ -z "$STACK_DIR" ]]; then
  usage
fi

if [[ "$STACK_DIR" != /* ]]; then
  STACK_DIR="$ROOT_DIR/$STACK_DIR"
fi

PIDS_FILE="$STACK_DIR/pids.env"
if [[ ! -f "$PIDS_FILE" ]]; then
  echo "Missing pids file: $PIDS_FILE"
  exit 1
fi

# shellcheck disable=SC1090
source "$PIDS_FILE"

stop_pid() {
  local pid="$1"
  local name="$2"
  if [[ -z "$pid" ]]; then
    return 0
  fi
  if ! kill -0 "$pid" >/dev/null 2>&1; then
    echo "$name already stopped (pid=$pid)"
    return 0
  fi

  kill "$pid" >/dev/null 2>&1 || true
  for _ in $(seq 1 20); do
    if ! kill -0 "$pid" >/dev/null 2>&1; then
      echo "$name stopped (pid=$pid)"
      return 0
    fi
    sleep 0.1
  done

  kill -9 "$pid" >/dev/null 2>&1 || true
  echo "$name force-stopped (pid=$pid)"
}

stop_pid "${RPC_PID:-}" "rpc"
stop_pid "${BRIDGE_PID:-}" "bridge"

echo "Stopped prover stack from: $STACK_DIR"
