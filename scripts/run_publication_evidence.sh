#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Optional: pass a specific M7 timestamp; otherwise use most recent admission-dos dir
M7_TS=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --m7-ts) M7_TS="$2"; shift 2 ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

# Create unified timestamp for documentation bundle
UNIFIED_TS=$(date +%Y%m%d-%H%M%S)
UNIFIED_OUT="output/publication-evidence/${UNIFIED_TS}"
mkdir -p "$UNIFIED_OUT"

echo "=== M8 Publication Evidence Pipeline ==="
echo "Unified timestamp : $UNIFIED_TS"
echo "Destination dir   : $UNIFIED_OUT"

# --- Step 1: Record environment ---
echo -e "\n[1/9] Recording environment..."
ENV_DIR="${UNIFIED_OUT}/env"
mkdir -p "$ENV_DIR"
{
  echo "=== Environment ==="
  echo "Timestamp: $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
  echo "Hostname: $(hostname 2>/dev/null || echo 'unknown')"
  echo "OS: $(uname -a 2>/dev/null || echo 'unknown')"
  echo "CPU: $(lscpu 2>/dev/null | grep 'Model name' | cut -d: -f2 | xargs || echo 'unknown')"
  echo "RAM: $(free -h 2>/dev/null | awk '/Mem:/ {print $2}' || echo 'unknown')"
  echo "Git commit: $(git rev-parse HEAD 2>/dev/null || echo 'none')"
  echo "Git status:"
  git status --short 2>/dev/null || echo "git not available"
  echo "Rustc: $(rustc --version 2>/dev/null || echo 'missing')"
  echo "Cargo: $(cargo --version 2>/dev/null || echo 'missing')"
} > "${ENV_DIR}/environment.txt"

# --- Step 2: Generate fixtures ---
echo -e "\n[2/9] Generating fixtures..."
cargo run --release --bin bridge_fixture_gen -- --all-publication-fixtures --out "${UNIFIED_OUT}/fixtures/evm-bridge"

# --- Step 3: Run tests ---
echo -e "\n[3/9] Running tests..."
mkdir -p "${UNIFIED_OUT}/tests"
cargo test -p evm-relation -- --nocapture > "${UNIFIED_OUT}/tests/tests_evm-relation.log" 2>&1 || true
cargo test -p lattice-prover bridge_request bridge_statement bridge_bundle -- --nocapture >> "${UNIFIED_OUT}/tests/tests_boundary.log" 2>&1 || true

# --- Step 4: Run M3 benchmarks ---
echo -e "\n[4/9] Running M3 benchmarks..."
bash scripts/run_bridge_relation_benchmarks.sh
LATEST_BR=$(ls -1d output/publication-evidence/*/bridge-relation 2>/dev/null | sort | tail -1) || true
if [[ -n "$LATEST_BR" ]]; then
  cp -r "$LATEST_BR" "${UNIFIED_OUT}/"
  echo "  ✓ M3 evidence copied"
else
  echo "  ⚠ M3 evidence not found; skipping"
fi

# --- Step 5: Run M5 baselines (includes gateway gas) ---
echo -e "\n[5/9] Running M5 baselines..."
bash scripts/run_sota_baselines.sh
LATEST_BASELINES=$(ls -1d output/publication-evidence/*/baselines 2>/dev/null | sort | tail -1) || true
if [[ -n "$LATEST_BASELINES" ]]; then
  cp -r "$LATEST_BASELINES" "${UNIFIED_OUT}/"
  echo "  ✓ Baselines copied"
else
  echo "  ⚠ Baselines not found; skipping"
fi
LATEST_GW=$(ls -1d output/publication-evidence/*/gateway-gas 2>/dev/null | sort | tail -1) || true
if [[ -n "$LATEST_GW" ]]; then
  cp -r "$LATEST_GW" "${UNIFIED_OUT}/"
  echo "  ✓ Gateway gas copied"
else
  echo "  ⚠ Gateway-gas not found; skipping"
fi

# --- Step 6: Run M6 parameter sweep ---
echo -e "\n[6/9] Running M6 parameter sweep..."
bash scripts/run_param_sweep.sh "${UNIFIED_OUT}/param-sweep"

# --- Step 7: Run M7 admission DoS ---
echo -e "\n[7/9] Running M7 admission DoS..."
bash scripts/run_admission_dos.sh
LATEST_ADM=$(ls -1d output/publication-evidence/*/admission-dos 2>/dev/null | sort | tail -1) || true
if [[ -n "$LATEST_ADM" ]]; then
  cp -r "$LATEST_ADM" "${UNIFIED_OUT}/"
  echo "  ✓ Admission DoS copied"
else
  echo "  ⚠ Admission DoS not found; skipping"
fi

# Generate admission summary JSON for tables
if [[ -d "${UNIFIED_OUT}/admission-dos" ]]; then
  python3 scripts/generate_admission_summary.py "${UNIFIED_OUT}/admission-dos"
fi

# --- Step 8: Generate SUMMARY and paper tables ---
echo -e "\n[8/9] Generating SUMMARY and paper tables..."
if cargo build --release -p evm-relation-bench --bin publication_report 2>/dev/null; then
  target/release/publication_report "$UNIFIED_OUT"
  echo "  ✓ Summary and LaTeX tables generated"
else
  echo "  ⚠ publication_report build failed; skipping"
fi

# --- Step 9: Generate artifact manifest ---
echo -e "\n[9/9] Generating artifact manifest..."
pushd "$UNIFIED_OUT" > /dev/null
find . -type f -exec sha256sum "{}" + | sort > artifact_manifest.sha256
popd > /dev/null

# --- Copy manifest to docs ---
mkdir -p docs/experiments/publication-evidence
cp "${UNIFIED_OUT}/artifact_manifest.sha256" docs/experiments/publication-evidence/ || true

echo -e "\n=== M8 Pipeline Complete ==="
echo "Evidence bundle: $UNIFIED_OUT"
ls -1 "$UNIFIED_OUT"
