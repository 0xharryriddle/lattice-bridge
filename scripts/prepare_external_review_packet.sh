#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAMP="${STAMP:-$(date +%Y%m%d_%H%M%S)}"
OUT_DIR="$ROOT_DIR/output/release-gates/$STAMP/external-review-packet"
PLANS_DIR="$OUT_DIR/plans"
mkdir -p "$PLANS_DIR"

FILES_TO_COPY=(
  "plans/M8-external-review-packet.md"
  "plans/M8-external-review-request-template.md"
  "plans/M8-external-review-findings-log.md"
  "plans/M8-release-checklist.md"
  "plans/M8-claim-language-freeze.md"
  "plans/M8-remaining-external-execution.md"
  "plans/launch-waiver-2026-04-05.md"
)

if [[ -f "$ROOT_DIR/plans/checkpoint-2026-04-07.md" ]]; then
  FILES_TO_COPY+=("plans/checkpoint-2026-04-07.md")
fi

for rel in "${FILES_TO_COPY[@]}"; do
  src="$ROOT_DIR/$rel"
  dst="$PLANS_DIR/$(basename "$rel")"
  cp "$src" "$dst"
done

latest_dir() {
  local path="$1"
  if [[ ! -d "$path" ]]; then
    echo ""
    return
  fi
  find "$path" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort -r | head -n 1
}

LATEST_RELEASE_GATES="$(latest_dir "$ROOT_DIR/output/release-gates")"
LATEST_OPS_VALIDATION="$(latest_dir "$ROOT_DIR/output/ops-validation")"
LATEST_BENCHMARK="$(latest_dir "$ROOT_DIR/output/benchmark-evidence")"
LATEST_FUZZ="$(latest_dir "$ROOT_DIR/output/fuzz-runs")"
LATEST_CI_FUZZ="$(latest_dir "$ROOT_DIR/output/ci-fuzz-runs")"

BRANCH="$(git -C "$ROOT_DIR" branch --show-current 2>/dev/null || echo "unknown")"
COMMIT="$(git -C "$ROOT_DIR" rev-parse HEAD 2>/dev/null || echo "unknown")"

cat >"$OUT_DIR/meta.env" <<EOF
timestamp=$STAMP
branch=$BRANCH
commit=$COMMIT
output_dir=$OUT_DIR
EOF

cat >"$OUT_DIR/evidence-index.json" <<EOF
{
  "timestamp": "$STAMP",
  "branch": "$BRANCH",
  "commit": "$COMMIT",
  "latest_release_gates": "${LATEST_RELEASE_GATES}",
  "latest_ops_validation": "${LATEST_OPS_VALIDATION}",
  "latest_benchmark_evidence": "${LATEST_BENCHMARK}",
  "latest_fuzz_runs": "${LATEST_FUZZ}",
  "latest_ci_fuzz_runs": "${LATEST_CI_FUZZ}"
}
EOF

(
  cd "$PLANS_DIR"
  sha256sum ./* >"$OUT_DIR/checksums.sha256"
)

cat >"$OUT_DIR/README.md" <<EOF
# External Review Packet Bundle

- Timestamp: $STAMP
- Branch: $BRANCH
- Commit: $COMMIT

Included plans:

$(printf -- "- %s\n" "${FILES_TO_COPY[@]##*/}")

Evidence index:

- Latest release gates: ${LATEST_RELEASE_GATES:-n/a}
- Latest ops validation: ${LATEST_OPS_VALIDATION:-n/a}
- Latest benchmark evidence: ${LATEST_BENCHMARK:-n/a}
- Latest fuzz runs: ${LATEST_FUZZ:-n/a}
- Latest CI fuzz runs: ${LATEST_CI_FUZZ:-n/a}

Artifacts:

- \`meta.env\`
- \`evidence-index.json\`
- \`checksums.sha256\`
- \`plans/\`
EOF

echo "External review packet prepared: $OUT_DIR"
