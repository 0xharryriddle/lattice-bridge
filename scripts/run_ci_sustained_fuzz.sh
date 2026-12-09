#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKFLOW="${WORKFLOW:-m8-validation.yml}"
WORKFLOW_PATH="${WORKFLOW_PATH:-.github/workflows/m8-validation.yml}"
REF="${REF:-$(git -C "$ROOT_DIR" branch --show-current)}"
POLL_INTERVAL_SEC="${POLL_INTERVAL_SEC:-15}"
TIMEOUT_SEC="${TIMEOUT_SEC:-7200}"

TIMESTAMP="$(date +"%Y%m%d_%H%M%S")"
RUN_DIR="$ROOT_DIR/output/ci-fuzz-runs/$TIMESTAMP"
mkdir -p "$RUN_DIR"

LOG_FILE="$RUN_DIR/ci-fuzz.log"
STATUS="blocked"
DETAIL=""
RUN_ID=""
CONCLUSION=""
RUN_URL=""
REPO_SLUG="$(gh repo view --json nameWithOwner --jq '.nameWithOwner' 2>/dev/null || echo "unknown")"
DEFAULT_BRANCH="$(gh repo view --json defaultBranchRef --jq '.defaultBranchRef.name' 2>/dev/null || echo "unknown")"
{
  echo "timestamp=$TIMESTAMP"
  echo "workflow=$WORKFLOW"
  echo "workflow_path=$WORKFLOW_PATH"
  echo "ref=$REF"
  echo "poll_interval_sec=$POLL_INTERVAL_SEC"
  echo "timeout_sec=$TIMEOUT_SEC"
  echo "repo=$REPO_SLUG"
  echo "default_branch=$DEFAULT_BRANCH"
} >"$RUN_DIR/meta.env"

write_summary() {
  local detail_json="${DETAIL//\"/\\\"}"
  cat >"$RUN_DIR/status.json" <<EOF
{
  "timestamp": "$TIMESTAMP",
  "repo": "$REPO_SLUG",
  "workflow": "$WORKFLOW",
  "ref": "$REF",
  "status": "$STATUS",
  "detail": "$detail_json",
  "run_id": "${RUN_ID:-}",
  "run_url": "${RUN_URL:-}",
  "conclusion": "${CONCLUSION:-}"
}
EOF

  cat >"$RUN_DIR/README.md" <<EOF
# CI Sustained Fuzz Dispatch

- Timestamp: $TIMESTAMP
- Repo: $REPO_SLUG
- Workflow: $WORKFLOW
- Ref: $REF
- Status: $STATUS
- Detail: ${DETAIL:-n/a}
- Run ID: ${RUN_ID:-n/a}
- Run URL: ${RUN_URL:-n/a}
- Conclusion: ${CONCLUSION:-n/a}

Artifacts:

- \`meta.env\`
- \`ci-fuzz.log\`
- \`status.json\`
- \`run.json\` (if a run was resolved)
- \`artifacts/\` (if workflow succeeded and artifacts were downloadable)
EOF
}

fail_and_exit() {
  DETAIL="$1"
  STATUS="blocked"
  echo "$DETAIL" | tee -a "$LOG_FILE"
  write_summary
  exit 1
}

if ! command -v gh >/dev/null 2>&1; then
  fail_and_exit "GitHub CLI (gh) is not installed."
fi

if ! gh auth status >/dev/null 2>&1; then
  fail_and_exit "GitHub CLI is not authenticated."
fi

WORKFLOW_VIEW_OUTPUT="$(
  gh workflow view "$WORKFLOW" --repo "$REPO_SLUG" 2>&1
)" || true
if [[ "$WORKFLOW_VIEW_OUTPUT" == *"not found on the default branch"* ]]; then
  if gh api "repos/$REPO_SLUG/contents/$WORKFLOW_PATH?ref=$REF" >/dev/null 2>&1; then
    DETAIL="Workflow '$WORKFLOW' exists on ref '$REF' but is not visible to Actions because it is not present on default branch '$DEFAULT_BRANCH'. Merge '$WORKFLOW_PATH' to '$DEFAULT_BRANCH' (or change default branch), then rerun this script."
    fail_and_exit "$DETAIL"
  else
    DETAIL="Workflow '$WORKFLOW' is not visible on default branch '$DEFAULT_BRANCH' and '$WORKFLOW_PATH' was not found on ref '$REF'. Push '$WORKFLOW_PATH' to both '$REF' and '$DEFAULT_BRANCH', then rerun."
    fail_and_exit "$DETAIL"
  fi
elif [[ "$WORKFLOW_VIEW_OUTPUT" == *"not found"* ]]; then
  if gh workflow view "M8 Validation" --repo "$REPO_SLUG" >/dev/null 2>&1; then
    WORKFLOW="M8 Validation"
  else
    AVAILABLE="$(gh workflow list --repo "$REPO_SLUG" 2>/dev/null || true)"
    DETAIL="Workflow '$WORKFLOW' not found on remote. Push workflow files first. Available remote workflows: ${AVAILABLE:-none}"
    fail_and_exit "$DETAIL"
  fi
fi

echo "Dispatching workflow '$WORKFLOW' on ref '$REF'..." | tee -a "$LOG_FILE"
PREV_RUN_ID="$(
  gh run list \
    --repo "$REPO_SLUG" \
    --workflow "$WORKFLOW" \
    --branch "$REF" \
    --event workflow_dispatch \
    --json databaseId \
    --limit 1 \
    --jq '.[0].databaseId // empty'
)"
echo "previous_run_id=${PREV_RUN_ID:-none}" | tee -a "$LOG_FILE"

if ! gh workflow run "$WORKFLOW" --repo "$REPO_SLUG" --ref "$REF" -f run_fuzz_sustained=true 2>&1 | tee -a "$LOG_FILE"; then
  fail_and_exit "Failed to dispatch workflow '$WORKFLOW' on ref '$REF'."
fi

for _ in {1..20}; do
  CANDIDATE_RUN_ID="$(
    gh run list \
      --repo "$REPO_SLUG" \
      --workflow "$WORKFLOW" \
      --branch "$REF" \
      --event workflow_dispatch \
      --json databaseId \
      --limit 1 \
      --jq '.[0].databaseId // empty'
  )"
  if [[ -n "$CANDIDATE_RUN_ID" && "$CANDIDATE_RUN_ID" != "$PREV_RUN_ID" ]]; then
    RUN_ID="$CANDIDATE_RUN_ID"
    break
  fi
  sleep 3
done

if [[ -z "$RUN_ID" || "$RUN_ID" == "null" ]]; then
  fail_and_exit "Unable to resolve dispatched run id."
fi

echo "Tracking run id: $RUN_ID" | tee -a "$LOG_FILE"
START_EPOCH="$(date +%s)"

while true; do
  STATUS="$(gh run view "$RUN_ID" --repo "$REPO_SLUG" --json status --jq '.status')"
  CONCLUSION="$(gh run view "$RUN_ID" --repo "$REPO_SLUG" --json conclusion --jq '.conclusion // \"\"')"
  echo "run_status=$STATUS run_conclusion=${CONCLUSION:-none}" | tee -a "$LOG_FILE"

  if [[ "$STATUS" == "completed" ]]; then
    break
  fi

  NOW_EPOCH="$(date +%s)"
  if (( NOW_EPOCH - START_EPOCH > TIMEOUT_SEC )); then
    fail_and_exit "Timed out waiting for workflow run $RUN_ID."
  fi

  sleep "$POLL_INTERVAL_SEC"
done

gh run view "$RUN_ID" --repo "$REPO_SLUG" --json databaseId,url,headBranch,status,conclusion,createdAt,updatedAt,jobs \
  >"$RUN_DIR/run.json"
RUN_URL="$(
  gh run view "$RUN_ID" --repo "$REPO_SLUG" --json url --jq '.url' 2>/dev/null || echo ""
)"

if [[ "$CONCLUSION" != "success" ]]; then
  fail_and_exit "Workflow run $RUN_ID finished with conclusion '$CONCLUSION'."
fi

mkdir -p "$RUN_DIR/artifacts"
if ! gh run download "$RUN_ID" --repo "$REPO_SLUG" --dir "$RUN_DIR/artifacts" >/dev/null 2>&1; then
  echo "No downloadable artifacts found for run $RUN_ID." | tee -a "$LOG_FILE"
else
  echo "Downloaded artifacts to $RUN_DIR/artifacts" | tee -a "$LOG_FILE"
fi

STATUS="success"
DETAIL="CI sustained fuzz run completed successfully."
echo "CI sustained fuzz run complete. Evidence: $RUN_DIR" | tee -a "$LOG_FILE"
write_summary
