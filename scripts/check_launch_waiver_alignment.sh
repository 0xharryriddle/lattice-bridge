#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECKLIST_PATH="${CHECKLIST_PATH:-$ROOT_DIR/plans/M8-release-checklist.md}"
WAIVER_PATH="${WAIVER_PATH:-$ROOT_DIR/plans/launch-waiver-2026-04-05.md}"

if [[ ! -f "$CHECKLIST_PATH" ]]; then
  echo "checklist file not found: $CHECKLIST_PATH" >&2
  exit 1
fi

if [[ ! -f "$WAIVER_PATH" ]]; then
  echo "waiver file not found: $WAIVER_PATH" >&2
  exit 1
fi

unchecked_report="$(
  awk '
function flush_item() {
  if (item == "") {
    return;
  }
  unchecked_count++;
  block = item "\n" details;
  if (tolower(block) !~ /waived/) {
    missing_waiver_count++;
    printf("unchecked item missing waiver marker:\n%s\n", item) > "/dev/stderr";
  }
  item = "";
  details = "";
}

/^- \[ \] / {
  flush_item();
  item = $0;
  next;
}

/^- \[[x ]\] / {
  flush_item();
}

{
  if (item != "") {
    details = details $0 "\n";
  }
}

END {
  flush_item();
  printf("%d %d\n", unchecked_count, missing_waiver_count);
}
  ' "$CHECKLIST_PATH"
)"

unchecked_count="$(awk '{print $1}' <<<"$unchecked_report")"
missing_waiver_count="$(awk '{print $2}' <<<"$unchecked_report")"

if [[ "$unchecked_count" -eq 0 ]]; then
  echo "no unchecked release-checklist items found; expected explicit external waivers or full closure" >&2
  exit 1
fi

if [[ "$missing_waiver_count" -ne 0 ]]; then
  echo "$missing_waiver_count unchecked checklist items are not explicitly marked as waived" >&2
  exit 1
fi

if ! grep -Eiq "CI/CD sustained fuzz|sustained fuzz" "$WAIVER_PATH"; then
  echo "waiver file does not mention sustained fuzz evidence waiver" >&2
  exit 1
fi

if ! grep -Eiq "external cryptography reviewer|external review" "$WAIVER_PATH"; then
  echo "waiver file does not mention external review findings waiver" >&2
  exit 1
fi

cat <<EOF
Launch waiver alignment check passed.
- checklist: $CHECKLIST_PATH
- waiver: $WAIVER_PATH
- unchecked_items: $unchecked_count
EOF
