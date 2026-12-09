#!/usr/bin/env bash
# Generate artifact manifest SHA-256 for evidence outputs.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TIMESTAMP="$(date +"%Y%m%d_%H%M%S")"

EVIDENCE_DIR="${1:-$ROOT_DIR/output/publication-evidence}"
MANIFEST_FILE="${2:-$ROOT_DIR/output/publication-evidence/artifact_manifest.sha256}"

if [ ! -d "$EVIDENCE_DIR" ]; then
    echo "Evidence directory not found: $EVIDENCE_DIR"
    echo "Usage: $0 [evidence-dir] [output-file]"
    exit 1
fi

echo "Generating artifact manifest for: $EVIDENCE_DIR"
echo "Output: $MANIFEST_FILE"

# Find all files in the evidence directory, excluding certain patterns
find "$EVIDENCE_DIR" -type f \
    ! -name "*.sha256" \
    ! -path "*/node_modules/*" \
    ! -path "*/.git/*" \
    -print0 | sort -z | while IFS= read -r -d '' file; do
    # Compute relative path
    rel_path="${file#$ROOT_DIR/}"
    sha256sum "$file" | awk -v path="$rel_path" '{print $1, path}'
done > "$MANIFEST_FILE"

echo ""
echo "Manifest generated: $MANIFEST_FILE"
echo "Files hashed: $(wc -l < "$MANIFEST_FILE")"

# Verify manifest
echo ""
echo "=== Verification ==="
sha256sum -c "$MANIFEST_FILE" --quiet 2>/dev/null && echo "✅ All files match manifest" || echo "❌ Some files mismatch"
