#!/usr/bin/env bash
# assemble_manuscript.sh — Build paper manuscript from docs/
#
# Produces:
#   output/paper/manuscript.md      (concatenated markdown)
#   output/paper/manuscript.pdf     (optional, requires pandoc + LaTeX)
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Project root is lattice-prover; sibling docs repo is ../docs
DOCS_REPO="$ROOT_DIR/../docs"

OUT_DIR="$ROOT_DIR/output/paper"
mkdir -p "$OUT_DIR"

MANUSCRIPT="$OUT_DIR/manuscript.md"

echo "# Pi_univ: Post-Quantum Bridge Prover via Lattice Folding" >"$MANUSCRIPT"
echo "" >>"$MANUSCRIPT"
echo "**Version:** M8 evidence-integrated ($(date +%Y-%m-%d)" >>"$MANUSCRIPT"
echo "" >>"$MANUSCRIPT"

SECTIONS=(
  "$DOCS_REPO/system/01-system-overview.md"
  "$DOCS_REPO/system/02-system-architecture.md"
  "$DOCS_REPO/system/03-layer1-devirgo.md"
  "$DOCS_REPO/system/04-layer2-folding-and-recursion.md"
  "$DOCS_REPO/system/05-bridge-proof-boundary.md"
  "$DOCS_REPO/system/06-services-operations-and-workflows.md"
  "$DOCS_REPO/system/07-security-validation-and-assurance.md"
  "$DOCS_REPO/system/08-benchmarking-and-evidence.md"
  "$DOCS_REPO/system/09-limitations-and-roadmap.md"
  "$DOCS_REPO/system/11-glossary.md"
  "$DOCS_REPO/paper/threat-model-and-assumptions.md"
  "$DOCS_REPO/paper/quantum-resistance-argument.md"
  "$DOCS_REPO/paper/research-vs-implementation-redlines.md"
  "$DOCS_REPO/paper/claim-evidence-matrix.md"
  "$DOCS_REPO/paper/artifact-appendix.md"
)

for section in "${SECTIONS[@]}"; do
  if [[ -f "$section" ]]; then
    echo "    Including $section"
    echo "" >>"$MANUSCRIPT"
    echo "---" >>"$MANUSCRIPT"
    echo "" >>"$MANUSCRIPT"
    cat "$section" >>"$MANUSCRIPT"
    echo "" >>"$MANUSCRIPT"
  else
    echo "WARNING: missing $section (skipping)" >&2
  fi
done

echo "Manuscript markdown written to $MANUSCRIPT"

if command -v pandoc >/dev/null 2>&1 && command -v xelatex >/dev/null 2>&1; then
  echo "Building PDF via pandoc + xelatex"
  pandoc "$MANUSCRIPT"     --pdf-engine=xelatex     -V geometry:margin=1in     -V fontsize=10pt     -V documentclass=conference     -V classoption=twocolumn     -o "$OUT_DIR/manuscript.pdf"
  echo "PDF written to $OUT_DIR/manuscript.pdf"
else
  echo "pandoc or xelatex not available; PDF not generated"
fi
