#!/usr/bin/env python3
"""QA publication PNGs at exact IEEEtran LaTeX insertion size.

This is a visual-layout gate, not a semantics checker. It enforces the paper's
figure-design rule that text, legends, labels, annotations, and plot frames must
not touch or nearly touch the image boundary after LaTeX scaling.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Tuple

from PIL import Image, ImageChops
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
FIG_DIR = ROOT / "docs" / "figures"
QA_DIR = ROOT / "output" / "figure-qa"

# IEEEtran[journal] dimensions measured by TeX:
#   \textwidth   = 516.0 pt
#   \columnwidth = 252.0 pt
# TeX point: 72.27 pt/in.
TEXTWIDTH_IN = 516.0 / 72.27
COLUMNWIDTH_IN = 252.0 / 72.27
DPI = 600
MIN_MARGIN_PCT = 5.0

TARGET_WIDTHS_IN: Dict[str, float] = {
    "fig_backend_stress.png": 0.95 * TEXTWIDTH_IN,
    "fig_admission_dos.png": 0.95 * TEXTWIDTH_IN,
    "fig_capacity_sweep.png": COLUMNWIDTH_IN,
    "fig_verifier_latency.png": 0.95 * TEXTWIDTH_IN,
}


def scale_to_latex_width(path: Path, width_in: float) -> Image.Image:
    image = Image.open(path).convert("RGB")
    width_px = round(width_in * DPI)
    height_px = round(image.height * width_px / image.width)
    return image.resize((width_px, height_px), Image.Resampling.LANCZOS)


def content_margins_pct(image: Image.Image) -> Tuple[float, float, float, float]:
    """Return left/right/top/bottom non-white content margins as percentages."""
    bg = Image.new("RGB", image.size, (255, 255, 255))
    diff = ImageChops.difference(image, bg)
    arr = np.array(diff)
    # A small threshold ignores antialiasing/noise but catches visible text/frame.
    mask = (arr > 8).any(axis=2)
    ys, xs = np.where(mask)
    if len(xs) == 0:
        return (100.0, 100.0, 100.0, 100.0)
    left = xs.min()
    right = image.width - 1 - xs.max()
    top = ys.min()
    bottom = image.height - 1 - ys.max()
    return (
        left / image.width * 100.0,
        right / image.width * 100.0,
        top / image.height * 100.0,
        bottom / image.height * 100.0,
    )


def main() -> int:
    QA_DIR.mkdir(parents=True, exist_ok=True)
    results = []
    ok = True
    for name, width_in in TARGET_WIDTHS_IN.items():
        src = FIG_DIR / name
        if not src.exists():
            raise SystemExit(f"missing figure: {src}")
        scaled = scale_to_latex_width(src, width_in)
        qa_path = QA_DIR / name
        scaled.save(qa_path, dpi=(DPI, DPI))
        margins = content_margins_pct(scaled)
        passed = all(v >= MIN_MARGIN_PCT for v in margins)
        ok = ok and passed
        results.append({
            "figure": name,
            "latex_width_in": round(width_in, 3),
            "scaled_pixels": list(scaled.size),
            "margins_pct_L_R_T_B": [round(v, 2) for v in margins],
            "min_required_margin_pct": MIN_MARGIN_PCT,
            "pass": passed,
            "qa_png": str(qa_path.relative_to(ROOT)),
        })

    report = {
        "description": "Exact LaTeX insertion-size PNG boundary QA",
        "dpi": DPI,
        "results": results,
        "pass": ok,
    }
    report_path = QA_DIR / "figure_qa_report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
