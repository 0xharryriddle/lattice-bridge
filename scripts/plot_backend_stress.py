#!/usr/bin/env python3
"""Generate backend stress comparison figure from docs/results/sota_comparison.csv.

Aesthetic: warm-cool balanced palette, equal bar sizing, pleasant visual weight.
"""
import csv
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "docs" / "results" / "sota_comparison.csv"
OUT = ROOT / "docs" / "figures"
REQUIRED = {"system", "short_label", "fixture", "prover_ms", "proof_mib", "result_class"}
ORDER = ["LG", "SuperNeo", "Symphony", "HN/PS", "Keccacheck"]

# ── Harmonious palette: medium saturation, warm-cool balance ──────────────
D6_C = "#5A8FA8"   # soft teal-blue — cool anchor
D8_C = "#C25B6B"   # muted rose      — warm accent
EDGE = "#555555"   # soft neutral edge, not harsh black

COLORS = {"EVM-D6": D6_C, "EVM-D8": D8_C}
HATCH = {"full_native_bridge": "", "native_backend_stress": "///", "cost_model": "oo"}
ALPHA = {"full_native_bridge": 0.95, "native_backend_stress": 0.82, "cost_model": 0.35}

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["DejaVu Serif", "Times New Roman", "Computer Modern Roman"],
    "font.size": 7.5,
    "axes.labelsize": 8,
    "axes.titlesize": 8.5,
    "legend.fontsize": 6.8,
    "xtick.labelsize": 7,
    "ytick.labelsize": 7,
    "axes.linewidth": 0.7,
    "hatch.linewidth": 0.7,
    "axes.edgecolor": "#888888",
    "axes.labelcolor": "#333333",
    "xtick.color": "#555555",
    "ytick.color": "#555555",
})

def load_rows():
    with DATA.open(newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise SystemExit(f"empty input: {DATA}")
    missing = REQUIRED - set(rows[0].keys())
    if missing:
        raise SystemExit(f"missing columns in {DATA}: {sorted(missing)}")
    return rows

def save_all(fig, stem):
    OUT.mkdir(parents=True, exist_ok=True)
    for ext, kwargs in {"png": {"dpi": 600}, "tiff": {"dpi": 600}, "svg": {}}.items():
        fig.savefig(OUT / f"{stem}.{ext}", facecolor="white", **kwargs)
        print(OUT / f"{stem}.{ext}")

def panel(ax, rows, metric, xlabel, title):
    by_key = {(r["short_label"], r["fixture"]): r for r in rows}
    ybase = list(range(len(ORDER)))
    # Two bars per slot, each 0.35 → 0.70 of slot used (balanced visual weight)
    BAR_H = 0.35
    offsets = {"EVM-D6": -BAR_H / 2, "EVM-D8": BAR_H / 2}
    for fixture in ["EVM-D6", "EVM-D8"]:
        vals = []
        classes = []
        for label in ORDER:
            row = by_key[(label, fixture)]
            vals.append(float(row[metric]))
            classes.append(row["result_class"])
        ypos = [y + offsets[fixture] for y in ybase]
        for y, val, klass in zip(ypos, vals, classes):
            ax.barh(y, val, height=BAR_H, color=COLORS[fixture],
                    alpha=ALPHA[klass], edgecolor=EDGE,
                    linewidth=0.65, hatch=HATCH[klass])
    ax.set_yticks(ybase)
    ax.set_yticklabels(ORDER)
    ax.invert_yaxis()
    ax.set_xscale("log")
    ax.set_xlabel(xlabel, labelpad=4)
    ax.set_title(title, fontweight="bold", pad=7, color="#222222")
    ax.tick_params(axis="both", which="both", pad=3)
    ax.grid(axis="x", which="both", linestyle=":", alpha=0.28, color="#AAAAAA")
    ax.margins(y=0.07)

def main():
    rows = load_rows()
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 3.35))
    fig.subplots_adjust(left=0.150, right=0.945, bottom=0.19, top=0.78, wspace=0.35)
    panel(ax1, rows, "prover_ms", "Prover time (ms, log)", "A. Prover latency")
    panel(ax2, rows, "proof_mib", "Proof size (MiB, log)", "B. Proof size")

    d6, d8 = 130.0, 1811.0
    ax1.annotate(f"{d8 / d6:.1f}x vs D6", xy=(1811, 0.16), xytext=(580, -0.50),
                 fontsize=6.7,
                 arrowprops=dict(arrowstyle="->", lw=0.65, color="#666666"),
                 bbox=dict(boxstyle="round,pad=0.18", fc="#F5F5F5",
                           ec="#AAAAAA", alpha=0.92))

    legend_items = [
        Patch(facecolor=D6_C, edgecolor=EDGE, label="EVM-D6"),
        Patch(facecolor=D8_C, edgecolor=EDGE, label="EVM-D8"),
        Patch(facecolor="white", edgecolor=EDGE, hatch="", label="full native"),
        Patch(facecolor="white", edgecolor=EDGE, hatch="///", label="backend stress"),
        Patch(facecolor="white", edgecolor=EDGE, hatch="oo", label="cost model"),
    ]
    fig.legend(handles=legend_items, loc="upper center", ncol=5,
               frameon=False, bbox_to_anchor=(0.5, 0.925),
               columnspacing=0.75, handlelength=1.35, borderaxespad=0.0,
               labelcolor="#333333")
    save_all(fig, "fig_backend_stress")
    plt.close(fig)

if __name__ == "__main__":
    main()
