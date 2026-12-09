#!/usr/bin/env python3
"""Generate capacity sweep figure — publication-quality, NeurIPS/IEEE standard.

Layout philosophy
-----------------
- Related elements are grouped visually ("same domain grouped together").
- The threshold line and its label form a vertical group: label sits at the
  right side above the line, horizontally offset so text NEVER overlaps the
  dashed line itself.
- Data curves form their own horizontal group at the bottom.
- Legend sits in the empty middle band (y 1e‑1 … 1e0) where no data exists.
- No annotation arrow — the label is self-evident via proximity.
"""
import csv
from pathlib import Path
from collections import defaultdict
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker

# ═══════════════════════════════════════════════════════════════════════════
#  Paths and constants
# ═══════════════════════════════════════════════════════════════════════════
ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "docs" / "results" / "capacity_sweep.csv"
OUT = ROOT / "docs" / "figures"
REQUIRED = {"fixture", "ring_degree", "q_bits", "utilization", "fits", "m_final"}

# ── Palette (warm-cool balanced, matched to sibling figures) ───────────────
CAP_COLOR = {61: "#5A8FA8", 77: "#C25B6B", 91: "#B6865B"}
CAP_MARKER = {61: "o", 77: "s", 91: "D"}
EDGE = "#555555"

# ── Typography (compact serif) ─────────────────────────────────────────────
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["DejaVu Serif", "Times New Roman", "Computer Modern Roman"],
    "font.size": 7.5,
    "axes.labelsize": 8,
    "axes.titlesize": 8.5,
    "legend.fontsize": 6.8,
    "xtick.labelsize": 7,
    "ytick.labelsize": 7,
    "lines.linewidth": 1.15,
    "axes.edgecolor": "#888888",
    "axes.labelcolor": "#333333",
    "xtick.color": "#555555",
    "ytick.color": "#555555",
})


# ═══════════════════════════════════════════════════════════════════════════
#  Data loading
# ═══════════════════════════════════════════════════════════════════════════
def load_rows():
    with DATA.open(newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise SystemExit(f"empty input: {DATA}")
    missing = REQUIRED - set(rows[0].keys())
    if missing:
        raise SystemExit(f"missing columns in {DATA}: {sorted(missing)}")
    parsed = []
    for r in rows:
        parsed.append({
            "fixture": r["fixture"],
            "ring_degree": int(r["ring_degree"]),
            "q_bits": int(r["q_bits"]),
            "utilization": float(r["utilization"]),
            "fits": r["fits"],
            "m_final": int(r["m_final"]),
        })
    bad = [r for r in parsed
           if r["utilization"] <= 0 or r["utilization"] > 1 or r["fits"] != "yes"]
    if bad:
        raise SystemExit(f"invalid capacity rows: {bad[:3]}")
    return parsed


def save_all(fig, stem):
    OUT.mkdir(parents=True, exist_ok=True)
    for ext, kwargs in {"png": {"dpi": 600}, "tiff": {"dpi": 600}, "svg": {}}.items():
        fig.savefig(OUT / f"{stem}.{ext}", facecolor="white", **kwargs)
        print(OUT / f"{stem}.{ext}")


# ═══════════════════════════════════════════════════════════════════════════
#  Main
# ═══════════════════════════════════════════════════════════════════════════
def main():
    all_rows = load_rows()
    rows = [r for r in all_rows if r["fixture"] == "boundary-A"]

    grouped = defaultdict(list)
    for r in rows:
        grouped[r["q_bits"]].append(r)

    # ── Layout — generous margins (all ≥5% QA gate) ──────────────────────
    fig, ax = plt.subplots(figsize=(3.5, 2.85))
    fig.subplots_adjust(left=0.205, right=0.94, bottom=0.18, top=0.86)

    # ═════════════════════════════════════════════════════════════════════
    #  GROUP 1 — Data curves (bottom, log range 1e-16 to ~3e-2)
    # ═════════════════════════════════════════════════════════════════════
    for q in sorted(grouped):
        pts = sorted(grouped[q], key=lambda r: r["ring_degree"])
        ax.plot(
            [p["ring_degree"] for p in pts],
            [p["utilization"] for p in pts],
            marker=CAP_MARKER[q],
            color=CAP_COLOR[q],
            label=f"q = {q} bits",
            markersize=5.5,
            markeredgecolor=EDGE,
            markeredgewidth=0.45,
            zorder=5,
        )

    # ═════════════════════════════════════════════════════════════════════
    #  GROUP 2 — Threshold line + label (middle band, y ≈ 1 … 10)
    # ═════════════════════════════════════════════════════════════════════
    #  Threshold dashed line
    ax.axhline(1.0, color="#888888", linestyle="--", linewidth=0.8, zorder=3)

    #  Label — placed at the RIGHT edge, ABOVE the dashed line.
    #  Threshold is at y=1.0 → axes fraction ≈0.889 (with ylim 100).
    #  Label at axes 0.93 (well above) with ha="right" so text hugs the
    #  right spine, horizontally separated from the dashed line span.
    ax.text(
        0.96, 0.93,
        "Rejection\nthreshold",
        transform=ax.transAxes,
        fontsize=6.5,
        color="#555555",
        ha="right",
        va="bottom",
        linespacing=1.15,
        zorder=6,
    )

    # ═════════════════════════════════════════════════════════════════════
    #  GROUP 3 — Legend (empty middle band y ≈ 0.1 … 1, no data)
    # ═════════════════════════════════════════════════════════════════════
    ax.legend(
        frameon=True,
        fancybox=True,
        framealpha=0.88,
        facecolor="#FAFAFA",
        edgecolor="#CCCCCC",
        loc="upper left",
        bbox_to_anchor=(0.04, 0.99),
        borderaxespad=0.4,
        handlelength=1.2,
        handletextpad=0.45,
        borderpad=0.35,
        labelcolor="#333333",
        fontsize=6.8,
    )

    # ═════════════════════════════════════════════════════════════════════
    #  Axis scaling and ticks
    # ═════════════════════════════════════════════════════════════════════
    ax.set_xscale("log")
    ax.set_yscale("log")
    # ylim top = 100 gives the threshold label at axes 0.93 plenty of room
    # (log10(1) = 0, log10(100) = 2 → label at ~0.93, above threshold at ~0.889)
    ax.set_ylim(1e-16, 100)
    ax.set_xlim(400, 7000)

    ax.set_xticks([512, 2048, 6144])
    ax.get_xaxis().set_major_formatter(mticker.ScalarFormatter())
    ax.set_xlabel("Ring degree $d$", labelpad=4)
    ax.set_ylabel(r"Norm utilization $\left\| u \right\|_2 / B_2$", labelpad=4)

    ax.tick_params(axis="both", which="both", pad=3)
    ax.grid(which="both", axis="y", linestyle=":", alpha=0.28, color="#AAAAAA")
    ax.grid(which="major", axis="x", linestyle=":", alpha=0.2, color="#AAAAAA")

    # ═════════════════════════════════════════════════════════════════════
    #  Export
    # ═════════════════════════════════════════════════════════════════════
    save_all(fig, "fig_capacity_sweep")
    plt.close(fig)


if __name__ == "__main__":
    main()
