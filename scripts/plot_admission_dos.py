#!/usr/bin/env python3
"""Generate admission DoS figure from docs/results/admission_dos.csv.

Aesthetic: warm-cool balanced palette, equal visual weight to backend_stress bars.
"""
import csv
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "docs" / "results" / "admission_dos.csv"
OUT = ROOT / "docs" / "figures"
REQUIRED = {"workload", "total", "accepted", "rejected", "p99_cpu_us", "dominant_reject"}

# ── Same harmonious palette as backend_stress ──────────────────────────────
ACCEPT_C = "#5A8FA8"   # soft teal-blue
REJECT_C = "#C25B6B"   # muted rose
LAT_C    = "#7B9E6F"   # soft sage green — distinct third color
EDGE     = "#555555"

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["DejaVu Serif", "Times New Roman", "Computer Modern Roman"],
    "font.size": 7.5,
    "axes.labelsize": 8,
    "axes.titlesize": 8.5,
    "legend.fontsize": 6.8,
    "xtick.labelsize": 7,
    "ytick.labelsize": 7,
    "hatch.linewidth": 0.7,
    "axes.edgecolor": "#888888",
    "axes.labelcolor": "#333333",
    "xtick.color": "#555555",
    "ytick.color": "#555555",
})

def load_rows():
    with DATA.open(newline="") as f:
        raw = list(csv.DictReader(f))
    if not raw:
        raise SystemExit(f"empty input: {DATA}")
    missing = REQUIRED - set(raw[0].keys())
    if missing:
        raise SystemExit(f"missing columns in {DATA}: {sorted(missing)}")
    rows: list[dict] = []
    for r in raw:
        rec = dict(r)
        for k in ["total", "accepted", "rejected", "p99_cpu_us"]:
            rec[k] = int(r[k])
        if rec["accepted"] + rec["rejected"] != rec["total"]:
            raise SystemExit(f"accepted+rejected != total for {r['workload']}")
        rows.append(rec)
    return rows

def save_all(fig, stem):
    OUT.mkdir(parents=True, exist_ok=True)
    for ext, kwargs in {"png": {"dpi": 600}, "tiff": {"dpi": 600}, "svg": {}}.items():
        fig.savefig(OUT / f"{stem}.{ext}", facecolor="white", **kwargs)
        print(OUT / f"{stem}.{ext}")

def wrap_name(name):
    return (name.replace("valid-but-expensive depth-8", "valid-but-expensive\ndepth-8")
                .replace("high-entropy random", "high-entropy\nrandom")
                .replace("saturated partition", "saturated\npartition")
                .replace("RLP bomb malformed", "RLP bomb\nmalformed")
                .replace("oversized proof", "oversized\nproof")
                .replace("replay payload", "replay\npayload"))

def main():
    rows = load_rows()
    labels = [wrap_name(r["workload"]) for r in rows]
    y = list(range(len(rows)))
    acc_pct = [100.0 * r["accepted"] / r["total"] for r in rows]
    rej_pct = [100.0 * r["rejected"] / r["total"] for r in rows]
    p99_ms = [r["p99_cpu_us"] / 1000.0 for r in rows]

    # Single bar per slot — height 0.66 matches ~0.70 visual weight of double bars
    BAR_H = 0.66
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 3.35), width_ratios=[1.42, 1.0])
    fig.subplots_adjust(left=0.205, right=0.94, bottom=0.19, top=0.78, wspace=0.35)

    # ── Panel A: accepted/rejected stacked horizontal bars ──────────────
    ax1.barh(y, acc_pct, height=BAR_H, color=ACCEPT_C, edgecolor=EDGE,
             linewidth=0.65, hatch="")
    ax1.barh(y, rej_pct, left=acc_pct, height=BAR_H, color=REJECT_C,
             edgecolor=EDGE, linewidth=0.65, hatch="///")
    ax1.set_yticks(y)
    ax1.set_yticklabels(labels)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 116)
    ax1.set_xlabel("Outcome (% of requests)", labelpad=4)
    ax1.set_title("A. Admission outcome", fontweight="bold", pad=7, color="#222222")
    ax1.tick_params(axis="both", which="both", pad=3)
    ax1.grid(axis="x", linestyle=":", alpha=0.28, color="#AAAAAA")
    # Inline n-count labels — positioned at the far right of the accepted region
    for i, r in enumerate(rows):
        # Place count near end of accepted bar, or after rejected if accepted = 0
        xpos = 103 if acc_pct[i] < 70 else acc_pct[i] - 13
        ax1.text(xpos, i, f"n={r['total']:,}", va="center", fontsize=6.6,
                 color="white" if acc_pct[i] > 55 else "#333333")

    # ── Panel B: p99 latency bars ───────────────────────────────────────
    ax2.barh(y, p99_ms, height=BAR_H, color=LAT_C, edgecolor=EDGE,
             linewidth=0.65, hatch="")
    ax2.axvline(20, color="#888888", linestyle="--", linewidth=0.85)
    ax2.text(19.6, -0.38, "20 ms", fontsize=6.6, va="center", ha="right",
             color="#666666")
    ax2.set_yticks(y)
    ax2.set_yticklabels([])
    ax2.invert_yaxis()
    ax2.set_xlabel("p99 CPU time (ms)", labelpad=4)
    ax2.set_title("B. Rejection latency", fontweight="bold", pad=7, color="#222222")
    ax2.tick_params(axis="both", which="both", pad=3)
    ax2.grid(axis="x", linestyle=":", alpha=0.28, color="#AAAAAA")
    ax2.set_xlim(0, max(max(p99_ms) * 1.75, 28))
    for i, (ms, r) in enumerate(zip(p99_ms, rows)):
        ax2.text(max(ms - 0.35, 0.6), i, f"{ms:.0f} ms", va="center", ha="right",
                 fontsize=6.6, color="white" if ms >= 8 else "#333333")

    # ── Shared legend ───────────────────────────────────────────────────
    fig.legend(handles=[
        Patch(facecolor=ACCEPT_C, edgecolor=EDGE, label="accepted"),
        Patch(facecolor=REJECT_C, edgecolor=EDGE, hatch="///", label="rejected"),
        Patch(facecolor=LAT_C,    edgecolor=EDGE, label="p99 CPU"),
    ], loc="upper center", ncol=3, frameon=False, bbox_to_anchor=(0.5, 0.925),
       columnspacing=1.0, handlelength=1.4, borderaxespad=0.0,
       labelcolor="#333333")
    save_all(fig, "fig_admission_dos")
    plt.close(fig)

if __name__ == "__main__":
    main()
