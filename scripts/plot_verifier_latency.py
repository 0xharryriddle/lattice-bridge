#!/usr/bin/env python3
"""Generate verifier-latency diagnostic figure.

Panel A: same bar sizing & palette as backend_stress.
Panel B: profiling-pending text box — no fabricated bars.
"""
import csv
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

ROOT = Path(__file__).resolve().parents[1]
SOTA = ROOT / "docs" / "results" / "sota_comparison.csv"
COMP = ROOT / "docs" / "results" / "verifier_latency.csv"
OUT = ROOT / "docs" / "figures"
ORDER = ["LG", "SuperNeo", "Symphony", "HN/PS", "Keccacheck"]

# ── Same palette as backend_stress ─────────────────────────────────────────
D6_C = "#5A8FA8"
D8_C = "#C25B6B"
EDGE = "#555555"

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
    "hatch.linewidth": 0.7,
    "axes.edgecolor": "#888888",
    "axes.labelcolor": "#333333",
    "xtick.color": "#555555",
    "ytick.color": "#555555",
})

def read_csv(path, required):
    with path.open(newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise SystemExit(f"empty input: {path}")
    missing = set(required) - set(rows[0].keys())
    if missing:
        raise SystemExit(f"missing columns in {path}: {sorted(missing)}")
    return rows

def save_all(fig, stem):
    OUT.mkdir(parents=True, exist_ok=True)
    for ext, kwargs in {"png": {"dpi": 600}, "tiff": {"dpi": 600}, "svg": {}}.items():
        fig.savefig(OUT / f"{stem}.{ext}", facecolor="white", **kwargs)
        print(OUT / f"{stem}.{ext}")

def main():
    rows = read_csv(SOTA, {"short_label", "fixture", "verifier_ms", "result_class"})
    comps = read_csv(COMP, {"component", "evm_d6_ms", "evm_d8_ms", "status", "on_chain_impact"})
    by_key = {(r["short_label"], r["fixture"]): r for r in rows}

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 3.45), width_ratios=[1.45, 1.0])
    fig.subplots_adjust(left=0.150, right=0.945, bottom=0.19, top=0.78, wspace=0.35)

    # ── Panel A: bars matched to backend_stress ─────────────────────────
    ybase = list(range(len(ORDER)))
    BAR_H = 0.35
    for fixture, off in [("EVM-D6", -BAR_H / 2), ("EVM-D8", BAR_H / 2)]:
        for idx, label in enumerate(ORDER):
            r = by_key[(label, fixture)]
            klass = r["result_class"]
            ax1.barh(idx + off, float(r["verifier_ms"]), height=BAR_H,
                     color=COLORS[fixture], alpha=ALPHA[klass],
                     edgecolor=EDGE, linewidth=0.65, hatch=HATCH[klass])
    ax1.set_yticks(ybase)
    ax1.set_yticklabels(ORDER)
    ax1.invert_yaxis()
    ax1.set_xscale("log")
    ax1.set_xlabel("Verifier time (ms, log)", labelpad=4)
    ax1.set_title("A. Total verifier latency", fontweight="bold", pad=7, color="#222222")
    ax1.tick_params(axis="both", which="both", pad=3)
    ax1.grid(axis="x", which="both", linestyle=":", alpha=0.28, color="#AAAAAA")
    ax1.annotate("33.4x vs D6", xy=(1269, 0.16), xytext=(320, -0.50),
                 fontsize=6.7,
                 arrowprops=dict(arrowstyle="->", lw=0.65, color="#666666"),
                 bbox=dict(boxstyle="round,pad=0.18", fc="#F5F5F5",
                           ec="#AAAAAA", alpha=0.92))

    # ── Panel B: text box — no fabricated component bars ────────────────
    ax2.axis("off")
    ax2.set_title("B. Profiling status", fontweight="bold", pad=7, color="#222222")
    pending = [r for r in comps if r["status"] == "profiling_pending"]
    total_r = [r for r in comps if r["component"] == "Total"][0]
    text = (
        "Component traces pending\n\n"
        f"Total D6: {total_r['evm_d6_ms']} ms\n"
        f"Total D8: {total_r['evm_d8_ms']} ms\n"
        "Growth: 33.4x\n\n"
        "No root-cause claim until\n"
        "raw profiler traces isolate\n"
        "the dominant component.\n\n"
        f"Pending components: {len(pending)}"
    )
    ax2.text(0.07, 0.88, text, transform=ax2.transAxes,
             va="top", ha="left", fontsize=7.5, linespacing=1.28,
             bbox=dict(boxstyle="round,pad=0.35", fc="#F5F5F5",
                       ec="#BBBBBB", lw=0.65))

    # ── Shared legend ───────────────────────────────────────────────────
    fig.legend(handles=[
        Patch(facecolor=D6_C, edgecolor=EDGE, label="EVM-D6"),
        Patch(facecolor=D8_C, edgecolor=EDGE, label="EVM-D8"),
        Patch(facecolor="white", edgecolor=EDGE, hatch="", label="full native"),
        Patch(facecolor="white", edgecolor=EDGE, hatch="///", label="backend stress"),
        Patch(facecolor="white", edgecolor=EDGE, hatch="oo", label="cost model"),
    ], loc="upper center", ncol=5, frameon=False, bbox_to_anchor=(0.5, 0.925),
       columnspacing=0.75, handlelength=1.35, borderaxespad=0.0,
       labelcolor="#333333")

    save_all(fig, "fig_verifier_latency")
    plt.close(fig)

if __name__ == "__main__":
    main()
