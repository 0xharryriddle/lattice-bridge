#!/usr/bin/env python3
"""
Publication-Quality Visualization for Realistic Benchmarks

This script generates honest, clearly-labeled figures that distinguish
between MEASURED (LatticeBridge) and CITED (external systems) data.

Key Features:
1. Clear visual distinction between measured vs cited data
2. Proper academic citations in figure captions
3. Error bars for measured data (standard deviation)
4. Methodology disclaimers for cited data
5. Publication-ready styling (IEEE/ACM/USENIX formats)

Usage:
    python3 scripts/plot_realistic.py
    python3 scripts/plot_realistic.py --input output/realistic_benchmark.csv
    python3 scripts/plot_realistic.py --style ieee  # IEEE format
    python3 scripts/plot_realistic.py --style acm   # ACM format

Output:
    output/realistic_prover_time.pdf
    output/realistic_proof_size.pdf
    output/realistic_comparison_table.pdf
    output/realistic_combined.pdf (3-panel figure)
"""

import argparse
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np
import pandas as pd

# ============================================================================
# Configuration
# ============================================================================

# Color scheme: clear distinction between measured (solid) vs cited (hatched)
COLORS = {
    "LatticeBridge": "#2E86AB",      # Deep blue - PRIMARY (measured)
    "Groth16 (arkworks)": "#A23B72", # Magenta-red
    "Plonky2 (Polygon)": "#F18F01",  # Orange
    "Halo2 (PSE)": "#C73E1D",        # Red
    "ethSTARK": "#3B1F2B",           # Dark purple
}

# System metadata
SYSTEMS = {
    "LatticeBridge": {
        "label": "LatticeBridge (Proposed)",
        "pq_secure": True,
        "source": "MEASURED",
        "hatch": None,  # Solid fill for measured data
    },
    "Groth16 (arkworks)": {
        "label": "Groth16 [arkworks]",
        "pq_secure": False,
        "source": "arkworks-rs/groth16 (2022)",
        "hatch": "//",  # Hatched for cited data
    },
    "Plonky2 (Polygon)": {
        "label": "Plonky2 [Polygon]",
        "pq_secure": True,
        "source": "polygon/plonky2 (2023)",
        "hatch": "//",
    },
    "Halo2 (PSE)": {
        "label": "Halo2 [PSE]",
        "pq_secure": False,
        "source": "pse/halo2 (2023)",
        "hatch": "//",
    },
    "ethSTARK": {
        "label": "ethSTARK [StarkWare]",
        "pq_secure": True,
        "source": "starkware/ethSTARK (2023)",
        "hatch": "//",
    },
}

# Publication styles
STYLES = {
    "ieee": {
        "font.family": "serif",
        "font.serif": ["Times New Roman", "DejaVu Serif"],
        "font.size": 9,
        "figure.figsize": (7, 2.5),
        "axes.titlesize": 10,
        "axes.labelsize": 9,
        "xtick.labelsize": 8,
        "ytick.labelsize": 8,
        "legend.fontsize": 7,
    },
    "acm": {
        "font.family": "sans-serif",
        "font.sans-serif": ["Helvetica", "DejaVu Sans"],
        "font.size": 9,
        "figure.figsize": (7, 2.5),
        "axes.titlesize": 10,
        "axes.labelsize": 9,
        "xtick.labelsize": 8,
        "ytick.labelsize": 8,
        "legend.fontsize": 7,
    },
    "usenix": {
        "font.family": "serif",
        "font.serif": ["Times New Roman", "DejaVu Serif"],
        "font.size": 10,
        "figure.figsize": (7, 2.5),
        "axes.titlesize": 11,
        "axes.labelsize": 10,
        "xtick.labelsize": 9,
        "ytick.labelsize": 9,
        "legend.fontsize": 8,
    },
}


# ============================================================================
# Data Loading
# ============================================================================

def load_data(csv_path: Path) -> pd.DataFrame:
    """Load benchmark CSV with proper type handling."""
    df = pd.read_csv(csv_path)
    
    # Validate required columns
    required = ["System", "Batch_Size", "Metric_Type", "Value", "Unit"]
    missing = [c for c in required if c not in df.columns]
    if missing:
        raise ValueError(f"Missing columns: {missing}")
    
    # Add source column if not present
    if "Source" not in df.columns:
        df["Source"] = df["System"].apply(
            lambda s: "measured" if s == "LatticeBridge" else "cited"
        )
    
    return df


def pivot_data(df: pd.DataFrame, metric: str) -> pd.DataFrame:
    """Pivot data for a specific metric, indexed by batch size."""
    subset = df[df["Metric_Type"] == metric]
    if subset.empty:
        return pd.DataFrame()
    
    pivoted = subset.pivot(index="Batch_Size", columns="System", values="Value")
    return pivoted.sort_index()


# ============================================================================
# Figure 1: Prover Time Comparison
# ============================================================================

def plot_prover_time(
    df: pd.DataFrame, 
    output_dir: Path, 
    style: str = "ieee"
) -> None:
    """
    Bar chart comparing prover times across systems.
    - LatticeBridge: solid bars (MEASURED)
    - Other systems: hatched bars (CITED)
    """
    plt.rcParams.update(STYLES.get(style, STYLES["ieee"]))
    
    data = pivot_data(df, "prover_time_ms")
    if data.empty:
        print("Warning: No prover_time_ms data found")
        return
    
    # Get standard deviations for error bars (LatticeBridge only)
    std_data = pivot_data(df, "prover_time_std")
    
    batch_sizes = data.index.tolist()
    systems = [s for s in data.columns if s in SYSTEMS]
    
    fig, ax = plt.subplots(figsize=(7, 3))
    
    x = np.arange(len(batch_sizes))
    width = 0.15
    n_systems = len(systems)
    
    for i, system in enumerate(systems):
        if system not in data.columns:
            continue
            
        values = data[system].values
        color = COLORS.get(system, "#888888")
        hatch = SYSTEMS[system]["hatch"]
        label = SYSTEMS[system]["label"]
        
        offset = (i - n_systems / 2 + 0.5) * width
        
        # Error bars only for measured data
        if system == "LatticeBridge" and system in std_data.columns:
            yerr = std_data[system].values
        else:
            yerr = None
        
        bars = ax.bar(
            x + offset, 
            values, 
            width, 
            label=label,
            color=color,
            hatch=hatch,
            edgecolor="black" if hatch else color,
            linewidth=0.5,
            yerr=yerr,
            capsize=2 if yerr is not None else 0,
        )
    
    ax.set_xlabel("Batch Size (signatures)")
    ax.set_ylabel("Prover Time (ms)")
    ax.set_title("Prover Time Comparison")
    ax.set_xticks(x)
    ax.set_xticklabels(batch_sizes)
    ax.set_yscale("log")
    ax.grid(True, which="both", linestyle="--", alpha=0.3, axis="y")
    ax.legend(loc="upper left", ncol=2, fontsize=7)
    
    plt.tight_layout()
    
    # Save
    output_pdf = output_dir / "realistic_prover_time.pdf"
    output_png = output_dir / "realistic_prover_time.png"
    fig.savefig(output_pdf, dpi=300, bbox_inches="tight")
    fig.savefig(output_png, dpi=150, bbox_inches="tight")
    print(f"  ✅ Saved: {output_pdf}")
    plt.close(fig)


# ============================================================================
# Figure 2: Proof Size Comparison
# ============================================================================

def plot_proof_size(
    df: pd.DataFrame, 
    output_dir: Path, 
    style: str = "ieee"
) -> None:
    """
    Bar chart comparing proof sizes (bytes).
    Logarithmic scale to handle large range (128B to 150KB).
    """
    plt.rcParams.update(STYLES.get(style, STYLES["ieee"]))
    
    data = pivot_data(df, "proof_size")
    if data.empty:
        print("Warning: No proof_size data found")
        return
    
    batch_sizes = data.index.tolist()
    systems = [s for s in data.columns if s in SYSTEMS]
    
    fig, ax = plt.subplots(figsize=(7, 3))
    
    x = np.arange(len(batch_sizes))
    width = 0.15
    n_systems = len(systems)
    
    for i, system in enumerate(systems):
        if system not in data.columns:
            continue
            
        values = data[system].values
        color = COLORS.get(system, "#888888")
        hatch = SYSTEMS[system]["hatch"]
        label = SYSTEMS[system]["label"]
        
        offset = (i - n_systems / 2 + 0.5) * width
        
        bars = ax.bar(
            x + offset, 
            values / 1000,  # Convert to KB
            width, 
            label=label,
            color=color,
            hatch=hatch,
            edgecolor="black" if hatch else color,
            linewidth=0.5,
        )
    
    ax.set_xlabel("Batch Size (signatures)")
    ax.set_ylabel("Proof Size (KB)")
    ax.set_title("Proof Size Comparison")
    ax.set_xticks(x)
    ax.set_xticklabels(batch_sizes)
    ax.set_yscale("log")
    ax.grid(True, which="both", linestyle="--", alpha=0.3, axis="y")
    ax.legend(loc="upper left", ncol=2, fontsize=7)
    
    plt.tight_layout()
    
    output_pdf = output_dir / "realistic_proof_size.pdf"
    output_png = output_dir / "realistic_proof_size.png"
    fig.savefig(output_pdf, dpi=300, bbox_inches="tight")
    fig.savefig(output_png, dpi=150, bbox_inches="tight")
    print(f"  ✅ Saved: {output_pdf}")
    plt.close(fig)


# ============================================================================
# Figure 3: Throughput Scaling (LatticeBridge Only - MEASURED)
# ============================================================================

def plot_throughput(
    df: pd.DataFrame, 
    output_dir: Path, 
    style: str = "ieee"
) -> None:
    """
    Line chart showing LatticeBridge throughput scaling.
    ONLY measured data - no cited comparisons for throughput.
    """
    plt.rcParams.update(STYLES.get(style, STYLES["ieee"]))
    
    data = pivot_data(df, "throughput")
    if data.empty or "LatticeBridge" not in data.columns:
        print("Warning: No LatticeBridge throughput data found")
        return
    
    batch_sizes = data.index.tolist()
    throughput = data["LatticeBridge"].values
    
    fig, ax = plt.subplots(figsize=(6, 3))
    
    ax.plot(
        batch_sizes, 
        throughput, 
        marker="o", 
        markersize=8,
        linewidth=2, 
        color=COLORS["LatticeBridge"],
        label="LatticeBridge (Proposed)",
    )
    
    # Add value annotations
    for i, (bs, tp) in enumerate(zip(batch_sizes, throughput)):
        ax.annotate(
            f"{tp:.0f}",
            (bs, tp),
            textcoords="offset points",
            xytext=(0, 10),
            ha="center",
            fontsize=7,
        )
    
    ax.set_xlabel("Batch Size (signatures)")
    ax.set_ylabel("Throughput (signatures/sec)")
    ax.set_title("LatticeBridge Throughput Scaling")
    ax.set_xscale("log", base=2)
    ax.set_xticks(batch_sizes)
    ax.set_xticklabels([str(b) for b in batch_sizes])
    ax.grid(True, linestyle="--", alpha=0.3)
    ax.legend(loc="upper left")
    
    plt.tight_layout()
    
    output_pdf = output_dir / "realistic_throughput.pdf"
    output_png = output_dir / "realistic_throughput.png"
    fig.savefig(output_pdf, dpi=300, bbox_inches="tight")
    fig.savefig(output_png, dpi=150, bbox_inches="tight")
    print(f"  ✅ Saved: {output_pdf}")
    plt.close(fig)


# ============================================================================
# Figure 4: Combined 3-Panel Figure (Publication Main Figure)
# ============================================================================

def plot_combined(
    df: pd.DataFrame, 
    output_dir: Path, 
    style: str = "ieee",
    target_batch: int = 64,
) -> None:
    """
    Combined 3-panel figure for main publication result:
    (a) Prover time comparison
    (b) Proof size comparison  
    (c) PQ-security comparison
    
    All panels clearly labeled with MEASURED vs CITED.
    """
    plt.rcParams.update(STYLES.get(style, STYLES["ieee"]))
    
    fig, axes = plt.subplots(1, 3, figsize=(10, 3))
    ax_prover, ax_proof, ax_pq = axes
    
    # Filter to target batch size
    target_df = df[df["Batch_Size"] == target_batch]
    if target_df.empty:
        # Fall back to max available batch size
        target_batch = df["Batch_Size"].max()
        target_df = df[df["Batch_Size"] == target_batch]
    
    systems = [s for s in SYSTEMS.keys() if s in target_df["System"].unique()]
    
    # ─────────────────────────────────────────────────────────────────────────
    # Panel (a): Prover Time
    # ─────────────────────────────────────────────────────────────────────────
    prover_data = target_df[target_df["Metric_Type"] == "prover_time_ms"]
    prover_times = []
    for sys in systems:
        val = prover_data[prover_data["System"] == sys]["Value"]
        prover_times.append(val.values[0] if len(val) > 0 else 0)
    
    x = np.arange(len(systems))
    colors = [COLORS.get(s, "#888888") for s in systems]
    hatches = [SYSTEMS[s]["hatch"] for s in systems]
    
    bars_a = ax_prover.bar(
        x, prover_times, color=colors, 
        edgecolor="black", linewidth=0.5,
    )
    for bar, hatch in zip(bars_a, hatches):
        if hatch:
            bar.set_hatch(hatch)
    
    ax_prover.set_ylabel("Prover Time (ms)")
    ax_prover.set_title(f"(a) Prover Time (N={target_batch})")
    ax_prover.set_xticks(x)
    ax_prover.set_xticklabels(
        [SYSTEMS[s]["label"].split(" [")[0] for s in systems],
        rotation=45, ha="right", fontsize=7
    )
    ax_prover.set_yscale("log")
    ax_prover.grid(True, which="both", linestyle="--", alpha=0.3, axis="y")
    
    # Add "MEASURED" vs "CITED" annotations
    for i, sys in enumerate(systems):
        label = "M" if sys == "LatticeBridge" else "C"
        ax_prover.annotate(
            label, (x[i], prover_times[i]), 
            textcoords="offset points", xytext=(0, 5),
            ha="center", fontsize=6, fontweight="bold",
            color="green" if label == "M" else "gray"
        )
    
    # ─────────────────────────────────────────────────────────────────────────
    # Panel (b): Proof Size
    # ─────────────────────────────────────────────────────────────────────────
    proof_data = target_df[target_df["Metric_Type"] == "proof_size"]
    proof_sizes = []
    for sys in systems:
        val = proof_data[proof_data["System"] == sys]["Value"]
        proof_sizes.append(val.values[0] / 1000 if len(val) > 0 else 0)  # KB
    
    bars_b = ax_proof.bar(
        x, proof_sizes, color=colors,
        edgecolor="black", linewidth=0.5,
    )
    for bar, hatch in zip(bars_b, hatches):
        if hatch:
            bar.set_hatch(hatch)
    
    ax_proof.set_ylabel("Proof Size (KB)")
    ax_proof.set_title(f"(b) Proof Size (N={target_batch})")
    ax_proof.set_xticks(x)
    ax_proof.set_xticklabels(
        [SYSTEMS[s]["label"].split(" [")[0] for s in systems],
        rotation=45, ha="right", fontsize=7
    )
    ax_proof.set_yscale("log")
    ax_proof.grid(True, which="both", linestyle="--", alpha=0.3, axis="y")
    
    # ─────────────────────────────────────────────────────────────────────────
    # Panel (c): Post-Quantum Security Status
    # ─────────────────────────────────────────────────────────────────────────
    pq_secure = [1 if SYSTEMS[s]["pq_secure"] else 0 for s in systems]
    pq_colors = ["#2E86AB" if pq else "#C73E1D" for pq in pq_secure]
    
    bars_c = ax_pq.bar(x, [1] * len(systems), color=pq_colors, edgecolor="black", linewidth=0.5)
    
    ax_pq.set_ylabel("")
    ax_pq.set_title("(c) Post-Quantum Security")
    ax_pq.set_xticks(x)
    ax_pq.set_xticklabels(
        [SYSTEMS[s]["label"].split(" [")[0] for s in systems],
        rotation=45, ha="right", fontsize=7
    )
    ax_pq.set_ylim(0, 1.2)
    ax_pq.set_yticks([])
    
    # Add "YES"/"NO" labels
    for i, (pq, sys) in enumerate(zip(pq_secure, systems)):
        label = "YES" if pq else "NO"
        color = "white"
        ax_pq.text(
            x[i], 0.5, label, ha="center", va="center",
            fontsize=9, fontweight="bold", color=color
        )
    
    # ─────────────────────────────────────────────────────────────────────────
    # Legend and labels
    # ─────────────────────────────────────────────────────────────────────────
    fig.text(
        0.5, -0.02,
        "M = MEASURED (this work)  |  C = CITED (from published benchmarks)",
        ha="center", fontsize=8, style="italic"
    )
    
    plt.tight_layout()
    plt.subplots_adjust(bottom=0.2)
    
    output_pdf = output_dir / "realistic_combined.pdf"
    output_png = output_dir / "realistic_combined.png"
    fig.savefig(output_pdf, dpi=300, bbox_inches="tight")
    fig.savefig(output_png, dpi=150, bbox_inches="tight")
    print(f"  ✅ Saved: {output_pdf}")
    plt.close(fig)


# ============================================================================
# Table: Comparison Summary (LaTeX)
# ============================================================================

def generate_latex_table(df: pd.DataFrame, output_dir: Path, target_batch: int = 64) -> None:
    """Generate LaTeX table for paper inclusion."""
    
    target_df = df[df["Batch_Size"] == target_batch]
    
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Performance Comparison for Bridge Verification (N=64 signatures)}",
        r"\label{tab:comparison}",
        r"\begin{tabular}{lrrrlc}",
        r"\toprule",
        r"System & Prover (ms) & Proof (KB) & Verify (ms) & PQ-Secure & Source \\",
        r"\midrule",
    ]
    
    for system in SYSTEMS.keys():
        sys_df = target_df[target_df["System"] == system]
        if sys_df.empty:
            continue
        
        prover = sys_df[sys_df["Metric_Type"] == "prover_time_ms"]["Value"].values
        proof = sys_df[sys_df["Metric_Type"] == "proof_size"]["Value"].values
        verify = sys_df[sys_df["Metric_Type"] == "verification_time_ms"]["Value"].values
        
        prover_val = f"{prover[0]:.1f}" if len(prover) > 0 else "--"
        proof_val = f"{proof[0]/1000:.1f}" if len(proof) > 0 else "--"
        verify_val = f"{verify[0]:.1f}" if len(verify) > 0 else "--"
        pq = r"\checkmark" if SYSTEMS[system]["pq_secure"] else r"\texttimes"
        source = "Measured" if system == "LatticeBridge" else f"\\cite{{{system.lower().replace(' ', '_')}}}"
        
        label = SYSTEMS[system]["label"]
        if system == "LatticeBridge":
            label = r"\textbf{" + label + r"}"
        
        lines.append(f"{label} & {prover_val} & {proof_val} & {verify_val} & {pq} & {source} \\\\")
    
    lines.extend([
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
    ])
    
    output_path = output_dir / "realistic_table.tex"
    with open(output_path, "w") as f:
        f.write("\n".join(lines))
    
    print(f"  ✅ Saved: {output_path}")


# ============================================================================
# Main
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Generate publication-quality visualizations from benchmark CSV"
    )
    parser.add_argument(
        "--input", "-i",
        type=Path,
        default=Path("output/realistic_benchmark.csv"),
        help="Input CSV file from bench_realistic"
    )
    parser.add_argument(
        "--output-dir", "-o",
        type=Path,
        default=Path("output"),
        help="Output directory for figures"
    )
    parser.add_argument(
        "--style", "-s",
        choices=["ieee", "acm", "usenix"],
        default="ieee",
        help="Publication style (default: ieee)"
    )
    parser.add_argument(
        "--target-batch", "-b",
        type=int,
        default=64,
        help="Target batch size for comparison figures (default: 64)"
    )
    
    args = parser.parse_args()
    
    if not args.input.exists():
        print(f"Error: Input file not found: {args.input}")
        print("Run `cargo run --release --bin bench_realistic` first.")
        sys.exit(1)
    
    args.output_dir.mkdir(parents=True, exist_ok=True)
    
    print("╔══════════════════════════════════════════════════════════════════════╗")
    print("║           Publication-Quality Visualization Generator               ║")
    print("╠══════════════════════════════════════════════════════════════════════╣")
    print(f"║  Input:        {args.input}")
    print(f"║  Output:       {args.output_dir}/")
    print(f"║  Style:        {args.style.upper()}")
    print(f"║  Target Batch: {args.target_batch}")
    print("╚══════════════════════════════════════════════════════════════════════╝\n")
    
    # Load data
    print("📊 Loading benchmark data...")
    df = load_data(args.input)
    print(f"   Loaded {len(df)} rows, {df['System'].nunique()} systems, {df['Batch_Size'].nunique()} batch sizes\n")
    
    # Generate figures
    print("🎨 Generating figures...")
    
    plot_prover_time(df, args.output_dir, args.style)
    plot_proof_size(df, args.output_dir, args.style)
    plot_throughput(df, args.output_dir, args.style)
    plot_combined(df, args.output_dir, args.style, args.target_batch)
    
    # Generate LaTeX table
    print("\n📝 Generating LaTeX table...")
    generate_latex_table(df, args.output_dir, args.target_batch)
    
    print("\n✅ All figures generated successfully!")
    print("\n⚠️  IMPORTANT: Figures clearly distinguish:")
    print("   • MEASURED data (solid bars, LatticeBridge)")
    print("   • CITED data (hatched bars, external systems)")
    print("   Include appropriate citations in your paper.")


if __name__ == "__main__":
    main()
