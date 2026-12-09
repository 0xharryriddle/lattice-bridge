#!/usr/bin/env python3
"""
Heavy Benchmark Visualization - Publication-Ready Figures

This script is VISUALIZATION-ONLY. All computation happens in Rust.
It reads CSV outputs and generates publication-ready figures for Q1 journals.

Input Files:
    - output/heavy_benchmark.csv   (from bench_heavy binary)
    - output/rpc_benchmark.csv     (from bench_rpc binary)

Output Files:
    - output/heavy_prover_time.pdf/png      (Figure 1: Log-Log Prover Time)
    - output/heavy_throughput.pdf/png       (Figure 2: Linear TPS)
    - output/heavy_memory.pdf/png           (Figure 3: Memory Usage)
    - output/heavy_rpc_overhead.pdf/png     (Figure 4: RPC Latency Stack)

Usage:
    python3 scripts/plot_heavy.py
    python3 scripts/plot_heavy.py --heavy-csv output/custom.csv
    python3 scripts/plot_heavy.py --output-dir ./figures/

Requirements:
    pip install matplotlib seaborn numpy pandas

Author: LatticeBridge Team
Date: 2024
"""

import argparse
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import numpy as np
import pandas as pd
import seaborn as sns

# ============================================================================
# Configuration
# ============================================================================

# Publication style settings
plt.rcParams.update({
    'font.family': 'serif',
    'font.serif': ['Times New Roman', 'DejaVu Serif', 'serif'],
    'font.size': 10,
    'axes.titlesize': 11,
    'axes.labelsize': 10,
    'xtick.labelsize': 9,
    'ytick.labelsize': 9,
    'legend.fontsize': 9,
    'figure.titlesize': 12,
    'figure.dpi': 300,
    'savefig.dpi': 300,
    'savefig.bbox': 'tight',
    'savefig.pad_inches': 0.1,
    'axes.grid': True,
    'grid.alpha': 0.3,
    'axes.axisbelow': True,
})

# Color palette for systems
COLORS = {
    'LatticeBridge': '#1f77b4',      # Deep blue (primary)
    'Groth16': '#7f7f7f',             # Gray
    'Plonky2': '#bcbd22',             # Olive
    'LatticeBridge-RPC': '#2ca02c',   # Green
}

MARKERS = {
    'LatticeBridge': 'o',
    'Groth16': 's',
    'Plonky2': '^',
    'LatticeBridge-RPC': 'd',
}

LINE_STYLES = {
    'LatticeBridge': '-',
    'Groth16': '--',
    'Plonky2': '-.',
    'LatticeBridge-RPC': ':',
}

# ============================================================================
# Data Loading
# ============================================================================

def load_heavy_benchmark(csv_path: str) -> Optional[pd.DataFrame]:
    """Load heavy benchmark CSV data."""
    if not os.path.exists(csv_path):
        print(f"⚠️  Heavy benchmark file not found: {csv_path}")
        return None
    
    df = pd.read_csv(csv_path)
    print(f"✅ Loaded {len(df)} rows from {csv_path}")
    return df


def load_rpc_benchmark(csv_path: str) -> Optional[pd.DataFrame]:
    """Load RPC benchmark CSV data."""
    if not os.path.exists(csv_path):
        print(f"⚠️  RPC benchmark file not found: {csv_path}")
        return None
    
    df = pd.read_csv(csv_path)
    print(f"✅ Loaded {len(df)} rows from {csv_path}")
    return df


def pivot_metrics(df: pd.DataFrame) -> Dict[str, pd.DataFrame]:
    """Pivot the long-form CSV to wide-form for each metric type."""
    pivoted = {}
    for metric in df['Metric_Type'].unique():
        metric_df = df[df['Metric_Type'] == metric].pivot(
            index='Batch_Size',
            columns='System',
            values='Value'
        ).reset_index()
        pivoted[metric] = metric_df
    return pivoted

# ============================================================================
# Figure 1: Prover Time vs Batch Size (Log-Log)
# ============================================================================

def plot_prover_time(df: pd.DataFrame, output_dir: str) -> None:
    """Generate log-log plot of prover time vs batch size."""
    print("\n📊 Generating Figure 1: Prover Time (Log-Log)...")
    
    # Extract generation_time metric
    gen_time = df[df['Metric_Type'] == 'generation_time'].copy()
    
    fig, ax = plt.subplots(figsize=(6, 4))
    
    systems = gen_time['System'].unique()
    for system in systems:
        system_data = gen_time[gen_time['System'] == system].sort_values('Batch_Size')
        ax.plot(
            system_data['Batch_Size'],
            system_data['Value'],
            marker=MARKERS.get(system, 'o'),
            color=COLORS.get(system, '#333333'),
            linestyle=LINE_STYLES.get(system, '-'),
            linewidth=2,
            markersize=6,
            label=system,
        )
    
    ax.set_xscale('log', base=2)
    ax.set_yscale('log')
    ax.set_xlabel('Batch Size (signatures)')
    ax.set_ylabel('Generation Time (ms)')
    ax.set_title('(a) Prover Time vs Batch Size')
    ax.legend(loc='upper left', framealpha=0.9)
    
    # Format x-axis ticks
    ax.xaxis.set_major_formatter(ticker.FuncFormatter(lambda x, p: f'{int(x)}'))
    
    # Add grid for log scale
    ax.grid(True, which='major', linestyle='-', alpha=0.3)
    ax.grid(True, which='minor', linestyle=':', alpha=0.2)
    
    plt.tight_layout()
    
    # Save figures
    pdf_path = os.path.join(output_dir, 'heavy_prover_time.pdf')
    png_path = os.path.join(output_dir, 'heavy_prover_time.png')
    fig.savefig(pdf_path, format='pdf')
    fig.savefig(png_path, format='png')
    print(f"   ✅ Saved: {pdf_path}")
    print(f"   ✅ Saved: {png_path}")
    
    plt.close(fig)

# ============================================================================
# Figure 2: Throughput vs Batch Size (Linear)
# ============================================================================

def plot_throughput(df: pd.DataFrame, output_dir: str) -> None:
    """Generate linear plot of throughput vs batch size."""
    print("\n📊 Generating Figure 2: Throughput (Linear)...")
    
    # Extract throughput metric
    throughput = df[df['Metric_Type'] == 'throughput'].copy()
    
    fig, ax = plt.subplots(figsize=(6, 4))
    
    systems = throughput['System'].unique()
    for system in systems:
        system_data = throughput[throughput['System'] == system].sort_values('Batch_Size')
        ax.plot(
            system_data['Batch_Size'],
            system_data['Value'],
            marker=MARKERS.get(system, 'o'),
            color=COLORS.get(system, '#333333'),
            linestyle=LINE_STYLES.get(system, '-'),
            linewidth=2,
            markersize=6,
            label=system,
        )
    
    ax.set_xlabel('Batch Size (signatures)')
    ax.set_ylabel('Throughput (TPS)')
    ax.set_title('(b) Throughput vs Batch Size')
    ax.legend(loc='best', framealpha=0.9)
    
    # Set reasonable y-axis limits
    ax.set_ylim(bottom=0)
    
    # Add horizontal reference lines
    if 'LatticeBridge' in throughput['System'].values:
        lattice_max = throughput[throughput['System'] == 'LatticeBridge']['Value'].max()
        ax.axhline(y=lattice_max, color=COLORS['LatticeBridge'], linestyle=':', alpha=0.5)
    
    plt.tight_layout()
    
    # Save figures
    pdf_path = os.path.join(output_dir, 'heavy_throughput.pdf')
    png_path = os.path.join(output_dir, 'heavy_throughput.png')
    fig.savefig(pdf_path, format='pdf')
    fig.savefig(png_path, format='png')
    print(f"   ✅ Saved: {pdf_path}")
    print(f"   ✅ Saved: {png_path}")
    
    plt.close(fig)

# ============================================================================
# Figure 3: Peak Memory Usage vs Batch Size
# ============================================================================

def plot_memory(df: pd.DataFrame, output_dir: str) -> None:
    """Generate plot of peak memory usage vs batch size."""
    print("\n📊 Generating Figure 3: Memory Usage...")
    
    # Extract peak_memory metric
    memory = df[df['Metric_Type'] == 'peak_memory'].copy()
    
    # Convert bytes to MB
    memory['Value_MB'] = memory['Value'] / 1_000_000
    
    fig, ax = plt.subplots(figsize=(6, 4))
    
    systems = memory['System'].unique()
    bar_width = 0.25
    x = np.arange(len(memory['Batch_Size'].unique()))
    
    for i, system in enumerate(systems):
        system_data = memory[memory['System'] == system].sort_values('Batch_Size')
        offset = (i - len(systems) / 2 + 0.5) * bar_width
        ax.bar(
            x + offset,
            system_data['Value_MB'],
            bar_width,
            color=COLORS.get(system, '#333333'),
            label=system,
            alpha=0.8,
        )
    
    ax.set_xlabel('Batch Size (signatures)')
    ax.set_ylabel('Peak Memory (MB)')
    ax.set_title('(c) Peak Memory Usage vs Batch Size')
    ax.set_xticks(x)
    ax.set_xticklabels(memory['Batch_Size'].unique())
    ax.legend(loc='upper left', framealpha=0.9)
    
    # Add value labels on bars for LatticeBridge
    for i, system in enumerate(systems):
        if system == 'LatticeBridge':
            system_data = memory[memory['System'] == system].sort_values('Batch_Size')
            offset = (i - len(systems) / 2 + 0.5) * bar_width
            for j, (_, row) in enumerate(system_data.iterrows()):
                ax.annotate(
                    f'{row["Value_MB"]:.0f}',
                    xy=(x[j] + offset, row['Value_MB']),
                    ha='center',
                    va='bottom',
                    fontsize=7,
                    color=COLORS['LatticeBridge'],
                )
    
    plt.tight_layout()
    
    # Save figures
    pdf_path = os.path.join(output_dir, 'heavy_memory.pdf')
    png_path = os.path.join(output_dir, 'heavy_memory.png')
    fig.savefig(pdf_path, format='pdf')
    fig.savefig(png_path, format='png')
    print(f"   ✅ Saved: {pdf_path}")
    print(f"   ✅ Saved: {png_path}")
    
    plt.close(fig)

# ============================================================================
# Figure 4: RPC Latency Overhead (Stacked Bar)
# ============================================================================

def plot_rpc_overhead(df: pd.DataFrame, output_dir: str) -> None:
    """Generate stacked bar chart of RPC latency breakdown."""
    print("\n📊 Generating Figure 4: RPC Latency Overhead...")
    
    # Extract relevant metrics
    e2e = df[df['Metric_Type'] == 'e2e_latency'].copy()
    internal = df[df['Metric_Type'] == 'internal_gen_time'].copy()
    serialization = df[df['Metric_Type'] == 'serialization_time'].copy()
    network = df[df['Metric_Type'] == 'network_roundtrip'].copy()
    
    # Merge into single dataframe
    batch_sizes = e2e['Batch_Size'].unique()
    
    fig, ax = plt.subplots(figsize=(8, 5))
    
    bar_width = 0.6
    x = np.arange(len(batch_sizes))
    
    # Extract values for each component
    internal_vals = internal.sort_values('Batch_Size')['Value'].values
    serial_vals = serialization.sort_values('Batch_Size')['Value'].values
    network_vals = network.sort_values('Batch_Size')['Value'].values
    
    # Create stacked bars
    ax.bar(x, internal_vals, bar_width, label='Internal Compute', color='#1f77b4', alpha=0.9)
    ax.bar(x, serial_vals, bar_width, bottom=internal_vals, label='Serialization', color='#ff7f0e', alpha=0.9)
    ax.bar(x, network_vals, bar_width, bottom=internal_vals + serial_vals, label='Network RTT', color='#2ca02c', alpha=0.9)
    
    ax.set_xlabel('Batch Size (signatures)')
    ax.set_ylabel('Latency (ms)')
    ax.set_title('(d) RPC Latency Breakdown')
    ax.set_xticks(x)
    ax.set_xticklabels(batch_sizes)
    ax.legend(loc='upper left', framealpha=0.9)
    
    # Add percentage labels for overhead
    e2e_vals = e2e.sort_values('Batch_Size')['Value'].values
    for i, (e2e_val, int_val) in enumerate(zip(e2e_vals, internal_vals)):
        overhead_pct = ((e2e_val - int_val) / e2e_val) * 100 if e2e_val > 0 else 0
        ax.annotate(
            f'{overhead_pct:.0f}%\noverhead',
            xy=(x[i], e2e_val),
            ha='center',
            va='bottom',
            fontsize=8,
            color='#666666',
        )
    
    plt.tight_layout()
    
    # Save figures
    pdf_path = os.path.join(output_dir, 'heavy_rpc_overhead.pdf')
    png_path = os.path.join(output_dir, 'heavy_rpc_overhead.png')
    fig.savefig(pdf_path, format='pdf')
    fig.savefig(png_path, format='png')
    print(f"   ✅ Saved: {pdf_path}")
    print(f"   ✅ Saved: {png_path}")
    
    plt.close(fig)

# ============================================================================
# Combined Figure (4-Panel for Paper)
# ============================================================================

def plot_combined_figure(heavy_df: pd.DataFrame, rpc_df: Optional[pd.DataFrame], output_dir: str) -> None:
    """Generate combined 4-panel figure for paper submission."""
    print("\n📊 Generating Combined Figure (4-Panel)...")
    
    fig, axes = plt.subplots(2, 2, figsize=(12, 10))
    
    # ========== Panel (a): Prover Time (Log-Log) ==========
    ax = axes[0, 0]
    gen_time = heavy_df[heavy_df['Metric_Type'] == 'generation_time']
    
    for system in gen_time['System'].unique():
        system_data = gen_time[gen_time['System'] == system].sort_values('Batch_Size')
        ax.plot(
            system_data['Batch_Size'],
            system_data['Value'],
            marker=MARKERS.get(system, 'o'),
            color=COLORS.get(system, '#333333'),
            linestyle=LINE_STYLES.get(system, '-'),
            linewidth=2,
            markersize=6,
            label=system,
        )
    
    ax.set_xscale('log', base=2)
    ax.set_yscale('log')
    ax.set_xlabel('Batch Size')
    ax.set_ylabel('Generation Time (ms)')
    ax.set_title('(a) Prover Time vs Batch Size')
    ax.legend(loc='upper left', fontsize=8)
    ax.grid(True, which='both', alpha=0.3)
    ax.xaxis.set_major_formatter(ticker.FuncFormatter(lambda x, p: f'{int(x)}'))
    
    # ========== Panel (b): Throughput (Linear) ==========
    ax = axes[0, 1]
    throughput = heavy_df[heavy_df['Metric_Type'] == 'throughput']
    
    for system in throughput['System'].unique():
        system_data = throughput[throughput['System'] == system].sort_values('Batch_Size')
        ax.plot(
            system_data['Batch_Size'],
            system_data['Value'],
            marker=MARKERS.get(system, 'o'),
            color=COLORS.get(system, '#333333'),
            linestyle=LINE_STYLES.get(system, '-'),
            linewidth=2,
            markersize=6,
            label=system,
        )
    
    ax.set_xlabel('Batch Size')
    ax.set_ylabel('Throughput (TPS)')
    ax.set_title('(b) Throughput vs Batch Size')
    ax.legend(loc='best', fontsize=8)
    ax.set_ylim(bottom=0)
    
    # ========== Panel (c): Memory Usage ==========
    ax = axes[1, 0]
    memory = heavy_df[heavy_df['Metric_Type'] == 'peak_memory'].copy()
    memory['Value_MB'] = memory['Value'] / 1_000_000
    
    systems = memory['System'].unique()
    bar_width = 0.25
    x = np.arange(len(memory['Batch_Size'].unique()))
    
    for i, system in enumerate(systems):
        system_data = memory[memory['System'] == system].sort_values('Batch_Size')
        offset = (i - len(systems) / 2 + 0.5) * bar_width
        ax.bar(
            x + offset,
            system_data['Value_MB'],
            bar_width,
            color=COLORS.get(system, '#333333'),
            label=system,
            alpha=0.8,
        )
    
    ax.set_xlabel('Batch Size')
    ax.set_ylabel('Peak Memory (MB)')
    ax.set_title('(c) Memory Usage vs Batch Size')
    ax.set_xticks(x)
    ax.set_xticklabels(memory['Batch_Size'].unique())
    ax.legend(loc='upper left', fontsize=8)
    
    # ========== Panel (d): RPC Overhead (if available) ==========
    ax = axes[1, 1]
    
    if rpc_df is not None and len(rpc_df) > 0:
        e2e = rpc_df[rpc_df['Metric_Type'] == 'e2e_latency']
        internal = rpc_df[rpc_df['Metric_Type'] == 'internal_gen_time']
        serialization = rpc_df[rpc_df['Metric_Type'] == 'serialization_time']
        network = rpc_df[rpc_df['Metric_Type'] == 'network_roundtrip']
        
        batch_sizes = e2e['Batch_Size'].unique()
        x = np.arange(len(batch_sizes))
        bar_width = 0.6
        
        internal_vals = internal.sort_values('Batch_Size')['Value'].values
        serial_vals = serialization.sort_values('Batch_Size')['Value'].values
        network_vals = network.sort_values('Batch_Size')['Value'].values
        
        ax.bar(x, internal_vals, bar_width, label='Internal Compute', color='#1f77b4', alpha=0.9)
        ax.bar(x, serial_vals, bar_width, bottom=internal_vals, label='Serialization', color='#ff7f0e', alpha=0.9)
        ax.bar(x, network_vals, bar_width, bottom=internal_vals + serial_vals, label='Network RTT', color='#2ca02c', alpha=0.9)
        
        ax.set_xlabel('Batch Size')
        ax.set_ylabel('Latency (ms)')
        ax.set_title('(d) RPC Latency Breakdown')
        ax.set_xticks(x)
        ax.set_xticklabels(batch_sizes)
        ax.legend(loc='upper left', fontsize=8)
    else:
        # Fallback: show proof size instead
        proof_size = heavy_df[heavy_df['Metric_Type'] == 'proof_size'].copy()
        proof_size['Value_KB'] = proof_size['Value'] / 1000
        
        for system in proof_size['System'].unique():
            system_data = proof_size[proof_size['System'] == system].sort_values('Batch_Size')
            ax.plot(
                system_data['Batch_Size'],
                system_data['Value_KB'],
                marker=MARKERS.get(system, 'o'),
                color=COLORS.get(system, '#333333'),
                linestyle=LINE_STYLES.get(system, '-'),
                linewidth=2,
                markersize=6,
                label=system,
            )
        
        ax.set_xlabel('Batch Size')
        ax.set_ylabel('Proof Size (KB)')
        ax.set_title('(d) Proof Size vs Batch Size')
        ax.set_yscale('log')
        ax.legend(loc='upper left', fontsize=8)
    
    plt.tight_layout()
    
    # Save combined figure
    pdf_path = os.path.join(output_dir, 'heavy_benchmark_combined.pdf')
    png_path = os.path.join(output_dir, 'heavy_benchmark_combined.png')
    fig.savefig(pdf_path, format='pdf')
    fig.savefig(png_path, format='png')
    print(f"   ✅ Saved: {pdf_path}")
    print(f"   ✅ Saved: {png_path}")
    
    plt.close(fig)

# ============================================================================
# Main
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description='Generate publication-ready figures from benchmark CSV data.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument(
        '--heavy-csv',
        default='output/heavy_benchmark.csv',
        help='Path to heavy benchmark CSV (default: output/heavy_benchmark.csv)'
    )
    parser.add_argument(
        '--rpc-csv',
        default='output/rpc_benchmark.csv',
        help='Path to RPC benchmark CSV (default: output/rpc_benchmark.csv)'
    )
    parser.add_argument(
        '--output-dir',
        default='output',
        help='Output directory for figures (default: output)'
    )
    parser.add_argument(
        '--combined-only',
        action='store_true',
        help='Only generate the combined 4-panel figure'
    )
    
    args = parser.parse_args()
    
    print("╔══════════════════════════════════════════════════════════════════════════════╗")
    print("║            Heavy Benchmark Visualization                                     ║")
    print("║            Publication-Ready Figure Generation                               ║")
    print("╠══════════════════════════════════════════════════════════════════════════════╣")
    print(f"║  Heavy CSV:    {args.heavy_csv}")
    print(f"║  RPC CSV:      {args.rpc_csv}")
    print(f"║  Output Dir:   {args.output_dir}")
    print("╚══════════════════════════════════════════════════════════════════════════════╝\n")
    
    # Ensure output directory exists
    os.makedirs(args.output_dir, exist_ok=True)
    
    # Load data
    heavy_df = load_heavy_benchmark(args.heavy_csv)
    rpc_df = load_rpc_benchmark(args.rpc_csv)
    
    if heavy_df is None:
        print("❌ Cannot proceed without heavy benchmark data.")
        print("   Run: cargo run --release --bin bench_heavy")
        sys.exit(1)
    
    # Generate figures
    if args.combined_only:
        plot_combined_figure(heavy_df, rpc_df, args.output_dir)
    else:
        # Individual figures
        plot_prover_time(heavy_df, args.output_dir)
        plot_throughput(heavy_df, args.output_dir)
        plot_memory(heavy_df, args.output_dir)
        
        if rpc_df is not None:
            plot_rpc_overhead(rpc_df, args.output_dir)
        else:
            print("\n⚠️  Skipping RPC overhead plot (no data)")
            print("   Run: cargo run --release --bin bench_rpc")
        
        # Combined figure
        plot_combined_figure(heavy_df, rpc_df, args.output_dir)
    
    print("\n" + "=" * 70)
    print("✅ Figure generation complete!")
    print("=" * 70)
    print("\nGenerated files:")
    for f in sorted(Path(args.output_dir).glob('heavy_*.p*')):
        print(f"  - {f}")


if __name__ == '__main__':
    main()
