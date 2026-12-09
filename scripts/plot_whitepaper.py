#!/usr/bin/env python3
"""
White Paper Figure Generator for LatticeBridge
Generates all publication-quality figures cited in WHITE_PAPER.md

Usage:
    python scripts/plot_whitepaper.py
    
Outputs:
    - figures/fig1_scalability.pdf
    - figures/fig2_comparison.pdf  
    - figures/fig3_crypto_primitives.pdf
    - figures/fig4_circuit_scaling.pdf
"""

import argparse
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import pandas as pd
import numpy as np

# Publication style
plt.style.use('seaborn-v0_8-paper')
plt.rcParams.update({
    'font.family': 'serif',
    'font.serif': ['Times New Roman', 'DejaVu Serif'],
    'font.size': 10,
    'axes.labelsize': 11,
    'axes.titlesize': 12,
    'xtick.labelsize': 9,
    'ytick.labelsize': 9,
    'legend.fontsize': 9,
    'figure.dpi': 300,
    'savefig.dpi': 300,
    'savefig.bbox': 'tight',
    'savefig.format': 'pdf',
    'pdf.fonttype': 42,  # TrueType fonts
})

COLORS = {
    'LatticeBridge': '#2E86AB',
    'Groth16': '#E76F51',
    'Plonky2': '#F4A261',
    'STARK': '#264653',
}


def figure1_scalability():
    """Figure 1: Batch Size Scalability"""
    print("📊 Generating Figure 1: Batch Size Scalability...")
    
    # Data from bench_unified
    batch_sizes = [8, 16, 32, 64]
    prover_times = [2.44, 3.47, 4.87, 6.76]
    proof_sizes = [6.2, 7.5, 8.8, 10.3]  # KB
    throughputs = [3276, 4608, 6565, 9464]
    
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(12, 3.5))
    
    # (a) Prover Time vs Batch Size
    ax1.plot(batch_sizes, prover_times, 'o-', color=COLORS['LatticeBridge'], 
             linewidth=2, markersize=8, label='LatticeBridge')
    ax1.set_xlabel('Batch Size (signatures)')
    ax1.set_ylabel('Prover Time (ms)')
    ax1.set_title('(a) Prover Scalability')
    ax1.grid(True, alpha=0.3)
    ax1.set_xticks(batch_sizes)
    
    # Add sublinear annotation
    ax1.annotate('Sublinear growth', xy=(48, 5.5), fontsize=8, color='gray',
                ha='center', style='italic')
    
    # (b) Proof Size vs Batch Size
    ax2.plot(batch_sizes, proof_sizes, 's-', color=COLORS['LatticeBridge'],
             linewidth=2, markersize=8, label='LatticeBridge')
    ax2.set_xlabel('Batch Size (signatures)')
    ax2.set_ylabel('Proof Size (KB)')
    ax2.set_title('(b) Proof Size Growth')
    ax2.grid(True, alpha=0.3)
    ax2.set_xticks(batch_sizes)
    ax2.axhline(y=10.5, color='red', linestyle='--', alpha=0.5, linewidth=1)
    ax2.text(48, 11, 'Target: <12 KB', fontsize=8, color='red', ha='center')
    
    # (c) Throughput vs Batch Size
    ax3.plot(batch_sizes, throughputs, '^-', color=COLORS['LatticeBridge'],
             linewidth=2, markersize=8, label='LatticeBridge')
    ax3.set_xlabel('Batch Size (signatures)')
    ax3.set_ylabel('Throughput (TPS)')
    ax3.set_title('(c) Throughput Scaling')
    ax3.grid(True, alpha=0.3)
    ax3.set_xticks(batch_sizes)
    ax3.axhline(y=1000, color='green', linestyle='--', alpha=0.5, linewidth=1)
    ax3.text(48, 1300, '1K TPS', fontsize=8, color='green', ha='center')
    
    plt.tight_layout()
    
    output_dir = Path('figures')
    output_dir.mkdir(exist_ok=True)
    fig.savefig(output_dir / 'fig1_scalability.pdf')
    fig.savefig(output_dir / 'fig1_scalability.png')
    print(f"✅ Saved: {output_dir}/fig1_scalability.pdf")


def figure2_comparison():
    """Figure 2: System Comparison (Batch=64)"""
    print("📊 Generating Figure 2: System Comparison...")
    
    systems = ['LatticeBridge', 'Groth16', 'Plonky2', 'STARK']
    prover_times = [6.76, 1500, 300, 15000]  # ms
    proof_sizes = [10.3, 0.128, 35.7, 200]  # KB
    verifier_times = [8.3, 1.5, 8.1, 8.0]  # ms
    pq_secure = [True, False, True, True]
    
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(12, 3.5))
    colors = [COLORS.get(s, '#666666') for s in systems]
    
    # (a) Prover Time (log scale)
    ax1.bar(range(len(systems)), prover_times, color=colors, alpha=0.8)
    ax1.set_yscale('log')
    ax1.set_ylabel('Prover Time (ms, log scale)')
    ax1.set_title('(a) Prover Performance')
    ax1.set_xticks(range(len(systems)))
    ax1.set_xticklabels(systems, rotation=15, ha='right')
    ax1.grid(True, alpha=0.3, axis='y')
    
    # Add speedup annotations
    for i, (sys, time) in enumerate(zip(systems, prover_times)):
        if sys != 'LatticeBridge':
            speedup = time / prover_times[0]
            ax1.text(i, time * 1.2, f'{speedup:.0f}× slower', 
                    ha='center', fontsize=7, color='red')
    
    # (b) Proof Size (log scale)
    ax2.bar(range(len(systems)), proof_sizes, color=colors, alpha=0.8)
    ax2.set_yscale('log')
    ax2.set_ylabel('Proof Size (KB, log scale)')
    ax2.set_title('(b) Proof Compactness')
    ax2.set_xticks(range(len(systems)))
    ax2.set_xticklabels(systems, rotation=15, ha='right')
    ax2.grid(True, alpha=0.3, axis='y')
    
    # (c) Verification Time
    ax3.bar(range(len(systems)), verifier_times, color=colors, alpha=0.8)
    ax3.set_ylabel('Verifier Time (ms)')
    ax3.set_title('(c) Verification Speed')
    ax3.set_xticks(range(len(systems)))
    ax3.set_xticklabels(systems, rotation=15, ha='right')
    ax3.grid(True, alpha=0.3, axis='y')
    
    # Add PQ security badges
    for i, pq in enumerate(pq_secure):
        badge = '🔒 PQ' if pq else '⚠️ Classical'
        color = 'green' if pq else 'red'
        ax3.text(i, verifier_times[i] * 1.15, badge, ha='center', 
                fontsize=7, color=color, weight='bold')
    
    plt.tight_layout()
    
    output_dir = Path('figures')
    output_dir.mkdir(exist_ok=True)
    fig.savefig(output_dir / 'fig2_comparison.pdf')
    fig.savefig(output_dir / 'fig2_comparison.png')
    print(f"✅ Saved: {output_dir}/fig2_comparison.pdf")


def figure3_crypto_primitives():
    """Figure 3: Cryptographic Primitive Benchmarks"""
    print("📊 Generating Figure 3: Cryptographic Primitives...")
    
    # Data from bench_crypto
    primitives = ['Dilithium-2', 'Dilithium-3', 'Dilithium-5', 
                  'ECDSA-256k1', 'ECDSA-P256', 'Merkle-d20']
    prover_times = [56.58, 108.75, 89.60, 20.58, 20.59, 66.53]
    proof_sizes = [73.36, 219.50, 177.20, 66.31, 66.31, 159.44]
    pq_secure = [True, True, True, False, False, True]
    
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4))
    
    # Color by PQ security
    colors_list = ['#2E86AB' if pq else '#E76F51' for pq in pq_secure]
    
    # (a) Prover Time
    ax1.barh(range(len(primitives)), prover_times, color=colors_list, alpha=0.8)
    ax1.set_xlabel('Prover Time (ms)')
    ax1.set_title('(a) Prover Performance by Primitive')
    ax1.set_yticks(range(len(primitives)))
    ax1.set_yticklabels(primitives)
    ax1.grid(True, alpha=0.3, axis='x')
    ax1.invert_yaxis()
    
    # (b) Proof Size
    ax2.barh(range(len(primitives)), proof_sizes, color=colors_list, alpha=0.8)
    ax2.set_xlabel('Proof Size (KB)')
    ax2.set_title('(b) Proof Size by Primitive')
    ax2.set_yticks(range(len(primitives)))
    ax2.set_yticklabels([])  # Hide labels on right plot
    ax2.grid(True, alpha=0.3, axis='x')
    ax2.invert_yaxis()
    
    # Legend
    pq_patch = mpatches.Patch(color='#2E86AB', label='Post-Quantum')
    classical_patch = mpatches.Patch(color='#E76F51', label='Classical')
    ax1.legend(handles=[pq_patch, classical_patch], loc='lower right')
    
    plt.tight_layout()
    
    output_dir = Path('figures')
    output_dir.mkdir(exist_ok=True)
    fig.savefig(output_dir / 'fig3_crypto_primitives.pdf')
    fig.savefig(output_dir / 'fig3_crypto_primitives.png')
    print(f"✅ Saved: {output_dir}/fig3_crypto_primitives.pdf")


def figure4_circuit_scaling():
    """Figure 4: Circuit Complexity Scaling"""
    print("📊 Generating Figure 4: Circuit Complexity Scaling...")
    
    # Data from blockchain simulation with varying gates
    gate_counts = [10_000, 50_000, 100_000]
    prover_times = [21.7, 49.5, 117.6]
    verifier_times = [8.3, 8.3, 10.7]
    proof_sizes = [13.8, 17.6, 19.6]
    
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4))
    
    # (a) Time Scaling
    ax1.plot(gate_counts, prover_times, 'o-', color=COLORS['LatticeBridge'],
             linewidth=2, markersize=8, label='Prover')
    ax1.plot(gate_counts, verifier_times, 's-', color=COLORS['STARK'],
             linewidth=2, markersize=8, label='Verifier')
    ax1.set_xlabel('Circuit Size (gates)')
    ax1.set_ylabel('Time (ms)')
    ax1.set_title('(a) Prover/Verifier Time vs Circuit Size')
    ax1.legend()
    ax1.grid(True, alpha=0.3)
    ax1.set_xscale('log')
    
    # Add O(n) reference line
    reference_x = np.array(gate_counts)
    reference_y = (reference_x / gate_counts[0]) * prover_times[0]
    ax1.plot(reference_x, reference_y, '--', color='gray', alpha=0.5, 
             label='O(n) reference')
    
    # (b) Proof Size Scaling
    ax2.plot(gate_counts, proof_sizes, '^-', color=COLORS['LatticeBridge'],
             linewidth=2, markersize=8)
    ax2.set_xlabel('Circuit Size (gates)')
    ax2.set_ylabel('Proof Size (KB)')
    ax2.set_title('(b) Proof Size vs Circuit Size')
    ax2.grid(True, alpha=0.3)
    ax2.set_xscale('log')
    
    # Add sublinear annotation
    ax2.text(30000, 18, 'Sublinear growth\n(FRI compression)', 
            fontsize=8, color='green', ha='center', style='italic',
            bbox=dict(boxstyle='round', facecolor='white', alpha=0.8))
    
    plt.tight_layout()
    
    output_dir = Path('figures')
    output_dir.mkdir(exist_ok=True)
    fig.savefig(output_dir / 'fig4_circuit_scaling.pdf')
    fig.savefig(output_dir / 'fig4_circuit_scaling.png')
    print(f"✅ Saved: {output_dir}/fig4_circuit_scaling.pdf")


def figure5_throughput_comparison():
    """Figure 5: Throughput Comparison Across Systems"""
    print("📊 Generating Figure 5: Throughput Comparison...")
    
    systems = ['LatticeBridge\n(N=64)', 'Groth16\n(N=64)', 
               'Plonky2\n(N=64)', 'STARK\n(N=64)']
    throughputs = [9464, 42, 209, 64]
    
    fig, ax = plt.subplots(figsize=(8, 5))
    
    colors = [COLORS.get(s.split('\n')[0], '#666666') for s in systems]
    bars = ax.bar(range(len(systems)), throughputs, color=colors, alpha=0.8)
    
    ax.set_ylabel('Throughput (TPS)')
    ax.set_title('Throughput Comparison (Batch=64 signatures)')
    ax.set_xticks(range(len(systems)))
    ax.set_xticklabels(systems)
    ax.grid(True, alpha=0.3, axis='y')
    ax.set_yscale('log')
    
    # Add value labels on top of bars
    for i, (bar, tps) in enumerate(zip(bars, throughputs)):
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height * 1.15,
                f'{tps:,} TPS',
                ha='center', va='bottom', fontsize=9, weight='bold')
    
    # Add speedup annotations
    for i, tps in enumerate(throughputs[1:], 1):
        speedup = throughputs[0] / tps
        ax.text(i, tps * 0.5, f'{speedup:.0f}× faster', 
               ha='center', fontsize=8, color='red', weight='bold')
    
    plt.tight_layout()
    
    output_dir = Path('figures')
    output_dir.mkdir(exist_ok=True)
    fig.savefig(output_dir / 'fig5_throughput.pdf')
    fig.savefig(output_dir / 'fig5_throughput.png')
    print(f"✅ Saved: {output_dir}/fig5_throughput.pdf")


def main():
    parser = argparse.ArgumentParser(description='Generate white paper figures')
    parser.add_argument('--all', action='store_true', help='Generate all figures')
    parser.add_argument('--fig1', action='store_true', help='Generate Figure 1')
    parser.add_argument('--fig2', action='store_true', help='Generate Figure 2')
    parser.add_argument('--fig3', action='store_true', help='Generate Figure 3')
    parser.add_argument('--fig4', action='store_true', help='Generate Figure 4')
    parser.add_argument('--fig5', action='store_true', help='Generate Figure 5')
    
    args = parser.parse_args()
    
    # If no specific figure requested, generate all
    if not any([args.fig1, args.fig2, args.fig3, args.fig4, args.fig5]):
        args.all = True
    
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║       LatticeBridge White Paper Figure Generator            ║")
    print("╚══════════════════════════════════════════════════════════════╝")
    print()
    
    if args.all or args.fig1:
        figure1_scalability()
    
    if args.all or args.fig2:
        figure2_comparison()
    
    if args.all or args.fig3:
        figure3_crypto_primitives()
    
    if args.all or args.fig4:
        figure4_circuit_scaling()
    
    if args.all or args.fig5:
        figure5_throughput_comparison()
    
    print()
    print("✅ All figures generated successfully!")
    print("📁 Output directory: figures/")
    print()
    print("Generated files:")
    print("  • fig1_scalability.pdf - Batch size scaling analysis")
    print("  • fig2_comparison.pdf - System comparison (vs Groth16, STARK, Plonky2)")
    print("  • fig3_crypto_primitives.pdf - Signature scheme benchmarks")
    print("  • fig4_circuit_scaling.pdf - Circuit complexity scaling")
    print("  • fig5_throughput.pdf - Throughput comparison")


if __name__ == '__main__':
    main()
