#!/usr/bin/env python3
"""
Publication-Ready Benchmark Comparison Plot
Generates Figure for Q1 Journal (IEEE TIFS, USENIX Security, etc.)

Requirements:
    pip install matplotlib seaborn numpy
"""

import matplotlib.pyplot as plt
import matplotlib.font_manager as fm
import seaborn as sns
import numpy as np

# Set publication-quality style
plt.rcParams['font.family'] = 'serif'
plt.rcParams['font.serif'] = ['Times New Roman', 'DejaVu Serif', 'Liberation Serif']
plt.rcParams['font.size'] = 12
plt.rcParams['axes.labelsize'] = 14
plt.rcParams['axes.titlesize'] = 14
plt.rcParams['xtick.labelsize'] = 12
plt.rcParams['ytick.labelsize'] = 12
plt.rcParams['legend.fontsize'] = 11
plt.rcParams['figure.titlesize'] = 16
plt.rcParams['pdf.fonttype'] = 42  # TrueType fonts for editability
plt.rcParams['ps.fonttype'] = 42

# Data (hardcoded from benchmark results)
systems = ['LatticeBridge\n(Ours)', 'Groth16\n(Baseline)', 'Plonky2\n(Baseline)']
prover_times = [51.62, 1536.00, 306.00]  # ms
proof_sizes = [6.6, 0.128, 35.7]  # KB
verification_times = [0.50, 1.50, 8.12]  # ms

# Color scheme: Highlight LatticeBridge, neutral for baselines
colors = ['#2E86AB', '#767676', '#A9A9A9']  # Deep Blue (ours), Dark Grey, Light Grey

# Create figure with 3 subplots
fig, axes = plt.subplots(1, 3, figsize=(15, 5))
fig.suptitle('Performance Comparison: LatticeBridge vs. State-of-the-Art ZK Systems\n(64 Signature Batch)', 
             fontsize=16, fontweight='bold', y=1.02)

# Subplot 1: Prover Time
ax1 = axes[0]
bars1 = ax1.bar(systems, prover_times, color=colors, edgecolor='black', linewidth=1.2, alpha=0.9)
ax1.set_ylabel('Prover Time (ms)', fontweight='bold')
ax1.set_title('(a) Prover Time\n(Lower is Better)', fontsize=14)
ax1.grid(axis='y', alpha=0.3, linestyle='--', linewidth=0.5)
ax1.set_axisbelow(True)

# Add value labels and speedup annotations
for i, (bar, time) in enumerate(zip(bars1, prover_times)):
    height = bar.get_height()
    ax1.text(bar.get_x() + bar.get_width()/2., height + 50,
             f'{time:.1f} ms',
             ha='center', va='bottom', fontsize=11, fontweight='bold')
    
    # Add speedup annotation relative to LatticeBridge
    if i > 0:
        speedup = prover_times[i] / prover_times[0]
        ax1.text(bar.get_x() + bar.get_width()/2., height/2,
                 f'{speedup:.1f}× slower',
                 ha='center', va='center', fontsize=10, 
                 color='white', fontweight='bold',
                 bbox=dict(boxstyle='round,pad=0.3', facecolor='red', alpha=0.7, edgecolor='darkred'))

ax1.set_ylim(0, max(prover_times) * 1.15)

# Subplot 2: Proof Size (Logarithmic Scale)
ax2 = axes[1]
bars2 = ax2.bar(systems, proof_sizes, color=colors, edgecolor='black', linewidth=1.2, alpha=0.9)
ax2.set_ylabel('Proof Size (KB)', fontweight='bold')
ax2.set_yscale('log')
ax2.set_title('(b) Proof Size\n(Lower is Better)', fontsize=14)
ax2.grid(axis='y', alpha=0.3, linestyle='--', linewidth=0.5, which='both')
ax2.set_axisbelow(True)

# Add value labels with proper units
for i, (bar, size) in enumerate(zip(bars2, proof_sizes)):
    height = bar.get_height()
    if size < 1:
        label = f'{size*1024:.0f} B'  # Convert to Bytes for small sizes
    else:
        label = f'{size:.1f} KB'
    
    # Position label above bar (in log space)
    label_y = height * 1.5
    ax2.text(bar.get_x() + bar.get_width()/2., label_y,
             label,
             ha='center', va='bottom', fontsize=11, fontweight='bold')

# Add reference lines
ax2.axhline(y=1, color='gray', linestyle=':', linewidth=1, alpha=0.5)
ax2.text(0.02, 1.2, '1 KB', fontsize=9, color='gray', style='italic')

ax2.set_ylim(0.08, max(proof_sizes) * 2)

# Subplot 3: Verification Time
ax3 = axes[2]
bars3 = ax3.bar(systems, verification_times, color=colors, edgecolor='black', linewidth=1.2, alpha=0.9)
ax3.set_ylabel('Verification Time (ms)', fontweight='bold')
ax3.set_title('(c) Verification Time\n(Lower is Better)', fontsize=14)
ax3.grid(axis='y', alpha=0.3, linestyle='--', linewidth=0.5)
ax3.set_axisbelow(True)

# Add value labels
for i, (bar, time) in enumerate(zip(bars3, verification_times)):
    height = bar.get_height()
    ax3.text(bar.get_x() + bar.get_width()/2., height + 0.3,
             f'{time:.2f} ms',
             ha='center', va='bottom', fontsize=11, fontweight='bold')

ax3.set_ylim(0, max(verification_times) * 1.2)

# Adjust layout to prevent overlap
plt.tight_layout(rect=[0, 0, 1, 0.98])

# Add footer note
fig.text(0.5, 0.01, 
         'Note: Groth16 lacks post-quantum security. All systems tested with Poseidon hash verification circuit.',
         ha='center', fontsize=9, style='italic', color='gray')

# Save as high-resolution PDF (vector graphics)
output_path = 'output/baselines_comparison.pdf'
plt.savefig(output_path, format='pdf', dpi=300, bbox_inches='tight', 
            metadata={'Creator': 'LatticeBridge Benchmark Suite', 'Author': 'LatticeBridge Team'})
print(f'✅ Figure saved to: {output_path}')

# Also save as PNG for quick preview
output_path_png = 'output/baselines_comparison.png'
plt.savefig(output_path_png, format='png', dpi=300, bbox_inches='tight')
print(f'✅ Preview saved to: {output_path_png}')

# Display plot (optional, comment out for headless environments)
# plt.show()

print('\n📊 Benchmark Comparison Figure Generated Successfully!')
print('   - PDF (vector): output/baselines_comparison.pdf')
print('   - PNG (raster): output/baselines_comparison.png')
print('\n📌 Key Highlights:')
print(f'   • LatticeBridge is {prover_times[1]/prover_times[0]:.1f}× faster than Groth16 (prover)')
print(f'   • LatticeBridge is {prover_times[2]/prover_times[0]:.1f}× faster than Plonky2 (prover)')
print(f'   • Proof size: {proof_sizes[2]/proof_sizes[0]:.1f}× smaller than Plonky2')
print(f'   • Post-Quantum secure (unlike Groth16)')
