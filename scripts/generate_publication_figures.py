#!/usr/bin/env python3
"""Regenerate all LatticeGuard publication figures from CSV inputs.

This wrapper intentionally delegates to the four standalone plotting scripts used by
the paper artifact:
  - scripts/plot_backend_stress.py
  - scripts/plot_admission_dos.py
  - scripts/plot_capacity_sweep.py
  - scripts/plot_verifier_latency.py
"""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = [
    "scripts/plot_backend_stress.py",
    "scripts/plot_admission_dos.py",
    "scripts/plot_capacity_sweep.py",
    "scripts/plot_verifier_latency.py",
]

def main():
    for script in SCRIPTS:
        print(f"==> {script}")
        subprocess.run([sys.executable, script], cwd=ROOT, check=True)

if __name__ == "__main__":
    main()
