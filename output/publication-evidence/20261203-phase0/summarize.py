#!/usr/bin/env python3
"""Reconstruct a Phase 0 summary from complete pinned traces, without running any prover."""
import argparse
import json, re, statistics as st
from pathlib import Path

ARCHIVE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--runs', type=Path, default=ARCHIVE / 'runs')
parser.add_argument('--output', type=Path, required=True, help='new summary file; never overwrite archived evidence')
args = parser.parse_args()


def structure_counts(row):
    """The timing instrument originally counted allocated blocks, not permutations."""
    if 'keccak_input_blocks_allocated' in row:
        return row
    reference = json.loads((ARCHIVE / 'runs_structure' / f"head_d{row['depth']}.json").read_text())
    counters = ('keccak_input_blocks_allocated', 'keccak_blocks_absorbed', 'keccak_permutations_in_circuit')
    def shape(record):
        return {k: v for k, v in record.items() if k not in (*counters, 'build_ms')}
    if shape(row) != shape(reference) or row[counters[2]] != reference[counters[0]]:
        raise ValueError('structural recheck does not match archived probe; cannot correct counts')
    return {**row, **{k: reference[k] for k in counters}, 'correction_2026_12_03':
            'keccak_permutations_in_circuit was 2 = input blocks allocated (2176/1088); circuit absorbs 1 block and runs one 24-round gadget (219 = 3 + 24x9 layers). See runs_structure/.'}

METRICS = ["prove_ms", "bundle_check_ms", "gkr_verify_ms", "eval_ms", "bundle_new_ms"]
cells, structure, rss, failures = {}, {}, {}, []

traces = sorted(args.runs.glob('*.jsonl'))
expected = {f'{rev}_d{d}_r{r}' for rev in ('head-95b53d7', 'fc09bc3', '9628255')
            for d in (6, 8) for r in (1, 2, 3)}
if {f.stem for f in traces} != expected:
    parser.error('expected all 18 per-process traces, including the three failed D8 runs')
for f in traces:
    commit, depth, rnd = re.match(r"(.+)_d(\d)_r(\d)", f.stem).groups()
    key = f"{commit}/d{depth}"
    err = f.with_suffix(".stderr").read_text(errors="replace")
    m = re.search(r"Maximum resident set size \(kbytes\): (\d+)", err)
    if m:
        rss.setdefault(key, []).append(int(m.group(1)) / 1024)
    lines = [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
    iterations = [l for l in lines if l['kind'] == 'iter']
    if (commit, depth) == ('9628255', '8'):
        if iterations or not re.search(r'Exit status: 101\s*$', err):
            raise ValueError(f'{f}: expected archived pre-fix D8 rejection')
        failures.append({"cell": key, "round": int(rnd), "stderr_tail": err.strip().splitlines()[-3:]})
    elif (len([l for l in lines if l['kind'] == 'structure']) != 1
          or [(l['iter'], l['warmup']) for l in iterations] != [(i, i == 0) for i in range(11)]
          or any(l['depth'] != int(depth) for l in lines)
          or not re.search(r'Exit status: 0\s*$', err)):
        raise ValueError(f'{f}: missing or inconsistent iteration series')
    for l in lines:
        if l["kind"] == "structure":
            l = structure_counts(l)
            structure[key] = {k: v for k, v in l.items() if k != "layer_gates"}
            structure[key]["layer_gates_first4"] = l["layer_gates"][:4]
            continue
        c = cells.setdefault(key, {"timed": {m: [] for m in METRICS}, "warmup": {m: [] for m in METRICS}, "verify": set(), "bytes": set()})
        bucket = c["warmup" if l["warmup"] else "timed"]
        for m in METRICS:
            bucket[m].append(l[m])
        c["verify"].add(l["gkr_verify_err"] or "ok")
        c["bytes"].add((l["proof_json_pretty_bytes"], l["proof_bincode_bytes"]))

def stats(xs):
    return {"n": len(xs), "median": round(st.median(xs), 3), "stdev": round(st.stdev(xs), 3) if len(xs) > 1 else None,
            "min": round(min(xs), 3), "max": round(max(xs), 3)} if xs else None

summary = {
    "cells": {k: {"timed": {m: stats(v["timed"][m]) for m in METRICS},
                  "warmup_first_iter": {m: stats(v["warmup"][m]) for m in METRICS},
                  "gkr_verifier_result": sorted(v["verify"]),
                  "proof_bytes_json_pretty_bincode": sorted(v["bytes"]),
                  "peak_rss_mib": stats(rss.get(k, []))} for k, v in sorted(cells.items())},
    "structure": structure,
    "failures": failures,
}
with args.output.open('x') as output:
    json.dump(summary, output, indent=2)
print(f"{'cell':22} {'prove med':>10} {'sd':>7} {'check med':>10} {'sd':>6} {'warm prove':>11} {'rss MiB':>8}")
for k, v in summary["cells"].items():
    p, b, w = v["timed"]["prove_ms"], v["timed"]["bundle_check_ms"], v["warmup_first_iter"]["prove_ms"]
    print(f"{k:22} {p['median']:10.1f} {p['stdev']:7.1f} {b['median']:10.1f} {b['stdev']:6.1f} {w['median']:11.1f} {v['peak_rss_mib']['median']:8.0f}")
for f in failures:
    print("FAIL", f)
