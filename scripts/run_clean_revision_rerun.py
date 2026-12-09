#!/usr/bin/env python3
"""Rerun, on a clean commit, the two revision captures that were measured from a patched working tree
(`runner-source.patch` over 95b53d7): the public-GKR fixtures (20261204T173502Z-fgcs-closure/gkr/fips202)
and the standalone FRI Q sweep (20261204T165635Z-fri-q-sweep).

usage: run_clean_revision_rerun.py OUTDIR [--runs 10]

GKR: one warm-up pair and then `runs` fresh `bridge_relation_full --depths D` processes per depth, D6/D8
alternating, order reversed on even blocks (as the original). FRI: one `research_fri_q_sweep 10` process
(its own warm-up and ordering). Both pinned to CPU 11, RAYON_NUM_THREADS=1, systemd-run scope without swap.
"""
import csv, hashlib, json, os, re, statistics, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REL = ROOT / 'target/release'


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, cwd=ROOT, **kw).stdout


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def scoped(cmd, mem='6G'):
    return ['systemd-run', '--user', '--scope', '-q', '-p', f'MemoryMax={mem}', '-p', 'MemorySwapMax=0', '--',
            'taskset', '-c', '11', 'env', 'RAYON_NUM_THREADS=1', '/usr/bin/time', '-v', *cmd]


def stat(xs):
    return {'n': len(xs), 'median': statistics.median(xs), 'sample_sd': statistics.stdev(xs) if len(xs) > 1 else None,
            'min': min(xs), 'max': max(xs)}


def main():
    out = Path(sys.argv[1]).resolve()
    runs = int(sys.argv[sys.argv.index('--runs') + 1]) if '--runs' in sys.argv else 10
    env = {k: v for k, v in os.environ.items() if k != 'TMPDIR'}
    sh('cargo', 'build', '--release', '--offline', '--locked', '-p', 'evm-relation-bench', '--bin', 'bridge_relation_full', env=env)
    sh('cargo', 'build', '--release', '--offline', '--locked', '-p', 'devirgo', '--example', 'research_fri_q_sweep', env=env)
    dirty = sh('git', 'status', '--porcelain', '--', 'crates', 'src', 'Cargo.toml', 'Cargo.lock', 'scripts/run_clean_revision_rerun.py')
    if dirty.strip():
        sys.exit(f'refusing to measure with uncommitted code changes:\n{dirty}')
    out.mkdir(parents=True, exist_ok=False)
    gkr_bin, fri_bin = REL / 'bridge_relation_full', REL / 'examples/research_fri_q_sweep'
    machine = {'commit': sh('git', 'rev-parse', 'HEAD').strip(), 'clean_tree': True,
               'cpu_model': re.search(r'Model name:\s*(.+)', sh('lscpu')).group(1).strip(), 'pinned_cpu': 11,
               'rayon_num_threads': 1, 'rustc': sh('rustc', '-V').strip(),
               'bridge_relation_full_sha256': sha256(gkr_bin), 'research_fri_q_sweep_sha256': sha256(fri_bin)}
    (out / 'machine.json').write_text(json.dumps(machine, indent=2) + '\n')

    gkr = out / 'gkr'
    gkr.mkdir()
    rows, failures = [], []
    for block in range(runs + 1):
        order = (6, 8) if block % 2 == 0 else (8, 6)
        for depth in order:
            tag = 'warmup' if block == 0 else f'r{block:02d}'
            d = gkr / f'{tag}-d{depth}'
            p = subprocess.run(scoped([str(gkr_bin), '--depths', str(depth), '--seed', '42', '--out', str(d)]),
                               capture_output=True, text=True, cwd=ROOT)
            (gkr / f'{tag}-d{depth}.stderr').write_text(p.stderr)
            rss = re.search(r'Maximum resident set size \(kbytes\): (\d+)', p.stderr)
            summary = d / 'summary.csv'
            if p.returncode or not summary.exists():
                failures.append({'run': tag, 'depth': depth, 'exit': p.returncode})
                continue
            for r in csv.DictReader(summary.open()):
                r.update({'run': tag, 'warmup': block == 0, 'time_v_max_rss_kib': int(rss.group(1)) if rss else None})
                rows.append(r)
            for big in d.rglob('*'):
                if big.is_file() and big.stat().st_size > 2_000_000:
                    big.unlink()  # proof envelopes; their hashes stay in metrics.json / summary.csv
            print(tag, depth, [rows[-1].get(k) for k in ('gkr_prove_ms', 'statement_hash_check_ms', 'gkr_public_verify_ms')], flush=True)
    with (gkr / 'samples.csv').open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    gkr_stats = {}
    for depth in (6, 8):
        timed = [r for r in rows if not r['warmup'] and int(r['depth']) == depth]
        gkr_stats[depth] = {k: stat([float(r[k]) for r in timed]) for k in
                            ('gkr_prove_ms', 'statement_hash_check_ms', 'gkr_public_verify_ms', 'build_time_ms',
                             'proof_bundle_bincode_bytes', 'time_v_max_rss_kib')}
        gkr_stats[depth]['all_verified'] = all(r['gkr_public_verify_ok'].lower() == 'true' and r['statement_hash_check_ok'].lower() == 'true' for r in timed)

    fri = out / 'fri'
    fri.mkdir()
    p = subprocess.run(scoped([str(fri_bin), '10']), capture_output=True, text=True, cwd=fri)
    (fri / 'stdout.csv').write_text(p.stdout)
    (fri / 'stderr.log').write_text(p.stderr)
    if p.returncode:
        failures.append({'run': 'fri', 'exit': p.returncode})
    else:
        (fri / 'summary.txt').write_text(sh('python3', '-B', 'scripts/summarize_research_fri_sweep.py', str(fri / 'stdout.csv')))

    (out / 'summary.json').write_text(json.dumps({'machine': machine, 'gkr': gkr_stats, 'failures': failures}, indent=2) + '\n')
    files = sorted(q for q in out.rglob('*') if q.is_file() and q.name != 'SHA256SUMS')
    (out / 'SHA256SUMS').write_text(''.join(f'{sha256(q)}  {q.relative_to(out)}\n' for q in files))
    print(json.dumps(gkr_stats, indent=1))
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
