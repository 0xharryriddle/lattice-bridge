#!/usr/bin/env python3
"""Strict Layer-2 fold at a large batch: one warm-up plus N fresh processes of
`strict_fold_scaling --circuit C --batch B --reps 1` (each process also runs its own untimed warm-up).

usage: run_fold_batch_evidence.py OUTDIR [--circuit chain:1] [--batch 64] [--runs 10] [--mem-max 4G]
Pinned to logical CPU 11, RAYON_NUM_THREADS=1, systemd-run scope without swap. Writes samples.jsonl,
summary.json, SHA256SUMS.
"""
import hashlib, json, os, re, statistics, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / 'target/release/examples/strict_fold_scaling'


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, cwd=ROOT, **kw).stdout


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main():
    argv = sys.argv[1:]
    arg = lambda name, default: argv[argv.index(name) + 1] if name in argv else default
    out = Path(argv[0]).resolve()
    circuit, batch, runs, mem = arg('--circuit', 'chain:1'), int(arg('--batch', 64)), int(arg('--runs', 10)), arg('--mem-max', '4G')
    sh('cargo', 'build', '--release', '--offline', '--locked', '-p', 'folding', '--example', 'strict_fold_scaling',
       env={k: v for k, v in os.environ.items() if k != 'TMPDIR'})
    dirty = sh('git', 'status', '--porcelain', '--', 'crates', 'src', 'Cargo.toml', 'Cargo.lock', 'scripts/run_fold_batch_evidence.py')
    if dirty.strip():
        sys.exit(f'refusing to measure with uncommitted code changes:\n{dirty}')
    out.mkdir(parents=True, exist_ok=False)
    lscpu = sh('lscpu')
    env = {'commit': sh('git', 'rev-parse', 'HEAD').strip(), 'cpu_model': re.search(r'Model name:\s*(.+)', lscpu).group(1).strip(),
           'logical_cpus': os.cpu_count(), 'ram_total_mib': int(re.search(r'MemTotal:\s*(\d+)', Path('/proc/meminfo').read_text()).group(1)) // 1024,
           'pinned_cpu': 11, 'rayon_num_threads': 1, 'memory_max': mem, 'rustc': sh('rustc', '-V').strip(),
           'binary_sha256': sha256(BIN), 'circuit': circuit, 'batch': batch}
    (out / 'machine.json').write_text(json.dumps(env, indent=2) + '\n')
    rows = []
    with (out / 'samples.jsonl').open('w') as log:
        for i in range(runs + 1):
            tag = 'warmup' if i == 0 else f'r{i:02d}'
            p = subprocess.run(['systemd-run', '--user', '--scope', '-q', '-p', f'MemoryMax={mem}', '-p', 'MemorySwapMax=0', '--',
                                'taskset', '-c', '11', 'env', 'RAYON_NUM_THREADS=1', '/usr/bin/time', '-v', str(BIN),
                                '--circuit', circuit, '--batch', str(batch), '--reps', '1'], capture_output=True, text=True, cwd=ROOT)
            line = next((l for l in p.stdout.splitlines() if l.startswith('{')), None)
            res = json.loads(line) if line else {}
            rss = re.search(r'Maximum resident set size \(kbytes\): (\d+)', p.stderr)
            row = {'run': tag, 'warmup': i == 0, 'exit': p.returncode, 'accepted': p.returncode == 0 and bool(res),
                   'produce_ms': (res.get('l2_produce_ms') or [None])[0], 'verify_ms': (res.get('l2_verify_ms') or [None])[0],
                   'l2_frame_bytes': res.get('l2_frame_bytes'), 'l1_frame_bytes': res.get('l1_frame_bytes'),
                   'width_columns': res.get('width_columns'), 'time_v_max_rss_kib': int(rss.group(1)) if rss else None,
                   'raw': res, 'stderr_tail': p.stderr[-1500:] if p.returncode else None}
            rows.append(row)
            log.write(json.dumps(row) + '\n'); log.flush()
            print(tag, row['produce_ms'], row['verify_ms'], row['time_v_max_rss_kib'], 'ok' if row['accepted'] else 'FAILED', flush=True)
    timed = [r for r in rows if not r['warmup'] and r['accepted']]
    stat = lambda k: {'median': statistics.median(r[k] for r in timed), 'stdev': statistics.stdev(r[k] for r in timed)} if len(timed) > 1 else None
    summary = {'machine': env, 'runs': runs, 'accepted_timed': len(timed), 'failed': [r['run'] for r in rows if not r['accepted']],
               'produce_ms': stat('produce_ms'), 'verify_ms': stat('verify_ms'),
               'l2_frame_bytes': sorted({r['l2_frame_bytes'] for r in timed}), 'width_columns': sorted({r['width_columns'] for r in timed}),
               'max_rss_mib': max((r['time_v_max_rss_kib'] for r in timed), default=0) / 1024}
    (out / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    files = sorted(p for p in out.rglob('*') if p.is_file() and p.name != 'SHA256SUMS')
    (out / 'SHA256SUMS').write_text(''.join(f'{sha256(p)}  {p.relative_to(out)}\n' for p in files))
    print(json.dumps(summary, indent=1))
    sys.exit(0 if len(timed) == runs else 1)


if __name__ == '__main__':
    main()
