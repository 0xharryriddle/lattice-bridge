#!/usr/bin/env python3
"""Measure prove/verify of the public AMB source circuit, one operation per fresh process.

usage: run_amb_gkr_evidence.py OUTDIR KIND [KIND ...] [--runs N] [--cpu C] [--mem-max 6G] [--ops a,b]

KIND is `fixed` (the repository's one-leaf AMB fixture), `d<N>` (MPT depth N on both paths) or a
path to an existing fixture JSON (e.g. fixtures/evm-bridge/depth6.json, RS ops only).
Per KIND: fixture, per-layer gate census (AMB only), one warm-up plus N timed runs of each op
(default prove-tgk, prove-gkr, verify-tgk, verify-gkr) and, when tgk and gkr proofs exist, the
negative (tamper) checks. Only the r01 proofs are kept; every proof's SHA-256 is recorded.
Writes samples.csv, summary.json, SHA256SUMS.
"""
import csv, hashlib, json, os, platform, re, statistics, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / 'target/release/examples/amb_gkr'
OPS = ('prove-tgk', 'prove-gkr', 'verify-tgk', 'verify-gkr')
TIME_KEY = {'prove-tgk': 'prove_including_evaluate_commit_open_ms', 'prove-gkr': 'prove_including_evaluate_ms',
            'verify-tgk': 'verify_original_ms', 'verify-gkr': 'verify_total_ms',
            'prove-rsg': 'prove_including_evaluate_commit_open_ms', 'verify-rsg': 'verify_original_ms'}


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, cwd=ROOT, **kw).stdout


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def machine(cpu):
    lscpu = sh('lscpu')
    model = re.search(r'Model name:\s*(.+)', lscpu).group(1).strip()
    mem_kib = int(re.search(r'MemTotal:\s*(\d+)', Path('/proc/meminfo').read_text()).group(1))
    dirty = sh('git', 'status', '--porcelain', '--', 'crates', 'src', 'Cargo.toml', 'Cargo.lock', 'scripts/run_amb_gkr_evidence.py')
    if dirty.strip():
        sys.exit(f'refusing to measure with uncommitted code changes:\n{dirty}')
    return {'commit': sh('git', 'rev-parse', 'HEAD').strip(), 'cpu_model': model, 'logical_cpus': os.cpu_count(),
            'ram_total_mib': mem_kib // 1024, 'kernel': platform.release(), 'rustc': sh('rustc', '-V').strip(),
            'pinned_cpu': cpu, 'rayon_num_threads': 1, 'binary_sha256': sha256(BIN)}


def invoke(args, cpu, mem_max):
    cmd = ['systemd-run', '--user', '--scope', '-q', '-p', f'MemoryMax={mem_max}', '-p', 'MemorySwapMax=0', '--',
           'taskset', '-c', str(cpu), 'env', 'RAYON_NUM_THREADS=1', '/usr/bin/time', '-v', str(BIN), *map(str, args)]
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    line = next((l for l in p.stdout.splitlines() if l.startswith('{')), None)
    out = json.loads(line) if line else {}
    rss = re.search(r'Maximum resident set size \(kbytes\): (\d+)', p.stderr)
    out.update(exit=p.returncode, time_v_max_rss_kib=int(rss.group(1)) if rss else None)
    if p.returncode:
        out['stderr_tail'] = p.stderr[-2000:]
    return out


def main():
    argv = sys.argv[1:]

    def opt(name, default):
        if name not in argv:
            return default
        i = argv.index(name)
        value = argv[i + 1]
        del argv[i:i + 2]
        return value
    runs, cpu, mem_max = int(opt('--runs', 10)), int(opt('--cpu', 11)), opt('--mem-max', '6G')
    ops = opt('--ops', ','.join(OPS)).split(',')
    out, kinds = Path(argv[0]).resolve(), argv[1:]
    sh('cargo', 'build', '--release', '--offline', '--locked', '-p', 'evm-relation-bench', '--example', 'amb_gkr',
       env={k: v for k, v in os.environ.items() if k != 'TMPDIR'})
    out.mkdir(parents=True, exist_ok=False)
    env = machine(cpu)
    (out / 'machine.json').write_text(json.dumps(env, indent=2) + '\n')
    rows, failures = [], []
    log = (out / 'samples.jsonl').open('w')
    for kind in kinds:
        source = ROOT / kind
        label = source.stem if source.is_file() else kind
        d = out / label
        (d / 'proofs').mkdir(parents=True)
        fx = d / 'fixture.json'
        if source.is_file():
            fx.write_bytes(source.read_bytes())
        else:
            sh(str(BIN), 'fixture', kind, str(fx))
            info = invoke(['info', fx, d / 'layers.csv'], cpu, mem_max)
            (d / 'info.json').write_text(json.dumps(info, indent=2) + '\n')
        proofs = {}
        for op in ops:
            ext = op.split('-')[1]
            for i in range(runs + 1):
                tag = 'warmup' if i == 0 else f'r{i:02d}'
                if op.startswith('prove'):
                    proof = d / 'proofs' / f'{tag}.{ext}'
                    res = invoke([op, fx, proof], cpu, mem_max)
                    if proof.exists():
                        proofs[f'{tag}.{ext}'] = sha256(proof)
                else:
                    res = invoke([op, fx, d / 'proofs' / f'{"r01" if i == 0 else tag}.{ext}'], cpu, mem_max)
                accepted = res.get('exit') == 0 and (op.startswith('prove') or res.get('verdict', {}).get('accepted') is True)
                row = {'fixture': label, 'op': op, 'run': tag, 'warmup': i == 0, 'accepted': accepted,
                       'ms': res.get(TIME_KEY[op]), 'proof_bytes': res.get('proof_bytes'),
                       'max_rss_kib': res.get('time_v_max_rss_kib'), 'circuit_build_ms': res.get('circuit_build_ms'),
                       'commit': env['commit'], 'cpu_model': env['cpu_model'], 'threads': 1, 'ram_total_mib': env['ram_total_mib']}
                rows.append(row)
                log.write(json.dumps({**row, 'raw': res}) + '\n'); log.flush()
                if not accepted:
                    failures.append(row)
                print(label, op, tag, row['ms'], row['max_rss_kib'], 'ok' if accepted else 'FAILED', flush=True)
        if {'prove-tgk', 'prove-gkr'} <= set(ops):
            neg = invoke(['negative', fx, d / 'proofs' / 'r01.tgk', d / 'proofs' / 'r01.gkr'], cpu, mem_max)
            (d / 'negative.json').write_text(json.dumps(neg, indent=2) + '\n')
            in_circuit = [r for r in neg.get('rows', []) if 'all_rejected' in r]
            if neg.get('exit') or len(in_circuit) != 4 or not all(r['all_rejected'] for r in in_circuit):
                failures.append({'fixture': label, 'op': 'negative'})
        for p in (d / 'proofs').iterdir():
            if p.name.split('.')[0] != 'r01':
                p.unlink()
        (d / 'proofs' / 'all-proofs.sha256').write_text(''.join(f'{h}  {n}\n' for n, h in sorted(proofs.items())))
    with (out / 'samples.csv').open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    summary = []
    for label in dict.fromkeys(r['fixture'] for r in rows):
        for op in ops:
            xs = [r for r in rows if r['fixture'] == label and r['op'] == op and not r['warmup'] and r['accepted']]
            ms = [r['ms'] for r in xs]
            summary.append({'fixture': label, 'op': op, 'n': len(xs), 'median_ms': statistics.median(ms) if ms else None,
                            'stdev_ms': statistics.stdev(ms) if len(ms) > 1 else None, 'min_ms': min(ms, default=None),
                            'max_ms': max(ms, default=None), 'proof_bytes': sorted({r['proof_bytes'] for r in xs}),
                            'max_rss_mib': max((r['max_rss_kib'] for r in xs), default=0) / 1024})
    (out / 'summary.json').write_text(json.dumps({'machine': env, 'runs': runs, 'summary': summary,
                                                  'failures': failures}, indent=2) + '\n')
    files = sorted(p for p in out.rglob('*') if p.is_file() and p.name != 'SHA256SUMS')
    (out / 'SHA256SUMS').write_text(''.join(f'{sha256(p)}  {p.relative_to(out)}\n' for p in files))
    print(json.dumps(summary, indent=1))
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
