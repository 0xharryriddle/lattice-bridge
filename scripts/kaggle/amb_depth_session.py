"""Kaggle CPU session: clean rerun of AMB (MPT depth 6 and 8) at pinned commit.

Pure CPU Rust (`amb_gkr` has no CUDA/GPU kernel), executed on Kaggle CPU (4 vCPU, 32 GB RAM)
with `RAYON_NUM_THREADS=1` and one operation per fresh process (1 warm-up + 10 timed runs).

Inputs (attached private dataset):
  - src.tar.gz (`git archive` of Rust build inputs at HEAD)
  - manifest.tsv (`<blob>\\t<path>` from `git ls-tree -r`)
  - session.json ({"commit": "<40-char sha>", "runs": 10})

Outputs under /kaggle/working/amb-mpt-depth/:
  - machine.json, samples.csv, samples.jsonl, summary.json, SHA256SUMS, session.log
  - d6/, d8/: fixture.json, info.json, layers.csv, negative.json, proofs/{r01.tgk,r01.gkr,all-proofs.sha256}
"""
import csv
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import time
from pathlib import Path

INPUT = Path(glob.glob('/kaggle/input/**/session.json', recursive=True)[0]).parent
cfg = json.loads((INPUT / 'session.json').read_text())
OUT = Path('/kaggle/working/amb-mpt-depth')
SRC = Path('/kaggle/tmp/src')
OUT.mkdir(parents=True, exist_ok=True)
log = open(OUT / 'session.log', 'a')

OPS = ('prove-tgk', 'prove-gkr', 'verify-tgk', 'verify-gkr')
TIME_KEY = {
    'prove-tgk': 'prove_including_evaluate_commit_open_ms',
    'prove-gkr': 'prove_including_evaluate_ms',
    'verify-tgk': 'verify_original_ms',
    'verify-gkr': 'verify_total_ms',
}


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sh(cmd, env=None, cwd=None):
    log.write(f'$ {cmd}\n')
    log.flush()
    p = subprocess.run(cmd, shell=True, stdout=log, stderr=subprocess.STDOUT, env=env, cwd=cwd)
    if p.returncode:
        raise SystemExit(f'failed ({p.returncode}): {cmd}')


def out_str(cmd, env=None, cwd=None):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, env=env, cwd=cwd).stdout.strip()


def fetch_source():
    """Unpack src.tar.gz into SRC and verify every file against manifest.tsv (Git blob SHA-1)."""
    shutil.rmtree(SRC, ignore_errors=True)
    if (INPUT / 'src.tar.gz').is_file():
        with tarfile.open(INPUT / 'src.tar.gz') as tar:
            tar.extractall(SRC, filter='data')
    else:
        shutil.copytree(INPUT / 'src', SRC)
    want = {path: blob for blob, path in (l.split('\t') for l in (INPUT / 'manifest.tsv').read_text().splitlines() if l.strip())}
    have = {}
    for p in SRC.rglob('*'):
        if p.is_file():
            data = p.read_bytes()
            have[str(p.relative_to(SRC))] = hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()
    assert have == want, f'source differs from manifest: {sorted(set(have.items()) ^ set(want.items()))[:10]}'
    return len(want)


def invoke(binary, args, env):
    """Run one fresh process and measure max RSS via os.wait4."""
    tmp_out = Path('/kaggle/tmp/proc.stdout')
    tmp_err = Path('/kaggle/tmp/proc.stderr')
    cmd = [str(binary), *map(str, args)]
    with open(tmp_out, 'w') as fout, open(tmp_err, 'w') as ferr:
        p = subprocess.Popen(cmd, cwd=SRC, env=env, stdout=fout, stderr=ferr)
        _, status, usage = os.wait4(p.pid, 0)
    code = os.waitstatus_to_exitcode(status)
    stdout_text = tmp_out.read_text(errors='replace')
    stderr_text = tmp_err.read_text(errors='replace')
    line = next((l for l in stdout_text.splitlines() if l.startswith('{')), None)
    res = json.loads(line) if line else {}
    res['exit'] = code
    res['time_v_max_rss_kib'] = usage.ru_maxrss
    if code:
        res['stderr_tail'] = stderr_text[-2000:]
        log.write(f'ERROR ({code}) running {cmd}: {stderr_text[-1000:]}\n')
        log.flush()
    return res


def main():
    t0 = time.time()
    source_files = fetch_source()
    env = dict(
        os.environ,
        PATH=f"{Path.home()}/.cargo/bin:" + os.environ['PATH'],
        CARGO_TERM_COLOR='never',
        RAYON_NUM_THREADS='1',
        CARGO_NET_GIT_FETCH_WITH_CLI='true',
    )
    sh('curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none', env=env)
    toolchain = re.search(r'channel\s*=\s*"([^"]+)"', (SRC / 'rust-toolchain.toml').read_text()).group(1)
    sh(f'rustup toolchain install {toolchain} --profile minimal', env=env)
    nightstream_url = 'https://github.com/LFDT-Nightstream/Nightstream.git'
    bundle = INPUT / 'nightstream-90f179e.bundle'
    sh(
        f'git clone -q --bare {bundle} /kaggle/tmp/nightstream.git && '
        f'git config --global url.file:///kaggle/tmp/nightstream.git.insteadOf {nightstream_url} && '
        'git -C /kaggle/tmp/nightstream.git cat-file -e 90f179e5609a0207c1c3c2be6f4b5a3557d4cf46^{commit}',
        env=env,
    )
    bundle_sha256 = sha256(bundle)
    t_build = time.time()
    sh(f'cargo +{toolchain} build --release --locked -p evm-relation-bench --example amb_gkr', env=env, cwd=SRC)
    build_s = time.time() - t_build

    binary = SRC / 'target/release/examples/amb_gkr'
    lscpu_out = out_str('lscpu', env=env)
    cpu_match = re.search(r'Model name:\s*(.+)', lscpu_out)
    cpu_model = cpu_match.group(1).strip() if cpu_match else 'unknown'
    mem_kib = int(re.search(r'MemTotal:\s*(\d+)', Path('/proc/meminfo').read_text()).group(1))
    rustc_ver = out_str(f'rustc +{toolchain} -V', env=env)

    machine_info = {
        'commit': cfg['commit'],
        'source_files_verified': source_files,
        'cpu_model': cpu_model,
        'logical_cpus': os.cpu_count(),
        'ram_total_mib': mem_kib // 1024,
        'kernel': platform.release(),
        'rustc': rustc_ver,
        'toolchain': toolchain,
        'pinned_cpu': None,
        'rayon_num_threads': 1,
        'binary_sha256': sha256(binary),
        'nightstream_bundle_sha256': bundle_sha256,
        'build_seconds': round(build_s, 3),
        'accelerator': 'cpu_only (amb_gkr is pure CPU Rust with no CUDA/GPU kernel)',
    }
    (OUT / 'machine.json').write_text(json.dumps(machine_info, indent=2) + '\n')

    runs = int(cfg.get('runs', 10))
    kinds = cfg.get('kinds', ['d6', 'd8'])
    rows, failures = [], []
    jsonl_f = (OUT / 'samples.jsonl').open('w')

    for kind in kinds:
        d = OUT / kind
        (d / 'proofs').mkdir(parents=True, exist_ok=True)
        fx = d / 'fixture.json'
        sh(f'{binary} fixture {kind} {fx}', env=env, cwd=SRC)
        info = invoke(binary, ['info', fx, d / 'layers.csv'], env)
        (d / 'info.json').write_text(json.dumps(info, indent=2) + '\n')

        proofs = {}
        for op in OPS:
            ext = op.split('-')[1]
            for i in range(runs + 1):
                tag = 'warmup' if i == 0 else f'r{i:02d}'
                if op.startswith('prove'):
                    proof = d / 'proofs' / f'{tag}.{ext}'
                    res = invoke(binary, [op, fx, proof], env)
                    if proof.exists():
                        proofs[f'{tag}.{ext}'] = sha256(proof)
                else:
                    proof = d / 'proofs' / f'{"r01" if i == 0 else tag}.{ext}'
                    res = invoke(binary, [op, fx, proof], env)

                accepted = res.get('exit') == 0 and (
                    op.startswith('prove') or res.get('verdict', {}).get('accepted') is True
                )
                row = {
                    'fixture': kind,
                    'op': op,
                    'run': tag,
                    'warmup': i == 0,
                    'accepted': accepted,
                    'ms': res.get(TIME_KEY[op]),
                    'proof_bytes': res.get('proof_bytes'),
                    'max_rss_kib': res.get('time_v_max_rss_kib'),
                    'circuit_build_ms': res.get('circuit_build_ms'),
                    'commit': machine_info['commit'],
                    'cpu_model': machine_info['cpu_model'],
                    'threads': 1,
                    'ram_total_mib': machine_info['ram_total_mib'],
                }
                rows.append(row)
                jsonl_f.write(json.dumps({**row, 'raw': res}) + '\n')
                jsonl_f.flush()
                if not accepted:
                    failures.append(row)
                msg = f"{kind} {op} {tag} ms={row['ms']} rss_kib={row['max_rss_kib']} {'ok' if accepted else 'FAILED'}"
                print(msg, flush=True)
                log.write(msg + '\n')
                log.flush()

        neg = invoke(binary, ['negative', fx, d / 'proofs' / 'r01.tgk', d / 'proofs' / 'r01.gkr'], env)
        (d / 'negative.json').write_text(json.dumps(neg, indent=2) + '\n')
        in_circuit = [r for r in neg.get('rows', []) if 'all_rejected' in r]
        if neg.get('exit') or len(in_circuit) != 4 or not all(r['all_rejected'] for r in in_circuit):
            failures.append({'fixture': kind, 'op': 'negative'})

        for p in (d / 'proofs').iterdir():
            if p.name.split('.')[0] != 'r01':
                p.unlink()
        (d / 'proofs' / 'all-proofs.sha256').write_text(
            ''.join(f'{h}  {n}\n' for n, h in sorted(proofs.items()))
        )

    jsonl_f.close()
    with (OUT / 'samples.csv').open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    summary = []
    for label in dict.fromkeys(r['fixture'] for r in rows):
        for op in OPS:
            xs = [r for r in rows if r['fixture'] == label and r['op'] == op and not r['warmup'] and r['accepted']]
            ms = [r['ms'] for r in xs]
            summary.append({
                'fixture': label,
                'op': op,
                'n': len(xs),
                'median_ms': statistics.median(ms) if ms else None,
                'stdev_ms': statistics.stdev(ms) if len(ms) > 1 else None,
                'min_ms': min(ms, default=None),
                'max_ms': max(ms, default=None),
                'proof_bytes': sorted({r['proof_bytes'] for r in xs}),
                'max_rss_mib': max((r['max_rss_kib'] for r in xs), default=0) / 1024,
            })

    (OUT / 'summary.json').write_text(json.dumps({
        'machine': machine_info,
        'runs': runs,
        'wall_seconds': round(time.time() - t0, 3),
        'summary': summary,
        'failures': failures,
    }, indent=2) + '\n')

    files = sorted(p for p in OUT.rglob('*') if p.is_file() and p.name != 'SHA256SUMS')
    (OUT / 'SHA256SUMS').write_text(''.join(f'{sha256(p)}  {p.relative_to(OUT)}\n' for p in files))
    print(json.dumps(summary, indent=2), flush=True)
    log.close()
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
