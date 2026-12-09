"""Kaggle CPU session: build the four cargo-fuzz targets at the pinned commit and fuzz them in parallel.

Inputs (attached private dataset): src.tar.gz (`git archive` of the build inputs of the commit), manifest.tsv
(`<blob>\t<path>` from `git ls-tree -r`) and session.json {"commit", "seconds", "seed", "session"};
optional seed corpora under corpus/<target>/.
Outputs under /kaggle/working/<session>/: per-target corpus, crash artifacts, libFuzzer log,
stats.json (runs, exec/s, coverage, crashes) and environment.json.
"""
import glob, hashlib, json, os, re, shutil, subprocess, tarfile, time
from pathlib import Path

TARGETS = ['decode_aggregated_bundle', 'parse_bridge_binary_proof',
           'decode_bridge_submission_bundle', 'decode_pq_signed_bridge_submission']
INPUT = Path(glob.glob('/kaggle/input/**/session.json', recursive=True)[0]).parent
cfg = json.loads((INPUT / 'session.json').read_text())
OUT = Path('/kaggle/working') / cfg['session']
SRC = Path('/kaggle/tmp/src')
OUT.mkdir(parents=True, exist_ok=True)
log = open(OUT / 'session.log', 'a')


def sh(cmd, **kw):
    log.write(f'$ {cmd}\n'); log.flush()
    p = subprocess.run(cmd, shell=True, stdout=log, stderr=subprocess.STDOUT, **kw)
    if p.returncode:
        raise SystemExit(f'failed ({p.returncode}): {cmd}')


def fetch_source():
    """Kaggle unpacks src.tar.gz into src/. Every file must match manifest.tsv (Git blob ID per path) exactly."""
    shutil.rmtree(SRC, ignore_errors=True)
    if (INPUT / 'src.tar.gz').is_file():
        with tarfile.open(INPUT / 'src.tar.gz') as tar:
            tar.extractall(SRC, filter='data')
    else:
        shutil.copytree(INPUT / 'src', SRC)
    want = {path: blob for blob, path in (l.split('\t') for l in (INPUT / 'manifest.tsv').read_text().splitlines())}
    have = {}
    for p in SRC.rglob('*'):
        if p.is_file():
            data = p.read_bytes()
            have[str(p.relative_to(SRC))] = hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()
    assert have == want, f'source differs from manifest: {sorted(set(have.items()) ^ set(want.items()))[:10]}'
    return len(want)


t0 = time.time()
source_files = fetch_source()
env = dict(os.environ, PATH=f"{Path.home()}/.cargo/bin:" + os.environ['PATH'], CARGO_TERM_COLOR='never')
sh('curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none')
toolchain = re.search(r'channel\s*=\s*"([^"]+)"', (SRC / 'rust-toolchain.toml').read_text()).group(1)
sh(f'rustup toolchain install {toolchain} --profile minimal -c rust-src', env=env)
sh('cargo install cargo-fuzz --version 0.13.1 --locked', env=env, cwd=SRC)
sh('cargo fuzz build -O --fuzz-dir fuzz', env=env, cwd=SRC)
build_s = time.time() - t0
budget = int(cfg['seconds'])
procs = {}
for i, target in enumerate(TARGETS):
    corpus = OUT / 'corpus' / target
    artifacts = OUT / 'artifacts' / target
    corpus.mkdir(parents=True, exist_ok=True)
    artifacts.mkdir(parents=True, exist_ok=True)
    seed_dir = INPUT / 'corpus' / target
    seeds = [str(seed_dir)] if seed_dir.is_dir() else []
    binary = next(SRC.glob(f'fuzz/target/*/release/{target}'))
    cmd = [str(binary), str(corpus), *seeds, f'-artifact_prefix={artifacts}/', f'-max_total_time={budget}',
           f'-seed={int(cfg["seed"]) + i}', '-print_final_stats=1', '-timeout=30', '-rss_limit_mb=4096']
    procs[target] = (subprocess.Popen(cmd, stdout=open(OUT / f'{target}.log', 'w'), stderr=subprocess.STDOUT,
                                      cwd=SRC), cmd)
results = {}
for target, (p, cmd) in procs.items():
    code = p.wait()
    text = (OUT / f'{target}.log').read_text(errors='replace')
    final = {k: int(v) for k, v in re.findall(r'stat::(\w+):\s+(\d+)', text)}
    cov = re.findall(r'cov: (\d+) ft: (\d+)', text)
    results[target] = {'exit': code, 'command': cmd, 'final_stats': final,
                       'last_cov_ft': [int(x) for x in cov[-1]] if cov else None,
                       'crashes': sorted(p.name for p in (OUT / 'artifacts' / target).iterdir()),
                       'corpus_files': len(list((OUT / 'corpus' / target).iterdir()))}
(OUT / 'stats.json').write_text(json.dumps({'config': cfg, 'source_files_verified': source_files, 'build_seconds': build_s, 'targets': results}, indent=2))
(OUT / 'environment.json').write_text(json.dumps({
    'cpu': subprocess.run("lscpu | grep 'Model name'", shell=True, capture_output=True, text=True).stdout.strip(),
    'nproc': os.cpu_count(), 'mem': subprocess.run('free -m', shell=True, capture_output=True, text=True).stdout,
    'rustc': subprocess.run(f'rustc +{toolchain} -V', shell=True, capture_output=True, text=True, env=env).stdout.strip(),
    'wall_seconds': time.time() - t0}, indent=2))
shutil.rmtree(SRC / 'fuzz' / 'target', ignore_errors=True)
