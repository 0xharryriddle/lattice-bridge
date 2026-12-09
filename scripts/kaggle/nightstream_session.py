"""Kaggle CPU session: rerun the two Group-B Nightstream workloads (sparse and dense stress) at D6/D8.

Inputs (attached private dataset): src.tar.gz (`git archive` of the build inputs of the commit), manifest.tsv
(`<blob>\t<path>` from `git ls-tree -r`) and session.json {"commit"}. Every file is checked against the
manifest; the verified subset is then committed locally because `baseline_compare` records git provenance
(that snapshot tree is recorded and is NOT the full repository tree). One warm-up plus ten timed processes, each
`--only nightstream_sparse_stress,nightstream_dense_stress --repetitions 1`, then one standard
`--group-b --repetitions 10` process. Outputs under /kaggle/working/nightstream/.
"""
import glob, hashlib, json, os, shutil, resource, subprocess, tarfile, time
from pathlib import Path

INPUT = Path(glob.glob('/kaggle/input/**/session.json', recursive=True)[0]).parent
cfg = json.loads((INPUT / 'session.json').read_text())
OUT = Path('/kaggle/working/nightstream')
SRC = Path('/kaggle/tmp/src')
TOOLCHAIN = 'nightly-2026-05-01'
OUT.mkdir(parents=True, exist_ok=True)
log = open(OUT / 'session.log', 'a')
env = dict(os.environ, PATH=f"{Path.home()}/.cargo/bin:" + os.environ['PATH'], CARGO_TERM_COLOR='never', RAYON_NUM_THREADS='1',
           CARGO_NET_GIT_FETCH_WITH_CLI='true')  # libgit2 fails on the Nightstream remote


def sh(cmd, **kw):
    log.write(f'$ {cmd}\n'); log.flush()
    p = subprocess.run(cmd, shell=True, stdout=log, stderr=subprocess.STDOUT, env=env, **kw)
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


def out(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, env=env, cwd=SRC).stdout.strip()


source_files = fetch_source()
sh('git init -q && git add -f -A . && git -c user.name=snapshot -c user.email=snapshot@local commit -qm snapshot', cwd=SRC)
tree = out('git rev-parse HEAD^{tree}')
sh('curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none')
sh(f'rustup toolchain install {TOOLCHAIN} --profile minimal')
# The upstream Nightstream repository now uses SHA-256 objects, so the SHA-1 commit 90f179e pinned in
# Cargo.lock can no longer be fetched from GitHub. Serve it from a bundle of that commit instead.
NIGHTSTREAM = 'https://github.com/LFDT-Nightstream/Nightstream.git'
bundle = INPUT / 'nightstream-90f179e.bundle'
sh(f'git clone -q --bare {bundle} /kaggle/tmp/nightstream.git && '
   f'git config --global url.file:///kaggle/tmp/nightstream.git.insteadOf {NIGHTSTREAM} && '
   'git -C /kaggle/tmp/nightstream.git cat-file -e 90f179e5609a0207c1c3c2be6f4b5a3557d4cf46^{commit}')
bundle_sha256 = hashlib.sha256(bundle.read_bytes()).hexdigest()
t0 = time.time()
sh(f'cargo +{TOOLCHAIN} build --locked --release -p baseline-harness --features nightstream --bin baseline_compare', cwd=SRC)
build_s = time.time() - t0
binary = SRC / 'target/release/baseline_compare'
fixtures = 'fixtures/evm-bridge/depth6.json,fixtures/evm-bridge/depth8.json'
runs = []
for i in range(11):
    tag = 'warmup' if i == 0 else f'r{i:02d}'
    dest = OUT / 'fresh' / tag
    cmd = [str(binary), '--only', 'nightstream_sparse_stress,nightstream_dense_stress', '--repetitions', '1',
           '--fixtures', fixtures, '--config', 'configs/baselines.toml', '--out', str(dest)]
    start = time.time()
    p = subprocess.Popen(cmd, cwd=SRC, env=env, stdout=open(OUT / f'fresh-{tag}.log', 'w'), stderr=subprocess.STDOUT)
    _, status, usage = os.wait4(p.pid, 0)
    runs.append({'run': tag, 'exit': os.waitstatus_to_exitcode(status), 'wall_s': time.time() - start,
                 'max_rss_kib': usage.ru_maxrss, 'cpu_user_s': usage.ru_utime, 'cpu_sys_s': usage.ru_stime})
    log.write(json.dumps(runs[-1]) + '\n'); log.flush()
group_b = OUT / 'group-b'
start = time.time()
p = subprocess.Popen([str(binary), '--group-b', '--repetitions', '10', '--fixtures', fixtures, '--config',
                      'configs/baselines.toml', '--out', str(group_b)], cwd=SRC, env=env,
                     stdout=open(OUT / 'group-b.log', 'w'), stderr=subprocess.STDOUT)
_, status, usage = os.wait4(p.pid, 0)
(OUT / 'runs.json').write_text(json.dumps({
    'config': cfg, 'source_files_verified': source_files, 'snapshot_tree': tree, 'nightstream_bundle_sha256': bundle_sha256, 'toolchain': out(f'rustc +{TOOLCHAIN} -vV'), 'build_seconds': build_s,
    'nightstream_lock': out("grep -A2 'name = \"neo-ajtai\"' Cargo.lock"),
    'cpu': out("lscpu | grep 'Model name'"), 'nproc': os.cpu_count(), 'mem': out('free -m'),
    'fresh_processes': runs,
    'group_b_process': {'exit': os.waitstatus_to_exitcode(status), 'wall_s': time.time() - start,
                        'max_rss_kib': usage.ru_maxrss}}, indent=2))
