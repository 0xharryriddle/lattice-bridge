#!/usr/bin/env python3
"""Admission (6 workloads) and load sweep against the research LB-TGK-2 verify route of bridge_prover.

usage: run_verify_load_evidence.py admission OUTDIR [--duration 10] [--trials 10] [--reanalyze]
       run_verify_load_evidence.py sweep OUTDIR [--duration 10] [--trials 10] [--reanalyze]

--reanalyze rebuilds requests.csv.gz, summary.json and SHA256SUMS from an existing OUTDIR's per-trial logs
without running anything (machine.json is kept; the analysing commit is recorded in summary.json).

Release builds of bridge_prover and verify_load (feature strict-bridge). Every case runs one warm-up trial
plus N timed trials, each against a FRESH server process: server pinned to physical cores 2-5 (logical CPUs
2-5 and their SMT siblings 8-11; four verifier slots) inside `systemd-run --user --scope -p MemoryMax=3G
-p MemorySwapMax=0`, RAYON_NUM_THREADS=1; the generator is pinned to cores 0-1 (CPUs 0,1,6,7). No core is shared. Client and server JSONL are joined on the request id into requests.csv.
Throughput counts only requests that completed inside the offered window.
"""
import csv, gzip, hashlib, io, json, os, re, signal, statistics, subprocess, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REL = ROOT / 'target/release'
FIXTURE = ROOT / 'fixtures/evm-bridge/depth6.json'
POOL = ROOT / 'output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch/verify-load-pool'
POOL_SIZE = 240
PORT = 18081
SERVER_CPUS, GEN_CPUS = '2-5,8-11', '0,1,6,7'  # i5-11400H: CPU i and i+6 are SMT siblings
WORKLOADS = {'valid-d6': 16, 'malformed': 16, 'high-entropy-random': 16, 'replay-payload': 16,
             'saturated-partition': 64, 'oversized-proof': 16}
BAD = {'malformed', 'high-entropy-random', 'oversized-proof'}
NOT_SENT = {'window_closed', 'pool_exhausted'}  # recorded by the client, never sent


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, cwd=ROOT, **kw).stdout


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def machine():
    dirty = sh('git', 'status', '--porcelain', '--', 'crates', 'src', 'Cargo.toml', 'Cargo.lock', 'scripts/run_verify_load_evidence.py')
    if dirty.strip():
        sys.exit(f'refusing to measure with uncommitted code changes:\n{dirty}')
    lscpu = sh('lscpu')
    return {'commit': sh('git', 'rev-parse', 'HEAD').strip(),
            'cpu_model': re.search(r'Model name:\s*(.+)', lscpu).group(1).strip(), 'logical_cpus': os.cpu_count(),
            'ram_total_mib': int(re.search(r'MemTotal:\s*(\d+)', Path('/proc/meminfo').read_text()).group(1)) // 1024,
            'server_cpus': SERVER_CPUS, 'server_memory_max': '3G', 'generator_cpus': GEN_CPUS, 'rayon_num_threads': 1,
            'verifier_slots': 4, 'queue_slots': 32, 'queue_wait_timeout_ms': 50,
            'bridge_prover_sha256': sha256(REL / 'bridge_prover'), 'verify_load_sha256': sha256(REL / 'verify_load')}


def server(log, replay_lock, stdout):
    env = dict(os.environ, BRIDGE_TGK_FIXTURE=str(FIXTURE), BRIDGE_TGK_REQUEST_LOG=str(log), BRIDGE_PROVER_PORT=str(PORT),
               BRIDGE_TGK_REPLAY_LOCK='1' if replay_lock else '0', RAYON_NUM_THREADS='1', RUST_LOG='warn')
    p = subprocess.Popen(['systemd-run', '--user', '--scope', '-q', '-p', 'MemoryMax=3G', '-p', 'MemorySwapMax=0', '--',
                          'taskset', '-c', SERVER_CPUS, '/usr/bin/time', '-v', str(REL / 'bridge_prover')],
                         env=env, cwd=ROOT, stdout=stdout, stderr=subprocess.STDOUT, start_new_session=True)
    for _ in range(600):
        try:
            urllib.request.urlopen(f'http://127.0.0.1:{PORT}/health', timeout=1)
            return p
        except OSError:
            if p.poll() is not None:
                raise SystemExit(f'server exited early: {p.returncode}')
            time.sleep(0.1)
    raise SystemExit('server not healthy')


def stop(p, stdout_path):
    os.killpg(p.pid, signal.SIGINT)  # GNU time ignores SIGINT; the server in its group exits.
    try:
        p.wait(timeout=30)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL); p.wait()
    m = re.search(r'Maximum resident set size \(kbytes\): (\d+)', Path(stdout_path).read_text(errors='replace'))
    return int(m.group(1)) if m else None


def generate(workload, out, concurrency, duration, rate=0.0):
    subprocess.run(['taskset', '-c', GEN_CPUS, str(REL / 'verify_load'), 'run', '--url',
                    f'http://127.0.0.1:{PORT}/api/v1/proof/verify-tgk', '--workload', workload, '--pool', str(POOL),
                    '--out', str(out), '--concurrency', str(concurrency), '--duration-secs', str(duration),
                    '--rate', str(rate)], check=True, cwd=ROOT)


def jsonl(path):
    path = Path(path)
    text = path.read_text() if path.exists() else gzip.decompress(Path(f'{path}.gz').read_bytes()).decode()
    return [json.loads(l) for l in text.splitlines() if l.strip()]


def gz_write(path, data):
    """Deterministic gzip (no name, mtime 0), like `gzip -9 -n`."""
    with open(path, 'wb') as raw, gzip.GzipFile(filename='', mode='wb', compresslevel=9, fileobj=raw, mtime=0) as f:
        f.write(data)


def gzip_file(path):
    gz_write(f'{path}.gz', Path(path).read_bytes())
    Path(path).unlink()


def pct(xs, q):
    xs = sorted(x for x in xs if x is not None)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else None


def med(xs):
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else None


def sd(xs):
    xs = [x for x in xs if x is not None]
    return statistics.stdev(xs) if len(xs) > 1 else None


def trial(d, replay_lock, workload, concurrency, duration, rate):
    """One fresh server process and one generator run; the logs are gzipped afterwards."""
    d.mkdir(parents=True)
    p = server(d / 'server.jsonl', replay_lock, open(d / 'server.stdout', 'w'))
    generate(workload, d / 'client.jsonl', concurrency, duration, rate)
    stop(p, d / 'server.stdout')
    gzip_file(d / 'server.jsonl'); gzip_file(d / 'client.jsonl')


def join(case, label, d, duration):
    """Per-request rows (client joined to server by request id), server records without a client row, server RSS."""
    m = re.search(r'Maximum resident set size \(kbytes\): (\d+)', (d / 'server.stdout').read_text(errors='replace'))
    rss = int(m.group(1)) if m else None
    server_rows = {r['request_id']: r for r in jsonl(d / 'server.jsonl')}
    rows = []
    for c in jsonl(d / 'client.jsonl'):
        s = server_rows.pop(c['request_id'], {})
        done = c['scheduled_offset_us'] + c['latency_us'] if c['latency_us'] is not None else None
        rows.append({'case': case, 'trial': label, 'request_id': c['request_id'], 'workload': c['workload'],
                     'nonce': c['nonce'], 'scheduled_offset_us': c['scheduled_offset_us'],
                     'sent_offset_us': c['sent_offset_us'], 'client_status': c['status'], 'client_error': c['error'],
                     'latency_us': c['latency_us'], 'completed_offset_us': done,
                     'in_window': done is not None and done <= duration * 1_000_000, 'joined': bool(s),
                     'server_status': s.get('status'), 'tier': s.get('tier'), 'reason': s.get('reason'),
                     'executed': s.get('executed'), 'request_cpu_us': s.get('request_cpu_us'),
                     'verify_cpu_us': s.get('verify_cpu_us'), 'verify_wall_us': s.get('verify_wall_us'),
                     'server_wall_us': s.get('server_wall_us')})
    return rows, len(server_rows), rss


def outcome_counts(rows):
    by = {}
    for r in rows:
        key = f"{r['tier']}:{r['reason']}" if r['joined'] else f"unjoined:{r['client_error'] or r['client_status']}"
        by[key] = by.get(key, 0) + 1
    return by


def client_counts(rows):
    """scheduled = every client row; sent = rows with a send offset. A client error on a joined row means the
    server logged the request (e.g. 413) but the client saw a transport error; an unjoined row's server status is unknown."""
    err = [r for r in rows if r['client_error'] and r['client_error'] not in NOT_SENT]
    return {'scheduled': len(rows), 'sent': sum(1 for r in rows if r['sent_offset_us'] is not None),
            'not_sent': sum(1 for r in rows if r['client_error'] in NOT_SENT),
            'client_errors': len(err), 'client_errors_joined': sum(1 for r in err if r['joined']),
            'client_errors_unjoined': sum(1 for r in err if not r['joined'])}


def run_case(out, case, trials, replay_lock, workload, concurrency, duration, rate, metric, reanalyze):
    """Warm-up plus `trials` fresh-process trials (or their existing logs); `metric(rows)` -> per-trial dict."""
    all_rows, per_trial = [], []
    for i in range(trials + 1):
        label = 'warmup' if i == 0 else f'r{i:02d}'
        if not reanalyze:
            trial(out / case / label, replay_lock, workload, concurrency, duration, rate)
        rows, orphans, rss = join(case, label, out / case / label, duration)
        all_rows += rows
        m = {'trial': label, **client_counts(rows), 'server_records_without_client': orphans,
             'server_peak_rss_mib': rss / 1024 if rss else None, 'outcomes': outcome_counts(rows), **metric(rows)}
        per_trial.append(m)
        print(case, json.dumps(m), flush=True)
    return all_rows, per_trial


def aggregate(per_trial, keys):
    timed = [t for t in per_trial if t['trial'] != 'warmup']
    return {k: {'median': med([t[k] for t in timed]), 'stdev': sd([t[k] for t in timed]),
                'min': min((t[k] for t in timed if t[k] is not None), default=None),
                'max': max((t[k] for t in timed if t[k] is not None), default=None)} for k in keys}


def write(out, rows, summary):
    text = io.StringIO(newline='')
    w = csv.DictWriter(text, fieldnames=list(rows[0]))
    w.writeheader(); w.writerows(rows)
    gz_write(out / 'requests.csv.gz', text.getvalue().encode())
    (out / 'requests.csv').unlink(missing_ok=True)
    (out / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    files = sorted(p for p in out.rglob('*') if p.is_file() and p.name != 'SHA256SUMS')
    (out / 'SHA256SUMS').write_text(''.join(f'{sha256(p)}  {p.relative_to(out)}\n' for p in files))


def admission(out, duration, trials, env, reanalyze):
    def metric(rows):
        joined = [r for r in rows if r['joined']]
        executed = [r for r in joined if r['executed']]
        rejected = [r for r in joined if not r['executed']]
        return {'joined': len(joined), 'accepted': sum(1 for r in joined if r['server_status'] == 200),
                'executed': len(executed), 'rejected_before_execution': len(rejected),
                'rejected_by_tier': {t: sum(1 for r in rejected if r['tier'] == t) for t in ('http', 'frame', 'replay', 'queue')},
                'cpu_before_rejection_us_p50': pct([r['request_cpu_us'] for r in rejected], 0.5),
                'cpu_before_rejection_us_p99': pct([r['request_cpu_us'] for r in rejected], 0.99),
                'verify_cpu_ms_p50': (pct([r['verify_cpu_us'] for r in executed], 0.5) or 0) / 1000 or None}
    all_rows, results = [], []
    for workload, concurrency in WORKLOADS.items():
        rows, per_trial = run_case(out, workload, trials, True, workload, concurrency, duration, 0.0, metric, reanalyze)
        all_rows += rows
        timed = [r for r in rows if r['trial'] != 'warmup' and r['joined']]
        rejected = [r for r in timed if not r['executed']]
        results.append({'workload': workload, 'concurrency': concurrency, 'duration_s': duration, 'trials': trials,
                        'per_trial': per_trial,
                        'across_trials': aggregate(per_trial, ['scheduled', 'sent', 'accepted', 'executed', 'rejected_before_execution',
                                                               'client_errors', 'client_errors_joined',
                                                               'client_errors_unjoined', 'not_sent', 'server_peak_rss_mib']),
                        'pooled_timed': {'requests': len(timed), 'executed': sum(1 for r in timed if r['executed']),
                                         'outcomes': outcome_counts(timed),
                                         'cpu_before_rejection_us_p50': pct([r['request_cpu_us'] for r in rejected], 0.5),
                                         'cpu_before_rejection_us_p99': pct([r['request_cpu_us'] for r in rejected], 0.99)},
                        'bad_workload_executed_zero': all(t['executed'] == 0 for t in per_trial) if workload in BAD else None})
    write(out, all_rows, {'machine': env, 'analysis_commit': sh('git', 'rev-parse', 'HEAD').strip(), 'results': results})
    return not any(r['bad_workload_executed_zero'] is False for r in results)


def sweep(out, duration, trials, env, reanalyze):
    def metric(rows):
        ok = [r for r in rows if r['client_status'] == 200]
        done_in = [r for r in ok if r['in_window']]
        lat = lambda rs: [r['latency_us'] / 1000 for r in rs if r['latency_us'] is not None]
        return {'admitted_executed': sum(1 for r in rows if r['executed']), 'verified_ok': len(ok),
                'verified_ok_in_window': len(done_in), 'achieved_verified_rps': len(done_in) / duration,
                'server_rejected': sum(1 for r in rows if r['joined'] and not r['executed']),
                'latency_ms_all_p50': pct(lat([r for r in rows if r['client_status'] is not None]), 0.5),
                'latency_ms_all_p99': pct(lat([r for r in rows if r['client_status'] is not None]), 0.99),
                'latency_ms_verified_p50': pct(lat(ok), 0.5), 'latency_ms_verified_p99': pct(lat(ok), 0.99)}
    all_rows, results = [], []
    for connections in (1, 4, 16):
        for rate in (2, 4, 8, 16, 32, 64, 128, 256):
            case = f'c{connections}-r{rate}'
            rows, per_trial = run_case(out, case, trials, False, 'sweep-d6', connections, duration, rate, metric, reanalyze)
            all_rows += rows
            results.append({'case': case, 'connections': connections, 'offered_rps': rate, 'duration_s': duration,
                            'trials': trials, 'per_trial': per_trial,
                            'across_trials': aggregate(per_trial, ['scheduled', 'sent', 'admitted_executed', 'verified_ok',
                                                                   'verified_ok_in_window', 'achieved_verified_rps',
                                                                   'server_rejected', 'client_errors', 'client_errors_joined',
                                                                   'client_errors_unjoined', 'not_sent',
                                                                   'latency_ms_all_p50', 'latency_ms_all_p99',
                                                                   'latency_ms_verified_p50', 'latency_ms_verified_p99',
                                                                   'server_peak_rss_mib'])})
    write(out, all_rows, {'machine': env, 'analysis_commit': sh('git', 'rev-parse', 'HEAD').strip(), 'results': results})
    return True


def build():
    env = {k: v for k, v in os.environ.items() if k != 'TMPDIR'}
    sh('cargo', 'build', '--release', '--offline', '--locked', '--features', 'strict-bridge', '--bin', 'bridge_prover',
       '--bin', 'verify_load', env=env)
    if len(list(POOL.glob('*.tgk'))) < POOL_SIZE:
        POOL.mkdir(parents=True, exist_ok=True)
        subprocess.run(['taskset', '-c', '0-5', str(REL / 'verify_load'), 'pool', '--fixture', str(FIXTURE), '--dir', str(POOL),
                        '--count', str(POOL_SIZE), '--threads', '4'], check=True, cwd=ROOT, env=dict(os.environ, RAYON_NUM_THREADS='1'))


def main():
    mode, out = sys.argv[1], Path(sys.argv[2]).resolve()
    arg = lambda name, default: int(sys.argv[sys.argv.index(name) + 1]) if name in sys.argv else default
    duration, trials, reanalyze = arg('--duration', 10), arg('--trials', 10), '--reanalyze' in sys.argv
    if reanalyze:
        env = json.loads((out / 'machine.json').read_text())
    else:
        build()
        out.mkdir(parents=True, exist_ok=False)
        env = machine()
        env['pool_sha256'] = hashlib.sha256(b''.join(sha256(p).encode() for p in sorted(POOL.glob('*.tgk')))).hexdigest()
        (out / 'machine.json').write_text(json.dumps(env, indent=2) + '\n')
    ok = {'admission': admission, 'sweep': sweep}[mode](out, duration, trials, env, reanalyze)
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
