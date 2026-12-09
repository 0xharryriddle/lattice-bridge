#!/usr/bin/env python3
"""Sampled CPU profile of the Layer-1 verifiers: one warm-up plus N fresh `perf record` processes per case.

usage: run_verifier_profile.py OUTDIR [--runs 10] [--freq 4999] [--cases c1,c2] [--analyze]

Needs `perf` with kernel.perf_event_paranoid <= 1 and a frame-pointer build of the amb_gkr example in
$CARGO_TARGET_DIR (default ~/.cache/lb-perf-target), built with
  RUSTFLAGS="-C target-cpu=native -C force-frame-pointers=yes" CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
  cargo build --release --offline --locked -p evm-relation-bench --example amb_gkr
Each process is pinned to CPU 11 (its SMT sibling CPU 5 must stay idle), RAYON_NUM_THREADS=1.
Writes per case: folded stacks of all timed runs (`<case>.folded`), per-run JSON verdicts and timings,
and `components.json`: user-space samples inside the verify call, attributed to the first matching component
(outermost first) on each stack; `unattributed` must stay below 5 %.
"""
import hashlib, json, os, re, subprocess, sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = Path(os.environ.get('CARGO_TARGET_DIR', Path.home() / '.cache/lb-perf-target'))
BIN = TARGET / 'release/examples/amb_gkr'
E = ROOT / 'docs/experiments/benchmark-evidence'
CASES = {
    'tgk-amb-fixed': ('verify-tgk', E / '20261207-amb-full-gkr/fixed/fixture.json', E / '20261207-amb-full-gkr/fixed/proofs/r01.tgk'),
    'tgk-amb-d6': ('verify-tgk', E / '20261208-amb-mpt-depth/d6/fixture.json', E / '20261208-amb-mpt-depth/d6/proofs/r01.tgk'),
    'tgk-amb-d8': ('verify-tgk', E / '20261208-amb-mpt-depth/d8/fixture.json', E / '20261208-amb-mpt-depth/d8/proofs/r01.tgk'),
    'gkr-amb-fixed': ('verify-gkr', E / '20261207-amb-full-gkr/fixed/fixture.json', E / '20261207-amb-full-gkr/fixed/proofs/r01.gkr'),
    'rsg-basic-d6': ('verify-rsg', ROOT / 'fixtures/evm-bridge/depth6.json', E / '20261208-rs-gkr-layer1/depth6/proofs/r01.rsg'),
    'rsg-amb-fixed': ('verify-rsg', E / '20261208-rs-gkr-layer1/fixed/fixture.json', E / '20261208-rs-gkr-layer1/fixed/proofs/r01.rsg'),
}
# Root of the timed verify call (everything outside it, e.g. circuit construction and fixture parsing, is excluded).
VERIFY_ROOT = re.compile(r'tensor_gkr::verify|rs_gkr::verify|amb_gkr::verify_gkr')
# Components, matched outermost-first on the stack below VERIFY_ROOT.
COMPONENTS = [
    ('statement hash of circuit and inputs (compute_statement_hash; binding and again inside the verifier)', r'compute_statement_hash|verify_statement'),
    ('decode frame', r'read_arithmetic|read_field|::decode|from_bytes'),
    ('absorb circuit into transcript (SHAKE256 over the circuit encoding)', r'absorb_circuit|circuit_digest'),
    ('validate circuit wiring', r'validate_wiring'),
    ('GKR sumcheck rounds', r'verify_sumcheck|sumcheck|Sumcheck'),
    ('GKR wiring predicates (add/mul/... MLE at r)', r'wiring|predicate|eval_gate|evaluate_layer_mle|layer_eval|eq_eval|beta'),
    ('input MLE / public-input evaluation', r'input_mle|evaluate_mle|mle|InputBinding|public'),
    ('tensor opening check', r'tensor_open|opening|column|research_tensor'),
    ('DEEP / quotient identities', r'deep|quotient|W_r|poly_mul|fft'),
    ('FRI', r'research_fri|fri::'),
    ('Merkle / SHAKE256 hashing', r'merkle|keccak|sha3|Shake|shake'),
    ('field arithmetic (direct)', r'field::|FieldElement|Fp8|mul_mod|reduce'),
    ('allocation, copy and drop', r'malloc|_int_free|_int_malloc|cfree|drop_in_place|memmove|memset|memcpy'),
]
# Tried only when no component above matches any frame: self time of the GKR layer loop, where
# `compute_predicates` (wiring-predicate evaluation over every gate) and `fill_basis` are inlined.
FALLBACK = [
    ('GKR layer loop: wiring predicates and per-layer checks (inlined)', r'verify_transcript_reduction|fill_basis|input_opening'),
    ('kernel or unresolved frames', r'^\[unknown\]$|^0xffff'),
]


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def collapse(script_text):
    """`perf script` text (frames leaf first) -> Counter of 'root;...;leaf' stacks."""
    stacks, frames = Counter(), []
    for line in script_text.splitlines() + ['']:
        if not line.strip():
            if frames:
                stacks[';'.join(reversed(frames))] += 1
            frames = []
        elif line[0] in ' \t':
            parts = line.split(None, 1)
            sym = parts[1].rsplit(' (', 1)[0] if len(parts) > 1 else '[unknown]'
            frames.append(re.sub(r'\+0x[0-9a-f]+$', '', sym).replace(';', ':'))
    return stacks


def attribute(stacks):
    totals, inside = Counter(), 0
    for stack, n in stacks.items():
        frames = stack.split(';')
        root = next((i for i, f in enumerate(frames) if VERIFY_ROOT.search(f)), None)
        if root is None:
            totals['outside verify (build, parse, runtime)'] += n
            continue
        inside += n
        below = frames[root + 1:]
        name = next((c for f in below for c, rx in COMPONENTS if re.search(rx, f)), None) \
            or next((c for f in below for c, rx in FALLBACK if re.search(rx, f)), None)
        totals[name or ('verify body (self time)' if not below else 'unattributed')] += n
    return inside, totals


def main():
    argv = sys.argv[1:]
    arg = lambda name, default: argv[argv.index(name) + 1] if name in argv else default
    out, runs, freq = Path(argv[0]).resolve(), int(arg('--runs', 10)), arg('--freq', '4999')
    cases_arg = arg('--cases', None)
    if cases_arg is not None:
        selected_keys = [c.strip() for c in cases_arg.split(',') if c.strip()]
        unknown = [c for c in selected_keys if c not in CASES]
        if unknown:
            raise SystemExit(f'Unknown cases: {unknown}; valid: {list(CASES)}')
        selected_cases = {k: CASES[k] for k in selected_keys}
    else:
        selected_cases = CASES
    if '--analyze' not in argv:
        out.mkdir(parents=True, exist_ok=(cases_arg is not None))
        machine_path = out / 'machine.json'
        machine_info = json.loads(machine_path.read_text()) if (cases_arg is not None and machine_path.exists()) else {}
        merged_cases = dict(machine_info.get('cases', {}))
        for k, v in selected_cases.items():
            merged_cases[k] = [v[0], str(v[1].relative_to(ROOT)), str(v[2].relative_to(ROOT))]
        machine_info.update({
            'commit': machine_info.get('commit') or subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True, text=True, cwd=ROOT).stdout.strip(),
            'binary_sha256': sha256(BIN), 'perf': subprocess.run(['perf', '--version'], capture_output=True, text=True).stdout.strip(),
            'perf_event_paranoid': Path('/proc/sys/kernel/perf_event_paranoid').read_text().strip(),
            'cpu': 11, 'rayon_num_threads': 1, 'freq_hz': int(freq), 'call_graph': 'fp',
            'cases': merged_cases})
        if cases_arg is not None:
            machine_info['supplement_commit'] = subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True, text=True, cwd=ROOT).stdout.strip()
        machine_path.write_text(json.dumps(machine_info, indent=2) + '\n')
        for case, (op, fixture, proof) in selected_cases.items():
            d = out / case
            d.mkdir(exist_ok=True)
            for i in range(runs + 1):
                tag = 'warmup' if i == 0 else f'r{i:02d}'
                data = d / f'{tag}.perf.data'
                p = subprocess.run(['taskset', '-c', '11', 'perf', 'record', '-F', freq, '-g', '--call-graph', 'fp', '-o', str(data),
                                    '--', str(BIN), op, str(fixture), str(proof)], capture_output=True, text=True, cwd=ROOT,
                                   env=dict(os.environ, RAYON_NUM_THREADS='1'))
                line = next((l for l in p.stdout.splitlines() if l.startswith('{')), '{}')
                (d / f'{tag}.json').write_text(json.dumps({'exit': p.returncode, 'result': json.loads(line),
                                                           'perf_stderr': p.stderr[-2000:]}, indent=1) + '\n')
                if tag != 'warmup':
                    text = subprocess.run(['perf', 'script', '--no-inline', '-F', 'ip,sym', '-i', str(data)],
                                          capture_output=True, text=True).stdout
                    (d / f'{tag}.folded').write_text(''.join(f'{s} {n}\n' for s, n in sorted(collapse(text).items())))
                data.unlink()
                print(case, tag, p.returncode, json.loads(line).get('verdict'), flush=True)
    comp_path = out / 'components.json'
    report = json.loads(comp_path.read_text()) if comp_path.exists() else {}
    for case in selected_cases:
        d = out / case
        if not d.exists():
            continue
        stacks = Counter()
        for f in sorted(d.glob('r*.folded')):
            for l in f.read_text().splitlines():
                s, n = l.rsplit(' ', 1)
                stacks[s] += int(n)
        (out / f'{case}.folded').write_text(''.join(f'{s} {n}\n' for s, n in sorted(stacks.items())))
        with open(out / f'{case}.svg', 'w') as svg:  # inferno 0.12.8 (`cargo install inferno`)
            subprocess.run(['inferno-flamegraph', '--title', f'{case}: {CASES[case][0]}, all timed runs', str(out / f'{case}.folded')],
                           stdout=svg, check=True)
        inside, totals = attribute(stacks)
        timings = [json.loads((d / f'r{i:02d}.json').read_text())['result'] for i in range(1, runs + 1)]
        report[case] = {'samples_total': sum(stacks.values()), 'samples_inside_verify': inside,
                        'components_pct_of_verify': {k: round(100 * v / inside, 2) for k, v in totals.most_common()
                                                     if not k.startswith('outside')} if inside else {},
                        'samples_outside_verify': totals.get('outside verify (build, parse, runtime)', 0),
                        'accepted_runs': sum(1 for t in timings if t.get('verdict', {}).get('accepted')),
                        'verify_ms': sorted(t.get('verify_original_ms') or t.get('verify_total_ms') for t in timings)}
    (out / 'components.json').write_text(json.dumps(report, indent=2) + '\n')
    files = sorted(p for p in out.rglob('*') if p.is_file() and p.name != 'SHA256SUMS')
    (out / 'SHA256SUMS').write_text(''.join(f'{sha256(p)}  {p.relative_to(out)}\n' for p in files))
    print(json.dumps(report, indent=1))


if __name__ == '__main__':
    main()
