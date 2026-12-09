#!/usr/bin/env python3
"""Compare selected active FGCS table cells with frozen measurements and model outputs. Never edit TeX."""
import csv
import hashlib
import io
import json
import re
import sys
from fractions import Fraction
from pathlib import Path
from statistics import median

from check_keccacheck_capacity import build_rows
import package_revision
from revision_ledger import batch_row, core_svp_model, packed_fri_bytes

ROOT = Path(__file__).resolve().parents[1]
PAPER = ROOT / 'docs/paper'
PHASE0 = ROOT / 'output/publication-evidence/20261203-phase0'
GKR_CSV = ROOT / package_revision.CLOSURE / 'gkr/fips202/samples.csv'
COMPARISON = f'{package_revision.D8}:{package_revision.COMPARISON}.csv'
CAPACITY_CSV = ROOT / 'output/publication-evidence/20260429-093029/param-sweep/capacity_sweep.csv'


def table(source, label):
    marker = r'\label{tab:' + label + '}'
    if source.count(marker) != 1:
        raise ValueError(f'expected one active table: {label}')
    return source.split(marker, 1)[1].split(r'\end{table', 1)[0]


def row(source, key, column=0):
    matches = []
    for line in source.splitlines():
        line = line.strip()
        if line.endswith(r'\\') and '&' in line:
            cells = [c.strip().replace('{,}', '').replace(r'\,', '') for c in line[:-2].split('&')]
            if len(cells) > column and cells[column] == key:
                matches.append(cells)
    if len(matches) != 1:
        raise ValueError(f'expected one row for {key!r}, found {len(matches)}')
    return matches[0]


def tex_ratio(value):
    mantissa, exponent = f'{value:.2e}'.split('e')
    return rf'${mantissa} \times 10^{{{int(exponent)}}}$'


def audit(main, supplement, baseline_table, archive, comparator_csv, http, archived_capacity, revised_gkr_csv):
    checks = []

    def compare(name, printed, expected, source):
        expected = list(map(str, expected))
        printed = list(printed)
        checks.append(dict(quantity=name, source=source, printed=printed, expected=expected, match=printed == expected))

    timing = table(main, 'piuniv-bench')
    shapes = [archive['structure'][f'head-95b53d7/d{d}'] for d in (6, 8)]
    cells = [archive['cells'][f'head-95b53d7/d{d}'] for d in (6, 8)]
    historical = 'Phase 0 summary.json: head-95b53d7/d6 and /d8'
    for cell in cells:
        if (cell['timed']['prove_ms']['n'] != 30 or cell['timed']['bundle_check_ms']['n'] != 30
                or cell['peak_rss_mib']['n'] != 3 or len(cell['proof_bytes_json_pretty_bincode']) != 1
                or cell['gkr_verifier_result'] != ['Verification failed: invalid gate type Dummy in non-input layer 1']):
            raise ValueError('historical sample unit, encoding or verifier outcome changed')
    for stage, metric in [('GKR generation', 'prove_ms'), ('Binding check', 'bundle_check_ms')]:
        for display, stat in [('median', 'median'), ('SD', 'stdev')]:
            name = f'{stage} {display} (ms)'
            compare(name, row(timing, name)[1:], [f"{c['timed'][metric][stat]:.3f}" for c in cells], historical)
    name = 'Process peak RSS, median (MiB)'
    compare(name, row(timing, name)[1:], [f"{c['peak_rss_mib']['median']:.3f}" for c in cells], historical)
    for name, key in [('Emitted layers', 'layers'), ('Emitted gates (including inputs)', 'total_gates')]:
        compare(name, row(timing, name)[1:], [s[key] for s in shapes], historical)
    sizes = [c['proof_bytes_json_pretty_bincode'][0] for c in cells]
    for n, name in enumerate(['Pretty JSON bundle (bytes)', 'Bincode bundle (bytes)']):
        compare(name, row(timing, name)[1:], [s[n] for s in sizes], historical)
    new = table(main, 'gkr-revision')
    accepted = {6: [], 8: []}
    for r in csv.DictReader(io.StringIO(revised_gkr_csv)):
        d = int(r['depth'])
        if (d not in accepted or r['scenario'] != 'bridge_fixture_gkr_only' or r['variant'] != 'basic'
                or r['seed'] != '42' or r['statement_hash_check_ok'] != 'True' or r['gkr_public_verify_ok'] != 'True'):
            raise ValueError('unexpected fixture or unaccepted revised GKR observation')
        accepted[d].append(r)
    for samples in accepted.values():
        if (len(samples) != 10 or {int(r['block']) for r in samples} != set(range(1, 11))
                or len({(r['binary_proof_sha3_256'], r['proof_bundle_bincode_bytes']) for r in samples}) != 1):
            raise ValueError('missing repeat or inconsistent proof bytes for revised GKR fixture')
    source = 'gkr/fips202/samples.csv: accepted seed-42 public GKR, 10 repeats per depth'
    for name, metric in [('GKR generation (ms)', 'gkr_prove_ms'), ('Public GKR verification (ms)', 'gkr_public_verify_ms'),
                         ('Statement binding check (ms)', 'statement_hash_check_ms')]:
        compare('Revised: ' + name, row(new, name)[1:],
                [f'{median(float(r[metric]) for r in samples):.2f}' for samples in accepted.values()], source)
    compare('Revised: Bincode bundle (bytes)', row(new, 'Bincode bundle (bytes)')[1:],
            [samples[0]['proof_bundle_bincode_bytes'] for samples in accepted.values()], source)
    inventory = table(main, 'implementation-status')
    for name in ('RLP', 'MPT', 'Keccak', 'Finality'):
        compare(name + ' gates', row(inventory, name)[1:3], [next(part['gates'] for part in s['subcircuits'] if part['name'] == name.lower()) for s in shapes], historical)
    compare('Merged gates', row(inventory, 'Merged')[1:3], [s['total_gates'] for s in shapes], historical)

    if r'\input{figs/fig_backend_stress.tex}' not in table(main, 'sota'):
        raise ValueError('active comparator table no longer uses the audited input')
    compare('Group A: generation / binding / binary bytes', row(baseline_table, 'LatticeBridge')[2:], [
        *(' / '.join(f"{c['timed'][metric]['median']:.3f}" for c in cells) for metric in ('prove_ms', 'bundle_check_ms')),
        f'{sizes[0][1]} (bincode)' if sizes[0][1] == sizes[1][1] else 'different encodings at the two depths'], historical)
    data = {(s['baseline'], s['fixture_id']): s for s in csv.DictReader(io.StringIO(comparator_csv))}
    for name, system, depths, status in [('SuperNeo', 'superneo_native', (6, 8), 'NativeMeasured'), ('Symphony', 'symphony_native', (6, 8), 'NativeMeasured'),
                                         ('HyperNova/ProtoStar', 'hypernova', (6,), 'PaperCostModel'), ('Keccacheck-style', 'keccacheck', (6,), 'PaperCostModel')]:
        subset = [data[system, f'depth{d}'] for d in depths]
        if any(s['status'] != status or s['proof_bytes'] != subset[0]['proof_bytes'] for s in subset):
            raise ValueError(f'position or meaning of comparator row changed: {system}')
        compare(name + ': generation / check / bytes', row(baseline_table, name)[2:], [
            *(' / '.join(f'{float(s[k]):.1f}' for s in subset) for k in ('prover_ms', 'verifier_ms')), subset[0]['proof_bytes']], COMPARISON)

    sensitivity = table(main, 'sensitivity')
    for q in (24, 96, 128, 147, 160):
        name = f'$Q={q}$'
        compare(name, row(sensitivity, name, 1)[2:3], [f'{packed_fri_bytes(q, 26)/1024:.1f} KiB'], 'revision_ledger: packed, k=26')
    for log_blowup, k, q in [(2, 24, 293), (3, 25, 195), (5, 27, 117)]:
        name = rf'$\rho=1/{2**log_blowup}$'
        compare(name, row(sensitivity, name)[1:3], [f'$n_0={k}$, $Q={q}$', f'{packed_fri_bytes(q,k,log_blowup=log_blowup)/1024:.1f} KiB'], 'packed layout; 22 folds at variant rate')
    for b in (1, 4, 16, 64):
        item = batch_row(b)
        compare(f'B={b}', row(sensitivity, f'$B={b}$')[1:3], [f"$n_0={item['log_domain']}$", f"{round(Fraction(item['bytes_per_transfer_exact']))} B"], 'revision_ledger: coefficient-slot model')
    capacity = table(main, 'keccacheck-capacity')
    for item in build_rows(ring_degree=4096, modulus_bits=61, decomposition_base=2**32, coordinates_per_constraint=16):
        raw = item.profile == 'raw-bitsliced'
        name = 'Raw bitsliced' if raw else 'Keccacheck model'
        by_profile = '\n'.join(x for x in capacity.splitlines() if x.startswith(name + ' '))
        compare(f'{name}, K={item.permutations}', row(by_profile, str(item.permutations), 1)[2:],
                [f"{item.total_cost} {'muls' if raw else 'constraints'}", item.message_coordinates, tex_ratio(item.coordinate_capacity_ratio)], 'check_keccacheck_capacity: model totals, not emitted gates')

    boundary_a, scenario = table(main, 'capacity').split('Hypothetical D8 coordinate ledger (not executed)')
    historical_rows = {(int(r['ring_degree_d']), int(r['modulus_q_bits'])): r for r in csv.DictReader(io.StringIO(archived_capacity)) if r['depth'] == '6'}
    for d in (512, 1024, 2048, 4096, 6144):
        record = historical_rows[d, 61]
        base, cap = int(record['m_final']), int(record['B_obs'])
        compare(f'Boundary A, d={d}', row(boundary_a, str(d))[1:], [61, tex_ratio(base/cap), r'\checkmark', base], '20260429-093029/param-sweep/capacity_sweep.csv: D6; sizing only')
    for d, q_bits in [(4096, 61), (4096, 77), (6144, 61)]:
        by_degree = '\n'.join(line for line in scenario.splitlines() if line.startswith(str(d) + ' '))
        width = 4_210_944  # The table's stated hypothetical input, not the m_final of the archived D8 sweep.
        ratio = width / (d * (1 << q_bits) // (2 << 32))
        compare(f'D8 scenario, d={d}, bits={q_bits}', row(by_degree, str(q_bits), 1)[2:], [tex_ratio(ratio), r'\checkmark', width], 'coordinate-capacity formula conditional on the assumed D8 width')

    admissions = table(main, 'admission-dos')
    for title, w in [('Valid-expensive D8', 'valid-but-expensive-depth8'), ('Replay', 'replay-payload'), ('Oversized', 'oversized-proof'),
                     ('High entropy', 'high-entropy-random'), ('Saturated partition', 'saturated-partition'), ('Malformed (RLP-labelled)', 'rlp-bomb-malformed')]:
        counts = http[w]
        others = ', '.join(f'{k}: {v}' for k,v in sorted(counts.items()) if k not in ('200','None'))
        compare(title, row(admissions, title)[1:], [sum(counts.values()), counts.get('200',0), others, counts.get('None',0), 'Unknown','Unknown'], '20260822 client_status_summary.json: ' + w)
    floor = table(main, 'onchain-feasibility')
    for title, n in [('D8 bincode', sizes[1][1]), ('D8 pretty JSON', sizes[1][0]), ('P128 one-transfer model', batch_row(1)['component_bytes_per_batch'])]:
        compare(title+' floor (M gas)', row(floor, f'{title}, {n} B')[1:], [f'{p*n/1e6:.2f}' for p in (10,40)], 'cited floor-price scenarios; excludes base/verification')
    svp = table(supplement, 's-msis')
    for item in core_svp_model()['rows']:
        d, rank = str(item['d']), str(item['rank'])
        by_degree = '\n'.join(line for line in svp.splitlines() if line.startswith(d + ' &'))
        compare(f'core-SVP model d={d}, rank={rank}', row(by_degree, rank, 1)[2:],
                [item['w'], item['b'], *(f'$2^{{{round(item[k])}}}$' for k in ('log2_classical_cost', 'log2_quantum_cost'))],
                'revision_ledger: geometric-series model; enough columns assumed, not an estimator run')
    return checks


STRICT_SCALING = ROOT / 'docs/experiments/benchmark-evidence/20261205T124510Z-strict-fold-scaling'


def strict_scaling(main):
    """Rows of tab:strict-scaling against the raw per-process JSON lines of the sealed capture."""
    checks, body = [], table(main, 'strict-scaling')
    points = {}
    for name in ('width.jsonl', 'batch-chain1.jsonl', 'batch-chain2.jsonl'):
        for line in (STRICT_SCALING / name).read_text().splitlines():
            r = json.loads(line)
            points.setdefault((r['circuit'], r['batch']), r)  # batch files repeat B=1; first wins
    for circuit, batch, source in [('chain:1', 1, 'batch-chain1'), ('chain:7', 1, 'width'), ('wide:3', 1, 'width'),
                                   ('chain:1', 2, ''), ('chain:1', 8, ''), ('chain:1', 32, ''), ('chain:2', 16, '')]:
        r = points[(circuit, batch)] if source != 'batch-chain1' else json.loads(
            (STRICT_SCALING / 'batch-chain1.jsonl').read_text().splitlines()[0])
        expected = [r['width_columns'], round(r['l2_frame_bytes'] / batch), f"{median(r['l2_produce_ms']):.1f}",
                    f"{median(r['l2_verify_ms']):.1f}", f"{r['peak_rss_kib'] / 1024:.1f}"]
        title = f"{circuit.replace(':', '-')}, {batch}"
        checks.append(dict(quantity=f'strict scaling {title}', source=str(STRICT_SCALING.relative_to(ROOT)),
                           printed=row(body, title)[1:], expected=list(map(str, expected)),
                           match=row(body, title)[1:] == list(map(str, expected))))
    return checks


def main():
    manuscript = (PAPER/'main.tex').read_text(encoding='utf-8-sig')
    supplement = (PAPER/'supplementary.tex').read_text(encoding='utf-8')
    group = (PAPER/'figs/fig_backend_stress.tex').read_text(encoding='utf-8')
    comparison = package_revision.git(ROOT, 'cat-file', 'blob', COMPARISON).decode('utf-8')
    summary = json.loads((PHASE0/'summary.json').read_bytes())
    http = json.loads((ROOT/'output/publication-evidence/20260822-admission-dos/client_status_summary.json').read_bytes())
    checks = audit(manuscript, supplement, group, summary, comparison, http, CAPACITY_CSV.read_text(), GKR_CSV.read_text())
    checks += strict_scaling(manuscript)
    report = dict(scope='selected numeric table rows only; not a TeX renderer, proof audit or new measurement',
                  main_tex_sha256=hashlib.sha256((PAPER/'main.tex').read_bytes()).hexdigest(),
                  supplementary_tex_sha256=hashlib.sha256((PAPER/'supplementary.tex').read_bytes()).hexdigest(),
                  included_comparator_tex_sha256=hashlib.sha256((PAPER/'figs/fig_backend_stress.tex').read_bytes()).hexdigest(),
                  diagram_files=re.findall(r'\\includegraphics(?:\[[^]]*\])?\{([^{}]+)\}',manuscript),
                  rows_checked=len(checks), mismatches=sum(not c['match'] for c in checks), checks=checks)
    print(json.dumps(report, indent=2))
    return int(report['mismatches'] != 0)


if __name__ == '__main__':
    sys.exit(main())
