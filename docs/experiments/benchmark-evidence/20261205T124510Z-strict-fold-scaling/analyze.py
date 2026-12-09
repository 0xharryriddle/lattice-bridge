"""Summarise the strict Layer-2 scaling grid and test simple models on held-out points.

Run beside the *.jsonl files: python3 -IB analyze.py | cmp - summary.json
Scope: LB-TGK-2 originals + LB-FLD-2 strict fold on small public circuits, one thread, this host.
No P128, octic-field, CRT or DEEP opening path is exercised; nothing here extrapolates to P128.
"""
import json
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
RING = 192  # bytes per Goldilocks ring element in the final opening


def load(name):
    rows = [json.loads(line) for line in (HERE / name).read_text().splitlines()]
    assert all(not r.get('failed') for r in rows), name
    return rows


def lstsq(xs, ys):
    """Ordinary least squares y = X b for small dense X (normal equations, exact enough here)."""
    k = len(xs[0])
    a = [[sum(x[i] * x[j] for x in xs) for j in range(k)] for i in range(k)]
    b = [sum(x[i] * y for x, y in zip(xs, ys)) for i in range(k)]
    for c in range(k):  # Gauss-Jordan
        p = max(range(c, k), key=lambda r: abs(a[r][c]))
        a[c], a[p], b[c], b[p] = a[p], a[c], b[p], b[c]
        for r in range(k):
            if r != c:
                f = a[r][c] / a[c][c]
                a[r] = [u - f * v for u, v in zip(a[r], a[c])]
                b[r] -= f * b[c]
    return [b[i] / a[i][i] for i in range(k)]


def next_pow2(n):
    return 1 << (n - 1).bit_length()


def point(r):
    return {'circuit': r['circuit'], 'batch': r['batch'], 'width_columns': r['width_columns'],
            'l1_frame_bytes': r['l1_frame_bytes'], 'l2_frame_bytes': r['l2_frame_bytes'],
            'l2_bytes_per_transfer': round(r['l2_frame_bytes'] / r['batch']),
            'opening_share': round(RING * r['width_columns'] / r['l2_frame_bytes'], 4),
            'l1_prove_ms_median': round(median(r['l1_prove_ms']), 3),
            'l1_verify_ms_median': round(median(r['l1_verify_ms']), 3),
            'adapter_ms_median': round(median(r['adapter_ms']), 3),
            'l2_produce_ms_median': round(median(r['l2_produce_ms']), 3),
            'l2_produce_ms_min_max': [round(min(r['l2_produce_ms']), 3), round(max(r['l2_produce_ms']), 3)],
            'l2_verify_ms_median': round(median(r['l2_verify_ms']), 3),
            'l2_verify_ms_min_max': [round(min(r['l2_verify_ms']), 3), round(max(r['l2_verify_ms']), 3)],
            'peak_rss_mib': round(r['peak_rss_kib'] / 1024, 1), 'reps': r['reps']}


def held_out(name, fit_rows, test_rows, features, target):
    coef = lstsq([features(r) for r in fit_rows], [target(r) for r in fit_rows])
    pred = lambda r: sum(c * f for c, f in zip(coef, features(r)))
    errs = [{'point': f"{r['circuit']} B={r['batch']}", 'observed': round(target(r), 3),
             'predicted': round(pred(r), 3), 'relative_error': round(pred(r) / target(r) - 1, 4)} for r in test_rows]
    return {'model': name, 'fit_points': len(fit_rows), 'coefficients': [round(c, 6) for c in coef],
            'held_out': errs, 'max_abs_relative_error': max(abs(e['relative_error']) for e in errs)}


def main():
    width = load('width.jsonl')
    b1, b2 = load('batch-chain1.jsonl'), load('batch-chain2.jsonl')
    chain = [r for r in width if r['circuit'].startswith('chain')]
    wide = [r for r in width if r['circuit'].startswith('wide')]
    med = lambda key: lambda r: median(r[key])
    # Bytes are exact: verify() rejects any length other than the implemented frame_size.
    # Check the per-fold increment is constant within each batch series.
    increments = {}
    for name, rows in (('chain:1', b1), ('chain:2', b2)):
        per = [(r['l2_frame_bytes'] - rows[0]['l2_frame_bytes']) / (r['batch'] - 1) for r in rows[1:]]
        assert len(set(per)) == 1, (name, per)
        increments[name] = int(per[0])
    models = [
        # Width (B=1): fit on the chain family, predict the structurally different wide family.
        held_out('l2_produce_ms ~ a*next_pow2(width) + b*width', chain, wide,
                 lambda r: [next_pow2(r['width_columns']), r['width_columns']], med('l2_produce_ms')),
        held_out('l2_verify_ms ~ a*next_pow2(width) + b*width', chain, wide,
                 lambda r: [next_pow2(r['width_columns']), r['width_columns']], med('l2_verify_ms')),
        held_out('peak_rss_kib ~ c + b*width', chain, wide,
                 lambda r: [1, r['width_columns']], lambda r: r['peak_rss_kib']),
        # Batch: fit on B in {2,4,8}, predict B in {16,32} (chain:1) and {16} (chain:2). B=1 has no NIFS step.
        held_out('chain:1 l2_produce_ms ~ c + b*B', [r for r in b1 if 2 <= r['batch'] <= 8],
                 [r for r in b1 if r['batch'] > 8], lambda r: [1, r['batch']], med('l2_produce_ms')),
        held_out('chain:1 l2_verify_ms ~ c + b*B', [r for r in b1 if 2 <= r['batch'] <= 8],
                 [r for r in b1 if r['batch'] > 8], lambda r: [1, r['batch']], med('l2_verify_ms')),
        held_out('chain:2 l2_produce_ms ~ c + b*B', [r for r in b2 if 2 <= r['batch'] <= 8],
                 [r for r in b2 if r['batch'] > 8], lambda r: [1, r['batch']], med('l2_produce_ms')),
        held_out('chain:2 l2_verify_ms ~ c + b*B', [r for r in b2 if 2 <= r['batch'] <= 8],
                 [r for r in b2 if r['batch'] > 8], lambda r: [1, r['batch']], med('l2_verify_ms')),
    ]
    return {'scope': 'Strict research profile only (LB-TGK-2 over M61 + LB-FLD-2 Goldilocks v4 fold with full final '
                     'opening), small public circuits, one Rayon thread, this host. Not P128, not an AMB relation, '
                     'not a bridge throughput. Do not extrapolate to P128 or to the AMB fixture.',
            'grid': {'width_B1': [point(r) for r in width], 'batch_chain1': [point(r) for r in b1],
                     'batch_chain2': [point(r) for r in b2]},
            'bytes': {'rule': 'L2 frame length equals strict::frame_size (verify rejects any other length)',
                      'per_added_fold_bytes': increments,
                      'note': 'B=1 frame is dominated by the 192-byte-per-column final opening; each added original '
                              'adds a fixed per-fold trace and shares one opening.'},
            'models': models}


if __name__ == '__main__':
    print(json.dumps(main(), indent=2))
