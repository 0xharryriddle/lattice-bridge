#!/usr/bin/env python3
"""Compare width scenarios, or run the genuine pinned Euclidean SIS cost estimator under Sage."""
import argparse
import hashlib
import json
from math import e, floor, log2, pi
from pathlib import Path
import platform
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from revision_ledger import core_svp_model

PIN = '67e4e7d7f658b572128c22698a0fb6226e1e8358'
ZIP_SHA256 = 'cad30adae2fab7ed6015cb3ed4e31e4b09feb9d0a3dd345bfd816f9643521cd9'
SAGE_VERSION = '10.10'
Q = 340282366920937405690175932772082720769
GAMMA = 65536
B2 = 546000000
BOUND = 2 * GAMMA * B2
# The first three isolate the three Table S3 degree/rank cases at the same generous width.
SCENARIOS = (('s3-degree-variant', 2048, 1, 65536), ('s3-target', 4096, 1, 65536),
             ('s3-rank-variant', 4096, 2, 65536), ('five-ring-columns', 4096, 1, 20480),
             ('one-coordinate-past-five', 4096, 1, 20481), ('two-ring-columns', 4096, 1, 8192))
CALLS = ('SIS.lattice(P)', 'SIS.lattice(P, red_cost_model=RC.ADPS16)',
         'SIS.lattice(P, red_cost_model=ADPS16(mode="quantum"))')


def paper_gsa(n, m, free):
    """Paper exponent w, not upstream's w-1. Never borrow a wider sublattice."""
    if free['w'] <= m:
        return {k: free[k] for k in ('b', 'w', 'log2_length', 'log2_classical_cost', 'log2_quantum_cost')}
    volume_term = n * log2(Q) / m
    if volume_term < log2(BOUND):
        # At b >= the ledger threshold the decreasing delta makes the optimal w grow.
        # If its initial optimum already exceeds m, the constrained optimum is w=m.
        for b in range(free['b'], m + 1):
            log_delta = (log2(b / (2*pi*e)) + log2(pi*b)/b) / (2*(b-1))
            length = m * log_delta + volume_term
            if length <= log2(BOUND):
                return {'b': b, 'w': m, 'log2_length': length,
                        'log2_classical_cost': 292*b/1000, 'log2_quantum_cost': 265*b/1000}
    return {'b': None, 'w': None, 'reason': 'no admissible (b,w) in this GSA model; not a hardness result'}


def scenarios():
    ledger = core_svp_model()
    if ledger['modulus_decimal'] != str(Q) or ledger['beta'] != BOUND:
        raise ValueError('revision_ledger uses different parameters')
    unrestricted = {(r['d'], r['rank']): r for r in ledger['rows']}
    rows = []
    for name, d, rank, width in SCENARIOS:
        n = d * rank
        rings = (width + d - 1) // d
        m = d * rings
        free = unrestricted[d, rank]
        # Arithmetic evaluation of sis_lattice.py:32-47,82-89, not a Sage result.
        w = min(floor(2*n*log2(Q) / log2(BOUND)), m)
        rows.append({'scenario': name, 'ring_degree': d, 'module_rank': rank,
                     'coordinate_width_scenario': width, 'ring_columns': rings,
                     'parameters': {'n': n, 'q_decimal': str(Q), 'length_bound': BOUND,
                                    'm': m, 'norm': 2, 'tag': name},
                     'enough_columns_for_table_s3_optimum': free['w'] <= m,
                     'paper_gsa': paper_gsa(n, m, free),
                     'upstream_equation_arithmetic_only': {'capped_dimension': w,
                         'required_log2_delta': (log2(BOUND) - n*log2(Q)/w)/(w-1)}})
    return rows


def sage_run(path, rows):
    # Authenticate the bytes used for the import, not merely a tag or installed package name.
    with path.open('rb') as source:
        if hashlib.file_digest(source, 'sha256').hexdigest() != ZIP_SHA256:
            raise SystemExit('source SHA-256 mismatch; expected the captured upstream ZIP')
        source.seek(0)
        with ZipFile(source) as archive, TemporaryDirectory() as tmp:
            if archive.comment != PIN.encode('ascii'):
                raise SystemExit('Git archive commit mismatch')
            try:
                from sage.version import version
            except ModuleNotFoundError as exc:
                if exc.name != 'sage':
                    raise
                raise SystemExit('SageMath 10.10 required; no SIS estimator was run') from None
            if version != SAGE_VERSION:
                raise SystemExit(f'SageMath {SAGE_VERSION} required, found {version}')
            archive.extractall(tmp, (f for f in archive.namelist() if f.startswith('estimator/')))
            sys.path.insert(0, tmp)
            import estimator
            if Path(estimator.__file__).resolve() != Path(tmp).resolve() / 'estimator/__init__.py':
                raise RuntimeError('import did not resolve to the verified source')
            from estimator import RC, SIS
            from estimator.reduction import ADPS16
            from sage.all import RR, ZZ, log, oo
            import scipy

            for row in rows:
                p = row['parameters']
                P = SIS.Parameters(n=ZZ(p['n']), q=ZZ(p['q_decimal']), length_bound=ZZ(p['length_bound']),
                                   m=ZZ(p['m']), norm=2, tag=p['tag'])
                estimates = {}
                for call, model in zip(CALLS, (None, RC.ADPS16, ADPS16(mode='quantum'))):
                    cost = SIS.lattice(P) if model is None else SIS.lattice(P, red_cost_model=model)
                    # Do not float(rop): even finite costs can exceed the binary64 exponent range.
                    entry = {'raw_fields': {k: str(v) for k, v in cost.items()},
                             'finite_rop': bool(cost['rop'] != oo),
                             'log2_rop': None if cost['rop'] == oo else float(log(RR(cost['rop']), 2)),
                             'log2_red': None if cost['red'] == oo else float(log(RR(cost['red']), 2))}
                    paper = row['paper_gsa']
                    if entry['finite_rop'] and paper['b'] is not None:
                        entry['b_minus_paper_b'] = int(cost['beta']) - paper['b']
                        entry['d_minus_paper_w'] = int(cost['d']) - paper['w']
                    estimates[call] = entry
                row['estimates'] = estimates
            return {'sage': version, 'python': platform.python_version(), 'scipy': scipy.__version__,
                    'real_field_precision_bits': int(RR.precision()), 'architecture': platform.machine()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--source-zip', type=Path, help='run with sage -python using the captured Git archive')
    mode.add_argument('--model-only', action='store_true', help='independent Table S3 arithmetic; never run SIS.lattice')
    args = parser.parse_args()
    rows = scenarios()
    runtime = sage_run(args.source_zip, rows) if args.source_zip else None
    print(json.dumps({'kind': 'pinned_sage_estimator' if runtime else 'independent_arithmetic_only',
                      'estimator_executed': runtime is not None, 'runtime': runtime,
                      'upstream_commit': PIN, 'upstream_source_zip_sha256': ZIP_SHA256,
                      'parameter_budgets': {'gamma_ext_assumed_not_derived': GAMMA,
                                            'B2_assumed_not_verifier_enforced': B2,
                                            'length_bound_2_times_gamma_ext_times_B2': BOUND},
                      'requested_estimator_calls': CALLS,
                      'scope': 'Synthetic widths only: m = d * ceil(width / d), not verifier exports. '
                               'Generic flattened Euclidean SIS cost models; no matrix, keys, reduction run, '
                               'Module-SIS structure, extractor, or P128 security bound.',
                      'scenarios': rows}, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
