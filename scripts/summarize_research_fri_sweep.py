#!/usr/bin/env python3
"""Summarize a complete standalone FRI verifier sweep from its original CSV bytes."""
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True  # Keep even the sibling ledger import read-only.

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
from statistics import median, stdev

from revision_ledger import packed_fri_bytes


LOG_DOMAIN = 9
FOLDS = LOG_DOMAIN - 4
QUERIES = (24, 96, 128, 147, 160)
SAMPLES = 10
FIXTURE = {'component': 'plain-univariate-binary-fri', 'fixture': '512pt-c*x^31+x^4+11-v1',
           'log_domain': LOG_DOMAIN, 'degree_bound_exclusive': 32}
NUMERIC = ('log_domain', 'degree_bound_exclusive', 'configured_queries', 'sample', 'checked_queries',
           'authenticated_paths', 'encoded_bytes', 'verify_ns')
COLUMNS = {'component', 'fixture', 'input_root_hex', 'proof_sha3_256', *NUMERIC}

# research_fri/mod.rs component wire v1: header, (root, challenge) per fold, final constant.
FIXED_BYTES = 297 + 128 * FOLDS + 64
# Each draw carries its u64 position, two full Fp8 values per fold, and a full Merkle path.
BYTES_PER_DRAW = 8 + sum(2 * 64 + (LOG_DOMAIN - layer - 1) * 64 for layer in range(FOLDS))


def summarize(raw):
    reader = csv.reader(io.StringIO(raw.decode('utf-8'), newline=''), strict=True)
    fields = next(reader, [])
    if len(fields) != len(COLUMNS) or set(fields) != COLUMNS:
        raise ValueError('CSV header must contain each column exactly once: ' + ', '.join(sorted(COLUMNS)))

    root = None
    groups = {}
    observations = []
    for values in reader:
        line = reader.line_num
        if len(values) != len(fields):
            raise ValueError(f'CSV line {line}: expected {len(fields)} fields, got {len(values)}')
        row = dict(zip(fields, values))
        for key in NUMERIC:
            text = row[key]
            if not (text.isascii() and text.isdecimal()):
                raise ValueError(f'CSV line {line}: {key} must be an unsigned decimal integer')
            row[key] = int(text)
        for key, expected in FIXTURE.items():
            if row[key] != expected:
                raise ValueError(f'CSV line {line}: expected {key}={expected!r}')
        if not re.fullmatch('[0-9a-f]{128}', row['input_root_hex']):
            raise ValueError(f'CSV line {line}: invalid input_root_hex')
        if root is None:
            root = row['input_root_hex']
        elif root != row['input_root_hex']:
            raise ValueError(f'CSV line {line}: input root changed within sweep')
        if not re.fullmatch('[0-9a-f]{64}', row['proof_sha3_256']):
            raise ValueError(f'CSV line {line}: invalid proof_sha3_256')

        q, sample, ns = row['configured_queries'], row['sample'], row['verify_ns']
        if q not in QUERIES or not 1 <= sample <= SAMPLES:
            raise ValueError(f'CSV line {line}: unexpected Q={q}, sample={sample}')
        if row['checked_queries'] != q or row['authenticated_paths'] != q * FOLDS:
            raise ValueError(f'CSV line {line}: verifier counts do not match Q={q}, folds={FOLDS}')
        if not 0 < ns < 1 << 128:  # The producer emits Duration::as_nanos() as a u128.
            raise ValueError(f'CSV line {line}: verify_ns must be a positive u128')
        if q not in groups:
            groups[q] = row, {}
        first, times = groups[q]
        if row['proof_sha3_256'] != first['proof_sha3_256'] or row['encoded_bytes'] != first['encoded_bytes']:
            raise ValueError(f'CSV line {line}: proof digest or frame size changed within Q={q}')
        if sample in times:
            raise ValueError(f'CSV line {line}: duplicate Q={q}, sample={sample}')
        times[sample] = ns
        observations.append({'configured_queries': q, 'sample': sample, 'verify_ns': ns})

    missing = [q for q in QUERIES if q not in groups]
    if missing:
        raise ValueError(f'missing Q groups: {missing}')
    if len({first['proof_sha3_256'] for first, _ in groups.values()}) != len(groups):
        raise ValueError('one proof digest identifies different Q frames')
    per_q = []
    for q, (first, times) in groups.items():
        if len(times) != SAMPLES:
            raise ValueError(f'Q={q}: expected samples 1..{SAMPLES}, got {sorted(times)}')
        size = first['encoded_bytes']
        wire = FIXED_BYTES + q * BYTES_PER_DRAW
        if size != wire:
            raise ValueError(f'Q={q}: encoded_bytes={size} disagrees with component wire v1 ({wire})')
        packed = packed_fri_bytes(q, LOG_DOMAIN)
        ns = times.values()
        per_q.append({
            'configured_queries': q, 'proof_sha3_256': first['proof_sha3_256'], 'sample_count': len(times),
            'checked_queries_per_sample': first['checked_queries'],
            'authenticated_paths_per_sample': first['authenticated_paths'],
            'verify_ns': {'median': median(ns), 'sample_sd': stdev(ns), 'min': min(ns), 'max': max(ns)},
            'encoded_bytes': size, 'component_wire_v1_bytes': wire,
            'same_domain_packed_model_bytes': packed, 'wire_minus_packed_model_bytes': size - packed,
        })
    return {
        'schema': 'research-fri-verifier-sweep/v1', 'raw_csv_sha256': hashlib.sha256(raw).hexdigest(),
        'scope': 'Standalone verifier timings on one reported proof frame per Q. Counts are draws and paths, '
                 'not evidence of unique positions or independent trials. Packed bytes model k=9, not P128 '
                 'at k=26. No bridge, service, authorization or end-to-end security result.',
        **FIXTURE, 'input_root_hex': root, 'sample_count': len(observations),
        'per_q': per_q, 'observations': observations,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('samples_csv', type=Path)
    args = parser.parse_args()
    try:
        report = summarize(args.samples_csv.read_bytes())
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
