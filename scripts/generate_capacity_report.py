#!/usr/bin/env python3
"""Report the M6 sizing model from captured rows without running a sweep."""
import argparse
import csv
import json
import math
from pathlib import Path
import shutil


MODEL = 'capacity_sizing_model'
RECORDED = 'recorded_model'
DERIVED = 'legacy_depth_derived'
LEGACY_FIELDS = {'timestamp', 'scenario', 'depth', 'seed', 'ring_degree_d', 'modulus_q_bits',
                 'decomposition_base', 'm_final', 'B_obs', 'max_m_by_calldata', 'norm_slack',
                 'capacity_ok', 'compression_ratio', 'calldata_bytes'}
FIELDS = ('ring_degree_d', 'modulus_q_bits', 'depth', 'B_obs', 'norm_slack',
          'compression_ratio', 'capacity_ok', 'm_final', 'base_constraints', 'depth_penalty',
          'mpt_depth', 'decomposition_base', 'scenario', 'seed', 'timestamp',
          'estimated_calldata_bytes', 'schema_version', 'evidence_kind', 'numerator_source', 'source')


def decode_row(row, *, from_csv):
    if not isinstance(row, dict) or 'schema' in row:
        raise ValueError('unrecognized capacity record')

    def uint(key, bits=64):
        value = row.get(key)
        # Historical B_obs is a decimal string because it can exceed u64.
        if (from_csv or bits == 128) and isinstance(value, str) and value.isascii() and value.isdecimal():
            value = int(value)
        if type(value) is not int or not 0 <= value < 1 << bits:
            raise ValueError(f'{key}: expected exact unsigned {bits}-bit integer')
        return value

    def ratio(key, expected):
        value = row.get(key)
        if from_csv and isinstance(value, str):
            value = float(value)
        # Both writers preserve the producer's IEEE-754 value, not the rounded Markdown display.
        if type(value) not in (int, float) or not math.isfinite(value) or value != expected:
            raise ValueError(f'{key} does not reconcile with the modeled count and exact B_obs')
        return value

    normalized_csv = from_csv and 'numerator_source' in row
    legacy = 'schema_version' not in row or (from_csv and row['schema_version'] == '')
    source = DERIVED if legacy else RECORDED
    if 'numerator_source' in row and row['numerator_source'] != source:
        raise ValueError('unknown or conflicting numerator_source')
    if legacy:
        if row.get('evidence_kind') not in (None, '') or (not normalized_csv and row.keys() - LEGACY_FIELDS):
            raise ValueError('unversioned record does not match the legacy writer')
    elif uint('schema_version') != 2 or row.get('evidence_kind') != MODEL:
        raise ValueError('unsupported schema_version or evidence_kind')

    depth, d, qbits = uint('depth'), uint('ring_degree_d'), uint('modulus_q_bits')
    bound = uint('B_obs', 128)
    if not d or not bound or qbits >= 128:
        raise ValueError('expected positive d, positive B_obs and representable q_bits')
    if 'max_m_by_calldata' in row and uint('max_m_by_calldata', 128) != bound:
        raise ValueError('conflicting recorded capacity bounds')
    # The old combined CSV omitted B, scenario, seed, timestamp and byte estimates.
    decomp = None
    if not (from_csv and legacy) or row.get('decomposition_base') not in (None, ''):
        decomp = uint('decomposition_base')
        if not decomp or bound != d * (1 << qbits) // (2 * decomp):
            raise ValueError('B_obs does not match floor(d * 2^q_bits / (2 * B))')

    raw_m = uint('m_final')
    base = raw_m if legacy and not normalized_csv else uint('base_constraints')
    mpt = None if legacy else uint('mpt_depth')
    # The unversioned writer stored base in m_final and did not record counter depth.
    penalty = 70_000 * max(0, (depth if legacy else mpt) - 6)
    modeled = base + penalty
    if (not legacy or normalized_csv) and raw_m != modeled:
        raise ValueError('m_final does not match base_constraints plus the depth penalty')
    if (('depth_penalty' in row and uint('depth_penalty') != penalty) or
            (legacy and normalized_csv and row.get('mpt_depth') not in (None, ''))):
        raise ValueError('inconsistent recorded depth evidence')
    fits = modeled <= bound
    flag = row.get('capacity_ok')
    if from_csv and isinstance(flag, str):
        flag = {'true': True, '1': True, 'yes': True, 'false': False, '0': False, 'no': False}.get(flag.lower())
    if flag is not fits:
        raise ValueError('capacity_ok disagrees with the integer count and bound')
    slack = ratio('norm_slack', float(modeled) / float(bound))
    compression = ratio('compression_ratio', float(bound) / float(modeled) if modeled and fits else 0.0)

    byte_key = 'calldata_bytes' if legacy and not normalized_csv else 'estimated_calldata_bytes'
    estimate = None
    if not (from_csv and legacy) or row.get(byte_key) not in (None, ''):
        estimate = uint(byte_key)
        if estimate != modeled * 8:
            raise ValueError(f'{byte_key} disagrees with the sizing estimate')
    if not legacy and row.get('calldata_bytes') not in (None, ''):
        raise ValueError('sizing-model record cannot supply measured calldata')
    scenario = row.get('scenario') or None
    if (not legacy or not from_csv or scenario is not None) and not isinstance(scenario, str):
        raise ValueError('expected recorded scenario')

    def metadata(key):
        return None if from_csv and legacy and row.get(key) in (None, '') else uint(key)

    return dict(ring_degree_d=d, modulus_q_bits=qbits, depth=depth, B_obs=bound, norm_slack=slack,
                compression_ratio=compression, capacity_ok=fits, m_final=modeled, base_constraints=base,
                depth_penalty=penalty, mpt_depth=mpt, decomposition_base=decomp, scenario=scenario,
                seed=metadata('seed'), timestamp=metadata('timestamp'), estimated_calldata_bytes=estimate,
                schema_version=None if legacy else 2, evidence_kind=None if legacy else MODEL,
                numerator_source=source)


def read_capacity_rows(directory, *, allow_csv=False):
    directory = Path(directory)
    files = sorted(directory.glob('depth*/sweep_results.jsonl'))
    direct = directory / 'sweep_results.jsonl'
    if direct.exists():
        if files:
            raise ValueError(f'{directory}: ambiguous direct and per-depth captures')
        files = [direct]
    if not files and allow_csv:
        combined = directory / 'capacity_sweep.csv'
        if not combined.exists():
            return []
        files = [combined]
    if not files:
        raise ValueError(f'{directory}: no sweep_results.jsonl inputs')

    rows = []
    for path in files:
        from_csv = path.suffix == '.csv'
        expected_depth = None if path.parent == directory else int(path.parent.name.removeprefix('depth'))
        with path.open(encoding='utf-8', newline='') as stream:
            records = enumerate(csv.DictReader(stream), 2) if from_csv else enumerate(stream, 1)
            start = len(rows)
            for number, raw in records:
                if not from_csv and not raw.strip():
                    continue
                try:
                    row = decode_row(raw if from_csv else json.loads(raw), from_csv=from_csv)
                    if expected_depth is not None and row['depth'] != expected_depth:
                        raise ValueError('row depth disagrees with capture directory')
                except (ValueError, OverflowError) as error:
                    raise ValueError(f'{path}:{number}: {error}') from error
                row['source'] = f'{path.relative_to(directory)}:{number}'
                rows.append(row)
            if len(rows) == start:
                raise ValueError(f'{path}: empty capture')
    return rows


def generate_report(sweep_dir, out_dir, *, copy_inputs=False):
    sweep_dir, out_dir = Path(sweep_dir), Path(out_dir)
    rows = read_capacity_rows(sweep_dir)
    report, combined = out_dir / 'CAPACITY_SWEEP.md', out_dir / 'capacity_sweep.csv'
    for path in (report, combined):
        if path.exists() or path.is_symlink():
            raise FileExistsError(f'refusing to replace {path}; select a fresh --out-dir')
    if copy_inputs:  # Optional legacy positional docs destination: a fresh archive, never a replacement.
        if out_dir.resolve().is_relative_to(sweep_dir.resolve()):
            raise ValueError('archive destination is inside the input directory')
        shutil.copytree(sweep_dir, out_dir, ignore=shutil.ignore_patterns(report.name, combined.name))
    else:
        out_dir.mkdir(parents=True, exist_ok=True)

    over = sum(not r['capacity_ok'] for r in rows)
    tight = max(rows, key=lambda r: r['norm_slack'])
    lines = ['# M6 parameter sweep: capacity sizing model', '',
             f'Input: `{sweep_dir.name}`. Rows: **{len(rows)}**. Within capacity: **{len(rows)-over}**. Over capacity: **{over}**.',
             f"Tightest (greatest modeled count / B_obs): `{tight['norm_slack']:.9g}` "
             f"(scenario={tight['scenario']}, seed={tight['seed']}, depth={tight['depth']}, "
             f"d={tight['ring_degree_d']}, q_bits={tight['modulus_q_bits']}, B={tight['decomposition_base']}).", '',
             'B_obs = floor(d * 2^q_bits / (2 * B)). Modeled count = base IR constraints + '
             '70,000 * max(0, MPT depth - 6); it fits at or below B_obs. The ratio is not a witness norm. '
             'Byte estimates are 8 times the modeled count, not proof bytes or measured calldata.']
    if any(r['numerator_source'] == DERIVED for r in rows):
        lines += ['', 'For legacy rows the raw `m_final` is the **base**. The modeled count is **derived**, '
                  'not newly measured: the historical requested-depth convention reconciles with the recorded '
                  'ratio and exact bound. The counter depth was not recorded.']
    lines += ['', '| Scenario | Seed | Depth | MPT counter depth | d | q bits | B | Base | Depth penalty | Modeled count | Count source | Exact B_obs | Ratio | Fits |',
              '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---|']
    for r in rows:
        cells = [r[k] for k in ('scenario', 'seed', 'depth', 'mpt_depth', 'ring_degree_d', 'modulus_q_bits',
                                 'decomposition_base', 'base_constraints', 'depth_penalty', 'm_final', 'numerator_source', 'B_obs')]
        cells.extend([f"{r['norm_slack']:.9g}", 'yes' if r['capacity_ok'] else 'OVER'])
        lines.append('| ' + ' | '.join('unrecorded' if x is None else str(x) for x in cells) + ' |')
    lines += ['', '`capacity_sweep.csv` includes source file/line, source schema (blank for unversioned inputs), '
              'recorded timestamps, byte estimates, and the historical `compression_ratio` '
              '(bound/count for nonzero counts that fit; otherwise zero).']
    with combined.open('x', encoding='utf-8', newline='') as table, report.open('x', encoding='utf-8') as md:
        writer = csv.DictWriter(table, FIELDS)
        writer.writeheader()
        writer.writerows(rows)
        md.write('\n'.join(lines) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sweep_dir', type=Path, help='directory containing direct or per-depth JSONL inputs')
    parser.add_argument('docs_dir', type=Path, nargs='?', help='optional docs root for a fresh archived copy')
    parser.add_argument('--out-dir', type=Path, help='write reports here rather than next to the inputs; never overwrite')
    args = parser.parse_args()
    if args.docs_dir and args.out_dir:
        parser.error('select either --out-dir or a docs archive destination')
    dest = (args.docs_dir / 'experiments' / 'benchmark-evidence' / args.sweep_dir.name
            if args.docs_dir else args.out_dir or args.sweep_dir)
    try:
        generate_report(args.sweep_dir, dest, copy_inputs=bool(args.docs_dir))
    except (ValueError, OSError) as error:
        parser.exit(1, f'capacity report: {error}\n')
    print(f'Wrote capacity_sweep.csv and CAPACITY_SWEEP.md to {dest}')
