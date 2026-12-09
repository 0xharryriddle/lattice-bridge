"""Run from repository root: python3 summarize.py RESULTS_DIR > NEW_SUMMARY.json."""
import csv
import hashlib
import itertools
import json
import statistics
import sys
from collections import Counter
from pathlib import Path

root = Path(sys.argv[1])
assert (root / 'run.stderr').read_bytes() == b''
assert 'exit_status=0' in (root / 'run.resources').read_text().splitlines()
with (root / 'samples.csv').open(newline='') as f:
    rows = list(csv.DictReader(f))
names = ('basic-d6-s42-account', 'xkcp-1088', 'xkcp-1096')
assert len(rows) == 24 and {r['case'] for r in rows} == set(names)
for phase, schedule in [('warmup', [names, names[::-1]]), ('sample', list(itertools.permutations(names)))]:
    phase_rows = [r for r in rows if r['phase'] == phase]
    assert len(phase_rows) == 3 * len(schedule)
    seen = []
    for n, triplet in enumerate(itertools.batched(phase_rows, 3), 1):
        assert [(int(r['round']), int(r['position'])) for r in triplet] == [(n, 1), (n, 2), (n, 3)]
        seen.append(tuple(r['case'] for r in triplet))
    assert Counter(seen) == Counter(schedule)

result = {'attempted': len(rows), 'accepted': 24, 'warmups': 6, 'measured': 18, 'evaluation_or_digest_errors': 0,
          'binary_sha256': (root / 'binary.sha256').read_text().split()[0], 'cases': {}}
gate_types = ['input_gates', 'relay_gates', 'minus_gates', 'xor_gates', 'naab_gates', 'not_gates']
for name, byte_length, blocks in zip(names, [None, 136, 137], [1, 2, 2]):
    all_rows = [r for r in rows if r['case'] == name]
    measured = [r for r in all_rows if r['phase'] == 'sample']
    assert len(all_rows) == 8 and len(measured) == 6
    first = all_rows[0]
    constants = ['message_hex', 'raw_bits', 'padded_bits', 'layers', 'layer0_gates', 'full_permutations', 'chi_round_layers', 'gates', 'verified_bits', 'sha3_keccak256', 'circuit_digest', *gate_types]
    assert all(all(r[k] == first[k] for k in constants) for r in all_rows)
    stats = {k: first[k] if k in ('message_hex', 'sha3_keccak256', 'circuit_digest') else int(first[k]) for k in constants}
    message = bytes.fromhex(stats['message_hex'])
    assert byte_length is None or len(message) == byte_length
    assert len(message) * 8 == stats['raw_bits']
    assert stats['sha3_keccak256'] == stats['circuit_digest'] and stats['verified_bits'] == len(bytes.fromhex(stats['circuit_digest'])) * 8 == 256
    assert stats['padded_bits'] == stats['layer0_gates'] == stats['input_gates'] == 1088 * stats['full_permutations'] == 1088 * blocks
    assert stats['chi_round_layers'] == 24 * blocks and stats['gates'] == sum(stats[k] for k in gate_types)
    for key in ['construct_ns', 'evaluate_ns']:
        values = [int(r[key]) for r in measured]
        assert min(values) > 0
        stats[key.replace('_ns', '_ms')] = {k: v / 1e6 for k, v in [('min', min(values)), ('median', statistics.median(values)), ('max', max(values))]}
    result['cases'][name] = dict(message_bytes=len(message), measured_repeats=len(measured), **stats)

# Link the public message AND its adjacent claimed digest to the old verified statement, without rerunning GKR.
account = result['cases'][names[0]]
def bits(data):
    return bytes((b >> i) & 1 for b in data for i in range(8))
raw = bits(bytes.fromhex(account['message_hex']))
pattern = raw + b'\x01' + bytes(account['padded_bits'] - len(raw) - 2) + b'\x01' + bits(bytes.fromhex(account['circuit_digest']))
result['fixture_public_assignment_witness'] = {}
for depth in [6, 8]:
    prior = Path(f'output/benchmark-evidence/20261204T173502Z-fgcs-closure/gkr/fips202/r01-d{depth}/depth{depth}-basic/layer1_gkr_export.json')
    encoded = prior.read_bytes()
    statement = json.loads(encoded)
    assert statement['fixture'] == {'seed': 42, 'variant': 'basic', 'depth': depth}
    field_bits = bytes(x['real'] if x['real'] in (0, 1) and x['img'] == 0 else 255 for x in statement['public_inputs'])
    start = field_bits.find(pattern)
    assert start >= 0 and field_bits.find(pattern, start + 1) < 0
    result['fixture_public_assignment_witness'][f'D{depth}'] = {'file': str(prior), 'sha256': hashlib.sha256(encoded).hexdigest(),
        'padded_message_wires_half_open': [start, start + account['padded_bits']], 'digest_wires_half_open': [start + account['padded_bits'], start + len(pattern)]}
print(json.dumps(result, indent=2))
