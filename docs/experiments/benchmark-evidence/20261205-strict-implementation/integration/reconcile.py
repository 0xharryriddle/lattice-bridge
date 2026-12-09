"""Rebuild the portable integration summary from harness verdicts, the CLI result and measured AMB shape."""
import json
from math import gcd
from pathlib import Path
import re

root = Path(__file__).resolve().parent
sections = re.split(r'^@@ ([a-z-]+)\n', (root / 'checks.txt').read_text(), flags=re.M)
if sections[0] or len(sections) % 2 != 1:
    raise ValueError('malformed check log')
expected = {'amb-solidity', 'committee', 'gkr', 'folding', 'fold-callers', 'amb-source', 'root-authority', 'root-sampler'}
lanes = {}
for lane, text in zip(sections[1::2], sections[2::2]):
    if lane in lanes or lane not in expected:
        raise ValueError(f'unexpected or duplicate lane: {lane}')
    verdict, = re.findall(r'(?:test result: ok\. |Suite result: ok\. )(\d+) passed; 0 failed;', text)
    if int(verdict) == 0 or re.search(r'FAILED|\[FAIL', text):
        raise ValueError(f'missing successful behavioral cases: {lane}')
    lanes[lane] = int(verdict)
if set(lanes) != expected:
    raise ValueError('missing lane')
blocks, inputs, layers, gates, outputs, sum_bits = map(int, re.search(
    r'AMB public fixture: (\d+) Keccak blocks, (\d+) inputs, (\d+) layers, (\d+) gates, (\d+) zero residuals, sum of predecessor bit-lengths (\d+)',
    (root / 'checks.txt').read_text()).groups())
# The native adapter has two nonempty phases per transition on this fixture. Each range gadget
# allocates 1 value plus 2*61 bits; each multiplication adds 8+61+30+32+2 auxiliary entries.
h = layers - 1
phases, n = 2 * h, 2 * sum_bits
ran, mul = 123, 133
per_round = 11*ran + 3*mul + 5 + 3
w = 1 + h*(3*ran+mul) + (h-1)*(4*ran+2*mul+1) + phases*2*ran + n*per_round + (n-phases)*ran
width, ring_bytes, key_rows = 5*w, 24*8, 4
max_columns = 1 << 16
def one_layer_width(bits):
    per_phase = 2*ran + per_round*bits + max(0, bits-1)*ran
    return 5*(1 + 3*ran + mul + 2*per_phase)
max_wires = max(1 << i for i in range(17) if one_layer_width(i) <= max_columns)
if width <= max_columns or inputs <= max_wires:
    raise ValueError('fixture no longer represents the documented capacity refusal')
cli = json.loads((root / 'cli.json').read_text())
if any(cli.get(x) is not True for x in ('initial_install','duplicate_install_refused','old_frame_refused','stale_rotation_refused','rotated_same_namespace')) or cli['observed_receipts'] != 0:
    raise ValueError('local CLI state or expected rejection changed')
p = 2**61-1
print(json.dumps({
    'scope':'Public component and refusal evidence only. No full AMB fold, full AMB receipt, consensus proof, public deployment or P128 claim.',
    'test_passes_by_lane':lanes, 'test_total':sum(lanes.values()), 'test_failures_in_these_checks':0,
    'operator_cli':cli,
    'source_fixture_observed':{'keccak_f_blocks':blocks, 'public_input_wires':inputs, 'layers':layers,
                               'gates':gates, 'zero_output_residuals':outputs, 'sum_predecessor_bit_lengths':sum_bits},
    'conditional_exact_fold_storage_not_measured_rss':{'sumcheck_rounds':n, 'witness_ring_elements':w,
        'decomposition_length':5, 'ajtai_matrix_columns':width,'ajtai_matrix_rows':key_rows,
        'bytes_per_ring_element':ring_bytes,'dense_key_bytes':width*key_rows*ring_bytes,
        'profile_maximum_columns':max_columns,'maximum_installed_multiple_of_five':max_columns - max_columns%5,
        'maximum_input_wires_even_for_one_layer':max_wires},
    'archived_m61_x5':{'p':p,'gcd_5_p_minus_1':gcd(5,p-1),'gcd_5_p_squared_minus_1':gcd(5,p*p-1),
        'status':'legacy explicit arithmetic replay only; standard Poseidon permutation premise does not hold for x^5 here'},
    'strict_packet_accounting':{'fixed_wire_bytes':39,'node_length_prefix_bytes_each':4,
        'committee_index_and_signature_bytes_each':3310,'separate_transmitted_policy_digest_bytes':0,
        'note':'Add message, header RLP, account RLP, both proof frames, all node bytes/prefixes, and all indexed signatures. External policy/checkpoint provisioning is excluded. No measured executed-transfer size.'},
},indent=2)+'\n',end='')
