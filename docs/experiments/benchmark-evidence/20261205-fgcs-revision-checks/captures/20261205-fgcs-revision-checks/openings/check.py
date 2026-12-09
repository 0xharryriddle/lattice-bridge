"""Exact, full-disclosure arithmetic on two archived public GKR fixtures; not a verifier.

Identity for formal V_i and formal coordinates r_j: write i = sum b_j*2^j,
j=0 least significant, N=2^k. The bits of N-1-i are exactly 1-b_j. In
W_r = product (r_j + (1-r_j) X^(2^j)), the unique selection contributing to
[X^(N-1-i)] therefore chooses r_j when b_j=1, and (1-r_j) when b_j=0.
For f = sum V_i X^i, [X^(N-1)] f W_r is the sum of V_i times those Boolean
basis weights: the MLE. This is a polynomial identity, hence also exact over
Fp2, including Boolean points. No quotient ring, inversion, evaluation of f at
a single point, or probability estimate enters the proof.

Source of the identity wire map for these fixtures only: basic_witness returns
Composite (fixture/mod.rs:45,151); ir/mod.rs:120 selects component_circuit;
ir/circuit.rs:169-180,258,288 emits Gate::input(i) in order and returns those
same inputs. devirgo/src/circuit.rs:122-124,207-219 preserves i and uses the
next power of two. bridge_relation_full.rs:128-157 exports inputs and the bundle
only after measure_bridge_gkr succeeds (pi_univ.rs:63-96). gkr.rs:1165-1218,
1266-1275,1333-1342 orders the terminal phases and checks their archived points
against its transcript; :1417-1435,1555-1571 gives the wire basis. This replay
reads the stored phase final_point, not the distinct phase final_value. It does
not replay Fiat-Shamir, re-verify GKR or recompute the circuit/statement hash.
The ten source files pinned in inputs.sha256 were reconciled byte-for-byte
against archived runner-source.patch on git parent 95b53d7a9c051181e0ec727734405d391781c74c.

Replay from the repository root (no build, dependencies, writes, or network):
  d=output/benchmark-evidence/20261205-fgcs-revision-checks/openings
  python3 -IB "$d/check.py" | cmp - "$d/summary.json"
"""
import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
ARCHIVE = 'output/benchmark-evidence/20261204T173502Z-fgcs-closure/gkr/fips202'
PINS = 'b863e75ef117a2633b2efb5a86ae3e9a27d663c480965dd12a8b01d331410554'
P = (1 << 61) - 1
ZERO, ONE = (0, 0), (1, 0)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pinned_bytes(path, digest):
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, f'SHA-256 mismatch: {path}')
    return data


def element(obj):
    require(isinstance(obj, dict) and obj.keys() == {'real', 'img'}, 'expected Fp2 pair')
    a = obj['real'], obj['img']
    require(all(type(x) is int and 0 <= x < P for x in a), 'noncanonical Fp2 limb')
    return a


def add(a, b):
    return (a[0] + b[0]) % P, (a[1] + b[1]) % P


def sub(a, b):
    return (a[0] - b[0]) % P, (a[1] - b[1]) % P


def mul(a, b):
    return (a[0]*b[0] - a[1]*b[1]) % P, (a[0]*b[1] + a[1]*b[0]) % P


def mle(row, point):
    for r in point:
        it = iter(row)  # (0,1), (2,3), ... bind the least significant remaining bit.
        row = [add(lo, mul(r, sub(hi, lo))) for lo, hi in zip(it, it, strict=True)]
    require(len(row) == 1, 'MLE point and table dimensions differ')
    return row[0]


def middle_coefficient(values, point):
    weights = [ONE]  # Ascending ordinary coefficients of W, not Boolean evaluations.
    for r in point:
        s = sub(ONE, r)
        # The X^(2^j) factor shifts by exactly the current length, without overlap.
        weights = [mul(r, w) for w in weights] + [mul(s, w) for w in weights]
    total = ZERO
    for v, w in zip(values, reversed(weights), strict=True):
        total = add(total, mul(v, w))  # i + (N-1-i) = N-1.
    return total


def limbs(a):
    return [str(x) for x in a]  # Exact even in JSON readers with binary64 numbers.


def check_depth(depth, files):
    prefix = f'{ARCHIVE}/r01-d{depth}/depth{depth}-basic/'
    raw_bundle = files[prefix + 'proof.bundle.json']
    bundle = json.loads(raw_bundle)
    export = json.loads(files[prefix + 'layer1_gkr_export.json'])
    metrics = json.loads(files[prefix + 'metrics.json'])
    proof = bundle['proof']
    require(bundle['version'] == 3 and bytes(bundle['transcript_domain']) == b'gkr_proof'
            and bytes(proof['protocol']) == b'LB-GKR-3', 'unexpected bundle or protocol')
    fixture = {'depth': depth, 'variant': 'basic', 'seed': 42}
    require(export['fixture'] == fixture and all(metrics[k] == v for k, v in fixture.items())
            and metrics['gkr_public_verify_ok'] is True and metrics['statement_hash_check_ok'] is True
            and metrics['proof_bundle_json_pretty_bytes'] == len(raw_bundle)
            and export['expected_outputs'] == 'all_zero' and export['residual_count'] == metrics['residual_count']
            and metrics['layers'] == 1 + len(proof['layer_proofs']), 'archived evidence mismatch')
    values = [element(v) for v in export['public_inputs']]
    n = len(values)
    require(n == metrics['input_count'] and n > 0, 'missing real wire assignments')
    k = (n - 1).bit_length()
    N = 1 << k
    values.extend([ZERO] * (N - n))
    digest = hashlib.sha256(struct.pack('<Q', N))
    for a in values:
        digest.update(struct.pack('<QQ', *a))

    last = proof['layer_proofs'][-1]
    points, claims, results = {}, {}, {}
    for side, phase in [('u', 'phase1_proof'), ('v', 'phase2_proof')]:
        point = points[side] = [element(x) for x in last[phase]['final_point']]
        claim = claims[side] = element(last['v_' + side])
        require(len(point) == k == len(last[phase]['round_proofs']), f'D{depth} {side}: point width')
        folded = mle(values, point)
        coeff = middle_coefficient(values, point)
        require(claim == folded == coeff, f'D{depth} {side}: terminal claim is not both exact evaluations')
        results[side] = {'point_lsb_first': list(map(limbs, point)), 'archived_claim': limbs(claim),
                         'folded_mle': limbs(folded), 'product_coefficient': limbs(coeff)}
        if depth == 8 and side == 'v':
            # Change only the standalone field encoding, not a proof or a transcript.
            changed = element({'real': claim[0], 'img': (claim[1] + 1) % P})
            require(changed != folded and changed != coeff, 'imaginary-only claim change was not distinguished')
            control = {'change': 'keep r_v; add i to the claimed v_v (same real limb)',
                       'changed_claim': limbs(changed), 'matches_either_evaluation': False}
    require(points['u'] == list(map(element, proof['final_r'])) and claims['u'] == element(proof['input_eval']),
            'the raw proof final_r/input_eval aliases are for u, not v')

    # Differential arithmetic only. Neither the on-disk proof nor any transcript is altered.
    if depth == 6:
        point = points['u'].copy()
        point[0] = points['v'][0]  # Another canonical, actually sampled base-field coordinate.
        changed, coeff = mle(values, point), middle_coefficient(values, point)
        require(point[0] != points['u'][0] and changed == coeff != claims['u'], 'point control did not distinguish u')
        control = {'change': 'replace r_u[0] by archived r_v[0]; keep v_u', 'mle': limbs(changed),
                   'product_coefficient': limbs(coeff), 'matches_original_claim': False}
    return {**fixture, 'statement_hash_as_archived': bytes(bundle['statement_hash']).hex(), 'real_wires': n,
            'coordinates': k, 'N': N, 'zero_padding': N-n, 'degree_bounds_f_W_fW': [n-1, N-1, n+N-2],
            'padded_coefficients_sha256': digest.hexdigest(), 'terminal': results, 'differential_check': control}


def main():
    files = {}
    for line in pinned_bytes(HERE / 'inputs.sha256', PINS).decode('ascii').splitlines():
        digest, rel = line.split('  ', 1)
        data = pinned_bytes(ROOT / rel, digest)
        if rel.startswith(ARCHIVE + '/r01-'):
            files[rel] = data
    return {'scope': 'Full-disclosure algebra on two previously accepted, fixed-Keccak public fixtures; no new GKR run.',
            'replay_from_repo_root': 'python3 -IB output/benchmark-evidence/20261205-fgcs-revision-checks/openings/check.py',
            'inputs_manifest_sha256': PINS,
            'field': 'p=2^61-1; Fp2=Fp[i]/(i^2+1); [real,img] as canonical decimal strings; neither limb discarded.',
            'source': 'proof.layer_proofs[-1].phase{1,2}_proof.final_point and v_{u,v}; layer1_gkr_export.json public_inputs.',
            'encoding': 'V_i=input[i] on real wires, then zero; f(X)=sum V_i X^i. Independent SHA-256 over u64le(N) then each u64le(real)||u64le(img) in order.',
            'identity': '[X^(N-1)] f(X) product_j(r_j+(1-r_j)X^(2^j)) = MLE(V,r). Formal coefficient proof in check.py.',
            'fixtures': [check_depth(d, files) for d in (6, 8)],
            'not_bound': 'The coefficient digest is created here for reproducibility; it was not in GKR. No word root, codeword, opening or PCS is produced.',
            'P0.6_still_open': ['Specify the P128 field embedding, Reed-Solomon domain/encoding and authenticated word commitment fixed before the relevant GKR challenges.',
                               'Specify transcript/challenge order and prove both terminal claims open that same word, with batching, quotient and DEEP checks. The coefficient is not an evaluation f(z).',
                               'Prove degree bounds of those protocol identities and the corresponding error (the paper\'s 2^26 and 2^-439 do not follow from these product degrees).',
                               'Supply same-word extraction, composed knowledge error and concrete QROM resources/losses for Game 4. No end-to-end P128 or security claim.']}


if __name__ == '__main__':
    print(json.dumps(main(), indent=2))
