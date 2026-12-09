"""Batched two-terminal quotient identity on the archived public D6/D8 GKR claims.

Exact Fp2 arithmetic on fully disclosed inputs. Not a PCS, not a GKR transcript, not P128.
Reuses the pinned loader of capture G (openings/check.py); no build, network or writes.
Run from the repository root:
  python3 -IB output/benchmark-evidence/20261205-offline-authority-joins/two-terminals/check.py
"""
from fractions import Fraction
import hashlib
import importlib.util
import json
from math import log2
from pathlib import Path

G = Path('docs/experiments/benchmark-evidence/20261205-fgcs-revision-checks/captures/'
         '20261205-fgcs-revision-checks/openings/check.py')
spec = importlib.util.spec_from_file_location('g_openings', G)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
P, ZERO, ONE, add, sub, mul, require = g.P, g.ZERO, g.ONE, g.add, g.sub, g.mul, g.require


def scalar(label, statement):
    """Deterministic labelled Fp2 test point from SHAKE256 (rejection sampled); not a transcript challenge."""
    xof = hashlib.shake_256(b'LB/two-terminal-check/v1/' + label + statement).digest(256)
    limbs = [x for x in (int.from_bytes(xof[i:i+8], 'big') & P for i in range(0, 256, 8)) if x != P]
    return limbs[0], limbs[1]


def times_w(f, point):
    """f(X) * prod_j (r_j + (1-r_j) X^(2^j)), ascending coefficients."""
    out = list(f)
    for j, r in enumerate(point):
        s, shift = sub(ONE, r), 1 << j
        new = [mul(r, c) for c in out] + [ZERO] * shift
        for i, c in enumerate(out):
            new[i + shift] = add(new[i + shift], mul(s, c))
        out = new
    return out


def horner(coeffs, z):
    acc = ZERO
    for c in reversed(coeffs):
        acc = add(mul(acc, z), c)
    return acc


def w_at(point, z):
    """Verifier-side W_r(z) from the product form: O(log n) multiplications."""
    acc, power = ONE, z
    for r in point:
        acc = mul(acc, add(r, mul(sub(ONE, r), power)))
        power = mul(power, power)
    return acc


def power(a, e):
    acc = ONE
    while e:
        if e & 1:
            acc = mul(acc, a)
        a, e = mul(a, a), e >> 1
    return acc


def quotient(f, wu, wv, beta, y, n):
    """X f (W_u + beta W_v) - y = (X^n - 1) A + X S with deg A <= n-1, deg S <= n-2, iff R(0) = y."""
    p = [ZERO] + [add(a, mul(beta, b)) for a, b in zip(wu, wv, strict=True)]  # X f W, degree <= 2n-1
    require(len(p) <= 2 * n, 'degree of X f W exceeds 2n-1')
    p += [ZERO] * (2 * n - len(p))
    lo, hi = p[:n], p[n:]
    r = [add(a, b) for a, b in zip(lo, hi)]  # remainder mod X^n - 1
    return hi, r[1:], r[0] == y               # A, S, constant-term condition


def check(depth, files, n_probe):
    prefix = f'{g.ARCHIVE}/r01-d{depth}/depth{depth}-basic/'
    bundle = json.loads(files[prefix + 'proof.bundle.json'])
    export = json.loads(files[prefix + 'layer1_gkr_export.json'])
    statement = bytes(bundle['statement_hash'])
    f = [g.element(v) for v in export['public_inputs']]
    k = (len(f) - 1).bit_length()
    n = 1 << k
    f += [ZERO] * (n - len(f))
    last = bundle['proof']['layer_proofs'][-1]
    r = {s: [g.element(x) for x in last[ph]['final_point']] for s, ph in (('u', 'phase1_proof'), ('v', 'phase2_proof'))}
    v = {s: g.element(last['v_' + s]) for s in 'uv'}
    fw = {s: times_w(f, r[s]) for s in 'uv'}
    beta, z = scalar(b'beta', statement), scalar(b'z', statement)
    require(power(z, n) != ONE, 'test point lies in the order-n subgroup')
    y = add(v['u'], mul(beta, v['v']))
    a, s, ok = quotient(f, fw['u'], fw['v'], beta, y, n)
    require(ok, 'true batched claim has no degree-bounded quotient')

    def eval_check(claim, a, s):
        # Verifier would receive f(z), A(z), S(z) as authenticated openings; here they are computed.
        lhs = sub(mul(mul(z, horner(f, z)), add(w_at(r['u'], z), mul(beta, w_at(r['v'], z)))), claim)
        rhs = add(mul(sub(power(z, n), ONE), horner(a, z)), mul(z, horner(s, z)))
        return lhs == rhs

    require(eval_check(y, a, s), 'evaluation identity failed for the true claims')
    # Negative controls: a wrong v_v under this beta and under beta = 0.
    wrong = add(v['v'], ONE)
    y_bad = add(v['u'], mul(beta, wrong))
    _, _, ok_bad = quotient(f, fw['u'], fw['v'], beta, y_bad, n)
    require(not ok_bad and not eval_check(y_bad, a, s), 'wrong v_v was not rejected at this beta')
    _, _, ok_zero = quotient(f, fw['u'], fw['v'], ZERO, v['u'], n)
    require(ok_zero, 'beta=0 should hide any v_v (the single cancelling value)')
    return {'depth': depth, 'statement_hash': statement.hex(), 'n': n, 'real_wires': len(export['public_inputs']),
            'deg_A_at_most': len(a) - 1, 'deg_S_at_most': len(s) - 1,
            'true_batched_claim_has_quotient': True, 'evaluation_identity_at_z': True,
            'wrong_v_rejected_at_derived_beta': True, 'wrong_v_hidden_at_beta_zero_only_control': True}


def bounds():
    """Conditional P128-size arithmetic: |F|=p^8, n=2^22, |D|=2^26 (rate 1/16)."""
    F, n, D = Fraction(P) ** 8, 2 ** 22, 2 ** 26
    beta_term, z_term = 1 / F, Fraction(2 * n - 1) / (F - D)
    return {'field': 'p^8', 'n': n, 'domain': D,
            'approx_log2_upper_bound_beta_cancellation_ideal_uniform': round(log2(beta_term), 3),
            'approx_log2_upper_bound_z_root_ideal_uniform': round(log2(z_term), 3),
            'note': 'Upper bounds per fixed candidate under ideal uniform beta, z; not exact failure probabilities. '
                    '1/p^8 is slightly above 2^-488. The P128 profile reduces 384-bit coordinates, so its '
                    'sampling bias must be added. Multiply by the number of candidate f fixed before beta and of '
                    '(f,A,S) tuples fixed before z. No list size, binding, proximity or knowledge bound is established.'}


def main():
    files = {}
    docs = Path('docs/experiments/benchmark-evidence/20261205-fgcs-revision-checks/captures')
    for line in g.pinned_bytes(G.parent / 'inputs.sha256', g.PINS).decode('ascii').splitlines():
        digest, rel = line.split('  ', 1)
        if rel.startswith(g.ARCHIVE + '/r01-'):
            path = Path(rel)  # working tree, else the same pinned bytes shipped under docs/ (packet)
            if not path.exists():
                path = docs / path.relative_to('output/benchmark-evidence')
            files[rel] = g.pinned_bytes(path, digest)
    return {'scope': 'Exact conditional algebra on two archived public fixtures; inputs fully disclosed. '
                     'Not a commitment, PCS, DEEP reduction, GKR transcript, extractor or P128 verifier.',
            'lemma': 'For deg f < n and claims y_u, y_v: X f (W_u+beta W_v) - (y_u+beta y_v) = (X^n-1)A + X S '
                     'with deg A <= n-1, deg S <= n-2 iff [X^(n-1)] f(W_u+beta W_v) = y_u+beta y_v. '
                     'If either claim is false, at most one beta cancels. For a fixed nonzero residual, '
                     'a uniform z outside the domain is a root with probability <= (2n-1)/(|F|-|D|).',
            'beta_and_z': 'Labelled SHAKE256 test points derived from the archived statement hash; not transcript output.',
            'fixtures': [check(d, files, None) for d in (6, 8)],
            'p128_arithmetic': bounds()}


if __name__ == '__main__':
    print(json.dumps(main(), indent=2))
