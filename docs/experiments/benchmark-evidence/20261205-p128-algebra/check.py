"""Exact arithmetic cross-check; no prover, oracle execution, signature or empirical security claim."""
from itertools import groupby, product
from math import gcd
import json
import sys


def shift(v, k):
    d = len(v)
    return [(-1 if ((i-k)//d) % 2 else 1) * v[(i-k) % d] for i in range(d)]


def check():
    d = 4096
    q1, q2, budget = 18446744073709436929, 18446744073709608961, 546_000_000
    periods = []
    for k in range(1, 2*d):
        h = d//gcd(k, d)
        assert (k*h) % (2*d) == d                   # U^h = -1
        assert gcd(k//gcd(k, d), h) == 1             # h distinct slots before the minus sign
        periods.append(h)
    counts = {str(h): len(list(xs)) for h, xs in groupby(sorted(periods))}
    liftable = cases = 0
    for n in (2, 4):
        for k in range(1, 2*n):
            g = gcd(k, n)
            h = n//g
            for v in product((-1, 0, 1), repeat=n):
                cases += 1
                sv = [sum(t) for t in zip(*(shift(v, j*k) for j in range(h)))]
                assert [x-y for x, y in zip(sv, shift(sv, k))] == [2*x for x in v]
                even = all(x % 2 == 0 for x in sv)
                assert even == all(sum(v[r::g]) % 2 == 0 for r in range(g))
                if even:
                    w = [x//2 for x in sv]
                    assert [x-y for x, y in zip(w, shift(w, k))] == list(v)
                    assert 4*sum(x*x for x in w) <= h*h*sum(x*x for x in v)
                    liftable += 1
    assert len(periods) == 8191 and max(periods) == d and 2*d*budget < q1*q2
    p, m = 2**61-1, 2**384
    nzero = (m-1)//p + 1
    assert m % p == 2**18
    assert nzero*p >= m and 2**426 * nzero**7 < m**7 < 2**427 * nzero**7
    return {
        'candidate_not_adopted': 'signed monomials; coefficient Euclidean norm; integral one-division condition only',
        'd': d, 'nonzero_exponent_differences': len(periods), 'h_histogram': counts,
        'max_h': max(periods), 'illustrative_bound_per_response_assumed': budget,
        'max_single_division_bound_if_even_and_responses_bounded': d*budget,
        'exhaustive_small_checks': {'degrees': [2, 4], 'differences_in_signed_unit_box': cases,
                                    'integral_quotients': liftable, 'nonintegral_quotients': cases-liftable},
        'field_support': {'p': p, 'strict_scalar_always_in_base': True, 'target_field_degree': 8,
                          'ideal_uniform_octic_base_mass': '1/p^7', 'target_per_coordinate_bits': 384,
                          'ideal_modulo_zero_preimages': str(nzero),
                          'ideal_modulo_octic_base_mass': '(ideal_modulo_zero_preimages/2^384)^7',
                          'bounds_on_ideal_modulo_octic_base_mass': 'strictly between 2^-427 and 2^-426'},
        'p128_extractor_instantiated': False, 'composed_security_bits_established': None,
    }


if __name__ == '__main__':
    if not __debug__:
        sys.exit('run without -O: arithmetic checks are assertions')
    print(json.dumps(check(), indent=2))
