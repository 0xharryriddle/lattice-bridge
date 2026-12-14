#!/usr/bin/env python3
"""Evaluate the revision's conditional FRI, packed-byte and core-SVP models, not protocol security."""
import json
from fractions import Fraction
from itertools import count
from math import e, gcd, isqrt, log2, pi, sqrt

P = (1 << 61) - 1
DOMAIN_LOG = 26
LOG_BLOWUP = 4
EXTENSION_DEGREE = 8
DIGEST_BYTES = 64
QUERIES = 147
SLOTS_PER_TRANSFER = 1 << 20
# P128 primes 2^64-95 and 2^64-2463 (33 mod 64: X^4096+1 splits into 16 factors of degree 256),
# each with a proved prime factor of n-1 above sqrt(n).
CRT_FACTORS = ((18446744073709551521, 43294085790719), (18446744073709549153, 26662990129))


def crt_certificate(n, large_factor):
    """Pocklington: one proved prime divisor of n-1 greater than sqrt(n) suffices."""
    r = large_factor
    if (n < 3 or n % 64 != 33 or r < 3 or r % 2 == 0 or (n-1) % r or r*r <= n
            or any(r % d == 0 for d in range(3, isqrt(r)+1, 2))):
        raise ValueError('invalid prime factor, splitting class, or size for CRT certificate')
    for a in (2, 3, 5, 7):
        if pow(a, n-1, n) == 1 and gcd(pow(a, (n-1)//r, n) - 1, n) == 1:
            return {'modulus_decimal': str(n), 'prime_factor_of_n_minus_one': r, 'witness': a}
    raise ValueError('no Pocklington witness for this candidate')


def fri_error_terms(queries):
    """Arithmetic of the displayed batched-FRI expression, conditional on its hypotheses."""
    if queries < 1:
        raise ValueError('queries must be positive')
    domain, rounds, m = 1 << DOMAIN_LOG, DOMAIN_LOG - LOG_BLOWUP, (1 << 19) - 1
    field_size = P ** EXTENSION_DEGREE
    sqrt_rate = Fraction(1, 4)
    first = (m + Fraction(1, 2)) ** 7 * domain**2 / (2 * sqrt_rate**3 * field_size)
    second = (2*m + 1) * (domain + 1) * (2*rounds) / (sqrt_rate * field_size)
    query = (sqrt_rate * (1 + Fraction(1, 2*m))) ** queries
    return first, second, query


def _neg_log2(probability):
    # Scale the exact probability into [1/2, 2) before division; no underflow or subtraction of large logs.
    n, d = probability.as_integer_ratio()
    shift = d.bit_length() - n.bit_length()
    return shift - log2((n << shift) / d)


def packed_fri_bytes(queries, domain_log, *, log_blowup=LOG_BLOWUP):
    """Independent binary Merkle paths, no deduplication, 61 packed bytes per Fp8 value."""
    if queries < 1 or not 1 <= log_blowup <= domain_log:
        raise ValueError('invalid query count or codeword domain')
    rounds = domain_log - log_blowup
    element = (61 * EXTENSION_DEGREE + 7) // 8
    openings = sum(2*element + DIGEST_BYTES*(domain_log-i-1) for i in range(rounds))
    return DIGEST_BYTES * rounds + queries * openings + element


def rate_size_only():
    folds = 22  # Fixed coefficient slots; the alternative rates change the domain, not the fold count.
    rows = []
    for log_blowup, queries in ((2, 293), (3, 195), (5, 117)):
        log_domain = folds + log_blowup
        rows.append({'rho': f'1/{1 << log_blowup}', 'log_blowup': log_blowup, 'log_domain': log_domain,
                     'queries': queries, 'within_baseline_domain_cap': log_domain <= DOMAIN_LOG,
                     'packed_fri_component_bytes': packed_fri_bytes(queries, log_domain, log_blowup=log_blowup)})
    return {'scope': 'Packed FRI sizes at specified query counts; no baseline error bound is inherited.',
            'coefficient_slots': 1 << folds, 'folds': folds, 'rows': rows}


def batch_row(batch):
    if batch < 1 or batch & (batch-1):
        raise ValueError('model requires a positive power-of-two batch size')
    slots = batch * SLOTS_PER_TRANSFER  # S coefficient slots represent degree strictly less than S.
    log_domain = max(DOMAIN_LOG, (slots - 1).bit_length() + LOG_BLOWUP)
    fri = packed_fri_bytes(QUERIES, log_domain)
    # One 64 KiB ring commitment and one 3-of-5 ML-DSA-65 envelope, plus one
    # 282-byte model statement per transfer. GKR messages and ABI are excluded.
    numerator = fri + 65_536 + 9_928 + batch * 282
    return {'batch': batch, 'log_domain': log_domain, 'within_analysed_domain': log_domain <= DOMAIN_LOG,
            'coefficient_slots_required': slots, 'aggregate_degree_bound_exclusive': slots,
            'analysed_coefficient_capacity': 1 << (DOMAIN_LOG - LOG_BLOWUP),
            'sized_domain_coefficient_capacity': 1 << (log_domain - LOG_BLOWUP),
            'component_bytes_per_batch': numerator, 'bytes_per_transfer_exact': str(Fraction(numerator, batch))}


def _optimal_svp_width(b, n_log_q):
    log_delta = (log2(b / (2*pi*e)) + log2(pi*b)/b) / (2*(b-1))
    w_squared = n_log_q / log_delta  # At the continuous minimum of w*log_delta + n_log_q/w.
    w = max(b, int(sqrt(w_squared)))
    if w*(w+1) < w_squared:  # Exactly when w+1 improves on w in this convex model.
        w += 1
    return w, w*log_delta + n_log_q/w


def core_svp_model():
    q = CRT_FACTORS[0][0] * CRT_FACTORS[1][0]
    beta = 2 * (1 << 16) * 546_000_000
    log_q, log_beta = log2(q), log2(beta)
    min_b = 40  # Large-block root-Hermite approximation; do not extrapolate it down to b=2.
    rows = []
    for d, rank in ((2048, 1), (4096, 1), (4096, 2)):
        n_log_q = d * rank * log_q
        for b in count(min_b):
            w, length = _optimal_svp_width(b, n_log_q)
            if length <= log_beta and length < log_q:
                prev_w, prev_length = _optimal_svp_width(b-1, n_log_q)
                rows.append({'d': d, 'rank': rank, 'b': b, 'w': w, 'log2_length': length,
                             'previous_block': {'b': b-1, 'w': prev_w, 'log2_length': prev_length},
                             'log2_classical_cost': 292*b/1000, 'log2_quantum_cost': 265*b/1000})
                break
    return {'scope': 'Closed-form geometric-series model assuming enough columns (m >= w) at each optimum. '
                     'Not a pinned lattice-estimator run, hardness bound, or deployment security level.',
            'minimum_b_considered': min_b, 'modulus_decimal': str(q), 'beta': beta, 'log2_beta': log_beta,
            'rows': rows}


def main():
    certificates = [crt_certificate(n, r) for n, r in CRT_FACTORS]
    rows = []
    for q in (24, 96, 128, 146, QUERIES, 160):
        first, second, query = fri_error_terms(q)
        error = first + second + query
        rows.append({'queries': q, 'packed_fri_component_bytes': packed_fri_bytes(q, DOMAIN_LOG),
                     'interactive_expression_neg_log2': {'commit_1': _neg_log2(first), 'commit_2': _neg_log2(second),
                                                         'query': _neg_log2(query), 'total': _neg_log2(error)},
                     'interactive_expression_le_2_pow_minus_292': error <= Fraction(1, 1 << 292)})
    print(json.dumps({'kind': 'analytic_model_only', 'profile': 'P128', 'rho': '1/16',
                      'crt_prime_certificates': certificates,
                      'core_svp_model': core_svp_model(),
                      'rate_size_only': rate_size_only(),
                      'batch_sizing_assumption': {'coefficient_slots_per_transfer': SLOTS_PER_TRANSFER,
                                                  'log_domain_cap': DOMAIN_LOG,
                                                  'scope': 'B coefficient blocks, degree < B * slots per transfer. '
                                                           'Sizing assumption only, not a proved batched reduction.'},
                      'queries': rows, 'batches': [batch_row(b) for b in (1, 4, 16, 64)],
                      'exclusions': ['GKR-to-FRI opening and its knowledge error', 'folding extractor',
                                     'QROM compiler losses', 'timings', 'actual calldata']}, indent=2))


if __name__ == '__main__':
    main()
