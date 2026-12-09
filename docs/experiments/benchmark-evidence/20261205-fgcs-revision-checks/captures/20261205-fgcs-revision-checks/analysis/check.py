"""Offline arithmetic and byte census, not a security estimator or a verifier."""
import csv
import hashlib
import json
from fractions import Fraction
from itertools import product
from math import prod
from pathlib import Path
import statistics
import sys

# Invoke from the revision checkout; frozen source and inputs are identified in the report.
root = Path.cwd()
sys.path.insert(0, str(root / 'scripts'))
from revision_ledger import CRT_FACTORS, P, QUERIES, batch_row, crt_certificate, fri_error_terms

archive = root / 'docs/experiments/benchmark-evidence/20261204T173502Z-fgcs-closure'


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def folding():
    d = 4096
    order = 2*d
    primes = [x for x, _ in CRT_FACTORS]
    modulus = prod(primes)
    roots = []
    for prime, factor in CRT_FACTORS:
        crt_certificate(prime, factor)
        psi = pow(7, (prime-1)//order, prime)
        check(pow(psi, d, prime) == prime-1, 'candidate root does not have exact order 2d')
        # Every slot is psi^odd and d is a power of two, so the same permutation argument applies in every slot.
        check(len({pow(psi, j, prime) for j in range(order)}) == order, 'monomial evaluations collided')
        roots.append(psi)
    half_inv = pow(2, -1, modulus) - modulus
    check((2*half_inv) % modulus == 1 and abs(half_inv) == (modulus-1)//2, 'centred inverse bound')
    base = 1 << 16
    factor = sum(base**j for j in range(4))
    lo, hi = -(base//2)*factor, (base//2-1)*factor
    corners = list(product((lo, hi), repeat=4))
    extrema = {}
    for label, op in [('add', int.__add__), ('sub', int.__sub__), ('mul', int.__mul__)]:
        largest = max(abs(op(a,b)-c-P*k) for a,b,c,k in corners)
        # Compare to 2^126.4 using integers only: 126.4 = 632/5.
        check(largest**5 < 2**632 and 2*largest < modulus, label+' scalar residual wraps')
        extrema[label] = str(largest)
    return dict(pairwise_unit_candidate='X^j for 0 <= j < 8192 (signed monomials only); not the deployed challenge',
                degree=d, crt_primes=list(map(str, primes)), primitive_roots=list(map(str, roots)),
                possible_uniform_single_draws=order, single_draw_entropy_bits=13,
                any_pairwise_unit_set_cardinality_upper_bound=str(min(primes)),
                centered_inverse_of_two=str(half_inv), signed_four_digit_interval=list(map(str, (lo,hi))),
                scalar_residual_max_abs_over_digit_box=extrema,
                enforced_by_p128_verifier=False, extractor_time_or_norm_loss_established=False)


def qrom():
    t, K = 2**64, 2**20
    dist = Fraction(8*P, 2**384)
    scenarios = {'coarse_budget': Fraction(1, 2**292),
                 'illustrative_fri_sum_plus_one_field_draw': sum(fri_error_terms(QUERIES))+dist}
    out = {}
    for label, kappa in scenarios.items():
        unit = K*(t*t*kappa + Fraction(t**3, 2**512))
        limit = Fraction(1, 2**128) / unit
        c = int(limit)
        check(c*unit <= Fraction(1,2**128) < (c+1)*unit, 'compiler ceiling')
        out[label] = dict(largest_integer_C_for_compiler_term_alone=c,
                          C_equals_65536_meets_target=(65536 <= limit))
    return dict(scope='Sensitivity of the manuscript expression only; neither scenario establishes RBR knowledge. '
                      'One field draw is not a bound for all challenges. No bound on the composed advantage.',
                scenarios=out)


def observations():
    g = archive / 'gkr/fips202'
    samples = list(csv.DictReader((g/'samples.csv').read_text().splitlines()))
    check(len(samples) == 20, 'expected exactly 20 saved observations')
    out = {}
    for d in (6, 8):
        rows = [r for r in samples if int(r['depth']) == d]
        blob = (g/f'r01-d{d}/depth{d}-basic/proof.bundle.bin').read_bytes()
        digest = hashlib.sha3_256(blob).hexdigest()
        check(len(rows) == 10 and {int(r['block']) for r in rows} == set(range(1,11)), 'missing block')
        check(all(r['binary_proof_sha3_256'] == digest and int(r['proof_bundle_bincode_bytes']) == len(blob)
                  and r['gkr_public_verify_ok'] == r['statement_hash_check_ok'] == 'True' for r in rows),
              'unmatched proof or verifier record')
        z = blob.count(0)
        out[str(d)] = dict(samples=len(rows), sha3_256=digest, bytes=len(blob), zero_bytes=z,
                           nonzero_bytes=len(blob)-z, modeled_data_floor_component_10z_40nz=10*z+40*(len(blob)-z),
                           gkr_generation_after_evaluation_median_ms=statistics.median(float(r['gkr_prove_ms']) for r in rows))
    return out


def policy_bytes():
    fields = (2,64,8,8,32,32,64,8,64)
    check(sum(fields) == 282, 'statement widths')
    rows=[]
    for b in (1,4,16,64):
        base = batch_row(b)
        n=base['component_bytes_per_batch']
        rows.append(dict(batch=b, within_reference_domain=base['within_analysed_domain'],
                         modeled_component_bytes_pinned_external_context=n,
                         same_policy_64_byte_digest_once=n+64, digest_once_per_transfer=n+64*b,
                         shared_digest_increment_bytes_per_transfer=str(Fraction(64,b))))
    return dict(scope='Counterfactual component accounting; 0 transmitted bytes for trusted context is not 0 distribution cost. '
                      'A digest is useful only if the verifier derives or authenticates the descriptor and binds both the proof and signed payload to it.',
                original_statement_widths=list(fields), current_v1_tail_bytes=104, actual_descriptor_transfer_bytes=None, rows=rows)


if __name__ == '__main__':
    print(json.dumps(dict(folding=folding(), qrom=qrom(), gkr_observations=observations(), policy=policy_bytes()),indent=2))
