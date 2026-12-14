#!/usr/bin/env python3
"""Recompute every security number of profile P128 (Python 3 standard library only).

Run:  python3 security_budget.py
The script stops with an AssertionError if a bound stated in the paper does not hold.
Bounds that are compared with a target use exact rational arithmetic; base-2 logarithms
are used only for display and for the core-SVP estimate.
"""
from fractions import Fraction as Fr
from math import log2, pi, e as EULER, sqrt, isqrt

P = 2**61 - 1                 # base field
LOG_T = 64                    # log2 of the number of quantum oracle queries
LOG_K = 20                    # log2 of the number of proofs per rekeyed instance
LOG_C = 16                    # bits reserved for the constant of the QROM theorem
LAMBDA = 512                  # oracle output length
TARGET = 128                  # target security level in bits


def flog2(x):
    """log2 of a positive Fraction of any size."""
    n, d = x.numerator, x.denominator
    sn, sd = max(n.bit_length() - 900, 0), max(d.bit_length() - 900, 0)
    return log2(n >> sn) + sn - log2(d >> sd) - sd


class Profile:
    """FRI profile: rate 2^-k, |D0| = 2^n0, extension degree e, Q queries."""

    def __init__(self, k=4, n0=26, e=8, Q=147):
        self.k, self.n0, self.e, self.Q = k, n0, e, Q
        self.F = P**e
        self.rounds = n0 - k

    # sqrt(rho) = 2^(-k/2).  For odd k it is irrational, so it is replaced by a
    # rational upper bound (and 1/sqrt(rho) likewise by an upper bound).
    def root(self, up):
        s = 10**40
        v = isqrt(s * s // 2**self.k)            # floor(s*sqrt(rho))
        exact = v * v * 2**self.k == s * s
        return Fr(v if exact or not up else v + 1, s)

    def inv_root(self):
        return 1 / self.root(up=False)

    def commit(self, m):
        n = 2**self.n0
        a = Fr(2 * m + 1, 2)**7 * n * n * 2**self.k * self.inv_root() / (2 * self.F)
        b = Fr((2 * m + 1) * (n + 1) * 2 * self.rounds, self.F) * self.inv_root()
        return a, b

    def query(self, m, Q=None):
        return (self.root(up=True) * (1 + Fr(1, 2 * m)))**(self.Q if Q is None else Q)

    def deep(self, m):
        # Johnson list size L <= m/rho (for eta = sqrt(rho)/(2m)).  Two list members agree at z
        # with probability at most deg/(|F|-|D0|); the union is over all pairs.
        n, L = 2**self.n0, m * 2**self.k
        return Fr(L * L, 2) * Fr(n // 2**self.k, self.F - n)

    def opening(self, m, words=5):
        # Lemma S1 (DEEP round of the Layer-1 opening).  (i) For each of the `words` committed
        # words, two list members agree at z; (ii) for some tuple of list members (one per word)
        # that violates a quotient identity as polynomials, the identity (degree <= 2n) vanishes
        # at z.  Union over all L^words tuples.
        n, L = 2**(self.n0 - self.k), m * 2**self.k
        pairs = words * self.deep(m)
        ident = Fr(L**words * 2 * n, self.F - 2**self.n0)
        return pairs + ident

    def rbr(self, m):
        a, b = self.commit(m)
        alg = Fr(2**26 * m * 2**self.k, self.F)  # any algebraic round of degree <= 2^26, times list size
        return max(a + b, self.query(m), self.opening(m), alg) + 20 * SAMPLING(self.e)  # largest tuple per round: 20 coordinates of r0

    def best_m(self):
        """Integer m >= 3 that minimises the round-by-round error (ternary search on log m)."""
        def f(m):
            a, b = self.commit(m)
            return max(a + b, self.query(m))
        lo, hi = 3, 2**60
        while hi - lo > 2:                       # commit grows, query shrinks: find the crossing
            mid = (lo + hi) // 2
            a, b = self.commit(mid)
            if a + b < self.query(mid):
                lo = mid
            else:
                hi = mid
        return min(range(lo, hi + 1), key=f)

    def bits(self, m=None):
        m = self.best_m() if m is None else m
        err = 2**(LOG_C + LOG_K) * (2**(2 * LOG_T) * self.rbr(m) + Fr(2**(3 * LOG_T), 2**LAMBDA))
        return -flog2(err)


def SAMPLING(e):
    """Distance from uniform of one F_{p^e} element built from e 384-bit squeezes."""
    return Fr(e * P, 2**384)


def q_min(k=4, n0=26, e=8, limit=700):
    """Smallest Q with at least TARGET bits, or None."""
    # cheap lower bound: the commit phase at m = 3 does not depend on Q
    if Profile(k, n0, e, limit).bits() < TARGET:
        return None
    lo, hi = 1, limit
    while lo < hi:
        mid = (lo + hi) // 2
        if Profile(k, n0, e, mid).bits() >= TARGET:
            hi = mid
        else:
            lo = mid + 1
    return lo


def is_prime(n):
    if n < 2:
        return False
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % a == 0:
            return n == a
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):   # deterministic below 3.3e24
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


# ---------------------------------------------------------------- lattice
# P128 modulus q = Q1*Q2.  Both primes are 33 mod 64, so X^4096+1 splits into 16 irreducible
# factors of degree 256 modulo each (partial splitting, needed for invertible challenge differences).
Q1, Q2 = 2**64 - 95, 2**64 - 2463
# Auxiliary NTT primes (1 mod 8192) used only to compute ring products exactly over Z.
NTT_PRIMES = (18446744073709436929, 18446744073709314049, 18446744073709305857,
              18446744073709264897, 18446744073708797953)   # all below 2^64, as in crt_ntt.rs
CHALLENGE_WEIGHT = 33         # folding challenges: exactly 33 coefficients in {-1,+1}, the rest 0
RING_D = 4096
MAX_FOLD = 65                 # at most B+1 = 65 instances folded per step (B <= 64)
B2 = 546_000_000


def root_hermite(b):
    return ((b / (2 * pi * EULER)) * (pi * b)**(1 / b))**(1 / (2 * (b - 1)))


def core_svp(n, log_q, log_beta):
    """Smallest BKZ block size reaching norm 2^log_beta in the best sub-lattice."""
    lo, hi = 50, 200_000
    while lo < hi:
        b = (lo + hi) // 2
        if 2 * sqrt(n * log_q * log2(root_hermite(b))) <= log_beta:
            hi = b
        else:
            lo = b + 1
    return lo, round(sqrt(n * log_q / log2(root_hermite(lo))))


def main():
    print("== FRI and QROM, profile P128 ==")
    pr = Profile()
    m = 2**19 - 1
    a, b = pr.commit(m)
    assert pr.rounds <= 26
    L = m * 2**pr.k                              # Johnson list size of the committed codeword
    rows = [
        ("output point r0 (20 var.), x list", Fr(20 * L, pr.F)),
        ("GKR sumcheck round, x list", Fr(3 * L, pr.F)),
        ("layer combiners, x list", Fr(2 * L, pr.F)),
        ("multilinear opening, x list", Fr(2**26 * L, pr.F)),
        ("DEEP out-of-domain sample, one word", pr.deep(m)),
        ("DEEP round of Lemma S1, 5 words", pr.opening(m)),
        # Degree-shifted DEEP batching: ten words (Q_i, X^{s_i} Q_i); BCIKS Lemma 8.2 / Thm 8.3 error does not depend on the number of words.
        ("FRI commit, batching term", a),
        ("FRI commit, folding term", b),
        ("FRI commit, total", a + b),
        ("FRI query, Q=147", pr.query(m)),
        ("FRI query, Q=146", pr.query(m, 146)),
        ("sampling distance, one element", SAMPLING(8)),
        ("sampling distance, 10 batching coefficients", 10 * SAMPLING(8)),
        ("sampling distance, 20 coordinates of r0", 20 * SAMPLING(8)),
        ("epsilon_FRI", a + b + pr.query(m)),
        ("kappa_rbr", pr.rbr(m)),
    ]
    for name, v in rows:
        print(f"  {name:36s} 2^{flog2(v):.4f}")
    need = Fr(1, 2**(2 * LOG_T + TARGET + LOG_C + LOG_K))
    assert pr.query(m) < need < pr.query(m, 146)
    print(f"  bits over K=2^{LOG_K} proofs: {pr.bits(m):.4f}   single proof: {pr.bits(m) + LOG_K:.4f}")
    assert 129.9 <= pr.bits(m) < 130.0          # reported as 2^-129.9, not 2^-130
    print(f"  margin left for log2(C): {LOG_C + pr.bits(m) - TARGET:.1f} bits before 128 is lost")
    print(f"  Johnson bound at Q=96: 2^{flog2(pr.query(m, 96)):.1f}")
    print(f"  P-proto query term at Q=24: 2^{flog2(pr.query(m, 24)):.1f}")

    print("== Field lift, no-wrap bound (exact integers) ==")
    # four balanced base-2^16 digits, each in [-2^15, 2^15)
    Z = 2**15 * (2**48 + 2**32 + 2**16 + 1)      # largest magnitude they can encode
    top = 2**15 - 1
    reach = top * (2**48 + 2**32 + 2**16 + 1)    # largest positive value
    assert (P - 1) // 2 <= reach                 # every centred representative is encodable
    half = (P - 1) // 2
    kmax = (half * half + half) // P             # largest honest quotient
    assert kmax < 2**59 <= reach
    E = Z * Z + Z + Z * P
    q = Q1 * Q2
    assert E < q // 2 and log2(E) < 126.4
    # sign-magnitude digits in [0, 2^16) would not satisfy the bound
    assert (2**64 - 1)**2 > q // 2
    print(f"  max |E| = 2^{log2(E):.3f} < q/2 = 2^{log2(q)-1:.3f}; largest honest quotient 2^{log2(kmax):.3f}")
    print("  with digits in [0,2^16) and a separate sign, |ab| reaches 2^128 > q/2")

    print("== Primes ==")
    for x in (Q1, Q2):
        order = next(o for o in range(1, 2 * RING_D + 1) if pow(x, o, 2 * RING_D) == 1)
        assert is_prime(x) and x < 2**64 and x % 64 == 33 and order == 256
    for x in NTT_PRIMES:
        assert is_prime(x) and x % (2 * RING_D) == 1 and 2**63 < x < 2**64
    # integer coefficients of A*u (|a| <= q/2, balanced digits |u| <= 2^15, d terms) fit three NTT primes
    coef = RING_D * (q // 2) * 2**15
    M = NTT_PRIMES[0] * NTT_PRIMES[1] * NTT_PRIMES[2]
    assert 2 * coef < M and 2 * coef > NTT_PRIMES[0] * NTT_PRIMES[1]   # three primes needed and sufficient
    full = RING_D * (q // 2) ** 2                                   # two full-width operands
    P5 = 1
    for x in NTT_PRIMES:
        P5 *= x
    assert 2 * full < P5 and 2 * full > P5 // NTT_PRIMES[-1]           # five primes needed and sufficient
    print(f"  q1 = 2^64-95, q2 = 2^64-2463: prime, 33 mod 64, X^{RING_D}+1 has 16 factors of degree 256 mod each")
    print(f"  log2 q = {log2(q):.4f}; exact products of A*u need |coef| < 2^{log2(coef):.1f}: three 64-bit NTT primes; full x full: five")

    print("== Folding challenge set ==")
    from math import comb
    w = CHALLENGE_WEIGHT
    size = comb(RING_D, w) * 2**w
    ls_bound = min(x ** (1 / 16) for x in (Q1, Q2)) / 4      # Lyubashevsky-Seiler, k = 16 factors
    assert ls_bound > 2 and all(3**16 * 16**8 < x for x in (Q1, Q2))   # exact: (3*sqrt(16))^16 < q_i, so |y|_inf <= 3 is invertible
    # differences of two challenges have |.|_inf <= 2 < 3, so every difference is invertible in R_q
    fold_err = Fr(MAX_FOLD, size)
    assert log2(size) > 306 and flog2(fold_err) < -300 and fold_err < pr.rbr(m)
    print(f"  |C| = 2^{log2(size):.2f} (weight {w}, signs +-1); invertibility bound q_i^(1/16)/4 = {ls_bound:.3f} > 2")
    print(f"  folding challenge error {MAX_FOLD}/|C| = 2^{flog2(fold_err):.2f} < kappa_rbr; extraction slack |c-c'|_1 <= {2*w}")
    print(f"  if compiled like Layer 1: K*eps_fold <= 2^{LOG_C + LOG_K + 2*LOG_T + flog2(fold_err):.1f}")

    print("== Module-SIS, l2 core-SVP ==")
    lb = 1 + 16 + log2(B2)
    print(f"  log2 beta = {lb:.2f}")
    for d, k in ((2048, 1), (4096, 1), (4096, 2)):
        bs, w = core_svp(d * k, log2(Q1 * Q2), lb)
        assert 0.265 * bs > TARGET
        print(f"  d={d} kappa={k}: b={bs} w={w} classical 2^{0.292*bs:.0f} quantum 2^{0.265*bs:.0f}")
    print("  gamma_ext sweep (d=4096):",
          {g: core_svp(4096, log2(Q1 * Q2), 1 + g + log2(B2))[0] for g in (0, 8, 16, 24, 32, 48)})
    mc, mu = int((B2 / 2**15)**2), int((B2 / 2**16)**2)
    print(f"  B2 covers {mc:,} centred digits or {mu:,} digits of magnitude below 2^16")

    print("== Source-chain hash (256 bit, inherited) ==")
    print(f"  generic collision term t^3/2^256 = 2^{3*LOG_T-256};  second preimage t^2/2^256 = 2^{2*LOG_T-256}")
    print("ALL ASSERTIONS PASSED")


if __name__ == "__main__":
    main()
