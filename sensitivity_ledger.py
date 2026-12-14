#!/usr/bin/env python3
"""Recompute the sensitivity table, the figure data, and the gas table (standard library only).

Run:  python3 sensitivity_ledger.py            prints every table entry
      python3 sensitivity_ledger.py --csv F    also writes the figure data to file F
"""
import sys
from math import ceil, floor
from security_budget import Profile, q_min, core_svp, B2, log2

DIGEST, STMT, COMMIT = 64, 282, 4096 * 16        # bytes
SIG = {"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627, "SLH-DSA-SHA2-128s": 7856}
DEG = 22                                         # log2 of the P128 degree bound


def fri_bytes(Q, n0=26, k=4, e=8):
    r, bf = n0 - k, ceil(61 * e / 8)
    return DIGEST * r + Q * sum(2 * bf + DIGEST * (n0 - i - 1) for i in range(r)) + bf


def auth(scheme, k=3):
    return k * SIG[scheme] + 1                   # k signatures and a one-byte signer bitmap


def main():
    kib = lambda b: b / 1024
    print("== queries (rho=1/16, e=8) ==")
    for Q in (24, 96, 128, 147, 160):
        print(f"  Q={Q}: {kib(fri_bytes(Q)):.1f} KiB, {Profile(Q=Q).bits():.2f} bits")
    print("== rate at fixed degree 2^22; smallest Q with 128 bits ==")
    for k in (2, 3, 4, 5):
        Q = q_min(k, DEG + k)
        print(f"  rho=1/{2**k}: |D0|=2^{DEG+k}, Q={Q}, {kib(fri_bytes(Q, DEG+k, k)):.1f} KiB, "
              f"{Profile(k, DEG+k, 8, Q).bits():.2f} bits")
    base = fri_bytes(147)
    r32 = fri_bytes(q_min(5, DEG + 5), DEG + 5, 5)
    print(f"  rho 1/16 -> 1/32 saves {100*(1-r32/base):.1f}% of the FRI bytes")
    print("== challenge-field degree ==")
    for e in (4, 6, 8):
        print(f"  e={e}: bits at Q=147: {Profile(e=e).bits():.2f}; smallest Q: {q_min(e=e)}")
    print(f"  e=6, Q={q_min(e=6)}: {kib(fri_bytes(q_min(e=6), e=6)):.1f} KiB")
    print("== lattice ==")
    for d, kk in ((2048, 1), (4096, 1), (4096, 2)):
        print(f"  d={d} kappa={kk}: b={core_svp(d*kk, 128, 17 + log2(B2))[0]}, {kib(d*kk*16):.0f} KiB")
    print("== authorisation ==")
    for n in SIG:
        print(f"  {n}: {auth(n)} bytes")
    print("== batch: one transfer needs degree at most 2^20, a batch of B needs B*2^20 ==")
    for B, n0 in ((1, 26), (4, 26), (16, 28), (64, 30)):
        assert B * 2**20 <= 2**(n0 - 4)
        tot = (fri_bytes(147, n0) + COMMIT + auth("ML-DSA-65")) / B + STMT
        print(f"  B={B}: |D0|=2^{n0}, {tot:,.0f} bytes per transfer ({kib(tot):.1f} KiB), "
              f"{Profile(n0=n0).bits():.2f} bits")
        assert Profile(n0=n0).bits() >= 128
    print("== calldata gas (millions) for the measured proofs and the P128 ledger, Table onchain-feasibility ==")
    rows = (("AMB-D8 GKR transcript, no opening", 1_670_717),
            ("AMB-D8 LB-TGK-2 proof", 2_909_513),
            ("AMB-D8 LB-RSG-1 proof", 4_252_281),
            ("P128 ledger, B=1", 3_472_915))
    for name, b in rows:
        z, nz, f76 = b * 10 / 1e6, b * 40 / 1e6, b * 64 / 1e6
        print(f"  {name}: {b:,} B  EIP-7623 zero {z:.2f}  non-zero {nz:.2f}  EIP-7976 {f76:.2f}  "
              f"(cap {2**24/1e6:.2f}: {'above' if z > 2**24/1e6 else 'reaches cap only for non-zero-heavy mixes' if nz > 2**24/1e6 else 'below'})")
    for name, n in (("45 KiB wrapper", 45 * 1024), ("192 B wrapper", 192)):
        print(f"  {name}: standard {16*n/1e6:.4f} M, floor-40 {40*n/1e6:.4f} M, floor-64 {64*n/1e6:.4f} M")
    if "--csv" in sys.argv:
        path = sys.argv[sys.argv.index("--csv") + 1]
        with open(path, "w") as f:
            f.write("Q,bits,fri_kib\n")
            for Q in sorted(set(range(16, 201, 4)) | {146, 147}):
                bits = Profile(Q=Q).bits()
                f.write(f"{Q},{floor(bits * 100) / 100:.2f},{kib(fri_bytes(Q)):.1f}\n")   # rounded down
        print("wrote", path)


if __name__ == "__main__":
    main()
