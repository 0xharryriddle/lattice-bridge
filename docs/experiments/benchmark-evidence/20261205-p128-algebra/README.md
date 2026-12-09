# Two arithmetic checks for R1.2 and R1.3

These are properties of one field draw and one candidate challenge difference. They do not change any proof profile or establish knowledge extraction, a Fiat-Shamir compiler constant or a security level. Earlier results and PDFs are unchanged.

## When one signed-monomial division preserves a short witness

Use the coefficient Euclidean norm (concatenate all coefficients of a module vector). Work first over `A = Z[X]/(X^d+1)`, with `d=4096`, not over the CRT residues. For the **candidate, not adopted** set `c_i = X^i`, take distinct exponents modulo `2d`. If two response lifts `z_i,z_j` are known, set `k = j-i mod 2d`, `v = X^(-i)(z_i-z_j)`, `g = gcd(k,d)`, `h=d/g` and `U=X^k`. The equation of interest is `(1-U)w=v`. This calculation does **not** establish that accepting transcripts supply such responses or such an equation.

Because `d` is a power of two and `0<k<2d`, `k/g` is odd. Hence `U^h=-1`, including `k=d`, where `h=1`. For `S = 1+U+...+U^(h-1)`, both `(1-U)S` and `S(1-U)` equal 2. An integral solution exists **if and only if every coefficient of `Sv` is even**. Necessity follows from `Sv=2w`; for sufficiency take `w=Sv/2` and use the identity. It is unique because `A` is free over `Z` as an additive group. Equivalently, the coefficient sum on each of the `g` index cycles of `v` must be even: modulo two the signs disappear and `S` adds every member of that cycle once.

Each signed monomial is an isometry. Therefore `||w||_2 <= (h/2)||z_i-z_j||_2 <= h B` **if** both integral response norms are at most `B` and the parity condition holds. Over odd `q=q1*q2`, `S/2` is the modular inverse of `1-U` regardless of parity. That modular fact alone does not imply the short *integral* solution. If `h B < q/2`, the short integral coefficients are also their centered representatives. With the illustrative response cap `B=546,000,000`, the worst single-division bound would be `2,236,416,000,000`. The paper's `B2` is not evidence of that response cap. There is no implemented P128 parity/fork mechanism, derived full-reduction `gamma_ext`, or justified repetition count here. Candidate entropy remains 13 bits per uniform draw.

## What the SHAKE measurements cannot say about P128

`crates/devirgo/src/shake_transcript.rs::draw` returns `FieldElement { real, img: 0 }`. For a scalar GKR field draw, the probability of membership in the embedded base field is therefore one. For a uniformly random element of `F_(p^8)` it is `p^-7`, where `p=2^61-1`. Membership alone gives statistical distance at least `1-p^-7`; equality holds for a uniform embedded base-field distribution. This concerns field draws (output coordinates, sumcheck points or combiners), not FRI position indices or every kind of transcript message.

For the manuscript's idealized, eight independent 384-bit words reduced coordinate-wise modulo `p` in a basis starting at 1, let `M=2^384`. Exactly `ceil(M/p)` words map to zero. The base-field membership probability is `[ceil(M/p)/M]^7`, strictly between `2^-427` and `2^-426`. This calculation explains why the strict SHAKE timing and conformance cases cannot replace octic-field conformance, even though both profiles name SHAKE256. It is not an attack probability or a bound on a composed protocol. It does not model an adversarial QROM transcript or identify the compiler constant.

## Reproduce

Run `python3 -IB check.py | cmp - result.json` beside this file. Check `sources.sha256` from the repository root. The checker covers all 8,191 nonzero exponent differences for the degree-4096 **candidate**, and all difference vectors with coefficients in `{-1,0,1}` for `d=2,4`. The general statements above follow algebraically, not from finite examples. Prior candidate analysis: `docs/experiments/benchmark-evidence/20261205-fgcs-revision-checks/captures/20261205-fgcs-revision-checks/analysis/README.md`. The P128 target is in the transcript table of `docs/paper/main.tex`. No QROM proof, circuit change or full-profile performance measurement is part of this check.
