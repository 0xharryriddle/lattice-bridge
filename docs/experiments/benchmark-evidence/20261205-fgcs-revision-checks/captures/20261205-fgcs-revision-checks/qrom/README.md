# R1.2 / P0.7 / P2.3: what ePrint 2025/2166 proves

**Decision:** cite this as an adaptive, multi-round QROM knowledge theorem for a specified BCS compiler, not as a concrete security bound for P128. The candidate is relevant; the project's numerical constant, lifetime bound, oracle correspondence and extractor cost remain unproved.

## Sources verified on 2026-12-05

- Alessandro Chiesa, Zijing Di, Zihan Hu and Yuxi Zheng (CDHZ), *How to Prove Post-Quantum Security for Succinct Non-Interactive Reductions*. [EUROCRYPT 2026, Part VII, pp. 389–415](https://doi.org/10.1007/978-3-032-25336-1_14), published May 9, 2026. The theorem numbers below refer to the March 2, 2026 **full version** of [ePrint 2025/2166](https://eprint.iacr.org/2025/2166), not the proceedings pagination. [Full PDF read via the ePrint mirror](https://eprint.iacr.asia/2025/2166.pdf), SHA-256 `2cfb88c76732d9f39f4b1943b4aabc0390dd3d17830d91d910c38e16e4bb5a30`.
- Alessandro Chiesa, Peter Manohar and Nicholas Spooner (CMS19), *Succinct Arguments in the Quantum Random Oracle Model*. [TCC 2019, informal Thm. 3 and §2.9](https://doi.org/10.1007/978-3-030-36033-7_1); [ePrint 2019/834](https://eprint.iacr.org/2019/834), full version dated January 14, 2020. [Full PDF read via the ePrint mirror](https://eprint.iacr.asia/2019/834.pdf), SHA-256 `c3258e2faa339bdc441403d73aba9fee7d03687121c3369ef007ccce71cd2b41`.

## Verified theorem statements

**CMS19 baseline.** Full-version Def. 8.5 and Thm. 8.6(2), printed p. 40, require round-by-round (RBR) **knowledge** of the public-coin IOP. For a fixed instance accepted with probability at least $\mu$, the extractor succeeds with probability $\Omega(\mu-t^2\kappa-t^3/2^\lambda)$; the adversary is allowed $t-O(q\log\ell)$ queries ($q$ IOP queries, $\ell$ proof length). This is an extraction-success lower bound, not the probability of acceptance without a witness in the project's adaptive lifetime experiment. Section 8.5.2 describes compressed-oracle simulation and calls to the underlying extractor; Remark 8.2 and §8.6 distinguish even two BCS hash-chain conventions.

**What CDHZ adds.** Defs. 3.5–3.6 allow *relaxed* RBR knowledge: a knowledge-state predicate and a deterministic polynomial-time extractor must carry a later state's witness back across a round, except with bounded error. [Thm. 6.10, p. 46](https://eprint.iacr.asia/2025/2166.pdf#page=46), is the knowledge theorem (6.9 is soundness). For fixed statement set and proximity $\delta$, its post-quantum state-restoration bound is

$$
\kappa_{\rm sr}\le 80(t+k+1)(w+k)\kappa_{\rm RRBR}+(t+k+1)k\,2^{-r_{\min}}.
$$

Here $k$ counts interactive rounds, $t$ is the move budget, $w$ the query probability mass on the randomness oracles, $r_{\min}$ the shortest verifier randomness string, and $\kappa_{\rm RRBR}$ the maximum over rounds and the statement set. Extraction time is $O(k\,et_{\rm RRBR}+s)$ for state-restoration salt size $s$. The **80** is for this intermediate reduction only.

[Thm. 11.3, pp. 78–79](https://eprint.iacr.asia/2025/2166.pdf#page=78), applies Construction 11.7 to a public-coin interactive oracle reduction (IOR) to a monotone output relation, with state-restoration straightline knowledge and post-quantum **multi-extractable** vector commitments (VCs, Def. 7.3). In Def. 10.3 the adversary can choose the instance. The bad event is a *valid output witness* but an *invalid extracted input witness* for the specified relaxed committed relations. For one reduction the bound has the following coefficients (function arguments suppressed, **not** equal query budgets):

$$
\kappa_{\rm NRDX,ext}\le
\max_{w_{\rm FS}+w_{\rm VC}+w_{\rm E}\le t}
 (4\kappa_{\rm sr}+4\kappa_{\rm extract}+8\kappa_{\rm offline}+4\kappa_{\rm online})
 +2q_V^2\kappa_{\rm com}.
$$

Here $q_V$ counts verifier oracle queries. The VC extraction and offline terms use $2t+1$; the online term also charges verifier and relation-decider queries. [Thm. 8.3, p. 53](https://eprint.iacr.asia/2025/2166.pdf#page=53), gives explicit terms for **its** Merkle scheme. For example, at VC budget $u$, $\kappa_{\rm offline}\le(160w_{\rm VC}u^2+16q_s\log_2\ell_{\max})2^{-\sigma}$ for query-set size $q_s$, maximum vector length $\ell_{\max}$ and VC digest width $\sigma$. Neither this nor the informal cubic collision term replaces the whole bound.

## Application to this project — inference, not a new theorem

| Question | What follows here |
|---|---|
| **A concrete $C$?** | No. The two GKR terminal multilinear claims are checked on explicit input; the standalone FRI component does not open them on the same committed word. No full IOR, knowledge-state predicate, backwards extractor, or exact-witness argument for this relation is established. Proximity arithmetic cannot supply $\kappa_{\rm RRBR}$. Neither 80 nor the compiler coefficients certify the illustrative $C=2^{16}$ or the required ceiling near $2^{17.9}$. |
| **Which oracle?** | CDHZ §3.2, Def. 6.1 and Construction 11.7 use indexed ideal random functions, queryable in superposition across indices. Each FS call includes the explicit instance, indexed commitments and the salt prefix through that round; the verifier rederives it and checks openings. A stateful SHAKE256 absorb/squeeze schedule with role tags is not that identification. One must match the input encodings, salts, all challenge distributions and query costs (or bound the difference). A 512-bit digest does not set $r_{\min}=512$ or turn SHAKE256 into an ideal oracle. |
| **A union over $K\le2^{20}$?** | These $K$ proofs are not the $k$ interactive rounds. A union bound needs no independence, but needs valid bounds for the individual bad events in the *same* adaptive shared-oracle experiment, with a global query budget and a compatible extractor. CDHZ Thm. 10.6 instead composes **two** compatible reductions on the same emulated oracle: it shifts budgets for verifier/extractor queries and adds a commutativity term. Neither statement supplies the project's $K$ multiplier by itself. |
| **Extractor time?** | Thm. 11.3 / Construction 11.8 give $O(et_{\rm sr}+et_{\rm VC}(\lambda,2t+1,\sigma,\Sigma,\ell_{\max},n_y+k))$, where $n_y$ counts implicit input vectors. For $m$ Merkle schemes, Thm. 8.3 gives $et_{\rm MT}=O(m\,u\,\ell_{\max}(\log_2\lvert\Sigma\rvert+\nu+\sigma))$ at budget $u$, with leaf-salt width $\nu$. These are reusable symbolic costs, not a concrete $T_{\rm ext}$ for the bridge. They do not include its separate folding/range/norm extractor. |

Local comparison: `docs/paper/main.tex` (P128 transcript table and opening assumption), `docs/paper/supplementary.tex` (§S2 and Game 4), `docs/paper/todo.txt` (P0.6, P0.7, P2.3). This check resolves the named paper only; it neither rules out other theorems nor changes the manuscript or implementation.
