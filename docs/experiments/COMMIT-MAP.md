# Source Commit Provenance Map

Prior to public release, the development history from `849e1b2` onward was cleaned (splitting `849e1b2` into four commits and removing internal working notes):

- **`849e1b2` was split into four commits:** code, scripts, evidence, and manuscript/docs. Their union is the original tree.
- **Internal working notes were removed** from every commit prior to public release.

No other change was made. Each later commit has the same tree as before, minus that one file, and the same author, date and message. Evidence READMEs and `machine.json` files written before the rewrite cite the **old** hashes; use this table to translate them. Code at an old hash is byte-identical to the code at its new hash.

| Old | New | Subject |
|---|---|---|
| `849e1b2` (part) | `6610294f15c8` | Add the strict bridge research profile and revised components |
| `849e1b2` (part) | `e58b45dd21b0` | Add the parameter ledger, packaging and evidence scripts |
| `849e1b2` (part) | `4959411666ee` | Add the benchmark evidence captures |
| `849e1b2` (part) | `8a1736da102e` | Move the FGCS manuscript to docs/paper and archive superseded drafts |
| `8ff89dca00c6` | `9ee48b1030e0` | Measure prove/verify of the full public AMB circuit and MPT depth fixtures |
| `a00385f12eec` | `1a5b4a4ec136` | Add an RS-committed GKR research frame and an LB-TGK-2 admission/load harness |
| `1e83a79c9736` | `e33a969a4818` | Draw RS-GKR challenges in Fp2 and keep the load harness on loopback |
| `e19347de49da` | `bd4d239d25f0` | Run each load case as warm-up plus ten fresh server trials; add a fold batch driver |
| `0a346dbdb2cf` | `5782a82b63a7` | Add evidence: prove/verify of the full public AMB circuit (code 8ff89dc) |
| `7e5418035704` | `29b43848b276` | Kaggle sessions: ship only build inputs and verify each file against its Git blob ID |
| `3c1c067b9a7e` | `813dbdf2fc8f` | Drop the SuperNeo 924/208 ms README row; fetch Nightstream with the git CLI on Kaggle |
| `613c8f0db2b5` | `42de5a7c40f1` | Admit 64 strict originals at the smallest width; serve Nightstream 90f179e from a bundle; add the reproduction runbook |
| `2550593181b0` | `ea4ef42f5e23` | Add evidence: AMB with MPT depth 6/8 and the LB-RSG-1 near-P128 Layer 1 |
| `deda97925b8e` | `777cdb8bba34` | Add the raw data, fixtures and proofs of the AMB depth and LB-RSG-1 captures |
| `2612d760eb4d` | `e4eaf9e06aae` | LB-RSG-1 README: basic fixtures have 170 GKR layers (Σb 2,571 / 2,668), counted from archived bundles |
| `d23bf7eca634` | `1a92e9dca2cc` | Add evidence: admission under six workloads, per-request CSV joined by request ID (code 3c1c067) |
| `4ecf9da07844` | `ed14d0a03d9f` | Load driver: no shared physical core between server and generator; count sent vs scheduled; offline reanalysis |
| `3808a9e6959b` | `e11ac3d3f1de` | Add evidence: strict Layer-2 fold of 64 chain:1 originals (code 4ecf9da) |
| `5ac61b894e7f` | `cd80526c46ca` | Re-measure admission with disjoint server/generator cores (code 4ecf9da); fix fold README wording |
| `b0eba6843594` | `224efef77bda` | Add evidence: Nightstream 90f179e Group-B workloads, 10 fresh processes + 10 in-process reps (Kaggle, code 7e54180) |
| `7b210dea0f94` | `c6b4f3c69337` | Add evidence: load sweep 1/4/16 connections x 2-256 req/s on LB-TGK-2 D6 (code 4ecf9da); update runbook |
| `c0697540acbd` | `0a3f96599a26` | Add a perf-based verifier profile driver with component attribution and folded stacks |
| `2172f3504208` | `033914f83011` | Add evidence: perf profiles of the Layer-1 verifiers with folded stacks (code c069754) |
| `b3419f8fe5fb` | `fde74130a77f` | Add a clean-commit rerun driver for the two captures measured with runner-source.patch |
| `37cb68c80043` | `fb40ff369bb1` | Add evidence: clean-commit rerun of the patched-tree GKR and FRI captures (code b3419f8) |
| `40067c44c8a6` | `db4226a4f19a` | Rerun the strict integration checks at 37cb68c and let them supersede the tested-source pins |
| `4b22ef95bc49` | `7892c17e2a7e` | Index the benchmark captures |
| `84bc308af22b` | `be623277ab74` | Add evidence: fuzzing the four decoder targets, 25.5 CPU-h each, no crash (Kaggle, code 7e54180) |

Full 40-character pairs, one per line (`old new`):

```
8ff89dca00c64a2820ee214f1ba1a15a7ba72b93 9ee48b1030e049371559b8cf6aaa0e508622d741
a00385f12eecc3dd30ef82041a7d79f3afeb1456 1a5b4a4ec13655cf26af6ba0339551da132bebef
1e83a79c973643947ae5ddfc2e862f03f2e66951 e33a969a4818be38573cc7c75de0948484afa93a
e19347de49dadceec47dd30290f3705617bf898d bd4d239d25f064d7f5d4d5b4848d5c887d848481
0a346dbdb2cf1335c57544961ad6bc410d3db261 5782a82b63a7eaf82f4258862363aa0f2d8afb00
7e5418035704e2bf6185b12165a0cb94b2e39b90 29b43848b2762413ee4dce751fb025090f309d5c
3c1c067b9a7eece3217f80e0c7a38cf7bb2788a5 813dbdf2fc8fa3fb529846fbab2ab6277aefa890
613c8f0db2b58840517a68623230d9d48b40423c 42de5a7c40f1a078041f29a2f549c0db97eef924
2550593181b04133a06be60b0140e6dd6059f44b ea4ef42f5e235ad8a0fcc8c78c97bb3625130d41
deda97925b8e7300d6f6e4a12417578fda613c9a 777cdb8bba3405e6f93567d70d3d3c5c8f0ca209
2612d760eb4d0452e44c7ac466602953bc52bfe2 e4eaf9e06aaec26ec1d4c867b93485909f99ad74
d23bf7eca6340f01d26d00c7e2109898976dd4e2 1a92e9dca2cccaba9b258e02df794cac6fd87387
4ecf9da07844bed7eaf8429831bb5fd0c02aa939 ed14d0a03d9fea2468fe82d6f2803a6bb4679ade
3808a9e6959b1d01a98ef2e727333ae55f210f21 e11ac3d3f1de9211fb30cd2e65141e08ca337c87
5ac61b894e7f9fd53c8300a880b2ec63e7e5842b cd80526c46ca4d5da4fc049bfffa49be7f66e015
b0eba684359497ee38feb64aeae612a673ccc4a6 224efef77bda1fa3249cbb95df5d022257fbbb8d
7b210dea0f94498e9a20559f8a70cebc54bef56d c6b4f3c6933783a1a61589f55fda371f3c01d59e
c0697540acbd981893024322894838532346d4c9 0a3f96599a266134be9c014414023e3bb65db176
2172f3504208a8d2264fcdfeb7039b8b79263c6b 033914f8301114bcca4d21f90e776cc6473e5620
b3419f8fe5fba90c34862143f09f6f5f59f98ac4 fde74130a77fbda18a49b6a00858acee7a777f02
37cb68c80043be859635e3be2a1f6e6c92eddb6e fb40ff369bb116542db868a0422529732ff09b3d
40067c44c8a6db12075b2722ee78ec426815dbd0 db4226a4f19ace8e6a8a4b4329b07a47671c3efd
4b22ef95bc49f93dbafcfd801331e5d7fe9833d7 7892c17e2a7ef74243752c07f49250b9c8111bd0
84bc308af22bc10e9d83e1625204d5021c153973 be623277ab74624df60d7c4b9104cd2f18c4b354
```
