# Baseline Comparison Notes

This document summarizes the baseline comparison rows produced by `baseline_compare`.

## hypernova

- **Fixture:** depth6  
  - Assumption: ClassicalDiscreteLog  
  - Status: PaperCostModel  
  - Implemented natively: false  
  - Prover time: 607.0 ms  
  - Verifier time: 40.9 ms  
  - Proof size: 54144 bytes  
  - Constraint count: 1591627  
  - Notes: Classical recursion baseline (Nova/HyperNova/ProtoStar). Deterministic cost model; NOT post-quantum secure. Native integration not attempted because adapting the EVM bridge relation to a Nova-style R1CS instance remains a separate circuit engineering task. relation_constraints=391627, raw_keccak_constraints=1200000  

- **Fixture:** depth8  
  - Assumption: ClassicalDiscreteLog  
  - Status: PaperCostModel  
  - Implemented natively: false  
  - Prover time: 607.0 ms  
  - Verifier time: 40.9 ms  
  - Proof size: 56192 bytes  
  - Constraint count: 1591629  
  - Notes: Classical recursion baseline (Nova/HyperNova/ProtoStar). Deterministic cost model; NOT post-quantum secure. Native integration not attempted because adapting the EVM bridge relation to a Nova-style R1CS instance remains a separate circuit engineering task. relation_constraints=391629, raw_keccak_constraints=1200000  

## keccacheck

- **Fixture:** depth6  
  - Assumption: PostQuantumLattice  
  - Status: PaperCostModel  
  - Implemented natively: false  
  - Prover time: 27.3 ms  
  - Verifier time: 10.4 ms  
  - Proof size: 172288 bytes  
  - Constraint count: 68240  
  - Notes: Keccacheck (ePrint 2025/1764) deterministic cost-model baseline. Optimized hash backend only, not a full replacement proof system; native Lookup-gate circuit exists behind `--features keccacheck` but is a constraint-structure placeholder (~500K gates), not the optimized sum-check version. keccak_permutations=48; base_constraints_per_permutation=3800; amortization_factor=10  

- **Fixture:** depth8  
  - Assumption: PostQuantumLattice  
  - Status: PaperCostModel  
  - Implemented natively: false  
  - Prover time: 27.3 ms  
  - Verifier time: 10.4 ms  
  - Proof size: 172288 bytes  
  - Constraint count: 68240  
  - Notes: Keccacheck (ePrint 2025/1764) deterministic cost-model baseline. Optimized hash backend only, not a full replacement proof system; native Lookup-gate circuit exists behind `--features keccacheck` but is a constraint-structure placeholder (~500K gates), not the optimized sum-check version. keccak_permutations=48; base_constraints_per_permutation=3800; amortization_factor=10  

## neo_superneo

- **Fixture:** depth6  
  - Assumption: PostQuantumLattice  
  - Status: PaperCostModel  
  - Implemented natively: false  
  - Prover time: 332.7 ms  
  - Verifier time: 39.0 ms  
  - Proof size: 2249152 bytes  
  - Constraint count: 350211  
  - Notes: Neo/SuperNeo (ePrint 2026/242) deterministic cost model. variant=neo_cost_model; ccs_conversion_feasible=true; simd_restriction=true; native measurement not available in this repo.  

- **Fixture:** depth8  
  - Assumption: PostQuantumLattice  
  - Status: PaperCostModel  
  - Implemented natively: false  
  - Prover time: 332.7 ms  
  - Verifier time: 42.0 ms  
  - Proof size: 2265536 bytes  
  - Constraint count: 350212  
  - Notes: Neo/SuperNeo (ePrint 2026/242) deterministic cost model. variant=neo_cost_model; ccs_conversion_feasible=true; simd_restriction=true; native measurement not available in this repo.  

## superneo_native

- **Fixture:** depth6  
  - Assumption: PostQuantumLattice  
  - Status: NativeMeasured  
  - Implemented natively: true  
  - Prover time: 924.3 ms  
  - Verifier time: 207.5 ms  
  - Proof size: 6191 bytes  
  - Constraint count: 391627  
  - Notes: SuperNeo native (Goldilocks, Ajtai commit). Prove: 924.3ms, Verify: 207.5ms, Proof: 6191B, Constraints: 391627  

- **Fixture:** depth8  
  - Assumption: PostQuantumLattice  
  - Status: NativeMeasured  
  - Implemented natively: true  
  - Prover time: 897.5 ms  
  - Verifier time: 195.7 ms  
  - Proof size: 6191 bytes  
  - Constraint count: 391629  
  - Notes: SuperNeo native (Goldilocks, Ajtai commit). Prove: 897.5ms, Verify: 195.7ms, Proof: 6191B, Constraints: 391629  

## symphony

- **Fixture:** depth6  
  - Assumption: PostQuantumLattice  
  - Status: PaperCostModel  
  - Implemented natively: false  
  - Prover time: 254.4 ms  
  - Verifier time: 40.8 ms  
  - Proof size: 2024576 bytes  
  - Constraint count: 310237  
  - Notes: Symphony (ePrint 2025/1905) deterministic cost model. High-arity lattice folding with external commitment chains; keccak_outside_circuit_count=48; keccak_inside_circuit_count=0; native integration not available.  

- **Fixture:** depth8  
  - Assumption: PostQuantumLattice  
  - Status: PaperCostModel  
  - Implemented natively: false  
  - Prover time: 254.4 ms  
  - Verifier time: 40.8 ms  
  - Proof size: 2024576 bytes  
  - Constraint count: 310238  
  - Notes: Symphony (ePrint 2025/1905) deterministic cost model. High-arity lattice folding with external commitment chains; keccak_outside_circuit_count=48; keccak_inside_circuit_count=0; native integration not available.  

## symphony_native

- **Fixture:** depth6  
  - Assumption: PostQuantumLattice  
  - Status: NativeMeasured  
  - Implemented natively: true  
  - Prover time: 7.1 ms  
  - Verifier time: 1.9 ms  
  - Proof size: 4511 bytes  
  - Constraint count: 4000  
  - Notes: Symphony high-arity lattice folding (Goldilocks, Ajtai commit). Prove: 7.1ms, Verify: 1.9ms, Proof: 4511B, Constraints: 4000  

- **Fixture:** depth8  
  - Assumption: PostQuantumLattice  
  - Status: NativeMeasured  
  - Implemented natively: true  
  - Prover time: 5.7 ms  
  - Verifier time: 1.9 ms  
  - Proof size: 4511 bytes  
  - Constraint count: 4000  
  - Notes: Symphony high-arity lattice folding (Goldilocks, Ajtai commit). Prove: 5.7ms, Verify: 1.9ms, Proof: 4511B, Constraints: 4000  

## Unavailable Baselines

All executed baselines are represented. No executed baseline failed.
