# Baseline Comparison Notes

This document summarizes the baseline comparison rows produced by `baseline_compare`.

## nightstream_dense_stress

- **Fixture:** depth6 (sample 1)  
  - Scenario: nightstream_dense_zero_r1cs_4000_bare_reduction  
  - Assumption: PostQuantumLattice  
  - Status: NativeMeasured  
  - Implemented natively: true  
  - Prover time: 18.0 ms  
  - Verifier time (NativeMeasured): 4.670 ms  
  - Proof bytes (NativeMeasured, nightstream_reduction_only_bincode): 4511  
  - Constraint count: 4000  
  - Notes: Bare reduction only, no opening. Nightstream dense zero R1CS, setup seed 42; 4000 rows identical at both depths. Not Symphony or a bridge proof.  

- **Fixture:** depth8 (sample 1)  
  - Scenario: nightstream_dense_zero_r1cs_4000_bare_reduction  
  - Assumption: PostQuantumLattice  
  - Status: NativeMeasured  
  - Implemented natively: true  
  - Prover time: 22.8 ms  
  - Verifier time (NativeMeasured): 4.671 ms  
  - Proof bytes (NativeMeasured, nightstream_reduction_only_bincode): 4511  
  - Constraint count: 4000  
  - Notes: Bare reduction only, no opening. Nightstream dense zero R1CS, setup seed 42; 4000 rows identical at both depths. Not Symphony or a bridge proof.  

## nightstream_sparse_stress

- **Fixture:** depth6 (sample 1)  
  - Scenario: nightstream_empty_sparse_ccs_bare_reduction  
  - Assumption: PostQuantumLattice  
  - Status: NativeMeasured  
  - Implemented natively: true  
  - Prover time: 2396.1 ms  
  - Verifier time (NativeMeasured): 431.586 ms  
  - Proof bytes (NativeMeasured, nightstream_reduction_only_bincode): 6191  
  - Constraint count: 391627  
  - Notes: Bare reduction only, no opening. Empty sparse CCS, setup seed 42; 391627 historical rows; not a bridge proof.  

- **Fixture:** depth8 (sample 1)  
  - Scenario: nightstream_empty_sparse_ccs_bare_reduction  
  - Assumption: PostQuantumLattice  
  - Status: NativeMeasured  
  - Implemented natively: true  
  - Prover time: 2428.1 ms  
  - Verifier time (NativeMeasured): 427.765 ms  
  - Proof bytes (NativeMeasured, nightstream_reduction_only_bincode): 6191  
  - Constraint count: 391629  
  - Notes: Bare reduction only, no opening. Empty sparse CCS, setup seed 42; 391629 historical rows; not a bridge proof.  

## Unavailable Baselines

All executed baselines are represented. No executed baseline failed.
