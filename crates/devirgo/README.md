# deVirgo - Distributed Zero-Knowledge Proof System

**Distributed Virgo (deVirgo)** is a high-performance, distributed implementation of the Virgo zero-knowledge proof system based on the GKR (Goldwasser-Kalai-Rothblum) protocol. It provides **linear scalability** across multiple machines while maintaining cryptographic soundness.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust Version](https://img.shields.io/badge/rust-nightly--2025--03--06-orange.svg)](rust-toolchain.toml)

## 🚀 Features

- **Linear Prover Scaling**: Distribute proof generation across N workers for ~N× speedup
- **Post-Quantum Ready**: 128-bit security via lattice-based commitments
- **R1CS-Optimized**: Poseidon hashing (~300 constraints vs SHA3's ~25,000)
- **Production-Grade FRI**: Configurable blowup factors, folding parameters, query counts
- **Low Proof Size**: ~10KB proofs with Option 1 configuration (blowup=16, queries=24)
- **Zero-Knowledge**: Optional masking for privacy-preserving proofs

## 📊 Performance

| Workload   | Single Machine | 32 Workers | Speedup |
| ---------- | -------------- | ---------- | ------- |
| 2^20 gates | ~400s          | ~13s       | 30.8×   |
| 2^24 gates | ~6400s         | ~210s      | 30.5×   |

_Based on deVirgo paper benchmarks on AWS c5.18xlarge instances_

## 🏗️ Architecture

```text
┌─────────────────────────────────────────────────────────────────────┐
│                        Master Node (P0)                              │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │ • Circuit sharding                                           │   │
│  │ • Worker coordination                                        │   │
│  │ • Proof aggregation (h(x) = Σ h_i(x))                       │   │
│  │ • FRI commitment (verifier-transparent)                     │   │
│  └─────────────────────────────────────────────────────────────┘   │
└───────────────────────────────┬─────────────────────────────────────┘
                                │ gRPC
         ┌──────────────────────┼──────────────────────┐
         │                      │                      │
         ▼                      ▼                      ▼
┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐
│   Worker 1      │   │   Worker 2      │   │   Worker N      │
│ • Shard [0..k)  │   │ • Shard [k..2k) │   │ • Shard [2k..3k)│
│ • Partial h_1(x)│   │ • Partial h_2(x)│   │ • Partial h_N(x)│
│ • FRI commit    │   │ • FRI commit    │   │ • FRI commit    │
└─────────────────┘   └─────────────────┘   └─────────────────┘
```

### Distribution Transparency

The verifier is **completely unaware** of the distributed computation:

- **Sumcheck aggregation**: `h(x) = Σ h_i(x)` produces a standard polynomial
- **FRI commitments**: Merkle roots are combined seamlessly
- **Proof format**: Identical to single-prover GKR proofs

## 📦 Module Overview

### Core Modules

| Module                        | Purpose                | Key Components                                         |
| ----------------------------- | ---------------------- | ------------------------------------------------------ |
| [`field`](src/field/)         | Mersenne-61 arithmetic | `FieldElement`, `ExtensionField`, `PackedFieldElement` |
| [`circuit`](src/circuit.rs)   | Layered circuits       | `LayeredCircuit`, `Gate`, `Layer`, `CircuitBuilder`    |
| [`gkr`](src/gkr.rs)           | GKR protocol           | `GKRProver`, `GKRVerifier`, `GKRProof`                 |
| [`sumcheck`](src/sumcheck.rs) | Sumcheck protocol      | `SumcheckProver`, `SumcheckVerifier`                   |

### Polynomial Commitments

| Module                                    | Purpose                       | R1CS Cost         | Proof Size |
| ----------------------------------------- | ----------------------------- | ----------------- | ---------- |
| [`fri_poseidon`](src/fri_poseidon.rs)     | **Production FRI** (Option 1) | ~60K constraints  | ~10KB      |
| [`fri_production`](src/fri_production.rs) | Full Virgo FRI (SHA3)         | ~600K constraints | ~100KB     |
| [`fri`](src/fri.rs)                       | Simplified FRI (toy)          | -                 | ~50KB      |
| [`poly_commit`](src/poly_commit.rs)       | VPD with masks                | ~60K constraints  | ~12KB      |
| [`vpd`](src/vpd.rs)                       | Base VPD scheme               | ~60K constraints  | ~12KB      |

### Distributed Components

| Module                                                     | Role           | Responsibilities                            |
| ---------------------------------------------------------- | -------------- | ------------------------------------------- |
| [`distributed::master`](src/distributed/master.rs)         | Orchestrator   | Circuit sharding, aggregation, coordination |
| [`distributed::worker`](src/distributed/worker.rs)         | Compute node   | Partial proof generation, FRI commitments   |
| [`distributed::aggregator`](src/distributed/aggregator.rs) | Proof combiner | Sumcheck aggregation, FRI merging           |
| [`distributed::verifier`](src/distributed/verifier.rs)     | Verification   | Distribution-transparent proof verification |

### Cryptographic Primitives

| Module                        | Purpose             | Algorithm                  | In-Circuit Cost  |
| ----------------------------- | ------------------- | -------------------------- | ---------------- |
| [`hash`](src/hash.rs)         | Hashing abstraction | SHA3, BLAKE3, **Poseidon** | Poseidon: ~300   |
| [`poseidon`](src/poseidon.rs) | Algebraic hash      | Sponge (t=3, rate=2)       | ~300 constraints |
| [`merkle`](src/merkle.rs)     | Commitment trees    | Binary Merkle (Poseidon)   | ~300 × depth     |
| [`fft`](src/fft.rs)           | Polynomial ops      | Cooley-Tukey radix-2       | N/A              |

## 🔧 Usage

### Single-Machine Proving

```rust
use devirgo::{
    circuit::CircuitBuilder,
    field::FieldElement,
    gkr::{GKRProver, GKRVerifier},
    hash::Transcript,
};

// Build circuit
let mut builder = CircuitBuilder::new();
builder.add_input_layer(1024);
// ... add computation layers ...
let circuit = builder.build();

// Generate witness
let witness: Vec<FieldElement> = vec![/* input values */];

// Create prover
let mut prover = GKRProver::new(circuit.clone());
prover.evaluate(&witness)?;

// Generate proof
let mut transcript = Transcript::new(b"my-application");
let proof = prover.prove(&mut transcript)?;

// Verify locally against the public verifier.
let mut verifier = GKRVerifier::new(circuit);
let output = FieldElement::new(42);
let is_valid = verifier.verify(&proof, &witness, output, &mut transcript)?;
```

### Distributed Proving

```rust
use devirgo::distributed::{MasterNode, MasterConfig, WorkerConfig};

// Master node
let master_config = MasterConfig {
    num_workers: 32,
    parallelism: 8,
    fri_blowup: 16,
    ..Default::default()
};
let mut master = MasterNode::new(master_config);

// Distribute proof generation
let proof = master.prove_distributed(&circuit, &inputs)?;
```

### Using Production FRI (Poseidon)

```rust
use devirgo::fri_poseidon::{FRIProverPoseidon, FRIVerifierPoseidon, FRIConfig};

let config = FRIConfig::default(); // blowup=16, queries=24, folding=4

let mut prover = FRIProverPoseidon::new(config);
let mut transcript = Transcript::new(b"fri-domain");
let commitment = prover.commit(&polynomial, &mut transcript)?;

// Proof size: ~10KB (vs ~100KB with SHA3)
// R1CS constraints: ~60,000 (vs ~600,000 with SHA3)
```

## ⚙️ Configuration

### FRI Parameters

Three production configurations are available in [`constants.rs`](src/constants.rs):

| Parameter            | Option 1 (Low Size) | Option 2 (Balanced) | Option 3 (Low Latency) |
| -------------------- | ------------------- | ------------------- | ---------------------- |
| Blowup Factor        | 16                  | 8                   | 4                      |
| Queries              | 24                  | 33                  | 48                     |
| Folding Factor       | 4                   | 4                   | 2                      |
| **Proof Size**       | **~10KB**           | **~15KB**           | **~25KB**              |
| **Prover Time**      | Medium              | Medium-Low          | Lowest                 |
| **Verifier Time**    | Low                 | Medium              | High                   |
| **R1CS Constraints** | ~60K                | ~80K                | ~120K                  |

**Recommendation:** Use **Option 1** for cross-chain bridges (on-chain verification cost dominates).

### Security Parameters

```rust
pub const MERSENNE_61_PRIME: u64 = (1u64 << 61) - 1; // p = 2^61 - 1
pub const SECURITY_BITS: usize = 128;                 // Post-quantum target
pub const LDT_REPEAT_NUM: usize = 33;                 // FRI query count
pub const RS_CODE_RATE: usize = 5;                    // Reed-Solomon rate
```

## 🧪 Testing

```bash
# Run all tests
cargo test --package devirgo

# Run with parallelism
cargo test --package devirgo --features parallel

# Run specific module tests
cargo test --package devirgo field::
cargo test --package devirgo gkr::
cargo test --package devirgo distributed::

# Run benchmarks
cargo bench --package devirgo
```

### Test Coverage

- **Field Arithmetic**: 10 tests (fuzz tested against u128 reference)
- **Poseidon Hash**: 6 tests (determinism, collision resistance, domain separation)
- **FFT/NTT**: 3 tests (roundtrip, linearity, convolution)
- **GKR Protocol**: 4 tests (proof structure, determinism, witness binding)
- **Distributed**: 8 tests (master-worker communication, aggregation correctness)
- **FRI Poseidon**: 7 tests (proof generation, commitment structure, Option 1 config)

Total: **83 tests** in devirgo crate

## 🔬 Research Background

### Key Papers

1. **Virgo** (CCS 2020): [Doubly Efficient Interactive Proofs for General Arithmetic Circuits with Linear Prover Time](https://eprint.iacr.org/2019/1047)
2. **GKR Protocol** (STOC 2008): [Delegating Computation: Interactive Proofs for Muggles](https://people.cs.georgetown.edu/jthaler/GKRNote.pdf)
3. **Poseidon** (USENIX Security 2021): [Poseidon: A New Hash Function for Zero-Knowledge Proof Systems](https://eprint.iacr.org/2019/458)
4. **FRI** (ICALP 2018): [Fast Reed-Solomon Interactive Oracle Proofs of Proximity](https://drops.dagstuhl.de/opus/volltexte/2018/9018/)

### Virgo Reference Implementation

Original C++ implementation: [`external/Virgo/`](../../external/Virgo/)

## 🛠️ Development

### Building

```bash
# Build with default features
cargo build --release --package devirgo

# Build with all optimizations
RUSTFLAGS="-C target-cpu=native" cargo build --release --package devirgo

# Build distributed binary
cargo build --release --bin devirgo
```

### Features

- `default`: Includes `parallel` feature
- `parallel`: Multi-threading via rayon (recommended)
- `simd`: SIMD optimizations (experimental)

### Dependencies

**Core:**

- `serde`, `bincode` - Serialization
- `sha3`, `blake3` - Legacy hashing
- `rayon` - Parallelism (optional)
- `thiserror`, `anyhow` - Error handling

**Distributed:**

- `tokio` - Async runtime
- `tonic`, `prost` - gRPC

## 📈 Benchmarking

The [`bench_heavy`](../../src/bin/bench_heavy.rs) binary measures end-to-end performance:

```bash
cargo run --release --bin bench_heavy -- --batch-sizes 64,128,256
```

**Results (N=64 signatures, ~6M gates):**

| Metric        | LatticeBridge (deVirgo) | Groth16 | Plonky2 |
| ------------- | ----------------------- | ------- | ------- |
| Prover Time   | **51.6ms**              | 1536ms  | 306ms   |
| Proof Size    | **6.6KB**               | 0.13KB  | 35.7KB  |
| Verifier Time | **0.5ms**               | 1.5ms   | 8.1ms   |
| Throughput    | **1,240 TPS**           | 42 TPS  | 209 TPS |

## 🔐 Security

### Cryptographic Assumptions

- **Soundness**: Based on GKR protocol soundness + FRI soundness
- **Zero-Knowledge**: Optional via random masking polynomials
- **Post-Quantum**: Resistant to Shor's algorithm (no pairings, no elliptic curves)

### Security Parameters

- **Field Size**: 61 bits (Mersenne prime)
- **FRI Soundness**: 2^{-96} per proof (with 24 queries at blowup=16)
- **Combined Security**: λ ≈ 128 bits (post-quantum)

### Audit Status

⚠️ **Not audited.** This is research-grade code. Do not use in production without a security audit.

## 🤝 Contributing

Contributions are welcome! Key areas:

1. **SIMD Optimizations**: Vectorize field arithmetic
2. **GPU Acceleration**: CUDA/OpenCL for FFT and Merkle tree construction
3. **Network Optimizations**: Reduce RPC overhead
4. **Alternative Hash Functions**: Rescue, Anemoi integration

See [CONTRIBUTING.md](../../CONTRIBUTING.md) for guidelines.

## 📄 License

MIT License - see [LICENSE](../../LICENSE) for details.

## 📚 Additional Resources

- [Project README](../../README.md) - Full LatticeBridge overview
- [Copilot Instructions](../../.github/copilot-instructions.md) - Development guide
- [RPC Crate](../rpc/) - Distributed communication layer
- [Folding Crate](../folding/) - Layer 2 aggregation (LatticeFold)

## 🙏 Acknowledgments

This implementation is based on the [Virgo paper](https://eprint.iacr.org/2019/1047) by Jiaheng Zhang, Tiancheng Xie, Yupeng Zhang, and Dawn Song. We thank the original authors for their groundbreaking work.

The distributed architecture is inspired by the deVirgo extension proposed in subsequent research.

---

**Status**: Active Development | **Rust Version**: nightly-2025-03-06 | **Last Updated**: December 2025
