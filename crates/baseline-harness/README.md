# Baseline Harness Crate

A unified benchmarking harness for comparing Groth16 and Plonky2 zero-knowledge proof systems within the Lattice Bridge project.

## Overview

The `baseline-harness` crate provides a single interface for generating proofs with different proof systems, allowing for direct comparison of proof sizes and generation times. It accepts circuits in the `LayeredCircuit` format from the `devirgo` crate and translates them to the appropriate format for each backend.

## Features

- **Unified API**: Single `prove()` function accepts a `Prover` enum
- **Feature flags**: Enable/disable each proof system independently
- **Reference implementations**: Stubs for Groth16 and Plonky2 with clear integration points
- **Benchmark binary**: `compare_baselines` binary for head-to-head comparison
- **Future-proof**: Designed to be expanded with additional proof systems

## Dependencies

### Mandatory (workspace)
- `evm-relation` - EVM relation definitions (`../evm-relation`)
- `devirgo` - Circuit representation (`../devirgo`)

### Proof Systems
- **ark-groth16 0.4** with BN254 curve support
- **plonky2** (git dependency: https://github.com/mir-protocol/plonky2, tag v0.6.4)

### Utilities
- `anyhow`, `serde`, `serde_json` for error handling and serialization
- `rand`, `rand_chacha` for randomness
- `log` for logging

## Feature Flags

- `groth16` — Enable Groth16 prover backend (enabled by default)
- `plonky2` — Enable Plonky2 prover backend
- Default features: `["groth16"]`

To enable both:
```toml
# In workspace root Cargo.toml if using as dependency, or:
# in your .cargo/config.toml
[features]
default = ["groth16", "plonky2"]
```

## Project Structure

```
baseline-harness/
├── Cargo.toml          # Package manifest with features
├── README.md           # This file
├── src/
│   ├── lib.rs          # Core API: Prover enum, prove() function
│   └── bin/
│       └── compare_baselines.rs  # Benchmark binary
```

## API

### Core Types

```rust
/// Prover selection
pub enum Prover {
    Groth16,
    Plonky2,
}
```

### Functions

```rust
/// Generate a proof for the given circuit using the specified prover
pub fn prove(circuit: &LayeredCircuit, prover: Prover) -> anyhow::Result<Vec<u8>>;

/// Compare all enabled provers (requires both features)
#[cfg(feature = "compare")]
pub fn compare_all(circuit: &LayeredCircuit) -> anyhow::Result<ComparisonReport>;
```

## Usage Examples

### Basic proof generation

```rust
use baseline_harness::{prove, Prover};
use devirgo::LayeredCircuit;

let circuit = build_your_circuit(); // LayeredCircuit from devirgo

// Generate Groth16 proof
let groth16_proof = prove(&circuit, Prover::Groth16)?;

// Generate Plonky2 proof (if feature enabled)
let plonky2_proof = prove(&circuit, Prover::Plonky2)?;
```

### Running the comparison binary

```bash
# Only Groth16 (default)
cargo run -p baseline-harness --bin compare_baselines --features groth16

# Only Plonky2
cargo run -p baseline-harness --bin compare_baselines --features plonky2

# Both enabled
cargo run -p baseline-harness --bin compare_baselines --features groth16,plonky2
```

Expected output:
```
Baseline Harness: Groth16 vs Plonky2 Comparison
==================================================
Circuit built: 3 inputs, 2 add gates, 1 output
Compute: ((a + b) + c) with a=1, b=2, c=3 → expected out=6

Groth16  proof size: 48 bytes; time: 1234 ms
Plonky2  proof size: 192 bytes; time: 5678 ms

Note: stubbed proofs show placeholder values.
Full integration with ark-groth16 and plonky2 is pending.
```

## Integration Roadmap

### Near-term (stubs → real integration)

1. **Groth16 translation**
   - Map `LayeredCircuit` to `ark_r1cs::ConstraintSystem<ark_bn254::Fr>`
   - Add gates: `Add` → linear combination; `Mul` → multiplicative constraint
   - Integrate with `ark_groth16::Prover::prove`
   - Serialize proofs with `ark_serialize::Serialize`/Compact

2. **Plonky2 translation**
   - Map `LayeredCircuit` to `plonky2::circuit::Circuit<GoldilocksField>`
   - Implement gate set translation (Add→AdditionGate, Mul→MulGate, etc.)
   - Wire values to target wires
   - Use `CircuitData::prove` or `prove_range`

3. **Witness generation**
   - Extract wire values from `LayeredCircuit` witness
   - Convert field elements between devirgo field and each system's field type

### Long-term

- Add support for more proof systems (Halo2, Nova, etc.)
- Advanced benchmark suite (multiple circuit sizes)
- Proof serialization format standardization
- Benchmark persistence and analysis tools

## Development

Build the library only:
```bash
cargo check -p baseline-harness
```

Build the benchmark binary:
```bash
cargo build -p baseline-harness --bin compare_baselines
```

Run tests:
```bash
cargo test -p baseline-harness
```

## Notes

- When the plonky2 git dependency is problematic, Groth16-only mode still compiles and works.
- All proof generation is currently stubbed. The binary runs successfully even without full integration.
- The `devirgo` and `evm-relation` dependencies are path-based workspace crates.

## License

MIT (same as workspace)
