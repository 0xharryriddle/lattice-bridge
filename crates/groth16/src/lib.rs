//! Groth16 Baseline Library
//!
//! Provides Groth16 (BN254) benchmark harness for baseline comparison.
//!
//! **Security:** Pre-Quantum (~100-bit classical security)
//! **Curve:** BN254 (Ethereum standard)

pub mod benchmark;

pub use benchmark::*;
