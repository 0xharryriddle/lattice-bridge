//! Plonky2 Baseline Library
//!
//! Provides Plonky2 recursive proving as a post-quantum baseline.
//!
//! **Security:** Post-Quantum (128-bit via FRI commitment)
//! **Field:** Goldilocks (p = 2^64 - 2^32 + 1)

pub mod benchmark;

pub use benchmark::*;
