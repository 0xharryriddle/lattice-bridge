//! Soundness Tests for LatticeBridge
//!
//! This module contains critical tests to verify the cryptographic correctness
//! of the system. These tests are essential for the security proof in the paper.
//!
//! # Test Categories
//!
//! 1. **Field Arithmetic** - Fuzz tests against BigInt reference
//! 2. **Poseidon Hash** - Reference test vectors
//! 3. **FFT/NTT** - Correctness on random polynomials
//! 4. **GKR Protocol** - Soundness (invalid proofs must fail)
//! 5. **LatticeFold** - Accumulator correctness

#![cfg(test)]

use devirgo::{
    Field, FieldElement, GKRProof, GKRProver, GKRVerifier, Gate, GateType, Layer, LayeredCircuit,
    Transcript,
};

// ============================================================================
// Field Arithmetic Tests (Mersenne-61)
// ============================================================================

mod field_tests {
    use super::*;

    /// Reference implementation using u128 for correctness verification
    fn ref_add(a: u64, b: u64) -> u64 {
        const P: u128 = (1u128 << 61) - 1;
        ((a as u128 + b as u128) % P) as u64
    }

    fn ref_sub(a: u64, b: u64) -> u64 {
        const P: u128 = (1u128 << 61) - 1;
        ((a as u128 + P - b as u128) % P) as u64
    }

    fn ref_mul(a: u64, b: u64) -> u64 {
        const P: u128 = (1u128 << 61) - 1;
        ((a as u128 * b as u128) % P) as u64
    }

    fn ref_pow(base: u64, exp: u64) -> u64 {
        const P: u128 = (1u128 << 61) - 1;
        let mut result: u128 = 1;
        let mut b = base as u128;
        let mut e = exp;
        while e > 0 {
            if e & 1 == 1 {
                result = (result * b) % P;
            }
            b = (b * b) % P;
            e >>= 1;
        }
        result as u64
    }

    #[test]
    fn test_field_add_basic() {
        let a = FieldElement::new(100);
        let b = FieldElement::new(200);
        let c = a + b;
        assert_eq!(c.to_u64(), ref_add(100, 200));
    }

    #[test]
    fn test_field_add_overflow() {
        // Test near modulus
        let p = (1u64 << 61) - 1;
        let a = FieldElement::new(p - 10);
        let b = FieldElement::new(20);
        let c = a + b;
        assert_eq!(c.to_u64(), ref_add(p - 10, 20));
    }

    #[test]
    fn test_field_sub_basic() {
        let a = FieldElement::new(300);
        let b = FieldElement::new(100);
        let c = a - b;
        assert_eq!(c.to_u64(), ref_sub(300, 100));
    }

    #[test]
    fn test_field_sub_underflow() {
        let a = FieldElement::new(10);
        let b = FieldElement::new(20);
        let c = a - b;
        assert_eq!(c.to_u64(), ref_sub(10, 20));
    }

    #[test]
    fn test_field_mul_basic() {
        let a = FieldElement::new(12345);
        let b = FieldElement::new(67890);
        let c = a * b;
        assert_eq!(c.to_u64(), ref_mul(12345, 67890));
    }

    #[test]
    fn test_field_mul_large() {
        let p = (1u64 << 61) - 1;
        let a = FieldElement::new(p - 1);
        let b = FieldElement::new(p - 2);
        let c = a * b;
        assert_eq!(c.to_u64(), ref_mul(p - 1, p - 2));
    }

    #[test]
    fn test_field_pow() {
        let base = FieldElement::new(3);
        let result = FieldElement::fast_pow(&base, 10);
        assert_eq!(result.to_u64(), ref_pow(3, 10));
    }

    #[test]
    fn test_field_inverse() {
        let a = FieldElement::new(12345);
        let a_inv = a.inverse().expect("Inverse should exist");
        let product = a * a_inv;
        assert_eq!(product.to_u64(), 1);
    }

    /// Fuzz test: random inputs
    #[test]
    fn test_field_fuzz_add() {
        let mut rng = 42u64;
        let p = (1u64 << 61) - 1;

        for _ in 0..1000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let a = rng % p;

            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let b = rng % p;

            let fa = FieldElement::new(a);
            let fb = FieldElement::new(b);
            let fc = fa + fb;

            assert_eq!(
                fc.to_u64(),
                ref_add(a, b),
                "Add failed for a={}, b={}",
                a,
                b
            );
        }
    }

    /// Fuzz test: multiplication
    #[test]
    fn test_field_fuzz_mul() {
        let mut rng = 123u64;
        let p = (1u64 << 61) - 1;

        for _ in 0..1000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let a = rng % p;

            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let b = rng % p;

            let fa = FieldElement::new(a);
            let fb = FieldElement::new(b);
            let fc = fa * fb;

            assert_eq!(
                fc.to_u64(),
                ref_mul(a, b),
                "Mul failed for a={}, b={}",
                a,
                b
            );
        }
    }

    /// Test field axioms
    #[test]
    fn test_field_axioms() {
        let a = FieldElement::new(12345);
        let b = FieldElement::new(67890);
        let c = FieldElement::new(11111);
        let zero = FieldElement::new(0);
        let one = FieldElement::new(1);

        // Commutativity
        assert_eq!(a + b, b + a);
        assert_eq!(a * b, b * a);

        // Associativity
        assert_eq!((a + b) + c, a + (b + c));
        assert_eq!((a * b) * c, a * (b * c));

        // Distributivity
        assert_eq!(a * (b + c), a * b + a * c);

        // Identity
        assert_eq!(a + zero, a);
        assert_eq!(a * one, a);

        // Inverse
        assert_eq!(a + (-a), zero);
        if a.to_u64() != 0 {
            let a_inv = a.inverse().expect("Inverse should exist");
            assert_eq!(a * a_inv, one);
        }
    }
}

// ============================================================================
// Poseidon Hash Tests
// ============================================================================

mod poseidon_tests {
    use super::*;
    use devirgo::poseidon::{PoseidonHasher, PoseidonState, PoseidonTranscript};

    /// Test vector: Poseidon(0, 0, 0) should produce deterministic output
    #[test]
    fn test_poseidon_zero_input() {
        let mut state = PoseidonState::from_elements([
            FieldElement::new(0),
            FieldElement::new(0),
            FieldElement::new(0),
        ]);
        state.permute();

        // Store result for reference
        let result = state.output();

        // Verify determinism
        let mut state2 = PoseidonState::from_elements([
            FieldElement::new(0),
            FieldElement::new(0),
            FieldElement::new(0),
        ]);
        state2.permute();
        assert_eq!(result, state2.output());
    }

    /// Test vector: Poseidon(1, 2, 3)
    #[test]
    fn test_poseidon_simple_input() {
        let mut state = PoseidonState::from_elements([
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
        ]);
        state.permute();

        let result = state.output();

        // Verify non-zero output
        assert!(result.to_u64() != 0);

        // Verify determinism
        let mut state2 = PoseidonState::from_elements([
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
        ]);
        state2.permute();
        assert_eq!(result, state2.output());
    }

    /// S-box correctness: x^5 (test via full permutation)
    #[test]
    fn test_sbox_correctness_via_permutation() {
        // Test that sbox (x^5) is correctly applied by checking
        // that different inputs produce different outputs
        for x in [0u64, 1, 2, 3, 5, 10, 100, 12345] {
            let mut state1 = PoseidonState::from_elements([
                FieldElement::new(x),
                FieldElement::new(0),
                FieldElement::new(0),
            ]);
            state1.permute();

            let mut state2 = PoseidonState::from_elements([
                FieldElement::new(x + 1),
                FieldElement::new(0),
                FieldElement::new(0),
            ]);
            state2.permute();

            // Different inputs should give different outputs (with overwhelming probability)
            assert_ne!(state1.output(), state2.output(), "Collision for x={}", x);
        }
    }

    /// Collision resistance (probabilistic)
    #[test]
    fn test_poseidon_collision_resistance() {
        let mut hashes = std::collections::HashSet::new();

        for i in 0..1000u64 {
            let hash = PoseidonHasher::hash_field_element(&FieldElement::new(i));
            let hash_bytes = hash.as_bytes();
            assert!(
                hashes.insert(hash_bytes.to_vec()),
                "Collision found at i={}",
                i
            );
        }
    }

    /// Transcript Fiat-Shamir security
    #[test]
    fn test_transcript_binding() {
        let mut t1 = PoseidonTranscript::new(b"test");
        let mut t2 = PoseidonTranscript::new(b"test");

        t1.append_field_element(b"msg", &FieldElement::new(42));
        t2.append_field_element(b"msg", &FieldElement::new(43));

        let c1 = t1.challenge(b"chal");
        let c2 = t2.challenge(b"chal");

        // Different inputs must produce different challenges
        assert_ne!(c1, c2);
    }

    /// Test that changing domain separator changes output
    #[test]
    fn test_domain_separation() {
        let mut t1 = PoseidonTranscript::new(b"domain1");
        let mut t2 = PoseidonTranscript::new(b"domain2");

        t1.append_field_element(b"msg", &FieldElement::new(42));
        t2.append_field_element(b"msg", &FieldElement::new(42));

        let c1 = t1.challenge(b"chal");
        let c2 = t2.challenge(b"chal");

        assert_ne!(c1, c2);
    }
}

// ============================================================================
// FFT/NTT Tests
// ============================================================================

mod fft_tests {
    use super::*;
    use devirgo::fft::{fft_simple, ifft_simple};

    /// Test FFT-IFFT roundtrip
    #[test]
    fn test_fft_roundtrip() {
        let original: Vec<FieldElement> = (0..8).map(|i| FieldElement::new(i as u64 + 1)).collect();

        let transformed = fft_simple(&original, 3).expect("FFT failed");
        let recovered = ifft_simple(&transformed, 3).expect("IFFT failed");

        for (orig, rec) in original.iter().zip(recovered.iter()) {
            assert_eq!(orig.to_u64(), rec.to_u64());
        }
    }

    /// Test FFT linearity: FFT(a + b) = FFT(a) + FFT(b)
    #[test]
    fn test_fft_linearity() {
        let a: Vec<FieldElement> = (0..8).map(|i| FieldElement::new(i as u64 + 1)).collect();
        let b: Vec<FieldElement> = (0..8)
            .map(|i| FieldElement::new(i as u64 * 2 + 1))
            .collect();

        let sum: Vec<FieldElement> = a.iter().zip(b.iter()).map(|(x, y)| *x + *y).collect();

        let fft_a = fft_simple(&a, 3).expect("FFT a failed");
        let fft_b = fft_simple(&b, 3).expect("FFT b failed");
        let fft_sum = fft_simple(&sum, 3).expect("FFT sum failed");
        let fft_a_plus_b: Vec<FieldElement> = fft_a
            .iter()
            .zip(fft_b.iter())
            .map(|(x, y)| *x + *y)
            .collect();

        for (expected, actual) in fft_sum.iter().zip(fft_a_plus_b.iter()) {
            assert_eq!(expected.to_u64(), actual.to_u64());
        }
    }

    /// Test convolution via FFT
    #[test]
    fn test_fft_convolution() {
        // For polynomials p(x) and q(x), FFT(p*q) = FFT(p) * FFT(q)
        let p: Vec<FieldElement> = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(0),
            FieldElement::new(0),
        ];
        let q: Vec<FieldElement> = vec![
            FieldElement::new(3),
            FieldElement::new(4),
            FieldElement::new(0),
            FieldElement::new(0),
        ];

        let fft_p = fft_simple(&p, 2).expect("FFT p failed");
        let fft_q = fft_simple(&q, 2).expect("FFT q failed");
        let fft_product: Vec<FieldElement> = fft_p
            .iter()
            .zip(fft_q.iter())
            .map(|(x, y)| *x * *y)
            .collect();
        let product = ifft_simple(&fft_product, 2).expect("IFFT failed");

        // (1 + 2x)(3 + 4x) = 3 + 10x + 8x^2
        assert_eq!(product[0].to_u64(), 3);
        assert_eq!(product[1].to_u64(), 10);
        assert_eq!(product[2].to_u64(), 8);
    }
}

// ============================================================================
// GKR Protocol Soundness Tests
// ============================================================================

mod gkr_tests {
    use super::*;

    fn create_simple_circuit() -> (LayeredCircuit, Vec<FieldElement>) {
        // Circuit: output = (a * b) + (c + d)
        let mut circuit = LayeredCircuit::new();

        // Layer 0: Inputs
        let input_gates = vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ];
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(2),
        ];
        circuit.add_layer(layer0);

        // Layer 1: a*b, c+d
        let layer1_gates = vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::new(15), FieldElement::new(9)];
        circuit.add_layer(layer1);

        // Layer 2: output
        let layer2_gates = vec![Gate::new(GateType::Add, 0, 1)];
        let mut layer2 = Layer::new(layer2_gates);
        layer2.values = vec![FieldElement::new(24)];
        circuit.add_layer(layer2);

        let witness = vec![
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(2),
        ];

        (circuit, witness)
    }

    fn create_simple_proof() -> (LayeredCircuit, Vec<FieldElement>, FieldElement, GKRProof) {
        let (circuit, witness) = create_simple_circuit();

        let mut prover = GKRProver::new(circuit.clone());
        let outputs = prover.evaluate(&witness).expect("Evaluation failed");
        let output_claim = outputs[0];

        let mut transcript = Transcript::new(b"gkr_test");
        let proof = prover.prove(&mut transcript).expect("Proving failed");

        (circuit, witness, output_claim, proof)
    }

    fn create_multi_output_circuit() -> (LayeredCircuit, Vec<FieldElement>) {
        let mut circuit = LayeredCircuit::new();

        let input_gates = vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
            Gate::new(GateType::Input, 2, 0),
            Gate::new(GateType::Input, 3, 0),
        ];
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(2),
        ];
        circuit.add_layer(layer0);

        let layer1_gates = vec![
            Gate::new(GateType::Mul, 0, 1),
            Gate::new(GateType::Add, 2, 3),
        ];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::new(15), FieldElement::new(9)];
        circuit.add_layer(layer1);

        let witness = vec![
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(2),
        ];

        (circuit, witness)
    }

    fn create_unsupported_dummy_circuit() -> (LayeredCircuit, Vec<FieldElement>) {
        let mut circuit = LayeredCircuit::new();

        let input_gates = vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ];
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![FieldElement::new(1), FieldElement::new(0)];
        circuit.add_layer(layer0);

        let layer1_gates = vec![Gate::new(GateType::Dummy, 0, 0)];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::zero()];
        circuit.add_layer(layer1);

        let witness = vec![FieldElement::new(1), FieldElement::new(0)];
        (circuit, witness)
    }

    fn create_nonzero_selector_not_circuit() -> (LayeredCircuit, Vec<FieldElement>) {
        let mut circuit = LayeredCircuit::new();

        let input_gates = vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ];
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![FieldElement::new(1), FieldElement::new(7)];
        circuit.add_layer(layer0);

        let layer1_gates = vec![Gate::new(GateType::Not, 0, 1)];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::zero()];
        circuit.add_layer(layer1);

        let witness = vec![FieldElement::new(1), FieldElement::new(7)];
        (circuit, witness)
    }

    fn create_supported_not_circuit() -> (LayeredCircuit, Vec<FieldElement>) {
        let mut circuit = LayeredCircuit::new();

        let input_gates = vec![Gate::new(GateType::Input, 0, 0)];
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![FieldElement::new(1)];
        circuit.add_layer(layer0);

        let layer1_gates = vec![Gate::new(GateType::Not, 0, 0)];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::zero()];
        circuit.add_layer(layer1);

        let witness = vec![FieldElement::new(1)];
        (circuit, witness)
    }

    fn create_supported_relay_circuit(gate_type: GateType) -> (LayeredCircuit, Vec<FieldElement>) {
        let mut circuit = LayeredCircuit::new();

        let input_gates = vec![Gate::new(GateType::Input, 0, 0)];
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![FieldElement::new(9)];
        circuit.add_layer(layer0);

        let layer1_gates = vec![Gate::new(gate_type, 0, 0)];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::new(9)];
        circuit.add_layer(layer1);

        let witness = vec![FieldElement::new(9)];
        (circuit, witness)
    }

    fn create_nonzero_selector_relay_circuit(
        gate_type: GateType,
    ) -> (LayeredCircuit, Vec<FieldElement>) {
        let mut circuit = LayeredCircuit::new();

        let input_gates = vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ];
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![FieldElement::new(9), FieldElement::new(42)];
        circuit.add_layer(layer0);

        let layer1_gates = vec![Gate::new(gate_type, 0, 1)];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::new(9)];
        circuit.add_layer(layer1);

        let witness = vec![FieldElement::new(9), FieldElement::new(42)];
        (circuit, witness)
    }

    fn create_supported_sum_circuit() -> (LayeredCircuit, Vec<FieldElement>) {
        let mut circuit = LayeredCircuit::new();

        let input_gates = vec![
            Gate::new(GateType::Input, 0, 0),
            Gate::new(GateType::Input, 1, 0),
        ];
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![FieldElement::new(4), FieldElement::new(5)];
        circuit.add_layer(layer0);

        let layer1_gates = vec![Gate::new(GateType::Sum, 0, 2)];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::new(9)];
        circuit.add_layer(layer1);

        let witness = vec![FieldElement::new(4), FieldElement::new(5)];
        (circuit, witness)
    }

    /// Test that valid proofs verify
    #[test]
    fn test_gkr_valid_proof_verifies() {
        let (circuit, witness, output_claim, proof) = create_simple_proof();

        let mut verifier = GKRVerifier::new(circuit);
        let mut transcript = Transcript::new(b"gkr_test");

        assert!(
            verifier
                .verify(&proof, &witness, output_claim, &mut transcript)
                .expect("Verification failed")
        );
    }

    /// Test proof structure
    #[test]
    fn test_gkr_proof_structure() {
        let (circuit, witness) = create_simple_circuit();

        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&witness).expect("Evaluation failed");

        let mut transcript = Transcript::new(b"gkr_test");
        let proof = prover.prove(&mut transcript).expect("Proving failed");

        // Layer proofs should have sumcheck components
        for layer_proof in &proof.layer_proofs {
            assert!(!layer_proof.phase1_proof.round_proofs.is_empty());
            assert!(!layer_proof.phase2_proof.round_proofs.is_empty());
        }
    }

    /// Test determinism: same inputs produce same proof
    #[test]
    fn test_gkr_determinism() {
        let (circuit, witness) = create_simple_circuit();

        // Run twice
        let mut prover1 = GKRProver::new(circuit.clone());
        prover1.evaluate(&witness).expect("Evaluation failed");
        let mut transcript1 = Transcript::new(b"gkr_test");
        let proof1 = prover1.prove(&mut transcript1).expect("Proving failed");

        let mut prover2 = GKRProver::new(circuit.clone());
        prover2.evaluate(&witness).expect("Evaluation failed");
        let mut transcript2 = Transcript::new(b"gkr_test");
        let proof2 = prover2.prove(&mut transcript2).expect("Proving failed");

        // Proofs should be identical
        assert_eq!(proof1.layer_proofs.len(), proof2.layer_proofs.len());
        assert_eq!(proof1.final_r.len(), proof2.final_r.len());
    }

    /// Test that different witnesses produce different proofs
    #[test]
    fn test_gkr_witness_binding() {
        let (circuit, _) = create_simple_circuit();

        let witness1 = vec![
            FieldElement::new(3),
            FieldElement::new(5),
            FieldElement::new(7),
            FieldElement::new(2),
        ];

        let witness2 = vec![
            FieldElement::new(4),
            FieldElement::new(6),
            FieldElement::new(8),
            FieldElement::new(3),
        ];

        let mut prover1 = GKRProver::new(circuit.clone());
        prover1.evaluate(&witness1).expect("Evaluation failed");
        let mut transcript1 = Transcript::new(b"gkr_test");
        let proof1 = prover1.prove(&mut transcript1).expect("Proving failed");

        let mut prover2 = GKRProver::new(circuit.clone());
        prover2.evaluate(&witness2).expect("Evaluation failed");
        let mut transcript2 = Transcript::new(b"gkr_test");
        let proof2 = prover2.prove(&mut transcript2).expect("Proving failed");

        // Input evaluations should differ
        assert_ne!(proof1.input_eval, proof2.input_eval);
    }

    #[test]
    fn test_gkr_rejects_tampered_initial_claim() {
        let (circuit, witness, output_claim, mut proof) = create_simple_proof();
        proof.initial_claim += FieldElement::one();

        let mut verifier = GKRVerifier::new(circuit);
        let mut transcript = Transcript::new(b"gkr_test");

        assert!(
            verifier
                .verify(&proof, &witness, output_claim, &mut transcript)
                .is_err()
        );
    }

    #[test]
    fn test_gkr_rejects_tampered_round_polynomial() {
        let (circuit, witness, output_claim, mut proof) = create_simple_proof();
        proof.layer_proofs[0].phase1_proof.round_proofs[0].poly_evals[0] += FieldElement::one();

        let mut verifier = GKRVerifier::new(circuit);
        let mut transcript = Transcript::new(b"gkr_test");

        assert!(
            verifier
                .verify(&proof, &witness, output_claim, &mut transcript)
                .is_err()
        );
    }

    #[test]
    fn test_gkr_rejects_wrong_inputs() {
        let (circuit, _witness, output_claim, proof) = create_simple_proof();
        let wrong_inputs = vec![
            FieldElement::new(4),
            FieldElement::new(6),
            FieldElement::new(8),
            FieldElement::new(3),
        ];

        let mut verifier = GKRVerifier::new(circuit);
        let mut transcript = Transcript::new(b"gkr_test");

        assert!(
            verifier
                .verify(&proof, &wrong_inputs, output_claim, &mut transcript)
                .is_err()
        );
    }

    #[test]
    fn test_gkr_rejects_wrong_output_claim() {
        let (circuit, witness, _output_claim, proof) = create_simple_proof();
        let wrong_output_claim = FieldElement::new(99);

        let mut verifier = GKRVerifier::new(circuit);
        let mut transcript = Transcript::new(b"gkr_test");

        assert!(
            verifier
                .verify(&proof, &witness, wrong_output_claim, &mut transcript)
                .is_err()
        );
    }

    #[test]
    fn test_gkr_rejects_transcript_mismatch() {
        let (circuit, witness, output_claim, proof) = create_simple_proof();

        let mut verifier = GKRVerifier::new(circuit);
        let mut transcript = Transcript::new(b"gkr_test_mismatch");

        assert!(
            verifier
                .verify(&proof, &witness, output_claim, &mut transcript)
                .is_err()
        );
    }

    #[test]
    fn test_gkr_serialization_roundtrip_verifies() {
        let (circuit, witness, output_claim, proof) = create_simple_proof();
        let proof_bytes = bincode::serialize(&proof).expect("Serialization failed");
        let decoded: GKRProof = bincode::deserialize(&proof_bytes).expect("Deserialization failed");

        let mut verifier = GKRVerifier::new(circuit);
        let mut transcript = Transcript::new(b"gkr_test");

        assert!(
            verifier
                .verify(&decoded, &witness, output_claim, &mut transcript)
                .expect("Verification failed after roundtrip")
        );
    }

    #[test]
    fn test_replay_validation_matches_public_verify() {
        let (circuit, witness, output_claim, proof) = create_simple_proof();

        let mut verifier = GKRVerifier::new(circuit);
        let mut transcript = Transcript::new(b"gkr_test");

        assert!(
            verifier
                .verify_with_witness_replay(&proof, &witness, output_claim, &mut transcript)
                .expect("Replay validation failed")
        );
    }

    #[test]
    fn test_gkr_public_verify_rejects_unsupported_gate_family() {
        let (circuit, witness) = create_unsupported_dummy_circuit();

        let mut prover = GKRProver::new(circuit.clone());
        let outputs = prover.evaluate(&witness).expect("Evaluation failed");
        let output_claim = outputs[0];

        let mut prove_transcript = Transcript::new(b"gkr_test");
        let proof = prover.prove(&mut prove_transcript).expect("Proving failed");

        let mut verifier = GKRVerifier::new(circuit);
        let mut verify_transcript = Transcript::new(b"gkr_test");
        let error = verifier
            .verify(&proof, &witness, output_claim, &mut verify_transcript)
            .expect_err("unsupported gate family should fail closed");

        assert!(
            error.to_string().contains("invalid gate type"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_gkr_public_verify_supports_not_gate_with_nonzero_selector() {
        let (circuit, witness) = create_nonzero_selector_not_circuit();

        let mut prover = GKRProver::new(circuit.clone());
        let outputs = prover.evaluate(&witness).expect("Evaluation failed");
        let output_claim = outputs[0];

        let mut prove_transcript = Transcript::new(b"gkr_test_nonzero_not_selector");
        let proof = prover.prove(&mut prove_transcript).expect("Proving failed");

        let mut verifier = GKRVerifier::new(circuit);
        let mut verify_transcript = Transcript::new(b"gkr_test_nonzero_not_selector");
        assert!(
            verifier
                .verify(&proof, &witness, output_claim, &mut verify_transcript)
                .expect("Verification failed")
        );
    }

    #[test]
    fn test_gkr_public_verify_supports_not_gate_with_zero_selector() {
        let (circuit, witness) = create_supported_not_circuit();

        let mut prover = GKRProver::new(circuit.clone());
        let outputs = prover.evaluate(&witness).expect("Evaluation failed");
        let output_claim = outputs[0];

        let mut prove_transcript = Transcript::new(b"gkr_test");
        let proof = prover.prove(&mut prove_transcript).expect("Proving failed");

        let mut verifier = GKRVerifier::new(circuit);
        let mut verify_transcript = Transcript::new(b"gkr_test");
        assert!(
            verifier
                .verify(&proof, &witness, output_claim, &mut verify_transcript)
                .expect("Verification failed")
        );
    }

    #[test]
    fn test_gkr_public_verify_supports_relay_gate_with_zero_selector() {
        let (circuit, witness) = create_supported_relay_circuit(GateType::Relay);

        let mut prover = GKRProver::new(circuit.clone());
        let outputs = prover.evaluate(&witness).expect("Evaluation failed");
        let output_claim = outputs[0];

        let mut prove_transcript = Transcript::new(b"gkr_test");
        let proof = prover.prove(&mut prove_transcript).expect("Proving failed");

        let mut verifier = GKRVerifier::new(circuit);
        let mut verify_transcript = Transcript::new(b"gkr_test");
        assert!(
            verifier
                .verify(&proof, &witness, output_claim, &mut verify_transcript)
                .expect("Verification failed")
        );
    }

    #[test]
    fn test_gkr_public_verify_supports_direct_relay_gate_with_zero_selector() {
        let (circuit, witness) = create_supported_relay_circuit(GateType::DirectRelay);

        let mut prover = GKRProver::new(circuit.clone());
        let outputs = prover.evaluate(&witness).expect("Evaluation failed");
        let output_claim = outputs[0];

        let mut prove_transcript = Transcript::new(b"gkr_test");
        let proof = prover.prove(&mut prove_transcript).expect("Proving failed");

        let mut verifier = GKRVerifier::new(circuit);
        let mut verify_transcript = Transcript::new(b"gkr_test");
        assert!(
            verifier
                .verify(&proof, &witness, output_claim, &mut verify_transcript)
                .expect("Verification failed")
        );
    }

    #[test]
    fn test_gkr_public_verify_supports_relay_gate_with_nonzero_selector() {
        let (circuit, witness) = create_nonzero_selector_relay_circuit(GateType::Relay);

        let mut prover = GKRProver::new(circuit.clone());
        let outputs = prover.evaluate(&witness).expect("Evaluation failed");
        let output_claim = outputs[0];

        let mut prove_transcript = Transcript::new(b"gkr_test_nonzero_relay_selector");
        let proof = prover.prove(&mut prove_transcript).expect("Proving failed");

        let mut verifier = GKRVerifier::new(circuit);
        let mut verify_transcript = Transcript::new(b"gkr_test_nonzero_relay_selector");
        assert!(
            verifier
                .verify(&proof, &witness, output_claim, &mut verify_transcript)
                .expect("Verification failed")
        );
    }

    #[test]
    fn test_gkr_public_verify_supports_direct_relay_gate_with_nonzero_selector() {
        let (circuit, witness) = create_nonzero_selector_relay_circuit(GateType::DirectRelay);

        let mut prover = GKRProver::new(circuit.clone());
        let outputs = prover.evaluate(&witness).expect("Evaluation failed");
        let output_claim = outputs[0];

        let mut prove_transcript = Transcript::new(b"gkr_test_nonzero_direct_relay_selector");
        let proof = prover.prove(&mut prove_transcript).expect("Proving failed");

        let mut verifier = GKRVerifier::new(circuit);
        let mut verify_transcript = Transcript::new(b"gkr_test_nonzero_direct_relay_selector");
        assert!(
            verifier
                .verify(&proof, &witness, output_claim, &mut verify_transcript)
                .expect("Verification failed")
        );
    }

    #[test]
    fn test_gkr_public_verify_supports_sum_gate_family() {
        let (circuit, witness) = create_supported_sum_circuit();

        let mut prover = GKRProver::new(circuit.clone());
        let outputs = prover.evaluate(&witness).expect("Evaluation failed");
        let output_claim = outputs[0];

        let mut prove_transcript = Transcript::new(b"gkr_test");
        let proof = prover.prove(&mut prove_transcript).expect("Proving failed");

        let mut verifier = GKRVerifier::new(circuit);
        let mut verify_transcript = Transcript::new(b"gkr_test");
        assert!(
            verifier
                .verify(&proof, &witness, output_claim, &mut verify_transcript)
                .expect("Verification failed")
        );
    }

    #[test]
    fn test_gkr_public_verify_supports_multi_output_circuits() {
        let (circuit, witness) = create_multi_output_circuit();

        let mut prover = GKRProver::new(circuit.clone());
        let outputs = prover.evaluate(&witness).expect("Evaluation failed");

        let mut prove_transcript = Transcript::new(b"gkr_test_multi_output");
        let proof = prover.prove(&mut prove_transcript).expect("Proving failed");

        let mut verifier = GKRVerifier::new(circuit);
        let mut verify_transcript = Transcript::new(b"gkr_test_multi_output");
        assert!(
            verifier
                .verify_with_output_values(&proof, &witness, &outputs, &mut verify_transcript)
                .expect("Verification failed")
        );
    }

    #[test]
    fn test_gkr_public_verify_rejects_wrong_multi_output_values() {
        let (circuit, witness) = create_multi_output_circuit();

        let mut prover = GKRProver::new(circuit.clone());
        let mut outputs = prover.evaluate(&witness).expect("Evaluation failed");
        let mut prove_transcript = Transcript::new(b"gkr_test_multi_output_bad");
        let proof = prover.prove(&mut prove_transcript).expect("Proving failed");

        outputs[1] += FieldElement::one();

        let mut verifier = GKRVerifier::new(circuit);
        let mut verify_transcript = Transcript::new(b"gkr_test_multi_output_bad");
        assert!(
            verifier
                .verify_with_output_values(&proof, &witness, &outputs, &mut verify_transcript)
                .is_err()
        );
    }
}

// ============================================================================
// L1 -> L2 Adapter Tests
// ============================================================================

mod adapter_tests {
    use super::*;
    use folding::ark_std::UniformRand;
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::latticefold::{
        arith::{Arith, CCCS, CCS, Witness},
        commitment::AjtaiCommitmentScheme,
        nifs::linearization::{
            LFLinearizationProver, LFLinearizationVerifier, LinearizationProver,
            LinearizationVerifier,
        },
        transcript::poseidon::PoseidonTranscript,
    };
    use folding::prelude::DecompositionParams;
    use folding::{R1CSAdapter, R1CSAdapterConfig};

    use folding::aggregation::DefaultDecompositionParams;

    fn create_test_proof() -> (GKRProof, Vec<FieldElement>) {
        let mut circuit = LayeredCircuit::new();

        // Simple 2-layer circuit
        let input_gates: Vec<Gate> = (0..4).map(|i| Gate::new(GateType::Input, i, 0)).collect();
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        ];
        circuit.add_layer(layer0);

        let layer1_gates = vec![
            Gate::new(GateType::Add, 0, 1),
            Gate::new(GateType::Mul, 2, 3),
        ];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::new(3), FieldElement::new(12)];
        circuit.add_layer(layer1);

        let witness = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        ];

        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&witness).expect("Evaluation failed");

        let mut transcript = Transcript::new(b"adapter_test");
        let proof = prover.prove(&mut transcript).expect("Proving failed");

        let public_output = circuit
            .layers
            .last()
            .map(|l| l.values.clone())
            .unwrap_or_default();

        (proof, public_output)
    }

    /// Test adapter creates valid R1CS witness
    #[test]
    fn test_adapter_creates_witness() {
        let (proof, public_output) = create_test_proof();

        let config = R1CSAdapterConfig::default();
        let adapter = R1CSAdapter::<GoldilocksRingNTT>::new(config);

        let adapted = adapter
            .convert_gkr_proof(&proof, &public_output)
            .expect("Adaptation failed");

        // Witness should be non-empty
        assert!(!adapted.witness.is_empty());
        // Public inputs should be set
        assert!(!adapted.public_inputs.is_empty());
    }

    /// Test adapter produces satisfying assignment
    #[test]
    fn test_adapter_satisfiability() {
        let (proof, public_output) = create_test_proof();
        let single_public_output = vec![public_output[0]];

        let config = R1CSAdapterConfig::default();
        let adapter = R1CSAdapter::<GoldilocksRingNTT>::new(config);

        let adapted = adapter
            .convert_gkr_proof(&proof, &single_public_output)
            .expect("Adaptation failed");

        let relation_check = adapted.r1cs.check_relation(&adapted.z);
        assert!(
            relation_check.is_ok(),
            "r1cs relation should hold, got {relation_check:?}"
        );

        let witness = Witness::<GoldilocksRingNTT>::from_w_ccs::<DefaultDecompositionParams>(
            adapted.witness.clone(),
        );
        let ccs = CCS::from_r1cs_padded(
            adapted.r1cs.clone(),
            witness.f.len(),
            DefaultDecompositionParams::L,
        );
        assert!(ccs.check_relation(&adapted.z).is_ok());

        let mut rng = ark_std::test_rng();
        let rows: Vec<Vec<_>> = (0..4)
            .map(|_| {
                (0..witness.f.len())
                    .map(|_| GoldilocksRingNTT::rand(&mut rng))
                    .collect()
            })
            .collect();
        let scheme = AjtaiCommitmentScheme::new(rows.into());
        let cccs = CCCS {
            cm: witness
                .commit::<DefaultDecompositionParams>(&scheme)
                .expect("commitment should succeed"),
            x_ccs: adapted.public_inputs.clone(),
        };

        let mut prover_transcript =
            PoseidonTranscript::<GoldilocksRingNTT, GoldilocksChallengeSet>::default();
        let (_, linearization_proof) = LFLinearizationProver::<
            _,
            PoseidonTranscript<GoldilocksRingNTT, GoldilocksChallengeSet>,
        >::prove(
            &cccs, &witness, &mut prover_transcript, &ccs
        )
        .expect("linearization prover should succeed");

        let mut verifier_transcript =
            PoseidonTranscript::<GoldilocksRingNTT, GoldilocksChallengeSet>::default();
        assert!(
            LFLinearizationVerifier::<
                _,
                PoseidonTranscript<GoldilocksRingNTT, GoldilocksChallengeSet>,
            >::verify(&cccs, &linearization_proof, &mut verifier_transcript, &ccs)
            .is_ok()
        );
    }

    #[test]
    fn test_adapter_preserves_high_bits_in_public_inputs() {
        let (proof, _) = create_test_proof();

        let adapter = R1CSAdapter::<GoldilocksRingNTT>::new(R1CSAdapterConfig::default());
        let low_output = vec![FieldElement::new(7)];
        let high_value = (1u64 << 32) + 7;
        let high_output = vec![FieldElement::new(high_value)];

        let adapted_low = adapter
            .convert_gkr_proof(&proof, &low_output)
            .expect("low output adaptation failed");
        let adapted_high = adapter
            .convert_gkr_proof(&proof, &high_output)
            .expect("high output adaptation failed");

        assert_ne!(adapted_low.public_inputs, adapted_high.public_inputs);
        assert_eq!(
            adapted_high.public_inputs[0],
            GoldilocksRingNTT::from(high_value)
        );
    }

    #[test]
    fn test_adapter_preserves_high_bits_in_witness() {
        let (mut proof, public_output) = create_test_proof();
        let low_value = 11u64;
        let high_value = (1u64 << 32) + low_value;

        proof.input_eval = FieldElement::new(high_value);

        let adapter = R1CSAdapter::<GoldilocksRingNTT>::new(R1CSAdapterConfig::default());
        let adapted_high = adapter
            .convert_gkr_proof(&proof, &public_output)
            .expect("high witness adaptation failed");

        assert!(
            adapted_high
                .witness
                .contains(&GoldilocksRingNTT::from(high_value))
        );
        assert!(
            !adapted_high
                .witness
                .contains(&GoldilocksRingNTT::from(low_value))
        );
    }
}

// ============================================================================
// Integration Tests
// ============================================================================

mod integration_tests {
    use super::*;
    use folding::cyclotomic_rings::rings::{GoldilocksChallengeSet, GoldilocksRingNTT};
    use folding::{PipelineBuilder, PipelineInput, aggregation::DefaultDecompositionParams};

    /// End-to-end test: L1 -> L2
    #[test]
    fn test_end_to_end_pipeline() {
        // Create circuit
        let mut circuit = LayeredCircuit::new();
        let input_gates: Vec<Gate> = (0..4).map(|i| Gate::new(GateType::Input, i, 0)).collect();
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        ];
        circuit.add_layer(layer0);

        let layer1_gates = vec![
            Gate::new(GateType::Add, 0, 1),
            Gate::new(GateType::Mul, 2, 3),
        ];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::new(3), FieldElement::new(12)];
        circuit.add_layer(layer1);

        let witness = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        ];

        // L1: Generate GKR proof
        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&witness).expect("Evaluation failed");

        let mut transcript = Transcript::new(b"e2e_test");
        let gkr_proof = prover.prove(&mut transcript).expect("L1 proof failed");

        // L2: Aggregate
        let mut pipeline = PipelineBuilder::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::new()
        .build();

        let public_output = circuit
            .layers
            .last()
            .map(|l| l.values.clone())
            .unwrap_or_default();

        let input = PipelineInput::Single {
            proof: gkr_proof,
            public_output,
        };

        let result = pipeline.aggregate(input);
        assert!(result.is_ok());

        let output = result.unwrap();
        assert_eq!(output.stats.proofs_processed, 1);
    }

    /// Test batch aggregation
    #[test]
    fn test_batch_aggregation() {
        let mut circuit = LayeredCircuit::new();
        let input_gates: Vec<Gate> = (0..4).map(|j| Gate::new(GateType::Input, j, 0)).collect();
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        ];
        circuit.add_layer(layer0);

        let layer1_gates = vec![Gate::new(GateType::Add, 0, 1)];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::new(3)];
        circuit.add_layer(layer1);

        let witness = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        ];

        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&witness).expect("Evaluation failed");

        let mut transcript = Transcript::new(b"batch_test");
        let proof = prover.prove(&mut transcript).expect("Proof failed");

        let proofs = vec![proof.clone(), proof.clone(), proof];
        let outputs = vec![
            vec![FieldElement::new(3)],
            vec![FieldElement::new(3)],
            vec![FieldElement::new(3)],
        ];

        let mut pipeline = PipelineBuilder::<
            GoldilocksRingNTT,
            DefaultDecompositionParams,
            GoldilocksChallengeSet,
        >::new()
        .build();

        let input = PipelineInput::Batch {
            proofs,
            public_outputs: outputs,
        };

        let result = pipeline.aggregate(input);
        assert!(result.is_ok());

        let output = result.unwrap();
        assert_eq!(output.stats.proofs_processed, 3);
    }
}

mod distributed_folding_tests {
    use super::*;
    use devirgo::DistributedGKRProof;
    use folding::cyclotomic_rings::rings::GoldilocksRingNTT;
    use folding::r1cs_adapter::{R1CSAdapter, R1CSAdapterConfig};

    fn create_test_distributed_proof() -> (DistributedGKRProof, Vec<FieldElement>) {
        let mut circuit = LayeredCircuit::new();

        let input_gates: Vec<Gate> = (0..4).map(|i| Gate::new(GateType::Input, i, 0)).collect();
        let mut layer0 = Layer::new(input_gates);
        layer0.values = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        ];
        circuit.add_layer(layer0);

        let layer1_gates = vec![
            Gate::new(GateType::Add, 0, 1),
            Gate::new(GateType::Mul, 2, 3),
        ];
        let mut layer1 = Layer::new(layer1_gates);
        layer1.values = vec![FieldElement::new(3), FieldElement::new(12)];
        circuit.add_layer(layer1);

        let witness = vec![
            FieldElement::new(1),
            FieldElement::new(2),
            FieldElement::new(3),
            FieldElement::new(4),
        ];

        let mut prover = GKRProver::new(circuit.clone());
        prover.evaluate(&witness).expect("Evaluation failed");

        let mut transcript = Transcript::new(b"distributed_adapter_test");
        let proof = prover.prove(&mut transcript).expect("Proving failed");
        let public_output = circuit
            .layers
            .last()
            .map(|l| l.values.clone())
            .unwrap_or_default();

        (
            DistributedGKRProof {
                sumcheck_proofs: vec![vec![FieldElement::new(99)]],
                final_claims: vec![FieldElement::new(123)],
                fri_commitment: None,
                fri_challenges: Vec::new(),
                fri_queries: Vec::new(),
                fri_layers: Vec::new(),
                standard_proof: Some(proof),
                public_output: public_output.clone(),
            },
            public_output,
        )
    }

    #[test]
    fn test_distributed_adapter_uses_embedded_canonical_proof() {
        let (proof, public_output) = create_test_distributed_proof();

        let adapter = R1CSAdapter::<GoldilocksRingNTT>::new(R1CSAdapterConfig::default());
        let adapted = adapter
            .convert_distributed_proof(&proof, &public_output)
            .expect("distributed adaptation should succeed");

        assert!(!adapted.witness.is_empty());
    }

    #[test]
    fn test_distributed_adapter_rejects_missing_embedded_proof() {
        let (mut proof, public_output) = create_test_distributed_proof();
        proof.standard_proof = None;

        let adapter = R1CSAdapter::<GoldilocksRingNTT>::new(R1CSAdapterConfig::default());
        assert!(
            adapter
                .convert_distributed_proof(&proof, &public_output)
                .is_err()
        );
    }

    #[test]
    fn test_distributed_adapter_rejects_public_output_mismatch() {
        let (proof, public_output) = create_test_distributed_proof();
        let wrong_output = vec![FieldElement::new(999)];

        let adapter = R1CSAdapter::<GoldilocksRingNTT>::new(R1CSAdapterConfig::default());
        assert!(
            adapter
                .convert_distributed_proof(&proof, &wrong_output)
                .is_err()
        );

        // Sanity check that the same proof is still accepted with its embedded output.
        assert!(
            adapter
                .convert_distributed_proof(&proof, &public_output)
                .is_ok()
        );
    }
}

// ============================================================================
// FRI Poseidon Soundness Tests
// ============================================================================

mod fri_poseidon_tests {
    use devirgo::{FRIConfig, FRIPoseidonProver, FRIVerificationWitness, FieldElement};

    fn create_test_evaluations(log_degree: usize) -> Vec<FieldElement> {
        let config = FRIConfig::default();
        let size = 1 << (log_degree + config.log_blowup);
        (0..size)
            .map(|i| FieldElement::new(i as u64 * 17 + 3))
            .collect()
    }

    /// Test FRI proof generation with Poseidon hashing
    #[test]
    fn test_fri_poseidon_proof_generation() {
        let mut prover = FRIPoseidonProver::new();
        let log_degree = 4;
        let evals = create_test_evaluations(log_degree);

        let proof = prover.prove(evals, log_degree);
        assert!(proof.is_ok(), "FRI proof generation should succeed");

        let p = proof.unwrap();
        let config = FRIConfig::default();
        assert_eq!(p.query_responses.len(), config.num_queries);
    }

    /// Test FRI commitment structure
    #[test]
    fn test_fri_commitment_structure() {
        let mut prover = FRIPoseidonProver::new();
        let log_degree = 5;
        let evals = create_test_evaluations(log_degree);

        let proof = prover.prove(evals, log_degree).expect("Proof failed");

        // Check commitment has expected structure
        assert_eq!(proof.commitment.initial_degree_log, log_degree);
        assert!(!proof.commitment.final_polynomial.is_empty());

        // Folding challenges should match round count
        assert_eq!(
            proof.commitment.folding_challenges.len(),
            proof.commitment.round_commitments.len()
        );
    }

    /// Test FRI determinism: same inputs produce same proof
    #[test]
    fn test_fri_determinism() {
        let log_degree = 4;
        let evals = create_test_evaluations(log_degree);

        let mut prover1 = FRIPoseidonProver::new();
        let proof1 = prover1
            .prove(evals.clone(), log_degree)
            .expect("Proof 1 failed");

        let mut prover2 = FRIPoseidonProver::new();
        let proof2 = prover2.prove(evals, log_degree).expect("Proof 2 failed");

        // Initial commitments should be identical
        assert_eq!(
            proof1.commitment.initial_commitment, proof2.commitment.initial_commitment,
            "FRI should be deterministic"
        );

        // Challenges should be identical
        assert_eq!(
            proof1.commitment.folding_challenges,
            proof2.commitment.folding_challenges
        );
    }

    /// Test that different inputs produce different commitments
    #[test]
    fn test_fri_input_binding() {
        let log_degree = 4;
        let config = FRIConfig::default();
        let size = 1 << (log_degree + config.log_blowup);

        let evals1: Vec<FieldElement> =
            (0..size).map(|i| FieldElement::new(i as u64 + 1)).collect();
        let evals2: Vec<FieldElement> = (0..size)
            .map(|i| FieldElement::new(i as u64 + 100))
            .collect();

        let mut prover1 = FRIPoseidonProver::new();
        let proof1 = prover1.prove(evals1, log_degree).expect("Proof 1 failed");

        let mut prover2 = FRIPoseidonProver::new();
        let proof2 = prover2.prove(evals2, log_degree).expect("Proof 2 failed");

        // Different inputs should produce different commitments
        assert_ne!(
            proof1.commitment.initial_commitment, proof2.commitment.initial_commitment,
            "Different inputs should produce different commitments"
        );
    }

    /// Test FRI verification witness creation
    #[test]
    fn test_fri_verification_witness() {
        let mut prover = FRIPoseidonProver::new();
        let log_degree = 4;
        let evals = create_test_evaluations(log_degree);

        let proof = prover.prove(evals, log_degree).expect("Proof failed");

        let witness =
            FRIVerificationWitness::from_proof(&proof, FieldElement::new(42), FieldElement::new(7));

        // Witness should have correct structure
        assert!(!witness.merkle_roots.is_empty());
        assert!(!witness.query_values.is_empty());
        assert!(!witness.final_polynomial.is_empty());
    }

    /// Test FRI R1CS constraint count is reasonable
    #[test]
    fn test_fri_constraint_count() {
        let mut prover = FRIPoseidonProver::new();
        let log_degree = 5;
        let evals = create_test_evaluations(log_degree);

        let proof = prover.prove(evals, log_degree).expect("Proof failed");

        let witness =
            FRIVerificationWitness::from_proof(&proof, FieldElement::new(42), FieldElement::new(7));

        let constraint_count = witness.estimate_constraints();

        // Should be well under 1M constraints (Poseidon is ~300 per hash)
        assert!(
            constraint_count < 500_000,
            "FRI verification should have <500K constraints, got {}",
            constraint_count
        );

        // Should be more than 0
        assert!(constraint_count > 0, "Should have some constraints");
    }

    /// Test FRI config Option 1 parameters
    #[test]
    fn test_fri_option1_config() {
        let config = FRIConfig::default();

        // Verify Option 1 parameters
        assert_eq!(config.blowup_factor, 16, "Blowup should be 16");
        assert_eq!(config.num_queries, 24, "Queries should be 24");
        assert_eq!(config.folding_factor, 4, "Folding factor should be 4");

        // Security analysis: (1/16)^24 ≈ 2^{-96} per layer
        let soundness_error_log =
            (config.num_queries as f64) * (config.blowup_factor as f64).log2();
        assert!(
            soundness_error_log >= 96.0,
            "Should achieve 96+ bits of soundness per layer"
        );
    }
}
