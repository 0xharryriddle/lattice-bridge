//! Sumcheck Protocol Implementation
//!
//! The sumcheck protocol is an interactive proof system that allows a prover
//! to convince a verifier of the sum:
//!
//!   H = Σ_{x ∈ {0,1}^n} f(x)
//!
//! where f is a multilinear polynomial.
//!
//! ## Protocol Overview
//!
//! 1. Prover claims H = Σ f(x)
//! 2. For each variable x_i:
//!    - Prover sends univariate polynomial h_i(t) = Σ_{x_{i+1}...x_n} f(r_1,...,r_{i-1},t,x_{i+1},...,x_n)
//!    - Verifier checks h_i(0) + h_i(1) = previous_claim
//!    - Verifier sends random challenge r_i
//! 3. Finally, verifier checks f(r_1,...,r_n) = h_n(r_n)

use crate::error::{DeVirgoError, Result};
use crate::field::{Field, FieldElement};
use crate::hash::Transcript;
use crate::polynomial::MultilinearPoly;
use serde::{Deserialize, Serialize};

/// A sumcheck proof for a single round
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SumcheckRoundProof {
    /// The univariate polynomial for this round (as evaluations at 0, 1, 2, ...)
    pub poly_evals: Vec<FieldElement>,
}

impl SumcheckRoundProof {
    /// Verify that h(0) + h(1) = claim
    pub fn verify_sum(&self, claim: FieldElement) -> bool {
        if self.poly_evals.len() < 2 {
            return false;
        }
        self.poly_evals[0] + self.poly_evals[1] == claim
    }

    /// Evaluate the polynomial at a point using Lagrange interpolation
    pub fn evaluate(&self, point: FieldElement) -> FieldElement {
        // For degree-2 polynomial, we have evaluations at 0, 1, 2
        if self.poly_evals.len() == 3 {
            // Lagrange interpolation for points (0, y0), (1, y1), (2, y2)
            let y0 = self.poly_evals[0];
            let y1 = self.poly_evals[1];
            let y2 = self.poly_evals[2];

            // L0(x) = (x-1)(x-2)/((0-1)(0-2)) = (x-1)(x-2)/2
            // L1(x) = (x-0)(x-2)/((1-0)(1-2)) = x(x-2)/(-1) = -x(x-2)
            // L2(x) = (x-0)(x-1)/((2-0)(2-1)) = x(x-1)/2

            let inv_2 = FieldElement::new(2).inverse().unwrap();
            let one = FieldElement::one();
            let two = FieldElement::new(2);

            let l0 = (point - one) * (point - two) * inv_2;
            let l1 = point * (point - two) * (-one);
            let l2 = point * (point - one) * inv_2;

            y0 * l0 + y1 * l1 + y2 * l2
        } else if self.poly_evals.len() == 2 {
            // Linear interpolation
            let y0 = self.poly_evals[0];
            let y1 = self.poly_evals[1];
            y0 + (y1 - y0) * point
        } else {
            // General case: Lagrange interpolation
            let n = self.poly_evals.len();
            let mut result = FieldElement::zero();

            for i in 0..n {
                let mut basis = FieldElement::one();
                let xi = FieldElement::from_u64(i as u64);

                for j in 0..n {
                    if i != j {
                        let xj = FieldElement::from_u64(j as u64);
                        basis = basis * (point - xj) / (xi - xj);
                    }
                }

                result += self.poly_evals[i] * basis;
            }

            result
        }
    }
}

/// Complete sumcheck proof
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SumcheckProof {
    /// Claimed sum
    pub claimed_sum: FieldElement,
    /// Round proofs
    pub round_proofs: Vec<SumcheckRoundProof>,
    /// Final evaluation point
    pub final_point: Vec<FieldElement>,
    /// Final evaluation value
    pub final_value: FieldElement,
}

/// Sumcheck prover state
pub struct SumcheckProver {
    /// Current evaluations (indexed over Boolean hypercube)
    evals: Vec<FieldElement>,
    /// Number of variables
    num_vars: usize,
    /// Random challenges received so far
    challenges: Vec<FieldElement>,
}

impl SumcheckProver {
    /// Create a new sumcheck prover for a multilinear polynomial
    pub fn new(poly: &MultilinearPoly) -> Self {
        Self {
            evals: poly.evals.clone(),
            num_vars: poly.num_vars,
            challenges: Vec::new(),
        }
    }

    /// Create from raw evaluations
    pub fn from_evals(evals: Vec<FieldElement>, num_vars: usize) -> Self {
        assert_eq!(evals.len(), 1 << num_vars);
        Self {
            evals,
            num_vars,
            challenges: Vec::new(),
        }
    }

    /// Compute the initial claim (sum over all evaluations)
    pub fn compute_initial_claim(&self) -> FieldElement {
        FieldElement::sum_deferred(&self.evals)
    }

    /// Generate proof for one round of sumcheck
    pub fn prove_round(&mut self, round: usize) -> SumcheckRoundProof {
        let remaining_vars = self.num_vars - round;
        let half_size = 1 << (remaining_vars - 1);

        // Compute evaluations at 0, 1, 2 for the univariate polynomial
        // h(t) = Σ_{x_{round+1},...} f(r_0,...,r_{round-1}, t, x_{round+1},...)

        let eval_at_0 = FieldElement::sum_deferred(&self.evals[..half_size]);
        let eval_at_1 = FieldElement::sum_deferred(&self.evals[half_size..(half_size * 2)]);
        let eval_at_2 = self.prove_round_eval_at_two_deferred(half_size);

        SumcheckRoundProof {
            poly_evals: vec![eval_at_0, eval_at_1, eval_at_2],
        }
    }

    /// Compute h(2)=Σ(2*f(...,1,...)-f(...,0,...)) with deferred reduction.
    ///
    /// For real Mersenne-61 values this avoids a reduction per pair. Extension
    /// values fall back to the ordinary field operations to preserve semantics.
    fn prove_round_eval_at_two_deferred(&self, half_size: usize) -> FieldElement {
        if self.evals[..(half_size * 2)]
            .iter()
            .all(FieldElement::is_real)
        {
            let mut acc = 0u128;
            let modulus = crate::constants::MERSENNE_61_PRIME as u128;
            for i in 0..half_size {
                let low = self.evals[i].real as u128;
                let high = self.evals[i + half_size].real as u128;
                let term = (2 * high + modulus - low) % modulus;
                acc += term;
            }
            FieldElement::new(FieldElement::reduce_u128(acc))
        } else {
            let two = FieldElement::new(2);
            let mut eval_at_2 = FieldElement::zero();
            for i in 0..half_size {
                let low = self.evals[i];
                let high = self.evals[i + half_size];
                eval_at_2 += high * two - low;
            }
            eval_at_2
        }
    }

    /// Apply challenge and update state for next round
    pub fn apply_challenge(&mut self, challenge: FieldElement) {
        self.challenges.push(challenge);

        let remaining_vars = self.num_vars - self.challenges.len() + 1;
        let half_size = 1 << (remaining_vars - 1);

        // Update evaluations in-place: bind the current variable to the challenge
        let one_minus_r = FieldElement::one() - challenge;

        for i in 0..half_size {
            self.evals[i] = self.evals[i] * one_minus_r + self.evals[i + half_size] * challenge;
        }

        self.evals.truncate(half_size);
    }

    /// Get the final evaluation after all rounds
    pub fn final_evaluation(&self) -> FieldElement {
        assert_eq!(self.evals.len(), 1);
        self.evals[0]
    }

    /// Get the complete evaluation point
    pub fn evaluation_point(&self) -> Vec<FieldElement> {
        self.challenges.clone()
    }

    /// Generate complete sumcheck proof
    pub fn prove(&mut self, transcript: &mut Transcript) -> SumcheckProof {
        let claimed_sum = self.compute_initial_claim();
        transcript.append_field_element(b"sumcheck_claim", &claimed_sum);

        let mut round_proofs = Vec::with_capacity(self.num_vars);

        for round in 0..self.num_vars {
            let round_proof = self.prove_round(round);

            // Add to transcript
            for (i, eval) in round_proof.poly_evals.iter().enumerate() {
                transcript.append_field_element(format!("r{}_eval{}", round, i).as_bytes(), eval);
            }

            // Get challenge
            let challenge = transcript.challenge(format!("r{}_challenge", round).as_bytes());
            self.apply_challenge(challenge);

            round_proofs.push(round_proof);
        }

        SumcheckProof {
            claimed_sum,
            round_proofs,
            final_point: self.evaluation_point(),
            final_value: self.final_evaluation(),
        }
    }
}

/// Sumcheck verifier
pub struct SumcheckVerifier;

impl SumcheckVerifier {
    /// Verify a sumcheck proof
    pub fn verify(
        proof: &SumcheckProof,
        transcript: &mut Transcript,
        oracle: impl Fn(&[FieldElement]) -> FieldElement,
    ) -> Result<bool> {
        transcript.append_field_element(b"sumcheck_claim", &proof.claimed_sum);

        let mut current_claim = proof.claimed_sum;
        let mut challenges = Vec::with_capacity(proof.round_proofs.len());

        for (round, round_proof) in proof.round_proofs.iter().enumerate() {
            // Check h(0) + h(1) = current_claim
            if !round_proof.verify_sum(current_claim) {
                return Err(DeVirgoError::VerificationError(format!(
                    "Sumcheck round {} failed: sum mismatch",
                    round
                )));
            }

            // Add to transcript
            for (i, eval) in round_proof.poly_evals.iter().enumerate() {
                transcript.append_field_element(format!("r{}_eval{}", round, i).as_bytes(), eval);
            }

            // Get challenge
            let challenge = transcript.challenge(format!("r{}_challenge", round).as_bytes());
            challenges.push(challenge);

            // Update claim to h(r)
            current_claim = round_proof.evaluate(challenge);
        }

        // Final check: evaluate oracle at the challenge point
        let oracle_value = oracle(&challenges);

        if current_claim != oracle_value {
            return Err(DeVirgoError::VerificationError(
                "Final oracle check failed".to_string(),
            ));
        }

        Ok(true)
    }

    /// Verify without oracle (returns the expected final value)
    pub fn verify_partial(
        proof: &SumcheckProof,
        transcript: &mut Transcript,
    ) -> Result<(Vec<FieldElement>, FieldElement)> {
        transcript.append_field_element(b"sumcheck_claim", &proof.claimed_sum);

        let mut current_claim = proof.claimed_sum;
        let mut challenges = Vec::with_capacity(proof.round_proofs.len());

        for (round, round_proof) in proof.round_proofs.iter().enumerate() {
            // Check h(0) + h(1) = current_claim
            if !round_proof.verify_sum(current_claim) {
                return Err(DeVirgoError::VerificationError(format!(
                    "Sumcheck round {} failed: sum mismatch",
                    round
                )));
            }

            // Add to transcript
            for (i, eval) in round_proof.poly_evals.iter().enumerate() {
                transcript.append_field_element(format!("r{}_eval{}", round, i).as_bytes(), eval);
            }

            // Get challenge
            let challenge = transcript.challenge(format!("r{}_challenge", round).as_bytes());
            challenges.push(challenge);

            // Update claim to h(r)
            current_claim = round_proof.evaluate(challenge);
        }

        Ok((challenges, current_claim))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sumcheck_basic() {
        // Create a simple polynomial: f(x,y) = x + y + xy
        // f(0,0) = 0, f(1,0) = 1, f(0,1) = 1, f(1,1) = 3
        // Sum = 0 + 1 + 1 + 3 = 5
        let evals = vec![
            FieldElement::new(0),
            FieldElement::new(1),
            FieldElement::new(1),
            FieldElement::new(3),
        ];
        let poly = MultilinearPoly::new(2, evals.clone());

        let mut prover = SumcheckProver::new(&poly);
        let mut transcript = Transcript::new(b"test-sumcheck");

        let proof = prover.prove(&mut transcript);
        assert_eq!(proof.claimed_sum.real, 5);

        // Verify
        let mut verify_transcript = Transcript::new(b"test-sumcheck");
        let result =
            SumcheckVerifier::verify(&proof, &mut verify_transcript, |point| poly.eval(point));
        assert!(result.is_ok());
    }

    #[test]
    fn test_round_proof_evaluate() {
        // Quadratic through (0, 1), (1, 3), (2, 7) -> f(x) = x^2 + x + 1
        let proof = SumcheckRoundProof {
            poly_evals: vec![
                FieldElement::new(1), // f(0) = 1
                FieldElement::new(3), // f(1) = 3
                FieldElement::new(7), // f(2) = 7
            ],
        };

        // f(3) should be 9 + 3 + 1 = 13
        let eval_at_3 = proof.evaluate(FieldElement::new(3));
        assert_eq!(eval_at_3.real, 13);
    }

    #[test]
    fn test_deferred_sum_matches_naive_sum() {
        let evals: Vec<_> = (0..4096)
            .map(|i| FieldElement::new((i * 17 + 3) % 1_000_003))
            .collect();
        let deferred = FieldElement::sum_deferred(&evals);
        let naive = evals
            .iter()
            .fold(FieldElement::zero(), |acc, &value| acc + value);
        assert_eq!(deferred, naive);
    }

    #[test]
    fn test_deferred_round_matches_naive_round() {
        let evals: Vec<_> = (0..1024)
            .map(|i| FieldElement::new((i * i + 11 * i + 7) as u64))
            .collect();
        let mut prover = SumcheckProver::from_evals(evals.clone(), 10);
        let round = prover.prove_round(0);

        let half_size = 512;
        let two = FieldElement::new(2);
        let mut eval_at_0 = FieldElement::zero();
        let mut eval_at_1 = FieldElement::zero();
        let mut eval_at_2 = FieldElement::zero();
        for i in 0..half_size {
            let low = evals[i];
            let high = evals[i + half_size];
            eval_at_0 += low;
            eval_at_1 += high;
            eval_at_2 += high * two - low;
        }

        assert_eq!(round.poly_evals, vec![eval_at_0, eval_at_1, eval_at_2]);
    }
}
