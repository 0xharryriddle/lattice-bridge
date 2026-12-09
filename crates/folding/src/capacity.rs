//! Capacity computation utilities for lattice-based folding parameter sweep.
//!
//! The sizing model compares a depth-adjusted IR count with a lattice parameter
//! bound. It does not measure a witness norm, proof encoding, calldata, or gas.

#[derive(Debug, Clone)]
pub struct LatticeParameters {
    pub ring_degree_d: usize,
    pub modulus_q_bits: u32,
    pub decomposition_base: u64,
}

#[derive(Debug, Clone)]
pub struct CapacityMetrics {
    /// Modeled count used as the numerator of `norm_slack`.
    pub m_final: u64,
    /// Theoretical capacity bound B_obs (in units of relation variables)
    pub max_m_by_calldata: u128,
    /// Modeled utilization `m_final / B_obs`, not a measured norm.
    pub norm_slack: f64,
    /// Exact integer comparison `m_final <= B_obs`.
    pub capacity_ok: bool,
    /// Compression ratio: `B_obs / m_final` (when capacity_ok).
    pub compression_ratio: f64,
    /// Sizing estimate `8 * m_final`, not serialized calldata.
    pub calldata_bytes: u64,
    /// Estimated verifier gas (rough model: 200 gas per constraint).
    pub estimated_gas: u64,
}

impl CapacityMetrics {
    /// Compute capacity metrics for a given bridge relation IR and lattice parameters.
    ///
    /// # Arguments
    ///
    /// * `params` - lattice parameters (ring degree, modulus bits, decomposition base)
    /// * `total_constraints` - sum of arithmetic + boolean constraints from circuit
    /// * `mpt_depth` - MPT depth from the IR counters, not the requested fixture depth
    ///
    /// # Sizing convention
    ///
    /// - B_obs (capacity bound) = (d * q) / (2 * B) where q = 2^modulus_q_bits.
    /// - m_final = total_constraints + (max(0, mpt_depth - 6) * 70_000)
    pub fn compute(params: &LatticeParameters, total_constraints: u64, mpt_depth: u64) -> Self {
        // Compute B_obs using u128 to avoid overflow for large q.
        let d_u128 = params.ring_degree_d as u128;
        let q = 1u128 << params.modulus_q_bits; // 2^q_bits
        let denominator = 2 * u128::from(params.decomposition_base);
        let b_obs_u128 = d_u128 * q / denominator;

        let m_final = total_constraints + mpt_depth.saturating_sub(6) * 70_000;

        // Derived metrics using u128 for safe comparison
        let m_final_u128 = m_final as u128;
        let norm_slack = if b_obs_u128 > 0 {
            m_final_u128 as f64 / b_obs_u128 as f64
        } else {
            f64::INFINITY
        };
        let capacity_ok = m_final_u128 <= b_obs_u128;
        let compression_ratio = if m_final_u128 > 0 && b_obs_u128 >= m_final_u128 {
            b_obs_u128 as f64 / m_final_u128 as f64
        } else {
            0.0
        };

        // Rough calldata estimate and gas: based on m_final
        let calldata_bytes = m_final * 8;
        let estimated_gas = m_final * 200;

        Self {
            m_final,
            max_m_by_calldata: b_obs_u128,
            norm_slack,
            capacity_ok,
            compression_ratio,
            calldata_bytes,
            estimated_gas,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modeled_numerator_tracks_depth() {
        let params = LatticeParameters {
            ring_degree_d: 1,
            modulus_q_bits: 20,
            decomposition_base: 1,
        };
        let d6 = CapacityMetrics::compute(&params, 390_977, 6);
        let d8 = CapacityMetrics::compute(&params, 390_977, 8);
        assert_eq!((d6.m_final, d8.m_final), (390_977, 530_977));
        assert_eq!(d6.norm_slack, 390_977.0 / 524_288.0);
        assert_eq!(d8.norm_slack, 530_977.0 / 524_288.0);
        assert!(d6.capacity_ok && !d8.capacity_ok);
    }
}
