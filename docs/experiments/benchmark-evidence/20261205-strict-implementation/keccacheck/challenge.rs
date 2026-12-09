use ark_bn254::Fr;
use ark_ff::PrimeField;
pub fn generate_r(data: &[u64], num_vars: usize) -> Vec<Fr> {
    let mut challenges = Vec::<Fr>::with_capacity(num_vars);

    let mut hasher = blake3::Hasher::new();
    for value in data {
        hasher.update(&value.to_le_bytes());
    }
    let mut commitment = hasher.finalize();

    for _ in 0..num_vars {
        challenges.push(Fr::from_be_bytes_mod_order(commitment.as_bytes()));
        hasher.update(commitment.as_bytes());
        commitment = hasher.finalize();
    }
    challenges
}
