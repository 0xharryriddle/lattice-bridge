//! Paired, single-threaded timing of complete canonical polynomial products.
//! Includes validation, allocation, and (for CRT-NTT) twist tables, transforms
//! and Garner reconstruction. Input generation, equality checks and CSV output
//! are outside both timers. No proof-system operations are timed.
//!
//! Modes:
//! - `full` (default): both operands uniform in `[0, Q1*Q2)` (5 auxiliary NTT primes at d=4096).
//! - `au`: `a` uniform in `[0, Q1*Q2)`, `b` balanced base-2^16 digits in `[-2^15, 2^15)`
//!   (3 auxiliary NTT primes at d=4096, matching commitment products `A * u`).
//! - `ternary`: both operands weight-33 ternary folding challenges from SHAKE256
//!   (1 auxiliary NTT prime at d=4096).

use std::{hint::black_box, num::NonZeroU32, time::Instant};

use clap::{Parser, ValueEnum};
use folding::crt_ntt::{
    auxiliary_prime_count, challenge_to_canonical, mul_crt_ntt, mul_schoolbook,
    sample_ternary_challenge_signed, RingError, CHALLENGE_WEIGHT, MAX_DEGREE, MODULUS, Q1, Q2,
};
use rand::{rngs::StdRng, Rng, SeedableRng};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OperandMode {
    /// Two full-width operands in `[0, Q1*Q2)` (5 auxiliary NTT primes at d=4096).
    Full,
    /// Full-width `a` times balanced base-2^16 digits `b` (`A * u`, 3 auxiliary NTT primes).
    Au,
    /// Two weight-33 ternary folding challenges from SHAKE256 (1 auxiliary NTT prime).
    Ternary,
}

impl OperandMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Au => "au",
            Self::Ternary => "ternary",
        }
    }
}

#[derive(Parser)]
#[command(about = "Compare schoolbook and CRT-NTT in the same negacyclic product ring")]
struct Args {
    #[arg(long, default_value_t = MAX_DEGREE)]
    degree: usize,
    #[arg(long, default_value = "10")]
    samples: NonZeroU32,
    #[arg(long, default_value_t = 20261204)]
    seed: u64,
    #[arg(long, value_enum, default_value_t = OperandMode::Full)]
    mode: OperandMode,
    #[arg(long, default_value_t = 0)]
    warmup: u32,
}

type Kernel = fn(&[u128], &[u128]) -> Result<Vec<u128>, RingError>;

fn timed(kernel: Kernel, a: &[u128], b: &[u128]) -> Result<(Vec<u128>, u128), RingError> {
    let start = Instant::now();
    let product = black_box(kernel(black_box(a), black_box(b))?);
    Ok((product, start.elapsed().as_nanos()))
}

fn generate_operands(mode: OperandMode, n: usize, seed: u64) -> (Vec<u128>, Vec<u128>) {
    let mut rng = StdRng::seed_from_u64(seed);
    match mode {
        OperandMode::Full => {
            let a = (0..n).map(|_| rng.gen_range(0..MODULUS)).collect();
            let b = (0..n).map(|_| rng.gen_range(0..MODULUS)).collect();
            (a, b)
        }
        OperandMode::Au => {
            let a = (0..n).map(|_| rng.gen_range(0..MODULUS)).collect();
            let b = (0..n)
                .map(|_| {
                    let digit: i16 = rng.gen();
                    if digit >= 0 {
                        digit as u128
                    } else {
                        MODULUS - i32::from(digit).unsigned_abs() as u128
                    }
                })
                .collect();
            (a, b)
        }
        OperandMode::Ternary => {
            let w = CHALLENGE_WEIGHT.min(n);
            let mut seed_a = [0u8; 9];
            seed_a[..8].copy_from_slice(&seed.to_le_bytes());
            seed_a[8] = 0;
            let mut seed_b = seed_a;
            seed_b[8] = 1;
            let sa = sample_ternary_challenge_signed(&seed_a, n, w)
                .expect("valid degree and weight");
            let sb = sample_ternary_challenge_signed(&seed_b, n, w)
                .expect("valid degree and weight");
            (
                challenge_to_canonical(&sa).expect("ternary values"),
                challenge_to_canonical(&sb).expect("ternary values"),
            )
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let n = args.degree;
    if !n.is_power_of_two() || n > MAX_DEGREE {
        return Err(RingError::UnsupportedDegree(n).into());
    }
    for w in 0..args.warmup {
        let (a, b) = generate_operands(args.mode, n, args.seed.wrapping_sub(u64::from(w) + 1));
        let left = mul_schoolbook(&a, &b)?;
        let right = mul_crt_ntt(&a, &b)?;
        if left != right {
            return Err(format!("warmup kernels disagree at degree {n}").into());
        }
    }
    println!("sample,mode,aux_primes,degree,q1,q2,input_seed,first,schoolbook_ns,crt_ntt_ns");
    for sample in 0..args.samples.get() {
        let seed = args.seed.wrapping_add(u64::from(sample));
        let (a, b) = generate_operands(args.mode, n, seed);
        let aux_primes = auxiliary_prime_count(&a, &b)?;
        let schoolbook_first = sample % 2 == 0;
        let (first, second, order): (Kernel, Kernel, &str) = if schoolbook_first {
            (mul_schoolbook, mul_crt_ntt, "schoolbook")
        } else {
            (mul_crt_ntt, mul_schoolbook, "crt_ntt")
        };
        let (left, first_ns) = timed(first, &a, &b)?;
        let (right, second_ns) = timed(second, &a, &b)?;
        if left != right {
            return Err(format!("kernels disagree at degree {n}, input seed {seed}").into());
        }
        let (schoolbook_ns, ntt_ns) = if schoolbook_first {
            (first_ns, second_ns)
        } else {
            (second_ns, first_ns)
        };
        println!(
            "{sample},{},{aux_primes},{n},{Q1},{Q2},{seed},{order},{schoolbook_ns},{ntt_ns}",
            args.mode.as_str()
        );
    }
    Ok(())
}
