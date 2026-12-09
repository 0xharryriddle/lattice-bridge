//! Paired, single-threaded timing of complete canonical polynomial products.
//! Includes validation, allocation, and (for CRT-NTT) twist tables, transforms
//! and Garner reconstruction. Input generation, equality checks and CSV output
//! are outside both timers. No proof-system operations are timed.

use std::{hint::black_box, num::NonZeroU32, time::Instant};

use clap::Parser;
use folding::crt_ntt::{mul_crt_ntt, mul_schoolbook, RingError, MAX_DEGREE, MODULUS, Q1, Q2};
use rand::{rngs::StdRng, Rng, SeedableRng};

#[derive(Parser)]
#[command(about = "Compare schoolbook and CRT-NTT in the same negacyclic product ring")]
struct Args {
    #[arg(long, default_value_t = MAX_DEGREE)]
    degree: usize,
    #[arg(long, default_value = "10")]
    samples: NonZeroU32,
    #[arg(long, default_value_t = 20261204)]
    seed: u64,
}

type Kernel = fn(&[u128], &[u128]) -> Result<Vec<u128>, RingError>;

fn timed(kernel: Kernel, a: &[u128], b: &[u128]) -> Result<(Vec<u128>, u128), RingError> {
    let start = Instant::now();
    let product = black_box(kernel(black_box(a), black_box(b))?);
    Ok((product, start.elapsed().as_nanos()))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let n = args.degree;
    if !n.is_power_of_two() || n > MAX_DEGREE {
        return Err(RingError::UnsupportedDegree(n).into());
    }
    println!("sample,degree,q1,q2,input_seed,first,schoolbook_ns,crt_ntt_ns");
    for sample in 0..args.samples.get() {
        let seed = args.seed.wrapping_add(u64::from(sample));
        let mut rng = StdRng::seed_from_u64(seed);
        let mut operand = || (0..n).map(|_| rng.gen_range(0..MODULUS)).collect::<Vec<_>>();
        let a = operand();
        let b = operand();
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
        println!("{sample},{n},{Q1},{Q2},{seed},{order},{schoolbook_ns},{ntt_ns}");
    }
    Ok(())
}
