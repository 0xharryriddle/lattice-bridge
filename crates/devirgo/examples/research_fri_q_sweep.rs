//! Offline plain univariate FRI only; no GKR, DEEP, gateway, or P128 timing.
//! `cargo run -p devirgo --release --example research_fri_q_sweep -- [samples]`
//! Emits one raw CSV observation per successful verification. Proof generation
//! and input commitment construction are outside the timer; the input root is
//! fixed across Q. This 512-point fixture is not either bridge benchmark.
//! One untimed verification per proof precedes timed blocks. Five rotations
//! followed by five reverse rotations balance Q across positions in ten blocks.

use devirgo::research_fri::{verify, Bindings, CommittedWord, Fp8, Parameters};
use sha3::{Digest, Sha3_256};
use std::{env, error::Error, fmt::Write, time::Instant};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let samples = args.next().map(|s| s.parse::<usize>()).transpose()?.unwrap_or(1);
    if args.next().is_some() || !(1..=100).contains(&samples) {
        return Err("usage: research_fri_q_sweep [samples: 1..100]".into());
    }

    const K: u8 = 9;
    let fixture = "512pt-c*x^31+x^4+11-v1";
    let ids = Bindings::from_canonical(b"univariate RS proximity", fixture.as_bytes(), b"natural subgroup order");
    let c = Fp8::from_coordinates([1, 2, 3, 4, 5, 6, 7, 8])?;
    let values = Parameters::new(K, 1)?.domain_points().map(|x| {
        let x2 = x * x;
        let x4 = x2 * x2;
        let x8 = x4 * x4;
        let x16 = x8 * x8;
        c * x16 * x8 * x4 * x2 * x + x4 + Fp8::from(11)
    }).collect();
    let word = CommittedWord::new(values)?;
    let root = word.root();
    let mut root_hex = String::with_capacity(128);
    for b in root {
        write!(&mut root_hex, "{b:02x}")?;
    }

    let mut cases = Vec::with_capacity(5);
    for q in [24, 96, 128, 147, 160] {
        let params = Parameters::new(K, q)?;
        let proof = word.prove(&ids, params)?;
        verify(&ids, params, &root, &proof)?;
        let digest = format!("{:x}", Sha3_256::digest(&proof));
        cases.push((q, params, proof, digest));
    }

    println!("component,fixture,input_root_hex,log_domain,degree_bound_exclusive,configured_queries,sample,checked_queries,authenticated_paths,encoded_bytes,verify_ns,proof_sha3_256");
    let n = cases.len();
    for block in 0..samples {
        for position in 0..n {
            let offset = if (block / n) % 2 == 0 { position } else { n - position };
            let (q, params, proof, digest) = &cases[(block + offset) % n];
            let sample = block + 1;
            let start = Instant::now();
            let checked = verify(&ids, *params, &root, proof)?;
            let ns = start.elapsed().as_nanos();
            println!(
                "plain-univariate-binary-fri,{fixture},{root_hex},{K},32,{q},{sample},{},{},{},{ns},{digest}",
                checked.checked_queries(), checked.authenticated_paths(), proof.len()
            );
        }
    }
    Ok(())
}
