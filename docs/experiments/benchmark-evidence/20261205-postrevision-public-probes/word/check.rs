//! Full-disclosure arithmetic on two pinned public fixtures; this is not a GKR opening protocol.
use devirgo::{
    Field, FieldElement as F, GKRProofBundle,
    fft::{FFTDomain, poly_mul_fft},
    research_fri::{Bindings, CommittedWord, Fp8, Parameters, verify},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{error::Error, fs, path::Path};

type Result<T, E = Box<dyn Error>> = std::result::Result<T, E>;
const RATE_DEN: usize = 16;
const Q: u16 = 147;
const FIXTURES: &str = "output/benchmark-evidence/20261204T173502Z-fgcs-closure/gkr/fips202";

// Reconstruct X*f*W on the small subgroup from the actual RS word, independently
// of the coefficient-side multiplication. R is its unique remainder mod X^n-1.
fn terminal(f: &[F], values: &[F], h: &FFTDomain, r: &[F], claim: F) -> Result<Value> {
    let n = h.size;
    assert_eq!(r.len(), h.log_size);
    let mut samples: Vec<F> = h
        .twiddle_factors
        .iter()
        .zip(values.iter().step_by(RATE_DEN))
        .map(|(&x, &y)| {
            let mut power = x;
            let mut w = F::one();
            for &coord in r {
                w *= coord + (F::one() - coord) * power;
                power *= power;
            }
            x * y * w
        })
        .collect();
    h.ifft_in_place(&mut samples);
    assert_eq!(
        samples[0], claim,
        "subgroup mean differs from archived terminal claim"
    );

    let mut w = vec![F::zero(); n];
    w[0] = F::one();
    for (bit, &coord) in r.iter().enumerate() {
        let len = 1 << bit;
        let (lo, hi) = w[..2 * len].split_at_mut(len);
        for (a, b) in lo.iter_mut().zip(hi) {
            *b = *a * (F::one() - coord);
            *a *= coord;
        }
    }
    let product = poly_mul_fft(f, &w)?;
    // Since deg(X*f*W) < 2n, the high n coefficients are the entire quotient A.
    let quotient = &product[n - 1..];
    for i in 0..=product.len() {
        let lhs = if i == 0 { -claim } else { product[i - 1] };
        let mut rhs = -quotient.get(i).copied().unwrap_or_default();
        if i >= n {
            rhs += quotient[i - n];
        }
        if i > 0 && i < n {
            rhs += samples[i];
        }
        assert_eq!(lhs, rhs, "X*f*W-v = (X^n-1)*A+X*S at coefficient {i}");
    }
    Ok(
        json!({"archived_claim": [claim.real.to_string(), claim.img.to_string()],
        "subgroup_mean_matches": true, "quotient_coefficients_compared": product.len()+1,
        "deg_A_at_most": f.len()-1, "deg_S_at_most": n-2}),
    )
}

fn check(depth: usize, real_wires: usize, statement: &str, coeff_pin: &str) -> Result<Value> {
    let dir = Path::new(FIXTURES).join(format!("r01-d{depth}/depth{depth}-basic"));
    let mut export: Value = serde_json::from_slice(&fs::read(dir.join("layer1_gkr_export.json"))?)?;
    assert_eq!(
        export["fixture"],
        json!({"seed":42,"variant":"basic","depth":depth})
    );
    let f: Vec<F> = serde_json::from_value(export["public_inputs"].take())?;
    assert_eq!(f.len(), real_wires);
    let n = f.len().next_power_of_two();
    let mut id = Sha256::new();
    id.update((n as u64).to_le_bytes());
    for a in f
        .iter()
        .copied()
        .chain(std::iter::repeat_n(F::zero(), n - f.len()))
    {
        assert!(a.real < (1 << 61) - 1 && a.img < (1 << 61) - 1);
        id.update(a.real.to_le_bytes());
        id.update(a.img.to_le_bytes());
    }
    let coeff_digest = id.finalize();
    assert_eq!(
        hex::encode(coeff_digest),
        coeff_pin,
        "public coefficients differ from capture G"
    );
    let h = FFTDomain::new(n.ilog2() as usize)?;
    let m = n * RATE_DEN;
    let big = FFTDomain::new(m.ilog2() as usize)?;
    assert_eq!(big.root_of_unity.pow(RATE_DEN as u64), h.root_of_unity);
    let values = big.fft(&f);
    for j in [0, 1, m / 2 + 3, m - 1] {
        let x = big.twiddle_factors[j];
        assert_eq!(
            values[j],
            f.iter().rev().fold(F::zero(), |acc, &c| acc * x + c),
            "RS ordering at {j}"
        );
    }
    drop(big);
    let octic = values
        .iter()
        .map(|a| Fp8::from_coordinates([a.real, a.img, 0, 0, 0, 0, 0, 0]))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let word = CommittedWord::new(octic)?;
    let root = word.root();
    let stmt = hex::decode(statement)?;
    let ids = Bindings::from_canonical(
        b"postrevision/public-coefficient-word/v1",
        &stmt,
        &coeff_digest,
    );
    let params = Parameters::new(m.ilog2() as u8, Q)?;
    let proof = word.prove(&ids, params)?;
    let checked = verify(&ids, params, &root, &proof)?;
    assert_eq!(checked.checked_queries(), usize::from(Q));
    assert_eq!(checked.authenticated_paths(), usize::from(Q) * h.log_size);
    drop(word);

    // The word precedes ONLY this offline comparison, not the archived GKR challenges.
    let bundle: GKRProofBundle = serde_json::from_slice(&fs::read(dir.join("proof.bundle.json"))?)?;
    assert_eq!(bundle.statement_hash.as_slice(), stmt);
    assert_eq!(bundle.transcript_domain, b"gkr_proof");
    let last = bundle
        .proof
        .layer_proofs
        .last()
        .ok_or("missing terminal layer")?;
    let u = terminal(&f, &values, &h, &last.phase1_proof.final_point, last.v_u)?;
    let v = terminal(&f, &values, &h, &last.phase2_proof.final_point, last.v_v)?;
    assert_ne!(
        last.v_u, last.v_v,
        "the two archived scalar labels must be distinguishable here"
    );
    Ok(
        json!({"depth":depth, "real_wires":f.len(), "coefficient_slots":n, "rs_points":m,
        "degree_bound_exclusive":n, "root_shake256_64":hex::encode(root), "statement_hash":statement,
        "padded_coefficients_sha256":coeff_pin, "plain_fri_queries_checked":checked.checked_queries(),
        "plain_fri_paths_checked":checked.authenticated_paths(), "plain_fri_bytes":proof.len(),
        "plain_fri_sha256":hex::encode(Sha256::digest(&proof)), "u":u, "v":v}),
    )
}

fn main() -> Result<()> {
    let rows = [
        check(
            6,
            11705,
            "82b081f08b69dad67159eab8775bbee9051af81dca11f6e1393012a6bdd23017",
            "4b817980254ff98adb6a328bc1c38f70ab79c064167cb1cbc02546ea2605ea92",
        )?,
        check(
            8,
            13881,
            "d52c7719647282ad2ec5efcfaec305dd511a2320d9628628fb1e1aa78f38a0d6",
            "f3de61b3913266629f603855f189c0d81957ab22d11d4749a949f479a4753dc0",
        )?,
    ];
    assert_ne!(rows[0]["root_shake256_64"], rows[1]["root_shake256_64"]);
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"kind":"full_disclosure_component_replay",
        "root_in_archived_gkr_transcript":false, "committed_gkr_opening_protocol_verified":false,
        "deep_or_extractor_tested":false, "fixtures":rows}))?
    );
    Ok(())
}
