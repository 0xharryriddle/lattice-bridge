use super::*;
use crate::constants::MERSENNE_61_PRIME as P;
use std::fmt::Write;

fn bindings() -> Bindings {
    Bindings {
        relation: [1; 64],
        statement: [2; 64],
        public_inputs: [3; 64],
    }
}

fn fixture(params: Parameters) -> CommittedWord {
    let c = Fp8::from_coordinates([1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    // Leading term c*x^7: all three binary folds matter on the 128-point domain.
    let values = params
        .domain_points()
        .map(|x| {
            let x2 = x * x;
            c * x2 * x2 * x2 * x + x2 + Fp8::from(11)
        })
        .collect();
    CommittedWord::new(values).unwrap()
}

#[test]
fn sequential_wire_vector() {
    // Independent hashlib.shake_256 / int.from_bytes(..., 'big') % p vectors.
    let mut t = Transcript::new(&bindings());
    t.absorb(b"fixture/root", 0, b"first\0root").unwrap();
    assert_eq!(
        t.field_challenge(b"alpha", 0).unwrap().coordinates(),
        [
            2093861168752816021, 737462594297976514, 1074303375655472445,
            2061034390907814730, 1372584757956083534, 1659012245395157097,
            2233685061124732265, 1264429278391856645,
        ]
    );
    t.absorb(b"fixture/message", 1, b"after\xffchallenge").unwrap();
    assert_eq!(
        t.query_positions(b"query", 1, Parameters::new(5, 7).unwrap())
            .unwrap(),
        [26, 5, 29, 12, 9, 8, 0]
    );
    assert_eq!(t.absorb(b"", 0, b"reserved"), Err(Error::EmptyRole));
}

#[test]
fn octic_basis_and_canonical_coordinates() {
    let a = Fp8::from_coordinates([1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    let b = Fp8::from_coordinates([8, 7, 6, 5, 4, 3, 2, 1]).unwrap();
    // Schoolbook product over Z[i], reduce w^4 = 4+i, then reduce mod p.
    assert_eq!((a * b).coordinates(), [P - 115, 561, P - 46, 358, P - 5, 231, 0, 204]);
    let mut wire = a.to_bytes();
    assert_eq!(wire[7], 1);
    assert_eq!(wire[63], 8);
    assert_eq!(Fp8::from_bytes(&wire).unwrap(), a);
    wire[56..].copy_from_slice(&P.to_be_bytes());
    assert_eq!(Fp8::from_bytes(&wire), Err(Error::Coordinate));
    assert_eq!(FieldElement::new(17).pow((P - 1) / 2), FieldElement::new(P - 1));
    for k in [5, 7, 26] {
        let omega = FieldElement::get_root_of_unity(k);
        assert_eq!(omega.pow(1 << (k - 1)), FieldElement::new(P - 1));
        assert_eq!(omega.pow(1 << k), FieldElement::one());
    }
}

#[test]
fn merkle_full_digest_vectors() {
    fn hex(bytes: &Digest) -> String {
        let mut text = String::with_capacity(128);
        for b in bytes {
            write!(&mut text, "{b:02x}").unwrap();
        }
        text
    }
    let lo = Fp8::from_coordinates([0, 1, 2, 3, 4, 5, 6, 7]).unwrap().to_bytes();
    let hi = Fp8::from_coordinates([8, 9, 10, 11, 12, 13, 14, 15]).unwrap().to_bytes();
    let left = merkle::leaf(3, 0, &lo, &hi);
    let right = merkle::leaf(3, 1, &hi, &lo);
    assert_eq!(hex(&left), "850cd24e6e6a4c96ccf26202ec3233994e19f294b246e83aca7b7b1dcbdb5fc43c743c4883e7ab8884ff2affbf85bad08b91da0bf69c56674c0fd9984c818061");
    assert_eq!(hex(&merkle::node(3, 1, &left, &right)), "06f06fa25917901ca3f4cb4f52ba2e730d8ece94c1c8c39b6f4fb5402d571134088537a393c1f72b94c028d70fab572b246a29fceb0f4cc2df10ba17d4ff8b53");
}

#[test]
fn byte_verifier_requires_every_opening() {
    let params = Parameters::new(7, 9).unwrap();
    let ids = bindings();
    let word = fixture(params);
    let root = word.root();
    let mut proof = word.prove(&ids, params).unwrap();
    let verified = verify(&ids, params, &root, &proof).unwrap();
    assert_eq!(verified.checked_queries(), 9);
    assert_eq!(verified.authenticated_paths(), 27);

    let mut other_ids = ids.clone();
    std::mem::swap(&mut other_ids.statement, &mut other_ids.public_inputs);
    assert_eq!(verify(&other_ids, params, &root, &proof), Err(Error::Header));
    let mut other_root = root;
    other_root[63] ^= 1;
    assert_eq!(verify(&ids, params, &other_root, &proof), Err(Error::InputRoot));

    let q0 = HEADER_LEN + 3 * (64 + 64) + 64;
    let q1 = q0 + params.query_bytes();
    // A changed upper-half sibling in the *last* round of the last query must reject.
    let last = proof.len() - 1;
    for (offset, error) in [
        (HEADER_LEN + 64 + 63, Error::Challenge),
        (q0 + 7, Error::Position),
        (q1 + 8 + 63, Error::MerklePath),
        (last, Error::MerklePath),
    ] {
        proof[offset] ^= 1;
        assert_eq!(verify(&ids, params, &root, &proof), Err(error));
        proof[offset] ^= 1;
    }
    assert_eq!(verify(&ids, params, &root, &proof[..last]), Err(Error::Shape));
    proof.push(0);
    assert_eq!(verify(&ids, params, &root, &proof), Err(Error::Shape));
}

#[test]
fn folds_reach_the_claimed_constant() {
    let params = Parameters::new(7, 3).unwrap();
    let ids = bindings();
    let word = fixture(params);
    let root = word.root();
    let proof = word.prove(&ids, params).unwrap();
    let mut t = start(&ids, params);
    let mut rest = &proof[HEADER_LEN..];
    let (mut rounds, constant) = read_commitments(&mut rest, params, &root, &mut t).unwrap();
    let pos = u64::from_be_bytes(*take(&mut rest).unwrap()) as usize;
    let opening = rest;
    // Hold the authenticated openings and positions fixed when isolating the algebra.
    assert_eq!(verify_query(&mut rest, pos, &rounds, constant + Fp8::from(1)), Err(Error::FinalDegree));
    rounds[0].beta = rounds[0].beta + Fp8::from(1);
    assert_eq!(verify_query(&mut &opening[..], pos, &rounds, constant), Err(Error::Fold));

    // x^8 exceeds degree < 8; after three honest folds it is X, not constant.
    let high_degree = params.domain_points().map(|x| {
        let x2 = x * x;
        let x4 = x2 * x2;
        x4 * x4
    }).collect();
    assert_eq!(CommittedWord::new(high_degree).unwrap().prove(&ids, params), Err(Error::FinalDegree));
}

#[test]
fn shapes_are_verifier_policy_not_proof_metadata() {
    for (k, q) in [(4, 1), (27, 1), (8, 0), (8, 257)] {
        assert_eq!(Parameters::new(k, q), Err(Error::Parameters));
    }
    let params = Parameters::new(7, 2).unwrap();
    let word = fixture(params);
    let mut proof = word.prove(&bindings(), params).unwrap();
    // Same length, changed declared Q; do not use it to drive the verifier.
    proof[HEADER_LEN - 1] = 1;
    assert_eq!(verify(&bindings(), params, &word.root(), &proof), Err(Error::Header));
    proof[HEADER_LEN - 1] = 2;
    let first_coordinate = HEADER_LEN + params.rounds() * 128 + 64 + 8;
    proof[first_coordinate..first_coordinate + 8].copy_from_slice(&P.to_be_bytes());
    assert_eq!(verify(&bindings(), params, &word.root(), &proof), Err(Error::Coordinate));
}

#[test]
fn fold_matches_polynomial_parity() {
    // f(X)=3+u*X+5*X^2+v*X^3. Its folded value at x^2 is
    // (3+5*x^2) + beta*(u+v*x^2), independently of evaluation folding.
    let u = Fp8::from_coordinates([2, 5, 0, 3, 4, 0, 7, 8]).unwrap();
    let v = Fp8::from_coordinates([1, 0, 0, 1, 0, 0, 0, 3]).unwrap();
    let beta = Fp8::from_coordinates([8, 7, 6, 5, 4, 3, 2, 1]).unwrap();
    let point = FieldElement::new_ext(4, 9);
    let x = Fp8::embed(point);
    let f = |z: Fp8| ((v * z + Fp8::from(5)) * z + u) * z + Fp8::from(3);
    let y = x * x;
    let want = Fp8::from(3) + Fp8::from(5) * y + beta * (u + v * y);
    assert_eq!(fold(f(x), f(Fp8::default() - x), beta, point.inv().unwrap()), want);
}

#[test]
fn repeated_positions_still_require_all_query_paths() {
    // 33 draws in a 32-point domain force a repeat. Each has its own wire opening.
    let params = Parameters::new(5, 33).unwrap();
    let word = CommittedWord::new(params.domain_points().collect()).unwrap();
    let root = word.root();
    let mut proof = word.prove(&bindings(), params).unwrap();
    let checked = verify(&bindings(), params, &root, &proof).unwrap();
    assert_eq!(checked.checked_queries(), 33);
    assert_eq!(checked.authenticated_paths(), 33);
    proof.truncate(proof.len() - params.query_bytes());
    assert_eq!(verify(&bindings(), params, &root, &proof), Err(Error::Shape));
}
