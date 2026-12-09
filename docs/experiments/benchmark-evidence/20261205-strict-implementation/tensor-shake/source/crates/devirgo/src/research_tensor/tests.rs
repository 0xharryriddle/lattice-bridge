use super::*;
use crate::polynomial::MultilinearPoly;
use sha3::digest::{ExtendableOutput, Update};

// Public vector independently computed with integer arithmetic modulo p, Horner
// evaluation at every natural-order RS point, and Python hashlib.shake_256.
const WIRES: [F; 5] = [
    F::new_ext(1, 2), F::new_ext(3, 5), F::new_ext(7, 11),
    F::new_ext(13, 17), F::new_ext(19, 23),
];
const U: [F; 3] = [F::new_ext(2, 1), F::new_ext(3, 1), F::new_ext(5, 2)];
const V: [F; 3] = [F::new(7), F::new_ext(11, 1), F::new_ext(13, 3)];
const CLAIMS: [F; 2] = [F::new_ext(P - 318, P - 44), F::new_ext(5397, 16707)];
const PUBLIC: [(usize, F); 1] = [(1, WIRES[1])];
const ID: [u8; 32] = [0x42; 32];
const ROOT: [u8; 64] = [
    240, 218, 176, 81, 171, 107, 49, 61, 100, 137, 174, 81, 49, 7, 2, 33,
    88, 243, 157, 115, 104, 15, 139, 70, 232, 63, 72, 135, 139, 154, 195, 19,
    44, 255, 80, 183, 0, 223, 228, 52, 145, 214, 92, 76, 162, 142, 55, 204,
    59, 26, 24, 37, 93, 164, 157, 191, 156, 167, 42, 39, 23, 153, 223, 47,
];

fn known_opening() -> Vec<u8> {
    let commitment = TensorCommitment::new(&WIRES, 3, &PUBLIC).unwrap();
    assert_eq!(commitment.root(), ROOT);
    commitment.open(&ID, [&U, &V], CLAIMS).unwrap()
}

fn verify_known(opening: &[u8]) -> Result<TensorOpeningStats> {
    verify_opening(&ROOT, 3, WIRES.len(), &PUBLIC, &ID, [&U, &V], CLAIMS, opening)
}

#[test]
fn original_bytes_match_independent_rs_merkle_and_transcript_vector() {
    let bytes = known_opening();
    let verified = verify_known(&bytes).unwrap();
    assert_eq!((verified.public_rows, verified.query_count, verified.opening_bytes), (2, 334, 98203));
    let mut digest = [0; 32];
    let mut hash = sha3::Shake256::default();
    hash.update(&bytes);
    hash.finalize_xof_into(&mut digest);
    assert_eq!(digest, [
        7, 233, 176, 92, 117, 244, 95, 208, 87, 24, 186, 11, 249, 151, 170, 45,
        191, 252, 221, 135, 51, 220, 113, 237, 96, 200, 210, 121, 61, 186, 142, 175,
    ]);
}

#[test]
fn direct_gkr_order_mle_matches_both_openings_with_undisclosed_rows() {
    for (bits, len, disclosed) in [(0usize, 1, 0), (4, 16, 1), (5, 21, 3), (5, 8, 4)] {
        let wires: Vec<_> = (0..len as u64).map(|i| F::new_ext(i * i + 13, P - 17*i - 1)).collect();
        let public = if bits == 0 { vec![] } else { vec![(1, wires[1]), (3, wires[3])] };
        let commitment = TensorCommitment::new(&wires, bits, &public).unwrap();
        let u: Vec<_> = (0..bits as u64).map(|i| F::new_ext(i + 2, i + 7)).collect();
        let v: Vec<_> = (0..bits as u64).map(|i| F::new_ext(i + 5, i + 4)).collect();
        let mut padded = wires;
        padded.resize(1 << bits, F::zero());
        let explicit = MultilinearPoly::new(bits, padded);
        let claims = [explicit.eval(&u), explicit.eval(&v)];
        if bits != 0 { assert_ne!(claims[0], claims[1]); }
        let opening = commitment.open(&ID, [&u, &v], claims).unwrap();
        let checked = verify_opening(&commitment.root(), bits, len, &public, &ID, [&u, &v], claims, &opening).unwrap();
        assert_eq!(checked.public_rows, disclosed);
    }
}

#[test]
fn policy_and_field_aliases_fail_before_field_arithmetic() {
    let bad = F { real: 0, img: P };
    for public in [&[(1, WIRES[1]), (1, WIRES[1])][..], &[(2, WIRES[2]), (1, WIRES[1])],
                   &[(5, F::zero())], &[(1, WIRES[0])], &[(1, bad)]] {
        assert!(TensorCommitment::new(&WIRES, 3, public).is_err());
    }
    assert!(TensorCommitment::new(&[], 0, &[]).is_err());
    assert!(TensorCommitment::new(&WIRES, 2, &[]).is_err());
    assert!(TensorCommitment::new(&WIRES, usize::MAX, &[]).is_err());
    assert!(TensorCommitment::new(&[bad], 0, &[]).is_err());
    let c = TensorCommitment::new(&WIRES, 3, &PUBLIC).unwrap();
    assert!(c.open(&ID, [&U[..2], &V], CLAIMS).is_err());
    assert!(c.open(&ID, [&[bad; 3], &V], CLAIMS).is_err());
    assert!(c.open(&ID, [&U, &V], [bad, CLAIMS[1]]).is_err());
    assert!(c.open(&ID, [&U, &V], [CLAIMS[0], CLAIMS[1] + F::one()]).is_err());
}

#[test]
fn verifier_requires_pinned_policy_statement_points_and_both_claims() {
    let bytes = known_opening();
    let check = |root, len, public: &[(usize, F)], id, points: [&[F]; 2], claims| {
        verify_opening(root, 3, len, public, id, points, claims, &bytes)
    };
    assert!(check(&ROOT, 6, &PUBLIC, &ID, [&U, &V], CLAIMS).is_err());
    assert!(check(&ROOT, 5, &[(1, WIRES[2])], &ID, [&U, &V], CLAIMS).is_err());
    assert!(check(&ROOT, 5, &[(0, WIRES[0])], &ID, [&U, &V], CLAIMS).is_err());
    assert!(check(&ROOT, 5, &PUBLIC, &[0x43; 32], [&U, &V], CLAIMS).is_err());
    assert!(check(&ROOT, 5, &PUBLIC, &ID, [&V, &U], [CLAIMS[1], CLAIMS[0]]).is_err());
    assert!(check(&ROOT, 5, &PUBLIC, &ID, [&U, &V], [CLAIMS[0] + F::one(), CLAIMS[1]]).is_err());
    assert!(check(&ROOT, 5, &PUBLIC, &ID, [&U, &V], [CLAIMS[0], CLAIMS[1] + F::one()]).is_err());
    let mut other_root = ROOT;
    other_root[63] ^= 1;
    assert!(check(&other_root, 5, &PUBLIC, &ID, [&U, &V], CLAIMS).is_err());
}

#[test]
fn verifier_checks_original_roles_padding_coordinates_paths_and_eof() {
    let mut bytes = known_opening();
    // Fixed known vector: header, 3 combined rows, 2 disclosed rows, then 334 columns.
    let first_public = 8 + 3 * (1 + 4*16);
    let last_public = first_public + 5 + 4*16;
    let first_column = last_public + 5 + 4*16;
    for (pos, value, expected_error) in [
        (8, b'U', "tensor frame"),
        (first_public + 4, 1, "tensor frame"),
        (last_public + 5 + 16 + 7, 1, "tensor padding"),
    ] {
        let saved = bytes[pos];
        bytes[pos] = value;
        assert!(matches!(verify_known(&bytes), Err(DeVirgoError::VerificationError(e)) if e == expected_error));
        bytes[pos] = saved;
    }
    let saved: [u8; 8] = bytes[9..17].try_into().unwrap();
    bytes[9..17].copy_from_slice(&P.to_be_bytes());
    assert!(matches!(verify_known(&bytes), Err(DeVirgoError::VerificationError(e)) if e == "tensor field encoding"));
    bytes[9..17].copy_from_slice(&saved);
    for offset in [first_column, first_column + 4, first_column + 5 + 7, bytes.len() - 1] {
        bytes[offset] ^= 1;
        assert!(verify_known(&bytes).is_err());
        bytes[offset] ^= 1;
    }
    assert!(verify_known(&bytes[..bytes.len() - 1]).is_err());
    bytes.push(0);
    assert!(verify_known(&bytes).is_err());
}

#[test]
fn original_size_preflight_accounts_for_padding_and_wholly_public_tables() {
    assert_eq!(expected_opening_bytes(3, WIRES.len(), &PUBLIC).unwrap(), 98203);
    // One actual wire forces disclosure of every row at this padded shape.
    assert_eq!(expected_opening_bytes(MAX_LOG_N, 1, &[]).unwrap(), MAX_OPENING_BYTES);
    assert_eq!(MAX_OPENING_BYTES, 2_645_649);
    assert!(expected_opening_bytes(3, 5, &[(5, F::zero())]).is_err());
}

#[test]
fn every_combination_and_disclosed_row_must_agree_on_the_same_column() {
    let column = [F::new(2), F::new(3)];
    let weights = [vec![F::new(4), F::new(5)], vec![F::new(P - 1), F::new(2)], vec![F::new(P - 3), F::new(4)]];
    let mut encoded: Vec<_> = [23, 4, 6, 2, 3].into_iter().map(|v| vec![F::zero(), F::new(v)]).collect();
    check_column(1, &column, &weights, &encoded, &[0, 1]).unwrap();
    for i in 0..encoded.len() {
        encoded[i][1] += F::one();
        assert!(check_column(1, &column, &weights, &encoded, &[0, 1]).is_err());
        encoded[i][1] -= F::one();
    }
}

#[test]
fn shared_draw_count_is_minimal_for_the_nominal_miss_bound_only() {
    let miss = 13.0f64 / 16.0;
    let target = 2.0f64.powi(-100);
    assert!(miss.powi(QUERY_COUNT as i32) <= target);
    assert!(miss.powi(QUERY_COUNT as i32 - 1) > target);
}
