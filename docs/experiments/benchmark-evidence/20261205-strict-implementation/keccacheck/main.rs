mod challenge;

use ark_bn254::Fr;
use ark_ff::{BigInt, BigInteger, PrimeField};
use gkr::keccacheck_og::{prover::prove, verifier::verify};
use std::{env, fs, path::Path, time::Instant};

const RATE: usize = 136;
const LANES: usize = 25;
type State = [u64; LANES];

struct Case<'a> {
    name: &'a str,
    prover_data: Vec<u64>,
    input: Vec<u64>,
    output: Vec<u64>,
}

fn state_hex(state: &State) -> String {
    hex::encode(state.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>())
}

fn fixtures(print_states: bool) -> Vec<Case<'static>> {
    include_str!("fixtures.tsv").lines().map(|line| {
        let fields: Vec<_> = line.split('\t').collect();
        let [name, message_hex, digest_hex] = fields.as_slice() else { panic!("bad fixture row"); };
        let message = hex::decode(message_hex).expect("invalid public fixture hex");
        // Legacy Keccak-256, NOT SHA3-256: always absorb a suffix block, even at a rate boundary.
        let blocks = message.len() / RATE + 1;
        assert!(blocks.is_power_of_two(), "OG batching may not insert dummy permutations");
        let mut padded = vec![0; blocks * RATE];
        padded[..message.len()].copy_from_slice(&message);
        padded[message.len()] = 0x01;
        padded[blocks * RATE - 1] |= 0x80;
        let mut state: State = [0; LANES];
        let mut prover_data = Vec::with_capacity(blocks * LANES);
        let mut input = vec![0; blocks * LANES];
        let mut output = vec![0; blocks * LANES];
        for (block, bytes) in padded.chunks_exact(RATE).enumerate() {
            for (lane, word) in bytes.chunks_exact(8).enumerate() {
                state[lane] ^= u64::from_le_bytes(word.try_into().unwrap());
            }
            let before = state;
            prover_data.extend_from_slice(&before);
            // Reference crate; OG uses its own 24-round implementation, not this routine.
            keccak::f1600(&mut state);
            for lane in 0..LANES {
                input[lane * blocks + block] = before[lane];
                output[lane * blocks + block] = state[lane];
            }
            if print_states {
                println!("{name}\t{}\t{block}\t{}\t{}\t{}\t{digest_hex}", message.len(), hex::encode(bytes), state_hex(&before), state_hex(&state));
            }
        }
        assert_eq!(&state_hex(&state)[..64], *digest_hex, "reference does not reproduce frozen digest for {name}");
        Case { name, prover_data, input, output }
    }).collect()
}

fn wire(proof: &[Fr]) -> Vec<u8> {
    // Byte-for-byte upstream non-WHIR Rust FFI encoding of all transcript elements.
    proof.iter().flat_map(|el| el.into_bigint().to_bytes_le()).collect()
}

fn decode(bytes: &[u8], k: usize) -> Vec<Fr> {
    // OG consumes 15 + 2k initial elements; each of 24 rounds reads 122 values
    // and sumcheck coefficients of degrees 3,4,2,3,3,6,2 per variable.
    let elements = 15 + 2 * k + 24 * (23 * (6 + k) + 122);
    assert_eq!(bytes.len(), 32 * elements, "wrong transcript length for the public shape");
    bytes.chunks_exact(32).map(|chunk| {
        let limbs = std::array::from_fn(|i| u64::from_le_bytes(chunk[8*i..8*i+8].try_into().unwrap()));
        Fr::from_bigint(BigInt(limbs)).expect("noncanonical BN254 scalar")
    }).collect()
}

fn pair(case: &Case<'_>, phase: &str, round: usize, position: usize, out: &Path) {
    let blocks = case.prover_data.len() / LANES;
    let k = blocks.ilog2() as usize;
    let prover_r = challenge::generate_r(&case.prover_data, k);
    let verifier_r = challenge::generate_r(&case.prover_data, k);
    let start = Instant::now();
    let (proof, returned_in, returned_out) = prove(&case.prover_data, prover_r);
    let prove_ns = start.elapsed().as_nanos();
    assert_eq!(returned_in, case.input, "prover changed the public input");
    assert_eq!(returned_out, case.output, "prover disagrees with independent Keccak-f state");
    let data = wire(&proof);
    let decoded = decode(&data, k);
    assert_eq!(proof, decoded, "canonical transcript round trip");
    let start = Instant::now();
    verify(k + 6, &case.output, &case.input, &decoded, verifier_r);
    let verify_ns = start.elapsed().as_nanos();
    let path = out.join(format!("{}.og", case.name));
    if phase == "warmup" {
        fs::write(path, &data).expect("save actual transcript");
    } else {
        assert_eq!(fs::read(path).expect("read warm transcript"), data, "fixed-fixture transcript changed");
    }
    println!("{phase},{round},{position},{},{blocks},{},{},{prove_ns},{verify_ns},accepted", case.name, proof.len(), data.len());
}

fn main() {
    let mode = env::args().nth(1).expect("use states, measure or replay");
    if mode == "states" {
        println!("case\tmessage_bytes\tblock_zero_based\tpadded_rate_block_hex\tinput_25le_hex\toutput_25le_hex\tfinal_digest_hex");
        let _ = fixtures(true);
        return;
    }
    let out_dir = env::args().nth(2).expect("pass transcript directory");
    let out = Path::new(&out_dir);
    let cases = fixtures(false);
    assert_eq!(cases.len(), 3, "expected the three frozen public messages");
    match mode.as_str() {
        "measure" => {
            println!("phase,round,position,case,permutations,field_elements,proof_bytes,prove_ns,verify_ns,verdict");
            // One untimed-for-summary warmup per case, then six order-balanced rounds.
            for (i, c) in cases.iter().enumerate() { pair(c, "warmup", 1, i + 1, out); }
            for (i, order) in [[0,1,2],[2,1,0],[1,2,0],[0,2,1],[2,0,1],[1,0,2]].iter().enumerate() {
                for (j, &k) in order.iter().enumerate() { pair(&cases[k], "measured", i + 1, j + 1, out); }
            }
        }
        "replay" => for c in cases {
            let k = (c.prover_data.len() / LANES).ilog2() as usize;
            let bytes = fs::read(out.join(format!("{}.og", c.name))).expect("read public transcript");
            let words = decode(&bytes, k);
            assert_eq!(wire(&words), bytes, "wire is not canonical");
            verify(6 + k, &c.output, &c.input, &words, challenge::generate_r(&c.prover_data, k));
            println!("{}\t{}\taccepted", c.name, bytes.len());
        },
        _ => panic!("unknown mode: {mode}"),
    }
}
