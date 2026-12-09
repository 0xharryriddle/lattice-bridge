//! Standalone capture against existing release rlibs; no proof or cost model is called.
use devirgo::{FieldElement, Gate, GateType, LayeredCircuit};
use evm_relation::{
    BridgeFixture, BridgeWitness,
    keccak::{KECCAK_OUTPUT_BITS, KECCAK_RATE, STATE_SIZE, bits::decompose_bytes, keccak256_circuit, pad_message},
};
use sha3::{Digest, Keccak256};
use std::{hint::black_box, time::Instant};

struct Input {
    name: &'static str,
    bytes: Vec<u8>,
    raw: Vec<FieldElement>,
    public: Vec<FieldElement>,
    expected: [u8; 32],
}

impl Input {
    fn new(name: &'static str, bytes: Vec<u8>) -> Self {
        let raw = decompose_bytes(&bytes);
        let public = pad_message(&raw);
        let expected = Keccak256::digest(&bytes).into();
        Self { name, bytes, raw, public, expected }
    }
}

fn inputs() -> [Input; 3] {
    let fixture = BridgeFixture { variant: "basic".into(), depth: 6, seed: 42 };
    let BridgeWitness::Composite { keccak, mpt, .. } = fixture.basic_witness().expect("valid public fixture") else {
        panic!("expected a composite basic fixture");
    };
    let account = Input::new("basic-d6-s42-account", mpt.value);
    assert_eq!(account.raw, keccak.message_bits);
    assert_eq!(decompose_bytes(&account.expected), keccak.hash_bits);

    // Legacy Keccak XKCP ShortMsgKAT cases also pinned in evm-relation/tests/keccak_tests.rs.
    let exact = Input::new("xkcp-1088", hex::decode(concat!(
        "b32d95b0b9aad2a8816de6d06d1f86008505bd8c14124f6e9a163b5a2ade55f8",
        "35d0ec3880ef50700d3b25e42cc0af050ccd1be5e555b23087e04d7bf9813622",
        "780c7313a1954f8740b6ee2d3f71f768dd417f520482bd3a08d4f222b4ee9dbd",
        "015447b33507dd50f3ab4247c5de9a8abd62a8decea01e3b87c8b927f5b08beb",
        "37674c6f8e380c04"
    )).expect("XKCP 1088-bit bytes"));
    let tail = Input::new("xkcp-1096", hex::decode(concat!(
        "04410e31082a47584b406f051398a6abe74e4da59bb6f85e6b49e8a1f7f2ca00",
        "dfba5462c2cd2bfde8b64fb21d70c083f11318b56a52d03b81cac5eec29eb31b",
        "d0078b6156786da3d6d8c33098c5c47bb67ac64db14165af65b44544d806dde5",
        "f487d5373c7f9792c299e9686b7e5821e7c8e2458315b996b5677d926dac57b3",
        "f22da873c601016a0d"
    )).expect("XKCP 1096-bit bytes"));
    assert_eq!(exact.bytes.len(), KECCAK_RATE / 8);
    assert_eq!(tail.bytes.len(), KECCAK_RATE / 8 + 1);
    assert_eq!(hex::encode(exact.expected), "e717a7769448abbe5fef8187954a88ac56ded1d22e63940ab80d029585a21921");
    assert_eq!(hex::encode(tail.expected), "a95d50b50b4545f0947441df74a1e9d74622eb3baa49c1bbfc3a0cce6619c1aa");
    [account, exact, tail]
}

// Recognize the emitted rate/capacity wiring (keccak/circuit.rs), not a length estimate.
fn is_absorb(gates: &[Gate]) -> bool {
    use GateType::{Minus, Relay, Xor};
    let Some(state) = gates.get(..STATE_SIZE) else { return false };
    let (rate, capacity) = state.split_at(KECCAK_RATE);
    match (rate[0].gate_type, capacity[0].gate_type) {
        (Relay, Minus) => rate.iter().enumerate().all(|(i, g)| g.gate_type == Relay && g.u == i)
            && capacity.iter().all(|g| g.gate_type == Minus && (g.u, g.v) == (0, 0)),
        (Xor, Relay) => rate.iter().enumerate().all(|(i, g)| g.gate_type == Xor && (g.u, g.v) == (i, STATE_SIZE + i))
            && capacity.iter().enumerate().all(|(i, g)| g.gate_type == Relay && g.u == KECCAK_RATE + i),
        _ => false,
    }
}

fn census(circuit: &LayeredCircuit) -> (usize, usize, [usize; 6]) {
    let (mut permutations, mut rounds_in_block, mut chi_layers) = (0, 0, 0);
    let mut counts = [0; 6];
    for layer in &circuit.layers {
        if is_absorb(&layer.gates) {
            if permutations > 0 { assert_eq!(rounds_in_block, 24, "incomplete Keccak-f block"); }
            permutations += 1;
            rounds_in_block = 0;
        }
        let before = counts[4];
        for g in &layer.gates {
            counts[match g.gate_type {
                GateType::Input => 0,
                GateType::Relay => 1,
                GateType::Minus => 2,
                GateType::Xor => 3,
                GateType::Naab => 4,
                GateType::Not => 5,
                other => panic!("unexpected gate in the native bitsliced layout: {other:?}"),
            }] += 1;
        }
        // The current add_round emits exactly one Chi layer containing Naab gates.
        if counts[4] != before {
            assert!(permutations > 0, "Chi layer before the first absorb");
            rounds_in_block += 1;
            chi_layers += 1;
        }
    }
    assert_eq!(rounds_in_block, 24, "incomplete final Keccak-f block");
    assert_eq!(chi_layers, 24 * permutations);
    (permutations, chi_layers, counts)
}

fn sample(phase: &str, round: usize, position: usize, input: &Input) {
    let start = Instant::now();
    let (circuit, wires) = keccak256_circuit(black_box(&input.raw));
    let build_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let trace = circuit.evaluate(black_box(&input.public)).expect("native circuit evaluation");
    let evaluate_ns = start.elapsed().as_nanos();

    assert_eq!(trace.len(), circuit.layers.len());
    let last = trace.last().expect("nonempty trace");
    assert_eq!(last.len(), KECCAK_OUTPUT_BITS);
    assert!(wires.iter().copied().eq(0..KECCAK_OUTPUT_BITS), "expected all 256 final wires");
    let mut digest = [0u8; 32];
    for (i, &wire) in wires.iter().enumerate() {
        let want = (input.expected[i / 8] >> (i % 8)) & 1;
        assert_eq!(last[wire], FieldElement::new(u64::from(want)), "{} digest bit {i}", input.name);
        if last[wire] == FieldElement::new(1) { digest[i / 8] |= 1 << (i % 8); }
    }
    assert_eq!(digest, input.expected);
    drop(trace);
    let (perms, chi, counts) = census(&circuit);
    let [inputs, relay, minus, xor, naab, not] = counts;
    let gates: usize = circuit.layers.iter().map(|layer| layer.gates.len()).sum();
    assert_eq!(gates, counts.iter().sum::<usize>());
    assert_eq!(circuit.layers[0].gates.len(), input.public.len());
    assert_eq!(inputs, input.public.len());
    assert_eq!(perms * KECCAK_RATE, input.public.len());
    println!("{phase},{round},{position},{},{},{},{},{},{},{perms},{chi},{gates},{inputs},{relay},{minus},{xor},{naab},{not},{build_ns},{evaluate_ns},{},{},{}",
        input.name, hex::encode(&input.bytes), input.raw.len(), input.public.len(), circuit.layers.len(),
        circuit.layers[0].gates.len(), hex::encode(input.expected), hex::encode(digest), wires.len());
}

fn main() {
    let cases = inputs();
    println!("phase,round,position,case,message_hex,raw_bits,padded_bits,layers,layer0_gates,full_permutations,chi_round_layers,gates,input_gates,relay_gates,minus_gates,xor_gates,naab_gates,not_gates,construct_ns,evaluate_ns,sha3_keccak256,circuit_digest,verified_bits");
    let orders = [[0, 1, 2], [2, 1, 0], [0, 2, 1], [1, 2, 0], [2, 0, 1], [1, 0, 2]];
    for (phase, schedule) in [("warmup", &orders[..2]), ("sample", &orders[..])] {
        for (r, order) in schedule.iter().enumerate() {
            for (p, &i) in order.iter().enumerate() { sample(phase, r + 1, p + 1, &cases[i]); }
        }
    }
}
