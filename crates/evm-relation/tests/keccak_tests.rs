//! Ethereum Keccak-256 vectors, not FIPS SHA3-256 (which has a different suffix).

use devirgo::{FieldElement, GateType, LayeredCircuit};
use evm_relation::keccak::{
    KECCAK_RATE, KeccakCircuit, KeccakConfig, bits::decompose_bytes, keccak256_circuit, pad_message,
};
use evm_relation::KeccakWitness;
use sha3::{Digest, Keccak256};

fn assert_digest(circuit: &LayeredCircuit, wires: &[usize], message: &[u8], expected: &[u8]) {
    let public = pad_message(&decompose_bytes(message));
    assert_eq!(circuit.layers[0].gates.len(), public.len());
    let trace = circuit.evaluate(&public).unwrap();
    let output = trace.last().unwrap();
    assert_eq!(wires.len(), 256);
    for (i, &wire) in wires.iter().enumerate() {
        let bit = (expected[i / 8] >> (i % 8)) & 1;
        assert_eq!(
            output[wire], FieldElement::new(u64::from(bit)),
            "digest bit {i}"
        );
    }
}

#[test]
fn ethereum_keccak_256_known_answers() {
    // XKCP ShortMsgKAT messages at 1080, 1088 and 1096 bits. These are
    // the legacy Keccak digests, not the SHA-3 digests of the same messages.
    let vectors = [
        ("", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
        ("616263", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
        (concat!("b771d5cef5d1a41a93d15643d7181d2a2ef0a8e84d91812f20ed21f147bef732",
                 "bf3a60ef4067c3734b85bc8cd471780f10dc9e8291b58339a677b960218f71e7",
                 "93f2797aea349406512829065d37bb55ea796fa4f56fd8896b49b2cd19b43215a",
                 "d967c712b24e5032d065232e02c127409d2ed4146b9d75d763d52db98d949d3b",
                 "0fed6a8052fbb"),
         "bd6f5492582a7c1b116304de28314df9fffe95b0da11af52fe9440a717a34859"),
        (concat!("b32d95b0b9aad2a8816de6d06d1f86008505bd8c14124f6e9a163b5a2ade55f8",
                 "35d0ec3880ef50700d3b25e42cc0af050ccd1be5e555b23087e04d7bf9813622",
                 "780c7313a1954f8740b6ee2d3f71f768dd417f520482bd3a08d4f222b4ee9dbd",
                 "015447b33507dd50f3ab4247c5de9a8abd62a8decea01e3b87c8b927f5b08beb",
                 "37674c6f8e380c04"),
         "e717a7769448abbe5fef8187954a88ac56ded1d22e63940ab80d029585a21921"),
        (concat!("04410e31082a47584b406f051398a6abe74e4da59bb6f85e6b49e8a1f7f2ca00",
                 "dfba5462c2cd2bfde8b64fb21d70c083f11318b56a52d03b81cac5eec29eb31b",
                 "d0078b6156786da3d6d8c33098c5c47bb67ac64db14165af65b44544d806dde5",
                 "f487d5373c7f9792c299e9686b7e5821e7c8e2458315b996b5677d926dac57b3",
                 "f22da873c601016a0d"),
         "a95d50b50b4545f0947441df74a1e9d74622eb3baa49c1bbfc3a0cce6619c1aa"),
    ];
    for (message_hex, expected_hex) in vectors {
        let mut message = hex::decode(message_hex).unwrap();
        let expected = hex::decode(expected_hex).unwrap();
        let (circuit, wires) = keccak256_circuit(&decompose_bytes(&message));
        assert!(circuit.layers.iter().skip(1).flat_map(|layer| &layer.gates).all(|g| {
            !matches!(g.gate_type, GateType::Dummy | GateType::Input | GateType::Lookup)
        }));
        assert_digest(&circuit, &wires, &message, &expected);

        if message.len() == 137 {
            // Reuse the very same circuit: neither the first block, nor the
            // continuation after it, can be baked into the output at build time.
            for i in [136, 0] {
                message[i] ^= 0x80;
                assert_digest(&circuit, &wires, &message, &Keccak256::digest(&message));
            }
        }
    }
}

#[test]
fn bit_padding_and_trace_count_full_permutations_not_rounds() {
    for (n, blocks) in [(KECCAK_RATE - 2, 1), (KECCAK_RATE - 1, 2), (2 * KECCAK_RATE, 3)] {
        let witness = KeccakWitness {
            message_bits: vec![FieldElement::new(0); n],
            hash_bits: Vec::new(),
        };
        let padded = pad_message(&witness.message_bits);
        assert_eq!(padded.len(), blocks * KECCAK_RATE);
        let markers: Vec<_> = padded.iter().enumerate()
            .filter_map(|(i, b)| (*b != FieldElement::new(0)).then_some((i, *b)))
            .collect();
        assert_eq!(markers, [(n, FieldElement::new(1)), (padded.len() - 1, FieldElement::new(1))]);
        assert_eq!(witness.trace().permutation_count, blocks);
    }
}

#[test]
fn rejects_noncanonical_public_padding_or_field_bits() {
    let raw = decompose_bytes(b"abc");
    let gadget = KeccakCircuit::new(&raw, &KeccakConfig::default()).unwrap();
    let hash = decompose_bytes(&Keccak256::digest(b"abc"));
    let mut public = pad_message(&raw);
    assert!(gadget.verify(&public, &hash));
    let mut wrong_hash = hash.clone();
    wrong_hash[255] = FieldElement::new(1) - wrong_hash[255];
    assert!(!gadget.verify(&public, &wrong_hash));
    // An otherwise valid sponge input for a different raw length is not this statement.
    let longer = pad_message(&decompose_bytes(b"abc\0"));
    let longer_hash = decompose_bytes(&Keccak256::digest(b"abc\0"));
    assert!(!gadget.verify(&longer, &longer_hash));
    assert!(!gadget.verify(&public[..public.len() - 1], &hash));
    public[raw.len()] = FieldElement::new(0);
    assert!(!gadget.verify(&public, &hash));
    public[raw.len()] = FieldElement::new(1);
    public[0] = FieldElement::new(2);
    assert!(!gadget.verify(&public, &hash));
}
