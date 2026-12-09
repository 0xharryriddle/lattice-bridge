//! Comprehensive tests for RLP parser module.

use evm_relation::rlp::{RlpError, RlpParseConfig, parse_rlp_trace};

/// Helper: compute Keccak256 via sha3
fn keccak(data: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let mut h = Keccak256::new();
    h.update(data);
    let r = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&r);
    out
}

#[test]
fn rlp_single_byte_range_0x01_to_0x7f() {
    for b in 0x01..=0x7f {
        let input = [b];
        let trace = parse_rlp_trace(&input, None).unwrap();
        assert_eq!(trace.string_count, 1);
        assert_eq!(trace.list_count, 0);
        assert_eq!(trace.transcript_events.len(), 1);
        match &trace.transcript_events[0] {
            evm_relation::rlp::RlpEvent::String { len, value_hash } => {
                assert_eq!(*len, 1);
                assert_eq!(*value_hash, keccak(&[b]));
            }
            _ => panic!("expected String event"),
        }
    }
}

#[test]
fn rlp_single_byte_0x00() {
    let trace = parse_rlp_trace(&[0x00], None).unwrap();
    assert_eq!(trace.string_count, 1);
    match &trace.transcript_events[0] {
        evm_relation::rlp::RlpEvent::String { value_hash, .. } => {
            assert_eq!(*value_hash, keccak(&[0x00]));
        }
        _ => panic!("expected String"),
    }
}

#[test]
fn rlp_short_string_examples() {
    let payload = b"hello";
    let mut input = Vec::with_capacity(1 + payload.len());
    input.push(0x80 + payload.len() as u8);
    input.extend_from_slice(payload);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.string_count, 1);
    assert_eq!(trace.keccak_invocations, 1);
    if let evm_relation::rlp::RlpEvent::String { len, value_hash } = &trace.transcript_events[0] {
        assert_eq!(*len, payload.len());
        assert_eq!(*value_hash, keccak(payload));
    } else {
        panic!("unexpected event");
    }

    let len = 55usize;
    let payload = vec![0xab; len];
    let mut input = vec![0x80 + len as u8];
    input.extend_from_slice(&payload);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.string_count, 1);
    let expected = keccak(&payload);
    match &trace.transcript_events[0] {
        evm_relation::rlp::RlpEvent::String { value_hash, .. } => {
            assert_eq!(*value_hash, expected);
        }
        _ => panic!("expected String"),
    }
}

#[test]
fn rlp_long_string_boundary_56_bytes() {
    let len = 56usize;
    let payload = vec![0x12; len];
    let mut input = Vec::new();
    input.extend_from_slice(&[0xb8, len as u8]);
    input.extend_from_slice(&payload);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.string_count, 1);
    let expected = keccak(&payload);
    if let evm_relation::rlp::RlpEvent::String { len: l, value_hash } = &trace.transcript_events[0]
    {
        assert_eq!(*l, len);
        assert_eq!(*value_hash, expected);
    } else {
        panic!("expected String");
    }
}

#[test]
fn rlp_long_string_256_bytes() {
    let len = 256usize;
    let payload = vec![0xfe; len];
    let mut input = Vec::new();
    // 256 requires two-byte length-of-length: 0xb9 then big-endian 0x0100
    input.push(0xb9);
    input.push((len >> 8) as u8);
    input.push((len & 0xff) as u8);
    input.extend_from_slice(&payload);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.string_count, 1);
    let expected = keccak(&payload);
    if let evm_relation::rlp::RlpEvent::String { len: l, value_hash } = &trace.transcript_events[0]
    {
        assert_eq!(*l, len);
        assert_eq!(*value_hash, expected);
    } else {
        panic!("expected String");
    }
}

#[test]
fn rlp_long_string_very_large() {
    let len: usize = 0x1234;
    let payload = vec![0x33; len];
    let mut input = Vec::new();
    input.push(0xb9);
    input.push((len >> 8) as u8);
    input.push((len & 0xff) as u8);
    input.extend_from_slice(&payload);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.string_count, 1);
    let expected = keccak(&payload);
    if let evm_relation::rlp::RlpEvent::String { len: l, value_hash } = &trace.transcript_events[0]
    {
        assert_eq!(*l, len);
        assert_eq!(*value_hash, expected);
    } else {
        panic!("expected String");
    }
}

#[test]
fn rlp_short_list_empty_and_singleton() {
    let trace = parse_rlp_trace(&[0xc0], None).unwrap();
    assert_eq!(trace.list_count, 1);
    assert_eq!(trace.string_count, 0);
    assert!(matches!(
        &trace.transcript_events[0],
        evm_relation::rlp::RlpEvent::StartList { .. }
    ));
    assert!(matches!(
        &trace.transcript_events[1],
        evm_relation::rlp::RlpEvent::EndList
    ));

    let trace = parse_rlp_trace(&[0xc1, 0x01], None).unwrap();
    assert_eq!(trace.list_count, 1);
    assert_eq!(trace.string_count, 1);
    assert!(matches!(
        &trace.transcript_events[0],
        evm_relation::rlp::RlpEvent::StartList { length: 1 }
    ));
    assert!(matches!(
        &trace.transcript_events[1],
        evm_relation::rlp::RlpEvent::String { .. }
    ));
    assert!(matches!(
        &trace.transcript_events[2],
        evm_relation::rlp::RlpEvent::EndList
    ));
}

#[test]
fn rlp_short_list_multiple_items() {
    let payload = [0x61, 0x62];
    let mut input = vec![0xc0 + payload.len() as u8];
    input.extend_from_slice(&payload);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.list_count, 1);
    assert_eq!(trace.string_count, 2);
    let ev = &trace.transcript_events;
    assert!(matches!(
        &ev[0],
        evm_relation::rlp::RlpEvent::StartList { length: 2 }
    ));
    assert!(matches!(
        &ev[1],
        evm_relation::rlp::RlpEvent::String { len: 1, .. }
    ));
    assert!(matches!(
        &ev[2],
        evm_relation::rlp::RlpEvent::String { len: 1, .. }
    ));
    assert!(matches!(&ev[3], evm_relation::rlp::RlpEvent::EndList));
}

#[test]
fn rlp_nested_list_example_2_levels_empty_and_singleton() {
    let input = [0xc3, 0xc0, 0xc1, 0x01];
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.list_count, 3);
    assert_eq!(trace.max_depth, 2);
    let ev = &trace.transcript_events;
    assert!(matches!(
        &ev[0],
        evm_relation::rlp::RlpEvent::StartList { length: 3 }
    ));
    assert!(matches!(
        &ev[1],
        evm_relation::rlp::RlpEvent::StartList { length: 0 }
    ));
    assert!(matches!(&ev[2], evm_relation::rlp::RlpEvent::EndList));
    assert!(matches!(
        &ev[3],
        evm_relation::rlp::RlpEvent::StartList { length: 1 }
    ));
    assert!(matches!(
        &ev[4],
        evm_relation::rlp::RlpEvent::String { len: 1, .. }
    ));
    assert!(matches!(&ev[5], evm_relation::rlp::RlpEvent::EndList));
    assert!(matches!(&ev[6], evm_relation::rlp::RlpEvent::EndList));
    assert_eq!(ev.len(), 7);
}

#[test]
fn rlp_invalid_long_length_claims_more_than_input() {
    // 0xb9 means long string with 2-byte length field, then only 1 byte payload
    let input = [0xb9, 0x01, 0x23, 0xaa];
    let err = parse_rlp_trace(&input, None).unwrap_err();
    match err {
        RlpError::OverlongLength { claimed, available } => {
            assert_eq!(claimed, 0x0123);
            assert_eq!(available, 1);
        }
        _ => panic!("expected OverlongLength error"),
    }
}

#[test]
fn rlp_truncated_payload_short_string() {
    let input = [0x85, 0x61, 0x62];
    let err = parse_rlp_trace(&input, None).unwrap_err();
    match err {
        RlpError::Truncated { expected, actual } => {
            assert_eq!(expected, 5 - 2);
            assert_eq!(actual, 2);
        }
        _ => panic!("expected Truncated error"),
    }
}

#[test]
fn rlp_over_depth_rejection_100_nested() {
    fn build_nested(depth: usize) -> Vec<u8> {
        let mut inner = vec![0xc0]; // depth 1: empty list
        for _d in 1..depth {
            let payload = &inner;
            let len = payload.len();
            let mut outer = Vec::new();
            if len < 56 {
                outer.push(0xc0 + len as u8);
            } else {
                let len_u64 = len as u64;
                let len_of_len = if len_u64 <= 0xff {
                    1
                } else if len_u64 <= 0xffff {
                    2
                } else if len_u64 <= 0xffffff {
                    3
                } else {
                    4
                };
                outer.push(0xf7 + len_of_len as u8);
                let v = len_u64;
                for i in (0..len_of_len).rev() {
                    outer.push((v >> (8 * i)) as u8);
                }
            }
            outer.extend_from_slice(payload);
            inner = outer;
        }
        inner
    }
    let deep = build_nested(70);
    let cfg = RlpParseConfig { max_depth: 64 };
    let result = parse_rlp_trace(&deep, Some(&cfg));
    match result {
        Err(RlpError::NestedDepthExceeded { depth, max, .. }) => {
            assert!(depth > max);
        }
        _ => panic!("expected depth exceeded, got {:?}", result),
    }
}

#[test]
fn rlp_range_checks_count_increments_per_byte_classified() {
    let input = [0x01];
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.range_checks, 1);

    let payload = b"ab";
    let mut input = vec![0x80 + payload.len() as u8];
    input.extend_from_slice(payload);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.range_checks, 3);
}

#[test]
fn rlp_transcript_events_order_is_deterministic() {
    let payload = [0x61, 0x62];
    let mut input = vec![0xc0 + payload.len() as u8];
    input.extend_from_slice(&payload);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.transcript_events.len(), 4);
    match (
        &trace.transcript_events[0],
        &trace.transcript_events[1],
        &trace.transcript_events[2],
        &trace.transcript_events[3],
    ) {
        (
            evm_relation::rlp::RlpEvent::StartList { length: 2 },
            evm_relation::rlp::RlpEvent::String {
                len: 1,
                value_hash: ha,
            },
            evm_relation::rlp::RlpEvent::String {
                len: 1,
                value_hash: hb,
            },
            evm_relation::rlp::RlpEvent::EndList,
        ) => {
            assert_eq!(*ha, keccak(b"a"));
            assert_eq!(*hb, keccak(b"b"));
        }
        _ => panic!("event order mismatch"),
    }
}

#[test]
fn rlp_keccak_invocations_count() {
    let payload = b"foo";
    let mut input = vec![0x80 + payload.len() as u8];
    input.extend_from_slice(payload);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.keccak_invocations, 1);

    let payload = [0x61, 0x62];
    let mut input = vec![0xc0 + payload.len() as u8];
    input.extend_from_slice(&payload);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.keccak_invocations, 2);
}

#[test]
fn rlp_evm_block_header_example() {
    let mut fields = Vec::new();
    let parent = vec![0x11; 32];
    fields.push(0xa0);
    fields.extend_from_slice(&parent);
    let ommers = vec![0x22; 32];
    fields.push(0xa0);
    fields.extend_from_slice(&ommers);
    let beneficiary = vec![0x33; 20];
    fields.push(0x94);
    fields.extend_from_slice(&beneficiary);
    let state_root = vec![0x44; 32];
    fields.push(0xa0);
    fields.extend_from_slice(&state_root);
    let payload_len = fields.len();
    let mut input = Vec::new();
    if payload_len <= 55 {
        input.push(0xc0 + payload_len as u8);
    } else {
        let len_of_len = if payload_len < 256 {
            1
        } else if payload_len < 65536 {
            2
        } else {
            3
        };
        input.push(0xf7 + len_of_len as u8);
        let v = payload_len as u64;
        for i in (0..len_of_len).rev() {
            input.push((v >> (8 * i)) as u8);
        }
    }
    input.extend_from_slice(&fields);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.list_count, 1);
    assert_eq!(trace.string_count, 4);
    assert_eq!(trace.keccak_invocations, 4);
}

#[test]
fn rlp_empty_input_is_error() {
    let err = parse_rlp_trace(&[], None).unwrap_err();
    assert!(matches!(err, RlpError::Truncated { .. }));
}

#[test]
fn rlp_long_string_length_of_length_three_bytes() {
    let len: usize = 0x12345;
    let payload = vec![0x55; len];
    let mut input = Vec::new();
    input.push(0xba);
    input.push((len >> 16) as u8);
    input.push(((len >> 8) & 0xff) as u8);
    input.push((len & 0xff) as u8);
    input.extend_from_slice(&payload);
    let trace = parse_rlp_trace(&input, None).unwrap();
    assert_eq!(trace.string_count, 1);
    let expected = keccak(&payload);
    if let evm_relation::rlp::RlpEvent::String { len: l, value_hash } = &trace.transcript_events[0]
    {
        assert_eq!(*l, len);
        assert_eq!(*value_hash, expected);
    } else {
        panic!("expected String");
    }
}

#[test]
fn rejects_overencoded_strings_lengths_and_cross_boundary_children() {
    for data in [&[0x81, 0x61][..], &[0xb8, 1, 0x80], &[0xb9, 0, 56], &[0xc1, 0x82, 1, 2], &[0xc0, 0x80]] {
        assert!(parse_rlp_trace(data, None).is_err(), "{data:x?}");
    }
}
