use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::ops::Range;

#[derive(Debug, Clone, thiserror::Error)]
pub enum RlpError {
    #[error("invalid RLP: {0}")]
    Invalid(&'static str),
    #[error("truncated input: expected {expected} bytes, only {actual} remain")]
    Truncated { expected: usize, actual: usize },
    #[error("overlong length prefix claims {claimed} bytes but only {available} available")]
    OverlongLength { claimed: usize, available: usize },
    #[error("invalid checksum: expected {expected:?}, got {actual:?}")]
    InvalidChecksum {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    #[error("nested depth exceeded: max {max}, got {actual}")]
    NestedDepthExceeded {
        depth: usize,
        max: usize,
        actual: usize,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct RlpParseConfig {
    pub max_depth: usize,
}

impl Default for RlpParseConfig {
    fn default() -> Self {
        Self { max_depth: 64 }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RlpEvent {
    StartList { length: usize },
    EndList,
    String { len: usize, value_hash: [u8; 32] },
    Empty,
    Truncated,
    Overlong,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RlpTrace {
    pub input_len: usize,
    pub total_bytes: usize,
    pub list_count: usize,
    pub string_count: usize,
    pub max_depth: usize,
    pub range_checks: usize,
    pub transcript_events: Vec<RlpEvent>,
    pub keccak_invocations: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderFields {
    /// Parent hash (32 bytes)
    pub parent_hash: [u8; 32],
    /// Ommers hash (32 bytes)
    pub ommers_hash: [u8; 32],
    /// Beneficiary / coinbase address (20 bytes)
    pub beneficiary: [u8; 20],
    /// State root (32 bytes)
    pub state_root: [u8; 32],
    /// Transactions root (32 bytes)
    pub transactions_root: [u8; 32],
    /// Receipts root (32 bytes)
    pub receipts_root: [u8; 32],
    /// Logs bloom (256 bytes)
    pub logs_bloom: Vec<u8>,
    /// Difficulty (legacy, pre-merge)
    pub difficulty: u64,
    /// Block number (big-endian 8 bytes)
    pub number: [u8; 8],
    /// Gas limit (big-endian 8 bytes)
    pub gas_limit: [u8; 8],
    /// Gas used (big-endian 8 bytes)
    pub gas_used: [u8; 8],
    /// Timestamp (big-endian 8 bytes)
    pub timestamp: [u8; 8],
    /// Extra data (variable length)
    pub extra_data: Vec<u8>,
    /// Legacy mix hash, used for prevRandao in post-merge execution headers.
    pub mix_hash: [u8; 32],
    /// Nonce (legacy)
    pub nonce: u64,
    /// Base fee per gas (post-EIP-1559)
    pub base_fee_per_gas: Option<u64>,
    /// Withdrawals root (post-Shapella)
    pub withdrawals_root: Option<[u8; 32]>,
    /// Blob gas used (post-Cancun)
    pub blob_gas_used: Option<u64>,
    /// Excess blob gas (post-Cancun)
    pub excess_blob_gas: Option<u64>,
    /// Parent beacon block root (post-merge)
    pub parent_beacon_root: Option<[u8; 32]>,
    /// Requests hash (post-Prague)
    pub requests_hash: Option<[u8; 32]>,
    /// Optional RPC metadata; never serialized into, or recovered from, header RLP.
    pub total_difficulty: Option<u64>,
}

impl Default for HeaderFields {
    fn default() -> Self {
        Self {
            parent_hash: [0; 32],
            ommers_hash: [0; 32],
            beneficiary: [0; 20],
            state_root: [0; 32],
            transactions_root: [0; 32],
            receipts_root: [0; 32],
            logs_bloom: vec![0; 256],
            difficulty: 0,
            number: [0; 8],
            gas_limit: [0; 8],
            gas_used: [0; 8],
            timestamp: [0; 8],
            extra_data: Vec::new(),
            mix_hash: [0; 32],
            nonce: 0,
            base_fee_per_gas: None,
            withdrawals_root: None,
            blob_gas_used: None,
            excess_blob_gas: None,
            parent_beacon_root: None,
            requests_hash: None,
            total_difficulty: None,
        }
    }
}

/// Byte offsets relative to the supplied RLP buffer, including the literal-byte case.
#[derive(Debug, Clone)]
pub(crate) struct Item {
    pub encoded: Range<usize>,
    pub payload: Range<usize>,
    pub list: bool,
}

fn item(data: &[u8], pos: usize) -> Result<Item, RlpError> {
    let first = *data.get(pos).ok_or(RlpError::Truncated { expected: 1, actual: 0 })?;
    let list = first >= 0xc0;
    let (start, len) = match first {
        0..=0x7f => (pos, 1),
        0x80..=0xb7 => (pos + 1, usize::from(first - 0x80)),
        0xc0..=0xf7 => (pos + 1, usize::from(first - 0xc0)),
        _ => {
            let n = usize::from(first - if list { 0xf7 } else { 0xb7 });
            let rest = &data[pos + 1..];
            let bytes = rest.get(..n).ok_or(RlpError::Truncated { expected: n, actual: rest.len() })?;
            if bytes[0] == 0 { return Err(RlpError::Invalid("leading zero in length")); }
            let len = bytes.iter().try_fold(0usize, |n, &b| n.checked_mul(256)?.checked_add(b.into()))
                .ok_or(RlpError::Invalid("length exceeds address space"))?;
            if len < 56 { return Err(RlpError::Invalid("non-minimal long length")); }
            if len > rest.len() - n {
                return Err(RlpError::OverlongLength { claimed: len, available: rest.len() - n });
            }
            (pos + 1 + n, len)
        }
    };
    let available = data.len() - start;
    if available < len { return Err(RlpError::Truncated { expected: len - available, actual: available }); }
    if first == 0x81 && data[start] < 0x80 { return Err(RlpError::Invalid("non-minimal single byte")); }
    Ok(Item { encoded: pos..start + len, payload: start..start + len, list })
}

/// Decode exactly one list; reject items extending outside its declared payload.
pub(crate) fn list_items(data: &[u8]) -> Result<Vec<Item>, RlpError> {
    let outer = item(data, 0)?;
    if !outer.list || outer.encoded.end != data.len() { return Err(RlpError::Invalid("expected exactly one list")); }
    let mut pos = outer.payload.start;
    let mut items = Vec::new();
    while pos < data.len() {
        let field = item(data, pos)?;
        pos = field.encoded.end;
        items.push(field);
    }
    Ok(items)
}

fn prefix(out: &mut Vec<u8>, base: u8, len: usize) {
    if len < 56 { out.push(base + len as u8); } else {
        let bytes = len.to_be_bytes();
        let start = len.leading_zeros() as usize / 8;
        out.push(base + 55 + (bytes.len() - start) as u8);
        out.extend_from_slice(&bytes[start..]);
    }
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    if !matches!(bytes, [0..=0x7f]) { prefix(out, 0x80, bytes.len()); }
    out.extend_from_slice(bytes);
}

pub(crate) fn put_uint(out: &mut Vec<u8>, n: u64) {
    put_bytes(out, &n.to_be_bytes()[n.leading_zeros() as usize / 8..]);
}

pub(crate) fn list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 9);
    prefix(&mut out, 0xc0, payload.len());
    out.extend_from_slice(payload);
    out
}

/// Recursive RLP parser that emits a trace of all events and counts.
///
/// If `config` is `None`, uses default `max_depth = 64`.
pub fn parse_rlp_trace(
    bytes: &[u8],
    config: Option<&RlpParseConfig>,
) -> Result<RlpTrace, RlpError> {
    fn visit(data: &[u8], depth: usize, limit: usize, trace: &mut RlpTrace) -> Result<usize, RlpError> {
        if depth > limit { return Err(RlpError::NestedDepthExceeded { depth, max: limit, actual: depth }); }
        let entry = item(data, 0)?;
        let payload = &data[entry.payload.clone()];
        trace.max_depth = trace.max_depth.max(depth);
        if entry.list {
            trace.list_count += 1;
            trace.transcript_events.push(RlpEvent::StartList { length: payload.len() });
            let mut pos = 0;
            while pos < payload.len() { pos += visit(&payload[pos..], depth + 1, limit, trace)?; }
            trace.transcript_events.push(RlpEvent::EndList);
        } else {
            trace.string_count += 1;
            trace.keccak_invocations += 1;
            trace.range_checks += entry.encoded.len();
            trace.transcript_events.push(RlpEvent::String { len: payload.len(), value_hash: Keccak256::digest(payload).into() });
        }
        Ok(entry.encoded.end)
    }
    let mut trace = RlpTrace { input_len: bytes.len(), ..RlpTrace::default() };
    trace.total_bytes = visit(bytes, 0, config.map_or(64, |c| c.max_depth), &mut trace)?;
    if trace.total_bytes != bytes.len() { return Err(RlpError::Invalid("trailing data")); }
    Ok(trace)
}

/// Canonical byte ranges for known forks, without narrowing difficulty, number or base fee to u64.
pub(crate) fn execution_header_items(data: &[u8]) -> Result<Vec<Item>, RlpError> {
    let items = list_items(data)?;
    if !matches!(items.len(), 15 | 16 | 17 | 20 | 21) { return Err(RlpError::Invalid("unsupported execution header layout")); }
    for (i, f) in items.iter().enumerate() {
        let b = &data[f.payload.clone()];
        let valid = match i {
            0 | 1 | 3 | 4 | 5 | 13 | 16 | 19 | 20 => b.len() == 32,
            2 => b.len() == 20,
            6 => b.len() == 256,
            7 | 8 | 15 => b.len() <= 32 && b.first() != Some(&0),
            9 | 10 | 11 | 17 | 18 => b.len() <= 8 && b.first() != Some(&0),
            12 => b.len() <= 32,
            14 => b.len() == 8,
            _ => false,
        };
        if f.list || !valid { return Err(RlpError::Invalid("invalid execution header field type, width or integer")); }
    }
    Ok(items)
}

/// Decode a canonical execution header in the legacy, London, Shanghai, Cancun or Prague layout.
/// Integer fields in this research representation are limited to `u64`.
pub fn decode_header(data: &[u8]) -> Result<HeaderFields, RlpError> {
    let items = execution_header_items(data)?;
    let field = |i: usize| &data[items[i].payload.clone()];
    fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], RlpError> {
        bytes.try_into().map_err(|_| RlpError::Invalid("wrong fixed-width header field"))
    }
    fn number(bytes: &[u8]) -> Result<u64, RlpError> {
        if bytes.first() == Some(&0) || bytes.len() > 8 { return Err(RlpError::Invalid("non-minimal or oversized header integer")); }
        Ok(bytes.iter().fold(0u64, |n, &b| (n << 8) | u64::from(b)))
    }
    let opt = |i: usize| items.get(i).map(|item| &data[item.payload.clone()]);
    Ok(HeaderFields {
        parent_hash: fixed(field(0))?, ommers_hash: fixed(field(1))?, beneficiary: fixed(field(2))?,
        state_root: fixed(field(3))?, transactions_root: fixed(field(4))?, receipts_root: fixed(field(5))?,
        logs_bloom: field(6).to_vec(), difficulty: number(field(7))?, number: number(field(8))?.to_be_bytes(),
        gas_limit: number(field(9))?.to_be_bytes(), gas_used: number(field(10))?.to_be_bytes(), timestamp: number(field(11))?.to_be_bytes(),
        extra_data: field(12).to_vec(), mix_hash: fixed(field(13))?, nonce: u64::from_be_bytes(fixed(field(14))?),
        base_fee_per_gas: opt(15).map(number).transpose()?, withdrawals_root: opt(16).map(fixed).transpose()?,
        blob_gas_used: opt(17).map(number).transpose()?, excess_blob_gas: opt(18).map(number).transpose()?,
        parent_beacon_root: opt(19).map(fixed).transpose()?, requests_hash: opt(20).map(fixed).transpose()?, total_difficulty: None,
    })
}

/// Encode an execution header. Total difficulty is RPC metadata, not an RLP header field.
pub fn encode_header(h: &HeaderFields) -> Result<Vec<u8>, RlpError> {
    let presence = [h.base_fee_per_gas.is_some(), h.withdrawals_root.is_some(), h.blob_gas_used.is_some(),
        h.excess_blob_gas.is_some(), h.parent_beacon_root.is_some(), h.requests_hash.is_some()];
    let count = presence.iter().take_while(|&&p| p).count();
    if presence[count..].contains(&true) || !matches!(count, 0 | 1 | 2 | 5 | 6) {
        return Err(RlpError::Invalid("incomplete fork-specific header suffix"));
    }
    if h.logs_bloom.len() != 256 || h.extra_data.len() > 32 { return Err(RlpError::Invalid("wrong bloom or extra-data length")); }
    let mut payload = Vec::with_capacity(640);
    for bytes in [&h.parent_hash[..], &h.ommers_hash, &h.beneficiary, &h.state_root, &h.transactions_root, &h.receipts_root, &h.logs_bloom] {
        put_bytes(&mut payload, bytes);
    }
    put_uint(&mut payload, h.difficulty);
    for n in [h.number, h.gas_limit, h.gas_used, h.timestamp] { put_uint(&mut payload, u64::from_be_bytes(n)); }
    put_bytes(&mut payload, &h.extra_data);
    put_bytes(&mut payload, &h.mix_hash);
    put_bytes(&mut payload, &h.nonce.to_be_bytes());
    if let Some(n) = h.base_fee_per_gas { put_uint(&mut payload, n); }
    if let Some(bytes) = h.withdrawals_root { put_bytes(&mut payload, &bytes); }
    if let Some(n) = h.blob_gas_used { put_uint(&mut payload, n); }
    if let Some(n) = h.excess_blob_gas { put_uint(&mut payload, n); }
    if let Some(bytes) = h.parent_beacon_root { put_bytes(&mut payload, &bytes); }
    if let Some(bytes) = h.requests_hash { put_bytes(&mut payload, &bytes); }
    Ok(list(&payload))
}

impl crate::ir::RlpWitness {
    /// Compute the structural trace for this encoded RLP input.
    pub fn trace(&self) -> Result<RlpTrace, RlpError> {
        parse_rlp_trace(&self.encoded, None)
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;

    #[test]
    fn canonical_header_roundtrip_preserves_fields_and_rejects_trailing_data() {
        let fields = HeaderFields {
            state_root: [42; 32], number: 128u64.to_be_bytes(), nonce: 7,
            base_fee_per_gas: Some(0), ..HeaderFields::default()
        };
        let mut bytes = encode_header(&fields).unwrap();
        // London layout: 495 payload bytes, stateRoot is the fourth string,
        // nonce is fixed-width even when small, and integer zero is empty RLP.
        assert_eq!(&bytes[..3], &[0xf9, 0x01, 0xef]);
        assert_eq!(bytes[90], 0xa0);
        assert_eq!(&bytes[91..123], &[42; 32]);
        assert_eq!(&bytes[bytes.len() - 10..], &[0x88, 0, 0, 0, 0, 0, 0, 0, 7, 0x80]);
        assert_eq!(decode_header(&bytes).unwrap(), fields);
        bytes.push(0x80);
        assert!(decode_header(&bytes).is_err());
        assert!(decode_header(&[0xc0]).is_err());
    }
}
