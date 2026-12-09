//! Fixed public header, trie path and node shapes. The verifier must select this
//! circuit/statement independently. Acceptance means *every* output is zero.
//! The public context is not a consensus proof or an authorization to execute.
//!
//! Layer zero, in order: canonical header projection; packed trie key, root bits,
//! value bits and padded node preimages in root-to-leaf order; padded message and
//! claimed digest; then the origin header, remaining execution context, TTD and
//! claim. Headers expose the selected 32-byte root as bits; other fixed bytes are
//! packed in big-endian chunks of at most seven. Hash bits are LSB-first per byte.

use super::{BridgeRelationError as Error, FinalityWitness, KeccakWitness, MptWitness, RlpWitness};
use crate::{keccak, mpt, rlp};
use devirgo::{FieldElement, Gate, GateType, Layer, LayeredCircuit};
use std::ops::Range;

type Assignment = (LayeredCircuit, Vec<FieldElement>);

#[derive(Clone, Copy)]
pub(crate) enum Component { StateValue, ReceiptValue, StateAndIndependentMessage }

pub(crate) struct Trie<'a> {
    pub proof: &'a mpt::MptProof,
    pub key: &'a [u8],
    pub value: &'a [u8],
    pub root: &'a [u8],
}

impl<'a> From<&'a MptWitness> for Trie<'a> {
    fn from(w: &'a MptWitness) -> Self { Self { proof: &w.proof, key: &w.key, value: &w.value, root: &w.root } }
}

fn shape(msg: &str) -> Error { Error::ShapeError(msg.into()) }
fn relay(i: usize) -> Gate { Gate::new(GateType::Relay, i, 0) }
fn minus(a: usize, b: usize) -> Gate { Gate::new(GateType::Minus, a, b) }
fn literal_bit(i: usize, one: bool) -> Gate {
    Gate::new(if one { GateType::Not } else { GateType::Relay }, i, 0)
}

struct HashJob { raw: Range<usize>, expected: usize }

#[derive(Default)]
struct Layout {
    inputs: Vec<FieldElement>,
    checks: Vec<Gate>,
    words: Vec<(usize, u64)>,
    hashes: Vec<HashJob>,
}

impl Layout {
    fn append(&mut self, bits: &[FieldElement]) -> Range<usize> {
        let start = self.inputs.len();
        self.inputs.extend_from_slice(bits);
        start..self.inputs.len()
    }

    fn equal(&mut self, a: Range<usize>, b: Range<usize>) -> Result<(), Error> {
        if a.len() != b.len() { return Err(shape("different lengths at equality binding")); }
        self.checks.extend(a.zip(b).map(|(x, y)| minus(x, y)));
        Ok(())
    }

    // Seven bytes fit injectively in the 61-bit base field, including high-bit bytes.
    fn fixed_bytes(&mut self, actual: &[u8], expected: &[u8]) -> Result<(), Error> {
        if actual.len() != expected.len() { return Err(shape("different public byte lengths")); }
        fn pack(bytes: &[u8]) -> u64 { bytes.iter().fold(0, |n, &b| (n << 8) | u64::from(b)) }
        for (a, b) in actual.chunks(7).zip(expected.chunks(7)) {
            let i = self.inputs.len();
            self.inputs.push(FieldElement::new(pack(a)));
            match pack(b) {
                0 => self.checks.push(relay(i)),
                1 => self.checks.push(literal_bit(i, true)),
                value => self.words.push((i, value)),
            }
        }
        Ok(())
    }

    // The selected root occupies 256 individual wires, suitable for a direct
    // digest equality. The surrounding canonical header projection is public.
    fn header(&mut self, actual: &[u8], expected: &[u8], root: Component)
        -> Result<(Range<usize>, Range<usize>), Error>
    {
        if actual.len() != expected.len() { return Err(shape("encoded header length differs from declared fields")); }
        let fields = rlp::list_items(expected)?;
        let idx = match root { Component::ReceiptValue => 5, _ => 3 };
        let root_bytes = &fields[idx].payload;
        let start = self.inputs.len();
        self.fixed_bytes(&actual[..root_bytes.start], &expected[..root_bytes.start])?;
        let root_bits = self.append(&keccak::bits::decompose_bytes(&actual[root_bytes.clone()]));
        for (i, bit) in root_bits.clone().zip(keccak::bits::decompose_bytes(&expected[root_bytes.clone()])) {
            self.checks.push(literal_bit(i, bit == FieldElement::new(1)));
        }
        self.fixed_bytes(&actual[root_bytes.end..], &expected[root_bytes.end..])?;
        Ok((start..self.inputs.len(), root_bits))
    }

    fn preimage(&mut self, raw: &[FieldElement]) -> Range<usize> {
        // Share the hashing gadget's actual layer-zero encoding, including the
        // two distinct pad10*1 bits. They are assertions, not trusted constants.
        let padded = keccak::pad_message(raw);
        let start = self.inputs.len();
        self.inputs.extend_from_slice(&padded);
        for (offset, &bit) in padded[raw.len()..].iter().enumerate() {
            self.checks.push(literal_bit(start + raw.len() + offset, bit == FieldElement::new(1)));
        }
        start..start + raw.len()
    }

    fn pin_bits(&mut self, wires: Range<usize>, bytes: &[u8]) -> Result<(), Error> {
        if wires.len() != bytes.len() * 8 { return Err(shape("fixed bit span has wrong width")); }
        let bits = bytes.iter().flat_map(|&b| (0..8).map(move |i| b >> i & 1 != 0));
        self.checks.extend(wires.zip(bits).map(|(i, bit)| literal_bit(i, bit)));
        Ok(())
    }

    fn public_preimage(&mut self, bytes: &[u8]) -> Result<Range<usize>, Error> {
        let raw = self.preimage(&keccak::bits::decompose_bytes(bytes));
        self.pin_bits(raw.clone(), bytes)?;
        Ok(raw)
    }

    fn literal_digest(&mut self, bytes: &[u8; 32]) -> Result<usize, Error> {
        let wires = self.append(&keccak::bits::decompose_bytes(bytes));
        self.pin_bits(wires.clone(), bytes)?;
        Ok(wires.start)
    }

    fn mpt(&mut self, w: Trie<'_>) -> Result<(Range<usize>, Range<usize>), Error> {
        if w.root.len() != 32 || !w.proof.storage_proofs.is_empty() {
            return Err(shape("expected a single-trie inclusion with a 32-byte root"));
        }
        let nodes = &w.proof.account_proof;
        let path = mpt::path_layout(nodes, &mpt::nibbles(w.key))?;
        self.mpt_path(nodes, &path, w.key, w.root, w.value)
    }

    fn mpt_path(&mut self, nodes: &[Vec<u8>], path: &mpt::PathLayout, key: &[u8], root: &[u8], value: &[u8])
        -> Result<(Range<usize>, Range<usize>), Error>
    {
        // The selectors and HP encoding in this circuit are for this exact public key.
        self.fixed_bytes(key, key)?;
        let root = self.append(&keccak::bits::decompose_bytes(root));
        let value = self.append(&keccak::bits::decompose_bytes(value));
        let mut starts = Vec::with_capacity(nodes.len());
        for (i, node) in nodes.iter().enumerate() {
            let bits = keccak::bits::decompose_bytes(node);
            let raw = self.preimage(&bits);
            starts.push(raw.start);
            let mut dynamic = vec![false; node.len()];
            for r in &path.dynamic[i] { dynamic[r.clone()].fill(true); }
            for (j, wire) in raw.clone().enumerate() {
                self.checks.push(if dynamic[j / 8] {
                    Gate::new(GateType::Naab, wire, wire) // b(1-b) = 0
                } else {
                    literal_bit(wire, bits[j] == FieldElement::new(1))
                });
            }
            let expected = if i == 0 { root.start } else {
                let loc = &path.links[i - 1];
                starts[loc.node] + 8 * loc.bytes.start
            };
            self.hashes.push(HashJob { raw, expected });
        }
        let origin = starts[path.value.node];
        self.equal(value.clone(), origin + 8 * path.value.bytes.start..origin + 8 * path.value.bytes.end)?;
        Ok((root, value))
    }

    fn message(&mut self, w: &KeccakWitness) -> Result<Range<usize>, Error> {
        if w.hash_bits.len() != 256 || w.message_bits.len() % 8 != 0 {
            return Err(shape("expected a byte-aligned message and a 256-bit digest"));
        }
        if w.message_bits.iter().chain(&w.hash_bits).any(|&b| b != FieldElement::new(0) && b != FieldElement::new(1)) {
            return Err(shape("noncanonical bit in Keccak witness"));
        }
        let raw = self.preimage(&w.message_bits);
        self.checks.extend(raw.clone().map(|i| Gate::new(GateType::Naab, i, i)));
        let expected = self.append(&w.hash_bits).start;
        self.hashes.push(HashJob { raw: raw.clone(), expected });
        Ok(raw)
    }

    fn context(&mut self, w: &FinalityWitness, root: Component) -> Result<Range<usize>, Error> {
        let headers = w.checked_context()?;
        // Parent linkage is checked natively. Bind ALL bytes of this particular
        // checked context rather than treating a mutable 'valid' bit as a proof.
        let anchor = self.header(headers[0], headers[0], root)?.0;
        for h in &headers[1..] { self.fixed_bytes(h, h)?; }
        self.fixed_bytes(&w.ttd.to_be_bytes(), &[0; 8])?;
        self.fixed_bytes(&[u8::from(w.claim_finalized)], &[0])?;
        Ok(anchor)
    }

    fn finish(self) -> Result<Assignment, Error> {
        let mut circuit = LayeredCircuit::new();
        circuit.add_layer(Layer::new((0..self.inputs.len()).map(Gate::input).collect()));
        let inputs = self.emit(|gates| circuit.add_layer(Layer::new(gates)))?;
        Ok((circuit, inputs))
    }

    /// Emit the actual computation gates layer by layer. Equal-length public
    /// messages have identical Keccak wiring; they do not need duplicate templates.
    fn emit(self, mut layer: impl FnMut(Vec<Gate>)) -> Result<Vec<FieldElement>, Error> {
        use std::collections::{hash_map::Entry, HashMap};
        let Self { inputs, checks, words, hashes } = self;
        struct Lane { template: usize, prev: usize }
        let mut templates: Vec<std::vec::IntoIter<Vec<Gate>>> = Vec::new();
        let mut by_length = HashMap::new();
        let mut lanes = Vec::with_capacity(hashes.len());
        let mut expected_wires = Vec::with_capacity(hashes.len() * 256);
        for job in hashes {
            // Wiring depends only on the number of absorbed blocks, not the bytes before padding.
            let padded = (job.raw.len() + 2).div_ceil(keccak::KECCAK_RATE) * keccak::KECCAK_RATE;
            let template = match by_length.entry(padded) {
                Entry::Occupied(e) => *e.get(),
                Entry::Vacant(e) => {
                    let (gadget, digest) = keccak::keccak256_circuit(&inputs[job.raw.clone()]);
                    if digest.len() != 256 || gadget.layers[0].gates.len() != padded {
                        return Err(shape("unexpected Keccak gadget interface"));
                    }
                    let mut layers: Vec<_> = gadget.layers.into_iter().skip(1).map(|l| l.gates).collect();
                    if layers.last().is_none_or(|l| l.len() != 256) || !digest.iter().copied().eq(0..256) {
                        layers.push(digest.into_iter().map(relay).collect());
                    }
                    templates.push(layers.into_iter());
                    *e.insert(templates.len() - 1)
                }
            };
            lanes.push(Lane { template, prev: job.raw.start });
            expected_wires.extend(job.expected..job.expected + 256);
        }
        let n_checks = checks.len();
        let n_residuals = n_checks + words.len();
        let carried = n_residuals + expected_wires.len();
        let literal_bits = words.iter().map(|&(_, n)| (64 - n.leading_zeros()) as usize).max().unwrap_or(0);
        let mut first = checks;
        first.extend(words.iter().map(|&(i, _)| relay(i)));
        first.extend(expected_wires.into_iter().map(relay));
        if literal_bits > 0 { first.push(minus(0, 0)); }
        let depths = templates.iter().map(ExactSizeIterator::len).max().unwrap_or(0)
            .max(if literal_bits == 0 { 1 } else { literal_bits + 2 });
        let mut checks_prev = 0;
        for depth in 0..depths {
            let rows: Vec<_> = templates.iter_mut().map(Iterator::next).collect();
            let hash_wires: usize = lanes.iter().map(|l| rows[l.template].as_ref().map_or(256, Vec::len)).sum();
            let mut gates = Vec::with_capacity(hash_wires + carried + 1);
            for lane in &mut lanes {
                let offset = lane.prev;
                lane.prev = gates.len();
                if let Some(row) = &rows[lane.template] {
                    for gate in row {
                        let v = match gate.gate_type {
                            GateType::Relay | GateType::DirectRelay | GateType::Not => 0,
                            GateType::Add | GateType::Mul | GateType::Minus | GateType::Naab | GateType::Xor => offset + gate.v,
                            _ => return Err(shape("unsupported Keccak gate in public relation")),
                        };
                        gates.push(Gate::new(gate.gate_type, offset + gate.u, v));
                    }
                } else { gates.extend((offset..offset + 256).map(relay)); }
            }
            let base = gates.len();
            if depth == 0 { gates.append(&mut first); } else {
                gates.extend((checks_prev..checks_prev + carried).map(relay));
                let power = checks_prev + carried;
                if depth == 1 && literal_bits > 0 { gates.push(Gate::new(GateType::Not, power, 0)); }
                if depth >= 2 && depth < 2 + literal_bits {
                    // Subtract this power of two only where the verifier-fixed literal has the bit set.
                    for (j, &(_, n)) in words.iter().enumerate() {
                        if (n >> (depth - 2)) & 1 != 0 {
                            gates[base + n_checks + j] = minus(checks_prev + n_checks + j, power);
                        }
                    }
                    if depth + 1 < 2 + literal_bits { gates.push(Gate::add(power, power)); }
                }
            }
            checks_prev = base;
            layer(gates);
        }
        let mut out: Vec<_> = (checks_prev..checks_prev + n_residuals).map(relay).collect();
        for (i, lane) in lanes.iter().enumerate() {
            out.extend((0..256).map(|b| minus(lane.prev + b, checks_prev + n_residuals + i * 256 + b)));
        }
        layer(out);
        Ok(inputs)
    }
}

impl crate::amb::AmbPaths {
    pub(crate) fn circuit(&self, w: &crate::amb::AmbStorageWitness, header_hash: &[u8; 32], state_root: &[u8; 32],
        source_amb: &[u8; 20], nonce: &[u8; 32], message: &[u8], message_hash: &[u8; 32], statement_id: &[u8; 64],
        max_input_wires: usize) -> Result<Assignment, Error>
    {
        fn span(base: &Range<usize>, bytes: &Range<usize>) -> Range<usize> {
            base.start + 8 * bytes.start..base.start + 8 * bytes.end
        }
        let mut p = Layout::default();
        p.fixed_bytes(statement_id, statement_id)?;

        let header = p.public_preimage(&w.header_rlp)?;
        let checkpoint = p.literal_digest(header_hash)?;
        p.hashes.push(HashJob { raw: header.clone(), expected: checkpoint });

        // Public routing is specialized to the keys verified below by real Keccak lanes.
        let address = p.public_preimage(source_amb)?;
        let account_key = p.literal_digest(&self.account_key)?;
        p.hashes.push(HashJob { raw: address, expected: account_key });
        let nonce_slot = p.public_preimage(&crate::amb::mapping_preimage(nonce))?;
        let slot = p.preimage(&keccak::bits::decompose_bytes(&self.slot));
        let storage_key = p.literal_digest(&self.storage_key)?;
        p.hashes.push(HashJob { raw: nonce_slot, expected: slot.start });
        p.hashes.push(HashJob { raw: slot, expected: storage_key });

        let (root, account) = p.mpt_path(&w.account_proof, &self.account, &self.account_key, state_root, &w.account_rlp)?;
        p.equal(root, span(&header, &self.header_root))?;
        p.pin_bits(account.clone(), &w.account_rlp)?;
        let stored = &w.storage_proof[self.storage.value.node][self.storage.value.bytes.clone()];
        let (root, value) = p.mpt_path(&w.storage_proof, &self.storage, &self.storage_key,
            &w.account_rlp[self.account_root.clone()], stored)?;
        p.equal(root, span(&account, &self.account_root))?;

        // Reconstruct the complete digest from the authenticated, minimal integer: literal RLP
        // prefix, omitted leading zero bytes, and exact big-endian suffix (bit order per byte is LSB-first).
        let raw = p.public_preimage(message)?;
        let digest = p.append(&keccak::bits::decompose_bytes(message_hash));
        p.hashes.push(HashJob { raw, expected: digest.start });
        let prefix = stored.len() - self.integer_len;
        p.pin_bits(span(&value, &(0..prefix)), &stored[..prefix])?;
        let omitted = (32 - self.integer_len) * 8;
        p.checks.extend((digest.start..digest.start + omitted).map(relay));
        p.equal(digest.start + omitted..digest.end, span(&value, &(prefix..stored.len())))?;
        if p.inputs.len() > max_input_wires {
            return Err(Error::ShapeError(format!("AMB input needs {} wires; installed folding setup admits at most {max_input_wires}", p.inputs.len())));
        }
        p.finish()
    }
}

pub(super) fn rlp_circuit(w: &RlpWitness) -> Result<Assignment, Error> {
    let mut p = Layout::default();
    p.header(&w.encoded, &rlp::encode_header(&w.fields)?, Component::StateValue)?;
    p.finish()
}

pub(super) fn mpt_circuit(w: &MptWitness) -> Result<Assignment, Error> {
    let mut p = Layout::default();
    p.mpt(w.into())?;
    p.finish()
}

pub(super) fn hash_circuit(w: &KeccakWitness) -> Result<Assignment, Error> {
    let mut p = Layout::default();
    p.message(w)?;
    p.finish()
}

pub(super) fn context_circuit(w: &FinalityWitness) -> Result<Assignment, Error> {
    let mut p = Layout::default();
    p.context(w, Component::StateValue)?;
    p.finish()
}

pub(crate) fn component_circuit(rlp_w: (&[u8], &rlp::HeaderFields), mpt: Trie<'_>, hash: &KeccakWitness,
    context: &FinalityWitness, kind: Component) -> Result<Assignment, Error> {
    component_layout(rlp_w, mpt, hash, context, kind)?.finish()
}

fn component_layout(rlp_w: (&[u8], &rlp::HeaderFields), mpt: Trie<'_>, hash: &KeccakWitness,
    context: &FinalityWitness, kind: Component) -> Result<Layout, Error> {
    let mut p = Layout::default();
    let (header, header_root) = p.header(rlp_w.0, &rlp::encode_header(rlp_w.1)?, kind)?;
    let (trie_root, value) = p.mpt(mpt)?;
    p.equal(header_root, trie_root)?;
    let message = p.message(hash)?;
    if !matches!(kind, Component::StateAndIndependentMessage) { p.equal(value, message)?; }
    let anchor = p.context(context, kind)?;
    p.equal(header, anchor)?;
    Ok(p)
}

/// Count the actual emitted gates without allocating GKR's per-layer indices.
pub(crate) fn composite_metrics(header: &RlpWitness, trie: &MptWitness, hash: &KeccakWitness, context: &FinalityWitness)
    -> Result<(Vec<FieldElement>, keccak::KeccakTrace, u64, u64), Error>
{
    let plan = component_layout((&header.encoded, &header.fields), trie.into(), hash, context, Component::StateValue)?;
    let blocks: usize = plan.hashes.iter().map(|job| (job.raw.len() + 2).div_ceil(keccak::KECCAK_RATE)).sum();
    let trace = keccak::KeccakTrace {
        invocations: blocks, absorbed_bytes: blocks * (keccak::KECCAK_RATE / 8), permutation_count: blocks,
    };
    let mut arithmetic = plan.inputs.len() as u64;
    let mut boolean = 0;
    let inputs = plan.emit(|gates| {
        let bits = gates.iter().filter(|g| matches!(g.gate_type, GateType::Naab | GateType::Not | GateType::Xor)).count();
        boolean += bits as u64;
        arithmetic += (gates.len() - bits) as u64;
    })?;
    Ok((inputs, trace, boolean, arithmetic))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d6_d8_complete_assignments_have_zero_residuals() {
        for depth in [6, 8] {
            let fixture = crate::fixture::BridgeFixture { variant: "basic".into(), seed: 42, depth };
            let crate::BridgeWitness::Composite { rlp, mpt, keccak, finality } = fixture.basic_witness().unwrap()
                else { unreachable!() };
            let plan = component_layout((&rlp.encoded, &rlp.fields), (&mpt).into(), &keccak, &finality, Component::StateValue).unwrap();
            // No prover, timing loop, or full GKR indices. Indexing the exact
            // unpadded assignment also rejects reliance on any implicit zero wire.
            let mut values = plan.inputs.clone();
            let mut next = Vec::new();
            plan.emit(|gates| {
                next.clear();
                next.extend(gates.iter().map(|g| g.evaluate(&values)));
                std::mem::swap(&mut values, &mut next);
            }).unwrap();
            assert!(!values.is_empty() && values.iter().all(|&v| v == FieldElement::new(0)), "depth {depth}");
        }
    }

    #[test]
    fn public_header_predicate_rejects_changed_assignments() {
        let w = RlpWitness { fields: rlp::HeaderFields::default(), encoded: rlp::encode_header(&rlp::HeaderFields::default()).unwrap() };
        let (c, mut inputs) = rlp_circuit(&w).unwrap();
        assert_eq!(c.input_layer().unwrap().gates.len(), inputs.len());
        assert!(c.evaluate(&inputs).unwrap().last().unwrap().iter().all(|v| *v == FieldElement::new(0)));
        inputs[0] += FieldElement::new(1);
        assert!(c.evaluate(&inputs).unwrap().last().unwrap().iter().any(|v| *v != FieldElement::new(0)));
    }

    #[test]
    fn trie_digest_is_checked_on_the_same_circuit_after_input_mutation() {
        use sha3::{Digest, Keccak256};
        let (root, proof) = crate::fixture::random_mpt_proof(&mut crate::fixture::seeded_rng(7), &[0xab], &[17; 32], 2);
        let w = MptWitness { key: vec![0xab], value: vec![17; 32], root, proof };
        let mut plan = Layout::default();
        let (root, value) = plan.mpt((&w).into()).unwrap();
        let parent_start = plan.hashes[0].raw.start;
        let child_start = plan.hashes[1].raw.start;
        let child_ref = plan.hashes[1].expected;
        let (c, mut inputs) = plan.finish().unwrap();
        let accepts = |assignment: &[FieldElement]| {
            c.layers.iter().skip(1).fold(assignment.to_vec(), |prev, layer| layer.evaluate(&prev))
                .iter().all(|v| *v == FieldElement::new(0))
        };
        assert!(accepts(&inputs));
        inputs[root.start] = FieldElement::new(1) - inputs[root.start];
        assert!(!accepts(&inputs));
        inputs[root.start] = FieldElement::new(1) - inputs[root.start];

        // Change both the public value and its actual leaf bytes. The old parent
        // no longer matches, although the path, value equality and RLP shape do.
        let mut child = w.proof.account_proof[1].clone();
        let value_byte = child.len() - w.value.len();
        child[value_byte] ^= 1;
        let changed = child_start + 8 * value_byte;
        inputs[changed] = FieldElement::new(1) - inputs[changed];
        inputs[value.start] = inputs[changed];
        assert!(!accepts(&inputs));

        // A consistently rehashed path works on that SAME circuit: the digest
        // comparison is not a constant copied from the original witness.
        let digest = Keccak256::digest(&child);
        inputs[child_ref..child_ref + 256].copy_from_slice(&keccak::bits::decompose_bytes(&digest));
        let mut parent = w.proof.account_proof[0].clone();
        let pos = (child_ref - parent_start) / 8;
        parent[pos..pos + 32].copy_from_slice(&digest);
        inputs[root].copy_from_slice(&keccak::bits::decompose_bytes(&Keccak256::digest(&parent)));
        assert!(accepts(&inputs));
    }
}
