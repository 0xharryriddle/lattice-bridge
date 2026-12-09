"""Independent reconstruction of the strict authority bytes (Python hashlib + local `cast keccak`).

Reads input.json (public: committee SPKI DER, public AMB fixture, accepted D6 tensor frame) and out.json
(exported by the Rust test strict_bridge::tests::authority_vectors_export), recomputes every
value from the documented framing and compares byte-for-byte. Nothing is signed, verified or recorded.
Run from the repository root:  python3 -B <this dir>/check.py
"""
import hashlib
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
PROFILE = b'LB-STRICT-TENSOR-GOLDILOCKS-2'
RELATION = b'AMB-VARS-SLOT0-TWO-TRIE-GKR-1'
RELATION_ID_STR = (b'LB/strict/tensor-gkr-shake256-m61-v2/exact-r1cs/ordered-public-digests/'
                   b'goldilocks24/poseidon/v4/L5-B32768-K15-b2/full-opening/v2')


def H(domain, parts):
    h = hashlib.shake_256()
    for p in [domain, *parts]:
        h.update(len(p).to_bytes(8, 'big') + p)
    return h.digest(64)


def keccak(data):
    out = subprocess.check_output(['cast', 'keccak', '0x' + data.hex()], text=True, timeout=5)
    return bytes.fromhex(out.strip().removeprefix('0x'))


def u64(n):
    return n.to_bytes(8, 'big')


def main():
    inp = json.loads((HERE / 'input.json').read_text())
    rust = json.loads((HERE / 'out.json').read_text())
    pol, src = inp['policy'], inp['source']
    b = bytes
    ders = [bytes.fromhex(k) for k in pol['committee_der_hex']]
    assert all(len(d) == 1974 for d in ders) and len(set(ders)) == 5
    msg = bytes.fromhex(inp['message_hex'])
    assert msg[128:160] == b(pol['destination_chain'])
    layer1 = (Path.cwd() / inp['layer1_path']).read_bytes()
    assert hashlib.sha256(layer1).hexdigest() == inp['layer1_sha256']
    v = {}
    v['roster'] = H(b'LB/committee/FIPS204-65-3of5/v1', ders)
    v['namespace'] = H(b'LB/receipt/namespace/v1', [b(pol['source_chain']), b(pol['source_amb']),
                                                    b(pol['destination_chain']), b(pol['destination_gateway'])])
    v['relation_id'] = hashlib.sha3_256(RELATION_ID_STR).digest()

    def setup_id(p, width):
        # crates/folding/src/strict.rs StrictSetup::new (matrix_seed, KAPPA=4) and ::id.
        matrix_seed = hashlib.sha3_256(b'LB/Ajtai/Goldilocks24/row-major/ChaCha20-rand0.8-ark0.4/v1' + v['relation_id']
                                       + (4).to_bytes(8, 'little') + width.to_bytes(8, 'little')
                                       + b(p['setup_seed'])).digest()
        return hashlib.sha3_256(b'LB/strict/goldilocks/setup/v1' + matrix_seed
                                + p['max_opening_coefficient'].to_bytes(8, 'little')).digest()

    def policy_id(sid):
        return H(b'LB/strict/policy/v1', [v['namespace'], u64(pol['epoch']), pol['external_finality_rule'].encode(),
                                          PROFILE, RELATION, v['relation_id'], sid, v['roster']])
    v['setup_id'] = setup_id(pol, pol['setup_width'])
    v['policy_id'] = policy_id(v['setup_id'])
    v['active_id'] = H(b'LB/strict/active/v1', [v['policy_id'], b(pol['header_hash']), b(pol['state_root'])])
    v['nonce'] = msg[32:64]
    v['message_hash'] = keccak(msg)
    v['statement_id'] = H(b'LB/strict/statement/v1', [v['policy_id'], b(pol['header_hash']), b(pol['state_root']),
                                                      msg, u64(inp['expiry'])])
    v['replay_key'] = H(b'LB/receipt/replay/v1', [v['namespace'], v['nonce'], v['message_hash']])
    acc = [bytes.fromhex(x) for x in src['account_proof']]
    sto = [bytes.fromhex(x) for x in src['storage_proof']]
    v['source_digest'] = H(b'LB/strict/original-source/v1',
                           [bytes.fromhex(src['header_rlp']), bytes.fromhex(src['account_rlp']), u64(len(acc)), *acc,
                            u64(len(sto)), *sto])
    v['signing_preimage'] = b'LB/strict/ML-DSA-65/approval/v2\0' + H(
        b'LB/strict/original-proofs/v2', [v['statement_id'], v['source_digest'], layer1, bytes.fromhex(inp['layer2_hex'])])
    rows = []
    for k, x in v.items():
        same = rust[k] == x.hex()
        rows.append({'field': k, 'bytes': len(x), 'match': same})
        assert same, k
    assert rust['layer1_bytes'] == len(layer1)
    # Negative controls: one-byte changes in each external input change the reconstructed value.
    flipped = bytearray(msg); flipped[-1] ^= 1
    assert H(b'LB/strict/statement/v1', [v['policy_id'], b(pol['header_hash']), b(pol['state_root']), bytes(flipped),
                                         u64(inp['expiry'])]) != v['statement_id']
    width_bound = rust['policy_id_with_setup_width_minus_one'] != rust['policy_id']
    # Python side of the same control: recompute setup_id/policy_id at width-5.
    w5 = setup_id(pol, pol['setup_width'] - 5)
    assert w5 != v['setup_id'] and policy_id(w5).hex() == rust['policy_id_with_setup_width_minus_one']
    return {'scope': 'Byte-exact reconstruction of strict authority values on public inputs. No signature, proof '
                     'verification, receipt, gateway or chain interaction.',
            'fields': rows, 'all_match': True,
            'layer1': {'path': inp['layer1_path'], 'sha256': inp['layer1_sha256'], 'bytes': len(layer1),
                       'role': 'accepted LB-TGK-2 D6 original; hashed as opaque bytes only'},
            'layer2': 'labelled non-proof bytes; the preimage hashes layer2 as opaque bytes and no fold is verified here',
            'setup_width_control': {'policy_id_changes_at_width_minus_5': width_bound,
                                    'how': 'width enters matrix_seed, which enters setup.id(), which enters policy_id; '
                                           'reproduced on both sides'}}


if __name__ == '__main__':
    print(json.dumps(main(), indent=2))
