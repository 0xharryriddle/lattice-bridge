"""Validate the one public AMB fixture TSV without a proving key, RPC or product build."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def rlp(value):
    if isinstance(value, list):
        tag, payload = 192, b''.join(map(rlp, value))
    else:
        tag, payload = 128, value
        if len(payload) == 1 and payload[0] < 128:
            return payload
    n = len(payload)
    if n < 56:
        return bytes([tag + n]) + payload
    size = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([tag + 55 + len(size)]) + size + payload


def keccak(data):
    # cast keccak is a local hash function; it does not use a node or chain.
    return bytes.fromhex(subprocess.check_output(['cast', 'keccak', '0x' + data.hex()], text=True, timeout=5).strip().removeprefix('0x'))


def check(path):
    labels = ['header-rlp', 'source-amb', 'nonce-slot-zero', 'slot', 'account-leaf', 'storage-leaf', 'vars']
    with path.open() as f:
        rows = [(label, bytes.fromhex(msg), bytes.fromhex(d)) for label, msg, d in csv.reader(f, delimiter='\t')]
    assert [r[0] for r in rows] == labels and [len(r[1]) for r in rows] == [500, 20, 64, 32, 108, 69, 256]
    for _, msg, d in rows:
        assert len(d) == 32 and keccak(msg) == d
    header, address, slot0, slot, account, storage, vars_ = [r[1] for r in rows]
    _, account_key, mapped, storage_key, state_root, storage_root, word = [r[2] for r in rows]
    assert address == bytes([0x11]) * 20 and slot0 == bytes(64) and slot == mapped
    assert [int.from_bytes(vars_[i:i+32], 'big') for i in range(0, len(vars_), 32)] == [32, 0, 1, 2, 9, 15, 192, 0]
    assert word.hex() == '00979c1a7ccb690a5dc7bab3091818eee602f8201e7e6d87b6074df713ed32d5'
    assert word[:1] == b'\x00' and len(word.lstrip(b'\x00')) == 31
    assert storage == rlp([b'\x20' + storage_key, rlp(word[1:])])
    account_rlp = rlp([b'\x01', b'', storage_root, keccak(b'\x00')])
    assert account == rlp([b'\x20' + account_key, account_rlp])
    empty_root = keccak(b'\x80')
    assert header == rlp([bytes(32), keccak(b'\xc0'), bytes(20), state_root, empty_root, empty_root, bytes(256),
                          b'', b'', (30_000_000).to_bytes(4, 'big'), b'', b'', b'', bytes(32), bytes(8)])
    jobs = [dict(name=k, message_bytes=len(msg), digest_hex=d.hex(), padded_permutations=len(msg)//136+1)
            for k, msg, d in rows]
    # One account node and one storage node. The fixed 39 already includes the signature count.
    fixed = 8 + 8 + 5*4 + 2 + 1
    subtotal = fixed + 2*4 + sum(map(len, (vars_, header, account_rlp, account, storage)))
    outer = {k: subtotal + k*(1+3309) for k in (3, 4, 5)}
    return dict(fixture='amb::tests::fixed_instance_checks_original_vars_and_public_statement_id',
                tsv_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), jobs=jobs,
                strict_envelope_layout=dict(account_rlp_bytes=len(account_rlp), nonproof_bytes_by_quorum=outer,
                                            separate_policy_digest_bytes=0, provisioned_der_key_bytes=5*(22+1952),
                                            full_receipt_bytes_measured=None),
                total_permutations=sum(j['padded_permutations'] for j in jobs), native_proof_checked_by_this_script=False)


if __name__ == '__main__':
    if not __debug__:
        sys.exit('run without -O: structural checks are assertions')
    print(json.dumps(check(Path(__file__).with_name('fixtures.tsv')), indent=2))
