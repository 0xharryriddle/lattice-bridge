"""Validate the exported reference states against the frozen message/digest pairs before proving."""
import csv
import hashlib
import json
from pathlib import Path

here = Path(__file__).resolve().parent
fixture = here/'fixtures.tsv'
assert hashlib.sha256(fixture.read_bytes()).hexdigest() == 'a4cf6fc57d855cb6eb8cfd8467d0cd3de55f6495f6b30b8691ec541d04cfe514'
with fixture.open() as f:
    frozen = {k:(bytes.fromhex(m), bytes.fromhex(d)) for k,m,d in csv.reader(f,delimiter='\t')}
with (here/'states.tsv').open() as f:
    states = list(csv.DictReader(f, delimiter='\t'))
assert len(frozen) == 3 and len(states) == 5
out = []
for name,(msg,digest) in frozen.items():
    rows = [r for r in states if r['case']==name]
    padded = bytearray(136*(len(msg)//136+1)); padded[:len(msg)] = msg
    padded[len(msg)] ^= 1; padded[-1] ^= 128
    assert len(rows)*136 == len(padded)
    previous = bytes(200)
    for i,r in enumerate(rows):
        block = bytes.fromhex(r['padded_rate_block_hex'])
        assert block == padded[i*136:(i+1)*136] and int(r['block_zero_based']) == i and int(r['message_bytes']) == len(msg)
        before = bytes.fromhex(r['input_25le_hex']); after = bytes.fromhex(r['output_25le_hex'])
        assert len(before)==len(after)==200 and before == bytes(x^y for x,y in zip(previous,block+bytes(64),strict=True))
        assert r['final_digest_hex'] == digest.hex()
        previous = after
    assert previous[:32] == digest
    out.append({'case':name, 'message_bytes':len(msg), 'permutations':len(rows), 'padding_offset_in_last_rate_block':len(msg)%136,
                'suffix_hex':bytes(padded[len(msg):]).hex(), 'digest_hex':digest.hex(), 'chained_full_state_and_digest_match':True})
print(json.dumps(out, indent=2))
