"""Recompute scope-limited metrics from actual native outputs; fail closed on a partial run."""
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
from statistics import median

here = Path(__file__).resolve().parent

def obj(p): return json.loads((here/p).read_bytes())
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()

with (here/'samples.csv').open() as f: rows=list(csv.DictReader(f))
with (here/'replay.tsv').open() as f: replay={k:(int(b),s) for k,b,s in csv.reader(f,delimiter='\t')}
checks = obj('state-checks.json'); assert len(checks)==len(replay)==3
assert Counter(r['phase'] for r in rows)=={'measured':18,'warmup':3}
assert all(r['verdict']=='accepted' for r in rows)
result=[]
for case in checks:
    k=case['case']; msgrows=[r for r in rows if r['case']==k]; measured=[r for r in msgrows if r['phase']=='measured']
    assert len(msgrows)==7 and len(measured)==6 and Counter(int(r['position']) for r in measured)=={1:2,2:2,3:2}
    assert sorted(int(r['round']) for r in measured)==[1,2,3,4,5,6]
    proof=here/'proofs'/f'{k}.og'; n=proof.stat().st_size
    assert replay[k]==(n,'accepted')
    assert all(int(r['proof_bytes'])==n==32*int(r['field_elements']) and int(r['permutations'])==case['permutations'] for r in msgrows)
    stats={}
    for tag in ['prove_ns','verify_ns']:
        times=[int(r[tag]) for r in measured]; assert min(times)>0
        stats[tag]={'median':median(times),'min':min(times),'max':max(times)}
    result.append({'case':k,'raw_bytes':case['message_bytes'],'exact_permutations_per_proof':case['permutations'],
        'timed_pairs':len(measured),'accepted_timed_pairs':len(measured),'canonical_proof_bytes':n,'proof_sha256':sha(proof),**stats})
assert not any(word in (here/'features.txt').read_text().lower() for word in ('whir','cbindgen'))
assert all(obj(p)['admitted'] and obj(p)['exit']==0 and obj(p)['memory_max']<=512*2**20 for p in ['build-guard.json','states-guard.json','measure-guard.json','replay-guard.json'])
print(json.dumps({'outcome':'native_OG_accepted_on_three_frozen_messages','source':obj('source.json'),
    'registry':obj('registry-summary.json'),'fixture_sha256':sha(here/'fixtures.tsv'),'lock_sha256':sha(here/'Cargo.lock'),
    'binary_sha256':(here/'binary.sha256').read_text().split()[0],
    'profile':'opt-level 3, no LTO, no incremental, codegen-units 16, panic abort; direct OG, no WHIR, no tracing subscriber; one logical CPU and one Rayon worker',
    'attempts':{'warmup_proofs_and_verifications':3,'timed_proofs_and_verifications':18,'separate_saved_proof_replays':3,'rejections':0},
    'timer':'std::time::Instant around upstream prove()/verify() only. Independent sponge/reference state construction, challenge derivation, state comparisons, serialization, strict decoding and disk IO excluded.',
    'wire':'Emitted OG FFI framing: one canonical little-endian 32-byte BN254 scalar per transcript element; exact OG grammar length; no public state, digest, padding or framing header counted.',
    'scope':'Permutation batches only. Public padding, inter-block sponge linkage and final digest checked by harness against independently computed 25-lane reference states. Three distinct messages, only the 82-byte account message is the seed-42 bridge input; the other two are XKCP public boundary vectors. No bridge installation, matched speedup, P128, WHIR, recursive verification, folding, gas, or end-to-end result.',
    'cases':result},indent=2))
