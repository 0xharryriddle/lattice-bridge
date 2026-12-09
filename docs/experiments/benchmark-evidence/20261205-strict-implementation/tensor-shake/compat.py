"""Verify preserved V1 originals using only explicit legacy selection; check both crossed routes."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

out, old = map(Path, sys.argv[1:]); here=Path(__file__).resolve().parent
record=out/'compat'; record.mkdir()
lock='output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch/cpu.lock'
legacy_manifest='f9c4aad2847e66f6f7d205dd963e8ea73c1f9067c5aa865d28da0c4fcc5041f9'
def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
assert sha(old/'SHA256SUMS')==legacy_manifest
known=dict(l.split('  ',1)[::-1] for l in (old/'SHA256SUMS').read_text().splitlines())
env=dict(os.environ,RAYON_NUM_THREADS='1',OMP_NUM_THREADS='1',OPENBLAS_NUM_THREADS='1')
binary=out/'host/research_tensor_gkr'; binary_sha=sha(binary)
with (record/'results.jsonl').open('x') as ledger:
    for d in (6,8):
        fixture=out/f'proofs/depth{d}.json'; assert sha(fixture)==known[f'proofs/depth{d}.json']
        for version, flag in ((1,'--verify-legacy'),(1,'--verify'),(2,'--verify-legacy')):
            proof=(old if version==1 else out)/f'proofs/depth{d}.tgk'; digest=sha(proof)
            if version==1: assert known[f'proofs/depth{d}.tgk']==digest
            accepted=version==1 and flag=='--verify-legacy'; name=f'd{d}-v{version}-{flag[2:]}'
            root=record/name
            with proof.open('rb') as f: tag=f.read(8).decode()
            assert tag==f'LB-TGK-{version}'
            cmd=['flock','-w','360','-x',lock,'systemd-run','--user','--quiet','--scope','-p',
                 f'MemoryMax={464 if d==6 else 560}M','-p','MemorySwapMax=0','-p','TasksMax=32','--',
                 '/usr/bin/taskset','-c','11','/usr/bin/python3','-IB',str(here/'guard.py'),str(root.with_suffix('.guard.json')),'35',
                 '/usr/bin/time','-f','%M %e %x','-o',str(root.with_suffix('.time')), str(binary),flag,str(fixture),str(proof)]
            with root.with_suffix('.json').open('xb') as f, root.with_suffix('.stderr').open('xb') as err:
                code=subprocess.run(cmd,env=env,stdout=f,stderr=err).returncode
            ledger.write(json.dumps(dict(label=name,depth=d,source_frame_tag=tag,verifier_flag=flag,expected_accept=accepted,
                 actual_exit=code,binary_sha256=binary_sha,original_sha256=digest,fixture_sha256=sha(fixture)))+'\n'); ledger.flush()
            assert sha(proof)==digest
            if accepted:
                r=json.loads(root.with_suffix('.json').read_bytes()); assert code==0 and r['accepted'] is True and r['frame_tag']==tag and r['profile']=='research-tensor-gkr/v1-poseidon/all-inputs-public' and r['prove_including_evaluate_commit_open_ms'] is None
            else:
                assert code==1 and root.with_suffix('.json').stat().st_size==0 and 'Verification failed:' in root.with_suffix('.stderr').read_text(), name
