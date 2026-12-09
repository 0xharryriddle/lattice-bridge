"""From repo root: measure.py CAPTURE [--resume]. Never rerun a completed cell."""
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
out = Path(sys.argv[1]); binary = out/'host/research_tensor_gkr'
lock = 'output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch/cpu.lock'
resume = sys.argv[2:] == ['--resume']
assert (not sys.argv[2:] or resume) and binary.is_file()
ledger = out/'attempts.jsonl'
assert ledger.is_file() == resume
previous = list(map(json.loads, ledger.read_text().splitlines())) if resume else []
raw = out/'raw'; raw.mkdir(exist_ok=True)
proofs = out/'proofs'; proofs.mkdir(exist_ok=True)

def sha(path):
    with path.open('rb') as fh:
        return hashlib.file_digest(fh, 'sha256').hexdigest()

binary_sha = sha(binary)
os.environ.update(RAYON_NUM_THREADS='1', OMP_NUM_THREADS='1', OPENBLAS_NUM_THREADS='1')
assert all(a['binary_sha256'] == binary_sha for a in previous)
schedule = [('measure',i,d) for i in range(1,11) for d in ((6,8) if i%2 else (8,6))]
schedule[2:2] = [('replay',1,6),('replay',1,8)]
completed = {(a['mode'],a['block'],a['depth']) for a in previous if a['exit_code']==0}
with ledger.open('a' if resume else 'x') as attempts, (out/'samples.csv').open('a' if resume else 'x', newline='') as tab:
    writer = None
    for idx,(mode,block,depth) in enumerate(schedule,1):
        if (mode,block,depth) in completed: continue
        fixture = proofs/f'depth{depth}.json'
        label = f'{mode}-r{block:02}-d{depth}'
        prior = sum(a['order']==idx for a in previous)
        if prior: label += f'-attempt{prior+1}'
        saved = proofs/f'depth{depth}.tgk' if block == 1 else raw/f'{label}.tgk'
        if mode=='replay':
            pre = sha(saved)
        else:
            assert not saved.exists()
        guard = raw/f'{label}.guard.json'
        stdout = raw/f'{label}.json'; stderr = raw/f'{label}.stderr'; timing = raw/f'{label}.time'
        cmd = ['flock','-w','360','-x',lock,'systemd-run','--user','--quiet','--scope','-p',
               f'MemoryMax={464 if depth==6 else 560}M','-p','MemorySwapMax=0','-p','TasksMax=32','--',
               '/usr/bin/taskset','-c','11','/usr/bin/python3','-IB',str(here/'guard.py'),str(guard),'35',
               '/usr/bin/time','-o',str(timing),'-f','%M %e %x',str(binary)]
        if mode=='replay': cmd.append('--verify')
        cmd.extend([str(fixture),str(saved)])
        e=dict(order=idx,mode=mode,block=block,depth=depth,seed=42,variant='basic',label=label,
               fixture_sha256=sha(fixture),binary_sha256=binary_sha)
        with stdout.open('xb') as f, stderr.open('xb') as err:
            e['exit_code'] = subprocess.run(cmd, stdout=f, stderr=err).returncode
        if e['exit_code'] == 0:
            row = json.loads(stdout.read_bytes())
            assert row['accepted'] is True and row['depth']==depth and row['input_wires']==row['public_wires']>0 and row['expected_zero_outputs']>0
            assert row['profile']=='research-tensor-gkr/v2-shake256/all-inputs-public' and row['frame_tag']=='LB-TGK-2'
            assert (row['prove_including_evaluate_commit_open_ms'] is None) == (mode=='replay')
            assert row['original_bytes']==saved.stat().st_size
            peak,wall,code=timing.read_text().split(); assert code=='0'
            e.update(proof_sha256=sha(saved),process_peak_rss_kib=int(peak),process_elapsed_s=float(wall))
            assert mode!='replay' or e['proof_sha256']==pre
            sample = {**e, **{k:v for k,v in row.items() if k!='depth'}}
            if writer is None:
                writer=csv.DictWriter(tab, fieldnames=sample)
                if not tab.tell(): writer.writeheader()
            writer.writerow(sample); tab.flush()
        attempts.write(json.dumps(e)+'\n'); attempts.flush()
        if e['exit_code']:
            print(f'{label}: exit {e["exit_code"]}; see raw record', file=sys.stderr)
            sys.exit(e['exit_code'])
        if block>1: saved.unlink()  # Only after its unique run record and digest are durable.
