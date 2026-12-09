"""Validate the CSV, original JSON, retained frames and source archive. Print canonical summary JSON."""
import csv
import hashlib
import json
import math
import statistics as st
import sys
import tarfile
from pathlib import Path

if len(sys.argv) < 2 or sys.argv[2:] not in ([], ['--require-binary']):
    sys.exit('usage: check.py CAPTURE [--require-binary]')
out = Path(sys.argv[1]); raw = out/'raw'; build = out/'build'
def read_json(f): return json.loads(f.read_bytes())
def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()
def integer(b): return int.from_bytes(b,'big')
def timings(values, complete):
    if not values: return None
    return dict(n=len(values), min=min(values), max=max(values),
                median=st.median(values) if complete else None,
                sample_sd=st.stdev(values) if complete else None)

def frame(original, r):
    data = original.read_bytes(); size = len(data)
    assert data.startswith(b'LB-TGK-1') and size==r['original_bytes']
    root=data[8:72]; off=size-r['opening_bytes']; assert data[off:off+8]==b'LB-TPC-1'
    n=r['input_wires']; logn=(n-1).bit_length(); rows=1<<(logn//2); cols=1<<(logn-logn//2)
    width=4*cols; h=width.bit_length()-1; pos=off+8
    start=pos
    for role in b'PUV':
        assert data[pos]==role; pos+=1+16*cols
    combos=pos-start; start=pos
    for i in range(rows):
        assert data[pos]==ord('R') and integer(data[pos+1:pos+5])==i
        line=data[pos+5:pos+5+16*cols]; used=max(0,min(cols,n-i*cols))
        assert len(line)==16*cols and not any(line[16*used:])
        pos+=5+16*cols
    public_bytes=pos-start; start=pos; seen=[]
    base=b'LB-RESEARCH-TENSOR-FP2-RS4-v1'; suffix=bytes([logn])+n.to_bytes(4,'big')
    while pos<size:
        assert data[pos]==ord('C'); qi=data[pos+1:pos+5]; q=integer(qi); assert q<width
        word=data[pos+5:pos+5+rows*16]; pos+=5+rows*16
        node=hashlib.shake_256(base+b'L'+suffix+qi+word).digest(64); idx=q
        for level in range(1,h+1):
            sib=data[pos:pos+64]; pos+=64; assert len(sib)==64
            node=hashlib.shake_256(base+b'N'+suffix+bytes([level])+(sib+node if idx&1 else node+sib)).digest(64); idx//=2
        assert node==root
        seen.append(q)
    assert pos==size and rows==r['disclosed_rows'] and len(seen)==r['query_draws']==334
    return dict(frame_sha256=sha(original),root_shake256_512=root.hex(),whole_frame_bytes=size,
                frame_tag_and_root_bytes=72,gkr_arithmetic_bytes=off-72,opening_bytes=size-off,
                opening_tag_bytes=8,three_combination_rows_bytes=combos,original_disclosed_rows_bytes=public_bytes,
                authenticated_draws_bytes=size-start, rows=rows,coefficients_per_row=cols,
                padded_input_capacity=rows*cols,encoded_columns=width,merkle_path_height=h,
                shared_draws=len(seen),distinct_columns=len(set(seen)),repeated_draws=len(seen)-len(set(seen)),
                independently_rehashed_paths=len(seen), terminal_points=2)

def byfields(path):
    return dict(item.split('=',1) for item in path.read_text().split())
manifest=dict(line.split('  ',1)[::-1] for line in (build/'sources.sha256').read_text().splitlines())
with tarfile.open(build/'sources.tar.gz') as tar:
    assert set(tar.getnames())==set(manifest)
    for member in tar.getmembers():
        with tar.extractfile(member) as f:
            assert hashlib.file_digest(f,'sha256').hexdigest()==manifest[member.name]
selected=read_json(build/'selected.json'); assert not selected['evm_relation']['cargo_fresh'] and not selected['devirgo']['cargo_fresh']
binary, recorded_path = (build/'binary.sha256').read_text().rstrip('\n').split('  ')
assert len(binary)==64 and all(c in '0123456789abcdef' for c in binary) and Path(recorded_path).name=='research_tensor_gkr'
executable = out/'research_tensor_gkr'
if executable.exists() or executable.is_symlink():
    if sha(executable) != binary: sys.exit('captured binary SHA-256 mismatch')
elif sys.argv[2:]:
    sys.exit('required native research_tensor_gkr binary is absent')
else:
    print('Source/data-only check: validating the recorded binary digest; no executable was supplied or run.', file=sys.stderr)
attempts=list(map(json.loads,(out/'attempts.jsonl').read_text().splitlines()))
with (out/'samples.csv').open(newline='') as f: samples=list(csv.DictReader(f))
success=[a for a in attempts if a['exit_code']==0]; assert len(samples)==len(success)
accepted={}; guards=[]; refusals=[]; labels=set(); last_order=0
for a in attempts:
    label=a['label']; assert label not in labels; labels.add(label)
    assert a['order']>=last_order; last_order=a['order']
    g=read_json(raw/f'{label}.guard.json'); guards.append(g); assert g['exit_code']==a['exit_code']
    assert g['ram_floor_bytes']==1181116007 and g['disk_floor_bytes']==2147483648
    assert g['cpu_affinity']==[11] and g['swap_max_bytes']==0 and not g['memory_events']['oom_kill']
    assert a['binary_sha256']==binary and a['seed']==42 and a['variant']=='basic'
    fixture=out/f'proofs/depth{a["depth"]}.json'
    assert a['fixture_sha256']==sha(fixture)==manifest[f'fixtures/evm-bridge/{fixture.name}']
    assert read_json(fixture)==dict(seed=42, depth=a['depth'], variant='basic')
    if a['exit_code']!=0:
        refused=not g['admitted']; assert a['exit_code']!=75 or 'stop_reason' in g
        if refused: assert not (raw/f'{label}.json').stat().st_size and not (raw/f'{label}.time').exists()
        refusals.append(dict(label=label,order=a['order'],exit_code=a['exit_code'],launched=g['admitted'],reason=g.get('stop_reason')))
        continue
    assert g['admitted'] and g['min_sampled_available_mem_bytes']>=g['ram_floor_bytes'] and g['min_sampled_available_disk_bytes']>=g['disk_floor_bytes']
    r=read_json(raw/f'{label}.json'); peak,wall,exitcode=(raw/f'{label}.time').read_text().split()
    assert exitcode=='0' and int(peak)==a['process_peak_rss_kib'] and float(wall)==a['process_elapsed_s']
    assert r['accepted'] is True and r['depth']==a['depth'] and r['input_wires']==r['public_wires']>0 and r['expected_zero_outputs']>0
    assert (r['prove_including_evaluate_commit_open_ms'] is None)==(a['mode']=='replay')
    assert all(math.isfinite(x) and x>=0 for k,x in r.items() if k.endswith('_ms') and x is not None)
    cell=(a['mode'],a['block'],a['depth']); assert cell not in accepted; accepted[cell]=(a,r)
for a,s in zip(success,samples,strict=True):
    r=accepted[(a['mode'],a['block'],a['depth'])][1]
    assert s=={k:str(v) if v is not None else '' for k,v in {**a,**r}.items()}
expected=[('measure',i,d) for i in range(1,11) for d in ((6,8) if i%2 else (8,6))]
expected[2:2]=[('replay',1,6),('replay',1,8)]
assert [(a['mode'],a['block'],a['depth']) for a in attempts]==[expected[a['order']-1] for a in attempts]
assert list(accepted)==expected[:len(accepted)]

bydepth={}
for d in (6,8):
    runs=[(a,r) for (m,i,dd),(a,r) in accepted.items() if dd==d and m=='measure']
    complete=len(runs)==10; ref=accepted['measure',1,d][1]; fw=frame(out/f'proofs/depth{d}.tgk',ref)
    audit=accepted['replay',1,d]; immutable=('profile','input_wires','public_wires','expected_zero_outputs','original_bytes','opening_bytes','disclosed_rows','query_draws')
    assert all(all(r[k]==ref[k] for k in immutable) for _,r in runs+[audit])
    digests=sorted(set(a['proof_sha256'] for a,r in runs))
    assert audit[0]['proof_sha256']==fw['frame_sha256']==runs[0][0]['proof_sha256']
    const={k:ref[k] for k in immutable}; bydepth[str(d)]=dict(planned=10,accepted_prove_and_verify=len(runs),complete=complete,
        **const, frame=fw, distinct_measured_frame_digests=digests,independent_replay={'accepted':True,'label':audit[0]['label'],
            'verified_sha256':audit[0]['proof_sha256'],'original_verify_ms':audit[1]['verify_original_ms'],'generated_new_proof':False},
        measured_ms={k:timings([r[k] for _,r in runs],complete) for k in ref if k.endswith('_ms')},
        process_peak_rss_kib=timings([a['process_peak_rss_kib'] for a,_ in runs],complete))

example='crates/evm-relation-bench/examples/research_tensor_gkr.rs'; host=read_json(out/'host.json')
build_guards=[read_json(build/f'{k}.guard.json') for k in ('cargo','link')]; assert all(g['admitted'] and g['exit_code']==0 and not g['memory_events']['oom_kill'] for g in build_guards)
good=[g for g in guards+build_guards if g['admitted']]
print(json.dumps(dict(profile='LB-TGK-1 / LB-TPC-1, all real fixture inputs public',
    scope='Local synthetic component GKR and tensor PCS only; no P128, folding, chain authentication, hidden input, network or settlement claim.',
    fixtures=2, attempted_slots_including_replay_and_refusals=len(attempts), planned_measurements=20,
    accepted_measurements=len(success)-2, accepted_fresh_process_replays=2,refused_or_failed=refusals,
    build=dict(base_commit=(build/'toolchain.txt').read_text().splitlines()[-1],captured_working_tree=True,
        rustc=(build/'toolchain.txt').read_text().splitlines()[0],profile='release; opt-level=3, fat LTO, codegen-units=1, target-cpu=native, stripped debuginfo',
        cpu=host['model_name'],linux_release=host['linux_release'],cpu_affinity=[11],rayon_threads=1, binary_sha256=binary,
        example_sha256=manifest[example],source_manifest_sha256=sha(build/'sources.sha256'),source_archive_sha256=sha(build/'sources.tar.gz'),
        library_graph=byfields(build/'cargo.time'),binary_link=byfields(build/'link.time')),
    host_guards=dict(sample_interval_s=0.2,required_ram_floor_bytes=1181116007,required_disk_floor_bytes=2147483648,
        min_sampled_available_mem_bytes_during_admitted_operations=min(g['min_sampled_available_mem_bytes'] for g in good),
        min_sampled_available_disk_bytes_during_admitted_operations=min(g['min_sampled_available_disk_bytes'] for g in good),
        max_build_scope_memory_peak_bytes=max(g['scope_memory_peak_bytes'] for g in build_guards),
        max_run_scope_memory_peak_bytes=max(g['scope_memory_peak_bytes'] for g in guards),oom_kills=sum(g['memory_events']['oom_kill'] for g in guards+build_guards)),
    depth=bydepth),indent=2))
