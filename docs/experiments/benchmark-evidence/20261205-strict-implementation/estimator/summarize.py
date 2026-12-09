"""Join actual estimator results and statement timings to the frozen Table S3 display."""
import csv
import json
from pathlib import Path
import re
import sys

here = Path(__file__).resolve().parent
frozen = Path(sys.argv[1]); data = json.loads((here/'estimates.json').read_text()); log = (here/'stderr.log').read_text()
expected = [('s3-degree-variant',2048,1,65536), ('s3-target',4096,1,65536), ('s3-rank-variant',4096,2,65536), ('five-ring-columns',4096,1,20480), ('one-coordinate-past-five',4096,1,20481), ('two-ring-columns',4096,1,8192)]
assert data['estimator_executed'] and data['kind']=='pinned_sage_estimator' and data['runtime']['sage']=='10.10'
assert data['upstream_commit']=='67e4e7d7f658b572128c22698a0fb6226e1e8358'
assert data['upstream_source_zip_sha256']=='cad30adae2fab7ed6015cb3ed4e31e4b09feb9d0a3dd345bfd816f9643521cd9'
assert [(r['scenario'],r['ring_degree'],r['module_rank'],r['coordinate_width_scenario']) for r in data['scenarios']]==expected
calls=data['requested_estimator_calls']; assert calls==['SIS.lattice(P)','SIS.lattice(P, red_cost_model=RC.ADPS16)','SIS.lattice(P, red_cost_model=ADPS16(mode="quantum"))']
recorded = [tuple(map(int,m)) for m in re.findall(r'^sis_call_ns (\d+) (\d+) (\d+)$', log, re.M)]
assert [t[0] for t in recorded]==list(range(1,19)) and all(w>0 and c>=0 for _,w,c in recorded)
assert 'CapEff=0, NoNewPrivs=1, only loopback, read-only root/work/observer' in log
observed = iter(recorded); rows=[]
ref = json.loads((frozen/'run.json').read_text())['paper_table_comparison']
s3 = {(r['degree'],r['rank']):r['paper_display'] for r in ref['rows']}
for r in data['scenarios']:
    par=r['parameters']; d=r['ring_degree']; rank=r['module_rank']; cw=r['coordinate_width_scenario']; table=s3[d,rank] if r['scenario'].startswith('s3-') else None
    assert par['n']==d*rank and par['m']==d*((cw+d-1)//d) and par['norm']==2 and par['length_bound']==2*65536*546000000
    assert par['q_decimal']=='340282366920937405690175932772082720769' and par['tag']==r['scenario']
    assert tuple(r['estimates'])==tuple(calls)
    for j,(call,v) in enumerate(r['estimates'].items()):
        ordinal,w,c=next(observed); raw=v['raw_fields']; finite=v['finite_rop']; b=int(raw['beta']); dim=int(raw['d']); bits=v['log2_rop']; assert (bits is not None)==finite and 0<b<=dim<=par['m']
        assert raw['tag']=='euclidean' and (raw['rop']!='+Infinity')==finite and (raw['red']!='+Infinity')==(v['log2_red'] is not None)
        row={'ordinal':ordinal,'scenario':r['scenario'],'degree':d,'rank':rank,'assumed_coordinate_width':cw,'flattened_m':par['m'],'model':('MATZOV/default','ADPS16/classical','ADPS16/quantum')[j],'call':call,'finite_rop':finite,'estimator_beta':b,'estimator_dimension':dim,'log2_rop':bits,'log2_red':v['log2_red'],'wall_ns':w,'process_cpu_ns':c,'finite_default_MATZOV_extrapolation_past_fitted_beta_1024':bool(finite and j==0 and b>1024),'same_case_as_Table_S3':table is not None,'S3_width':table[0] if table else None,'S3_beta':table[1] if table else None,'dimension_minus_S3_width':dim-table[0] if table else None,'beta_minus_S3_beta':b-table[1] if table and finite else None,'S3_displayed_log2_cost_same_model':table[j+1] if table and j else None,'log2_rop_minus_displayed_S3_same_model':round(bits-table[j+1],9) if table and j and finite else None,'rounded_log2_rop_minus_displayed_S3_same_model':round(bits)-table[j+1] if table and j and finite else None}
        rows.append(row)
with (here/'calls.csv').open('w',newline='') as f:
    writer=csv.DictWriter(f,fieldnames=rows[0]); writer.writeheader();writer.writerows(rows)
print(f'{len(data["scenarios"])} scenarios, {len(rows)} real calls, {sum(r["finite_rop"] for r in rows)} finite rop; {len(recorded)} positive wall intervals and {sum(c==0 for _,_,c in recorded)} observed zero CPU-clock deltas. Explicit S3 cost comparisons: {sum(r["S3_displayed_log2_cost_same_model"] is not None for r in rows)}.')
