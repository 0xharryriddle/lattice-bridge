"""Select actual image members and bound allocation *before* tar extraction."""
import collections
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys

out = Path(sys.argv[1])
root = 'home/sage/sage/'
local = root + 'local/'
site = local + 'var/lib/sage/venv-python3.12/lib/python3.12/site-packages/'
# Keep complete installed Sage/SciPy/NumPy Python and native modules; omit build
# products, caches, unrelated notebook assets, and system credentials/services.
def wanted(n, typ, mode):
    p = n.split('/')
    if '__pycache__' in p or 'wheels' in p or n.endswith(('.pyc', '.pyo', '.a')): return False
    if typ not in ('0', '1', '2', '5') or mode & 0o6000: return False
    if n.startswith(root):
        if n.startswith(tuple(local + x for x in ('include/', 'share/mathjax/', 'share/cmake-', 'share/info/', 'share/man/'))): return False
        if n.startswith(tuple(site + x for x in ('notebook/static/', 'jupyterlab/static/', 'debugpy/', 'babel/locale-data/', 'pythran/pythonic/'))): return False
        return True
    if n in ('bin','lib','lib64','sbin','usr/bin/sage','usr/bin/sagemath'): return True
    if n.startswith(('etc/alternatives/', 'etc/python3.12/')) or n in ('etc/ld.so.cache','etc/passwd','etc/group','etc/nsswitch.conf','etc/os-release','etc/localtime'): return True
    if n.startswith('usr/bin/'):
        return n.split('/')[-1] in set('awk basename bash cat chmod cmp cp cut dash date dirname echo env expr file find getconf grep head hostname id ls ln locale mawk mkdir mktemp mv nproc perl prlimit printf pwd python3 python3.12 readlink realpath rm rmdir sed sh sleep sort stat tail tar tee test touch tr true uname which which.debianutils xargs'.split())
    return n.startswith(('usr/lib64/', 'usr/lib/locale/', 'usr/lib/python3.12/', 'usr/lib/os-release', 'usr/share/zoneinfo/')) or (n.startswith('usr/lib/x86_64-linux-gnu/') and not n.startswith(tuple('usr/lib/x86_64-linux-gnu/'+x for x in ('perl/', 'perl-base/', 'libasan', 'libhwasan', 'libtsan', 'libubsan', 'liblsan'))))

state = {}
for i in range(10):
    with gzip.open(out / f'members-{i}.jsonl.gz','rt') as f:
        for line in f:
            n,t,z,link,mode = json.loads(line)
            if '.wh.' in n.split('/')[-1]: raise SystemExit('unexpected OCI whiteout; this selector only admits the verified no-whiteout image')
            state[n] = (i,t,z,link,mode)
keep = {n for n,(_,t,_,_,mode) in state.items() if t != '5' and wanted(n,t,mode)}
for n in list(keep):
    _,t,_,link,_ = state[n]
    if t == '1':
        if link not in state or state[link][1] != '0': raise SystemExit('unsupported OCI hardlink')
        keep.add(link)
for n in list(keep):
    while '/' in n:
        n = n.rsplit('/',1)[0]
        if n not in state or state[n][1]!='5': raise SystemExit('unexpected non-directory path parent')
        keep.add(n)
fr = os.statvfs(out).f_frsize
per = []; total_bound = 0
for i in range(10):
    group = sorted(n for n in keep if state[n][0] == i)
    data = b''.join(n.encode()+b'\0' for n in group)
    (out / f'keep-{i}.names').write_bytes(data)
    file_bytes = sum(state[n][2] for n in group)
    # One block even for empty files and symlinks, plus slack for directory indices.
    blocks = sum(max(1,(state[n][2]+fr-1)//fr)*fr for n in group) + len(group)*128
    total_bound += blocks
    per.append({'layer':i,'members':len(group),'sum_regular_bytes':file_bytes,'selection_sha256_nul_separated_names':hashlib.sha256(data).hexdigest()})
used = sum(p.stat().st_blocks*512 for p in out.iterdir())
safety = 32 << 20
result = {'selected':per,'selected_file_bytes':sum(x['sum_regular_bytes'] for x in per),'selected_members':len(keep),'allocation_projection_with_slack':total_bound+safety,'existing_scratch_allocated_bytes':used,'projected_peak_bytes':used+total_bound+safety,'peak_cap_bytes':3<<30,'available_before_extract':shutil.disk_usage(out).free}
print(json.dumps(result, indent=2)); (out / 'selection.json').write_text(json.dumps(result,indent=2)+'\n')
if used+total_bound+safety>3<<30 or shutil.disk_usage(out).free-total_bound-safety<2<<30: raise SystemExit('selection failed resource gate: no extraction authorized')
