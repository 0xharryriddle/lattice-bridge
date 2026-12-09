"""Seal only this capture's portable source/data files, never its host-native products."""
import hashlib
from pathlib import Path
import sys

out=Path(sys.argv[1]); names=['README.md','check.py','build.sh','guard.py','link.py','public_build.py','measure.py','compat.py','seal.py','attempts.jsonl','samples.csv','run.json']
for group in ('build','source','proofs','raw','compat'):
    names.extend(p.relative_to(out).as_posix() for p in (out/group).rglob('*') if p.is_file())
assert names and len(set(names))==len(names)
records=[]
for n in sorted(names):
    p=out/n; assert p.is_file() and not p.is_symlink(); blob=p.read_bytes()
    if n in ('proofs/depth6.tgk','proofs/depth8.tgk'):
        assert blob.startswith(b'LB-TGK-2')
    else:
        text=blob.decode('utf-8')
        # Absolute user-home paths, registry/cache/checkouts, temp paths and target outputs stay private.
        private_markers=('/'+'home/', '/'+'Users/', '/'+'root/', '/.cargo/'+'registry/', '/.cargo/'+'git/checkouts/', '/'+'tmp/'+'rustc')
        if any(marker in text for marker in private_markers): raise SystemExit('private host detail in '+n)
    records.append(f'{hashlib.sha256(blob).hexdigest()}  {n}\n')
with (out/'SHA256SUMS').open('x') as f: f.writelines(records)
print(f'{len(records)} portable members; {hashlib.sha256("".join(records).encode()).hexdigest()}  SHA256SUMS')
