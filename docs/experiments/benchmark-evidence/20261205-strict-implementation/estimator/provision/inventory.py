"""Count uncompressed bytes, authenticate OCI diff IDs, and enumerate without extracting."""
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile

manifest_path, dest = map(Path, sys.argv[1:])
manifest = json.loads(manifest_path.read_bytes())
config = (dest / 'config.json').read_bytes()
assert hashlib.sha256(config).hexdigest() == manifest['config']['digest'].split(':')[1]
diffs = json.loads(config)['rootfs']['diff_ids']
summary = []
for i, (desc, diff) in enumerate(zip(manifest['layers'], diffs, strict=True)):
    p = dest / (desc['digest'].split(':')[1] + '.tgz')
    count = size = total = 0
    ty = Counter()
    h = hashlib.sha256()
    class Source:
        def read(self, n):
            global total
            b = stream.read(n)
            total += len(b)
            if total > (9 << 30):
                raise SystemExit('decompressed tar exceeds preflight safety ceiling')
            h.update(b)
            return b
    with subprocess.Popen(['/usr/bin/pigz', '-p', '1', '-dc', str(p)], stdout=subprocess.PIPE) as gzip_proc, gzip.open(dest / f'members-{i}.jsonl.gz', 'wt', compresslevel=1) as names:
        stream = gzip_proc.stdout
        src = Source()
        with tarfile.open(fileobj=src, mode='r|', bufsize=1 << 16, stream=True) as tar:
            for m in tar:
                if m.name.startswith('/') or '..' in m.name.split('/') or '\0' in m.name: raise SystemExit('unsafe tar member path')
                t = m.type.decode('ascii')
                names.write(json.dumps([m.name, t, m.size, m.linkname, m.mode], separators=(',', ':')) + '\n')
                ty[t] += 1
                count += 1
                size += m.size
        while src.read(1 << 20): pass
        assert gzip_proc.wait() == 0 and 'sha256:' + h.hexdigest() == diff
    summary.append({'layer':i,'compressed_sha256':desc['digest'].split(':')[1], 'compressed_bytes':desc['size'], 'verified_uncompressed_sha256':h.hexdigest(), 'uncompressed_tar_bytes':total,'sum_member_sizes':size,'members':count,'typeflags':dict(ty)})
    print(i, total, size, count, flush=True)
(dest / 'inventory.json').write_text(json.dumps(summary, indent=2) + '\n')
