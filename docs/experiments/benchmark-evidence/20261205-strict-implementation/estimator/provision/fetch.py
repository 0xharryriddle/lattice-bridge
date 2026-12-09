"""Anonymous HTTPS retrieval of the pinned linux/amd64 image's unique layer bytes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import urllib.error
import urllib.request

manifest_path, dest = map(Path, sys.argv[1:])
manifest = manifest_path.read_bytes()
assert hashlib.sha256(manifest).hexdigest() == '4562582e9da21605ce1507932effb548d44888ed9e35ec768616049e6776391d'
layers = {x['digest'].split(':')[1]: x['size'] for x in json.loads(manifest)['layers']}
assert sum(layers.values()) + (1 << 20) <= int(1.55 * 2**30)
reserve = 2 << 30

def guard():
    mem = int(next(s.split()[1] for s in Path('/proc/meminfo').read_text().splitlines() if s.startswith('MemAvailable:'))) * 1024
    if mem < 1.1 * 2**30 + (16 << 20) or shutil.disk_usage(dest).free < reserve + (16 << 20):
        raise SystemExit('host headroom gate closed')

def urlopen(req):
    try:
        return urllib.request.urlopen(req, timeout=60)
    except urllib.error.HTTPError as exc:
        raise SystemExit(f'public registry HTTP {exc.code}; no credentials requested from the host') from None

repo = 'sagemath/sagemath'
with urlopen('https://auth.docker.io/token?service=registry.docker.io&scope=repository:' + repo + ':pull') as res:
    bearer = json.loads(res.read(32768))['token']
for digest, size in layers.items():
    guard()
    f = dest / (digest + '.tgz')
    offset = f.stat().st_size if f.exists() else 0
    if offset > size or shutil.disk_usage(dest).free < reserve + size - offset + (16 << 20):
        raise SystemExit('invalid partial blob size or insufficient disk for the compressed blob')
    h = hashlib.sha256()
    if offset:
        with f.open('rb') as old:
            h = hashlib.file_digest(old, 'sha256')
    if offset < size:
        req = urllib.request.Request('https://registry-1.docker.io/v2/' + repo + '/blobs/sha256:' + digest)
        req.add_unredirected_header('Authorization', 'Bearer ' + bearer)
        if offset:
            req.add_header('Range', f'bytes={offset}-')
        with urlopen(req) as res:
            if (res.status != (206 if offset else 200) or int(res.headers['Content-Length']) != size - offset
                or (offset and res.headers['Content-Range'] != f'bytes {offset}-{size-1}/{size}')):
                raise SystemExit('refusing to duplicate or over-read blob data')
            with f.open('ab') as out:
                while chunk := res.read(min(size-offset, 1 << 20)):
                    out.write(chunk)
                    h.update(chunk)
                    offset += len(chunk)
                    if offset // (8 << 20) != (offset-len(chunk)) // (8 << 20):
                        guard()
    if offset != size or h.hexdigest() != digest:
        raise SystemExit('blob size or SHA-256 mismatch; do not retry unauthenticated data')
    print(f'authenticated {digest} {size}', flush=True)
print('unique compressed layer bytes', sum(layers.values()))
