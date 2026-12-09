"""Quarantine only Cargo.lock's public crates; authenticate release checksums from the official sparse index.

No cargo/build script runs here. The sparse index contains versioned public metadata, not secrets.
The replay accepts the frozen compact index as input; missing archives still require explicit --online.
"""
import argparse
from collections import defaultdict
import csv
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import ssl
import tomllib
import urllib.parse
import urllib.request

p = argparse.ArgumentParser()
p.add_argument('cache', type=Path, help='read-only public crates.io registry/cache/<index>')
p.add_argument('--online', action='store_true', help='allow bounded, unauthenticated-client public HTTPS GETs only')
p.add_argument('--admit', metavar='CRATE@VERSION', help='stage one non-yanked candidate for offline cargo update; not a final lock')
a = p.parse_args()
here = Path(__file__).resolve().parent
s = here / 'scratch'
reg = s / 'home/registry'
key = 'index.crates.io-1949cf8c6b5b557f'
idx, dst = reg/'index'/key, reg/'cache'/key
for d in (idx, dst): d.mkdir(parents=True, exist_ok=True)
ledger = s/'https.jsonl'
public = here/'resolved-index.jsonl'
prior = [json.loads(row) for row in ledger.read_text().splitlines()] if ledger.exists() else []
network = sum(e['bytes'] for e in prior)
# Leave at least 10 MiB of transport headroom under the 115 MiB assigned allowance.
network_limit = 105 * 2**20

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args): return None

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                     urllib.request.HTTPSHandler(context=ssl.create_default_context()))

def fetch(url):
    global network
    u = urllib.parse.urlsplit(url)
    assert a.online and u.scheme == 'https' and u.netloc in {'index.crates.io', 'static.crates.io'} and not u.query and not u.fragment
    limit = min(network_limit - network, 15 * 2**20)
    assert limit > 0
    data = bytearray()
    status = None
    content_encoding = ''
    try:
        req = urllib.request.Request(url, headers={'User-Agent':'offline-public-crate-pin/1', 'Accept-Encoding':'gzip'})
        with opener.open(req, timeout=15) as f:
            status = f.status
            assert status == 200 and f.url == url
            assert int(f.headers.get('Content-Length', 0)) <= limit
            content_encoding = f.headers.get('Content-Encoding', 'identity')
            while len(data) < limit:
                chunk = f.read(min(65536, limit-len(data)))
                if not chunk: break
                data.extend(chunk)
            assert len(data) < limit, 'HTTP byte allowance reached'
    finally:
        network += len(data)
        with ledger.open('a') as f:
            print(json.dumps({'url':url,'status':status,'bytes':len(data),'response_body_sha256':hashlib.sha256(data).hexdigest()}), file=f)
    if content_encoding == 'gzip':
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            clear = gz.read(24*2**20+1)
        assert len(clear) <= 24*2**20
        return clear
    assert content_encoding == 'identity'
    return data

def prefix(name):
    if len(name) <= 2: return str(len(name))
    if len(name) == 3: return '3/'+name[0]
    return name[:2]+'/'+name[2:4]

groups = defaultdict(dict)
for pkg in tomllib.loads((here/'Cargo.lock').read_text())['package']:
    if 'source' not in pkg:
        assert pkg['name'] in ('fixture-probe','gkr'); continue
    assert pkg['source'] == 'registry+https://github.com/rust-lang/crates.io-index'
    n, v, digest = pkg['name'], pkg['version'], pkg['checksum']
    assert re.fullmatch('[a-zA-Z0-9_-]+', n) and re.fullmatch('[a-zA-Z0-9.+-]+', v) and re.fullmatch('[0-9a-f]{64}', digest)
    groups[n][v] = digest

# Immutable condensed records are enough to build --locked without relying on host index state.
records = defaultdict(dict)
if a.admit:
    name, ver = a.admit.split('@')
    assert not public.exists() and name in groups and len(groups[name]) == 1
    raw = [row for row in (s/f'{name}.index').read_bytes().splitlines() if json.loads(row)['vers'] == ver]
    assert len(raw) == 1
    m = json.loads(raw[0]); assert m['name'] == name and not m['yanked']
    groups[name] = {ver: m['cksum']}; records[name][ver] = raw[0]
if public.exists():
    for row in public.read_bytes().splitlines():
        m = json.loads(row); records[m['name']][m['vers']] = row
res = []
rejected = []
for name, versions in sorted(groups.items()):
    subpath = prefix(name)+'/'+name
    if name not in records:
        # Reuse only rows this script has already authenticated in this scratch; don't repeat GETs.
        cache = idx/'.cache'/subpath
        cached = cache.read_bytes().split(b'\x00') if cache.exists() else []
        rows = [b for b in cached if b.startswith(b'{')]
        if {json.loads(row)['vers'] for row in rows} >= set(versions):
            data = b'\n'.join(rows)
        else:
            data = fetch('https://index.crates.io/'+subpath)
        for row in data.splitlines():
            m = json.loads(row)
            if m['vers'] in versions:
                assert m['name'] == name
                records[name][m['vers']] = row
    assert set(records[name]) == set(versions), f'official index missing locked version for {name}'
    body = bytearray(b'\x03\x02\x00\x00\x00etag: "frozen-public-capture"\x00')
    for ver, cksum in sorted(versions.items()):
        row = records[name][ver]
        meta = json.loads(row)
        if meta['cksum'] != cksum or meta['yanked']:
            refusal = {'name':name,'version':ver,'cached_lock_checksum':cksum,'official_index_checksum':meta['cksum'],'official_index_yanked':meta['yanked']}
            with (s/'refusals.jsonl').open('a') as f: print(json.dumps(refusal),file=f)
            if meta['cksum'] != cksum: raise ValueError(f'checksum mismatch {refusal}')
            alternatives = [m['vers'] for line in data.splitlines() if (m:=json.loads(line))['name']==name and not m['yanked']]
            rejected.append((name,ver,alternatives[-8:]))
            (s/f'{name}.index').write_bytes(data)
            continue
        body.extend(ver.encode()+b'\x00'+row+b'\x00')
        filename = f'{name}-{ver}.crate'
        src = a.cache/filename
        local = src.is_file()
        previously = dst/filename
        data = src.read_bytes() if local else (previously.read_bytes() if previously.is_file() else fetch(f'https://static.crates.io/crates/{name}/{filename}'))
        assert hashlib.sha256(data).hexdigest() == cksum, filename
        (dst/filename).write_bytes(data)
        res.append((name, ver, len(data), cksum, 'verified-local-archive' if local else 'verified-public-https'))
    dest = idx/'.cache'/subpath; dest.parent.mkdir(exist_ok=True, parents=True); dest.write_bytes(body)
(idx/'config.json').write_text('{"dl":"https://static.crates.io/crates","api":"https://crates.io"}\n')
if rejected: raise ValueError(f'yanked versions; admissible alternatives: {rejected}')
if a.admit: raise SystemExit(0)
compact = b'\n'.join(records[n][v] for n in sorted(records) for v in sorted(records[n]))+b'\n'
if public.exists(): assert public.read_bytes() == compact
else: public.write_bytes(compact)
with (s/'registry.tsv').open('w') as f:
    w=csv.writer(f, delimiter='\t',lineterminator='\n'); w.writerow(('crate','version','archive_bytes','sha256','origin'));w.writerows(res)
print(json.dumps({'locked_archives': len(res), 'locked_archive_bytes':sum(r[2] for r in res),
                  'downloaded_archives':sum(r[4]=='verified-public-https' for r in res), 'accounted_https_response_bytes':network}))
