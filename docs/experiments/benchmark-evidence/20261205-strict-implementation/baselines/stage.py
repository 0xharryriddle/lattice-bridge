"""Prepare the captured public sources and an isolated Cargo home without network access."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import tarfile
import tomllib

here = Path(__file__).resolve().parent
s = here / 'scratch'
ix = 'index.crates.io-1949cf8c6b5b557f'
home = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo'))
lock = tomllib.loads((here / 'workspace.Cargo.lock').read_text())['package']
neo = [p for p in lock if 'Nightstream.git' in p.get('source', '')]
pin = '90f179e5609a0207c1c3c2be6f4b5a3557d4cf46'
assert len(neo) == 6 and all(p['source'].endswith('#' + pin) for p in neo)
for d in ['src', 'wire', 'nightstream', 'target', 'tmp', 'home/registry/cache/' + ix]:
    (s / d).mkdir(parents=True, exist_ok=True)
archive = here / 'nightstream-public.tar.gz'
with archive.open('rb') as f:
    assert hashlib.file_digest(f, 'sha256').hexdigest() == '1227de1eb4383e431c05dac6d019101c04ccf778ff1835bc585d0fd31a972827'
with tarfile.open(archive, 'r:gz') as tar:
    tar.extractall(s / 'nightstream', filter='data')
with tarfile.open(here / 'source.tar.gz', 'r:gz') as tar:
    expected = json.loads((here / 'source-files.json').read_text())
    assert set(tar.getnames()) == set(expected) and len(tar.getnames()) == len(expected)
    for member in tar:
        assert member.isfile()
        assert hashlib.sha256(tar.extractfile(member).read()).hexdigest() == expected[member.name]
        tar.extract(member, s, filter='data')
shutil.copy2(here / 'Cargo.lock', s / 'src' / 'Cargo.lock')
shutil.copy2(here / 'probe.toml', s / 'src' / 'Cargo.toml')
cache = s / 'home' / 'registry' / 'cache' / ix
captured = tomllib.loads((here / 'Cargo.lock').read_text())['package']
workspace_archives = {(p['name'], p['version'], p['checksum']) for p in lock if 'checksum' in p}
for p in captured:
    if not p.get('source', '').startswith('registry+'): continue
    name, version = p['name'], p['version']
    assert (name, version, p['checksum']) in workspace_archives
    filename = f'{name}-{version}.crate'
    dest = cache / filename
    supplied = here / 'public-crates' / filename
    if supplied.is_file():
        assert hashlib.sha256(supplied.read_bytes()).hexdigest() == p['checksum']
        shutil.copy2(supplied, dest)
    else:
        assert (home / 'registry/cache' / ix / filename).is_file(), 'missing public cache entry: ' + filename
        if not dest.is_symlink(): dest.symlink_to('/old-cache/' + filename)
