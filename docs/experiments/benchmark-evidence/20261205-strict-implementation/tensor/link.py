"""Use only rlibs named by the targeted Cargo build and matched on dependency fingerprints."""
import hashlib
import json
from pathlib import Path
import sys

out = Path(sys.argv[1]) / 'build'
graph = {}
for line in (out/'artifacts.jsonl').read_text().splitlines():
    artifact = json.loads(line)
    if artifact['reason'] != 'compiler-artifact':
        continue
    crate = artifact['target']['name']
    for path in map(Path, artifact['filenames']):
        if path.suffix != '.rlib':
            continue
        # Cargo also exposes target/release/libfoo.rlib for the selected root.
        if path.parent.name != 'deps':
            hashed = [f for f in (path.parent/'deps').glob(f'lib{crate}-*.rlib') if f.samefile(path)]
            if len(hashed) != 1:
                raise ValueError(f'expected unique Cargo hardlink for {crate}: {hashed}')
            path = hashed[0]
        path = path.relative_to(Path.cwd())
        suffix = path.stem.rsplit('-',1)[1]
        name = artifact['package_id'].split('#')[-1].split('@')[0]
        if name[0].isdigit():
            name = Path(artifact['manifest_path']).parent.name
        fp = path.parents[1]/'.fingerprint'/f'{name}-{suffix}'/f'lib-{crate}'
        if not fp.is_file():
            continue
        digest = int.from_bytes(bytes.fromhex(fp.read_text().strip()), 'little')
        graph.setdefault(crate, {})[digest] = (path, fp, artifact)

assert len(graph['evm_relation']) == 1
selected = {'evm_relation': next(iter(graph['evm_relation'].values()))}
for parent, names in [('evm_relation',['devirgo','sha3','serde_json']),('devirgo',['anyhow'])]:
    deps = json.loads(selected[parent][1].with_suffix('.json').read_text())['deps']
    for name in names:
        (dep,) = (v for v in deps if v[1] == name)
        selected[name] = graph[name][dep[3]]
with (out/'dependencies.sha256').open('x') as manifest, (out/'selected.json').open('x') as meta:
    for name,(path,fp,_) in selected.items():
        print(f'{name}={path}')
        for f in (path,fp,fp.with_suffix('.json')):
            with f.open('rb') as stream:
                manifest.write(f'{hashlib.file_digest(stream,"sha256").hexdigest()}  {f}\n')
    json.dump({name: {'rlib':str(p), 'fingerprint':fp.read_text().strip(), 'features':a['features'],
                      'profile':a['profile'], 'cargo_fresh':a['fresh']} for name,(p,fp,a) in selected.items()}, meta, indent=2)
    meta.write('\n')
