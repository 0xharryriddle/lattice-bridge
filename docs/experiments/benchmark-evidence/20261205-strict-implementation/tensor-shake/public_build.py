"""Export measured source bytes and build facts, not workstation paths or Cargo caches."""
import hashlib
import json
from pathlib import Path
import platform
import shutil
import sys
import tarfile

out=Path(sys.argv[1]); private=out/'host/build'; build=out/'build'; build.mkdir()
def digest(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
for name in ('sources.sha256','cargo.time','link.time','cargo.guard.json','link.guard.json'):
    shutil.copyfile(private/name,build/name)
sources=dict(l.split('  ',1)[::-1] for l in (build/'sources.sha256').read_text().splitlines())
with tarfile.open(private/'sources.tar.gz') as archive:
    assert set(archive.getnames())==set(sources)
    for member in archive:
        name=Path(member.name); assert member.isfile() and not name.is_absolute() and '..' not in name.parts
        dst=out/'source'/name; dst.parent.mkdir(parents=True,exist_ok=True)
        with archive.extractfile(member) as src, dst.open('xb') as f: shutil.copyfileobj(src,f)
        assert digest(dst)==sources[member.name]
proofs=out/'proofs'; proofs.mkdir(exist_ok=True)
for d in (6,8):
    filename=f'depth{d}.json'; shutil.copyfile(out/'source/fixtures/evm-bridge'/filename,proofs/filename)
compiler=(private/'toolchain.txt').read_text().splitlines()
selected=json.loads((private/'selected.json').read_bytes()); cpu={k.strip():v.strip() for k,v in (s.split(':',1) for s in Path('/proc/cpuinfo').read_text().split('\n\n')[11].splitlines() if ':' in s)}
libs={name:{'sha256':digest(Path(unit['rlib'])),'features':unit['features']} for name,unit in selected.items()}
record=dict(base_commit=compiler[-1],working_tree_source_manifest_sha256=digest(build/'sources.sha256'),
    profile='release: opt-level=3, fat LTO, codegen-units=1, target-cpu=native, stripped debuginfo',
    rustc=compiler[0],rustc_commit=compiler[2].split(': ')[1],rustc_binary_sha256=compiler[-2].split()[0],
    rustc_host=compiler[4].split(': ')[1],llvm=compiler[6].split(': ')[1],cargo=compiler[7],
    linux_release=platform.release(),cpu=cpu['model name'],logical_cpu=11,rayon_threads=1,
    example_sha256=sources['crates/evm-relation-bench/examples/research_tensor_gkr.rs'],
    binary_sha256=digest(out/'host/research_tensor_gkr'),linked_libraries=libs)
with (build/'public.json').open('x') as f: json.dump(record,f,indent=2); f.write('\n')
