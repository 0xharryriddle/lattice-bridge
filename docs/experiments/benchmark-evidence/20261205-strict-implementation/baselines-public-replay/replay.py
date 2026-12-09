"""Run from the checkout/packet root. Reproduce admission without reading either host run.meta.json."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys


base = Path(__file__).resolve().parent.parent / 'baselines'

def pinned(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f'input SHA-256 differs: {path.name}')
    return data


# The original capture stays sealed: adapt precisely one expression in its pinned producer.
source = pinned(base / 'admission.py', 'b7eb1445c6703e443c8063cc848c8f2ee6cd9e51668ac64f70bc904a4042a3e5').decode()
expected = json.loads(pinned(base / 'admission.json', 'afc7e80cfc72c82210994513508f4c76afec5760fb1b4a63371bf39376b40773'))
omit = "gkr_run_meta=record(r.parent/'run.meta.json')"
if source.count(omit) != 1:
    raise SystemExit('unexpected producer metadata boundary')

# The original producer consumed a field of each pretty JSON proof rather than hashing its full bytes.
# Pin those bytes too; the other nine public inputs already have file identities in the original report.
pretty_hashes = {6: '351d6719bb185a24a064621440167f472333b3249f6377ddd2c4a09a6c3798eb',
                 8: 'f1d57221b8cd0c464a435438f5ca1fe437afb6d6edd5d06e073d5d453dd344b9'}
not_rechecked = []
for case in expected['same_statement']:
    depth = case['depth']
    directory = Path(f'output/benchmark-evidence/20261204T173502Z-fgcs-closure/gkr/fips202/r01-d{depth}')
    name = (directory / 'run.meta.json').as_posix()
    if case['gkr_run_meta']['path'] != name:
        raise SystemExit('unexpected omitted identity')
    case['gkr_run_meta'] = None
    not_rechecked.append(name)
    pinned(directory / f'depth{depth}-basic' / 'proof.bundle.json', pretty_hashes[depth])

observed = json.loads(subprocess.check_output([sys.executable, '-IB', '-c', source.replace(omit, 'gkr_run_meta=None')]))
if json.dumps(observed, sort_keys=True) != json.dumps(expected, sort_keys=True):
    raise SystemExit('public admission replay differs from the sealed report')
print(json.dumps({'result': 'public admission arithmetic and all public input identities match',
                  'public_input_files_verified': 11, 'metadata_identities_not_rechecked': not_rechecked,
                  'unsupported_input_counts_D6_D8': [c['unsupported_input_count'] for c in observed['same_statement']],
                  'matrix_subtotal_bytes_D6_D8': [c['conditional_dimension_model']['subtotal_bytes'] for c in observed['same_statement']],
                  'native_proof_or_verifier_run': False}, indent=2))
