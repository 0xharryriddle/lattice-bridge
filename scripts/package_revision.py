#!/usr/bin/env python3
"""Create one local FGCS source ZIP. No build, dependency download, or publication."""
import argparse
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import tomllib
import zipfile

MODES = ('manuscript', 'implementation', 'editorial-private')
PAPER_ROOTS = ('main.tex', 'main_marked.tex', 'supplementary.tex')
PAPER_ALLOWED = {*PAPER_ROOTS, 'revision-markup.sty', 'references.bib', 'figs/fig_architecture.pdf',
                 'figs/fig_sysflow.pdf', 'figs/fig_verifier_latency.tex', 'figs/fig_backend_stress.tex'}
LETTERS = ('response.tex', 'cover_letter.tex')
TEX_INPUT = re.compile(r'\\(input|include|includegraphics|externaldocument|bibliography|bibliographystyle|'
                       r'usepackage|RequirePackage|documentclass)\b\s*(?:\[[^\]]*\]\s*)?(?:\{([^{}]+)\})?')
SYSTEM_TEX = {'usepackage': '.sty', 'RequirePackage': '.sty', 'documentclass': '.cls', 'bibliographystyle': '.bst'}

D6 = '96282557e7334d5e08cf113f793504fda8e0e931'
D8 = 'fc09bc332accdb94d3e2164d0f3bfb496c125974'
PROBE_SHA256 = '704e50799188c853a283e031442a51b54dcebb8bb67c09db6d1d36bb9400b148'
REFERENCE = '95b53d7a9c051181e0ec727734405d391781c74c'
PHASE0 = 'output/publication-evidence/20261203-phase0'
RAW = [f'runs/{c}_d{d}_r{r}.{ext}' for c in ('9628255', 'fc09bc3', 'head-95b53d7')
       for d in (6, 8) for r in (1, 2, 3) for ext in ('jsonl', 'stderr')] + [
           'runs_debug_assertions/fc09bc3_release_debug_assertions.jsonl', 'runs_structure/head_d6.json',
           'runs_structure/head_d8.json', 'summary.json']
RAW_LEDGER = '48ad46b8de78ae73cedd1b835e632dbc89667f4664f19c1beebf450202e1c8c2'
FRI_SWEEP = 'docs/experiments/benchmark-evidence/20261204T165635Z-fri-q-sweep'
FRI_FILES = ('README.md', 'samples.csv', 'summary.json', 'run.json', 'runner-source.patch', 'component-checks.txt',
             'analytic-model.json', 'client-observations.json', 'table-reconciliation.json', 'SHA256SUMS')
FRI_CSV_SHA256 = '89e05965b4ba375e8a0b7f0dd843f6272c244dff8ac74d900507c07051179d9e'
CLOSURE = 'docs/experiments/benchmark-evidence/20261204T173502Z-fgcs-closure'
CHECKS = 'docs/experiments/benchmark-evidence/20261205-fgcs-revision-checks'
PROBES = 'docs/experiments/benchmark-evidence/20261205-postrevision-public-probes'
STRICT = 'docs/experiments/benchmark-evidence/20261205-strict-implementation'
AMB_KECCAK = 'docs/experiments/benchmark-evidence/20261205-amb-keccak-component'
P128_ALGEBRA = 'docs/experiments/benchmark-evidence/20261205-p128-algebra'
AUTHORITY_JOINS = 'docs/experiments/benchmark-evidence/20261205-offline-authority-joins'
STRICT_SCALING = 'docs/experiments/benchmark-evidence/20261205T124510Z-strict-fold-scaling'
INTEGRATION_SOURCES = f'{STRICT}/integration/sources.sha256'
# Same integration script rerun after the revision-2 experiments; supersedes earlier pins file by file.
REVISION2_CHECKS = 'docs/experiments/benchmark-evidence/20261208-revision2-integration'
# Each digest fixes the permitted member names before opening any of their paths.
CAPTURE_MANIFESTS = (
    (f'{CLOSURE}/SHA256SUMS', f'{CLOSURE}/', '8115df0526e385425259de608578d82414cc21fa52dca74f97dfc8c1791d9edd'),
    (f'{CHECKS}/SHA256SUMS.captures', f'{CHECKS}/captures/', '3a5e43cb045f0d48e6504cf17ed7fdf36291cc33ad5b9b20e795f3cba420e5ab'),
    (f'{PROBES}/SHA256SUMS', f'{PROBES}/', '9781d4d9386e6b55242f1555007c813814f3baf1639fc60704b0cc356c2ba3e7'),
    (f'{STRICT}/SHA256SUMS', f'{STRICT}/', '9d6b2f59f870698a02f11ea755b5ceca04ed23a9be3af0411d5ab44487b9a13b'),
    (f'{AMB_KECCAK}/SHA256SUMS', f'{AMB_KECCAK}/', '7640000209d399b7438f6690c092621dcae596a46ebd1b671121f9595ed2581e'),
    (f'{P128_ALGEBRA}/SHA256SUMS', f'{P128_ALGEBRA}/', 'fab17e03f77ea94d4b58566334e674a652211ce1be82745c869c54c0373c9cdc'),
    (f'{AUTHORITY_JOINS}/SHA256SUMS', f'{AUTHORITY_JOINS}/', '566325fb6cb4fc97ff634ce542c2224b216b7b644eab72fac84af192b0a23468'),
    (f'{STRICT_SCALING}/SHA256SUMS', f'{STRICT_SCALING}/', '14ea19f09df394d3acabbdf57cea9384f5c36b696f023623f19ebf2167d48530'),
    (f'{REVISION2_CHECKS}/SHA256SUMS', f'{REVISION2_CHECKS}/', '91d1f776ea26c71d950587f02291d7912ad3583366554ae0ade50f334aff2e9c'),
)
ADMISSION = 'output/publication-evidence/20260822-admission-dos'
WORKLOADS = ('high-entropy-random', 'oversized-proof', 'replay-payload', 'rlp-bomb-malformed',
             'saturated-partition', 'valid-but-expensive-depth8')
COMPARISON = 'output/baseline-comparison/baseline_comparison'
FIXTURES = ('fixtures/evm-bridge/depth6.json', 'fixtures/evm-bridge/depth8.json')

# The approved *names* in these subtrees come from an immutable Git tree, never a
# recursive copy of today's checkout. Read today's bytes for those names and the
# explicit new sources below. Unknown Rust and AMB Solidity modules require review.
CRATES = ('baseline-harness', 'devirgo', 'evm-relation', 'evm-relation-bench', 'folding', 'pq-signing',
          'publication-artifacts', 'rpc')
RUST_DIRS = ('src', 'tests', 'examples', 'fuzz/fuzz_targets',
             *(f'crates/{c}/{sub}' for c in CRATES for sub in ('src', 'examples', 'tests')))
REMOVED_RUST = {'crates/baseline-harness/src/symphony_native.rs'}  # renamed, not a Symphony implementation
NEW_RUST = {
    'crates/baseline-harness/examples/revision_batch.rs', 'crates/evm-relation/src/ir/circuit.rs',
    'crates/folding/examples/ring_kernel.rs', 'crates/devirgo/examples/research_fri_q_sweep.rs',
    'crates/folding/examples/strict_fold_scaling.rs',
    'crates/evm-relation-bench/examples/verify_saved_gkr.rs',
    'crates/rpc/tests/honest_admission/loopback.rs',
    *(f'crates/devirgo/src/research_fri/{name}.rs' for name in ('field', 'merkle', 'mod', 'tests', 'transcript')),
    'crates/baseline-harness/src/bin/public_nightstream.rs', 'crates/baseline-harness/src/nightstream_dense.rs',
    'crates/evm-relation-bench/examples/research_tensor_gkr.rs', 'crates/evm-relation/src/amb.rs',
    'crates/devirgo/src/tensor_gkr.rs', 'crates/folding/src/strict.rs', 'crates/pq-signing/src/committee.rs',
    'crates/devirgo/src/shake_transcript.rs',
    *(f'crates/devirgo/src/research_tensor/{s}.rs' for s in ('mod', 'tests', 'wire')),
    'src/bin/strict_bridge.rs', 'src/strict_bridge.rs',
    # revision-2 experiments
    'crates/devirgo/src/rs_gkr.rs', 'crates/evm-relation-bench/examples/amb_gkr.rs',
    'src/bin/bridge_prover/tgk_route.rs', 'src/bin/verify_load.rs',
    *(f'src/strict_bridge/{s}.rs' for s in ('packet', 'proof', 'store', 'tests')),
}
CURRENT = {
    '.cargo/config.toml', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'build.rs', 'configs/baselines.toml',
    *FIXTURES, 'fixtures/evm-bridge/manifest.schema.json', *(f'crates/{c}/Cargo.toml' for c in CRATES),
    *(f'crates/{c}/Cargo.toml' for c in ('distributed-fri', 'groth16', 'plonky2', 'universal-relation')),
    'fuzz/Cargo.toml', 'fuzz/Cargo.lock', 'foundry.toml', 'remappings.txt',
    'contracts/amb/TrustlessAMB.sol', 'contracts/amb/TrustlessAMBStorage.sol',
    'contracts/amb/interfaces/ITrustlessAMB.sol', 'contracts/amb/libraries/StorageProofLib.sol',
    'contracts/lightclient/interfaces/IBeaconLightClient.sol', 'contracts/libraries/Bytes.sol',
    'contracts/libraries/trie/MerkleTrie.sol', 'contracts/libraries/rlp/RLPReader.sol',
    'contracts/libraries/rlp/RLPWriter.sol', 'test/amb/TrustlessAMBRoundTrip.t.sol',
    'README.md', 'crates/rpc/build.rs', 'crates/rpc/proto/devirgo.proto',
    'crates/rpc/tests/honest_admission/client.py',
    'docs/README.md', 'docs/SECURITY_PROOF.md', 'docs/architecture.md',
    'docs/experiments/README.md', f'{CHECKS}/README.md',
    'output/publication-evidence/20260429-093029/param-sweep/capacity_sweep.csv',
    'docs/appendix_artifacts/README.md', 'docs/appendix_artifacts/LatticeBridgeBoundary.cfg',
    'docs/appendix_artifacts/LatticeBridgeBoundary.tla',
    *(f'docs/appendix_artifacts/{a}' for a in ('LatticeBridgeFixtures.tla', 'BoundaryRefusals.cfg', 'BoundaryQueue.cfg',
                                                'run_bounded_tlc.sh', 'check_bounded_states.py')),
    *(f'scripts/{s}' for s in ('revision_ledger.py', 'test_revision_ledger.py', 'generate_admission_summary.py',
                               'test_admission_summary.py', 'generate_publication_summary.py', 'test_publication_measurements.py',
                               'summarize_research_fri_sweep.py', 'test_research_fri_summary.py', 'check_revision_numbers.py',
                               'test_revision_numbers.py',
                               'check_keccacheck_capacity.py', 'test_keccacheck_capacity.py',
                               'run_revision_sis_estimator.py', 'test_revision_sis_estimator.py',
                               'generate_capacity_report.py', 'run_param_sweep.sh', 'test_capacity_report.py',
                               'run_bridge_relation_benchmarks.sh', 'run_keccak_profile.sh', 'run_sota_baselines.sh',
                               'package_revision.py', 'test_package_revision.py')),
}
HISTORICAL_INPUTS = ('Cargo.lock', 'rust-toolchain.toml', 'crates/baseline-harness/Cargo.toml', *FIXTURES,
                     'crates/baseline-harness/src/common.rs', 'crates/baseline-harness/src/pi_univ.rs',
                     'crates/evm-relation/src/ir/mod.rs', 'crates/evm-relation/src/fixture/mod.rs',
                     'crates/evm-relation-bench/src/bin/bridge_relation_full.rs',
                     'crates/evm-relation-bench/src/bin/bridge_witness_gen.rs')


def regular(root, name):
    if Path(name).is_absolute() or '..' in Path(name).parts:
        raise ValueError(f'expected a path inside the packet root: {name}')
    path = root / name
    if path.resolve(strict=True) != path or not path.is_file():
        raise ValueError(f'expected regular non-symlink input: {name}')
    return path


@contextmanager
def open_regular(path):
    # Bind each component as it is opened; a symlink swapped in after collection cannot redirect the read.
    dirs = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(path.anchor, dirs)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, dirs, dir_fd=parent)
            os.close(parent)
            parent = child

        def opener(name, flags):
            return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)

        with open(path.name, 'rb', opener=opener) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError(f'expected regular packet input: {path.name}')
            yield stream
    finally:
        os.close(parent)


def read_regular(path):
    with open_regular(path) as stream:
        return stream.read()


def paper_sources(root):
    # The manuscript uses literal file arguments relative to docs/paper. This is
    # not a general TeX interpreter: never follow a discovered unapproved path.
    members, pending = {}, list(PAPER_ROOTS)
    while pending:
        name = pending.pop()
        if name in members:
            continue
        path = regular(root, f'docs/paper/{name}')
        if not name.endswith(('.sty', '.tex')):
            members[name] = path
            continue
        content = members[name] = read_regular(path)
        text = re.sub(r'(?<!\\)%[^\n]*', '', content.decode('utf-8'))
        for cmd, args in TEX_INPUT.findall(text):
            if not args:
                raise ValueError(f'nonliteral {cmd} input in {name}; review it before packaging')
            for arg in args.split(','):
                dep = arg.strip()
                if cmd in SYSTEM_TEX:
                    if not re.fullmatch(r'[A-Za-z0-9._/-]+', dep) or dep.startswith('/') or '..' in dep.split('/'):
                        raise ValueError(f'unsupported TeX package path in {name}')
                    dep += SYSTEM_TEX[cmd]
                    if dep not in PAPER_ALLOWED and not (root / 'docs/paper' / dep).exists():
                        continue  # TeX distribution, not a local asset
                elif not Path(dep).suffix:
                    dep += '.bib' if cmd == 'bibliography' else '.tex'
                if dep not in PAPER_ALLOWED:
                    raise ValueError(f'unapproved {cmd} input in {name}: {dep}')
                pending.append(dep)
    return members


def git(root, *args):
    # A partial clone must fail instead of retrieving a missing promised blob.
    env = {**os.environ, 'GIT_ALLOW_PROTOCOL': '', 'GIT_NO_LAZY_FETCH': '1', 'GIT_TERMINAL_PROMPT': '0',
           'GIT_OPTIONAL_LOCKS': '0', 'GIT_NO_REPLACE_OBJECTS': '1'}
    p = subprocess.run(['git', '-c', 'core.fsmonitor=false', '-C', str(root), *args], env=env, capture_output=True)
    if p.returncode:
        raise ValueError(f'local git {args[0]} failed; the complete pinned objects must already be available')
    return p.stdout


def tree_blobs(root, rev, paths):
    records = git(root, 'ls-tree', '-rz', rev, '--', *sorted(paths)).split(b'\0')
    blobs = {}
    for row in filter(None, records):
        metadata, path = row.split(b'\t', 1)
        mode, kind, oid = metadata.split()
        if kind == b'blob' and mode in (b'100644', b'100755'):
            blobs[path.decode()] = oid.decode()
    return blobs


def implementation_sources(root):
    if Path(os.fsdecode(git(root, 'rev-parse', '--show-toplevel')).rstrip('\n')).resolve() != root:
        raise ValueError('implementation mode needs the source repository root')
    head = git(root, 'rev-parse', '--verify', 'HEAD^{commit}').decode().strip()
    approved = {p for p in tree_blobs(root, REFERENCE, RUST_DIRS) if p.endswith('.rs')} | NEW_RUST
    local = git(root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard', '--',
                *RUST_DIRS, 'contracts/amb', 'test/amb')
    if {os.fsdecode(p) for p in local.split(b'\0') if p.endswith((b'.rs', b'.sol'))} - approved - CURRENT:
        raise ValueError('unreviewed component source; review the file allowlist before packaging')
    if any(os.path.lexists(root / name) for name in REMOVED_RUST):
        raise ValueError('obsolete component source present; not part of this overlay')
    current = CURRENT | (approved - REMOVED_RUST)
    members = {p: regular(root, p) for p in current}
    for filename in [*RAW, 'README.md', 'phase0_probe.rs', 'summarize.py', 'run.sh']:
        p = f'{PHASE0}/{filename}'
        members[p] = regular(root, p)
    for filename in FRI_FILES:
        p = f'{FRI_SWEEP}/{filename}'
        members[p] = regular(root, p)
    capture_pins = {index: expected for index, _, expected in CAPTURE_MANIFESTS}
    if f'{STRICT}/SHA256SUMS' not in capture_pins:
        raise ValueError('implementation packaging requires a pinned strict evidence manifest')
    for index, prefix, expected in CAPTURE_MANIFESTS:
        ledger = read_regular(regular(root, index))
        if hashlib.sha256(ledger).hexdigest() != expected:
            raise ValueError('revision evidence manifest differs from its frozen digest')
        members[index] = ledger
        for line in ledger.decode('ascii').splitlines():
            name = prefix + line.split('  ', 1)[1]
            members[name] = regular(root, name)
    for path in (INTEGRATION_SOURCES, f'{AUTHORITY_JOINS}/sources.sha256', f'{STRICT_SCALING}/sources.sha256',
                 f'{REVISION2_CHECKS}/sources.sha256'):
        members[path] = read_regular(members[path])
    for filename in ['client_status_summary.json', *(f'{w}.jsonl' for w in WORKLOADS)]:
        p = f'{ADMISSION}/{filename}'
        members[p] = regular(root, p)

    # Only named source/evidence blobs; never include a Git archive, history,
    # repository config or original submission ZIP (even in editorial mode).
    for rev in (D6, D8, REFERENCE):
        historical = list(HISTORICAL_INPUTS)
        if rev == D6:
            historical.append(f'{COMPARISON}.csv')
        if rev == D8:
            historical += ['configs/baselines.toml', *(f'crates/baseline-harness/src/{p}.rs' for p in (
                'bin/baseline_compare', 'cost_model', 'hypernova', 'keccacheck', 'metrics', 'superneo_native', 'symphony_native'))]
        for p in historical:
            members[f'historical/{rev}/{p}'] = git(root, 'cat-file', 'blob', f'{rev}:{p}')
    for ext in ('csv', 'json'):
        p = f'{COMPARISON}.{ext}'
        members[p] = git(root, 'cat-file', 'blob', f'{D8}:{p}')

    lock = read_regular(members['Cargo.lock'])
    members['Cargo.lock'] = lock  # record the pin from exactly the bytes being packed
    sources = {p.get('source', '') for p in tomllib.loads(lock.decode())['package']}
    pins = {s.split('#')[-1] for s in sources if re.fullmatch(
        r'git\+https://github\.com/LFDT-Nightstream/Nightstream\.git(?:\?[^#]*)?#[0-9a-f]{40}', s)}
    if len(pins) != 1:
        raise ValueError('expected one resolved Nightstream revision in the local Cargo.lock')
    provenance = {
        'revision_source_git_parent': REFERENCE, 'revision_source_checkout_head': head,
        'revision_source_kind': 'selected working-tree bytes; apply files and named removals to the pinned parent',
        'removed_sources_from_parent': sorted(REMOVED_RUST), 'strict_implementation_evidence': f'{STRICT}/README.md',
        'capture_manifests_sha256': capture_pins,
        'historical_phase0_commits': [D6, D8, REFERENCE], 'historical_build_lock_and_harness_manifest_from': REFERENCE,
        'historical_probe': f'{PHASE0}/phase0_probe.rs', 'historical_probe_sha256': PROBE_SHA256,
        'historical_comparison_csv_from': D8, 'current_nightstream_lock_pin': pins.pop(),
        'original_comparator_runtime_dependency_attestation': None,
        'historical_timing_scope': 'GKR generation and statement-hash binding, not successful GKR verification or FRI/folding',
        'standalone_fri_measurement': f'{FRI_SWEEP}/samples.csv',
        'standalone_fri_scope': 'one 512-point univariate word; byte verifier only; not the P128 bridge',
        'revised_runner': 'crates/evm-relation-bench/src/bin/bridge_relation_full.rs; not the historical probe',
        'model_only': 'scripts/revision_ledger.py: FRI subtotal, admissible domain and packed bytes; not a security certificate',
    }
    return members, current, tree_blobs(root, REFERENCE, current), provenance


def manifest(digests):
    return ''.join(f'{digests[k]}  {k}\n' for k in sorted(digests)).encode('utf-8')


def add_member(archive, name, source, *, compare_git=False):
    info = zipfile.ZipInfo(name)  # 1980-01-01, ZIP_STORED; independent of local clock/zlib
    info.create_system, info.external_attr = 3, 0o100644 << 16
    with (open_regular(source) if isinstance(source, Path) else io.BytesIO(source)) as src:
        if zipfile.is_zipfile(src):
            raise ValueError(f'nested archive is not a packet input: {name}')
        size = src.seek(0, os.SEEK_END)
        src.seek(0)
        digest = hashlib.sha256()
        blob = hashlib.sha1(f'blob {size}\0'.encode()) if compare_git else None
        with archive.open(info, 'w') as dst:
            while block := src.read(256 * 1024):
                digest.update(block)
                if blob is not None:
                    blob.update(block)
                dst.write(block)
    return digest.hexdigest(), blob.hexdigest() if blob is not None else None


def package(root, mode, output):
    root, output = Path(root).resolve(strict=True), Path(output)
    output = output.parent.resolve(strict=True) / output.name
    if output.suffix != '.zip' or output.is_relative_to(root):
        raise ValueError('choose a new local .zip outside the source checkout')
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    current, tracked, provenance = set(), {}, {}
    if mode == 'implementation':
        members, current, tracked, provenance = implementation_sources(root)
    elif mode == 'manuscript':
        members = paper_sources(root)
    elif mode == 'editorial-private':
        members = {p: regular(root, f'docs/paper/{p}') for p in LETTERS}
    else:
        raise ValueError(f'unknown local packet mode: {mode}')

    with tempfile.NamedTemporaryFile(dir=output.parent) as tmp:
        with zipfile.ZipFile(tmp, 'w') as archive:
            digests, changed = {}, []
            for name in sorted(members):
                digest, oid = add_member(archive, name, members[name], compare_git=name in current)
                digests[name] = digest
                if oid is not None and oid != tracked.get(name):
                    changed.append(name)
            if mode == 'implementation':
                if set(FIXTURES).intersection(changed):
                    raise ValueError('public fixture descriptors differ from the pinned Git parent')
                raw = hashlib.sha256(manifest({p: digests[f'{PHASE0}/{p}'] for p in RAW})).hexdigest()
                for index, prefix, expected in CAPTURE_MANIFESTS:
                    capture = manifest({k[len(prefix):]: v for k, v in digests.items()
                                        if k.startswith(prefix) and k != index})
                    if hashlib.sha256(capture).hexdigest() != expected:
                        raise ValueError('revision evidence differs from its archive manifest')
                # A later capture that re-ran the tests on a changed file supersedes I for that file only.
                tested = {}
                for manifest_path in (INTEGRATION_SOURCES, f'{AUTHORITY_JOINS}/sources.sha256', f'{STRICT_SCALING}/sources.sha256',
                 f'{REVISION2_CHECKS}/sources.sha256'):
                    for line in members[manifest_path].decode('ascii').splitlines():
                        expected, name = line.split('  ', 1)
                        tested[name] = expected
                for name, expected in tested.items():
                    if name not in current or digests[name] != expected:
                        raise ValueError(f'integration source differs from the tested overlay: {name}')
                if digests[f'{FRI_SWEEP}/samples.csv'] != FRI_CSV_SHA256:
                    raise ValueError('standalone FRI samples differ from their frozen digest')
                fri_ledger = manifest({p: digests[f'{FRI_SWEEP}/{p}'] for p in FRI_FILES if p != 'SHA256SUMS'})
                if hashlib.sha256(fri_ledger).hexdigest() != digests[f'{FRI_SWEEP}/SHA256SUMS']:
                    raise ValueError('standalone FRI evidence differs from its archive manifest')
                if raw != RAW_LEDGER:
                    raise ValueError('historical Phase 0 raw evidence or summary differs from its frozen digest')
                if digests[f'{PHASE0}/phase0_probe.rs'] != PROBE_SHA256:
                    raise ValueError('historical instrument differs from its frozen digest')
                provenance.update(working_sources_different_from_parent=changed, phase0_raw_ledger_sha256=raw)
                provenance['dependency_locks_sha256'] = {p: digests[p] for p in ('Cargo.lock', 'fuzz/Cargo.lock')}
                data = (json.dumps(provenance, indent=2, sort_keys=True) + '\n').encode()
                digests['SOURCE.json'], _ = add_member(archive, 'SOURCE.json', data)
            add_member(archive, f'SHA256SUMS.{mode}', manifest(digests))
        tmp.flush()
        os.link(tmp.name, output)  # atomic no-overwrite; new file is owner-only (0600)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('mode', choices=MODES)
    parser.add_argument('output', type=Path, help='new .zip in an existing local directory outside the repository')
    args = parser.parse_args()
    try:
        package(Path(__file__).resolve().parents[1], args.mode, args.output)
    except (OSError, ValueError) as e:
        parser.exit(1, f'{parser.prog}: {e}\n')
    print(args.output)


if __name__ == '__main__':
    main()
