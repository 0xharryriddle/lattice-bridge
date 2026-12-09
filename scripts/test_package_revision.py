"""Local packet boundaries; no TeX, prover, network or real evidence writes."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

import package_revision as revision
from package_revision import package


class RevisionPacketTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        self.root = self.out / 'checkout'
        self.paper = self.root / 'docs/paper'
        (self.paper / 'figs').mkdir(parents=True)
        self.sources = {
            'main.tex': br'''\usepackage{revision-markup}
\includegraphics[width=1in]{figs/fig_architecture.pdf}
\includegraphics{figs/fig_sysflow.pdf}
\input{figs/fig_verifier_latency.tex}\input{figs/fig_backend_stress.tex}
\bibliography{references} % \input{appendix}
''',
            'main_marked.tex': br'\def\REVISIONMARKED{}\input{main}',
            'supplementary.tex': br'\externaldocument[M-]{main}\bibliography{references}',
            'revision-markup.sty': b'\\endinput', 'references.bib': b'@misc{reference}',
            'figs/fig_architecture.pdf': b'%PDF-architecture', 'figs/fig_sysflow.pdf': b'%PDF-flow',
            'figs/fig_verifier_latency.tex': b'Stage table', 'figs/fig_backend_stress.tex': b'Comparator table',
        }
        self.private = {'response.tex': br'\externaldocument[ms-]{main}', 'cover_letter.tex': b'Private letter'}
        with zipfile.ZipFile(self.paper / '_2026__FGCS_LatticeBridge.zip', 'w') as z:
            z.writestr('reviews.txt', b'Confidential')
        for name, data in (self.sources | self.private | {k: b'Not for submission' for k in (
            'reviews.txt', 'todo.txt', 'revise_plan.txt', 'appendix.tex', 'figs/tables_for_paper.tex',
            'figs/fig_backend_stress.pdf', 'figs/fig_admission_dos.pdf', 'main.aux',
        )}).items():
            (self.paper / name).write_bytes(data)

    def test_packets_separate_letters_verify_every_member_and_leave_originals_unchanged(self):
        before = {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.paper.rglob('*') if p.is_file()}
        for mode, expected in [('manuscript', self.sources), ('editorial-private', self.private)]:
            with self.subTest(mode=mode):
                out = self.out / f'{mode}.zip'
                package(self.root, mode, out)
                with zipfile.ZipFile(out) as z:
                    manifest = f'SHA256SUMS.{mode}'
                    self.assertCountEqual(z.namelist(), [*expected, manifest])
                    self.assertEqual(z.read(manifest).decode().splitlines(), [
                        f'{hashlib.sha256(expected[name]).hexdigest()}  {name}' for name in sorted(expected)])
                    for name, content in expected.items():
                        self.assertEqual(z.read(name), content)
                second = self.out / f'{mode}-again.zip'
                package(self.root, mode, second)
                self.assertEqual(second.read_bytes(), out.read_bytes())
        self.assertEqual(before, {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.paper.rglob('*') if p.is_file()})

    def test_reference_drift_cannot_add_private_files_or_stale_figures(self):
        main = self.paper / 'main.tex'
        main.write_bytes(main.read_bytes().replace(br'\input{figs/fig_backend_stress.tex}', b''))
        out = self.out / 'revised.zip'
        package(self.root, 'manuscript', out)
        with zipfile.ZipFile(out) as z:
            self.assertNotIn('figs/fig_backend_stress.tex', z.namelist())
        main.write_bytes(main.read_bytes() + br'\input{response}')
        blocked = self.out / 'blocked.zip'
        with self.assertRaises(ValueError):
            package(self.root, 'manuscript', blocked)
        self.assertFalse(blocked.exists())

    def test_implementation_keeps_frozen_rows_and_identifies_dirty_source_bytes(self):
        # A tiny working tree with its own index/refs and read-only access to the
        # real historical objects. No network, large client dataset or prover.
        repo = Path(__file__).resolve().parents[1]
        objects = subprocess.check_output(['git', '-C', repo, 'rev-parse', '--path-format=absolute', '--git-path', 'objects'])
        subprocess.run(['git', 'init', '-q', self.root], check=True)
        (self.root / '.git/objects/info/alternates').write_bytes(objects)
        subprocess.run(['git', '-c', 'core.hooksPath=/dev/null', '-C', self.root,
                        'update-ref', 'HEAD', revision.D8], check=True)  # not the reconstruction parent
        names = revision.CURRENT | revision.NEW_RUST | {p for p in revision.tree_blobs(
            repo, revision.REFERENCE, revision.RUST_DIRS) if p.endswith('.rs')}
        source_ledger = [line for ledger in (f'{revision.STRICT}/integration/sources.sha256',
                                             f'{revision.AUTHORITY_JOINS}/sources.sha256',
                                             f'{revision.STRICT_SCALING}/sources.sha256',
                                             f'{revision.REVISION2_CHECKS}/sources.sha256')
                         for line in (repo / ledger).read_text().splitlines()]
        pinned = set(revision.FIXTURES) | {line.split('  ', 1)[1] for line in source_ledger}
        for name in names - {'crates/baseline-harness/src/symphony_native.rs'}:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((repo / name).read_bytes() if name in pinned else b'revised source in this fixture\n')
        fuzz_lock = (repo / 'fuzz/Cargo.lock').read_bytes()
        for name in [*revision.RAW, 'phase0_probe.rs', 'run.sh', 'summarize.py', 'README.md']:
            path = Path(revision.PHASE0) / name
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_bytes((repo / path).read_bytes())
        for name in revision.FRI_FILES:
            path = Path(revision.FRI_SWEEP) / name
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_bytes((repo / path).read_bytes())
        capture = Path(revision.CLOSURE)
        for index, prefix, _ in revision.CAPTURE_MANIFESTS:
            ledger = (repo / index).read_bytes()
            for name in [index, *(prefix + line.split('  ', 1)[1] for line in ledger.decode().splitlines())]:
                target = self.root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((repo / name).read_bytes())
        admission = self.root / revision.ADMISSION
        admission.mkdir(parents=True)
        (admission / 'client_status_summary.json').write_text('{}')
        for name in revision.WORKLOADS:
            (admission / f'{name}.jsonl').write_bytes(b'')
        loose = self.root / revision.STRICT / 'keccacheck/scratch/unreviewed.txt'
        loose.parent.mkdir(parents=True)
        loose.write_bytes(b'outside the evidence allowlist')
        unreviewed = self.root / 'contracts/amb/Unreviewed.sol'
        unreviewed.write_bytes(b'contract Unreviewed {}')
        blocked = self.out / 'wrong-evidence.zip'
        with self.assertRaisesRegex(ValueError, 'unreviewed component'):
            package(self.root, 'implementation', blocked)
        self.assertFalse(blocked.exists())
        unreviewed.unlink()

        out = self.out / 'implementation.zip'
        package(self.root, 'implementation', out)
        p0 = 'output/publication-evidence/20261203-phase0'
        old = 'fc09bc332accdb94d3e2164d0f3bfb496c125974'
        generator = 'crates/evm-relation/src/fixture/mod.rs'
        with zipfile.ZipFile(out) as z:
            names = set(z.namelist())
            self.assertFalse(any(n.startswith(('docs/paper/', '.git/')) or n.endswith('.zip') for n in names))
            self.assertTrue({f'{p0}/runs/9628255_d8_r3.stderr', f'{p0}/runs_structure/head_d6.json',
                             f'{p0}/summary.json', f'{p0}/phase0_probe.rs', f'{p0}/summarize.py',
                             'scripts/revision_ledger.py', 'scripts/test_revision_ledger.py',
                             f'historical/{old}/crates/baseline-harness/src/superneo_native.rs',
                             'crates/baseline-harness/examples/revision_batch.rs',
                             'crates/evm-relation-bench/examples/verify_saved_gkr.rs',
                             'crates/devirgo/examples/research_fri_q_sweep.rs'} <= names)
            required = {'Cargo.toml', 'Cargo.lock', 'fuzz/Cargo.toml', 'fuzz/Cargo.lock',
                        'src/lib.rs', 'src/bin/strict_bridge.rs', 'src/strict_bridge/store.rs', 'tests/soundness_tests.rs',
                        'crates/pq-signing/Cargo.toml', 'crates/pq-signing/src/committee.rs',
                        'crates/folding/src/strict.rs', 'crates/devirgo/src/tensor_gkr.rs',
                        'crates/devirgo/src/shake_transcript.rs',
                        'crates/evm-relation-bench/examples/research_tensor_gkr.rs', 'crates/evm-relation/src/amb.rs',
                        'crates/baseline-harness/src/bin/public_nightstream.rs', 'crates/baseline-harness/src/nightstream_dense.rs',
                        'foundry.toml', 'remappings.txt', 'contracts/amb/TrustlessAMB.sol',
                        'contracts/amb/libraries/StorageProofLib.sol', 'test/amb/TrustlessAMBRoundTrip.t.sol'}
            self.assertEqual(required - names, set())
            strict = 'docs/experiments/benchmark-evidence/20261205-strict-implementation'
            for name in ('estimator/estimates.json', 'estimator/calls.csv', 'keccacheck/fixtures.tsv',
                         'keccacheck/proofs/basic-d6-s42-account.og', 'keccacheck/proofs/xkcp-1088.og',
                         'keccacheck/proofs/xkcp-1096.og', 'tensor/run.json', 'tensor-shake/SHA256SUMS',
                         'baselines/SHA256SUMS', 'baselines-public-replay/result.json', 'integration/SHA256SUMS'):
                self.assertEqual(z.read(f'{strict}/{name}'), (repo / strict / name).read_bytes())
            self.assertFalse(any('scratch' in Path(n).parts for n in names if n.startswith(strict + '/')))
            for name in (f'{revision.AMB_KECCAK}/native/proofs/header-rlp.og',
                         f'{revision.AMB_KECCAK}/fixture/fixtures.tsv', f'{revision.P128_ALGEBRA}/result.json',
                         f'{revision.AUTHORITY_JOINS}/ledger-process/summary.json',
                         f'{revision.AUTHORITY_JOINS}/policy-vectors/result.json',
                         f'{revision.AUTHORITY_JOINS}/two-terminals/result.json',
                         f'{revision.STRICT_SCALING}/summary.json', f'{revision.STRICT_SCALING}/loopback/summary.json',
                         'crates/folding/examples/strict_fold_scaling.rs'):
                self.assertEqual(z.read(name), (repo / name).read_bytes())
            self.assertIn(f'{revision.FRI_SWEEP}/samples.csv', names)
            self.assertEqual(hashlib.sha256(z.read(f'{revision.FRI_SWEEP}/samples.csv')).hexdigest(), revision.FRI_CSV_SHA256)
            self.assertEqual(z.read(f'{capture}/gkr/fips202/samples.csv'),
                             (repo / capture / 'gkr/fips202/samples.csv').read_bytes())
            authority = f'{revision.CHECKS}/captures/20261205-fgcs-revision-checks/analysis/result.json'
            self.assertEqual(z.read(authority), (repo / authority).read_bytes())
            word = f'{revision.PROBES}/word/native/result.json'
            self.assertEqual(z.read(word), (repo / word).read_bytes())
            self.assertEqual(z.read(f'{p0}/runs/9628255_d8_r3.jsonl'), b'')  # preserve failed cells
            self.assertEqual(z.read(generator), b'revised source in this fixture\n')
            self.assertEqual(z.read(f'historical/{old}/{generator}'), subprocess.check_output(
                ['git', '-C', repo, 'cat-file', 'blob', f'{old}:{generator}']))
            info = json.loads(z.read('SOURCE.json'))
            self.assertEqual(info['revision_source_git_parent'], revision.REFERENCE)
            removed = 'crates/baseline-harness/src/symphony_native.rs'
            self.assertNotIn(removed, names)
            self.assertEqual(info['removed_sources_from_parent'], [removed])
            self.assertIn(generator, info['working_sources_different_from_parent'])
            self.assertEqual(info['current_nightstream_lock_pin'], '90f179e5609a0207c1c3c2be6f4b5a3557d4cf46')
            self.assertEqual(info['capture_manifests_sha256'][f'{strict}/SHA256SUMS'],
                             hashlib.sha256(z.read(f'{strict}/SHA256SUMS')).hexdigest())
            self.assertIsNone(info['original_comparator_runtime_dependency_attestation'])
            self.assertEqual(z.read('fuzz/Cargo.lock'), fuzz_lock)
            self.assertEqual(info['dependency_locks_sha256']['fuzz/Cargo.lock'], hashlib.sha256(fuzz_lock).hexdigest())
            manifest = 'SHA256SUMS.implementation'
            self.assertCountEqual(z.read(manifest).decode().splitlines(), [
                f'{hashlib.sha256(z.read(n)).hexdigest()}  {n}' for n in names - {manifest}])

        caller = self.root / 'src/bin/strict_bridge.rs'
        caller.write_bytes(caller.read_bytes() + b'// changed since integration\n')
        with self.assertRaisesRegex(ValueError, 'integration source differs'):
            package(self.root, 'implementation', blocked)
        self.assertFalse(blocked.exists())
        caller.write_bytes((repo / 'src/bin/strict_bridge.rs').read_bytes())

        fixture = self.root / revision.FIXTURES[0]
        original_fixture = fixture.read_bytes()
        fixture.write_text('{"variant":"basic","seed":43,"depth":6}\n')
        with self.assertRaisesRegex(ValueError, 'fixture descriptors differ'):
            package(self.root, 'implementation', blocked)
        self.assertFalse(blocked.exists())
        fixture.write_bytes(original_fixture)

        index = self.root / strict / 'SHA256SUMS'
        original = index.read_bytes()
        index.write_bytes(original + b'0' * 64 + b'  ../../unapproved\n')
        with self.assertRaisesRegex(ValueError, 'manifest differs from its frozen digest'):
            package(self.root, 'implementation', blocked)
        self.assertFalse(blocked.exists())
        index.write_bytes(original)
        (self.root / p0 / 'runs/9628255_d8_r3.jsonl').write_bytes(b'new run, not historical\n')
        with self.assertRaisesRegex(ValueError, 'frozen digest'):
            package(self.root, 'implementation', blocked)
        self.assertFalse(blocked.exists())
        (self.root / p0 / 'runs/9628255_d8_r3.jsonl').write_bytes(b'')
        (self.root / capture / 'gkr/fips202/r01-d6/depth6-basic/proof.bundle.bin').write_bytes(b'wrong proof')
        with self.assertRaisesRegex(ValueError, 'revision evidence differs'):
            package(self.root, 'implementation', blocked)
        self.assertFalse(blocked.exists())

    def test_collected_path_cannot_turn_into_an_unchecked_symlink(self):
        asset = self.paper / 'figs/fig_sysflow.pdf'
        selected = revision.regular(self.root, asset.relative_to(self.root))
        original = self.paper / 'recorded-figs'
        asset.parent.rename(original)
        asset.parent.symlink_to(original, target_is_directory=True)
        with zipfile.ZipFile(self.out / 'substituted-input.zip', 'w') as z:
            with self.assertRaises((OSError, ValueError)):
                revision.add_member(z, 'fig_sysflow.pdf', selected)

    def test_archive_aliases_overwrites_and_publish_are_refused(self):
        original = self.paper / '_2026__FGCS_LatticeBridge.zip'
        content = original.read_bytes()
        with self.assertRaises(ValueError):
            package(self.root, 'manuscript', original)
        self.assertEqual(original.read_bytes(), content)
        out = self.out / 'outside.zip'
        img = self.paper / 'figs/fig_sysflow.pdf'
        img.unlink()
        img.symlink_to(original)
        with self.assertRaises(ValueError):
            package(self.root, 'manuscript', out)
        img.unlink()
        img.write_bytes(content)  # masquerading as an allowed PDF
        with self.assertRaises(ValueError):
            package(self.root, 'manuscript', out)
        self.assertFalse(out.exists())
        cmd = [sys.executable, str(Path(__file__).with_name('package_revision.py')),
               'manuscript', str(out), '--publish']
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        self.assertFalse(out.exists())
        img.write_bytes(self.sources['figs/fig_sysflow.pdf'])
        out.write_bytes(b'do not overwrite')
        with self.assertRaises(FileExistsError):
            package(self.root, 'manuscript', out)
        self.assertEqual(out.read_bytes(), b'do not overwrite')


if __name__ == '__main__':
    unittest.main()
