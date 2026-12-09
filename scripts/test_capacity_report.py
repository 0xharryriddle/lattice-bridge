"""Capacity-model reporting from recorded inputs; no sweep or prover runs."""
import csv
import json
from pathlib import Path
import tempfile
import unittest

from generate_capacity_report import generate_report
from generate_publication_summary import load_param_sweep


# First D8 row of the 20260822_185634 standalone capture (not the packaged April input).
D8 = {
    'B_obs': '137438953472', 'calldata_bytes': 4247816, 'capacity_ok': True,
    'compression_ratio': 258841.63244735647, 'decomposition_base': 4294967296,
    'depth': 8, 'm_final': 390977, 'max_m_by_calldata': '137438953472',
    'modulus_q_bits': 61, 'norm_slack': 3.863366146106273e-6,
    'ring_degree_d': 512, 'scenario': 'basic', 'seed': 0, 'timestamp': 1787399819,
}
# Requested fixture depth and counter depth intentionally differ; the counter governs v2.
OVER = {
    'schema_version': 2, 'evidence_kind': 'capacity_sizing_model',
    'depth': 8, 'mpt_depth': 6, 'base_constraints': 5, 'm_final': 5,
    'ring_degree_d': 2, 'modulus_q_bits': 3, 'decomposition_base': 2, 'B_obs': '4',
    'max_m_by_calldata': '4', 'norm_slack': 1.25, 'capacity_ok': False,
    'compression_ratio': 0, 'estimated_calldata_bytes': 40, 'calldata_bytes': None,
    'scenario': 'tiny', 'seed': 17, 'timestamp': 42,
}


class CapacityReportTests(unittest.TestCase):
    def test_legacy_numerator_and_tightest_violation_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            capture = root / 'capture' / 'depth8'
            capture.mkdir(parents=True)
            (capture / 'sweep_results.jsonl').write_text('\n'.join(map(json.dumps, (D8, OVER))))
            out = root / 'param-sweep'
            generate_report(capture.parent, out)
            with (out / 'capacity_sweep.csv').open(newline='') as f:
                old, new = csv.DictReader(f)
            self.assertEqual((old['base_constraints'], old['depth_penalty'], old['m_final']),
                             ('390977', '140000', '530977'))
            self.assertEqual((old['mpt_depth'], old['numerator_source']), ('', 'legacy_depth_derived'))
            self.assertEqual((new['mpt_depth'], new['m_final'], new['numerator_source']), ('6', '5', 'recorded_model'))
            report = (out / 'CAPACITY_SWEEP.md').read_text()
            self.assertIn('Over capacity: **1**', report)
            self.assertRegex(report, r'Tightest[^\n]*1\.25[^\n]*tiny')
            # A distributed CSV-only package must not add the penalty to an already-derived number.
            legacy, modern = load_param_sweep(root)
            self.assertEqual((legacy['m_final'], modern['m_final'], modern['fits']), (530977, 5, False))

    def test_rejects_inconsistent_and_unidentified_rows_without_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / 'sweep_results.jsonl'
            out = root / 'report'
            for row in (dict(D8, norm_slack=1e-30), dict(D8, capacity_ok=False),
                        dict(D8, B_obs='137438953473', max_m_by_calldata='137438953473'),
                        dict(D8, schema_version=27), dict(D8, mpt_depth=7),
                        dict(OVER, mpt_depth=8), dict(OVER, calldata_bytes=40)):
                with self.subTest(row=row):
                    raw.write_text(json.dumps(row))
                    with self.assertRaisesRegex(ValueError, r'sweep_results.jsonl:1:'):
                        generate_report(root, out)
                    self.assertFalse((out / 'capacity_sweep.csv').exists())
                    self.assertFalse((out / 'CAPACITY_SWEEP.md').exists())

    def test_old_csv_only_bundle_and_existing_report_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'param-sweep'
            source.mkdir()
            csv_path = source / 'capacity_sweep.csv'
            columns = ('ring_degree_d', 'modulus_q_bits', 'depth', 'B_obs', 'norm_slack',
                       'compression_ratio', 'capacity_ok', 'm_final')
            with csv_path.open('w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=columns, extrasaction='ignore')
                writer.writeheader()
                writer.writerow(D8)
            old, = load_param_sweep(root)
            self.assertEqual((old['base_constraints'], old['m_final'], old['numerator_source']),
                             (390977, 530977, 'legacy_depth_derived'))
            before = csv_path.read_bytes()
            (source / 'sweep_results.jsonl').write_text(json.dumps(D8))
            with self.assertRaises(FileExistsError):
                generate_report(source, source)
            self.assertEqual(csv_path.read_bytes(), before)
            self.assertFalse((source / 'CAPACITY_SWEEP.md').exists())


if __name__ == '__main__':
    unittest.main()
