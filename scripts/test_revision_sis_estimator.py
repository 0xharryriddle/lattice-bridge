"""Offline width and source-provenance checks; no Sage substitute."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

RUNNER = Path(__file__).with_name('run_revision_sis_estimator.py')


class RevisionSisTests(unittest.TestCase):
    def test_one_extra_coordinate_crosses_a_ring_boundary(self):
        run = subprocess.run([sys.executable, '-B', RUNNER, '--model-only'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        report = json.loads(run.stdout)
        self.assertFalse(report['estimator_executed'])
        rows = {r['coordinate_width_scenario']: r for r in report['scenarios']
                if (r['ring_degree'], r['module_rank']) == (4096, 1)}
        for width, m, w, b in ((20480, 20480, 20480, 3938), (20481, 24576, 22785, 3878)):
            r = rows[width]
            self.assertEqual((r['parameters']['m'], r['paper_gsa']['w'], r['paper_gsa']['b']), (m, w, b))
        self.assertIsNone(rows[8192]['paper_gsa']['b'])  # log2(q^(n/m)) = 64 exceeds log2(bound).
        self.assertNotIn('estimates', rows[20481])

    def test_unpinned_bytes_rejected_before_any_estimator_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            wrong = Path(tmp) / 'source.zip'
            wrong.write_bytes(b'not the captured upstream source')
            run = subprocess.run([sys.executable, '-B', RUNNER, '--source-zip', wrong],
                                 capture_output=True, text=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('source SHA-256 mismatch', run.stderr)
        self.assertEqual(run.stdout, '')


if __name__ == '__main__':
    unittest.main()
