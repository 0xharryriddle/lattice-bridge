"""CSV evidence checks only; no verifier, archived samples, or network needed."""
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from summarize_research_fri_sweep import summarize


FIELDS = ('component', 'fixture', 'input_root_hex', 'log_domain', 'degree_bound_exclusive',
          'configured_queries', 'sample', 'checked_queries', 'authenticated_paths',
          'encoded_bytes', 'verify_ns', 'proof_sha3_256')
# Literal wire lengths for five pairs and 8+7+6+5+4 siblings per draw at k=9.
SIZES = {160: 411_881, 147: 378_497, 128: 329_705, 96: 247_529, 24: 62_633}


def records():
    times = (1, 1, 1, 1, 1, 4, 4, 4, 4, 10)
    return [dict(zip(FIELDS, ('plain-univariate-binary-fri', '512pt-c*x^31+x^4+11-v1',
                              'ab' * 64, 9, 32, q, i, q, q * 5, size, q + times[i - 1], f'{q:064x}')))
            for i in range(10, 0, -1) for q, size in SIZES.items()]


def csv_bytes(rows, fields=FIELDS):
    buf = io.StringIO(newline='')
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction='ignore')
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode('ascii')  # CRLF must be included in the evidence hash.


class ResearchFriSummary(unittest.TestCase):
    def test_cli_binds_raw_csv_and_reports_descriptive_same_domain_results(self):
        rows = records()
        raw = csv_bytes(rows)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'samples.csv'
            path.write_bytes(raw)
            script = Path(__file__).with_name('summarize_research_fri_sweep.py')
            report = json.loads(subprocess.check_output([sys.executable, script, path]))
        self.assertEqual(report['raw_csv_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(report['sample_count'], 50)
        self.assertEqual(report['observations'], [{k: r[k] for k in ('configured_queries', 'sample', 'verify_ns')}
                                                  for r in rows])
        self.assertEqual([g['configured_queries'] for g in report['per_q']], list(SIZES))
        group = report['per_q'][1]  # Q=147, but k=9, NOT the k=26 analytical profile.
        self.assertEqual(group['proof_sha3_256'], f'{147:064x}')
        self.assertEqual((group['sample_count'], group['checked_queries_per_sample'],
                          group['authenticated_paths_per_sample']), (10, 147, 735))
        self.assertEqual((group['encoded_bytes'], group['component_wire_v1_bytes'],
                          group['same_domain_packed_model_bytes'], group['wire_minus_packed_model_bytes']),
                         (378_497, 378_497, 372_291, 6_206))
        ns = group['verify_ns']
        self.assertEqual((ns['median'], ns['min'], ns['max']), (149.5, 148, 157))
        self.assertAlmostEqual(ns['sample_sd'], 8.1 ** 0.5)

    def test_incomplete_groups_and_repeated_samples_are_not_repetitions(self):
        rows = records()
        for name, invalid in [('partial', rows[1:]), ('duplicate', rows + [rows[0]]),
                              ('missing Q', [r for r in rows if r['configured_queries'] != 147])]:
            with self.subTest(case=name), self.assertRaises(ValueError):
                summarize(csv_bytes(invalid))

    def test_rejects_changed_frame_root_bad_sample_or_time(self):
        rows = records()
        for field, value in [('proof_sha3_256', 'ef' * 32), ('encoded_bytes', 411_880),
                             ('input_root_hex', 'cd' * 64), ('sample', 11), ('configured_queries', 146),
                             ('verify_ns', 0), ('verify_ns', -1), ('verify_ns', ''), ('verify_ns', '1.5')]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                summarize(csv_bytes([{**rows[0], field: value}, *rows[1:]]))

    def test_consistent_but_invalid_identity_counters_or_wire_length_are_rejected(self):
        rows = records()
        for field, value in [('component', 'other'), ('fixture', 'other'), ('log_domain', 26),
                             ('degree_bound_exclusive', 31), ('input_root_hex', 'AB' * 64),
                             ('proof_sha3_256', 'EF' * 32), ('proof_sha3_256', 'e' * 63),
                             ('checked_queries', 159), ('authenticated_paths', 799),
                             ('encoded_bytes', 411_882)]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                summarize(csv_bytes([{**r, field: value} if r['configured_queries'] == 160 else r for r in rows]))

    def test_requires_unambiguous_csv_columns_and_complete_rows(self):
        rows = records()
        for raw in (csv_bytes(rows, FIELDS[:-1]), csv_bytes(rows, FIELDS + ('proof_sha3_256',)),
                    csv_bytes(rows) + b'plain-univariate-binary-fri,\r\n'):
            with self.subTest(header=raw.partition(b'\r\n')[0]), self.assertRaises(ValueError):
                summarize(raw)


if __name__ == '__main__':
    unittest.main()
