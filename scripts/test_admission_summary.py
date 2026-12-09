"""Offline fixtures only; no server, client or archived trace is modified."""
import json
from pathlib import Path
import tempfile
import unittest

from generate_admission_summary import summarize
from generate_publication_summary import load_admission


def write_rows(path, rows):
    with path.open('w', encoding='utf-8') as out:
        for row in rows:
            print(json.dumps(row), file=out)


class AdmissionEvidenceTests(unittest.TestCase):
    def test_completion_ids_http_and_missing_latency_do_not_establish_stages(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / 'admission-dos'
            archive.mkdir()
            write_rows(archive / 'sample.jsonl', [
                {'workload': 'sample', 'request_id': '1', 'timestamp_utc': 10, 'status': 200, 'latency_ms': 8},
                {'workload': 'sample', 'request_id': '2', 'timestamp_utc': 11, 'status': 503, 'latency_ms': 2},
                {'workload': 'sample', 'request_id': '3', 'timestamp_utc': 11, 'status': None, 'error': 'timeout'},
            ])
            write_rows(archive / 'server-metrics.jsonl', [
                {'request_id': 1, 'outcome': 'admitted', 'queue_ms': 4, 'reject_reason': None},
                {'request_id': 2, 'outcome': 'rejected', 'queue_ms': 0, 'reject_reason': 'queue_full'},
                {'request_id': 0, 'outcome': 'rejected', 'queue_ms': 0, 'reject_reason': 'payload_oversized'},
            ])
            # A historical derived summary must not override raw evidence.
            (archive / 'SUMMARY.json').write_text('[{"workload":"sample","accepted":3,"p99_cpu_us":8000}]')
            report = summarize(archive)
            row, = report['workloads']
            self.assertEqual(load_admission(Path(tmp)), [row])
            self.assertEqual(report['server_contexts']['outcome_rows'], {'admitted': 1, 'rejected': 2})
            self.assertEqual((row['client_results'], row['http_2xx'], row['http_non_2xx'], row['no_http_status']), (3, 1, 1, 1))
            self.assertEqual(row['latency_ms'], {'samples': 2, 'p50': 2, 'p99': 8})
            self.assertIsNone(row['offer']['requests_per_s'])
            self.assertEqual(row['correlated_results'], 0)
            for stage in ('entered_queue', 'rejected_before_queue', 'rejected_after_queue', 'bridge_executed'):
                self.assertEqual(row['stages'][stage], {'yes': None, 'known': 0, 'unknown': 3})

    def test_only_unique_id_and_explicit_queue_evidence_classify_attempts(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp)
            write_rows(archive / 'sample.jsonl', [
                {'workload': 'sample', 'request_id': str(i), 'server_request_id': 100 + i,
                 'sent_at_unix_ms': start, 'status': status}
                for i, (start, status) in enumerate([(1000, 503), (2200, 503), (1200, 200),
                                                      (1500, 200), (1800, 200), (2000, 200), (1200, 400)], 1)
            ])
            write_rows(archive / 'other.jsonl', [
                {'workload': 'other', 'request_id': '1', 'server_request_id': 106, 'sent_at_unix_ms': 800, 'status': 200},
                {'workload': 'other', 'request_id': '2', 'sent_at_unix_ms': 1000, 'status': 200},
                {'workload': 'other', 'request_id': '3', 'timestamp_utc': 2, 'status': 200},
            ])
            rotation = archive / 'admission-metrics'
            rotation.mkdir()
            rows = [
                (103, 'admitted', 1, None), (102, 'rejected', 0, 'queue_timeout'),
                (101, 'rejected', 0, 'queue_full'), (104, 'admitted', 0, None),
                (105, 'admitted', 4, None), (105, 'rejected', 0, 'queue_full'),
                (106, 'rejected', 0, 'queue_full'), (0, 'rejected', 0, 'payload_oversized'),
                (107, 'admitted', 2, None),
            ]
            metrics = [{'request_id': i, 'outcome': outcome, 'queue_ms': ms, 'reject_reason': reason}
                       for i, outcome, ms, reason in rows]
            metrics[0]['executed'] = True  # An RPC field is not a destination execution event.
            write_rows(rotation / '20570.jsonl', metrics)
            # The bundler also copies the rotation to this name; it is not another stream.
            write_rows(archive / 'server-metrics.jsonl', metrics)
            report = summarize(archive)
            other, row = report['workloads']
            self.assertEqual(report['server_contexts']['records'], 9)
            self.assertEqual(other['correlated_results'], 0)
            self.assertEqual(other['offer'], {'send_timestamps': 2, 'send_span_ms': 200, 'requests_per_s': None})
            self.assertEqual(row['correlated_results'], 5)
            self.assertEqual(row['stages']['entered_queue'], {'yes': 3, 'known': 4, 'unknown': 3})
            self.assertEqual(row['stages']['rejected_before_queue']['yes'], 1)
            self.assertEqual(row['stages']['rejected_after_queue'], {'yes': 2, 'known': 3, 'unknown': 4})
            self.assertEqual(row['stages']['work_slot_acquired']['yes'], 2)
            self.assertEqual(row['stages']['rejected_before_work_slot']['yes'], 2)
            self.assertEqual(row['stages']['http_4xx_after_work_slot'], {'yes': 1, 'known': 4, 'unknown': 3})
            self.assertEqual(row['stages']['bridge_executed'], {'yes': None, 'known': 0, 'unknown': 7})
            self.assertEqual(row['offer'], {'send_timestamps': 7, 'send_span_ms': 1200, 'requests_per_s': 5.0})


if __name__ == '__main__':
    unittest.main()
