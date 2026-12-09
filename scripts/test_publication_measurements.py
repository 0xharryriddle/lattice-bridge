"""Regression tests for the GKR-only evidence boundary; no prover is invoked."""
import csv
import json
from pathlib import Path
import tempfile
import unittest

from generate_publication_summary import load_baselines, load_bridge_relation


class MeasurementEvidenceTests(unittest.TestCase):
    def test_hash_only_rows_never_supply_public_verifier_time_or_calldata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = root / "bridge-relation" / "iter_1" / "d6"
            legacy = root / "bridge-relation" / "iter_2" / "depth6-receipt"
            accepted = run / "depth6-basic"
            accepted.mkdir(parents=True)
            legacy.mkdir(parents=True)
            (legacy / "metrics.json").write_text(json.dumps({
                "verify_ok": True, "verify_ms": 700, "proof_bundle_bytes": 40000,
            }))
            (run / "run.meta.json").write_text(json.dumps({"workspace_head_at_run": "abcd"}))
            (accepted / "metrics.json").write_text(json.dumps({
                "scenario": "bridge_fixture_gkr_only", "variant": "basic", "depth": 6, "seed": 42,
                "gkr_prove_ms": 20, "gkr_public_verify_ok": True, "gkr_public_verify_ms": 3,
                "statement_hash_check_ok": True, "statement_hash_check_ms": 7,
                "proof_bundle_bincode_bytes": 13, "proof_bundle_json_pretty_bytes": 499,
                "calldata_bytes": None, "fixture_message_keccak_blocks": 1, "fixture_mpt_keccak_blocks": 6,
            }))
            rows, excluded = load_bridge_relation(root)
            self.assertEqual(len(excluded), 1)
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual((row['samples'], row['verifier_ms'], row['statement_hash_check_ms']), (1, 3, 7))
            self.assertEqual((row['proof_bytes'], row['proof_json_pretty_bytes'], row['calldata_bytes']), (13, 499, None))

    def test_legacy_baseline_is_not_promoted_to_native_gkr_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / 'baselines'
            directory.mkdir()
            with (directory / 'baseline_comparison.csv').open('w', newline='') as out:
                writer = csv.writer(out)
                writer.writerow(['fixture_id', 'baseline', 'status', 'verifier_ms', 'proof_bytes'])
                writer.writerow(['depth6', 'pi_univ', 'NativeMeasured', 48, 20000])
            row, = load_baselines(Path(tmp))
            self.assertIsNone(row['verifier_ms'])
            self.assertIsNone(row['proof_bytes'])
            self.assertNotEqual(row['status'], 'NativeMeasured')


if __name__ == '__main__':
    unittest.main()
