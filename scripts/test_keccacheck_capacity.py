"""Symbolic sizing only; no circuits, benchmarks, or archived outputs required."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from check_keccacheck_capacity import build_rows


SCRIPT = Path(__file__).with_name("check_keccacheck_capacity.py")
PARAMETERS = dict(ring_degree=4096, modulus_bits=61, decomposition_base=2**32,
                  coordinates_per_constraint=16)


class KeccacheckCapacityTests(unittest.TestCase):
    def test_cost_units_batch_totals_and_coordinate_ratios(self):
        expected = [
            ("raw-bitsliced", 1, "product-equivalents", 155_136, 2_482_176),
            ("raw-bitsliced", 40, "product-equivalents", 6_205_440, 99_287_040),
            ("keccacheck-cost-model", 1, "modeled constraints", 50_380, 806_080),
            ("keccacheck-cost-model", 40, "modeled constraints", 65_200, 1_043_200),
            ("keccacheck-cost-model", 48, "modeled constraints", 68_240, 1_091_840),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            report = json.loads(subprocess.check_output([sys.executable, SCRIPT, "--out-dir", out]))
            self.assertEqual(json.loads((out / "keccacheck_capacity.json").read_text()), report)
            with (out / "keccacheck_capacity.csv").open(newline="") as fp:
                csv_rows = list(csv.DictReader(fp))
        for rows in (report["rows"], csv_rows):
            self.assertEqual([(r["profile"], int(r["permutations"]), r["cost_unit"],
                               int(r["total_cost"]), int(r["message_coordinates"])) for r in rows], expected)
            for r, (_, _, _, _, coordinates) in zip(rows, expected):
                self.assertEqual(int(r["capacity"]), 2**40)
                self.assertEqual(float(r["coordinate_capacity_ratio"]), coordinates / 2**40)

    def test_equality_is_not_below_the_coordinate_threshold(self):
        row = build_rows(ring_degree=155_136, modulus_bits=2, decomposition_base=2,
                         coordinates_per_constraint=1)[0]
        self.assertEqual(row.message_coordinates, 155_136)
        self.assertEqual(row.coordinate_capacity_ratio, 1)
        self.assertFalse(row.below_capacity)

    def test_invalid_arithmetic_is_rejected_before_output(self):
        for changes in ({"ring_degree": 0}, {"modulus_bits": -1}, {"modulus_bits": 10**9},
                        {"decomposition_base": 1}, {"coordinates_per_constraint": 0},
                        {"ring_degree": 1, "modulus_bits": 1, "decomposition_base": 4}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                build_rows(**{**PARAMETERS, **changes})
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            result = subprocess.run([sys.executable, SCRIPT, "--out-dir", out, "--decomposition-base", "0"],
                                    capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(out.exists())

    def test_existing_comparison_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            csv_path = out / "keccacheck_capacity.csv"
            csv_path.write_bytes(b"frozen comparison\n")
            result = subprocess.run([sys.executable, SCRIPT, "--out-dir", out], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(csv_path.read_bytes(), b"frozen comparison\n")
            self.assertFalse((out / "keccacheck_capacity.json").exists())


if __name__ == "__main__":
    unittest.main()
